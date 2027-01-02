use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use jiff::Timestamp;
use md5::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Default minimum non-final S3 multipart part size (`5 MiB`, matching AWS S3 and Cloudflare R2).
pub const DEFAULT_MOCK_MIN_PART_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, Clone)]
struct StoredObject {
    bytes: Vec<u8>,
    etag: String,
    last_modified: SystemTime,
}

#[derive(Debug, Clone)]
struct MultipartState {
    key: String,
    parts: BTreeMap<u32, (Vec<u8>, String)>,
}

#[derive(Debug, Clone)]
struct InjectedError {
    status: StatusCode,
    code: String,
    message: String,
}

#[derive(Default)]
struct MockS3Inner {
    objects: BTreeMap<String, StoredObject>,
    uploads: HashMap<String, MultipartState>,
    version_counter: u64,
    injected_errors: VecDeque<InjectedError>,
    complete_http200_error: Option<(String, String)>,
    delete_error_keys: HashSet<String>,
    omit_delete_result: Option<String>,
    seen_session_tokens: Vec<String>,
    seen_sse_headers: Vec<String>,
    record_part_attempts: bool,
    recorded_parts: HashMap<(String, u32), Vec<Vec<u8>>>,
    next_upload_part_delay: Option<Duration>,
    next_answer_delay: Option<Duration>,
    before_answer: Option<Box<dyn FnOnce() + Send>>,
    request_count: usize,
    ignore_range_return_200: bool,
    reject_conditional_put: bool,
    ignore_if_none_match: bool,
    omit_etags: bool,
    drip_bodies: bool,
    refuse_parts_unread: bool,
    damage_saved_objects: bool,
}

impl MockS3Inner {
    fn next_etag(&mut self) -> String {
        self.version_counter += 1;
        format!("\"v{}\"", self.version_counter)
    }

    /// Saves an object, and returns its new ETag.
    fn store_object(&mut self, key: &str, mut bytes: Vec<u8>) -> String {
        if self.damage_saved_objects
            && let Some(first) = bytes.first_mut()
        {
            *first ^= 1;
        }
        let etag = self.next_etag();
        let object = StoredObject {
            bytes,
            etag: etag.clone(),
            last_modified: SystemTime::now(),
        };
        self.objects.insert(key.to_string(), object);
        etag
    }
}

#[derive(Clone)]
struct MockS3State {
    bucket: String,
    min_part_bytes: usize,
    inner: Arc<Mutex<MockS3Inner>>,
}

impl MockS3State {
    /// Never keep it while waiting for something else.
    fn inner(&self) -> MutexGuard<'_, MockS3Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Reusable in-process Mock S3 HTTP server enforcing strict Cloudflare R2 rules.
pub struct MockS3Server {
    addr: SocketAddr,
    state: MockS3State,
    task: JoinHandle<()>,
}

impl Drop for MockS3Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockS3Server {
    /// Start a Mock S3 server on `127.0.0.1:0` with strict `5 MiB` minimum non-final part size.
    pub async fn start(bucket: impl Into<String>) -> Result<Self> {
        Self::start_with_min_part_bytes(bucket, DEFAULT_MOCK_MIN_PART_BYTES).await
    }

    /// Start a Mock S3 server with a custom minimum non-final part size (useful for fast small tests).
    pub async fn start_with_min_part_bytes(
        bucket: impl Into<String>,
        min_part_bytes: usize,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("failed binding MockS3Server listener")?;
        let addr = listener
            .local_addr()
            .context("failed reading MockS3Server local_addr")?;

        let state = MockS3State {
            bucket: bucket.into(),
            min_part_bytes,
            inner: Arc::default(),
        };

        let app = Router::new()
            .route("/{bucket}", get(handle_bucket_op).post(handle_bucket_op))
            .route("/{bucket}/", get(handle_bucket_op).post(handle_bucket_op))
            .route("/{bucket}/{*key}", any(handle_object_op))
            .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
            .layer(middleware::map_response_with_state(
                state.clone(),
                change_response,
            ))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                refuse_part_unread,
            ))
            .with_state(state.clone());

        let task = tokio::spawn(async move {
            if let Err(err) = axum::serve(listener, app).await {
                tracing::error!("mock server failed: {err}");
            }
        });

        Ok(Self { addr, state, task })
    }

    /// Base HTTP endpoint URL (`http://127.0.0.1:<port>`).
    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn bucket(&self) -> &str {
        &self.state.bucket
    }

    pub fn request_count(&self) -> usize {
        self.state.inner().request_count
    }

    pub fn reset_request_count(&self) {
        self.state.inner().request_count = 0;
    }

    /// Queue a transient or fatal S3 XML error to be returned on the next request. Without a `code` the
    /// answer has no XML, like one of a proxy.
    pub fn inject_next_error(&self, status: StatusCode, code: &str, message: &str) {
        self.state.inner().injected_errors.push_back(InjectedError {
            status,
            code: code.to_string(),
            message: message.to_string(),
        });
    }

    /// Force the next `CompleteMultipartUpload` to return HTTP `200 OK` with an `<Error>` XML body.
    pub fn inject_complete_http200_error(&self, code: &str, message: &str) {
        self.state.inner().complete_http200_error = Some((code.to_string(), message.to_string()));
    }

    /// Force `GetObject` to ignore `Range` headers and return `200 OK` (tests client protocol guard).
    pub fn set_ignore_range_return_200(&self, enable: bool) {
        self.state.inner().ignore_range_return_200 = enable;
    }

    /// Simulate a lost result after a successful delete.
    pub fn omit_next_delete_result(&self, key: String) {
        self.state.inner().omit_delete_result = Some(key);
    }

    /// Configure keys that `DeleteObjects` should report as `<Error>` partial failures.
    pub fn set_delete_error_keys(&self, keys: impl IntoIterator<Item = String>) {
        self.state.inner().delete_error_keys = keys.into_iter().collect();
    }

    /// Read raw stored object bytes directly (bypassing HTTP/request counter).
    pub fn get_raw_object(&self, key: &str) -> Option<Vec<u8>> {
        Some(self.state.inner().objects.get(key)?.bytes.clone())
    }

    /// Write raw object bytes directly (assigning a fresh ETag).
    pub fn put_raw_object(&self, key: &str, bytes: Vec<u8>) -> String {
        self.state.inner().store_object(key, bytes)
    }

    /// Mutate an existing object's bytes in place; optionally keep or bump its ETag.
    pub fn mutate_object_bytes(
        &self,
        key: &str,
        bump_etag: bool,
        mutator: impl FnOnce(&mut Vec<u8>),
    ) -> bool {
        let mut inner = self.state.inner();
        let new_etag = bump_etag.then(|| inner.next_etag());
        let Some(object) = inner.objects.get_mut(key) else {
            return false;
        };
        mutator(&mut object.bytes);
        if let Some(etag) = new_etag {
            object.etag = etag;
        }
        true
    }

    /// Override `last_modified` on a stored object (for testing GC grace period).
    pub fn set_object_last_modified(&self, key: &str, time: SystemTime) -> bool {
        let mut inner = self.state.inner();
        let Some(object) = inner.objects.get_mut(key) else {
            return false;
        };
        object.last_modified = time;
        true
    }

    pub fn list_keys(&self) -> Vec<String> {
        self.state.inner().objects.keys().cloned().collect()
    }

    /// Simulate an S3 provider (such as Backblaze B2) that rejects conditional `PutObject`
    /// headers (`If-None-Match` / `If-Match`) with `501 NotImplemented`, while still supporting
    /// `GetObject` `Range` + `If-Match`.
    pub fn set_reject_conditional_put(&self, reject: bool) {
        self.state.inner().reject_conditional_put = reject;
    }

    /// Store an object as if its request had no `If-None-Match`.
    pub fn set_ignore_if_none_match(&self, ignore: bool) {
        self.state.inner().ignore_if_none_match = ignore;
    }

    /// Leave out the `ETag` header of every answer.
    pub fn set_omit_etags(&self, omit: bool) {
        self.state.inner().omit_etags = omit;
    }

    /// Replace the body of every answer, also of an error, with one that never ends and sends a byte every 30 ms.
    pub fn set_drip_bodies(&self, drip: bool) {
        self.state.inner().drip_bodies = drip;
    }

    /// Save each object with a wrong first byte, and answer as if all were well.
    pub fn set_damage_saved_objects(&self, damage: bool) {
        self.state.inner().damage_saved_objects = damage;
    }

    /// Refuse each `UploadPart` without reading its body.
    pub fn set_refuse_parts_unread(&self, refuse: bool) {
        self.state.inner().refuse_parts_unread = refuse;
    }

    pub fn active_multipart_uploads(&self) -> usize {
        self.state.inner().uploads.len()
    }

    pub fn seen_session_tokens(&self) -> Vec<String> {
        self.state.inner().seen_session_tokens.clone()
    }

    pub fn seen_sse_headers(&self) -> Vec<String> {
        self.state.inner().seen_sse_headers.clone()
    }

    /// Enable or disable recording raw ciphertext bodies received on every `UploadPart` attempt
    /// (including attempts rejected by `inject_next_error`), for nonce-uniqueness and splicing tests.
    pub fn set_record_part_attempts(&self, enable: bool) {
        let mut inner = self.state.inner();
        inner.record_part_attempts = enable;
        if !enable {
            inner.recorded_parts.clear();
        }
    }

    /// Store a part without a request, and return its ETag. `None` if there is no such upload.
    pub fn put_raw_part(&self, s3_upload_id: &str, number: u32, bytes: Vec<u8>) -> Option<String> {
        let mut inner = self.state.inner();
        let etag = inner.next_etag();
        let upload = inner.uploads.get_mut(s3_upload_id)?;
        upload.parts.insert(number, (bytes, etag.clone()));
        Some(etag)
    }

    /// Retrieve all recorded `UploadPart` ciphertext bodies for `(s3_upload_id, part_number)`.
    pub fn recorded_part_attempts(&self, s3_upload_id: &str, part_number: u32) -> Vec<Vec<u8>> {
        let part = (s3_upload_id.to_string(), part_number);
        let inner = self.state.inner();
        inner.recorded_parts.get(&part).cloned().unwrap_or_default()
    }

    /// Pause the next `UploadPart` request for `delay` after receiving its body (for concurrency/lease tests).
    pub fn delay_next_upload_part(&self, delay: Duration) {
        self.state.inner().next_upload_part_delay = Some(delay);
    }

    /// Signal a change after the store has acted, before the client gets its next answer.
    pub fn before_next_answer(&self, signal: impl FnOnce() + Send + 'static) {
        self.state.inner().before_answer = Some(Box::new(signal));
    }

    /// Hold back the next answer, of any request.
    pub fn delay_next_answer(&self, delay: Duration) {
        self.state.inner().next_answer_delay = Some(delay);
    }

    /// Assemble an in-progress multipart upload directly into `objects` and remove the upload ID,
    /// simulating an ambiguous `CompleteMultipartUpload` whose HTTP response was lost so subsequent
    /// S3 `CompleteMultipartUpload` calls return `NoSuchUpload` while the assembled object exists.
    pub fn finalize_multipart_upload_out_of_band(&self, s3_upload_id: &str) -> Option<String> {
        let mut inner = self.state.inner();
        let MultipartState { key, parts } = inner.uploads.remove(s3_upload_id)?;
        let assembled = parts.into_values().flat_map(|(bytes, _etag)| bytes);
        inner.store_object(&key, assembled.collect());
        Some(key)
    }
}

async fn change_response(State(state): State<MockS3State>, mut response: Response) -> Response {
    let signal = state.inner().before_answer.take();
    if let Some(signal) = signal {
        signal();
    }
    let delay = state.inner().next_answer_delay.take();
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }
    let (omit_etags, drip_bodies) = {
        let inner = state.inner();
        (inner.omit_etags, inner.drip_bodies)
    };
    if omit_etags {
        response.headers_mut().remove(header::ETAG);
    }
    if drip_bodies {
        response.headers_mut().remove(header::CONTENT_LENGTH);
        let bytes = futures_util::stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            Some((Ok::<_, std::io::Error>(Bytes::from_static(b"x")), ()))
        });
        *response.body_mut() = Body::from_stream(bytes);
    }
    response
}

async fn refuse_part_unread(
    State(state): State<MockS3State>,
    request: Request,
    next: middleware::Next,
) -> Response {
    let is_part = request
        .uri()
        .query()
        .is_some_and(|query| query.contains("partNumber="));
    let refused = is_part && state.inner().refuse_parts_unread;
    if refused {
        return xml_error_response(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "later");
    }
    next.run(request).await
}

/// Like S3, it compares the whole ETag, with its quotes.
fn refuse_if_changed(headers: &HeaderMap, object: &StoredObject) -> Option<Response> {
    let wanted = headers.get(header::IF_MATCH)?;
    (wanted.as_bytes() != object.etag.as_bytes()).then(|| {
        xml_error_response(
            StatusCode::PRECONDITION_FAILED,
            "PreconditionFailed",
            "If-Match ETag did not match",
        )
    })
}

fn with_etag(etag: &str, answer: impl IntoResponse) -> Response {
    ([(header::ETAG, etag)], answer).into_response()
}

fn no_such_key() -> Response {
    xml_error_response(
        StatusCode::NOT_FOUND,
        "NoSuchKey",
        "The specified key does not exist.",
    )
}

/// Also for an upload of another key.
fn no_such_upload() -> Response {
    xml_error_response(
        StatusCode::NOT_FOUND,
        "NoSuchUpload",
        "The specified multipart upload does not exist.",
    )
}

fn check_sigv4_and_injected_error(
    state: &MockS3State,
    bucket: &str,
    headers: &HeaderMap,
) -> Option<Response> {
    state.inner().request_count += 1;

    if bucket != state.bucket {
        return Some(xml_error_response(
            StatusCode::NOT_FOUND,
            "NoSuchBucket",
            "Bucket not found",
        ));
    }

    let auth_ok = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.starts_with("AWS4-HMAC-SHA256 "));
    if !auth_ok
        || !headers.contains_key("x-amz-date")
        || !headers.contains_key("x-amz-content-sha256")
    {
        return Some(xml_error_response(
            StatusCode::FORBIDDEN,
            "AccessDenied",
            "Missing required SigV4 headers",
        ));
    }

    let text = |name: &str| Some(headers.get(name)?.to_str().ok()?.to_string());
    let mut inner = state.inner();
    inner
        .seen_session_tokens
        .extend(text("x-amz-security-token"));
    inner
        .seen_sse_headers
        .extend(text("x-amz-server-side-encryption"));
    let err = inner.injected_errors.pop_front()?;
    Some(if err.code.is_empty() {
        (err.status, err.message).into_response()
    } else {
        xml_error_response(err.status, &err.code, &err.message)
    })
}

async fn handle_bucket_op(
    State(state): State<MockS3State>,
    Path(bucket): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(err_resp) = check_sigv4_and_injected_error(&state, &bucket, &headers) {
        return err_resp;
    }

    if method == axum::http::Method::GET && params.get("list-type").map(String::as_str) == Some("2")
    {
        return handle_list_objects_v2(&state, &params);
    }

    if method == axum::http::Method::POST && params.contains_key("delete") {
        return handle_delete_objects(&state, &headers, &body);
    }

    xml_error_response(
        StatusCode::BAD_REQUEST,
        "InvalidRequest",
        "Unsupported bucket operation",
    )
}

async fn handle_object_op(
    State(state): State<MockS3State>,
    Path((bucket, key)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if method == axum::http::Method::PUT
        && let (Some(part_s), Some(upload_id)) = (params.get("partNumber"), params.get("uploadId"))
        && let Ok(part_num) = part_s.parse::<u32>()
    {
        let delay = {
            let mut inner = state.inner();
            if inner.record_part_attempts {
                let part = (upload_id.clone(), part_num);
                let attempts = inner.recorded_parts.entry(part).or_default();
                attempts.push(body.to_vec());
            }
            inner.next_upload_part_delay.take()
        };
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
    }

    if let Some(err_resp) = check_sigv4_and_injected_error(&state, &bucket, &headers) {
        return err_resp;
    }

    match method {
        axum::http::Method::PUT => {
            if let (Some(part_s), Some(upload_id)) =
                (params.get("partNumber"), params.get("uploadId"))
            {
                handle_upload_part(&state, &key, upload_id, part_s, body)
            } else {
                handle_put_object(&state, &key, &headers, body)
            }
        }
        axum::http::Method::GET => handle_get_object(&state, &key, &headers),
        axum::http::Method::HEAD => handle_head_object(&state, &key),
        axum::http::Method::POST => {
            if params.contains_key("uploads") {
                handle_create_multipart(&state, &key)
            } else if let Some(upload_id) = params.get("uploadId") {
                handle_complete_multipart(&state, &key, upload_id, &body)
            } else {
                xml_error_response(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "Unsupported POST object op",
                )
            }
        }
        axum::http::Method::DELETE => {
            if let Some(upload_id) = params.get("uploadId") {
                handle_abort_multipart(&state, &key, upload_id)
            } else {
                handle_delete_object(&state, &key)
            }
        }
        _ => xml_error_response(
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "Method not allowed",
        ),
    }
}

fn handle_put_object(state: &MockS3State, key: &str, headers: &HeaderMap, body: Bytes) -> Response {
    let mut inner = state.inner();
    if inner.reject_conditional_put
        && (headers.contains_key(header::IF_NONE_MATCH) || headers.contains_key(header::IF_MATCH))
    {
        return xml_error_response(
            StatusCode::NOT_IMPLEMENTED,
            "NotImplemented",
            "A header you provided implies functionality that is not implemented",
        );
    }

    if !inner.ignore_if_none_match
        && headers
            .get(header::IF_NONE_MATCH)
            .is_some_and(|value| value == "*")
        && inner.objects.contains_key(key)
    {
        return xml_error_response(
            StatusCode::PRECONDITION_FAILED,
            "PreconditionFailed",
            "At least one of the pre-conditions you specified did not hold",
        );
    }

    if headers.contains_key(header::IF_MATCH) {
        let Some(object) = inner.objects.get(key) else {
            return no_such_key();
        };
        if let Some(refused) = refuse_if_changed(headers, object) {
            return refused;
        }
    }

    let etag = inner.store_object(key, body.to_vec());
    with_etag(&etag, StatusCode::OK)
}

fn handle_get_object(state: &MockS3State, key: &str, headers: &HeaderMap) -> Response {
    let inner = state.inner();
    let Some(object) = inner.objects.get(key) else {
        return no_such_key();
    };
    if let Some(refused) = refuse_if_changed(headers, object) {
        return refused;
    }

    let Some(range) = headers
        .get(header::RANGE)
        .filter(|_| !inner.ignore_range_return_200)
    else {
        return with_etag(&object.etag, object.bytes.clone());
    };
    let total = object.bytes.len() as u64;
    let Some((start, end)) = range
        .to_str()
        .ok()
        .and_then(|range| parse_s3_range(range, total))
    else {
        return xml_error_response(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "InvalidRange",
            "The requested range is not satisfiable",
        );
    };
    let answer = (
        StatusCode::PARTIAL_CONTENT,
        [(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{total}"),
        )],
        object.bytes[start as usize..=end as usize].to_vec(),
    );
    with_etag(&object.etag, answer)
}

fn handle_head_object(state: &MockS3State, key: &str) -> Response {
    let inner = state.inner();
    let Some(object) = inner.objects.get(key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let size = object.bytes.len().to_string();
    with_etag(&object.etag, [(header::CONTENT_LENGTH, size)])
}

fn handle_delete_object(state: &MockS3State, key: &str) -> Response {
    state.inner().objects.remove(key);
    StatusCode::NO_CONTENT.into_response()
}

fn handle_create_multipart(state: &MockS3State, key: &str) -> Response {
    let upload_id = format!("mpu-{}", Uuid::now_v7());
    state.inner().uploads.insert(
        upload_id.clone(),
        MultipartState {
            key: key.to_string(),
            parts: BTreeMap::new(),
        },
    );
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <InitiateMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
        quick_xml::escape::escape(&state.bucket),
        quick_xml::escape::escape(key),
        quick_xml::escape::escape(&upload_id),
    );
    (StatusCode::OK, xml).into_response()
}

fn handle_upload_part(
    state: &MockS3State,
    key: &str,
    upload_id: &str,
    part_s: &str,
    body: Bytes,
) -> Response {
    let Ok(part_num) = part_s.parse::<u32>() else {
        return xml_error_response(
            StatusCode::BAD_REQUEST,
            "InvalidArgument",
            "Invalid partNumber",
        );
    };
    if !(1..=10_000).contains(&part_num) {
        return xml_error_response(
            StatusCode::BAD_REQUEST,
            "InvalidArgument",
            "partNumber out of range 1..=10000",
        );
    }

    let mut inner = state.inner();
    let etag = inner.next_etag();
    let Some(upload) = inner
        .uploads
        .get_mut(upload_id)
        .filter(|upload| upload.key == key)
    else {
        return no_such_upload();
    };
    upload.parts.insert(part_num, (body.to_vec(), etag.clone()));
    with_etag(&etag, StatusCode::OK)
}

fn handle_complete_multipart(
    state: &MockS3State,
    key: &str,
    upload_id: &str,
    body: &Bytes,
) -> Response {
    let Ok(xml_str) = std::str::from_utf8(body) else {
        return xml_error_response(
            StatusCode::BAD_REQUEST,
            "MalformedXML",
            "Invalid UTF-8 in CompleteMultipartUpload XML",
        );
    };
    let Ok(requested_parts) = parse_complete_request_parts(xml_str) else {
        return xml_error_response(
            StatusCode::BAD_REQUEST,
            "MalformedXML",
            "Invalid CompleteMultipartUpload XML",
        );
    };
    if requested_parts.is_empty() {
        return xml_error_response(
            StatusCode::BAD_REQUEST,
            "MalformedXML",
            "CompleteMultipartUpload requires at least one part",
        );
    }

    let mut inner = state.inner();
    if let Some((code, message)) = inner.complete_http200_error.take() {
        return xml_error_response(StatusCode::OK, &code, &message);
    }

    let Some(upload) = inner
        .uploads
        .get(upload_id)
        .filter(|upload| upload.key == key)
    else {
        return no_such_upload();
    };

    // Verify strictly ascending order, ETag match, and strict Cloudflare R2 equal non-final part rule
    let mut prev_part_num = 0u32;
    let mut non_final_size: Option<usize> = None;
    let mut assembled = Vec::new();
    let total_parts = requested_parts.len();

    let checked = requested_parts.iter().enumerate().try_for_each(|(idx, (part_num, req_etag))| {
        if *part_num <= prev_part_num {
            return ControlFlow::Break(xml_error_response(
                StatusCode::BAD_REQUEST,
                "InvalidPartOrder",
                "Parts must be listed in ascending order",
            ));
        }
        prev_part_num = *part_num;

        let Some((part_bytes, stored_etag)) = upload.parts.get(part_num) else {
            return ControlFlow::Break(xml_error_response(
                StatusCode::BAD_REQUEST,
                "InvalidPart",
                "One or more specified parts could not be found",
            ));
        };
        if req_etag != stored_etag {
            return ControlFlow::Break(xml_error_response(
                StatusCode::BAD_REQUEST,
                "InvalidPart",
                "Part ETag mismatch",
            ));
        }

        let is_final = idx + 1 == total_parts;
        if !is_final {
            if part_bytes.len() < state.min_part_bytes {
                return ControlFlow::Break(xml_error_response(
                    StatusCode::BAD_REQUEST,
                    "EntityTooSmall",
                    "Non-final part is smaller than minimum allowed size",
                ));
            }
            if let Some(expected_len) = non_final_size {
                if part_bytes.len() != expected_len {
                    // Strict Cloudflare R2 invariant: all non-final parts must have exact equal size!
                    return ControlFlow::Break(xml_error_response(
                        StatusCode::BAD_REQUEST,
                        "InvalidPart",
                        "R2 requires all non-final multipart parts to have identical byte length",
                    ));
                }
            } else {
                non_final_size = Some(part_bytes.len());
            }
        }
        assembled.extend_from_slice(part_bytes);
        ControlFlow::Continue(())
    });
    if let ControlFlow::Break(response) = checked {
        return response;
    }

    inner.uploads.remove(upload_id);
    let final_etag = inner.store_object(key, assembled);

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <CompleteMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>",
        quick_xml::escape::escape(&state.bucket),
        quick_xml::escape::escape(key),
        quick_xml::escape::escape(&final_etag),
    );
    (StatusCode::OK, xml).into_response()
}

fn handle_abort_multipart(state: &MockS3State, key: &str, upload_id: &str) -> Response {
    let mut inner = state.inner();
    if inner
        .uploads
        .get(upload_id)
        .is_none_or(|upload| upload.key != key)
    {
        return no_such_upload();
    }
    inner.uploads.remove(upload_id);
    StatusCode::NO_CONTENT.into_response()
}

fn handle_list_objects_v2(state: &MockS3State, params: &HashMap<String, String>) -> Response {
    let prefix = params.get("prefix").map(String::as_str).unwrap_or("");
    let max_keys = params
        .get("max-keys")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1000)
        .clamp(1, 1000);
    let start_after = params.get("continuation-token").map(String::as_str);

    let inner = state.inner();
    let matching: Vec<(&String, &StoredObject)> = inner
        .objects
        .iter()
        .filter(|(k, _)| k.starts_with(prefix))
        .filter(|(k, _)| start_after.is_none_or(|tok| k.as_str() > tok))
        .collect();

    let is_truncated = matching.len() > max_keys;
    let page = &matching[..matching.len().min(max_keys)];
    let next_token = if is_truncated {
        page.last().map(|(k, _)| (*k).clone())
    } else {
        None
    };

    let contents = page
        .iter()
        .map(|(k, obj)| {
            let lm = Timestamp::try_from(obj.last_modified).unwrap_or(Timestamp::UNIX_EPOCH);
            MockListContentsXml {
                key: k.as_str(),
                last_modified: lm.to_string(),
                etag: obj.etag.as_str(),
                size: obj.bytes.len(),
            }
        })
        .collect();
    let payload = MockListBucketResultXml {
        name: &state.bucket,
        prefix,
        is_truncated,
        next_continuation_token: next_token.as_deref(),
        contents,
    };
    let xml = quick_xml::se::to_string(&payload).unwrap_or_default();
    (StatusCode::OK, xml).into_response()
}

fn handle_delete_objects(state: &MockS3State, headers: &HeaderMap, body: &Bytes) -> Response {
    // Strictly enforce Content-MD5
    let Some(provided_md5) = headers.get("content-md5").and_then(|v| v.to_str().ok()) else {
        return xml_error_response(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "Missing required Content-MD5 header",
        );
    };
    let expected_md5 = BASE64_STANDARD.encode(Md5::digest(body));
    if provided_md5.trim() != expected_md5 {
        return xml_error_response(
            StatusCode::BAD_REQUEST,
            "BadDigest",
            "The Content-MD5 you specified did not match what we received.",
        );
    }

    let Ok(xml_str) = std::str::from_utf8(body) else {
        return xml_error_response(
            StatusCode::BAD_REQUEST,
            "MalformedXML",
            "Invalid UTF-8 in Delete XML",
        );
    };
    let Ok(keys) = parse_delete_request_keys(xml_str) else {
        return xml_error_response(
            StatusCode::BAD_REQUEST,
            "MalformedXML",
            "Malformed Delete XML",
        );
    };

    let mut inner = state.inner();
    let mut deleted = Vec::new();
    let mut errors = Vec::new();
    keys.into_iter().for_each(|key| {
        if inner.delete_error_keys.contains(&key) {
            errors.push(MockDeleteErrorXml {
                key,
                code: "AccessDenied",
                message: "Simulated partial delete error",
            });
        } else {
            inner.objects.remove(&key);
            if inner.omit_delete_result.as_ref() == Some(&key) {
                inner.omit_delete_result = None;
            } else {
                deleted.push(MockDeletedKeyXml { key });
            }
        }
    });
    let payload = MockDeleteResultXml { deleted, errors };
    let xml = quick_xml::se::to_string(&payload).unwrap_or_default();
    (StatusCode::OK, xml).into_response()
}

#[derive(Serialize)]
#[serde(rename = "ListBucketResult")]
struct MockListBucketResultXml<'a> {
    #[serde(rename = "Name")]
    name: &'a str,
    #[serde(rename = "Prefix")]
    prefix: &'a str,
    #[serde(rename = "IsTruncated")]
    is_truncated: bool,
    #[serde(
        rename = "NextContinuationToken",
        skip_serializing_if = "Option::is_none"
    )]
    next_continuation_token: Option<&'a str>,
    #[serde(rename = "Contents")]
    contents: Vec<MockListContentsXml<'a>>,
}

#[derive(Serialize)]
struct MockListContentsXml<'a> {
    #[serde(rename = "Key")]
    key: &'a str,
    #[serde(rename = "LastModified")]
    last_modified: String,
    #[serde(rename = "ETag")]
    etag: &'a str,
    #[serde(rename = "Size")]
    size: usize,
}

#[derive(Serialize)]
#[serde(rename = "DeleteResult")]
struct MockDeleteResultXml {
    #[serde(rename = "Deleted")]
    deleted: Vec<MockDeletedKeyXml>,
    #[serde(rename = "Error")]
    errors: Vec<MockDeleteErrorXml>,
}

#[derive(Serialize)]
struct MockDeletedKeyXml {
    #[serde(rename = "Key")]
    key: String,
}

#[derive(Serialize)]
struct MockDeleteErrorXml {
    #[serde(rename = "Key")]
    key: String,
    #[serde(rename = "Code")]
    code: &'static str,
    #[serde(rename = "Message")]
    message: &'static str,
}

fn xml_error_response(status: StatusCode, code: &str, message: &str) -> Response {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <Error><Code>{}</Code><Message>{}</Message></Error>",
        quick_xml::escape::escape(code),
        quick_xml::escape::escape(message),
    );
    (status, xml).into_response()
}

fn parse_s3_range(raw: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let parsed = http_range_header::parse_range_header(raw.trim()).ok()?;
    if parsed.len() != 1 {
        return None;
    }
    let valid = parsed.validate(total).ok()?;
    let [range] = valid.as_slice() else {
        return None;
    };
    Some((*range.start(), *range.end()))
}

#[derive(Deserialize)]
struct MockCompleteMultipartRequestXml {
    #[serde(rename = "Part", default)]
    parts: Vec<MockCompletePartXml>,
}

#[derive(Deserialize)]
struct MockCompletePartXml {
    #[serde(rename = "PartNumber")]
    part_number: u32,
    #[serde(rename = "ETag", default)]
    etag: String,
}

#[derive(Deserialize)]
struct MockDeleteRequestXml {
    #[serde(rename = "Object", default)]
    objects: Vec<MockDeleteObjectXml>,
}

#[derive(Deserialize)]
struct MockDeleteObjectXml {
    #[serde(rename = "Key")]
    key: String,
}

fn parse_complete_request_parts(xml: &str) -> Result<Vec<(u32, String)>> {
    let parsed: MockCompleteMultipartRequestXml =
        quick_xml::de::from_str(xml).context("XML error")?;
    Ok(parsed
        .parts
        .into_iter()
        .map(|p| (p.part_number, p.etag))
        .collect())
}

fn parse_delete_request_keys(xml: &str) -> Result<Vec<String>> {
    let parsed: MockDeleteRequestXml = quick_xml::de::from_str(xml).context("XML error")?;
    Ok(parsed.objects.into_iter().map(|o| o.key).collect())
}
