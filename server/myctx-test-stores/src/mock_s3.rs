use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use jiff::Timestamp;
use md5::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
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
    seen_session_tokens: Vec<String>,
    seen_sse_headers: Vec<String>,
    record_part_attempts: bool,
    recorded_parts: HashMap<(String, u32), Vec<Vec<u8>>>,
    next_upload_part_delay: Option<Duration>,
    next_answer_delay: Option<Duration>,
}

impl MockS3Inner {
    fn next_etag(&mut self, data: &[u8]) -> String {
        self.version_counter += 1;
        let digest = Sha256::digest(data);
        let hex = hex::encode(&digest[..12]);
        format!("\"{hex}-v{}\"", self.version_counter)
    }
}

#[derive(Clone)]
struct MockS3State {
    bucket: String,
    min_part_bytes: usize,
    inner: Arc<Mutex<MockS3Inner>>,
    request_count: Arc<AtomicUsize>,
    ignore_range_return_200: Arc<AtomicBool>,
    reject_conditional_put: Arc<AtomicBool>,
    ignore_if_none_match: Arc<AtomicBool>,
    omit_etags: Arc<AtomicBool>,
    drip_bodies: Arc<AtomicBool>,
    refuse_parts_unread: Arc<AtomicBool>,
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
            inner: Arc::new(Mutex::new(MockS3Inner::default())),
            request_count: Arc::new(AtomicUsize::new(0)),
            ignore_range_return_200: Arc::new(AtomicBool::new(false)),
            reject_conditional_put: Arc::new(AtomicBool::new(false)),
            ignore_if_none_match: Arc::new(AtomicBool::new(false)),
            omit_etags: Arc::new(AtomicBool::new(false)),
            drip_bodies: Arc::new(AtomicBool::new(false)),
            refuse_parts_unread: Arc::new(AtomicBool::new(false)),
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
        self.state.request_count.load(Ordering::SeqCst)
    }

    pub fn reset_request_count(&self) {
        self.state.request_count.store(0, Ordering::SeqCst);
    }

    /// Queue a transient or fatal S3 XML error to be returned on the next request. Without a `code` the
    /// answer has no XML, like one of a proxy.
    pub fn inject_next_error(&self, status: StatusCode, code: &str, message: &str) {
        if let Ok(mut guard) = self.state.inner.lock() {
            guard.injected_errors.push_back(InjectedError {
                status,
                code: code.to_string(),
                message: message.to_string(),
            });
        }
    }

    /// Force the next `CompleteMultipartUpload` to return HTTP `200 OK` with an `<Error>` XML body.
    pub fn inject_complete_http200_error(&self, code: &str, message: &str) {
        if let Ok(mut guard) = self.state.inner.lock() {
            guard.complete_http200_error = Some((code.to_string(), message.to_string()));
        }
    }

    /// Force `GetObject` to ignore `Range` headers and return `200 OK` (tests client protocol guard).
    pub fn set_ignore_range_return_200(&self, enable: bool) {
        self.state
            .ignore_range_return_200
            .store(enable, Ordering::SeqCst);
    }

    /// Configure keys that `DeleteObjects` should report as `<Error>` partial failures.
    pub fn set_delete_error_keys(&self, keys: impl IntoIterator<Item = String>) {
        if let Ok(mut guard) = self.state.inner.lock() {
            guard.delete_error_keys = keys.into_iter().collect();
        }
    }

    /// Read raw stored object bytes directly (bypassing HTTP/request counter).
    pub fn get_raw_object(&self, key: &str) -> Option<Vec<u8>> {
        self.state
            .inner
            .lock()
            .ok()
            .and_then(|g| g.objects.get(key).map(|o| o.bytes.clone()))
    }

    /// Write raw object bytes directly (assigning a fresh ETag).
    pub fn put_raw_object(&self, key: &str, bytes: Vec<u8>) -> Option<String> {
        let mut guard = self.state.inner.lock().ok()?;
        let etag = guard.next_etag(&bytes);
        guard.objects.insert(
            key.to_string(),
            StoredObject {
                bytes,
                etag: etag.clone(),
                last_modified: SystemTime::now(),
            },
        );
        Some(etag)
    }

    /// Mutate an existing object's bytes in place; optionally keep or bump its ETag.
    pub fn mutate_object_bytes(
        &self,
        key: &str,
        bump_etag: bool,
        mutator: impl FnOnce(&mut Vec<u8>),
    ) -> bool {
        let Ok(mut guard) = self.state.inner.lock() else {
            return false;
        };
        let Some(mut obj) = guard.objects.remove(key) else {
            return false;
        };
        mutator(&mut obj.bytes);
        if bump_etag {
            obj.etag = guard.next_etag(&obj.bytes);
        }
        guard.objects.insert(key.to_string(), obj);
        true
    }

    /// Override `last_modified` on a stored object (for testing GC grace period).
    pub fn set_object_last_modified(&self, key: &str, time: SystemTime) -> bool {
        let Ok(mut guard) = self.state.inner.lock() else {
            return false;
        };
        let Some(obj) = guard.objects.get_mut(key) else {
            return false;
        };
        obj.last_modified = time;
        true
    }

    pub fn list_keys(&self) -> Vec<String> {
        self.state
            .inner
            .lock()
            .map(|g| g.objects.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Simulate an S3 provider (such as Backblaze B2) that rejects conditional `PutObject`
    /// headers (`If-None-Match` / `If-Match`) with `501 NotImplemented`, while still supporting
    /// `GetObject` `Range` + `If-Match`.
    pub fn set_reject_conditional_put(&self, reject: bool) {
        self.state
            .reject_conditional_put
            .store(reject, Ordering::Relaxed);
    }

    /// Store an object as if its request had no `If-None-Match`.
    pub fn set_ignore_if_none_match(&self, ignore: bool) {
        self.state
            .ignore_if_none_match
            .store(ignore, Ordering::SeqCst);
    }

    /// Leave out the `ETag` header of every answer.
    pub fn set_omit_etags(&self, omit: bool) {
        self.state.omit_etags.store(omit, Ordering::SeqCst);
    }

    /// Replace the body of every answer, also of an error, with one that never ends and sends a byte every 30 ms.
    pub fn set_drip_bodies(&self, drip: bool) {
        self.state.drip_bodies.store(drip, Ordering::SeqCst);
    }

    /// Refuse each `UploadPart` without reading its body.
    pub fn set_refuse_parts_unread(&self, refuse: bool) {
        self.state
            .refuse_parts_unread
            .store(refuse, Ordering::SeqCst);
    }

    pub fn active_multipart_uploads(&self) -> usize {
        self.state
            .inner
            .lock()
            .map(|g| g.uploads.len())
            .unwrap_or(0)
    }

    pub fn seen_session_tokens(&self) -> Vec<String> {
        self.state
            .inner
            .lock()
            .map(|g| g.seen_session_tokens.clone())
            .unwrap_or_default()
    }

    pub fn seen_sse_headers(&self) -> Vec<String> {
        self.state
            .inner
            .lock()
            .map(|g| g.seen_sse_headers.clone())
            .unwrap_or_default()
    }

    /// Enable or disable recording raw ciphertext bodies received on every `UploadPart` attempt
    /// (including attempts rejected by `inject_next_error`), for nonce-uniqueness and splicing tests.
    pub fn set_record_part_attempts(&self, enable: bool) {
        if let Ok(mut guard) = self.state.inner.lock() {
            guard.record_part_attempts = enable;
            if !enable {
                guard.recorded_parts.clear();
            }
        }
    }

    /// Store a part without a request, and return its ETag. `None` if there is no such upload.
    pub fn put_raw_part(&self, s3_upload_id: &str, number: u32, bytes: Vec<u8>) -> Option<String> {
        let mut guard = self.state.inner.lock().ok()?;
        let etag = guard.next_etag(&bytes);
        let upload = guard.uploads.get_mut(s3_upload_id)?;
        upload.parts.insert(number, (bytes, etag.clone()));
        Some(etag)
    }

    /// Retrieve all recorded `UploadPart` ciphertext bodies for `(s3_upload_id, part_number)`.
    pub fn recorded_part_attempts(&self, s3_upload_id: &str, part_number: u32) -> Vec<Vec<u8>> {
        self.state
            .inner
            .lock()
            .ok()
            .and_then(|g| {
                g.recorded_parts
                    .get(&(s3_upload_id.to_string(), part_number))
                    .cloned()
            })
            .unwrap_or_default()
    }

    /// Pause the next `UploadPart` request for `delay` after receiving its body (for concurrency/lease tests).
    pub fn delay_next_upload_part(&self, delay: Duration) {
        if let Ok(mut guard) = self.state.inner.lock() {
            guard.next_upload_part_delay = Some(delay);
        }
    }

    /// Hold back the next answer, of any request.
    pub fn delay_next_answer(&self, delay: Duration) {
        if let Ok(mut guard) = self.state.inner.lock() {
            guard.next_answer_delay = Some(delay);
        }
    }

    /// Assemble an in-progress multipart upload directly into `objects` and remove the upload ID,
    /// simulating an ambiguous `CompleteMultipartUpload` whose HTTP response was lost so subsequent
    /// S3 `CompleteMultipartUpload` calls return `NoSuchUpload` while the assembled object exists.
    pub fn finalize_multipart_upload_out_of_band(&self, s3_upload_id: &str) -> Option<String> {
        let mut guard = self.state.inner.lock().ok()?;
        let upload = guard.uploads.remove(s3_upload_id)?;
        let mut assembled = Vec::new();
        upload
            .parts
            .into_iter()
            .for_each(|(_part_num, (bytes, _etag))| {
                assembled.extend_from_slice(&bytes);
            });
        let etag = guard.next_etag(&assembled);
        let key = upload.key;
        guard.objects.insert(
            key.clone(),
            StoredObject {
                bytes: assembled,
                etag,
                last_modified: SystemTime::now(),
            },
        );
        Some(key)
    }
}

async fn change_response(State(state): State<MockS3State>, mut response: Response) -> Response {
    let delay = state
        .inner
        .lock()
        .ok()
        .and_then(|mut guard| guard.next_answer_delay.take());
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }
    if state.omit_etags.load(Ordering::SeqCst) {
        response.headers_mut().remove(header::ETAG);
    }
    if state.drip_bodies.load(Ordering::SeqCst) {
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
    if is_part && state.refuse_parts_unread.load(Ordering::SeqCst) {
        return xml_error_response(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "later");
    }
    next.run(request).await
}

/// `raw` with one pair of quotes around it. `None` for one that is weak, empty or has quotes or control characters inside.
fn strong_etag(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let inner = raw
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(raw);
    let usable = !raw.starts_with("W/")
        && !inner.is_empty()
        && !inner.contains(|c: char| c == '"' || c.is_ascii_control());
    usable.then(|| format!("\"{inner}\""))
}

fn check_sigv4_and_injected_error(
    state: &MockS3State,
    bucket: &str,
    headers: &HeaderMap,
) -> Option<Response> {
    state.request_count.fetch_add(1, Ordering::SeqCst);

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

    if let Ok(mut guard) = state.inner.lock() {
        if let Some(tok) = headers
            .get("x-amz-security-token")
            .and_then(|v| v.to_str().ok())
        {
            guard.seen_session_tokens.push(tok.to_string());
        }
        if let Some(sse) = headers
            .get("x-amz-server-side-encryption")
            .and_then(|v| v.to_str().ok())
        {
            guard.seen_sse_headers.push(sse.to_string());
        }
        if let Some(err) = guard.injected_errors.pop_front() {
            if err.code.is_empty() {
                return Some((err.status, err.message).into_response());
            }
            return Some(xml_error_response(err.status, &err.code, &err.message));
        }
    }

    None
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
        let delay = if let Ok(mut guard) = state.inner.lock() {
            if guard.record_part_attempts {
                guard
                    .recorded_parts
                    .entry((upload_id.clone(), part_num))
                    .or_default()
                    .push(body.to_vec());
            }
            guard.next_upload_part_delay.take()
        } else {
            None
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
    if state.reject_conditional_put.load(Ordering::Relaxed)
        && (headers.contains_key(header::IF_NONE_MATCH) || headers.contains_key(header::IF_MATCH))
    {
        return xml_error_response(
            StatusCode::NOT_IMPLEMENTED,
            "NotImplemented",
            "A header you provided implies functionality that is not implemented",
        );
    }

    let Ok(mut guard) = state.inner.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    if !state.ignore_if_none_match.load(Ordering::SeqCst)
        && let Some(inm) = headers
            .get(header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
        && inm.trim() == "*"
        && guard.objects.contains_key(key)
    {
        return xml_error_response(
            StatusCode::PRECONDITION_FAILED,
            "PreconditionFailed",
            "At least one of the pre-conditions you specified did not hold",
        );
    }

    if let Some(im) = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()) {
        let Some(expected) = strong_etag(im) else {
            return xml_error_response(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                "Invalid If-Match ETag",
            );
        };
        let Some(obj) = guard.objects.get(key) else {
            return xml_error_response(
                StatusCode::NOT_FOUND,
                "NoSuchKey",
                "The specified key does not exist.",
            );
        };
        if obj.etag != expected {
            return xml_error_response(
                StatusCode::PRECONDITION_FAILED,
                "PreconditionFailed",
                "If-Match ETag did not match",
            );
        }
    }

    let bytes = body.to_vec();
    let etag = guard.next_etag(&bytes);
    guard.objects.insert(
        key.to_string(),
        StoredObject {
            bytes,
            etag: etag.clone(),
            last_modified: SystemTime::now(),
        },
    );

    let mut resp = StatusCode::OK.into_response();
    if let Ok(hv) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    resp
}

fn handle_get_object(state: &MockS3State, key: &str, headers: &HeaderMap) -> Response {
    let Ok(guard) = state.inner.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Some(obj) = guard.objects.get(key).cloned() else {
        return xml_error_response(
            StatusCode::NOT_FOUND,
            "NoSuchKey",
            "The specified key does not exist.",
        );
    };
    drop(guard);

    if let Some(im) = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()) {
        let Some(expected) = strong_etag(im) else {
            return xml_error_response(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                "Invalid If-Match ETag",
            );
        };
        if obj.etag != expected {
            return xml_error_response(
                StatusCode::PRECONDITION_FAILED,
                "PreconditionFailed",
                "If-Match ETag did not match",
            );
        }
    }

    let total = obj.bytes.len() as u64;
    if let Some(range_hv) = headers.get(header::RANGE)
        && !state.ignore_range_return_200.load(Ordering::SeqCst)
    {
        let Ok(range_str) = range_hv.to_str() else {
            return xml_error_response(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "InvalidRange",
                "Invalid Range header",
            );
        };
        let Some((start, end)) = parse_s3_range(range_str, total) else {
            return xml_error_response(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "InvalidRange",
                "The requested range is not satisfiable",
            );
        };
        let slice = obj.bytes[start as usize..=end as usize].to_vec();
        let slice_len = slice.len();
        let mut resp = (StatusCode::PARTIAL_CONTENT, Bytes::from(slice)).into_response();
        if let Ok(hv) = HeaderValue::from_str(&obj.etag) {
            resp.headers_mut().insert(header::ETAG, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")) {
            resp.headers_mut().insert(header::CONTENT_RANGE, hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&slice_len.to_string()) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, hv);
        }
        let lm = httpdate::fmt_http_date(obj.last_modified);
        if let Ok(hv) = HeaderValue::from_str(&lm) {
            resp.headers_mut().insert(header::LAST_MODIFIED, hv);
        }
        return resp;
    }

    let mut resp = (StatusCode::OK, Bytes::from(obj.bytes)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&obj.etag) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&total.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, hv);
    }
    let lm = httpdate::fmt_http_date(obj.last_modified);
    if let Ok(hv) = HeaderValue::from_str(&lm) {
        resp.headers_mut().insert(header::LAST_MODIFIED, hv);
    }
    resp
}

fn handle_head_object(state: &MockS3State, key: &str) -> Response {
    let Ok(guard) = state.inner.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Some(obj) = guard.objects.get(key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut resp = StatusCode::OK.into_response();
    if let Ok(hv) = HeaderValue::from_str(&obj.bytes.len().to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&obj.etag) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    let lm = httpdate::fmt_http_date(obj.last_modified);
    if let Ok(hv) = HeaderValue::from_str(&lm) {
        resp.headers_mut().insert(header::LAST_MODIFIED, hv);
    }
    resp
}

fn handle_delete_object(state: &MockS3State, key: &str) -> Response {
    if let Ok(mut guard) = state.inner.lock() {
        guard.objects.remove(key);
    }
    StatusCode::NO_CONTENT.into_response()
}

fn handle_create_multipart(state: &MockS3State, key: &str) -> Response {
    let Ok(mut guard) = state.inner.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let upload_id = format!("mpu-{}", Uuid::now_v7());
    guard.uploads.insert(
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

    let Ok(mut guard) = state.inner.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let data = body.to_vec();
    let etag = guard.next_etag(&data);
    let Some(upload) = guard.uploads.get_mut(upload_id) else {
        return xml_error_response(
            StatusCode::NOT_FOUND,
            "NoSuchUpload",
            "The specified multipart upload does not exist.",
        );
    };
    if upload.key != key {
        return xml_error_response(StatusCode::NOT_FOUND, "NoSuchUpload", "Upload key mismatch");
    }
    upload.parts.insert(part_num, (data, etag.clone()));

    let mut resp = StatusCode::OK.into_response();
    if let Ok(hv) = HeaderValue::from_str(&etag) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    resp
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

    let Ok(mut guard) = state.inner.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if let Some((code, msg)) = guard.complete_http200_error.take() {
        let err_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <Error><Code>{}</Code><Message>{}</Message></Error>",
            quick_xml::escape::escape(&code),
            quick_xml::escape::escape(&msg),
        );
        return (StatusCode::OK, err_xml).into_response();
    }

    let Some(upload) = guard.uploads.get(upload_id) else {
        return xml_error_response(
            StatusCode::NOT_FOUND,
            "NoSuchUpload",
            "The specified multipart upload does not exist.",
        );
    };
    if upload.key != key {
        return xml_error_response(StatusCode::NOT_FOUND, "NoSuchUpload", "Upload key mismatch");
    }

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
        let norm_req = strong_etag(req_etag).unwrap_or_default();
        if norm_req != *stored_etag {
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

    guard.uploads.remove(upload_id);
    let final_etag = guard.next_etag(&assembled);
    guard.objects.insert(
        key.to_string(),
        StoredObject {
            bytes: assembled,
            etag: final_etag.clone(),
            last_modified: SystemTime::now(),
        },
    );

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
    let Ok(mut guard) = state.inner.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let removed = match guard.uploads.get(upload_id) {
        Some(u) if u.key == key => guard.uploads.remove(upload_id).is_some(),
        _ => false,
    };
    if removed {
        StatusCode::NO_CONTENT.into_response()
    } else {
        xml_error_response(
            StatusCode::NOT_FOUND,
            "NoSuchUpload",
            "The specified multipart upload does not exist.",
        )
    }
}

fn handle_list_objects_v2(state: &MockS3State, params: &HashMap<String, String>) -> Response {
    let prefix = params.get("prefix").map(String::as_str).unwrap_or("");
    let max_keys = params
        .get("max-keys")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1000)
        .clamp(1, 1000);
    let start_after = params.get("continuation-token").map(String::as_str);

    let Ok(guard) = state.inner.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let matching: Vec<(&String, &StoredObject)> = guard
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

    let Ok(mut guard) = state.inner.lock() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let mut deleted = Vec::new();
    let mut errors = Vec::new();
    keys.into_iter().for_each(|key| {
        if guard.delete_error_keys.contains(&key) {
            errors.push(MockDeleteErrorXml {
                key,
                code: "AccessDenied",
                message: "Simulated partial delete error",
            });
        } else {
            guard.objects.remove(&key);
            deleted.push(MockDeletedKeyXml { key });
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn malformed_etags_are_refused() -> Result<()> {
        let mock = MockS3Server::start("etags").await?;
        mock.put_raw_object("key", b"old".to_vec());
        [
            ("\"other\"", StatusCode::PRECONDITION_FAILED),
            ("", StatusCode::BAD_REQUEST),
            ("\"\"", StatusCode::BAD_REQUEST),
            ("W/\"other\"", StatusCode::BAD_REQUEST),
            ("\"\"other\"\"", StatusCode::BAD_REQUEST),
            ("\"other", StatusCode::BAD_REQUEST),
            ("\"oth\ter\"", StatusCode::BAD_REQUEST),
        ]
        .into_iter()
        .for_each(|(etag, status)| {
            let headers =
                HeaderMap::from_iter([(header::IF_MATCH, HeaderValue::from_static(etag))]);
            let get = handle_get_object(&mock.state, "key", &headers);
            let put = handle_put_object(&mock.state, "key", &headers, Bytes::from_static(b"new"));
            assert_eq!((get.status(), put.status()), (status, status), "{etag:?}");
        });
        assert_eq!(mock.get_raw_object("key").as_deref(), Some(&b"old"[..]));
        Ok(())
    }
}
