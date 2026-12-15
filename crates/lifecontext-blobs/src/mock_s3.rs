use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use md5::{Digest as _, Md5};
use quick_xml::Reader;
use quick_xml::Writer;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use sha2::Sha256;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::blob_store::encode_hex_lower;
use crate::s3::normalize_etag;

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
}

impl MockS3Inner {
    fn next_etag(&mut self, data: &[u8]) -> String {
        self.version_counter += 1;
        let digest = Sha256::digest(data);
        let hex = encode_hex_lower(&digest[..12]);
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
}

/// Reusable in-process Mock S3 HTTP server enforcing strict Cloudflare R2 rules.
///
/// Exported for both `lifecontext-files` unit tests and `lifecontext-mcp` E2E tests.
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
        };

        let app = Router::new()
            .route("/{bucket}", get(handle_bucket_op).post(handle_bucket_op))
            .route("/{bucket}/", get(handle_bucket_op).post(handle_bucket_op))
            .route("/{bucket}/{*key}", any(handle_object_op))
            .layer(DefaultBodyLimit::max(64 * 1024 * 1024))
            .with_state(state.clone());

        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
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

    /// Queue a transient or fatal S3 XML error to be returned on the next request.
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

    /// Assemble an in-progress multipart upload directly into `objects` and remove the upload ID,
    /// simulating an ambiguous `CompleteMultipartUpload` whose HTTP response was lost so subsequent
    /// S3 `CompleteMultipartUpload` calls return `NoSuchUpload` while the assembled object exists.
    pub fn finalize_multipart_upload_out_of_band(&self, s3_upload_id: &str) -> Option<String> {
        let mut guard = self.state.inner.lock().ok()?;
        let upload = guard.uploads.remove(s3_upload_id)?;
        let mut assembled = Vec::new();
        for (_part_num, (bytes, _etag)) in upload.parts {
            assembled.extend_from_slice(&bytes);
        }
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

    if let Some(inm) = headers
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
        let Ok(expected) = normalize_etag(im) else {
            return xml_error_response(
                StatusCode::BAD_REQUEST,
                "InvalidArgument",
                "Invalid If-Match ETag",
            );
        };
        let matches = guard
            .objects
            .get(key)
            .is_some_and(|obj| obj.etag == expected);
        if !matches {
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
        let Ok(expected) = normalize_etag(im) else {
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
        let lm: DateTime<Utc> = obj.last_modified.into();
        if let Ok(hv) = HeaderValue::from_str(&lm.to_rfc2822()) {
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
    let lm: DateTime<Utc> = obj.last_modified.into();
    if let Ok(hv) = HeaderValue::from_str(&lm.to_rfc2822()) {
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
    let lm: DateTime<Utc> = obj.last_modified.into();
    if let Ok(hv) = HeaderValue::from_str(&lm.to_rfc2822()) {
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

    for (idx, (part_num, req_etag)) in requested_parts.iter().enumerate() {
        if *part_num <= prev_part_num {
            return xml_error_response(
                StatusCode::BAD_REQUEST,
                "InvalidPartOrder",
                "Parts must be listed in ascending order",
            );
        }
        prev_part_num = *part_num;

        let Some((part_bytes, stored_etag)) = upload.parts.get(part_num) else {
            return xml_error_response(
                StatusCode::BAD_REQUEST,
                "InvalidPart",
                "One or more specified parts could not be found",
            );
        };
        let norm_req = normalize_etag(req_etag).unwrap_or_default();
        if norm_req != *stored_etag {
            return xml_error_response(
                StatusCode::BAD_REQUEST,
                "InvalidPart",
                "Part ETag mismatch",
            );
        }

        let is_final = idx + 1 == total_parts;
        if !is_final {
            if part_bytes.len() < state.min_part_bytes {
                return xml_error_response(
                    StatusCode::BAD_REQUEST,
                    "EntityTooSmall",
                    "Non-final part is smaller than minimum allowed size",
                );
            }
            if let Some(expected_len) = non_final_size {
                if part_bytes.len() != expected_len {
                    // Strict Cloudflare R2 invariant: all non-final parts must have exact equal size!
                    return xml_error_response(
                        StatusCode::BAD_REQUEST,
                        "InvalidPart",
                        "R2 requires all non-final multipart parts to have identical byte length",
                    );
                }
            } else {
                non_final_size = Some(part_bytes.len());
            }
        }
        assembled.extend_from_slice(part_bytes);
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

    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let _ = writer.write_event(Event::Start(BytesStart::new("ListBucketResult")));
    write_xml_tag(&mut writer, "Name", &state.bucket);
    write_xml_tag(&mut writer, "Prefix", prefix);
    write_xml_tag(
        &mut writer,
        "IsTruncated",
        if is_truncated { "true" } else { "false" },
    );
    if let Some(ref tok) = next_token {
        write_xml_tag(&mut writer, "NextContinuationToken", tok);
    }
    for (k, obj) in page {
        let _ = writer.write_event(Event::Start(BytesStart::new("Contents")));
        write_xml_tag(&mut writer, "Key", k);
        let lm: DateTime<Utc> = obj.last_modified.into();
        write_xml_tag(&mut writer, "LastModified", &lm.to_rfc3339());
        write_xml_tag(&mut writer, "ETag", &obj.etag);
        write_xml_tag(&mut writer, "Size", &obj.bytes.len().to_string());
        let _ = writer.write_event(Event::End(BytesEnd::new("Contents")));
    }
    let _ = writer.write_event(Event::End(BytesEnd::new("ListBucketResult")));

    let xml = String::from_utf8(writer.into_inner().into_inner()).unwrap_or_default();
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

    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let _ = writer.write_event(Event::Start(BytesStart::new("DeleteResult")));
    for key in keys {
        if guard.delete_error_keys.contains(&key) {
            let _ = writer.write_event(Event::Start(BytesStart::new("Error")));
            write_xml_tag(&mut writer, "Key", &key);
            write_xml_tag(&mut writer, "Code", "AccessDenied");
            write_xml_tag(&mut writer, "Message", "Simulated partial delete error");
            let _ = writer.write_event(Event::End(BytesEnd::new("Error")));
        } else {
            guard.objects.remove(&key);
            let _ = writer.write_event(Event::Start(BytesStart::new("Deleted")));
            write_xml_tag(&mut writer, "Key", &key);
            let _ = writer.write_event(Event::End(BytesEnd::new("Deleted")));
        }
    }
    let _ = writer.write_event(Event::End(BytesEnd::new("DeleteResult")));

    let xml = String::from_utf8(writer.into_inner().into_inner()).unwrap_or_default();
    (StatusCode::OK, xml).into_response()
}

fn write_xml_tag(writer: &mut Writer<Cursor<Vec<u8>>>, tag: &str, text: &str) {
    let _ = writer.write_event(Event::Start(BytesStart::new(tag)));
    let _ = writer.write_event(Event::Text(BytesText::new(text)));
    let _ = writer.write_event(Event::End(BytesEnd::new(tag)));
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
    let rest = raw.trim().strip_prefix("bytes=")?.trim();
    if rest.contains(',') || total == 0 {
        return None;
    }
    let (start_s, end_s) = rest.split_once('-')?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        let suffix = end_s.parse::<u64>().ok()?;
        if suffix == 0 {
            return None;
        }
        return Some((total.saturating_sub(suffix), total - 1));
    }
    let start = start_s.parse::<u64>().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        let e = end_s.parse::<u64>().ok()?;
        if e < start {
            return None;
        }
        e.min(total - 1)
    };
    Some((start, end))
}

fn parse_complete_request_parts(xml: &str) -> Result<Vec<(u32, String)>> {
    let mut reader = Reader::from_str(xml);
    let mut parts = Vec::new();
    let mut in_part = false;
    let mut current_tag = String::new();
    let mut buf = String::new();
    let mut cur_num: Option<u32> = None;
    let mut cur_etag = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.local_name().as_ref().to_string();
                if name == "Part" {
                    in_part = true;
                    cur_num = None;
                    cur_etag.clear();
                } else if in_part {
                    current_tag = name;
                    buf.clear();
                }
            }
            Ok(Event::End(ref e)) => {
                let name = e.local_name().as_ref().to_string();
                if name == "Part" {
                    in_part = false;
                    let num = cur_num.context("missing PartNumber")?;
                    parts.push((num, std::mem::take(&mut cur_etag)));
                } else if in_part {
                    if name == "PartNumber" {
                        cur_num = Some(buf.trim().parse::<u32>()?);
                    } else if name == "ETag" {
                        cur_etag = std::mem::take(&mut buf);
                    }
                    buf.clear();
                    current_tag.clear();
                }
            }
            Ok(Event::Text(e)) if in_part && !current_tag.is_empty() => {
                buf.push_str(e.as_ref());
            }
            Ok(Event::GeneralRef(e)) if in_part && !current_tag.is_empty() => {
                let wrapped = format!("&{};", e.as_ref());
                buf.push_str(&quick_xml::escape::unescape(&wrapped)?);
            }
            Ok(Event::Eof) => break,
            Err(e) => anyhow::bail!("XML error: {e}"),
            _ => {}
        }
    }
    Ok(parts)
}

fn parse_delete_request_keys(xml: &str) -> Result<Vec<String>> {
    let mut reader = Reader::from_str(xml);
    let mut keys = Vec::new();
    let mut in_key = false;
    let mut buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                if e.local_name().as_ref() == "Key" {
                    in_key = true;
                    buf.clear();
                }
            }
            Ok(Event::End(ref e)) => {
                if e.local_name().as_ref() == "Key" {
                    in_key = false;
                    keys.push(std::mem::take(&mut buf));
                }
            }
            Ok(Event::Text(e)) if in_key => {
                buf.push_str(e.as_ref());
            }
            Ok(Event::GeneralRef(e)) if in_key => {
                let wrapped = format!("&{};", e.as_ref());
                buf.push_str(&quick_xml::escape::unescape(&wrapped)?);
            }
            Ok(Event::Eof) => break,
            Err(e) => anyhow::bail!("XML error: {e}"),
            _ => {}
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use lifecontext_core::config::{
        DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT_SECS, EncryptionMode,
        RecipientPolicy, S3Credentials, S3SseMode, S3StoreConfig, StoreEncryptionConfig,
    };
    use lifecontext_core::validated::{AgeRecipient, S3Bucket, S3Prefix, S3Region, StoreId};
    use secrecy::SecretString;

    use super::*;
    use crate::s3::{PutCondition, S3Client, S3Error, run_s3_provider_qualification};

    fn make_client_for_mock(
        mock: &MockS3Server,
        sse: S3SseMode,
        session_token: Option<&str>,
    ) -> Result<S3Client> {
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let cfg = S3StoreConfig {
            endpoint: mock.endpoint(),
            region: S3Region::try_new("auto")?,
            bucket: S3Bucket::try_new(mock.bucket())?,
            prefix: S3Prefix::try_new("prod")?,
            path_style: true,
            allow_insecure_http: true,
            upload_cutoff_bytes: None,
            chunks_per_part: None,
            provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
            provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            sse,
            request_timeout_secs: DEFAULT_S3_REQUEST_TIMEOUT_SECS,
            connect_timeout_secs: DEFAULT_S3_CONNECT_TIMEOUT_SECS,
            encryption: StoreEncryptionConfig {
                mode: EncryptionMode::Encrypted,
                store_id: Some(StoreId::now_v7()),
                recipient_policy: RecipientPolicy::PqRequired,
                active_gen: Some(1),
                min_next_gen: Some(2),
                generations: Vec::new(),
                recipients: vec![recipient],
            },
        };
        let creds = S3Credentials {
            access_key_id: SecretString::from("AKIAEXAMPLE".to_string()),
            access_key_id_path: None,
            secret_access_key: SecretString::from("secret-key-example".to_string()),
            secret_access_key_path: None,
            session_token: session_token.map(|t| SecretString::from(t.to_string())),
            session_token_path: None,
        };
        S3Client::new(&cfg, &creds)
    }

    #[tokio::test]
    async fn provider_qualification_suite_passes_against_strict_r2_mock() -> Result<()> {
        let mock = MockS3Server::start("lifecontext-test").await?;
        let client = make_client_for_mock(&mock, S3SseMode::Aes256, Some("temp-sts-token"))?;
        let report = run_s3_provider_qualification(&client, "prod").await?;
        assert!(report.conditional_put);

        assert!(!mock.seen_session_tokens().is_empty());
        assert!(
            mock.seen_session_tokens()
                .iter()
                .all(|t| t == "temp-sts-token")
        );
        assert!(mock.seen_sse_headers().iter().any(|h| h == "AES256"));
        assert_eq!(mock.active_multipart_uploads(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn provider_qualification_auto_falls_back_on_501_like_b2() -> Result<()> {
        let mock = MockS3Server::start("lifecontext-b2-test").await?;
        mock.set_reject_conditional_put(true);

        // Zero-config: detects 501 NotImplemented on conditional PutObject, reports
        // conditional_put = false, passes GetObject Range+If-Match, HeadObject, multipart,
        // ListObjectsV2, and DeleteObjects probes, and leaves zero probe keys behind.
        let client = make_client_for_mock(&mock, S3SseMode::None, None)?;
        let report = run_s3_provider_qualification(&client, "prod").await?;
        assert!(!report.conditional_put);
        assert!(mock.list_keys().is_empty());
        assert_eq!(mock.active_multipart_uploads(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn r2_mock_rejects_unequal_non_final_parts_and_detects_http200_error_and_retries()
    -> Result<()> {
        let mock = MockS3Server::start_with_min_part_bytes("lifecontext-r2", 16).await?;
        let client = make_client_for_mock(&mock, S3SseMode::None, None)?;

        // 1. Strict R2 rule: unequal non-final part sizes rejected with 400 InvalidPart
        let uid = client.create_multipart_upload("r2/bad-parts", None).await?;
        let p1 = client
            .upload_part("r2/bad-parts", &uid, 1, Bytes::from(vec![1u8; 32]))
            .await?;
        let p2 = client
            .upload_part("r2/bad-parts", &uid, 2, Bytes::from(vec![2u8; 40]))
            .await?;
        let p3 = client
            .upload_part("r2/bad-parts", &uid, 3, Bytes::from(vec![3u8; 10]))
            .await?;
        let err = client
            .complete_multipart_upload("r2/bad-parts", &uid, &[p1, p2, p3])
            .await
            .err()
            .context("unequal non-final parts must fail under R2 rules")?;
        assert!(matches!(
            err,
            S3Error::HttpStatus { status: 400, ref code, .. } if code == "InvalidPart"
        ));
        client.abort_multipart_upload("r2/bad-parts", &uid).await?;

        // 2. HTTP 200 OK with <Error> XML on CompleteMultipartUpload detected as error
        let uid2 = client
            .create_multipart_upload("r2/http200-err", None)
            .await?;
        let p = client
            .upload_part(
                "r2/http200-err",
                &uid2,
                1,
                Bytes::from_static(b"final-part"),
            )
            .await?;
        mock.inject_complete_http200_error("InternalError", "Simulated async S3 error");
        let err200 = client
            .complete_multipart_upload("r2/http200-err", &uid2, &[p])
            .await
            .err()
            .context("HTTP 200 <Error> XML must be rejected")?;
        assert!(matches!(
            err200,
            S3Error::HttpStatus { status: 200, ref code, .. } if code == "InternalError"
        ));
        client
            .abort_multipart_upload("r2/http200-err", &uid2)
            .await?;

        // 3. Transient 503 SlowDown retried automatically on buffered PutObject
        mock.inject_next_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SlowDown",
            "Please reduce your request rate.",
        );
        mock.inject_next_error(StatusCode::TOO_MANY_REQUESTS, "SlowDown", "Rate limited");
        let put = client
            .put_object(
                "r2/retry-ok",
                Bytes::from_static(b"retried-payload"),
                None,
                PutCondition::IfNoneMatchStar,
            )
            .await?;
        assert!(!put.etag.is_empty());

        // 4. S3 returning 200 OK on Range GET rejected with Protocol error
        mock.set_ignore_range_return_200(true);
        let err_range200 = client
            .get_object("r2/retry-ok", Some("bytes=0-3"), None)
            .await
            .err()
            .context("200 OK on Range GET must be rejected")?;
        assert!(matches!(err_range200, S3Error::Protocol(_)));
        mock.set_ignore_range_return_200(false);

        // 5. Partial failure reporting in DeleteObjects
        client
            .put_object(
                "r2/fail-del",
                Bytes::from_static(b"sticky"),
                None,
                PutCondition::None,
            )
            .await?;
        mock.set_delete_error_keys(["r2/fail-del".to_string()]);
        let del = client
            .delete_objects(&["r2/retry-ok".to_string(), "r2/fail-del".to_string()])
            .await?;
        assert_eq!(del.deleted, vec!["r2/retry-ok".to_string()]);
        assert_eq!(del.errors.len(), 1);
        assert_eq!(del.errors[0].key, "r2/fail-del");
        assert_eq!(del.errors[0].code, "AccessDenied");
        Ok(())
    }
}
