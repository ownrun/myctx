use std::fmt;
use std::io::Cursor;
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result, bail};
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SessionTokenMode, SignableBody, SignableRequest,
    SigningParams, SigningSettings, UriPathNormalizationMode, sign,
};
use aws_sigv4::sign::v4;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::TryStreamExt as _;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use lifecontext_core::config::{S3Credentials, S3SseMode, S3StoreConfig};
use lifecontext_core::types::LCB2_FULL_RECORD_BYTES;
use md5::{Digest as _, Md5};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use quick_xml::Reader;
use quick_xml::Writer;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};
use rand::RngExt as _;
use secrecy::ExposeSecret as _;
use tokio::io::AsyncRead;
use tokio_util::io::StreamReader;
use url::Url;

/// Maximum retry attempts for idempotent/buffered S3 operations on transient failures.
const MAX_RETRY_ATTEMPTS: usize = 4;

/// Base backoff duration for transient S3 retries (`100 ms`).
const BASE_BACKOFF_MS: u64 = 100;

/// Cap on Retry-After / backoff delay (`10 s`).
const MAX_BACKOFF_SECS: u64 = 10;

/// Maximum XML error/metadata response body size (`2 MiB`) to prevent OOM from rogue endpoints.
const MAX_XML_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum keys allowed per S3 `DeleteObjects` batch.
pub const MAX_DELETE_OBJECTS_BATCH: usize = 1000;

/// RFC 3986 unreserved character complement: encode everything except ALPHA / DIGIT / `-` / `.` / `_` / `~`.
const RFC3986_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Conditional write predicate for `PutObject` (strict CAS; zero non-atomic fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutCondition {
    None,
    /// Sends `If-None-Match: *` (atomic create-if-absent; fails with `412` if object exists).
    IfNoneMatchStar,
    /// Sends `If-Match: "<etag>"` (atomic compare-and-swap; fails with `412` on mismatch).
    IfMatch(String),
}

/// Structured S3 transport / protocol error.
#[derive(Debug, thiserror::Error)]
pub enum S3Error {
    #[error("S3 object not found: {key}")]
    NotFound { key: String },

    #[error("S3 precondition failed (HTTP {status}, code={code}): {message}")]
    PreconditionFailed {
        status: u16,
        code: String,
        message: String,
    },

    #[error("S3 range not satisfiable (HTTP {status}): {message}")]
    RangeNotSatisfiable { status: u16, message: String },

    #[error("S3 error (HTTP {status}, code={code}): {message}")]
    HttpStatus {
        status: u16,
        code: String,
        message: String,
        retry_after: Option<Duration>,
    },

    #[error("S3 protocol error: {0}")]
    Protocol(String),

    #[error("S3 signing error: {0}")]
    Signing(String),

    #[error("S3 transport error: {0}")]
    Transport(#[from] reqwest::Error),
}

impl S3Error {
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound { .. })
    }

    pub fn is_no_such_upload(&self) -> bool {
        matches!(self, Self::NotFound { .. })
            || matches!(self, Self::HttpStatus { code, .. } if code == "NoSuchUpload")
    }

    pub fn is_precondition_failed(&self) -> bool {
        matches!(self, Self::PreconditionFailed { .. })
    }

    pub fn is_range_not_satisfiable(&self) -> bool {
        matches!(self, Self::RangeNotSatisfiable { .. })
    }

    pub fn is_not_implemented(&self) -> bool {
        matches!(
            self,
            Self::HttpStatus { status, code, .. }
                if *status == StatusCode::NOT_IMPLEMENTED.as_u16() || code == "NotImplemented"
        )
    }

    pub fn is_retryable(&self) -> bool {
        match self {
            Self::HttpStatus { status, code, .. } => {
                matches!(*status, 429 | 500 | 502 | 503 | 504)
                    || matches!(
                        code.as_str(),
                        "SlowDown" | "InternalError" | "ServiceUnavailable" | "RequestTimeout"
                    )
            }
            Self::Transport(err) => err.is_timeout() || err.is_connect() || err.is_request(),
            Self::NotFound { .. }
            | Self::PreconditionFailed { .. }
            | Self::RangeNotSatisfiable { .. }
            | Self::Protocol(_)
            | Self::Signing(_) => false,
        }
    }

    /// Whether an error is safe to retry on a conditional `PutObject` (`If-None-Match` / `If-Match`):
    /// retries definite pre-commit throttles (`429`/`503` `SlowDown`/`ServiceUnavailable`) and
    /// pre-send TCP connect failures, while NEVER retrying ambiguous transport timeouts/resets
    /// or `500`/`502`/`504` where attempt 1 may have already committed on S3.
    pub fn is_retryable_for_conditional_write(&self) -> bool {
        match self {
            Self::HttpStatus { status, code, .. } => {
                matches!(*status, 429 | 503)
                    || matches!(code.as_str(), "SlowDown" | "ServiceUnavailable")
            }
            Self::Transport(err) => err.is_connect(),
            _ => false,
        }
    }

    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::HttpStatus { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

/// Parsed HTTP `Content-Range: bytes <start>-<end>/<total>` header from S3 `206` responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentRangeHeader {
    pub start: u64,
    pub end_inclusive: u64,
    pub total: u64,
}

impl ContentRangeHeader {
    pub fn parse(raw: &str) -> Result<Self, S3Error> {
        let rest = raw
            .trim()
            .strip_prefix("bytes ")
            .ok_or_else(|| S3Error::Protocol(format!("invalid Content-Range header: {raw:?}")))?;
        let (span, total_s) = rest
            .split_once('/')
            .ok_or_else(|| S3Error::Protocol(format!("invalid Content-Range header: {raw:?}")))?;
        let (start_s, end_s) = span
            .split_once('-')
            .ok_or_else(|| S3Error::Protocol(format!("invalid Content-Range header: {raw:?}")))?;
        let start = start_s
            .trim()
            .parse::<u64>()
            .map_err(|_| S3Error::Protocol(format!("invalid Content-Range start: {raw:?}")))?;
        let end_inclusive = end_s
            .trim()
            .parse::<u64>()
            .map_err(|_| S3Error::Protocol(format!("invalid Content-Range end: {raw:?}")))?;
        let total = total_s
            .trim()
            .parse::<u64>()
            .map_err(|_| S3Error::Protocol(format!("invalid Content-Range total: {raw:?}")))?;
        if end_inclusive < start || end_inclusive >= total {
            return Err(S3Error::Protocol(format!(
                "inconsistent Content-Range bounds: {raw:?}"
            )));
        }
        Ok(Self {
            start,
            end_inclusive,
            total,
        })
    }
}

/// Output of `PutObject`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutObjectOutput {
    pub etag: String,
}

/// Output of `HeadObject`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadObjectOutput {
    pub content_length: u64,
    pub etag: Option<String>,
    pub last_modified: Option<SystemTime>,
}

/// Output of `GetObject` (metadata + streaming body).
pub struct GetObjectOutput {
    pub status: StatusCode,
    pub etag: Option<String>,
    pub content_length: Option<u64>,
    pub content_range: Option<ContentRangeHeader>,
    pub last_modified: Option<SystemTime>,
    response: reqwest::Response,
}

impl fmt::Debug for GetObjectOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetObjectOutput")
            .field("status", &self.status)
            .field("etag", &self.etag)
            .field("content_length", &self.content_length)
            .field("content_range", &self.content_range)
            .field("last_modified", &self.last_modified)
            .finish()
    }
}

impl GetObjectOutput {
    /// Read the response body into memory, strictly rejecting bodies exceeding `max_bytes`.
    pub async fn into_bytes_bounded(self, max_bytes: usize) -> Result<Bytes, S3Error> {
        if let Some(cl) = self.content_length
            && cl > max_bytes as u64
        {
            return Err(S3Error::Protocol(format!(
                "S3 response Content-Length {cl} exceeds bound {max_bytes}"
            )));
        }
        let mut out = Vec::with_capacity(
            self.content_length
                .and_then(|n| usize::try_from(n).ok())
                .map_or(0, |n| n.min(max_bytes)),
        );
        let mut stream = self.response.bytes_stream();
        while let Some(chunk) = stream.try_next().await.map_err(S3Error::Transport)? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(S3Error::Protocol(format!(
                    "S3 response body exceeded bound {max_bytes} bytes"
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(out))
    }

    /// Convert the streaming HTTP response body into an `AsyncRead + Send`.
    pub fn into_async_read(self) -> Pin<Box<dyn AsyncRead + Send>> {
        let byte_stream = self
            .response
            .bytes_stream()
            .map_err(|err| std::io::Error::other(format!("S3 body stream error: {err}")));
        Box::pin(StreamReader::new(byte_stream))
    }
}

/// Completed part descriptor `(PartNumber, ETag)` for `CompleteMultipartUpload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedPart {
    pub part_number: u32,
    pub etag: String,
}

/// Output of `CompleteMultipartUpload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteMultipartOutput {
    pub etag: String,
}

/// Single object entry returned by `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3ListedObject {
    pub key: String,
    pub size: u64,
    pub etag: Option<String>,
    pub last_modified: SystemTime,
}

/// Single page returned by `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListObjectsV2Output {
    pub objects: Vec<S3ListedObject>,
    pub is_truncated: bool,
    pub next_continuation_token: Option<String>,
}

/// Per-key error reported inside `<DeleteResult><Error>` for `DeleteObjects`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteObjectError {
    pub key: String,
    pub code: String,
    pub message: String,
}

/// Output of `DeleteObjects` including any partial `<Error>` entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteObjectsOutput {
    pub deleted: Vec<String>,
    pub errors: Vec<DeleteObjectError>,
}

/// Pure-Rust AWS SigV4 S3 HTTP client over `reqwest 0.13` (`rustls-no-provider` + `ring` + `stream`).
#[derive(Clone)]
pub struct S3Client {
    http: reqwest::Client,
    endpoint_url: Url,
    region: String,
    bucket: String,
    path_style: bool,
    sse: S3SseMode,
    request_timeout: Duration,
    credentials: S3Credentials,
}

impl fmt::Debug for S3Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Client")
            .field("endpoint_url", &self.endpoint_url.as_str())
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("path_style", &self.path_style)
            .field("sse", &self.sse)
            .field("credentials", &self.credentials)
            .finish()
    }
}

impl S3Client {
    /// Construct an `S3Client` from validated `S3StoreConfig` and `S3Credentials`.
    pub fn new(config: &S3StoreConfig, credentials: &S3Credentials) -> Result<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let endpoint_url = Url::parse(config.canonical_endpoint()).with_context(|| {
            format!("invalid S3 endpoint URL: {:?}", config.canonical_endpoint())
        })?;
        let request_timeout = Duration::from_secs(config.request_timeout_secs);
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(config.connect_timeout_secs))
            // Use `read_timeout` (per-chunk idle timeout) on the shared client so large streaming
            // `GetObject` downloads are never cut off at `request_timeout_secs`; bounded control
            // operations still enforce a total per-request `.timeout(self.request_timeout)`.
            .read_timeout(request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build reqwest HTTP client for S3 store")?;

        Ok(Self {
            http,
            endpoint_url,
            region: config.region.as_str().to_string(),
            bucket: config.bucket.as_str().to_string(),
            path_style: config.path_style,
            sse: config.sse,
            request_timeout,
            credentials: credentials.clone(),
        })
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    /// 1. `PutObject`: `PUT /<key>` with optional strict conditional CAS (`If-None-Match: *` or
    ///    `If-Match: <etag>`). Retries unconditional buffered puts on transient 5xx/429 errors;
    ///    never retries conditional writes (`If-None-Match` / `If-Match`) on ambiguous transport
    ///    errors so an already-committed attempt never returns a misleading 412.
    pub async fn put_object(
        &self,
        key: &str,
        body: Bytes,
        content_type: Option<&str>,
        condition: PutCondition,
    ) -> Result<PutObjectOutput, S3Error> {
        let is_conditional = !matches!(condition, PutCondition::None);
        let condition_header = match condition {
            PutCondition::None => None,
            PutCondition::IfNoneMatchStar => Some(("if-none-match", "*".to_string())),
            PutCondition::IfMatch(etag) => {
                let normalized = normalize_etag(&etag)?;
                Some(("if-match", normalized))
            }
        };

        let attempt = || {
            let body = body.clone();
            let cond = condition_header.clone();
            async move {
                let mut extra_headers = Vec::new();
                if let Some(ct) = content_type {
                    extra_headers.push(("content-type", ct.to_string()));
                }
                if self.sse == S3SseMode::Aes256 {
                    extra_headers.push(("x-amz-server-side-encryption", "AES256".to_string()));
                }
                if let Some((k, v)) = cond {
                    extra_headers.push((k, v));
                }
                extra_headers.push(("content-length", body.len().to_string()));

                let resp = self
                    .send_signed_buffered(Method::PUT, Some(key), &[], &extra_headers, body)
                    .await?;
                let status = resp.status();
                if status.is_success() {
                    let etag = extract_required_etag(resp.headers(), "PutObject")?;
                    return Ok(PutObjectOutput { etag });
                }
                Err(parse_error_response(status, resp, Some(key)).await)
            }
        };

        if is_conditional {
            self.retry_loop_if(attempt, S3Error::is_retryable_for_conditional_write)
                .await
        } else {
            self.retry_loop(attempt).await
        }
    }

    /// 2. `GetObject`: `GET /<key>` with optional `Range` and `If-Match` headers.
    ///
    /// Strict protocol enforcement: when `range` is `Some(...)`, requires HTTP `206 Partial Content`
    /// and rejects `200 OK` (preventing unbounded full-object reads from broken proxies).
    pub async fn get_object(
        &self,
        key: &str,
        range: Option<&str>,
        if_match: Option<&str>,
    ) -> Result<GetObjectOutput, S3Error> {
        let normalized_if_match = match if_match {
            Some(raw) => Some(normalize_etag(raw)?),
            None => None,
        };
        let range_owned = range.map(str::to_string);

        self.retry_loop(|| {
            let range_owned = range_owned.clone();
            let normalized_if_match = normalized_if_match.clone();
            async move {
                let mut extra_headers = Vec::new();
                if let Some(ref r) = range_owned {
                    extra_headers.push(("range", r.clone()));
                }
                if let Some(ref et) = normalized_if_match {
                    extra_headers.push(("if-match", et.clone()));
                }

                let resp = self
                    .send_signed_buffered_inner(
                        Method::GET,
                        Some(key),
                        &[],
                        &extra_headers,
                        Bytes::new(),
                        false,
                    )
                    .await?;
                let status = resp.status();
                if range_owned.is_some() {
                    if status == StatusCode::OK {
                        return Err(S3Error::Protocol(format!(
                            "S3 returned 200 OK instead of 206 Partial Content for Range GET on {key}"
                        )));
                    }
                    if status != StatusCode::PARTIAL_CONTENT {
                        return Err(parse_error_response(status, resp, Some(key)).await);
                    }
                } else if status != StatusCode::OK {
                    return Err(parse_error_response(status, resp, Some(key)).await);
                }

                let headers = resp.headers();
                let etag = extract_optional_etag(headers)?;
                let content_length = parse_content_length(headers)?;
                let content_range = match headers.get(http::header::CONTENT_RANGE) {
                    Some(v) => {
                        let s = v.to_str().map_err(|_| {
                            S3Error::Protocol("non-ASCII Content-Range header".to_string())
                        })?;
                        Some(ContentRangeHeader::parse(s)?)
                    }
                    None => None,
                };
                let last_modified = parse_last_modified(headers);

                Ok(GetObjectOutput {
                    status,
                    etag,
                    content_length,
                    content_range,
                    last_modified,
                    response: resp,
                })
            }
        })
        .await
    }

    /// 3. `HeadObject`: `HEAD /<key>`, returning `Ok(None)` on `404`.
    pub async fn head_object(&self, key: &str) -> Result<Option<HeadObjectOutput>, S3Error> {
        self.retry_loop(|| async move {
            let resp = self
                .send_signed_buffered(Method::HEAD, Some(key), &[], &[], Bytes::new())
                .await?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !status.is_success() {
                return Err(parse_error_response(status, resp, Some(key)).await);
            }
            let headers = resp.headers();
            let content_length = parse_content_length(headers)?.ok_or_else(|| {
                S3Error::Protocol(format!("HeadObject for {key} missing Content-Length"))
            })?;
            let etag = extract_optional_etag(headers)?;
            let last_modified = parse_last_modified(headers);
            Ok(Some(HeadObjectOutput {
                content_length,
                etag,
                last_modified,
            }))
        })
        .await
    }

    /// 4. `DeleteObject`: `DELETE /<key>` (idempotent: treats 204/200/404 as success).
    pub async fn delete_object(&self, key: &str) -> Result<(), S3Error> {
        self.retry_loop(|| async move {
            let resp = self
                .send_signed_buffered(Method::DELETE, Some(key), &[], &[], Bytes::new())
                .await?;
            let status = resp.status();
            if status.is_success() || status == StatusCode::NOT_FOUND {
                return Ok(());
            }
            Err(parse_error_response(status, resp, Some(key)).await)
        })
        .await
    }

    /// 5. `CreateMultipartUpload`: `POST /<key>?uploads`, returning `UploadId`.
    pub async fn create_multipart_upload(
        &self,
        key: &str,
        content_type: Option<&str>,
    ) -> Result<String, S3Error> {
        self.retry_loop(|| async move {
            let mut extra_headers = Vec::new();
            if let Some(ct) = content_type {
                extra_headers.push(("content-type", ct.to_string()));
            }
            if self.sse == S3SseMode::Aes256 {
                extra_headers.push(("x-amz-server-side-encryption", "AES256".to_string()));
            }
            let resp = self
                .send_signed_buffered(
                    Method::POST,
                    Some(key),
                    &[("uploads", "")],
                    &extra_headers,
                    Bytes::new(),
                )
                .await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(parse_error_response(status, resp, Some(key)).await);
            }
            let body = read_bounded_xml_body(resp).await?;
            if let Some(err) = try_parse_s3_xml_error(&body, status, None) {
                return Err(err);
            }
            parse_initiate_multipart_upload_xml(&body)
        })
        .await
    }

    /// 6a. `UploadPart` (buffered): `PUT /<key>?partNumber=N&uploadId=ID`.
    /// Retries identical buffered bytes on transient 5xx/429 errors.
    pub async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<CompletedPart, S3Error> {
        if !(1..=10_000).contains(&part_number) {
            return Err(S3Error::Protocol(format!(
                "invalid S3 multipart part_number {part_number} (expected 1..=10000)"
            )));
        }
        let part_num_str = part_number.to_string();
        self.retry_loop(|| {
            let body = body.clone();
            let part_num_str = part_num_str.clone();
            async move {
                let extra_headers = vec![("content-length", body.len().to_string())];
                let resp = self
                    .send_signed_buffered(
                        Method::PUT,
                        Some(key),
                        &[("partNumber", &part_num_str), ("uploadId", upload_id)],
                        &extra_headers,
                        body,
                    )
                    .await?;
                let status = resp.status();
                if status.is_success() {
                    let etag = extract_required_etag(resp.headers(), "UploadPart")?;
                    return Ok(CompletedPart { part_number, etag });
                }
                Err(parse_error_response(status, resp, Some(key)).await)
            }
        })
        .await
    }

    /// 6b. `UploadPart` (streaming, `UNSIGNED-PAYLOAD`, single attempt -- never replays consumed stream).
    pub async fn upload_part_stream(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        content_length: u64,
        body: reqwest::Body,
    ) -> Result<CompletedPart, S3Error> {
        if !(1..=10_000).contains(&part_number) {
            return Err(S3Error::Protocol(format!(
                "invalid S3 multipart part_number {part_number} (expected 1..=10000)"
            )));
        }
        let part_num_str = part_number.to_string();
        let extra_headers = vec![("content-length", content_length.to_string())];
        let resp = self
            .send_signed_streaming(
                Method::PUT,
                Some(key),
                &[("partNumber", &part_num_str), ("uploadId", upload_id)],
                &extra_headers,
                body,
            )
            .await?;
        let status = resp.status();
        if status.is_success() {
            let etag = extract_required_etag(resp.headers(), "UploadPart")?;
            return Ok(CompletedPart { part_number, etag });
        }
        Err(parse_error_response(status, resp, Some(key)).await)
    }

    /// 7. `CompleteMultipartUpload`: `POST /<key>?uploadId=ID` with `quick-xml::Writer` body.
    ///    Strictly inspects HTTP `200 OK` bodies for top-level `<Error>` XML elements!
    pub async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<CompleteMultipartOutput, S3Error> {
        if parts.is_empty() {
            return Err(S3Error::Protocol(
                "CompleteMultipartUpload requires at least one part".to_string(),
            ));
        }
        let mut sorted: Vec<CompletedPart> = parts.to_vec();
        sorted.sort_by_key(|p| p.part_number);
        for pair in sorted.windows(2) {
            if pair[0].part_number == pair[1].part_number {
                return Err(S3Error::Protocol(format!(
                    "duplicate part_number {} in CompleteMultipartUpload",
                    pair[0].part_number
                )));
            }
        }
        for part in &mut sorted {
            part.etag = normalize_etag(&part.etag)?;
        }

        let xml_body = build_complete_multipart_xml(&sorted)?;
        let extra_headers = vec![
            ("content-type", "application/xml".to_string()),
            ("content-length", xml_body.len().to_string()),
        ];

        // Do NOT blindly retry CompleteMultipartUpload on ambiguous transport error, because
        // S3 may have already committed the object and a retry would return 404 NoSuchUpload.
        // Callers (Phase 2 reconciler) reconcile ambiguous errors via EOF footer authentication.
        let resp = self
            .send_signed_buffered(
                Method::POST,
                Some(key),
                &[("uploadId", upload_id)],
                &extra_headers,
                xml_body,
            )
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(parse_error_response(status, resp, Some(key)).await);
        }
        let body = read_bounded_xml_body(resp).await?;
        if let Some(err) = try_parse_s3_xml_error(&body, status, None) {
            return Err(err);
        }
        let etag = parse_complete_multipart_xml(&body)?;
        Ok(CompleteMultipartOutput { etag })
    }

    /// 8. `AbortMultipartUpload`: `DELETE /<key>?uploadId=ID` (tolerates `404` / `NoSuchUpload`).
    pub async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), S3Error> {
        self.retry_loop(|| async move {
            let resp = self
                .send_signed_buffered(
                    Method::DELETE,
                    Some(key),
                    &[("uploadId", upload_id)],
                    &[],
                    Bytes::new(),
                )
                .await?;
            let status = resp.status();
            if status.is_success() || status == StatusCode::NOT_FOUND {
                return Ok(());
            }
            let err = parse_error_response(status, resp, Some(key)).await;
            if err.is_no_such_upload() {
                return Ok(());
            }
            Err(err)
        })
        .await
    }

    /// 9. `ListObjectsV2`: `GET /?list-type=2&prefix=...&max-keys=...[&continuation-token=...]`.
    pub async fn list_objects_v2(
        &self,
        prefix: &str,
        continuation_token: Option<&str>,
        max_keys: usize,
    ) -> Result<ListObjectsV2Output, S3Error> {
        let max_keys_clamped = max_keys.clamp(1, 1000).to_string();
        let token_owned = continuation_token.map(str::to_string);
        self.retry_loop(|| {
            let max_keys_clamped = max_keys_clamped.clone();
            let token_owned = token_owned.clone();
            async move {
                let mut query: Vec<(&str, &str)> =
                    vec![("list-type", "2"), ("max-keys", &max_keys_clamped)];
                if !prefix.is_empty() {
                    query.push(("prefix", prefix));
                }
                if let Some(ref tok) = token_owned {
                    query.push(("continuation-token", tok));
                }
                let resp = self
                    .send_signed_buffered(Method::GET, None, &query, &[], Bytes::new())
                    .await?;
                let status = resp.status();
                if !status.is_success() {
                    return Err(parse_error_response(status, resp, None).await);
                }
                let body = read_bounded_xml_body(resp).await?;
                if let Some(err) = try_parse_s3_xml_error(&body, status, None) {
                    return Err(err);
                }
                parse_list_objects_v2_xml(&body)
            }
        })
        .await
    }

    /// 10. `DeleteObjects`: `POST /?delete` with `Content-MD5` and `<DeleteResult><Error>` reporting.
    pub async fn delete_objects(&self, keys: &[String]) -> Result<DeleteObjectsOutput, S3Error> {
        if keys.is_empty() {
            return Ok(DeleteObjectsOutput::default());
        }
        if keys.len() > MAX_DELETE_OBJECTS_BATCH {
            return Err(S3Error::Protocol(format!(
                "DeleteObjects batch size {} exceeds S3 maximum {MAX_DELETE_OBJECTS_BATCH}",
                keys.len()
            )));
        }
        let xml_body = build_delete_objects_xml(keys)?;
        let md5_digest = Md5::digest(&xml_body);
        let content_md5 = BASE64_STANDARD.encode(md5_digest);

        self.retry_loop(|| {
            let xml_body = xml_body.clone();
            let content_md5 = content_md5.clone();
            async move {
                let extra_headers = vec![
                    ("content-type", "application/xml".to_string()),
                    ("content-md5", content_md5),
                    ("content-length", xml_body.len().to_string()),
                ];
                let resp = self
                    .send_signed_buffered(
                        Method::POST,
                        None,
                        &[("delete", "")],
                        &extra_headers,
                        xml_body,
                    )
                    .await?;
                let status = resp.status();
                if !status.is_success() {
                    return Err(parse_error_response(status, resp, None).await);
                }
                let body = read_bounded_xml_body(resp).await?;
                if let Some(err) = try_parse_s3_xml_error(&body, status, None) {
                    return Err(err);
                }
                parse_delete_objects_xml(&body)
            }
        })
        .await
    }

    // ========================================================================
    // Internal URL construction, SigV4 signing & retry helpers
    // ========================================================================

    fn build_request_url_and_host(
        &self,
        key: Option<&str>,
        query: &[(&str, &str)],
    ) -> Result<(String, String), S3Error> {
        let scheme = self.endpoint_url.scheme();
        let base_host = self
            .endpoint_url
            .host_str()
            .ok_or_else(|| S3Error::Protocol("S3 endpoint URL missing host".to_string()))?;
        let host_only = if self.path_style {
            base_host.to_string()
        } else {
            format!("{}.{base_host}", self.bucket)
        };
        let host_header = match self.endpoint_url.port() {
            Some(port) => format!("{host_only}:{port}"),
            None => host_only,
        };

        let base_path = self.endpoint_url.path().trim_end_matches('/');
        let encoded_key = key.map(encode_s3_key_path);
        let full_path = if self.path_style {
            let encoded_bucket = rfc3986_encode(&self.bucket);
            match encoded_key {
                Some(ref k) if !k.is_empty() => format!("{base_path}/{encoded_bucket}/{k}"),
                _ => format!("{base_path}/{encoded_bucket}"),
            }
        } else {
            match encoded_key {
                Some(ref k) if !k.is_empty() => format!("{base_path}/{k}"),
                _ if base_path.is_empty() => "/".to_string(),
                _ => base_path.to_string(),
            }
        };

        let mut url = format!("{scheme}://{host_header}{full_path}");
        if !query.is_empty() {
            let mut encoded_pairs: Vec<(String, String)> = query
                .iter()
                .map(|(k, v)| (rfc3986_encode(k), rfc3986_encode(v)))
                .collect();
            encoded_pairs.sort();
            url.push('?');
            for (idx, (k, v)) in encoded_pairs.iter().enumerate() {
                if idx > 0 {
                    url.push('&');
                }
                url.push_str(k);
                url.push('=');
                url.push_str(v);
            }
        }

        Ok((url, host_header))
    }

    fn sign_request(
        &self,
        method: &Method,
        url: &str,
        host_header: &str,
        extra_headers: &[(&str, String)],
        signable_body: SignableBody<'_>,
    ) -> Result<HeaderMap, S3Error> {
        let creds = Credentials::new(
            self.credentials.access_key_id.expose_secret(),
            self.credentials.secret_access_key.expose_secret(),
            self.credentials
                .session_token
                .as_ref()
                .map(|t| t.expose_secret().to_string()),
            None,
            "lifecontext-s3",
        );
        let identity = creds.into();

        let mut signing_settings = SigningSettings::default();
        signing_settings.percent_encoding_mode = PercentEncodingMode::Single;
        signing_settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
        signing_settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        signing_settings.session_token_mode = SessionTokenMode::Include;

        let signing_params: SigningParams<'_> = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.region)
            .name("s3")
            .time(SystemTime::now())
            .settings(signing_settings)
            .build()
            .map_err(|e| S3Error::Signing(format!("failed to build SigV4 params: {e}")))?
            .into();

        let mut headers_to_sign: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 1);
        headers_to_sign.push(("host", host_header));
        for (k, v) in extra_headers {
            headers_to_sign.push((*k, v.as_str()));
        }

        let signable_req = SignableRequest::new(
            method.as_str(),
            url,
            headers_to_sign.iter().copied(),
            signable_body,
        )
        .map_err(|e| S3Error::Signing(format!("failed to create SignableRequest: {e}")))?;

        let (instructions, _sig) = sign(signable_req, &signing_params)
            .map_err(|e| S3Error::Signing(format!("SigV4 signing failed: {e}")))?
            .into_parts();

        let mut header_map = HeaderMap::new();
        for (k, v) in extra_headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| S3Error::Protocol(format!("invalid header name {k:?}: {e}")))?;
            let val = HeaderValue::from_str(v)
                .map_err(|e| S3Error::Protocol(format!("invalid header value for {k:?}: {e}")))?;
            header_map.insert(name, val);
        }
        for (k, v) in instructions.headers() {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| S3Error::Signing(format!("invalid signed header name {k:?}: {e}")))?;
            let mut val = HeaderValue::from_str(v)
                .map_err(|e| S3Error::Signing(format!("invalid signed header value: {e}")))?;
            if k.eq_ignore_ascii_case("authorization")
                || k.eq_ignore_ascii_case("x-amz-security-token")
            {
                val.set_sensitive(true);
            }
            header_map.insert(name, val);
        }
        Ok(header_map)
    }

    async fn send_signed_buffered(
        &self,
        method: Method,
        key: Option<&str>,
        query: &[(&str, &str)],
        extra_headers: &[(&str, String)],
        body: Bytes,
    ) -> Result<reqwest::Response, S3Error> {
        self.send_signed_buffered_inner(method, key, query, extra_headers, body, true)
            .await
    }

    async fn send_signed_buffered_inner(
        &self,
        method: Method,
        key: Option<&str>,
        query: &[(&str, &str)],
        extra_headers: &[(&str, String)],
        body: Bytes,
        apply_total_timeout: bool,
    ) -> Result<reqwest::Response, S3Error> {
        let (url, host_header) = self.build_request_url_and_host(key, query)?;
        let header_map = self.sign_request(
            &method,
            &url,
            &host_header,
            extra_headers,
            SignableBody::Bytes(&body),
        )?;
        let mut req = self.http.request(method, &url).headers(header_map);
        if apply_total_timeout {
            req = req.timeout(self.request_timeout);
        }
        if !body.is_empty() {
            req = req.body(body);
        }
        req.send().await.map_err(S3Error::Transport)
    }

    async fn send_signed_streaming(
        &self,
        method: Method,
        key: Option<&str>,
        query: &[(&str, &str)],
        extra_headers: &[(&str, String)],
        body: reqwest::Body,
    ) -> Result<reqwest::Response, S3Error> {
        let (url, host_header) = self.build_request_url_and_host(key, query)?;
        let header_map = self.sign_request(
            &method,
            &url,
            &host_header,
            extra_headers,
            SignableBody::UnsignedPayload,
        )?;
        self.http
            .request(method, &url)
            .headers(header_map)
            .body(body)
            .send()
            .await
            .map_err(S3Error::Transport)
    }

    async fn retry_loop<T, F, Fut>(&self, op: F) -> Result<T, S3Error>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, S3Error>>,
    {
        self.retry_loop_if(op, S3Error::is_retryable).await
    }

    async fn retry_loop_if<T, F, Fut, P>(&self, mut op: F, can_retry: P) -> Result<T, S3Error>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, S3Error>>,
        P: Fn(&S3Error) -> bool,
    {
        let mut attempt = 0usize;
        loop {
            match op().await {
                Ok(val) => return Ok(val),
                Err(err) => {
                    attempt += 1;
                    if !can_retry(&err) || attempt >= MAX_RETRY_ATTEMPTS {
                        return Err(err);
                    }
                    let delay = compute_retry_delay(attempt, err.retry_after());
                    tracing::warn!(
                        attempt,
                        delay_ms = delay.as_millis() as u64,
                        error = %err,
                        "transient S3 error; retrying with backoff"
                    );
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

/// Normalize an opaque S3 ETag string: trim whitespace, reject empty, weak (`W/`), or ASCII
/// control chars, and wrap consistently in outer double quotes (`"..."`).
pub fn normalize_etag(raw: &str) -> Result<String, S3Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(S3Error::Protocol("S3 ETag is empty".to_string()));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(S3Error::Protocol(
            "S3 ETag contains ASCII control characters".to_string(),
        ));
    }
    if trimmed.starts_with("W/") || trimmed.starts_with("w/") {
        return Err(S3Error::Protocol(
            "weak S3 ETags (W/...) are not supported".to_string(),
        ));
    }
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    if inner.is_empty() {
        return Err(S3Error::Protocol("S3 ETag is empty".to_string()));
    }
    Ok(format!("\"{inner}\""))
}

fn rfc3986_encode(input: &str) -> String {
    utf8_percent_encode(input, RFC3986_ENCODE_SET).to_string()
}

fn encode_s3_key_path(key: &str) -> String {
    let trimmed = key.trim_start_matches('/');
    trimmed
        .split('/')
        .map(rfc3986_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn compute_retry_delay(attempt: usize, retry_after: Option<Duration>) -> Duration {
    let cap = Duration::from_secs(MAX_BACKOFF_SECS);
    if let Some(ra) = retry_after {
        return ra.min(cap);
    }
    let exp_ms = BASE_BACKOFF_MS.saturating_mul(1u64 << attempt.min(6));
    let jitter_ms = if exp_ms > 0 {
        rand::rng().random_range(0..=exp_ms)
    } else {
        0
    };
    Duration::from_millis((exp_ms / 2).saturating_add(jitter_ms / 2)).min(cap)
}

fn extract_optional_etag(headers: &HeaderMap) -> Result<Option<String>, S3Error> {
    let Some(val) = headers.get(http::header::ETAG) else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_| S3Error::Protocol("non-ASCII ETag header".to_string()))?;
    normalize_etag(s).map(Some)
}

fn extract_required_etag(headers: &HeaderMap, op: &str) -> Result<String, S3Error> {
    extract_optional_etag(headers)?
        .ok_or_else(|| S3Error::Protocol(format!("S3 {op} response missing ETag header")))
}

fn parse_content_length(headers: &HeaderMap) -> Result<Option<u64>, S3Error> {
    let Some(val) = headers.get(http::header::CONTENT_LENGTH) else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_| S3Error::Protocol("non-ASCII Content-Length header".to_string()))?;
    let parsed = s
        .trim()
        .parse::<u64>()
        .map_err(|_| S3Error::Protocol(format!("invalid Content-Length header: {s:?}")))?;
    Ok(Some(parsed))
}

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let val = headers.get(http::header::RETRY_AFTER)?;
    let s = val.to_str().ok()?.trim();
    s.parse::<u64>()
        .ok()
        .map(|secs| Duration::from_secs(secs.min(MAX_BACKOFF_SECS)))
}

fn parse_last_modified(headers: &HeaderMap) -> Option<SystemTime> {
    let val = headers.get(http::header::LAST_MODIFIED)?;
    let s = val.to_str().ok()?.trim();
    DateTime::parse_from_rfc2822(s)
        .ok()
        .or_else(|| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| SystemTime::from(dt.with_timezone(&Utc)))
}

async fn read_bounded_xml_body(resp: reqwest::Response) -> Result<String, S3Error> {
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.try_next().await.map_err(S3Error::Transport)? {
        if out.len().saturating_add(chunk.len()) > MAX_XML_BODY_BYTES {
            return Err(S3Error::Protocol(format!(
                "S3 XML response exceeded {MAX_XML_BODY_BYTES} byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    String::from_utf8(out)
        .map_err(|_| S3Error::Protocol("S3 XML response is not valid UTF-8".to_string()))
}

async fn parse_error_response(
    status: StatusCode,
    resp: reqwest::Response,
    key: Option<&str>,
) -> S3Error {
    let retry_after = parse_retry_after(resp.headers());
    let body = read_bounded_xml_body(resp).await.unwrap_or_default();
    if let Some(err) = try_parse_s3_xml_error(&body, status, retry_after) {
        if status == StatusCode::NOT_FOUND
            && let Some(k) = key
            && matches!(
                &err,
                S3Error::HttpStatus { code, .. } if code == "NoSuchKey" || code == "NotFound"
            )
        {
            return S3Error::NotFound { key: k.to_string() };
        }
        return err;
    }

    let status_u16 = status.as_u16();
    let message = if body.trim().is_empty() {
        status
            .canonical_reason()
            .unwrap_or("HTTP error")
            .to_string()
    } else {
        body.chars().take(256).collect()
    };

    if status == StatusCode::NOT_FOUND
        && let Some(k) = key
    {
        return S3Error::NotFound { key: k.to_string() };
    }
    if status == StatusCode::PRECONDITION_FAILED {
        return S3Error::PreconditionFailed {
            status: status_u16,
            code: "PreconditionFailed".to_string(),
            message,
        };
    }
    if status == StatusCode::RANGE_NOT_SATISFIABLE {
        return S3Error::RangeNotSatisfiable {
            status: status_u16,
            message,
        };
    }
    S3Error::HttpStatus {
        status: status_u16,
        code: format!("HTTP{status_u16}"),
        message,
        retry_after,
    }
}

// ============================================================================
// Strict XML Serialization (`quick_xml::Writer`) & Parsing (`quick_xml::Reader`)
// ============================================================================

fn build_complete_multipart_xml(parts: &[CompletedPart]) -> Result<Bytes, S3Error> {
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let write_err = |e: std::io::Error| S3Error::Protocol(format!("XML encode error: {e}"));

    writer
        .write_event(Event::Start(BytesStart::new("CompleteMultipartUpload")))
        .map_err(write_err)?;
    for part in parts {
        writer
            .write_event(Event::Start(BytesStart::new("Part")))
            .map_err(write_err)?;

        writer
            .write_event(Event::Start(BytesStart::new("PartNumber")))
            .map_err(write_err)?;
        writer
            .write_event(Event::Text(BytesText::new(&part.part_number.to_string())))
            .map_err(write_err)?;
        writer
            .write_event(Event::End(BytesEnd::new("PartNumber")))
            .map_err(write_err)?;

        writer
            .write_event(Event::Start(BytesStart::new("ETag")))
            .map_err(write_err)?;
        writer
            .write_event(Event::Text(BytesText::new(&part.etag)))
            .map_err(write_err)?;
        writer
            .write_event(Event::End(BytesEnd::new("ETag")))
            .map_err(write_err)?;

        writer
            .write_event(Event::End(BytesEnd::new("Part")))
            .map_err(write_err)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("CompleteMultipartUpload")))
        .map_err(write_err)?;

    Ok(Bytes::from(writer.into_inner().into_inner()))
}

fn build_delete_objects_xml(keys: &[String]) -> Result<Bytes, S3Error> {
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    let write_err = |e: std::io::Error| S3Error::Protocol(format!("XML encode error: {e}"));

    writer
        .write_event(Event::Start(BytesStart::new("Delete")))
        .map_err(write_err)?;
    writer
        .write_event(Event::Start(BytesStart::new("Quiet")))
        .map_err(write_err)?;
    writer
        .write_event(Event::Text(BytesText::new("false")))
        .map_err(write_err)?;
    writer
        .write_event(Event::End(BytesEnd::new("Quiet")))
        .map_err(write_err)?;

    for key in keys {
        writer
            .write_event(Event::Start(BytesStart::new("Object")))
            .map_err(write_err)?;
        writer
            .write_event(Event::Start(BytesStart::new("Key")))
            .map_err(write_err)?;
        writer
            .write_event(Event::Text(BytesText::new(key)))
            .map_err(write_err)?;
        writer
            .write_event(Event::End(BytesEnd::new("Key")))
            .map_err(write_err)?;
        writer
            .write_event(Event::End(BytesEnd::new("Object")))
            .map_err(write_err)?;
    }
    writer
        .write_event(Event::End(BytesEnd::new("Delete")))
        .map_err(write_err)?;

    Ok(Bytes::from(writer.into_inner().into_inner()))
}

fn append_xml_event_text(buf: &mut String, event: &Event<'_>) -> Result<(), S3Error> {
    match event {
        Event::Text(e) => {
            buf.push_str(e.as_ref());
        }
        Event::CData(e) => {
            buf.push_str(e.as_ref());
        }
        Event::GeneralRef(e) => {
            let wrapped = format!("&{};", e.as_ref());
            let unescaped = quick_xml::escape::unescape(&wrapped)
                .map_err(|err| S3Error::Protocol(format!("XML entity unescape error: {err}")))?;
            buf.push_str(&unescaped);
        }
        _ => {}
    }
    Ok(())
}

/// Detect top-level `<Error><Code>...</Code><Message>...</Message></Error>` in any S3 XML body
/// (including HTTP `200 OK` responses from `CompleteMultipartUpload`!).
pub(crate) fn try_parse_s3_xml_error(
    xml: &str,
    status: StatusCode,
    retry_after: Option<Duration>,
) -> Option<S3Error> {
    let mut reader = Reader::from_str(xml);
    let mut in_error = false;
    let mut depth = 0usize;
    let mut current_tag = String::new();
    let mut code = String::new();
    let mut message = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.local_name().as_ref().to_string();
                if depth == 0 {
                    if name == "Error" {
                        in_error = true;
                    } else {
                        return None;
                    }
                } else if in_error && depth == 1 {
                    current_tag = name;
                }
                depth += 1;
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
                if depth == 1 {
                    current_tag.clear();
                }
            }
            Ok(ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_))) => {
                if in_error && depth == 2 {
                    if current_tag == "Code" {
                        let _ = append_xml_event_text(&mut code, &ev);
                    } else if current_tag == "Message" {
                        let _ = append_xml_event_text(&mut message, &ev);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }

    if !in_error {
        return None;
    }

    let status_u16 = status.as_u16();
    if status == StatusCode::PRECONDITION_FAILED || code == "PreconditionFailed" {
        return Some(S3Error::PreconditionFailed {
            status: status_u16,
            code,
            message,
        });
    }
    if status == StatusCode::RANGE_NOT_SATISFIABLE || code == "InvalidRange" {
        return Some(S3Error::RangeNotSatisfiable {
            status: status_u16,
            message,
        });
    }
    Some(S3Error::HttpStatus {
        status: status_u16,
        code,
        message,
        retry_after,
    })
}

fn parse_initiate_multipart_upload_xml(xml: &str) -> Result<String, S3Error> {
    let mut reader = Reader::from_str(xml);
    let mut in_upload_id = false;
    let mut upload_id = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                if e.local_name().as_ref() == "UploadId" {
                    in_upload_id = true;
                }
            }
            Ok(Event::End(ref e)) => {
                if e.local_name().as_ref() == "UploadId" {
                    in_upload_id = false;
                }
            }
            Ok(ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_))) => {
                if in_upload_id {
                    append_xml_event_text(&mut upload_id, &ev)?;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(S3Error::Protocol(format!(
                    "failed parsing InitiateMultipartUploadResult XML: {e}"
                )));
            }
            _ => {}
        }
    }

    let trimmed = upload_id.trim();
    if trimmed.is_empty() {
        return Err(S3Error::Protocol(
            "CreateMultipartUpload response missing <UploadId>".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_complete_multipart_xml(xml: &str) -> Result<String, S3Error> {
    let mut reader = Reader::from_str(xml);
    let mut in_etag = false;
    let mut etag = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                if e.local_name().as_ref() == "ETag" {
                    in_etag = true;
                }
            }
            Ok(Event::End(ref e)) => {
                if e.local_name().as_ref() == "ETag" {
                    in_etag = false;
                }
            }
            Ok(ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_))) => {
                if in_etag {
                    append_xml_event_text(&mut etag, &ev)?;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(S3Error::Protocol(format!(
                    "failed parsing CompleteMultipartUploadResult XML: {e}"
                )));
            }
            _ => {}
        }
    }

    normalize_etag(&etag)
}

fn parse_list_objects_v2_xml(xml: &str) -> Result<ListObjectsV2Output, S3Error> {
    let mut reader = Reader::from_str(xml);
    let mut objects = Vec::new();
    let mut is_truncated = false;
    let mut next_continuation_token: Option<String> = None;

    let mut in_contents = false;
    let mut current_tag = String::new();
    let mut text_buf = String::new();

    let mut cur_key = String::new();
    let mut cur_size: u64 = 0;
    let mut cur_etag: Option<String> = None;
    let mut cur_last_modified: Option<SystemTime> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.local_name().as_ref().to_string();
                if name == "Contents" {
                    in_contents = true;
                    cur_key.clear();
                    cur_size = 0;
                    cur_etag = None;
                    cur_last_modified = None;
                } else {
                    current_tag = name;
                    text_buf.clear();
                }
            }
            Ok(Event::End(ref e)) => {
                let name = e.local_name().as_ref().to_string();
                if name == "Contents" {
                    in_contents = false;
                    if !cur_key.is_empty() {
                        let last_modified = cur_last_modified.take().ok_or_else(|| {
                            S3Error::Protocol(format!(
                                "missing <LastModified> in ListObjectsV2 entry for key {cur_key:?}"
                            ))
                        })?;
                        objects.push(S3ListedObject {
                            key: std::mem::take(&mut cur_key),
                            size: cur_size,
                            etag: cur_etag.take(),
                            last_modified,
                        });
                    }
                } else if in_contents {
                    match name.as_str() {
                        "Key" => cur_key = std::mem::take(&mut text_buf),
                        "Size" => {
                            cur_size = text_buf.trim().parse::<u64>().map_err(|_| {
                                S3Error::Protocol(format!(
                                    "invalid <Size> in ListObjectsV2: {text_buf:?}"
                                ))
                            })?;
                        }
                        "ETag" => {
                            if !text_buf.trim().is_empty() {
                                cur_etag = Some(normalize_etag(&text_buf)?);
                            }
                        }
                        "LastModified" => {
                            let dt =
                                DateTime::parse_from_rfc3339(text_buf.trim()).map_err(|_| {
                                    S3Error::Protocol(format!(
                                        "invalid <LastModified> in ListObjectsV2: {text_buf:?}"
                                    ))
                                })?;
                            cur_last_modified = Some(SystemTime::from(dt.with_timezone(&Utc)));
                        }
                        _ => {}
                    }
                    text_buf.clear();
                    current_tag.clear();
                } else {
                    match name.as_str() {
                        "IsTruncated" => {
                            is_truncated = text_buf.trim().eq_ignore_ascii_case("true");
                        }
                        "NextContinuationToken" => {
                            let tok = text_buf.trim();
                            if !tok.is_empty() {
                                next_continuation_token = Some(tok.to_string());
                            }
                        }
                        _ => {}
                    }
                    text_buf.clear();
                    current_tag.clear();
                }
            }
            Ok(ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_))) => {
                if !current_tag.is_empty() {
                    append_xml_event_text(&mut text_buf, &ev)?;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(S3Error::Protocol(format!(
                    "failed parsing ListObjectsV2 XML: {e}"
                )));
            }
            _ => {}
        }
    }

    if is_truncated && next_continuation_token.is_none() {
        return Err(S3Error::Protocol(
            "ListObjectsV2 returned IsTruncated=true without NextContinuationToken".to_string(),
        ));
    }
    if !is_truncated {
        next_continuation_token = None;
    }

    Ok(ListObjectsV2Output {
        objects,
        is_truncated,
        next_continuation_token,
    })
}

fn parse_delete_objects_xml(xml: &str) -> Result<DeleteObjectsOutput, S3Error> {
    let mut reader = Reader::from_str(xml);
    let mut out = DeleteObjectsOutput::default();

    let mut section = "";
    let mut current_tag = String::new();
    let mut text_buf = String::new();

    let mut err_key = String::new();
    let mut err_code = String::new();
    let mut err_msg = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(ref e)) => {
                let name = e.local_name().as_ref().to_string();
                if section.is_empty() && name == "Deleted" {
                    section = "Deleted";
                } else if section.is_empty() && name == "Error" {
                    section = "Error";
                    err_key.clear();
                    err_code.clear();
                    err_msg.clear();
                } else {
                    current_tag = name;
                    text_buf.clear();
                }
            }
            Ok(Event::End(ref e)) => {
                let name = e.local_name().as_ref().to_string();
                if section == "Deleted" && name == "Deleted" {
                    section = "";
                } else if section == "Error" && name == "Error" {
                    section = "";
                    out.errors.push(DeleteObjectError {
                        key: std::mem::take(&mut err_key),
                        code: std::mem::take(&mut err_code),
                        message: std::mem::take(&mut err_msg),
                    });
                } else if section == "Deleted" && name == "Key" {
                    out.deleted.push(std::mem::take(&mut text_buf));
                    current_tag.clear();
                } else if section == "Error" {
                    match name.as_str() {
                        "Key" => err_key = std::mem::take(&mut text_buf),
                        "Code" => err_code = std::mem::take(&mut text_buf),
                        "Message" => err_msg = std::mem::take(&mut text_buf),
                        _ => {}
                    }
                    text_buf.clear();
                    current_tag.clear();
                } else {
                    text_buf.clear();
                    current_tag.clear();
                }
            }
            Ok(ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_))) => {
                if !current_tag.is_empty() {
                    append_xml_event_text(&mut text_buf, &ev)?;
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(S3Error::Protocol(format!(
                    "failed parsing DeleteResult XML: {e}"
                )));
            }
            _ => {}
        }
    }

    Ok(out)
}

// ============================================================================
// RFC 0006 Section 6.1 Provider Qualification Test Suite
// ============================================================================

/// Result of [`run_s3_provider_qualification`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S3QualificationReport {
    /// Whether the backend enforced conditional `PutObject` headers (`If-None-Match: *` / `If-Match`).
    /// `false` when the backend returned `501 NotImplemented` (e.g. Backblaze B2), in which case
    /// key-management commands automatically fall back to `HeadObject` pre-checks.
    pub conditional_put: bool,
}

/// Automated S3 Provider Qualification Suite (RFC 0006 Section 6.1).
///
/// Proves that the target S3 backend genuinely enforces:
/// 1. `PutObject` `If-None-Match: *` -> `412 Precondition Failed` on existing key, and `If-Match`
///    CAS (`412` on stale ETag, `200` on live ETag) -- or if the provider explicitly returns
///    `501 NotImplemented` (e.g. Backblaze B2), records `conditional_put = false` and verifies
///    unconditional `PutObject` + ETag updates instead.
/// 2. `GetObject` `Range` + `If-Match` -> `206` on live ETag, `412` on stale ETag, `416` on OOB range.
/// 3. `HeadObject` metadata & `404` -> `None`.
/// 4. Equal-size non-final multipart upload (`K = 5` `LCB2` records = `5_243_080` B/part >= 5 MiB)
///    + `CompleteMultipartUpload` + `AbortMultipartUpload`.
/// 5. Paginated `ListObjectsV2` (`IsTruncated` + `continuation-token`).
/// 6. `DeleteObjects` (`Content-MD5` + zero partial `<Error>`).
pub async fn run_s3_provider_qualification(
    client: &S3Client,
    key_prefix: &str,
) -> Result<S3QualificationReport> {
    let prefix = key_prefix.trim_matches('/');
    let qualify_key = |suffix: &str| {
        if prefix.is_empty() {
            suffix.to_string()
        } else {
            format!("{prefix}/{suffix}")
        }
    };

    let run_id = uuid::Uuid::now_v7();
    let base_prefix = qualify_key(&format!("qualify-{run_id}"));
    let cas_key = format!("{base_prefix}/cas.bin");
    let mpu_key = format!("{base_prefix}/mpu.bin");
    let abort_key = format!("{base_prefix}/abort.bin");

    let mut open_mpu: Option<(String, String)> = None;
    let res: Result<S3QualificationReport> = async {
        let v2_bytes = Bytes::from_static(b"0123456789abcdef");
        let stale_etag = "\"00000000000000000000000000000000\"";

        // 1-4. Try strict conditional PutObject first; fall back automatically only on explicit 501 NotImplemented.
        let (put2, conditional_put) = match client
            .put_object(
                &cas_key,
                Bytes::from_static(b"v1-payload-bytes"),
                Some("application/octet-stream"),
                PutCondition::IfNoneMatchStar,
            )
            .await
        {
            Ok(put1) => {
                // 2. Second PutObject If-None-Match: * MUST fail with 412 Precondition Failed
                let dup_err = client
                    .put_object(
                        &cas_key,
                        Bytes::from_static(b"overwrite-attempt"),
                        None,
                        PutCondition::IfNoneMatchStar,
                    )
                    .await
                    .err()
                    .context("qualification: provider ignored If-None-Match: * on existing key!")?;
                if !dup_err.is_precondition_failed() {
                    bail!(
                        "qualification: expected 412 PreconditionFailed for If-None-Match: *, got {dup_err}"
                    );
                }

                // 3. PutObject with stale If-Match MUST fail with 412
                let stale_err = client
                    .put_object(
                        &cas_key,
                        Bytes::from_static(b"stale-cas"),
                        None,
                        PutCondition::IfMatch(stale_etag.to_string()),
                    )
                    .await
                    .err()
                    .context("qualification: provider ignored stale If-Match on PutObject!")?;
                if !stale_err.is_precondition_failed() {
                    bail!(
                        "qualification: expected 412 PreconditionFailed for stale If-Match, got {stale_err}"
                    );
                }

                // 4. PutObject with live If-Match succeeds
                let put2 = client
                    .put_object(
                        &cas_key,
                        v2_bytes.clone(),
                        Some("application/octet-stream"),
                        PutCondition::IfMatch(put1.etag.clone()),
                    )
                    .await
                    .context("qualification: PutObject with live If-Match failed")?;
                (put2, true)
            }
            Err(err) if err.is_not_implemented() => {
                tracing::warn!(
                    bucket = client.bucket(),
                    "S3 provider returned 501 NotImplemented for conditional PutObject; \
                     qualifying with unconditional PutObject (enable bucket versioning)"
                );
                let _put1 = client
                    .put_object(
                        &cas_key,
                        Bytes::from_static(b"v1-payload-bytes"),
                        Some("application/octet-stream"),
                        PutCondition::None,
                    )
                    .await
                    .context("qualification: initial unconditional PutObject failed")?;
                let put2 = client
                    .put_object(
                        &cas_key,
                        v2_bytes.clone(),
                        Some("application/octet-stream"),
                        PutCondition::None,
                    )
                    .await
                    .context("qualification: unconditional overwrite PutObject failed")?;
                (put2, false)
            }
            Err(err) => {
                return Err(anyhow::Error::new(err))
                    .context("qualification: initial PutObject If-None-Match: * failed");
            }
        };

        // 5. GetObject Range + live If-Match -> 206 Partial Content
        let got_range = client
            .get_object(&cas_key, Some("bytes=2-5"), Some(&put2.etag))
            .await
            .context("qualification: GetObject Range + If-Match failed")?;
        if got_range.status != StatusCode::PARTIAL_CONTENT {
            bail!("qualification: expected 206, got {}", got_range.status);
        }
        let cr = got_range
            .content_range
            .context("qualification: Range GET missing Content-Range")?;
        if cr.start != 2 || cr.end_inclusive != 5 || cr.total != 16 {
            bail!("qualification: unexpected Content-Range {cr:?}");
        }
        let slice = got_range
            .into_bytes_bounded(64)
            .await
            .context("qualification: reading Range slice failed")?;
        if slice.as_ref() != b"2345" {
            bail!("qualification: unexpected Range bytes {slice:?}");
        }

        // 6. GetObject Range + stale If-Match -> 412
        let get_stale = client
            .get_object(&cas_key, Some("bytes=0-3"), Some(stale_etag))
            .await
            .err()
            .context("qualification: provider ignored stale If-Match on GetObject!")?;
        if !get_stale.is_precondition_failed() {
            bail!("qualification: expected 412 for GetObject stale If-Match, got {get_stale}");
        }

        // 7. GetObject out-of-bounds Range -> 416
        let get_oob = client
            .get_object(&cas_key, Some("bytes=100-200"), None)
            .await
            .err()
            .context("qualification: provider did not return 416 for OOB range!")?;
        if !get_oob.is_range_not_satisfiable() {
            bail!("qualification: expected 416 for OOB range, got {get_oob}");
        }

        // 8. HeadObject existing & missing
        let head = client
            .head_object(&cas_key)
            .await
            .context("qualification: HeadObject failed")?
            .context("qualification: HeadObject returned None for existing key")?;
        if head.content_length != 16 {
            bail!(
                "qualification: HeadObject content_length {} != 16",
                head.content_length
            );
        }
        if client
            .head_object(&format!("{base_prefix}/does-not-exist"))
            .await
            .context("qualification: HeadObject missing key failed")?
            .is_some()
        {
            bail!("qualification: HeadObject returned Some for missing key");
        }

        // 9. Equal-size non-final multipart upload (K = 5 LCB2 records = 5_243_080 B >= 5 MiB)
        let non_final_len = (5 * LCB2_FULL_RECORD_BYTES) as usize;
        let p1_bytes = Bytes::from(vec![0xAAu8; non_final_len]);
        let p2_bytes = Bytes::from(vec![0xBBu8; non_final_len]);
        let p3_bytes = Bytes::from(vec![0xCCu8; 256]);
        let upload_id = client
            .create_multipart_upload(&mpu_key, Some("application/octet-stream"))
            .await
            .context("qualification: CreateMultipartUpload failed")?;
        open_mpu = Some((mpu_key.clone(), upload_id.clone()));
        let c1 = client
            .upload_part(&mpu_key, &upload_id, 1, p1_bytes)
            .await
            .context("qualification: UploadPart 1 failed")?;
        let c2 = client
            .upload_part(&mpu_key, &upload_id, 2, p2_bytes)
            .await
            .context("qualification: UploadPart 2 failed")?;
        let c3 = client
            .upload_part(&mpu_key, &upload_id, 3, p3_bytes)
            .await
            .context("qualification: UploadPart 3 failed")?;
        let _completed = client
            .complete_multipart_upload(&mpu_key, &upload_id, &[c1, c2, c3])
            .await
            .context("qualification: CompleteMultipartUpload failed")?;
        open_mpu = None;

        let mpu_head = client
            .head_object(&mpu_key)
            .await
            .context("qualification: HeadObject on completed MPU failed")?
            .context("qualification: completed MPU missing")?;
        let expected_mpu_len = (non_final_len as u64) * 2 + 256;
        if mpu_head.content_length != expected_mpu_len {
            bail!(
                "qualification: completed MPU length {} != {expected_mpu_len}",
                mpu_head.content_length
            );
        }

        // 10. AbortMultipartUpload (+ idempotent second abort tolerating NoSuchUpload)
        let abort_uid = client
            .create_multipart_upload(&abort_key, None)
            .await
            .context("qualification: CreateMultipartUpload for abort failed")?;
        open_mpu = Some((abort_key.clone(), abort_uid.clone()));
        client
            .abort_multipart_upload(&abort_key, &abort_uid)
            .await
            .context("qualification: AbortMultipartUpload failed")?;
        open_mpu = None;
        client
            .abort_multipart_upload(&abort_key, &abort_uid)
            .await
            .context("qualification: second AbortMultipartUpload should tolerate NoSuchUpload")?;

        // 11. ListObjectsV2 pagination with max_keys = 1
        let mut listed_keys = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0usize;
        loop {
            let page = client
                .list_objects_v2(&format!("{base_prefix}/"), cursor.as_deref(), 1)
                .await
                .context("qualification: ListObjectsV2 failed")?;
            pages += 1;
            for obj in page.objects {
                listed_keys.push(obj.key);
            }
            if !page.is_truncated {
                break;
            }
            cursor = page.next_continuation_token;
            if cursor.is_none() || pages > 10 {
                bail!("qualification: ListObjectsV2 truncated without valid continuation token");
            }
        }
        listed_keys.sort();
        let mut expected_keys = vec![cas_key.clone(), mpu_key.clone()];
        expected_keys.sort();
        if listed_keys != expected_keys {
            bail!(
                "qualification: ListObjectsV2 keys mismatch: got {listed_keys:?}, expected {expected_keys:?}"
            );
        }

        // 12. DeleteObjects (with Content-MD5) cleans up all qualification objects
        let del = client
            .delete_objects(&expected_keys)
            .await
            .context("qualification: DeleteObjects failed")?;
        if !del.errors.is_empty() {
            bail!(
                "qualification: DeleteObjects reported errors: {:?}",
                del.errors
            );
        }
        for k in &expected_keys {
            if client.head_object(k).await?.is_some() {
                bail!("qualification: key {k} still exists after DeleteObjects");
            }
        }
        Ok(S3QualificationReport { conditional_put })
    }
    .await;

    if res.is_err() {
        // Best-effort cleanup so failed probes never strand billable MPUs or stray objects.
        if let Some((k, uid)) = open_mpu {
            let _ = client.abort_multipart_upload(&k, &uid).await;
        }
        let _ = client.delete_objects(&[cas_key, mpu_key, abort_key]).await;
    }

    res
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

    #[test]
    fn url_builder_handles_path_style_and_virtual_host_and_rfc3986_encoding() -> Result<()> {
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let base_cfg = S3StoreConfig {
            endpoint: "https://s3.us-east-1.amazonaws.com".to_string(),
            region: S3Region::try_new("us-east-1")?,
            bucket: S3Bucket::try_new("my-vault-bucket")?,
            prefix: S3Prefix::try_new("prod")?,
            path_style: true,
            allow_insecure_http: false,
            upload_cutoff_bytes: None,
            chunks_per_part: None,
            provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
            provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            sse: S3SseMode::None,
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
            access_key_id: SecretString::from("AKIA".to_string()),
            access_key_id_path: None,
            secret_access_key: SecretString::from("SECRET".to_string()),
            secret_access_key_path: None,
            session_token: None,
            session_token_path: None,
        };

        let path_client = S3Client::new(&base_cfg, &creds)?;
        let (url, host) = path_client.build_request_url_and_host(
            Some("prod/blobs/aa/bb/id"),
            &[("continuation-token", "a/b+c=d"), ("list-type", "2")],
        )?;
        assert_eq!(host, "s3.us-east-1.amazonaws.com");
        assert_eq!(
            url,
            "https://s3.us-east-1.amazonaws.com/my-vault-bucket/prod/blobs/aa/bb/id?continuation-token=a%2Fb%2Bc%3Dd&list-type=2"
        );

        let mut vhost_cfg = base_cfg;
        vhost_cfg.path_style = false;
        let vhost_client = S3Client::new(&vhost_cfg, &creds)?;
        let (vurl, vhost) =
            vhost_client.build_request_url_and_host(Some("prod/keys/gen-1.age"), &[])?;
        assert_eq!(vhost, "my-vault-bucket.s3.us-east-1.amazonaws.com");
        assert_eq!(
            vurl,
            "https://my-vault-bucket.s3.us-east-1.amazonaws.com/prod/keys/gen-1.age"
        );
        Ok(())
    }

    #[test]
    fn normalize_etag_rejects_weak_etags_and_list_v2_fails_closed_on_bad_xml() {
        assert!(normalize_etag("W/\"abc123\"").is_err());
        assert!(normalize_etag("w/\"abc123\"").is_err());
        assert_eq!(
            normalize_etag("\"abc123\"").ok().as_deref(),
            Some("\"abc123\"")
        );

        // Missing <LastModified> must fail closed (never UNIX_EPOCH)
        let missing_lm = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k1</Key><Size>10</Size></Contents></ListBucketResult>"#;
        assert!(parse_list_objects_v2_xml(missing_lm).is_err());

        // Unparseable <LastModified> must fail closed
        let bad_lm = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>k1</Key><Size>10</Size><LastModified>not-a-date</LastModified></Contents></ListBucketResult>"#;
        assert!(parse_list_objects_v2_xml(bad_lm).is_err());

        // IsTruncated=true without NextContinuationToken must fail closed
        let missing_tok = r#"<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>k1</Key><Size>10</Size><LastModified>2026-12-15T00:00:00Z</LastModified></Contents></ListBucketResult>"#;
        assert!(parse_list_objects_v2_xml(missing_tok).is_err());
    }

    #[tokio::test]
    async fn conditional_put_object_does_not_retry_on_ambiguous_500() -> Result<()> {
        let mock = crate::mock_s3::MockS3Server::start("cond-no-retry").await?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let cfg = S3StoreConfig {
            endpoint: mock.endpoint(),
            region: S3Region::try_new("us-east-1")?,
            bucket: S3Bucket::try_new(mock.bucket())?,
            prefix: S3Prefix::try_new("prod")?,
            path_style: true,
            allow_insecure_http: true,
            upload_cutoff_bytes: None,
            chunks_per_part: None,
            provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
            provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            sse: S3SseMode::None,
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
            access_key_id: SecretString::from("AKIA".to_string()),
            access_key_id_path: None,
            secret_access_key: SecretString::from("SECRET".to_string()),
            secret_access_key_path: None,
            session_token: None,
            session_token_path: None,
        };
        let client = S3Client::new(&cfg, &creds)?;

        mock.reset_request_count();
        mock.inject_next_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "ambiguous",
        );
        let Err(err) = client
            .put_object(
                "prod/keys/gen-1.age",
                Bytes::from_static(b"envelope"),
                None,
                PutCondition::IfNoneMatchStar,
            )
            .await
        else {
            anyhow::bail!("conditional PutObject must not retry on ambiguous 500");
        };
        assert!(matches!(err, S3Error::HttpStatus { status: 500, .. }));
        assert_eq!(
            mock.request_count(),
            1,
            "conditional PutObject must issue strictly 1 attempt on ambiguous 500 (zero retries)"
        );
        Ok(())
    }
}
