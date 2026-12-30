use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_util::TryStreamExt as _;
use http::StatusCode;
use tokio::io::{AsyncRead, ReadBuf};
use tokio_util::io::StreamReader;

/// Maximum retry attempts for idempotent/buffered S3 operations on transient failures.
pub const MAX_RETRY_ATTEMPTS: usize = 4;

/// Base backoff duration for transient S3 retries (`100 ms`).
pub const BASE_BACKOFF: Duration = Duration::from_millis(100);

/// Cap on Retry-After / backoff delay (`10 s`).
pub const MAX_BACKOFF: Duration = Duration::from_secs(10);

/// Maximum XML error/metadata response body size (`2 MiB`) to prevent OOM from rogue endpoints.
pub const MAX_XML_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum keys allowed per S3 `DeleteObjects` batch.
pub const MAX_DELETE_OBJECTS_BATCH: usize = 1000;

/// Minimum wall-clock deadline applied to streaming `GetObject` downloads (`360 s`).
pub const MIN_STREAM_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(360);

/// Maximum wall-clock deadline applied to streaming `GetObject` downloads (`4 hours`).
pub const MAX_STREAM_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(4 * 60 * 60);

/// Minimum throughput floor (`64 KiB/s`) used to scale streaming `GetObject` deadlines
/// when `Content-Length` is known.
pub const STREAM_DOWNLOAD_MIN_BYTES_PER_SEC: u64 = 64 * 1024;

/// Compute the wall-clock deadline for a streaming `GetObject` download:
/// `max(request_timeout, 360s) + content_length / 64 KiB/s`, clamped to `<= 4 hours`.
pub fn compute_stream_download_timeout(
    request_timeout: Duration,
    content_length: Option<u64>,
) -> Duration {
    let base = request_timeout.max(MIN_STREAM_DOWNLOAD_TIMEOUT);
    let extra = content_length
        .map(|len| Duration::from_secs(len / STREAM_DOWNLOAD_MIN_BYTES_PER_SEC))
        .unwrap_or(Duration::ZERO);
    base.saturating_add(extra).min(MAX_STREAM_DOWNLOAD_TIMEOUT)
}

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

    /// Nothing was sent to S3.
    #[error("S3 key {key} does not belong to a file of this store")]
    OtherKey { key: String },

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

    /// The status of an S3 error answer that has no variant of its own.
    pub fn http_status(&self) -> Option<u16> {
        match self {
            Self::HttpStatus { status, .. } => Some(*status),
            _ => None,
        }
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
            | Self::OtherKey { .. }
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
        let start = start_s.trim().parse::<u64>().map_err(|_not_a_number| {
            S3Error::Protocol(format!("invalid Content-Range start: {raw:?}"))
        })?;
        let end_inclusive = end_s.trim().parse::<u64>().map_err(|_not_a_number| {
            S3Error::Protocol(format!("invalid Content-Range end: {raw:?}"))
        })?;
        let total = total_s.trim().parse::<u64>().map_err(|_not_a_number| {
            S3Error::Protocol(format!("invalid Content-Range total: {raw:?}"))
        })?;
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
    request_timeout: Duration,
    stream_timeout: Duration,
    response: reqwest::Response,
}

pub fn new_get_object_output(
    status: StatusCode,
    etag: Option<String>,
    content_length: Option<u64>,
    content_range: Option<ContentRangeHeader>,
    last_modified: Option<SystemTime>,
    request_timeout: Duration,
    response: reqwest::Response,
) -> GetObjectOutput {
    let stream_timeout = compute_stream_download_timeout(request_timeout, content_length);
    GetObjectOutput {
        status,
        etag,
        content_length,
        content_range,
        last_modified,
        request_timeout,
        stream_timeout,
        response,
    }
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

struct DeadlineReader {
    inner: Pin<Box<dyn AsyncRead + Send>>,
    sleep: Pin<Box<tokio::time::Sleep>>,
    timed_out: bool,
}

impl AsyncRead for DeadlineReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.timed_out || this.sleep.as_mut().poll(cx).is_ready() {
            this.timed_out = true;
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "S3 object stream exceeded overall download deadline",
            )));
        }
        this.inner.as_mut().poll_read(cx, buf)
    }
}

impl GetObjectOutput {
    /// Return the wall-clock deadline enforced by [`Self::into_async_read`].
    pub fn stream_deadline(&self) -> Duration {
        self.stream_timeout
    }

    /// Override the wall-clock deadline enforced by [`Self::into_async_read`].
    pub fn with_stream_deadline(mut self, timeout: Duration) -> Self {
        self.stream_timeout = timeout;
        self
    }

    /// Read the response body into memory, strictly rejecting bodies exceeding `max_bytes`
    /// and bounding the total read duration by the client's `request_timeout`.
    pub async fn into_bytes_bounded(self, max_bytes: usize) -> Result<Bytes, S3Error> {
        let body_timeout = self.request_timeout;
        let content_length = self.content_length;
        let response = self.response;
        if let Some(cl) = content_length
            && cl > max_bytes as u64
        {
            return Err(S3Error::Protocol(format!(
                "S3 response Content-Length {cl} exceeds bound {max_bytes}"
            )));
        }
        tokio::time::timeout(body_timeout, async move {
            let mut out = Vec::with_capacity(
                content_length
                    .and_then(|n| usize::try_from(n).ok())
                    .map_or(0, |n| n.min(max_bytes)),
            );
            let mut stream = response.bytes_stream();
            while let Some(chunk) = stream.try_next().await.map_err(S3Error::Transport)? {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(S3Error::Protocol(format!(
                        "S3 response body exceeded bound {max_bytes} bytes"
                    )));
                }
                out.extend_from_slice(&chunk);
            }
            Ok(Bytes::from(out))
        })
        .await
        .map_err(|_elapsed| {
            S3Error::Protocol(format!(
                "S3 response body read timed out after {}ms",
                body_timeout.as_millis()
            ))
        })?
    }

    /// Convert the streaming HTTP response body into an `AsyncRead + Send` bounded by an
    /// overall wall-clock deadline so slow-drip responses terminate cleanly with `TimedOut`.
    pub fn into_async_read(self) -> Pin<Box<dyn AsyncRead + Send>> {
        let deadline = tokio::time::Instant::now() + self.stream_timeout;
        let byte_stream = self
            .response
            .bytes_stream()
            .map_err(|err| std::io::Error::other(format!("S3 body stream error: {err}")));
        let inner: Pin<Box<dyn AsyncRead + Send>> = Box::pin(StreamReader::new(byte_stream));
        Box::pin(DeadlineReader {
            inner,
            sleep: Box::pin(tokio::time::sleep_until(deadline)),
            timed_out: false,
        })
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
