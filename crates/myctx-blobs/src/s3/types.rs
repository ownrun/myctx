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

/// Maximum keys allowed per S3 `DeleteObjects` batch.
pub const MAX_DELETE_OBJECTS_BATCH: usize = 1000;

/// Maximum number of parts of one upload.
pub const MAX_UPLOAD_PARTS: u32 = 10_000;

/// Minimum wall-clock deadline applied to streaming `GetObject` downloads (`360 s`).
const MIN_STREAM_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(360);

/// Maximum wall-clock deadline applied to streaming `GetObject` downloads (`4 hours`).
const MAX_STREAM_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(4 * 60 * 60);

/// Minimum throughput floor (`64 KiB/s`) used to scale streaming `GetObject` deadlines
/// when `Content-Length` is known.
const STREAM_DOWNLOAD_MIN_BYTES_PER_SEC: u64 = 64 * 1024;

/// Compute the wall-clock deadline for a streaming `GetObject` download:
/// `max(request_timeout, 360s) + content_length / 64 KiB/s`, clamped to `<= 4 hours`.
fn compute_stream_download_timeout(
    request_timeout: Duration,
    content_length: Option<u64>,
) -> Duration {
    let base = request_timeout.max(MIN_STREAM_DOWNLOAD_TIMEOUT);
    let extra = content_length
        .map(|len| Duration::from_secs(len / STREAM_DOWNLOAD_MIN_BYTES_PER_SEC))
        .unwrap_or(Duration::ZERO);
    base.saturating_add(extra).min(MAX_STREAM_DOWNLOAD_TIMEOUT)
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

/// When a new object may be written. A server may also refuse the condition with 501 or ignore it: see `KeyFiles`.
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

    /// S3 sent other bytes of the object, or the object has another size than the caller knows.
    #[error("S3 Content-Range mismatch: got {found:?} with {length:?} bytes, wanted {wanted:?}")]
    OtherRange {
        wanted: ByteRange,
        found: Option<ContentRangeHeader>,
        length: Option<u64>,
    },

    #[error("S3 sent XML that cannot be read")]
    ReadXml(#[from] quick_xml::DeError),

    #[error("failed to write the XML for S3")]
    WriteXml(#[from] quick_xml::SeError),

    #[error("failed to sign the request to S3")]
    Signing(#[source] Box<dyn std::error::Error + Send + Sync>),

    /// `reqwest` says why only in its own causes.
    #[error("S3 transport error")]
    Transport(#[from] reqwest::Error),

    /// S3 answered, but its answer did not arrive completely in time.
    #[error("S3 answer did not arrive within {0:?}")]
    AnswerTimeout(Duration),
}

impl S3Error {
    pub fn is_no_such_upload(&self) -> bool {
        matches!(self, Self::NotFound { .. })
            || matches!(self, Self::HttpStatus { code, .. } if code == "NoSuchUpload")
    }

    pub(crate) fn is_precondition_failed(&self) -> bool {
        matches!(self, Self::PreconditionFailed { .. })
    }

    pub(crate) fn is_range_not_satisfiable(&self) -> bool {
        matches!(self, Self::RangeNotSatisfiable { .. })
    }

    pub(crate) fn is_not_implemented(&self) -> bool {
        matches!(
            self,
            Self::HttpStatus { status, code, .. }
                if *status == StatusCode::NOT_IMPLEMENTED.as_u16() || code == "NotImplemented"
        )
    }

    pub(crate) fn is_retryable(&self) -> bool {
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
            | Self::OtherRange { .. }
            | Self::ReadXml(_)
            | Self::WriteXml(_)
            | Self::Signing(_)
            | Self::AnswerTimeout(_) => false,
        }
    }

    /// Whether an error is safe to retry on a conditional `PutObject` (`If-None-Match` / `If-Match`):
    /// retries definite pre-commit throttles (`429`/`503` `SlowDown`/`ServiceUnavailable`) and
    /// pre-send TCP connect failures, while NEVER retrying ambiguous transport timeouts/resets
    /// or `500`/`502`/`504` where attempt 1 may have already committed on S3.
    pub(crate) fn is_retryable_for_conditional_write(&self) -> bool {
        match self {
            Self::HttpStatus { status, code, .. } => {
                matches!(*status, 429 | 503)
                    || matches!(code.as_str(), "SlowDown" | "ServiceUnavailable")
            }
            Self::Transport(err) => err.is_connect(),
            _ => false,
        }
    }

    pub(crate) fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::HttpStatus { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

/// Which bytes of an object to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRange {
    /// From the first to the last, both included, of an object that has `total` bytes.
    Span { first: u64, last: u64, total: u64 },
    /// So many at the end of an object of any size.
    Last(u64),
}

impl ByteRange {
    /// Whether S3 sent exactly these bytes. Without a `length`, it did not say how many it sends.
    pub fn is(self, found: ContentRangeHeader, length: Option<u64>) -> bool {
        let sent = found.end_inclusive - found.start + 1;
        length.is_none_or(|length| length == sent)
            && match self {
                Self::Span { first, last, total } => {
                    (found.start, found.end_inclusive, found.total) == (first, last, total)
                }
                Self::Last(count) => sent == count && found.end_inclusive + 1 == found.total,
            }
    }
}

/// The value of the header `Range`.
impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Span { first, last, .. } => write!(f, "bytes={first}-{last}"),
            Self::Last(count) => write!(f, "bytes=-{count}"),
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
}

/// Output of `GetObject` (metadata + streaming body).
pub struct GetObjectOutput {
    pub etag: Option<String>,
    content_length: Option<u64>,
    request_timeout: Duration,
    stream_timeout: Duration,
    response: reqwest::Response,
}

impl fmt::Debug for GetObjectOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetObjectOutput")
            .field("etag", &self.etag)
            .field("content_length", &self.content_length)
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
    pub fn new(
        etag: Option<String>,
        content_length: Option<u64>,
        request_timeout: Duration,
        response: reqwest::Response,
    ) -> Self {
        let stream_timeout = compute_stream_download_timeout(request_timeout, content_length);
        Self {
            etag,
            content_length,
            request_timeout,
            stream_timeout,
            response,
        }
    }

    /// Override the wall-clock deadline enforced by [`Self::into_async_read`].
    #[cfg(test)]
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
        .map_err(|_elapsed| S3Error::AnswerTimeout(body_timeout))?
    }

    /// Convert the streaming HTTP response body into an `AsyncRead + Send` bounded by an
    /// overall wall-clock deadline so slow-drip responses terminate cleanly with `TimedOut`.
    pub fn into_async_read(self) -> Pin<Box<dyn AsyncRead + Send>> {
        let deadline = tokio::time::Instant::now() + self.stream_timeout;
        let byte_stream = self
            .response
            .bytes_stream()
            .map_err(|err| std::io::Error::other(S3Error::Transport(err)));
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
    pub last_modified: SystemTime,
}

/// Single page returned by `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListObjectsV2Output {
    pub objects: Vec<S3ListedObject>,
    /// `None` on the last page.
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

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[test]
    fn a_weak_etag_is_refused() {
        assert!(normalize_etag("W/\"abc123\"").is_err());
        assert!(normalize_etag("w/\"abc123\"").is_err());
        assert_eq!(
            normalize_etag("\"abc123\"").ok().as_deref(),
            Some("\"abc123\"")
        );
    }

    #[rstest]
    #[case::without_quotes("abc", Some("\"abc\""))]
    #[case::empty("", None)]
    #[case::empty_in_quotes("\"\"", None)]
    #[case::control_character("a\tb", None)]
    fn an_etag_gets_quotes_or_is_refused(#[case] raw: &str, #[case] expected: Option<&str>) {
        assert_eq!(normalize_etag(raw).ok().as_deref(), expected);
    }

    #[rstest]
    #[case::whole_file("bytes 0-9/10", Some((0, 9, 10)))]
    #[case::last_byte("bytes 9-9/10", Some((9, 9, 10)))]
    #[case::end_after_the_file("bytes 0-10/10", None)]
    #[case::end_before_the_start("bytes 5-4/10", None)]
    #[case::no_range("bytes */10", None)]
    #[case::no_unit("0-9/10", None)]
    fn a_content_range_must_fit_together(
        #[case] raw: &str,
        #[case] expected: Option<(u64, u64, u64)>,
    ) {
        let read = ContentRangeHeader::parse(raw).ok();
        assert_eq!(read.map(|r| (r.start, r.end_inclusive, r.total)), expected);
    }

    #[rstest]
    #[case::these_bytes("bytes 2-5/16", Some(4), true)]
    #[case::no_length("bytes 2-5/16", None, true)]
    #[case::another_start("bytes 1-5/16", None, false)]
    #[case::another_end("bytes 2-6/16", None, false)]
    #[case::another_size_of_the_object("bytes 2-5/17", Some(4), false)]
    #[case::another_length("bytes 2-5/16", Some(5), false)]
    fn a_span_must_be_what_was_asked_for(
        #[case] sent: &str,
        #[case] length: Option<u64>,
        #[case] expected: bool,
    ) -> Result<(), S3Error> {
        let wanted = ByteRange::Span {
            first: 2,
            last: 5,
            total: 16,
        };
        assert_eq!(
            wanted.is(ContentRangeHeader::parse(sent)?, length),
            expected
        );
        Ok(())
    }

    #[rstest]
    #[case::the_end("bytes 12-15/16", Some(4), true)]
    #[case::the_whole_object("bytes 0-3/4", Some(4), true)]
    #[case::not_the_end("bytes 11-14/16", Some(4), false)]
    #[case::a_smaller_object("bytes 0-2/3", Some(3), false)]
    fn the_last_bytes_must_be_at_the_end(
        #[case] sent: &str,
        #[case] length: Option<u64>,
        #[case] expected: bool,
    ) -> Result<(), S3Error> {
        let found = ContentRangeHeader::parse(sent)?;
        assert_eq!(ByteRange::Last(4).is(found, length), expected);
        Ok(())
    }

    #[test]
    fn compute_stream_download_timeout_scales_with_size_and_clamps() {
        assert_eq!(
            compute_stream_download_timeout(Duration::from_secs(120), None),
            MIN_STREAM_DOWNLOAD_TIMEOUT
        );
        assert_eq!(
            compute_stream_download_timeout(Duration::from_secs(600), None),
            Duration::from_secs(600)
        );
        assert_eq!(
            compute_stream_download_timeout(Duration::from_secs(120), Some(50 * 1024 * 1024)),
            Duration::from_secs(360 + 800)
        );
        assert_eq!(
            compute_stream_download_timeout(
                Duration::from_secs(120),
                Some(10 * 1024 * 1024 * 1024)
            ),
            MAX_STREAM_DOWNLOAD_TIMEOUT
        );
    }
}
