//! The contents of an object while they arrive, and how long that may take.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::TryStreamExt as _;
use tokio::io::{AsyncRead, ReadBuf};
use tokio_util::io::StreamReader;

use crate::error::S3Error;
use crate::etag::ETag;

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

/// Output of `GetObject` (metadata + streaming body).
pub struct GetObjectOutput {
    pub etag: Option<ETag>,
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

impl GetObjectOutput {
    pub(crate) fn new(
        etag: Option<ETag>,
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
    pub(crate) fn with_stream_deadline(mut self, timeout: Duration) -> Self {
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

#[cfg(test)]
mod tests {
    use super::*;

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
