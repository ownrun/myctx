//! Why a request to S3 failed, and whether it may be sent again.

use std::time::Duration;

use http::StatusCode;

use crate::byte_range::{ByteRange, ContentRangeHeader};
use crate::etag::ETagError;

/// Structured S3 transport / protocol error.
#[derive(Debug, thiserror::Error)]
pub enum S3Error {
    #[error("S3 object not found: {key}")]
    NotFound { key: String },

    #[error("S3 precondition failed (HTTP {status}): {message}")]
    PreconditionFailed { status: u16, message: String },

    #[error("S3 range not satisfiable (HTTP {status}): {message}")]
    RangeNotSatisfiable { status: u16, message: String },

    #[error("S3 error (HTTP {status}, {}): {message}", code.as_ref().map_or("without a code of S3".to_string(), |code| format!("code={code}")))]
    HttpStatus {
        status: u16,
        /// Missing if the answer has no error XML of S3. Then it may be from a proxy.
        code: Option<String>,
        message: String,
        retry_after: Option<Duration>,
    },

    #[error("S3 protocol error: {0}")]
    Protocol(String),

    #[error("S3 sent an ETag that cannot be used")]
    ETag(#[from] ETagError),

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
            || matches!(self, Self::HttpStatus { code, .. } if code.as_deref() == Some("NoSuchUpload"))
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
                if *status == StatusCode::NOT_IMPLEMENTED.as_u16() || code.as_deref() == Some("NotImplemented")
        )
    }

    pub(crate) fn is_retryable(&self) -> bool {
        match self {
            Self::HttpStatus { status, code, .. } => {
                matches!(*status, 429 | 500 | 502 | 503 | 504)
                    || matches!(
                        code.as_deref(),
                        Some(
                            "SlowDown" | "InternalError" | "ServiceUnavailable" | "RequestTimeout"
                        )
                    )
            }
            Self::Transport(err) => err.is_timeout() || err.is_connect() || err.is_request(),
            Self::NotFound { .. }
            | Self::PreconditionFailed { .. }
            | Self::RangeNotSatisfiable { .. }
            | Self::Protocol(_)
            | Self::ETag(_)
            | Self::OtherRange { .. }
            | Self::ReadXml(_)
            | Self::WriteXml(_)
            | Self::Signing(_)
            | Self::AnswerTimeout(_) => false,
        }
    }

    /// Whether a write with a condition can be sent again, because S3 has certainly not done it: S3 wants fewer
    /// requests, or there was no connection. A 503 without a code of S3 can come from a proxy while S3 is still at
    /// work. If S3 has saved the object by then, a second request fails its condition, as if somebody else had written.
    pub(crate) fn is_retryable_for_conditional_write(&self) -> bool {
        match self {
            Self::HttpStatus { status, code, .. } => {
                *status == 429
                    || (*status == 503 && code.is_some())
                    || matches!(code.as_deref(), Some("SlowDown" | "ServiceUnavailable"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_has_the_code_of_s3_if_there_is_one() {
        let text = |code: Option<&str>| {
            S3Error::HttpStatus {
                status: 503,
                code: code.map(str::to_string),
                message: "later".to_string(),
                retry_after: None,
            }
            .to_string()
        };
        assert_eq!(
            text(Some("SlowDown")),
            "S3 error (HTTP 503, code=SlowDown): later"
        );
        assert_eq!(
            text(None),
            "S3 error (HTTP 503, without a code of S3): later"
        );
    }
}
