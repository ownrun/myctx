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
    /// What an answer without success means. `code` is missing if the answer has no error XML of S3. `key` is the object
    /// that the request named.
    pub(crate) fn of_answer(
        status: StatusCode,
        code: Option<String>,
        message: String,
        retry_after: Option<Duration>,
        key: Option<&str>,
    ) -> Self {
        if status == StatusCode::NOT_FOUND
            && matches!(code.as_deref(), None | Some("NoSuchKey" | "NotFound"))
            && let Some(key) = key
        {
            return Self::NotFound {
                key: key.to_string(),
            };
        }
        let code_is = |wanted| code.as_deref() == Some(wanted);
        let status_number = status.as_u16();
        if status == StatusCode::PRECONDITION_FAILED || code_is("PreconditionFailed") {
            return Self::PreconditionFailed {
                status: status_number,
                message,
            };
        }
        if status == StatusCode::RANGE_NOT_SATISFIABLE || code_is("InvalidRange") {
            return Self::RangeNotSatisfiable {
                status: status_number,
                message,
            };
        }
        Self::HttpStatus {
            status: status_number,
            code,
            message,
            retry_after,
        }
    }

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
    /// requests, or there was no connection. Any other 503 can come from a proxy, or while S3 is still at work.
    /// If S3 has saved the object by then, a second request fails its condition, as if somebody else had written.
    pub(crate) fn is_retryable_for_conditional_write(&self) -> bool {
        match self {
            Self::HttpStatus { status, code, .. } => {
                *status == 429 || matches!(code.as_deref(), Some("SlowDown" | "ServiceUnavailable"))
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
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::missing(404, None, Some("file"), "S3 object not found: file")]
    #[case::missing_says_s3(404, Some("NoSuchKey"), Some("file"), "S3 object not found: file")]
    #[case::other_thing_missing(
        404,
        Some("NoSuchUpload"),
        Some("file"),
        "S3 error (HTTP 404, code=NoSuchUpload): m"
    )]
    #[case::empty_code(404, Some(""), Some("file"), "S3 error (HTTP 404, code=): m")]
    #[case::no_object_asked_for(404, None, None, "S3 error (HTTP 404, without a code of S3): m")]
    #[case::missing_after_success(
        200,
        Some("NoSuchKey"),
        Some("file"),
        "S3 error (HTTP 200, code=NoSuchKey): m"
    )]
    #[case::condition(412, None, Some("file"), "S3 precondition failed (HTTP 412): m")]
    #[case::condition_after_success(
        200,
        Some("PreconditionFailed"),
        None,
        "S3 precondition failed (HTTP 200): m"
    )]
    #[case::range(416, None, Some("file"), "S3 range not satisfiable (HTTP 416): m")]
    #[case::range_says_s3(
        400,
        Some("InvalidRange"),
        None,
        "S3 range not satisfiable (HTTP 400): m"
    )]
    fn the_status_and_the_code_say_what_an_answer_means(
        #[case] status: u16,
        #[case] code: Option<&str>,
        #[case] key: Option<&str>,
        #[case] meaning: &str,
    ) -> anyhow::Result<()> {
        let status = StatusCode::from_u16(status)?;
        let code = code.map(str::to_string);
        let error = S3Error::of_answer(status, code, "m".to_string(), None, key);
        assert_eq!(error.to_string(), meaning);
        Ok(())
    }

    #[rstest]
    #[case::too_many_requests(429, None, true)]
    #[case::slow_down(503, Some("SlowDown"), true)]
    #[case::unavailable(503, Some("ServiceUnavailable"), true)]
    #[case::without_a_code(503, None, false)]
    #[case::other_code(503, Some("InternalError"), false)]
    fn a_write_with_a_condition_goes_again_only_if_s3_wants_fewer_requests(
        #[case] status: u16,
        #[case] code: Option<&str>,
        #[case] again: bool,
    ) -> anyhow::Result<()> {
        let status = StatusCode::from_u16(status)?;
        let code = code.map(str::to_string);
        let error = S3Error::of_answer(status, code, "m".to_string(), None, None);
        assert_eq!(error.is_retryable_for_conditional_write(), again);
        Ok(())
    }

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
