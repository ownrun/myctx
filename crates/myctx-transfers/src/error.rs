use myctx_database::ServiceError;
use myctx_types::blob::BlobError;
use myctx_types::{AuditReasonError, RecordTextError, UploadFilenameError, format_bytes};
use serde::Serialize;
use serde_json::Value;

/// Stable machine-readable reasons returned to upload clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UploadErrorCode {
    AlreadyCommitted,
    ChecksumMismatch,
    CompletionInProgress,
    GenerationRevoked,
    IncompleteUpload,
    InvalidPartLength,
    InvalidPartNumber,
    LeaseExpired,
    MultipartUnsupportedStore,
    OutOfOrderPart,
    PartAlreadyUploaded,
    PartInFlight,
    TooManyOpenUploads,
    UploadAborted,
    UploadConflict,
    UploadInitializing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadErrorKind {
    InvalidInput,
    Conflict,
    LimitExceeded,
    ChecksumMismatch,
}

impl UploadErrorCode {
    pub fn kind(self) -> UploadErrorKind {
        match self {
            Self::InvalidPartLength
            | Self::InvalidPartNumber
            | Self::IncompleteUpload
            | Self::MultipartUnsupportedStore => UploadErrorKind::InvalidInput,
            Self::ChecksumMismatch => UploadErrorKind::ChecksumMismatch,
            Self::TooManyOpenUploads => UploadErrorKind::LimitExceeded,
            Self::AlreadyCommitted
            | Self::CompletionInProgress
            | Self::GenerationRevoked
            | Self::LeaseExpired
            | Self::OutOfOrderPart
            | Self::PartAlreadyUploaded
            | Self::PartInFlight
            | Self::UploadAborted
            | Self::UploadConflict
            | Self::UploadInitializing => UploadErrorKind::Conflict,
        }
    }
}

/// Why a file did not get in or out.
#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error(transparent)]
    Database(#[from] ServiceError),
    /// The store of the contents.
    #[error(transparent)]
    Store(#[from] BlobError),
    #[error("{0}")]
    Invalid(String),
    /// The connection broke before everything was here. The client did nothing wrong.
    #[error("{0}")]
    Interrupted(String),
    #[error("{0}")]
    NotFound(String),
    /// It was there, but its time is over.
    #[error("{0}")]
    Ended(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    TooLarge(String),
    #[error("{0}")]
    WrongFileType(String),
    /// Too many at once. It works again after a while.
    #[error("{0}")]
    LimitReached(String),
    /// The server or the store is busy or stops.
    #[error("{0}")]
    Unavailable(String),
    #[error("internal error")]
    Internal(#[from] anyhow::Error),
}

impl TransferError {
    pub fn file_too_large(limit: u64) -> Self {
        Self::TooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(limit)
        ))
    }
}

macro_rules! invalid_from {
    ($($err:ty),* $(,)?) => {
        $(
            impl From<$err> for TransferError {
                fn from(err: $err) -> Self {
                    Self::Invalid(err.to_string())
                }
            }
        )*
    };
}

invalid_from!(AuditReasonError, RecordTextError, UploadFilenameError);

/// Error returned by resumable multipart upload operations.
#[derive(Debug, thiserror::Error)]
pub enum UploadError {
    #[error("{message}")]
    Coded {
        code: UploadErrorCode,
        message: String,
        details: Option<Value>,
    },

    #[error(transparent)]
    Transfer(#[from] TransferError),
}

impl UploadError {
    pub fn coded(code: UploadErrorCode, message: impl Into<String>) -> Self {
        Self::Coded {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn coded_with_details(
        code: UploadErrorCode,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        Self::Coded {
            code,
            message: message.into(),
            details: Some(details),
        }
    }
}

macro_rules! transfer_from {
    ($($err:ty),* $(,)?) => {
        $(
            impl From<$err> for UploadError {
                fn from(err: $err) -> Self {
                    Self::Transfer(err.into())
                }
            }
        )*
    };
}

transfer_from!(
    ServiceError,
    BlobError,
    anyhow::Error,
    AuditReasonError,
    RecordTextError,
    UploadFilenameError,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_error_codes_map_to_expected_kinds_and_wire_names() -> anyhow::Result<()> {
        use crate::error::UploadErrorCode::*;

        let cases = [
            (
                AlreadyCommitted,
                UploadErrorKind::Conflict,
                "ALREADY_COMMITTED",
            ),
            (
                ChecksumMismatch,
                UploadErrorKind::ChecksumMismatch,
                "CHECKSUM_MISMATCH",
            ),
            (
                CompletionInProgress,
                UploadErrorKind::Conflict,
                "COMPLETION_IN_PROGRESS",
            ),
            (
                GenerationRevoked,
                UploadErrorKind::Conflict,
                "GENERATION_REVOKED",
            ),
            (
                IncompleteUpload,
                UploadErrorKind::InvalidInput,
                "INCOMPLETE_UPLOAD",
            ),
            (
                InvalidPartLength,
                UploadErrorKind::InvalidInput,
                "INVALID_PART_LENGTH",
            ),
            (
                InvalidPartNumber,
                UploadErrorKind::InvalidInput,
                "INVALID_PART_NUMBER",
            ),
            (LeaseExpired, UploadErrorKind::Conflict, "LEASE_EXPIRED"),
            (
                MultipartUnsupportedStore,
                UploadErrorKind::InvalidInput,
                "MULTIPART_UNSUPPORTED_STORE",
            ),
            (
                OutOfOrderPart,
                UploadErrorKind::Conflict,
                "OUT_OF_ORDER_PART",
            ),
            (
                PartAlreadyUploaded,
                UploadErrorKind::Conflict,
                "PART_ALREADY_UPLOADED",
            ),
            (PartInFlight, UploadErrorKind::Conflict, "PART_IN_FLIGHT"),
            (
                TooManyOpenUploads,
                UploadErrorKind::LimitExceeded,
                "TOO_MANY_OPEN_UPLOADS",
            ),
            (UploadAborted, UploadErrorKind::Conflict, "UPLOAD_ABORTED"),
            (UploadConflict, UploadErrorKind::Conflict, "UPLOAD_CONFLICT"),
            (
                UploadInitializing,
                UploadErrorKind::Conflict,
                "UPLOAD_INITIALIZING",
            ),
        ];

        // Exhaustiveness guard: adding a new `UploadErrorCode` variant fails compilation here.
        let verify_code = |code: UploadErrorCode| match code {
            AlreadyCommitted
            | ChecksumMismatch
            | CompletionInProgress
            | GenerationRevoked
            | IncompleteUpload
            | InvalidPartLength
            | InvalidPartNumber
            | LeaseExpired
            | MultipartUnsupportedStore
            | OutOfOrderPart
            | PartAlreadyUploaded
            | PartInFlight
            | TooManyOpenUploads
            | UploadAborted
            | UploadConflict
            | UploadInitializing => {}
        };

        assert_eq!(cases.len(), 16);
        cases.into_iter().try_for_each(|(code, kind, wire)| {
            verify_code(code);
            assert_eq!(code.kind(), kind);
            assert_eq!(serde_json::to_string(&code)?, format!("\"{wire}\""));
            anyhow::Ok(())
        })
    }

    #[test]
    fn upload_error_display_and_app_conversion_preserve_messages() {
        let coded = UploadError::coded(UploadErrorCode::UploadAborted, "Session aborted.");
        assert_eq!(coded.to_string(), "Session aborted.");

        let detailed = UploadError::coded_with_details(
            UploadErrorCode::OutOfOrderPart,
            "Expected part 2.",
            serde_json::json!({ "next_part_number": 2 }),
        );
        assert_eq!(detailed.to_string(), "Expected part 2.");
        assert!(matches!(
            detailed,
            UploadError::Coded {
                code: UploadErrorCode::OutOfOrderPart,
                details: Some(_),
                ..
            }
        ));

        let wrapped = UploadError::from(ServiceError::NotFound("Missing upload.".into()));
        assert_eq!(wrapped.to_string(), "Missing upload.");
        assert!(matches!(
            wrapped,
            UploadError::Transfer(TransferError::Database(ServiceError::NotFound(_)))
        ));
    }
}
