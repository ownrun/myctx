use myctx_core::error::AppError;
use myctx_types::blob::BlobError;
use myctx_types::{
    AuditReasonError, MimeTypeError, Sha256HexError, ShortDescriptionError, UploadFilenameError,
    ValidationError,
};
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
    App(#[from] AppError),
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

impl From<sqlx::Error> for UploadError {
    fn from(err: sqlx::Error) -> Self {
        Self::App(AppError::from_sqlx(err))
    }
}

impl From<anyhow::Error> for UploadError {
    fn from(err: anyhow::Error) -> Self {
        Self::App(AppError::Internal(err))
    }
}

impl From<BlobError> for UploadError {
    fn from(err: BlobError) -> Self {
        Self::App(AppError::from(err))
    }
}

impl From<std::io::Error> for UploadError {
    fn from(err: std::io::Error) -> Self {
        Self::App(AppError::Io(err))
    }
}

impl From<ValidationError> for UploadError {
    fn from(err: ValidationError) -> Self {
        Self::App(AppError::Validation(err))
    }
}

macro_rules! impl_from_validation_error {
    ($($err:ty),* $(,)?) => {
        $(
            impl From<$err> for UploadError {
                fn from(err: $err) -> Self {
                    Self::App(AppError::from(err))
                }
            }
        )*
    };
}

impl_from_validation_error!(
    AuditReasonError,
    MimeTypeError,
    Sha256HexError,
    ShortDescriptionError,
    UploadFilenameError,
);
