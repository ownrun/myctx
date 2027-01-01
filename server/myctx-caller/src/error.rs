use std::borrow::Cow;

use myctx_types::blob::BlobError;
use myctx_types::{
    AgentNameError, AllowedEmailError, AuditReasonError, AuthScope, AuthTxUuidError, BlobIdError,
    CircleNameError, ConnectedAccountItemError, ConnectedAccountNameError,
    ConnectedAccountPrefixError, ConnectedAccountUuidError, DisplayNameError, DocumentTitleError,
    EmailDomainError, EmbeddingProfileError, ExternalKeyError, GenerationCommitmentError,
    ImapFolderError, ImapUidError, ImapUidValidityError, InvalidScopeCombination,
    InviteTtlHoursError, LinkRelationError, MailAddressError, MailChangeUuidError,
    MailSubjectError, MimeTypeError, OidcIssuerError, OidcProviderIdError, OidcSubjectError,
    PaperlessDocIdError, QuestionUuidError, QuotaResource, RecordLevel, RecordOrVersionUuidError,
    RecordPrefixError, RecordTextError, RecordTitleError, RecordUuid, RecordUuidError,
    S3BucketError, S3PrefixError, S3RegionError, SessionUuidError, Sha256HexError,
    ShortDescriptionError, SpaceNameError, StoreBlobUriError, StoreIdError, StoreNameError,
    StoredOidcIssuerError, SyncPartError, TagError, UploadFilenameError, UploadUuidError,
    UserIdError, UsernameError, ValidationError, VersionUuidError,
};
use serde::Serialize;
use serde_json::Value;
use strum::{IntoStaticStr, VariantArray};

/// Machine-readable error codes returned in server error JSON payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, IntoStaticStr, VariantArray)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[strum(serialize_all = "snake_case")]
pub enum ErrorCode {
    NotFound,
    SpaceAccessDenied,
    VaultAccessDenied,
    WriteAccessDenied,
    OwnerAccessRequired,
    CannotModifyCoOwner,
    LastOwnerProtected,
    UserDisabled,
    InsufficientScope,
    FreshAuthRequired,
    EligibilityRecheckRequired,
    InviteInvalidOrExpired,
    InviteIssuerMismatch,
    InviteEmailMismatch,
    InviteLimitExceeded,
    QuotaExceeded,
    IdentityAlreadyLinked,
    VerifiedEmailExists,
    LastIdentityProtected,
    VersionConflict,
    RecordArchived,
    ExternalKeyConflict,
    /// The person must allow it first. An assistant asks with `create_approval_link`.
    ApprovalRequired,
    /// The person must allow it, and then the server does it. An assistant gets the link with this error.
    PersonRequired,
    /// The connected account is set to Ask or Deny for this assistant. With Ask it can ask with `manage_assistant`.
    AccountNotAllowed,
    /// The person said no, so the assistant cannot ask about the same for a day.
    RequestDenied,
    /// Too many requests of this assistant wait for the person.
    TooManyRequests,
    InvalidInput,
    QueryTimeout,
    LockTimeout,
    InternalError,
}

impl ErrorCode {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    /// Lowercase `snake_case` wire slug emitted in Console HTTP error envelopes.
    pub fn slug(self) -> &'static str {
        self.into()
    }
}

/// The error of all services. It says what happened. `myctx-web-server` and `myctx-mcp` decide how to answer.
#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("{message}")]
    Tool {
        code: ErrorCode,
        message: String,
        details: Option<Value>,
    },

    #[error(transparent)]
    Validation(#[from] ValidationError),

    /// The request cannot be accepted like this.
    #[error("{0}")]
    Invalid(String),

    #[error("{0}")]
    NotSignedIn(String),

    #[error("{0}")]
    NotAllowed(String),

    #[error("{0}")]
    NotFound(String),

    /// It was there, but it expired or was revoked.
    #[error("{0}")]
    Ended(String),

    #[error("{0}")]
    Conflict(String),

    #[error("{0}")]
    TooLarge(String),

    #[error("{0}")]
    WrongFileType(String),

    /// The request or its file cannot be processed.
    #[error("{0}")]
    Unusable(String),

    /// Too much at once. Waiting helps, unlike with a quota.
    #[error("{0}")]
    LimitReached(String),

    /// Something that the server itself needs does not work now, such as the database or a store.
    #[error("{0}")]
    Unavailable(String),

    /// The work with a connected system failed.
    #[error("{0}")]
    ConnectedAccountFailed(String),

    #[error("database error")]
    Database(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error("i/o error")]
    Io(#[from] std::io::Error),

    #[error("internal error")]
    Internal(#[from] anyhow::Error),
}

impl ServiceError {
    pub fn tool(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Tool {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn tool_with_details(code: ErrorCode, message: impl Into<String>, details: Value) -> Self {
        Self::Tool {
            code,
            message: message.into(),
            details: Some(details),
        }
    }

    /// Build an insufficient-scope error with the missing scopes.
    pub fn insufficient_scope(required_scopes: &[AuthScope]) -> Self {
        let names: Vec<&str> = required_scopes.iter().map(|s| s.as_str()).collect();
        let joined = names.join(" ");
        Self::tool_with_details(
            ErrorCode::InsufficientScope,
            format!("Token lacks required scope(s): {joined}."),
            serde_json::json!({ "required_scopes": names }),
        )
    }

    /// A write to records that the person has not approved for this assistant. A read answers `needs_approval`
    /// instead.
    pub fn approval_required(ids: &[RecordUuid], level: RecordLevel) -> Self {
        Self::tool_with_details(
            ErrorCode::ApprovalRequired,
            "The person must allow this first. Ask with `create_approval_link`.",
            serde_json::json!({ "ids": ids, "level": level }),
        )
    }

    /// What an assistant never does by itself. An approval does not change that.
    pub fn person_required() -> Self {
        Self::tool(
            ErrorCode::PersonRequired,
            "Only the person can do this, in the console.",
        )
    }

    pub fn quota_exceeded(resource: QuotaResource) -> Self {
        let message = match resource {
            QuotaResource::Documents => "Document count quota exceeded.",
            QuotaResource::ContentBytes => "Document text quota exceeded.",
            QuotaResource::FileBytes => "File storage quota exceeded.",
            QuotaResource::EmbeddingBytes => "Usage quota exceeded.",
        };
        Self::tool(ErrorCode::QuotaExceeded, message)
    }

    /// Log the cause that the generic client message hides. The database layer logs its errors itself.
    pub fn log_hidden_cause(&self) {
        match self {
            Self::Io(err) => {
                let causes: Vec<String> =
                    anyhow::Chain::new(err).map(ToString::to_string).collect();
                tracing::error!(error = causes.join(": "), "request failed on file I/O");
            }
            Self::Internal(err) => {
                tracing::error!(error = %format!("{err:#}"), "request failed internally");
            }
            _ => {}
        }
    }

    /// Machine-readable error code for protocol responses.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Tool { code, .. } => *code,
            Self::Validation(_)
            | Self::Invalid(_)
            | Self::Unusable(_)
            | Self::TooLarge(_)
            | Self::WrongFileType(_) => ErrorCode::InvalidInput,
            Self::NotSignedIn(_) | Self::NotAllowed(_) => ErrorCode::SpaceAccessDenied,
            Self::NotFound(_) | Self::Ended(_) => ErrorCode::NotFound,
            Self::Conflict(_) => ErrorCode::ExternalKeyConflict,
            Self::LimitReached(_) => ErrorCode::LockTimeout,
            Self::ConnectedAccountFailed(_) | Self::Unavailable(_) => ErrorCode::QueryTimeout,
            Self::Database(_) | Self::Io(_) | Self::Internal(_) => ErrorCode::InternalError,
        }
    }

    /// Safe client-facing message that never exposes internal database, I/O, or anyhow causes.
    pub fn public_message(&self) -> Cow<'_, str> {
        match self {
            Self::Tool { message, .. }
            | Self::Invalid(message)
            | Self::NotSignedIn(message)
            | Self::NotAllowed(message)
            | Self::NotFound(message)
            | Self::Ended(message)
            | Self::Conflict(message)
            | Self::TooLarge(message)
            | Self::WrongFileType(message)
            | Self::Unusable(message)
            | Self::LimitReached(message)
            | Self::Unavailable(message)
            | Self::ConnectedAccountFailed(message) => Cow::Borrowed(message),
            Self::Validation(err) => Cow::Owned(err.to_string()),
            Self::Database(_) | Self::Io(_) | Self::Internal(_) => {
                Cow::Borrowed("An internal server error occurred.")
            }
        }
    }

    /// Optional structured error details attached to typed tool errors.
    pub fn details(&self) -> Option<&Value> {
        match self {
            Self::Tool { details, .. } => details.as_ref(),
            _ => None,
        }
    }
}

impl From<BlobError> for ServiceError {
    fn from(err: BlobError) -> Self {
        match err {
            BlobError::BadRequest(msg) => Self::Invalid(msg),
            BlobError::Forbidden(msg) => Self::NotAllowed(msg),
            BlobError::NotFound(msg) => Self::NotFound(msg),
            BlobError::PayloadTooLarge(msg) => Self::TooLarge(msg),
            BlobError::Io(io_err) => Self::Io(io_err),
            BlobError::Internal(inner) => Self::Internal(inner),
        }
    }
}

macro_rules! impl_from_validation_error {
    ($($err:ty),* $(,)?) => {
        $(
            impl From<$err> for ServiceError {
                fn from(err: $err) -> Self {
                    Self::Validation(ValidationError::from(err))
                }
            }
        )*
    };
}

impl_from_validation_error!(
    UserIdError,
    RecordUuidError,
    VersionUuidError,
    UploadUuidError,
    ConnectedAccountUuidError,
    MailChangeUuidError,
    SessionUuidError,
    RecordOrVersionUuidError,
    QuestionUuidError,
    AuthTxUuidError,
    UsernameError,
    DisplayNameError,
    OidcIssuerError,
    StoredOidcIssuerError,
    OidcSubjectError,
    InviteTtlHoursError,
    CircleNameError,
    SpaceNameError,
    TagError,
    DocumentTitleError,
    RecordTextError,
    AgentNameError,
    RecordPrefixError,
    RecordTitleError,
    ExternalKeyError,
    AuditReasonError,
    LinkRelationError,
    ImapFolderError,
    SyncPartError,
    ImapUidError,
    ImapUidValidityError,
    MailAddressError,
    MailSubjectError,
    PaperlessDocIdError,
    ConnectedAccountItemError,
    ConnectedAccountNameError,
    ConnectedAccountPrefixError,
    UploadFilenameError,
    EmbeddingProfileError,
    MimeTypeError,
    ShortDescriptionError,
    Sha256HexError,
    OidcProviderIdError,
    EmailDomainError,
    AllowedEmailError,
    StoreNameError,
    BlobIdError,
    StoreIdError,
    StoreBlobUriError,
    S3BucketError,
    S3PrefixError,
    S3RegionError,
    GenerationCommitmentError,
    InvalidScopeCombination,
);

#[cfg(test)]
mod tests {
    use myctx_types::UsernameError;

    use super::{ErrorCode, ServiceError};

    #[test]
    fn app_error_neutral_accessors_cover_all_variants_and_hide_internal_causes() {
        let details = serde_json::json!({ "field": "title" });
        let cases: Vec<(ServiceError, ErrorCode, &str, Option<serde_json::Value>)> = vec![
            (
                ServiceError::tool_with_details(
                    ErrorCode::VersionConflict,
                    "stale revision",
                    details.clone(),
                ),
                ErrorCode::VersionConflict,
                "stale revision",
                Some(details),
            ),
            (
                ServiceError::from(UsernameError::InvalidCharacters),
                ErrorCode::InvalidInput,
                "username",
                None,
            ),
            (
                ServiceError::Invalid("bad input".into()),
                ErrorCode::InvalidInput,
                "bad input",
                None,
            ),
            (
                ServiceError::NotSignedIn("missing token".into()),
                ErrorCode::SpaceAccessDenied,
                "missing token",
                None,
            ),
            (
                ServiceError::NotAllowed("denied".into()),
                ErrorCode::SpaceAccessDenied,
                "denied",
                None,
            ),
            (
                ServiceError::NotFound("gone record".into()),
                ErrorCode::NotFound,
                "gone record",
                None,
            ),
            (
                ServiceError::Ended("expired".into()),
                ErrorCode::NotFound,
                "expired",
                None,
            ),
            (
                ServiceError::Conflict("duplicate".into()),
                ErrorCode::ExternalKeyConflict,
                "duplicate",
                None,
            ),
            (
                ServiceError::TooLarge("too big".into()),
                ErrorCode::InvalidInput,
                "too big",
                None,
            ),
            (
                ServiceError::WrongFileType("wrong mime".into()),
                ErrorCode::InvalidInput,
                "wrong mime",
                None,
            ),
            (
                ServiceError::Unusable("checksum mismatch".into()),
                ErrorCode::InvalidInput,
                "checksum mismatch",
                None,
            ),
            (
                ServiceError::LimitReached("slow down".into()),
                ErrorCode::LockTimeout,
                "slow down",
                None,
            ),
            (
                ServiceError::Unavailable("busy".into()),
                ErrorCode::QueryTimeout,
                "busy",
                None,
            ),
            (
                ServiceError::ConnectedAccountFailed("upstream timeout".into()),
                ErrorCode::QueryTimeout,
                "upstream timeout",
                None,
            ),
            (
                ServiceError::Database("secret pg detail".into()),
                ErrorCode::InternalError,
                "An internal server error occurred.",
                None,
            ),
            (
                ServiceError::Io(std::io::Error::other("secret disk path")),
                ErrorCode::InternalError,
                "An internal server error occurred.",
                None,
            ),
            (
                ServiceError::Internal(anyhow::anyhow!("secret internal trace")),
                ErrorCode::InternalError,
                "An internal server error occurred.",
                None,
            ),
        ];

        // Exhaustiveness guard: adding a new `ServiceError` variant fails compilation here.
        let verify_variant = |err: &ServiceError| match err {
            ServiceError::Tool { .. }
            | ServiceError::Validation(_)
            | ServiceError::Invalid(_)
            | ServiceError::NotSignedIn(_)
            | ServiceError::NotAllowed(_)
            | ServiceError::NotFound(_)
            | ServiceError::Ended(_)
            | ServiceError::Conflict(_)
            | ServiceError::TooLarge(_)
            | ServiceError::WrongFileType(_)
            | ServiceError::Unusable(_)
            | ServiceError::LimitReached(_)
            | ServiceError::Unavailable(_)
            | ServiceError::ConnectedAccountFailed(_)
            | ServiceError::Database(_)
            | ServiceError::Io(_)
            | ServiceError::Internal(_) => {}
        };

        assert_eq!(cases.len(), 17);
        cases
            .into_iter()
            .for_each(|(err, expected_code, expected_msg, expected_details)| {
                verify_variant(&err);
                assert_eq!(err.code(), expected_code);
                let msg = err.public_message();
                if matches!(err, ServiceError::Validation(_)) {
                    assert!(msg.contains(expected_msg), "got {msg:?}");
                } else {
                    assert_eq!(msg.as_ref(), expected_msg);
                }
                assert!(
                    !msg.contains("secret"),
                    "hidden internal cause leaked: {msg:?}"
                );
                assert_eq!(err.details(), expected_details.as_ref());
            });
    }

    #[test]
    fn error_code_slugs_and_mcp_json_match_expected_wire_values() -> anyhow::Result<()> {
        let expected = [
            (ErrorCode::NotFound, "not_found", "NOT_FOUND"),
            (
                ErrorCode::SpaceAccessDenied,
                "space_access_denied",
                "SPACE_ACCESS_DENIED",
            ),
            (
                ErrorCode::VaultAccessDenied,
                "vault_access_denied",
                "VAULT_ACCESS_DENIED",
            ),
            (
                ErrorCode::WriteAccessDenied,
                "write_access_denied",
                "WRITE_ACCESS_DENIED",
            ),
            (
                ErrorCode::OwnerAccessRequired,
                "owner_access_required",
                "OWNER_ACCESS_REQUIRED",
            ),
            (
                ErrorCode::CannotModifyCoOwner,
                "cannot_modify_co_owner",
                "CANNOT_MODIFY_CO_OWNER",
            ),
            (
                ErrorCode::LastOwnerProtected,
                "last_owner_protected",
                "LAST_OWNER_PROTECTED",
            ),
            (ErrorCode::UserDisabled, "user_disabled", "USER_DISABLED"),
            (
                ErrorCode::InsufficientScope,
                "insufficient_scope",
                "INSUFFICIENT_SCOPE",
            ),
            (
                ErrorCode::FreshAuthRequired,
                "fresh_auth_required",
                "FRESH_AUTH_REQUIRED",
            ),
            (
                ErrorCode::EligibilityRecheckRequired,
                "eligibility_recheck_required",
                "ELIGIBILITY_RECHECK_REQUIRED",
            ),
            (
                ErrorCode::InviteInvalidOrExpired,
                "invite_invalid_or_expired",
                "INVITE_INVALID_OR_EXPIRED",
            ),
            (
                ErrorCode::InviteIssuerMismatch,
                "invite_issuer_mismatch",
                "INVITE_ISSUER_MISMATCH",
            ),
            (
                ErrorCode::InviteEmailMismatch,
                "invite_email_mismatch",
                "INVITE_EMAIL_MISMATCH",
            ),
            (
                ErrorCode::InviteLimitExceeded,
                "invite_limit_exceeded",
                "INVITE_LIMIT_EXCEEDED",
            ),
            (ErrorCode::QuotaExceeded, "quota_exceeded", "QUOTA_EXCEEDED"),
            (
                ErrorCode::IdentityAlreadyLinked,
                "identity_already_linked",
                "IDENTITY_ALREADY_LINKED",
            ),
            (
                ErrorCode::VerifiedEmailExists,
                "verified_email_exists",
                "VERIFIED_EMAIL_EXISTS",
            ),
            (
                ErrorCode::LastIdentityProtected,
                "last_identity_protected",
                "LAST_IDENTITY_PROTECTED",
            ),
            (
                ErrorCode::VersionConflict,
                "version_conflict",
                "VERSION_CONFLICT",
            ),
            (
                ErrorCode::RecordArchived,
                "record_archived",
                "RECORD_ARCHIVED",
            ),
            (
                ErrorCode::ExternalKeyConflict,
                "external_key_conflict",
                "EXTERNAL_KEY_CONFLICT",
            ),
            (
                ErrorCode::ApprovalRequired,
                "approval_required",
                "APPROVAL_REQUIRED",
            ),
            (
                ErrorCode::PersonRequired,
                "person_required",
                "PERSON_REQUIRED",
            ),
            (
                ErrorCode::AccountNotAllowed,
                "account_not_allowed",
                "ACCOUNT_NOT_ALLOWED",
            ),
            (ErrorCode::RequestDenied, "request_denied", "REQUEST_DENIED"),
            (
                ErrorCode::TooManyRequests,
                "too_many_requests",
                "TOO_MANY_REQUESTS",
            ),
            (ErrorCode::InvalidInput, "invalid_input", "INVALID_INPUT"),
            (ErrorCode::QueryTimeout, "query_timeout", "QUERY_TIMEOUT"),
            (ErrorCode::LockTimeout, "lock_timeout", "LOCK_TIMEOUT"),
            (ErrorCode::InternalError, "internal_error", "INTERNAL_ERROR"),
        ];

        assert_eq!(ErrorCode::VARIANTS.len(), expected.len());
        expected
            .into_iter()
            .zip(ErrorCode::VARIANTS.iter().copied())
            .try_for_each(|((code, slug, upper), variant)| {
                assert_eq!(code, variant);
                assert_eq!(code.slug(), slug);
                assert_eq!(serde_json::to_string(&code)?, format!("\"{upper}\""));
                anyhow::Ok(())
            })
    }
}
