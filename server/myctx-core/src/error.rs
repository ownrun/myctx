use std::borrow::Cow;

use myctx_types::blob::BlobError;
use myctx_types::{
    AgentNameError, AllowedEmailError, AuditReasonError, AuthScope, AuthTxUuidError, BlobIdError,
    CircleNameError, DisplayNameError, DocumentBodyError, DocumentTitleError, EmailDomainError,
    EmbeddingProfileError, ExternalKeyError, GenerationCommitmentError, ImapFolderError,
    ImapUidError, ImapUidValidityError, InvalidScopeCombination, InviteTtlHoursError,
    LinkRelationError, MimeTypeError, OidcIssuerError, OidcProviderIdError, OidcSubjectError,
    PaperlessDocIdError, QuestionUuidError, QuotaResource, RecordLevel, RecordOrVersionUuidError,
    RecordPrefixError, RecordTitleError, RecordUuid, RecordUuidError, S3BucketError, S3PrefixError,
    S3RegionError, SessionUuidError, Sha256HexError, ShortDescriptionError, SourceNameError,
    SourcePrefixError, SourceUuidError, SpaceNameError, StoreBlobUriError, StoreIdError,
    StoreNameError, StoredOidcIssuerError, TagError, UploadFilenameError, UploadUuidError,
    UserIdError, UsernameError, ValidationError, VersionUuidError,
};
use serde::Serialize;
use serde_json::Value;
use sqlx::postgres::PgDatabaseError;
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
    DocumentArchived,
    ExternalKeyConflict,
    SensitiveShareConfirmationRequired,
    /// The person must allow it first. An assistant asks with `create_approval_link`.
    ApprovalRequired,
    /// The person must allow it, and then the server does it. An assistant gets the link with this error.
    PersonRequired,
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

/// Unified application error shared across `db`, `oauth`, `mcp`, `sources`, `store`, and `files`.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{message}")]
    Tool {
        code: ErrorCode,
        message: String,
        details: Option<Value>,
    },

    #[error(transparent)]
    Validation(#[from] ValidationError),

    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    Unauthorized(String),

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Gone(String),

    #[error("{0}")]
    Conflict(String),

    #[error("{0}")]
    PayloadTooLarge(String),

    #[error("{0}")]
    UnsupportedMediaType(String),

    #[error("{0}")]
    UnprocessableEntity(String),

    #[error("{0}")]
    TooManyRequests(String),

    #[error("{0}")]
    ServiceUnavailable(String),

    #[error("{0}")]
    BadGateway(String),

    #[error("database error")]
    Database(#[source] sqlx::Error),

    #[error("i/o error")]
    Io(#[from] std::io::Error),

    #[error("internal error")]
    Internal(#[from] anyhow::Error),
}

/// Two people saved the same thing, and this one was second.
const REPLACED: &str = "It was changed or removed in the meantime. Reload it and try again.";

impl AppError {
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

    /// Assistants never open sensitive records to more people themselves. An approval does not change that.
    pub fn person_required() -> Self {
        Self::tool(
            ErrorCode::PersonRequired,
            "This would open or change something sensitive, so only the person can do it, in the console.",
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

    /// Map a `sqlx::Error` into a safe, non-leaking `AppError` using PostgreSQL SQLSTATE codes.
    pub fn from_sqlx(err: sqlx::Error) -> Self {
        match &err {
            sqlx::Error::RowNotFound => Self::tool(ErrorCode::NotFound, "Resource not found."),
            sqlx::Error::Database(db_err) => {
                let code = db_err.code().unwrap_or_default();
                let constraint = db_err.constraint().unwrap_or_default();
                let pg_err = db_err.try_downcast_ref::<PgDatabaseError>();
                let detail = pg_err.and_then(|e| e.detail()).unwrap_or_default();

                match code.as_ref() {
                    "57P01" | "57P02" | "57P03" | "53300" | "08006" | "08001" => {
                        tracing::error!(sqlstate = %code, "database unavailable");
                        Self::ServiceUnavailable("Database unavailable. Please retry.".into())
                    }
                    "LC429" => detail.parse().map_or_else(
                        |_unknown| Self::tool(ErrorCode::QuotaExceeded, "Usage quota exceeded."),
                        Self::quota_exceeded,
                    ),
                    // no_data and no_data_found
                    "02000" | "P0002" => Self::tool(ErrorCode::NotFound, "Resource not found."),
                    // insufficient_privilege (RLS WITH CHECK failure, trigger guard, or missing grant)
                    "42501" => {
                        if detail == "user_disabled" {
                            Self::tool(ErrorCode::UserDisabled, "User account is disabled.")
                        } else if detail == "invite_issuer_mismatch" {
                            Self::tool(
                                ErrorCode::InviteIssuerMismatch,
                                "This invite link is restricted to a different identity provider.",
                            )
                        } else if detail == "invite_email_mismatch" {
                            Self::tool(
                                ErrorCode::InviteEmailMismatch,
                                "This invite link requires a matching verified email address.",
                            )
                        } else if detail == "cannot_modify_co_owner" {
                            Self::tool(
                                ErrorCode::CannotModifyCoOwner,
                                "Owners cannot demote or remove another owner; an owner can only voluntarily self-deassign.",
                            )
                        } else if detail == "other_owners" {
                            Self::tool(
                                ErrorCode::CannotModifyCoOwner,
                                "Another owner can still restore it, so it stays in the trash until its days are over.",
                            )
                        } else if detail == "owner_access_required" {
                            Self::tool(
                                ErrorCode::OwnerAccessRequired,
                                "This action requires owner access on the document, file or circle.",
                            )
                        } else if detail == "source_key_reserved" {
                            Self::tool(
                                ErrorCode::InvalidInput,
                                "`external_key` values in the `email:`, `thread:` and `paperless:` source formats are reserved for records imported by the owner of that source. Use a different key, or update the record by `id` without changing `external_key`.",
                            )
                        } else if detail == "person_required" {
                            Self::person_required()
                        } else if detail == "assistant_cannot_add" {
                            // There is no record yet that it could ask for.
                            Self::tool(
                                ErrorCode::WriteAccessDenied,
                                "The person does not let this assistant add records here, and an approval cannot allow it. They can change this in the console, on the page of the assistant.",
                            )
                        } else if detail == "sharing_scope_required" {
                            Self::insufficient_scope(&[AuthScope::SharingWrite])
                        } else {
                            Self::tool(
                                ErrorCode::SpaceAccessDenied,
                                "Space or circle does not exist, or you do not have write access to it.",
                            )
                        }
                    }
                    // foreign_key_violation (e.g. non-existent circle or document)
                    "23503" => Self::tool(
                        ErrorCode::NotFound,
                        "Referenced circle or document does not exist.",
                    ),
                    // unique_violation
                    "23505" => {
                        if detail == "verified_email_exists" {
                            Self::tool(
                                ErrorCode::VerifiedEmailExists,
                                "An account with this verified email already exists. Sign in with your original provider and link this identity, or ask an operator to merge accounts.",
                            )
                        } else if detail == "identity_already_linked"
                            || constraint == "user_identities_pkey"
                        {
                            Self::tool(
                                ErrorCode::IdentityAlreadyLinked,
                                "This OIDC identity is already linked to another user account.",
                            )
                        } else if constraint == "users_pkey" || constraint == "users_username_key" {
                            Self::tool(
                                ErrorCode::ExternalKeyConflict,
                                "A user with this username already exists.",
                            )
                        } else if constraint == "records_external_key" {
                            Self::tool(
                                ErrorCode::ExternalKeyConflict,
                                "An active document with this external_key already exists in the target space.",
                            )
                        } else if detail == "document_key_in_use"
                            || constraint == "record_keys_current"
                        {
                            Self::tool(
                                ErrorCode::ExternalKeyConflict,
                                "You already use this external_key for another active document in this space. Update that document or choose another key.",
                            )
                        } else if constraint == "circles_pkey" {
                            Self::tool(
                                ErrorCode::ExternalKeyConflict,
                                "A circle with this name already exists.",
                            )
                        } else if constraint == "circle_members_pkey" {
                            Self::tool(
                                ErrorCode::ExternalKeyConflict,
                                "Member is already in this circle.",
                            )
                        } else if constraint == "record_members_pkey" {
                            Self::tool(
                                ErrorCode::ExternalKeyConflict,
                                "Member already has direct access on this document.",
                            )
                        } else if constraint == "record_circles_pkey" {
                            Self::tool(
                                ErrorCode::ExternalKeyConflict,
                                "Document is already linked to this circle.",
                            )
                        } else if matches!(
                            constraint,
                            "record_versions_number" | "record_versions_current"
                        ) {
                            Self::tool(ErrorCode::VersionConflict, REPLACED)
                        } else if constraint == "uq_mcp_blob_uploads_cap_hash" {
                            Self::Conflict(
                                "An active upload session already exists for this upload link."
                                    .to_string(),
                            )
                        } else {
                            Self::Conflict("Resource already exists.".to_string())
                        }
                    }
                    // check_violation (including Iron Ownership and identity invariants)
                    "23514" => match detail {
                        "last_owner_protected" => Self::tool(
                            ErrorCode::LastOwnerProtected,
                            "Cannot remove or demote the last owner; add another owner first.",
                        ),
                        "last_identity" => Self::tool(
                            ErrorCode::LastIdentityProtected,
                            "Cannot unlink your last remaining identity; link another identity first.",
                        ),
                        "username_conflicts_with_circle" => Self::tool(
                            ErrorCode::ExternalKeyConflict,
                            "Username conflicts with an existing circle name.",
                        ),
                        "user_id_immutable" => Self::tool(
                            ErrorCode::InvalidInput,
                            "User ID is immutable and cannot be changed.",
                        ),
                        "invite_invalid_or_expired"
                        | "invite_not_found"
                        | "invite_expired"
                        | "invite_revoked"
                        | "invite_already_redeemed" => Self::tool(
                            ErrorCode::InviteInvalidOrExpired,
                            "Invite link is invalid, expired, revoked, or already redeemed.",
                        ),
                        "invite_limit_exceeded" => Self::tool(
                            ErrorCode::InviteLimitExceeded,
                            "Active invite limit exceeded; revoke existing pending invites first.",
                        ),
                        "circle_archived" => Self::tool(
                            ErrorCode::InvalidInput,
                            "Circle is archived; restore it before adding members or linking documents.",
                        ),
                        "circle_name_reserved" => Self::tool(
                            ErrorCode::InvalidInput,
                            "Circle name conflicts with an existing user.",
                        ),
                        "version_replaced" => Self::tool(ErrorCode::VersionConflict, REPLACED),
                        "record_archived" => Self::tool(
                            ErrorCode::DocumentArchived,
                            "It is archived. Restore it first.",
                        ),
                        "attachment_kind" => Self::tool(
                            ErrorCode::InvalidInput,
                            "Only the relation `attachment` puts a file on a document. It goes from the document to the file.",
                        ),
                        "member_not_found" => {
                            Self::tool(ErrorCode::InvalidInput, "Target member does not exist.")
                        }
                        _ => Self::tool(
                            ErrorCode::InvalidInput,
                            "Input violated a database validation constraint (check space, circle, title, mime_type, or file size).",
                        ),
                    },
                    // invalid_text_representation / invalid_datetime_format / invalid_parameter_value
                    "22P02" | "22007" | "22023" => Self::tool(
                        ErrorCode::InvalidInput,
                        "Malformed UUID, date, or parameter value.",
                    ),
                    // query_canceled (statement_timeout)
                    "57014" => Self::tool(
                        ErrorCode::QueryTimeout,
                        "The database took too long. Narrow a search by space or tag, or split a long text, and retry.",
                    ),
                    // lock_not_available (lock_timeout)
                    "55P03" => Self::tool(
                        ErrorCode::LockTimeout,
                        "Document is currently being modified by another request; please retry shortly.",
                    ),
                    other => {
                        tracing::error!(
                            sqlstate = %other,
                            constraint = %constraint,
                            "unmapped PostgreSQL error"
                        );
                        Self::Database(err)
                    }
                }
            }
            sqlx::Error::Io(_) | sqlx::Error::PoolClosed | sqlx::Error::Tls(_) => {
                tracing::error!(error = %err, "database unavailable");
                Self::ServiceUnavailable("Database unavailable. Please retry.".into())
            }
            sqlx::Error::PoolTimedOut => {
                tracing::error!("database connection pool timed out");
                Self::ServiceUnavailable("Database busy; please retry shortly.".to_string())
            }
            _ => {
                tracing::error!(error_kind = "sqlx", "unexpected database error");
                Self::Database(err)
            }
        }
    }

    /// Log the cause that the generic client message hides. `from_sqlx` logs database errors.
    pub fn log_hidden_cause(&self) {
        match self {
            Self::Io(err) => tracing::error!(error = %err, "request failed on file I/O"),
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
            | Self::BadRequest(_)
            | Self::UnprocessableEntity(_)
            | Self::PayloadTooLarge(_)
            | Self::UnsupportedMediaType(_) => ErrorCode::InvalidInput,
            Self::Unauthorized(_) | Self::Forbidden(_) => ErrorCode::SpaceAccessDenied,
            Self::NotFound(_) | Self::Gone(_) => ErrorCode::NotFound,
            Self::Conflict(_) => ErrorCode::ExternalKeyConflict,
            Self::TooManyRequests(_) => ErrorCode::LockTimeout,
            Self::BadGateway(_) | Self::ServiceUnavailable(_) => ErrorCode::QueryTimeout,
            Self::Database(_) | Self::Io(_) | Self::Internal(_) => ErrorCode::InternalError,
        }
    }

    /// Safe client-facing message that never exposes internal database, I/O, or anyhow causes.
    pub fn public_message(&self) -> Cow<'_, str> {
        match self {
            Self::Tool { message, .. }
            | Self::BadRequest(message)
            | Self::Unauthorized(message)
            | Self::Forbidden(message)
            | Self::NotFound(message)
            | Self::Gone(message)
            | Self::Conflict(message)
            | Self::PayloadTooLarge(message)
            | Self::UnsupportedMediaType(message)
            | Self::UnprocessableEntity(message)
            | Self::TooManyRequests(message)
            | Self::ServiceUnavailable(message)
            | Self::BadGateway(message) => Cow::Borrowed(message),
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

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        Self::from_sqlx(err)
    }
}

impl From<BlobError> for AppError {
    fn from(err: BlobError) -> Self {
        match err {
            BlobError::BadRequest(msg) => Self::BadRequest(msg),
            BlobError::Forbidden(msg) => Self::Forbidden(msg),
            BlobError::NotFound(msg) => Self::NotFound(msg),
            BlobError::PayloadTooLarge(msg) => Self::PayloadTooLarge(msg),
            BlobError::Io(io_err) => Self::Io(io_err),
            BlobError::Internal(inner) => Self::Internal(inner),
        }
    }
}

macro_rules! impl_from_validation_error {
    ($($err:ty),* $(,)?) => {
        $(
            impl From<$err> for AppError {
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
    SourceUuidError,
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
    DocumentBodyError,
    AgentNameError,
    RecordPrefixError,
    RecordTitleError,
    ExternalKeyError,
    AuditReasonError,
    LinkRelationError,
    ImapFolderError,
    ImapUidError,
    ImapUidValidityError,
    PaperlessDocIdError,
    SourceNameError,
    SourcePrefixError,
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

    use super::{AppError, ErrorCode};

    #[test]
    fn app_error_neutral_accessors_cover_all_variants_and_hide_internal_causes() {
        let details = serde_json::json!({ "field": "title" });
        let cases: Vec<(AppError, ErrorCode, &str, Option<serde_json::Value>)> = vec![
            (
                AppError::tool_with_details(
                    ErrorCode::VersionConflict,
                    "stale revision",
                    details.clone(),
                ),
                ErrorCode::VersionConflict,
                "stale revision",
                Some(details),
            ),
            (
                AppError::from(UsernameError::InvalidCharacters),
                ErrorCode::InvalidInput,
                "username",
                None,
            ),
            (
                AppError::BadRequest("bad input".into()),
                ErrorCode::InvalidInput,
                "bad input",
                None,
            ),
            (
                AppError::Unauthorized("missing token".into()),
                ErrorCode::SpaceAccessDenied,
                "missing token",
                None,
            ),
            (
                AppError::Forbidden("denied".into()),
                ErrorCode::SpaceAccessDenied,
                "denied",
                None,
            ),
            (
                AppError::NotFound("gone record".into()),
                ErrorCode::NotFound,
                "gone record",
                None,
            ),
            (
                AppError::Gone("expired".into()),
                ErrorCode::NotFound,
                "expired",
                None,
            ),
            (
                AppError::Conflict("duplicate".into()),
                ErrorCode::ExternalKeyConflict,
                "duplicate",
                None,
            ),
            (
                AppError::PayloadTooLarge("too big".into()),
                ErrorCode::InvalidInput,
                "too big",
                None,
            ),
            (
                AppError::UnsupportedMediaType("wrong mime".into()),
                ErrorCode::InvalidInput,
                "wrong mime",
                None,
            ),
            (
                AppError::UnprocessableEntity("checksum mismatch".into()),
                ErrorCode::InvalidInput,
                "checksum mismatch",
                None,
            ),
            (
                AppError::TooManyRequests("slow down".into()),
                ErrorCode::LockTimeout,
                "slow down",
                None,
            ),
            (
                AppError::ServiceUnavailable("busy".into()),
                ErrorCode::QueryTimeout,
                "busy",
                None,
            ),
            (
                AppError::BadGateway("upstream timeout".into()),
                ErrorCode::QueryTimeout,
                "upstream timeout",
                None,
            ),
            (
                AppError::Database(sqlx::Error::Protocol("secret pg detail".into())),
                ErrorCode::InternalError,
                "An internal server error occurred.",
                None,
            ),
            (
                AppError::Io(std::io::Error::other("secret disk path")),
                ErrorCode::InternalError,
                "An internal server error occurred.",
                None,
            ),
            (
                AppError::Internal(anyhow::anyhow!("secret internal trace")),
                ErrorCode::InternalError,
                "An internal server error occurred.",
                None,
            ),
        ];

        // Exhaustiveness guard: adding a new `AppError` variant fails compilation here.
        let verify_variant = |err: &AppError| match err {
            AppError::Tool { .. }
            | AppError::Validation(_)
            | AppError::BadRequest(_)
            | AppError::Unauthorized(_)
            | AppError::Forbidden(_)
            | AppError::NotFound(_)
            | AppError::Gone(_)
            | AppError::Conflict(_)
            | AppError::PayloadTooLarge(_)
            | AppError::UnsupportedMediaType(_)
            | AppError::UnprocessableEntity(_)
            | AppError::TooManyRequests(_)
            | AppError::ServiceUnavailable(_)
            | AppError::BadGateway(_)
            | AppError::Database(_)
            | AppError::Io(_)
            | AppError::Internal(_) => {}
        };

        assert_eq!(cases.len(), 17);
        cases
            .into_iter()
            .for_each(|(err, expected_code, expected_msg, expected_details)| {
                verify_variant(&err);
                assert_eq!(err.code(), expected_code);
                let msg = err.public_message();
                if matches!(err, AppError::Validation(_)) {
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
                ErrorCode::DocumentArchived,
                "document_archived",
                "DOCUMENT_ARCHIVED",
            ),
            (
                ErrorCode::ExternalKeyConflict,
                "external_key_conflict",
                "EXTERNAL_KEY_CONFLICT",
            ),
            (
                ErrorCode::SensitiveShareConfirmationRequired,
                "sensitive_share_confirmation_required",
                "SENSITIVE_SHARE_CONFIRMATION_REQUIRED",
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
