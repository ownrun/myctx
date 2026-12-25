pub use myctx_types::blob::BlobError;
use serde::Serialize;
use serde_json::Value;
use sqlx::postgres::PgDatabaseError;

use crate::validated::{
    AgeRecipientError, AgentNameError, AllowedEmailError, ApprovalUuidError, AuditReasonError,
    AuthScope, AuthTxUuidError, BlobIdError, CircleNameError, DisplayNameError, DocumentTitleError,
    DocumentUuidError, EmailDomainError, ExternalKeyError, FileUuidError,
    GenerationCommitmentError, ImapFolderError, ImapUidError, ImapUidValidityError,
    InvalidScopeCombination, InviteTtlHoursError, LinkRelationError, McpAuditReasonError,
    OidcIssuerError, OidcProviderIdError, OidcSubjectError, PaperlessDocIdError, S3BucketError,
    S3PrefixError, S3RegionError, SecretFieldKeyError, SecretRequestUuidError, SessionUuidError,
    Sha256HexError, ShortDescriptionError, SourceNameError, SourcePrefixError, SourceUuidError,
    SpaceNameError, StoreBlobUriError, StoreIdError, StoreNameError, StoredOidcIssuerError,
    TagError, UploadFilenameError, UploadUuidError, UserIdError, UsernameError, ValidationError,
};

/// Machine-readable error codes returned inside MCP tool error JSON payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum McpErrorCode {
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
    SecretShareConfirmationRequired,
    InvalidInput,
    QueryTimeout,
    LockTimeout,
    InternalError,
}

#[derive(Debug, Serialize)]
pub struct McpErrorEnvelope {
    pub error: McpErrorPayload,
}

#[derive(Debug, Serialize)]
pub struct McpErrorPayload {
    pub code: McpErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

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

/// Unified application error shared across `db`, `oauth`, `mcp`, and `files`.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{message}")]
    Tool {
        code: McpErrorCode,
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

    #[error("{message}")]
    Upload {
        code: UploadErrorCode,
        message: String,
        details: Option<Value>,
    },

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

impl AppError {
    pub fn tool(code: McpErrorCode, message: impl Into<String>) -> Self {
        Self::Tool {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn tool_with_details(
        code: McpErrorCode,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        Self::Tool {
            code,
            message: message.into(),
            details: Some(details),
        }
    }

    pub fn upload(code: UploadErrorCode, message: impl Into<String>) -> Self {
        Self::Upload {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn upload_with_details(
        code: UploadErrorCode,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        Self::Upload {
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
            McpErrorCode::InsufficientScope,
            format!("Token lacks required scope(s): {joined}."),
            serde_json::json!({ "required_scopes": names }),
        )
    }

    pub fn quota_exceeded(resource: &str) -> Self {
        let message = match resource {
            "documents" => "Document count quota exceeded.",
            "content_bytes" => "Document text quota exceeded.",
            "file_bytes" => "File storage quota exceeded.",
            _ => "Usage quota exceeded.",
        };
        Self::tool(McpErrorCode::QuotaExceeded, message)
    }

    /// Map a `sqlx::Error` into a safe, non-leaking `AppError` using PostgreSQL SQLSTATE codes.
    pub fn from_sqlx(err: sqlx::Error) -> Self {
        match &err {
            sqlx::Error::RowNotFound => Self::tool(McpErrorCode::NotFound, "Resource not found."),
            sqlx::Error::Database(db_err) => {
                let code = db_err.code().unwrap_or_default();
                let constraint = db_err.constraint().unwrap_or_default();
                let pg_err = db_err.try_downcast_ref::<PgDatabaseError>();
                let schema = pg_err.and_then(|e| e.schema()).unwrap_or_default();
                let detail = pg_err.and_then(|e| e.detail()).unwrap_or_default();
                let table = db_err.table().unwrap_or_default();
                let msg_lower = db_err.message().to_ascii_lowercase();

                match code.as_ref() {
                    "57P01" | "57P02" | "57P03" | "53300" | "08006" | "08001" => {
                        tracing::error!(sqlstate = %code, "database unavailable");
                        Self::ServiceUnavailable("Database unavailable. Please retry.".into())
                    }
                    "LC429" => Self::quota_exceeded(detail),
                    // no_data_found (e.g. context.admin_update_user / revoke_user_sessions / admin_create_invite)
                    "P0002" => {
                        if detail == "user_not_found" {
                            Self::tool(McpErrorCode::NotFound, "User not found.")
                        } else {
                            Self::tool(McpErrorCode::NotFound, "Resource not found.")
                        }
                    }
                    // insufficient_privilege (RLS WITH CHECK failure, trigger guard, or missing grant)
                    "42501" => {
                        if detail == "user_disabled" {
                            Self::tool(McpErrorCode::UserDisabled, "User account is disabled.")
                        } else if detail == "invite_issuer_mismatch" {
                            Self::tool(
                                McpErrorCode::InviteIssuerMismatch,
                                "This invite link is restricted to a different identity provider.",
                            )
                        } else if detail == "invite_email_mismatch" {
                            Self::tool(
                                McpErrorCode::InviteEmailMismatch,
                                "This invite link requires a matching verified email address.",
                            )
                        } else if detail == "cannot_modify_co_owner" {
                            Self::tool(
                                McpErrorCode::CannotModifyCoOwner,
                                "Owners cannot demote or remove another owner; an owner can only voluntarily self-deassign.",
                            )
                        } else if detail == "owner_access_required" {
                            Self::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "This action requires owner access on the document or circle.",
                            )
                        } else if detail == "source_key_reserved" {
                            Self::tool(
                                McpErrorCode::InvalidInput,
                                "`external_key` values in the `email:`, `thread:` and `paperless:` source formats are reserved for records imported by the owner of that source. Use a different key, or update the record by `id` without changing `external_key`.",
                            )
                        } else if detail == "vault_access_denied"
                            || schema == "vault"
                            || table == "files"
                            || table == "secrets"
                            || msg_lower.contains("schema vault")
                            || msg_lower.contains("table \"files\"")
                            || msg_lower.contains("table \"secrets\"")
                            || msg_lower.contains("vault secret read audit")
                            || msg_lower.contains("without vault access")
                        {
                            Self::tool(
                                McpErrorCode::VaultAccessDenied,
                                "Token lacks required vault scope or write permission on this document.",
                            )
                        } else if matches!(
                            table,
                            "circles" | "circle_members" | "document_members" | "document_circles"
                        ) {
                            Self::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Insufficient permission or scope for this circle or document ACL operation.",
                            )
                        } else {
                            Self::tool(
                                McpErrorCode::SpaceAccessDenied,
                                "Space/circle does not exist or you lack write access/scope. Call `orient` to view `allowed_spaces` and `effective_scopes`.",
                            )
                        }
                    }
                    // foreign_key_violation (e.g. non-existent circle or document)
                    "23503" => Self::tool(
                        McpErrorCode::NotFound,
                        "Referenced circle or document does not exist.",
                    ),
                    // unique_violation
                    "23505" => {
                        if detail == "verified_email_exists" {
                            Self::tool(
                                McpErrorCode::VerifiedEmailExists,
                                "An account with this verified email already exists. Sign in with your original provider and link this identity, or ask an operator to merge accounts.",
                            )
                        } else if detail == "identity_already_linked"
                            || constraint == "user_identities_pkey"
                        {
                            Self::tool(
                                McpErrorCode::IdentityAlreadyLinked,
                                "This OIDC identity is already linked to another user account.",
                            )
                        } else if constraint == "users_pkey" || constraint == "users_username_key" {
                            Self::tool(
                                McpErrorCode::ExternalKeyConflict,
                                "A user with this username already exists.",
                            )
                        } else if constraint == "idx_documents_external_key" {
                            Self::tool(
                                McpErrorCode::ExternalKeyConflict,
                                "An active document with this external_key already exists in the target space.",
                            )
                        } else if detail == "document_key_in_use"
                            || constraint == "idx_document_keys_current"
                        {
                            Self::tool(
                                McpErrorCode::ExternalKeyConflict,
                                "You already use this external_key for another active document in this space. Update that document or choose another key.",
                            )
                        } else if constraint == "circles_pkey" {
                            Self::tool(
                                McpErrorCode::ExternalKeyConflict,
                                "A circle with this name already exists.",
                            )
                        } else if constraint == "circle_members_pkey" {
                            Self::tool(
                                McpErrorCode::ExternalKeyConflict,
                                "Member is already in this circle.",
                            )
                        } else if constraint == "document_members_pkey" {
                            Self::tool(
                                McpErrorCode::ExternalKeyConflict,
                                "Member already has direct access on this document.",
                            )
                        } else if constraint == "document_circles_pkey" {
                            Self::tool(
                                McpErrorCode::ExternalKeyConflict,
                                "Document is already linked to this circle.",
                            )
                        } else if constraint == "uq_vault_files_document_uri" {
                            Self::Conflict(
                                "This identical file is already attached to the document."
                                    .to_string(),
                            )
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
                            McpErrorCode::LastOwnerProtected,
                            "Cannot remove or demote the last owner; add another owner first.",
                        ),
                        "last_identity" => Self::tool(
                            McpErrorCode::LastIdentityProtected,
                            "Cannot unlink your last remaining identity; link another identity first.",
                        ),
                        "username_conflicts_with_circle" => Self::tool(
                            McpErrorCode::ExternalKeyConflict,
                            "Username conflicts with an existing circle name.",
                        ),
                        "user_id_immutable" => Self::tool(
                            McpErrorCode::InvalidInput,
                            "User ID is immutable and cannot be changed.",
                        ),
                        "invite_invalid_or_expired"
                        | "invite_not_found"
                        | "invite_expired"
                        | "invite_revoked"
                        | "invite_already_redeemed" => Self::tool(
                            McpErrorCode::InviteInvalidOrExpired,
                            "Invite link is invalid, expired, revoked, or already redeemed.",
                        ),
                        "invite_limit_exceeded" => Self::tool(
                            McpErrorCode::InviteLimitExceeded,
                            "Active invite limit exceeded; revoke existing pending invites first.",
                        ),
                        "circle_archived" => Self::tool(
                            McpErrorCode::InvalidInput,
                            "Circle is archived; restore it before adding members or linking documents.",
                        ),
                        "circle_name_reserved" => Self::tool(
                            McpErrorCode::InvalidInput,
                            "Circle name conflicts with an existing user.",
                        ),
                        "member_not_found" => {
                            Self::tool(McpErrorCode::InvalidInput, "Target member does not exist.")
                        }
                        _ => Self::tool(
                            McpErrorCode::InvalidInput,
                            "Input violated a database validation constraint (check space, circle, title, mime_type, or file size).",
                        ),
                    },
                    // invalid_text_representation / invalid_datetime_format / invalid_parameter_value
                    "22P02" | "22007" | "22023" => Self::tool(
                        McpErrorCode::InvalidInput,
                        "Malformed UUID, date, or parameter value.",
                    ),
                    // query_canceled (statement_timeout)
                    "57014" => Self::tool(
                        McpErrorCode::QueryTimeout,
                        "Query timed out; narrow filters using `space` or `tags` and retry.",
                    ),
                    // lock_not_available (lock_timeout)
                    "55P03" => Self::tool(
                        McpErrorCode::LockTimeout,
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

    pub fn mcp_error_payload(&self) -> McpErrorEnvelope {
        let (code, message, details) = match self {
            Self::Tool {
                code,
                message,
                details,
            } => (*code, message.clone(), details.clone()),
            Self::Validation(err) => (McpErrorCode::InvalidInput, err.to_string(), None),
            Self::BadRequest(msg) | Self::UnprocessableEntity(msg) => {
                (McpErrorCode::InvalidInput, msg.clone(), None)
            }
            Self::Unauthorized(msg) | Self::Forbidden(msg) => {
                (McpErrorCode::SpaceAccessDenied, msg.clone(), None)
            }
            Self::NotFound(msg) | Self::Gone(msg) => (McpErrorCode::NotFound, msg.clone(), None),
            Self::Conflict(msg) => (McpErrorCode::ExternalKeyConflict, msg.clone(), None),
            Self::Upload {
                code,
                message,
                details,
            } => {
                let code = match code.kind() {
                    UploadErrorKind::InvalidInput | UploadErrorKind::ChecksumMismatch => {
                        McpErrorCode::InvalidInput
                    }
                    UploadErrorKind::Conflict => McpErrorCode::ExternalKeyConflict,
                    UploadErrorKind::LimitExceeded => McpErrorCode::LockTimeout,
                };
                (code, message.clone(), details.clone())
            }
            Self::PayloadTooLarge(msg) | Self::UnsupportedMediaType(msg) => {
                (McpErrorCode::InvalidInput, msg.clone(), None)
            }
            Self::TooManyRequests(msg) => (McpErrorCode::LockTimeout, msg.clone(), None),
            Self::BadGateway(msg) | Self::ServiceUnavailable(msg) => {
                (McpErrorCode::QueryTimeout, msg.clone(), None)
            }
            Self::Database(_) | Self::Io(_) | Self::Internal(_) => (
                McpErrorCode::InternalError,
                "An internal server error occurred.".to_string(),
                None,
            ),
        };
        McpErrorEnvelope {
            error: McpErrorPayload {
                code,
                message,
                details,
            },
        }
    }

    /// Serialize into an MCP tool-level JSON error payload so the LLM can self-correct.
    pub fn mcp_error_json(&self) -> String {
        let payload = self.mcp_error_payload();
        serde_json::to_string(&payload).unwrap_or_else(|_| {
            r#"{"error":{"code":"INTERNAL_ERROR","message":"An internal server error occurred."}}"#
                .to_string()
        })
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
    DocumentUuidError,
    FileUuidError,
    UploadUuidError,
    SourceUuidError,
    SessionUuidError,
    ApprovalUuidError,
    SecretRequestUuidError,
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
    AgentNameError,
    SecretFieldKeyError,
    ExternalKeyError,
    AuditReasonError,
    McpAuditReasonError,
    LinkRelationError,
    ImapFolderError,
    ImapUidError,
    ImapUidValidityError,
    PaperlessDocIdError,
    SourceNameError,
    SourcePrefixError,
    UploadFilenameError,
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
    AgeRecipientError,
    InvalidScopeCombination,
);
