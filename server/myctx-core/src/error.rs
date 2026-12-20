use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::Value;
use sqlx::postgres::PgDatabaseError;

pub use myctx_types::blob::BlobError;

use crate::validated::{
    AgeRecipientError, AllowedEmailError, AuditReasonError, AuthScope, BlobIdError,
    BootstrapTtlMinutesError, CircleNameError, DisplayNameError, DocumentTitleError,
    EmailDomainError, ExternalKeyError, GenerationCommitmentError, ImapFolderError,
    InvalidScopeCombination, InviteTtlHoursError, InviteTtlSecondsError, LinkRelationError,
    McpAuditReasonError, OidcIssuerError, OidcProviderIdError, OidcSubjectError, S3BucketError,
    S3PrefixError, S3RegionError, SecretFieldKeyError, Sha256HexError, ShortDescriptionError,
    SourceNameError, SpaceNameError, StoreBlobUriError, StoreIdError, StoreNameError,
    StoredOidcIssuerError, TagError, UploadFilenameError, UserIdError, UsernameError,
    ValidationError,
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
    Coded {
        status: StatusCode,
        code: &'static str,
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

    /// Construct an HTTP error with an explicit status code and machine-readable string error code
    /// (e.g. `409 PART_IN_FLIGHT`, `400 INVALID_PART_NUMBER`, `422 CHECKSUM_MISMATCH`).
    pub fn coded(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded {
            status,
            code,
            message: message.into(),
            details: None,
        }
    }

    /// Construct an HTTP error with an explicit status code, machine-readable string error code,
    /// and structured JSON details (object keys are also surfaced at top level in HTTP responses).
    pub fn coded_with_details(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        Self::Coded {
            status,
            code,
            message: message.into(),
            details: Some(details),
        }
    }

    /// Convenience constructor for a `409 Conflict` with a machine-readable error code.
    pub fn conflict_code(code: &'static str, message: impl Into<String>) -> Self {
        Self::coded(StatusCode::CONFLICT, code, message)
    }

    /// Convenience constructor for a `409 Conflict` with a machine-readable error code and JSON details.
    pub fn conflict_code_with_details(
        code: &'static str,
        message: impl Into<String>,
        details: Value,
    ) -> Self {
        Self::coded_with_details(StatusCode::CONFLICT, code, message, details)
    }

    /// Construct a structured `INSUFFICIENT_SCOPE` error carrying the exact `required_scopes`.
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
            Self::Coded {
                status,
                message,
                details,
                ..
            } => {
                let code = match *status {
                    StatusCode::BAD_REQUEST
                    | StatusCode::PAYLOAD_TOO_LARGE
                    | StatusCode::UNSUPPORTED_MEDIA_TYPE
                    | StatusCode::UNPROCESSABLE_ENTITY => McpErrorCode::InvalidInput,
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                        McpErrorCode::SpaceAccessDenied
                    }
                    StatusCode::NOT_FOUND | StatusCode::GONE => McpErrorCode::NotFound,
                    StatusCode::CONFLICT => McpErrorCode::ExternalKeyConflict,
                    StatusCode::TOO_MANY_REQUESTS => McpErrorCode::LockTimeout,
                    StatusCode::SERVICE_UNAVAILABLE => McpErrorCode::QueryTimeout,
                    _ => McpErrorCode::InternalError,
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

    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Tool { code, .. } => match code {
                McpErrorCode::NotFound => StatusCode::NOT_FOUND,
                McpErrorCode::QuotaExceeded => StatusCode::TOO_MANY_REQUESTS,
                McpErrorCode::EligibilityRecheckRequired => StatusCode::UNAUTHORIZED,
                McpErrorCode::SpaceAccessDenied
                | McpErrorCode::VaultAccessDenied
                | McpErrorCode::WriteAccessDenied
                | McpErrorCode::OwnerAccessRequired
                | McpErrorCode::CannotModifyCoOwner
                | McpErrorCode::InsufficientScope
                | McpErrorCode::FreshAuthRequired
                | McpErrorCode::InviteIssuerMismatch
                | McpErrorCode::InviteEmailMismatch
                | McpErrorCode::UserDisabled => StatusCode::FORBIDDEN,
                McpErrorCode::VersionConflict
                | McpErrorCode::DocumentArchived
                | McpErrorCode::ExternalKeyConflict
                | McpErrorCode::LastOwnerProtected
                | McpErrorCode::InviteLimitExceeded
                | McpErrorCode::IdentityAlreadyLinked
                | McpErrorCode::VerifiedEmailExists
                | McpErrorCode::SecretShareConfirmationRequired => StatusCode::CONFLICT,
                McpErrorCode::InvalidInput
                | McpErrorCode::InviteInvalidOrExpired
                | McpErrorCode::LastIdentityProtected => StatusCode::BAD_REQUEST,
                McpErrorCode::QueryTimeout | McpErrorCode::LockTimeout => {
                    StatusCode::SERVICE_UNAVAILABLE
                }
                McpErrorCode::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            },
            Self::Validation(_) | Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Gone(_) => StatusCode::GONE,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Coded { status, .. } => *status,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::UnprocessableEntity(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::BadGateway(_) => StatusCode::BAD_GATEWAY,
            Self::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Database(_) | Self::Io(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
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
    UsernameError,
    DisplayNameError,
    OidcIssuerError,
    StoredOidcIssuerError,
    OidcSubjectError,
    InviteTtlHoursError,
    InviteTtlSecondsError,
    BootstrapTtlMinutesError,
    CircleNameError,
    SpaceNameError,
    TagError,
    DocumentTitleError,
    SecretFieldKeyError,
    ExternalKeyError,
    AuditReasonError,
    McpAuditReasonError,
    LinkRelationError,
    ImapFolderError,
    SourceNameError,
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

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let mut resp = match self {
            Self::Coded {
                status,
                code,
                message,
                details,
            } => {
                let mut err_obj = serde_json::Map::new();
                err_obj.insert("code".to_string(), Value::String(code.to_string()));
                err_obj.insert("message".to_string(), Value::String(message));
                if let Some(ref det) = details {
                    err_obj.insert("details".to_string(), det.clone());
                }

                let mut body = serde_json::Map::new();
                body.insert("code".to_string(), Value::String(code.to_string()));
                if let Some(Value::Object(map)) = details {
                    for (k, v) in map {
                        if k != "code" && k != "error" {
                            body.insert(k, v);
                        }
                    }
                }
                body.insert("error".to_string(), Value::Object(err_obj));
                (status, Json(Value::Object(body))).into_response()
            }
            other => {
                let payload = other.mcp_error_payload();
                (status, Json(payload)).into_response()
            }
        };
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp.headers_mut().insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        resp.headers_mut().insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_error_codes_serialize_and_map_http_status_codes() -> anyhow::Result<()> {
        let cases = [
            (
                McpErrorCode::WriteAccessDenied,
                "WRITE_ACCESS_DENIED",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::OwnerAccessRequired,
                "OWNER_ACCESS_REQUIRED",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::CannotModifyCoOwner,
                "CANNOT_MODIFY_CO_OWNER",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::LastOwnerProtected,
                "LAST_OWNER_PROTECTED",
                StatusCode::CONFLICT,
            ),
            (
                McpErrorCode::InsufficientScope,
                "INSUFFICIENT_SCOPE",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::FreshAuthRequired,
                "FRESH_AUTH_REQUIRED",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::EligibilityRecheckRequired,
                "ELIGIBILITY_RECHECK_REQUIRED",
                StatusCode::UNAUTHORIZED,
            ),
            (
                McpErrorCode::UserDisabled,
                "USER_DISABLED",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::InviteInvalidOrExpired,
                "INVITE_INVALID_OR_EXPIRED",
                StatusCode::BAD_REQUEST,
            ),
            (
                McpErrorCode::InviteIssuerMismatch,
                "INVITE_ISSUER_MISMATCH",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::InviteEmailMismatch,
                "INVITE_EMAIL_MISMATCH",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::InviteLimitExceeded,
                "INVITE_LIMIT_EXCEEDED",
                StatusCode::CONFLICT,
            ),
            (
                McpErrorCode::IdentityAlreadyLinked,
                "IDENTITY_ALREADY_LINKED",
                StatusCode::CONFLICT,
            ),
            (
                McpErrorCode::VerifiedEmailExists,
                "VERIFIED_EMAIL_EXISTS",
                StatusCode::CONFLICT,
            ),
            (
                McpErrorCode::LastIdentityProtected,
                "LAST_IDENTITY_PROTECTED",
                StatusCode::BAD_REQUEST,
            ),
        ];

        for (code, wire_name, expected_status) in cases {
            let err = AppError::tool(code, "test");
            assert_eq!(err.status_code(), expected_status);
            let json = serde_json::to_value(err.mcp_error_payload())?;
            assert_eq!(json["error"]["code"].as_str(), Some(wire_name));
        }
        Ok(())
    }

    #[test]
    fn validation_errors_map_to_bad_request_and_invalid_input() -> anyhow::Result<()> {
        let err: AppError = UsernameError::Reserved("postgres".to_string()).into();
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        let payload = err.mcp_error_payload();
        assert_eq!(payload.error.code, McpErrorCode::InvalidInput);
        assert!(payload.error.message.contains("postgres"));
        Ok(())
    }

    #[test]
    fn blob_errors_convert_to_expected_app_error_status_and_mcp_code() -> anyhow::Result<()> {
        let bad_req: AppError = BlobError::BadRequest("bad blob uri".to_string()).into();
        assert!(matches!(bad_req, AppError::BadRequest(ref m) if m == "bad blob uri"));
        assert_eq!(bad_req.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            bad_req.mcp_error_payload().error.code,
            McpErrorCode::InvalidInput
        );

        let forbidden: AppError = BlobError::Forbidden("store read-only".to_string()).into();
        assert!(matches!(forbidden, AppError::Forbidden(ref m) if m == "store read-only"));
        assert_eq!(forbidden.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            forbidden.mcp_error_payload().error.code,
            McpErrorCode::SpaceAccessDenied
        );

        let not_found: AppError = BlobError::NotFound("blob missing".to_string()).into();
        assert!(matches!(not_found, AppError::NotFound(ref m) if m == "blob missing"));
        assert_eq!(not_found.status_code(), StatusCode::NOT_FOUND);
        assert_eq!(
            not_found.mcp_error_payload().error.code,
            McpErrorCode::NotFound
        );

        let too_large: AppError = BlobError::PayloadTooLarge("exceeds limit".to_string()).into();
        assert!(matches!(too_large, AppError::PayloadTooLarge(ref m) if m == "exceeds limit"));
        assert_eq!(too_large.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            too_large.mcp_error_payload().error.code,
            McpErrorCode::InvalidInput
        );

        let io_err: AppError = BlobError::Io(std::io::Error::other("disk error")).into();
        assert!(matches!(io_err, AppError::Io(_)));
        assert_eq!(io_err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            io_err.mcp_error_payload().error.code,
            McpErrorCode::InternalError
        );

        let internal: AppError = BlobError::Internal(anyhow::anyhow!("lcb2 auth failed")).into();
        assert!(matches!(internal, AppError::Internal(_)));
        assert_eq!(internal.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            internal.mcp_error_payload().error.code,
            McpErrorCode::InternalError
        );

        let parse_err: AppError = "paperless:doc/42"
            .parse::<crate::types::BlobRef>()
            .err()
            .ok_or_else(|| anyhow::anyhow!("invalid blob URI must error"))?
            .into();
        assert!(matches!(parse_err, AppError::BadRequest(_)));
        assert_eq!(parse_err.status_code(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    #[tokio::test]
    async fn coded_and_gone_errors_serialize_status_headers_and_fields() -> anyhow::Result<()> {
        let gone = AppError::Gone("Upload session has expired.".to_string());
        assert_eq!(gone.status_code(), StatusCode::GONE);
        let gone_resp = gone.into_response();
        assert_eq!(gone_resp.status(), StatusCode::GONE);
        assert_eq!(
            gone_resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );

        let conflict = AppError::conflict_code_with_details(
            "PART_ALREADY_UPLOADED",
            "Part has already been uploaded.",
            serde_json::json!({ "next_part_number": 3 }),
        );
        assert_eq!(conflict.status_code(), StatusCode::CONFLICT);
        let resp = conflict.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await?;
        let json: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(json["code"].as_str(), Some("PART_ALREADY_UPLOADED"));
        assert_eq!(json["next_part_number"].as_u64(), Some(3));
        assert_eq!(
            json["error"]["code"].as_str(),
            Some("PART_ALREADY_UPLOADED")
        );
        assert_eq!(
            json["error"]["message"].as_str(),
            Some("Part has already been uploaded.")
        );
        assert_eq!(
            json["error"]["details"]["next_part_number"].as_u64(),
            Some(3)
        );

        let unproc = AppError::coded(
            StatusCode::UNPROCESSABLE_ENTITY,
            "CHECKSUM_MISMATCH",
            "Uploaded content SHA-256 does not match expected_sha256.",
        );
        assert_eq!(unproc.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            unproc.mcp_error_payload().error.code,
            McpErrorCode::InvalidInput
        );
        Ok(())
    }
}
