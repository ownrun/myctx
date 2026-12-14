use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::Value;
use sqlx::postgres::PgDatabaseError;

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
    VersionConflict,
    ItemArchived,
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

    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    Unauthorized(String),

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    NotFound(String),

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
                    // insufficient_privilege (RLS WITH CHECK failure, trigger guard, or missing grant)
                    "42501" => {
                        if detail == "cannot_modify_co_owner" {
                            Self::tool(
                                McpErrorCode::CannotModifyCoOwner,
                                "Owners cannot demote or remove another owner; an owner can only voluntarily self-deassign.",
                            )
                        } else if detail == "owner_access_required" {
                            Self::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "This action requires owner access on the document or circle.",
                            )
                        } else if schema == "vault"
                            || table == "files"
                            || table == "secrets"
                            || msg_lower.contains("schema vault")
                            || msg_lower.contains("table \"files\"")
                            || msg_lower.contains("table \"secrets\"")
                            || msg_lower.contains("vault secret read audit")
                        {
                            Self::tool(
                                McpErrorCode::VaultAccessDenied,
                                "Your account does not have vault access (or lacks write permission on this item).",
                            )
                        } else if matches!(
                            table,
                            "circles" | "circle_members" | "item_members" | "item_circles"
                        ) {
                            Self::tool(
                                McpErrorCode::OwnerAccessRequired,
                                "Insufficient permission for this circle or document ACL operation.",
                            )
                        } else {
                            Self::tool(
                                McpErrorCode::SpaceAccessDenied,
                                "Space/circle does not exist or you lack write access. Call `orient` to view `allowed_spaces` and `circles`.",
                            )
                        }
                    }
                    // foreign_key_violation (e.g. non-existent circle or item)
                    "23503" => Self::tool(
                        McpErrorCode::NotFound,
                        "Referenced circle or item does not exist.",
                    ),
                    // unique_violation
                    "23505" => {
                        if constraint == "idx_items_external_key" {
                            Self::tool(
                                McpErrorCode::ExternalKeyConflict,
                                "An active item with this external_key already exists in the target space.",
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
                        } else if constraint == "item_members_pkey" {
                            Self::tool(
                                McpErrorCode::ExternalKeyConflict,
                                "Member already has direct access on this item.",
                            )
                        } else if constraint == "item_circles_pkey" {
                            Self::tool(
                                McpErrorCode::ExternalKeyConflict,
                                "Item is already linked to this circle.",
                            )
                        } else if constraint == "uq_vault_files_item_uri" {
                            Self::Conflict(
                                "This identical file is already attached to the item.".to_string(),
                            )
                        } else {
                            Self::Conflict("Resource already exists.".to_string())
                        }
                    }
                    // check_violation (including Iron Ownership triggers)
                    "23514" => match detail {
                        "last_owner_protected" => Self::tool(
                            McpErrorCode::LastOwnerProtected,
                            "Cannot remove or demote the last owner; add another owner first.",
                        ),
                        "circle_archived" => Self::tool(
                            McpErrorCode::InvalidInput,
                            "Circle is archived; restore it before adding members or linking items.",
                        ),
                        "circle_name_reserved" => Self::tool(
                            McpErrorCode::InvalidInput,
                            "Circle name conflicts with an existing user role.",
                        ),
                        "member_not_found" => Self::tool(
                            McpErrorCode::InvalidInput,
                            "Target member role does not exist.",
                        ),
                        _ => Self::tool(
                            McpErrorCode::InvalidInput,
                            "Input violated a database validation constraint (check space, circle, title, mime_type, or file size).",
                        ),
                    },
                    // invalid_text_representation / invalid_datetime_format
                    "22P02" | "22007" => Self::tool(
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
                        "Item is currently being modified by another request; please retry shortly.",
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
            Self::BadRequest(msg) | Self::UnprocessableEntity(msg) => {
                (McpErrorCode::InvalidInput, msg.clone(), None)
            }
            Self::Unauthorized(msg) | Self::Forbidden(msg) => {
                (McpErrorCode::SpaceAccessDenied, msg.clone(), None)
            }
            Self::NotFound(msg) => (McpErrorCode::NotFound, msg.clone(), None),
            Self::Conflict(msg) => (McpErrorCode::ExternalKeyConflict, msg.clone(), None),
            Self::PayloadTooLarge(msg) | Self::UnsupportedMediaType(msg) => {
                (McpErrorCode::InvalidInput, msg.clone(), None)
            }
            Self::TooManyRequests(msg) => (McpErrorCode::LockTimeout, msg.clone(), None),
            Self::ServiceUnavailable(msg) => (McpErrorCode::QueryTimeout, msg.clone(), None),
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
                McpErrorCode::SpaceAccessDenied
                | McpErrorCode::VaultAccessDenied
                | McpErrorCode::WriteAccessDenied
                | McpErrorCode::OwnerAccessRequired
                | McpErrorCode::CannotModifyCoOwner => StatusCode::FORBIDDEN,
                McpErrorCode::VersionConflict
                | McpErrorCode::ItemArchived
                | McpErrorCode::ExternalKeyConflict
                | McpErrorCode::LastOwnerProtected
                | McpErrorCode::SecretShareConfirmationRequired => StatusCode::CONFLICT,
                McpErrorCode::InvalidInput => StatusCode::BAD_REQUEST,
                McpErrorCode::QueryTimeout | McpErrorCode::LockTimeout => {
                    StatusCode::SERVICE_UNAVAILABLE
                }
                McpErrorCode::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            },
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::UnprocessableEntity(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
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

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let payload = self.mcp_error_payload();
        let mut resp = (status, Json(payload)).into_response();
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
        ];

        for (code, wire_name, expected_status) in cases {
            let err = AppError::tool(code, "test");
            assert_eq!(err.status_code(), expected_status);
            let json = serde_json::to_value(err.mcp_error_payload())?;
            assert_eq!(json["error"]["code"].as_str(), Some(wire_name));
        }
        Ok(())
    }
}
