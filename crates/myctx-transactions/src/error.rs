use myctx_caller::{BrokenRule, ErrorCode, ServiceError};
use sqlx::postgres::PgDatabaseError;

/// The rule behind a constraint or unique index that several SQL functions can break. If only one insert can break it,
/// the answer is there.
fn rule_of(constraint: &str) -> Option<BrokenRule> {
    Some(match constraint {
        "user_identities_pkey" => BrokenRule::IdentityAlreadyLinked,
        "users_pkey" | "users_username_key" => BrokenRule::UsernameTaken,
        "records_external_key" => BrokenRule::KeyInUseInSpace,
        "record_keys_current" => BrokenRule::DocumentKeyInUse,
        "record_versions_number" | "record_versions_current" => BrokenRule::VersionReplaced,
        "sealed_value_data_key" => BrokenRule::DataKeyReplaced,
        _ => return None,
    })
}

/// Map a `sqlx::Error` into a safe, non-leaking `ServiceError` using PostgreSQL SQLSTATE codes.
pub fn from_sqlx(err: sqlx::Error) -> ServiceError {
    match &err {
        sqlx::Error::RowNotFound => ServiceError::tool(ErrorCode::NotFound, "Resource not found."),
        sqlx::Error::Database(db_err) => {
            let code = db_err.code().unwrap_or_default();
            let constraint = db_err.constraint().unwrap_or_default();
            let pg_err = db_err.try_downcast_ref::<PgDatabaseError>();
            let detail = pg_err.and_then(|e| e.detail()).unwrap_or_default();

            // insufficient_privilege, unique_violation and check_violation can name one of our rules.
            if matches!(code.as_ref(), "42501" | "23505" | "23514")
                && let Some(rule) = detail.parse().ok().or_else(|| rule_of(constraint))
            {
                return rule.answer();
            }
            match code.as_ref() {
                "57P01" | "57P02" | "57P03" | "53300" | "08006" | "08001" => {
                    tracing::error!(sqlstate = %code, "database unavailable");
                    ServiceError::Unavailable("Database unavailable. Please retry.".into())
                }
                "LC429" => detail.parse().map_or_else(
                    |_unknown| {
                        ServiceError::tool(ErrorCode::QuotaExceeded, "Usage quota exceeded.")
                    },
                    ServiceError::quota_exceeded,
                ),
                // no_data and no_data_found
                "02000" | "P0002" => ServiceError::tool(ErrorCode::NotFound, "Resource not found."),
                // insufficient_privilege (RLS WITH CHECK failure, trigger guard, or missing grant)
                "42501" => ServiceError::tool(
                    ErrorCode::SpaceAccessDenied,
                    "Space or circle does not exist, or you do not have write access to it.",
                ),
                // foreign_key_violation (e.g. non-existent circle or document)
                "23503" => ServiceError::tool(
                    ErrorCode::NotFound,
                    "Referenced circle or document does not exist.",
                ),
                // unique_violation
                "23505" => ServiceError::Conflict("Resource already exists.".to_string()),
                // The server sent it in the wrong form.
                "23514" if detail == "text_not_sealed" => {
                    tracing::error!(
                        "the text of a record is encrypted and should not be, or the other way round"
                    );
                    ServiceError::Database(err.into())
                }
                // check_violation
                "23514" => ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "Input violated a database validation constraint (check space, circle, title, mime_type, or file size).",
                ),
                // invalid_text_representation / invalid_datetime_format / invalid_parameter_value
                "22P02" | "22007" | "22023" => ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "Malformed UUID, date, or parameter value.",
                ),
                // query_canceled (statement_timeout)
                "57014" => ServiceError::tool(
                    ErrorCode::QueryTimeout,
                    "The database took too long. Narrow a search by space or tag, or split a long text, and retry.",
                ),
                // lock_not_available (lock_timeout)
                "55P03" => ServiceError::tool(
                    ErrorCode::LockTimeout,
                    "Document is currently being modified by another request; please retry shortly.",
                ),
                other => {
                    tracing::error!(
                        sqlstate = %other,
                        constraint = %constraint,
                        "unmapped PostgreSQL error"
                    );
                    ServiceError::Database(err.into())
                }
            }
        }
        sqlx::Error::Io(_) | sqlx::Error::PoolClosed | sqlx::Error::Tls(_) => {
            tracing::error!(error = %err, "database unavailable");
            ServiceError::Unavailable("Database unavailable. Please retry.".into())
        }
        sqlx::Error::PoolTimedOut => {
            tracing::error!("database connection pool timed out");
            ServiceError::Unavailable("Database busy; please retry shortly.".to_string())
        }
        // Without the source of a decode error, because it can contain a value.
        sqlx::Error::ColumnNotFound(column) | sqlx::Error::ColumnDecode { index: column, .. } => {
            tracing::error!(%column, "cannot read a column");
            ServiceError::Database(err.into())
        }
        _ => {
            tracing::error!(error_kind = "sqlx", "unexpected database error");
            ServiceError::Database(err.into())
        }
    }
}
