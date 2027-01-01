use myctx_caller::{ErrorCode, ServiceError};
use sqlx::postgres::PgDatabaseError;

use crate::BrokenRule;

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

/// `answer` if this constraint or unique index refused it, for one that only one insert can break. Otherwise the same as
/// [`from_sqlx`].
pub fn answer_for_constraint(
    constraint: &str,
    answer: ServiceError,
) -> impl FnOnce(sqlx::Error) -> ServiceError {
    move |err| match err.as_database_error() {
        Some(refused) if refused.constraint() == Some(constraint) => answer,
        _ => from_sqlx(err),
    }
}

/// A value in the database that our type refuses.
pub(crate) fn invalid_value(
    column: &str,
    err: impl std::error::Error + Send + Sync + 'static,
) -> ServiceError {
    ServiceError::Internal(anyhow::Error::new(err).context(format!("cannot read column {column}")))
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
                // foreign_key_violation
                "23503" => ServiceError::tool(
                    ErrorCode::NotFound,
                    "Something that this refers to does not exist.",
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
                "23514" => {
                    tracing::warn!(%constraint, "the database refused a value");
                    ServiceError::tool(
                        ErrorCode::InvalidInput,
                        "Input violated a database validation constraint (check space, circle, title, mime_type, or file size).",
                    )
                }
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
                // lock_not_available (lock_timeout) and deadlock_detected
                "55P03" | "40P01" => ServiceError::tool(
                    ErrorCode::LockTimeout,
                    "Somebody else is changing this right now. Please retry shortly.",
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
        // Also without their source.
        sqlx::Error::Decode(_) | sqlx::Error::Encode(_) => {
            tracing::error!("cannot convert a value from or for the database");
            ServiceError::Database(err.into())
        }
        _ => {
            tracing::error!(error = %err, "unexpected database error");
            ServiceError::Database(err.into())
        }
    }
}

/// Only if PostgreSQL itself refuses a commit, nothing was saved. After everything else nobody knows, also if the server
/// stops (57P) or a pooler reports a lost connection (08). Reads end with a commit too, so the text must also fit them.
pub(crate) fn from_commit(err: sqlx::Error) -> ServiceError {
    let refused = err
        .as_database_error()
        .and_then(|err| err.code())
        .is_some_and(|code| !code.starts_with("08") && !code.starts_with("57P"));
    if refused {
        return from_sqlx(err);
    }
    tracing::error!(error = %err, "the connection to the database broke during a commit");
    ServiceError::Unavailable(
        "The connection to the database broke at the end. If this was a change, it may have been saved, so look first before you repeat it."
            .into(),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use rstest::rstest;

    use super::*;

    const DOWN: &str = "Database unavailable. Please retry.";
    const HIDDEN: &str = "An internal server error occurred.";

    /// An error that does not come from PostgreSQL: what an app hears, and what the log has.
    #[rstest]
    #[case::no_row(
        sqlx::Error::RowNotFound,
        ErrorCode::NotFound,
        "Resource not found.",
        ""
    )]
    #[case::closed(sqlx::Error::PoolClosed, ErrorCode::Unavailable, DOWN, "closed pool")]
    #[case::io(
        sqlx::Error::Io(std::io::Error::other("reset")),
        ErrorCode::Unavailable,
        DOWN,
        "reset"
    )]
    #[case::tls(sqlx::Error::Tls("expired".into()), ErrorCode::Unavailable, DOWN, "expired")]
    #[case::busy(
        sqlx::Error::PoolTimedOut,
        ErrorCode::Unavailable,
        "Database busy; please retry shortly.",
        "pool timed out"
    )]
    #[case::no_column(sqlx::Error::ColumnNotFound("title".into()), ErrorCode::InternalError, HIDDEN, "title")]
    #[case::column(
        sqlx::Error::ColumnDecode { index: "title".into(), source: "horse".into() },
        ErrorCode::InternalError,
        HIDDEN,
        "title"
    )]
    #[case::value(sqlx::Error::Decode("horse".into()), ErrorCode::InternalError, HIDDEN, "cannot convert")]
    #[case::parameter(sqlx::Error::Encode("horse".into()), ErrorCode::InternalError, HIDDEN, "cannot convert")]
    #[case::other(sqlx::Error::Protocol("odd answer".into()), ErrorCode::InternalError, HIDDEN, "odd answer")]
    fn the_log_says_what_the_answer_leaves_out(
        #[case] err: sqlx::Error,
        #[case] code: ErrorCode,
        #[case] answer: &str,
        #[case] logged: &str,
    ) -> anyhow::Result<()> {
        let (mut logs, writer) = std::io::pipe()?;
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(std::sync::Arc::new(writer))
            .finish();
        let mapped = tracing::subscriber::with_default(subscriber, || from_sqlx(err));
        assert_eq!((mapped.code(), &*mapped.public_message()), (code, answer));
        let mut log = String::new();
        logs.read_to_string(&mut log)?;
        assert!(log.contains(logged), "{log}");
        assert_eq!(log.is_empty(), logged.is_empty(), "{log}");
        assert!(!log.contains("horse"), "{log}");
        Ok(())
    }
}
