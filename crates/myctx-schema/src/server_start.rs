//! What a server needs from this crate when it starts, on a connection of its own.

use std::fmt;
use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_sealing::Keys;
use myctx_secret::SecretText;
use myctx_types::DatabaseKey;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use crate::access_rules::check_access;
use crate::data_key::{KeyUse, open_data_key};
use crate::upgrade::check_version;

/// PostgreSQL is unavailable for the startup checks. The driver error can contain a password.
#[derive(Debug)]
pub struct DatabaseUnreachable;

impl fmt::Display for DatabaseUnreachable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PostgreSQL is unavailable for the checks at the start")
    }
}

impl std::error::Error for DatabaseUnreachable {}

fn connection_error(error: sqlx::Error, unix_socket: bool, login_refused: bool) -> anyhow::Error {
    if !login_refused && unreachable(&error, unix_socket) {
        anyhow::Error::new(DatabaseUnreachable)
    } else {
        anyhow::anyhow!("failed to connect as myctx_runtime for the checks at the start")
    }
}

fn unreachable(error: &sqlx::Error, unix_socket: bool) -> bool {
    match error {
        sqlx::Error::PoolTimedOut => true,
        sqlx::Error::Io(error) => match error.kind() {
            // A missing Unix socket can appear on startup. A missing TLS file needs repair.
            ErrorKind::NotFound => unix_socket,
            ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::NetworkDown
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::AddrNotAvailable
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
            | ErrorKind::TimedOut => true,
            _ => false,
        },
        sqlx::Error::Database(error) => matches!(
            error.code().as_deref(),
            Some("57P01" | "57P02" | "57P03" | "53300" | "08001" | "08006")
        ),
        _ => false,
    }
}

/// Refuse a database that does not fit this binary or whose rights were changed, and open its data key. `url` has the
/// login of the server.
pub async fn check_and_open_keys(
    url: &SecretText,
    database_key: Option<&DatabaseKey>,
    usage: KeyUse,
) -> Result<Keys> {
    let options: PgConnectOptions = url
        .expose()
        .parse()
        .map_err(|_secret| anyhow::anyhow!("cannot use the address of the database"))?;
    let unix_socket = options.get_socket().is_some() || options.get_host().starts_with('/');
    // sqlx retries after_connect errors and reports PoolTimedOut even for a wrong role.
    let refused = Arc::new(AtomicBool::new(false));
    let login_refused = Arc::clone(&refused);
    // A pool of one, because a single connection of sqlx has no time limit for the login.
    let db = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(move |conn, _| {
            let refused = Arc::clone(&login_refused);
            Box::pin(async move {
                let (login, role): (String, String) =
                    sqlx::query_as("SELECT session_user, current_user")
                        .fetch_one(conn)
                        .await
                        .map_err(|error| {
                            if !unreachable(&error, unix_socket) {
                                refused.store(true, Ordering::Relaxed);
                            }
                            sqlx::Error::Protocol("cannot verify myctx_runtime login".into())
                        })?;
                if login != "myctx_runtime" || role != "myctx_runtime" {
                    refused.store(true, Ordering::Relaxed);
                    return Err(sqlx::Error::Protocol(
                        "startup checks require myctx_runtime".into(),
                    ));
                }
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .map_err(|error| connection_error(error, unix_socket, refused.load(Ordering::Relaxed)))?;
    let keys = check_and_open(&db, database_key, usage).await;
    db.close().await;
    keys.map_err(|error| {
        if !refused.load(Ordering::Relaxed)
            && error
                .downcast_ref::<sqlx::Error>()
                .is_some_and(|cause| unreachable(cause, unix_socket))
        {
            anyhow::Error::new(DatabaseUnreachable)
        } else {
            error
        }
    })
}

async fn check_and_open(
    db: &PgPool,
    database_key: Option<&DatabaseKey>,
    usage: KeyUse,
) -> Result<Keys> {
    // An upgrade saves the version and a new key together. Reading the key first could miss it.
    check_version(db).await?;
    check_access(db).await?;
    open_data_key(db, database_key, usage)
        .await
        .context("failed to check the database key")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rstest::rstest]
    #[case(sqlx::Error::PoolTimedOut, false, true)]
    #[case(
        sqlx::Error::Io(std::io::Error::new(ErrorKind::ConnectionRefused, "demo-password")),
        false,
        true
    )]
    #[case(sqlx::Error::Io(ErrorKind::ConnectionReset.into()), false, true)]
    #[case(sqlx::Error::Io(ErrorKind::NotFound.into()), true, true)]
    #[case(sqlx::Error::Io(ErrorKind::NotFound.into()), false, false)]
    #[case(sqlx::Error::Io(ErrorKind::PermissionDenied.into()), true, false)]
    #[case(sqlx::Error::Protocol("demo-password".into()), false, false)]
    #[case(sqlx::Error::Configuration("demo-password".into()), false, false)]
    #[case(sqlx::Error::Tls("demo-password".into()), false, false)]
    fn startup_error_is_redacted_and_only_unavailability_allows_retry(
        #[case] error: sqlx::Error,
        #[case] socket: bool,
        #[case] retry: bool,
    ) {
        let error = connection_error(error, socket, false).context("during startup");
        assert_eq!(error.is::<DatabaseUnreachable>(), retry);
        assert!(!error.is::<sqlx::Error>());
        assert!(!format!("{error:#} {error:?}").contains("demo-password"));
    }

    #[test]
    fn a_timeout_after_a_login_refusal_is_fatal() {
        let error = connection_error(sqlx::Error::PoolTimedOut, false, true);
        assert!(!error.is::<DatabaseUnreachable>());
    }
}
