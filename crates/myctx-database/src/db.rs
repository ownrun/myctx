use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_types::BoxFuture;
use sqlx::postgres::{PgConnectOptions, PgConnection, PgPoolOptions};
use sqlx::{Executor, PgExecutor, PgPool};

use crate::error::from_sqlx;
use crate::options::{DatabaseLogin, PoolOptions};
use crate::tx::{self, SystemTx, UserTx};
use crate::{BrokenRule, Caller, ServiceError};

const READ_ONLY: &str = "BEGIN TRANSACTION READ ONLY";
const READ_WRITE: &str = "BEGIN TRANSACTION READ WRITE";

/// A startup connection failed because PostgreSQL was unavailable. The driver error can contain a password.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct DatabaseUnreachable(pub(crate) &'static str);

impl DatabaseUnreachable {
    pub(crate) fn redact(
        error: sqlx::Error,
        unix_socket: bool,
        message: &'static str,
    ) -> anyhow::Error {
        if unreachable(&error, unix_socket) {
            Self(message).into()
        } else {
            anyhow::anyhow!(message)
        }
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
        sqlx::Error::Database(error) => error
            .code()
            .as_deref()
            .is_some_and(crate::error::unavailable),
        _ => false,
    }
}

async fn connect_pool(
    pool: PgPoolOptions,
    options: PgConnectOptions,
    message: &'static str,
) -> Result<PgPool> {
    let unix_socket = options.get_socket().is_some() || options.get_host().starts_with('/');
    // sqlx retries after_connect errors and reports PoolTimedOut even for a wrong role.
    let refused = Arc::new(AtomicBool::new(false));
    let login_refused = Arc::clone(&refused);
    pool.acquire_timeout(Duration::from_secs(5))
        .after_connect(move |conn, _| {
            let refused = Arc::clone(&login_refused);
            Box::pin(async move {
                DatabaseLogin::Runtime.check(conn).await.map_err(|error| {
                    if !unreachable(&error, unix_socket) {
                        refused.store(true, Ordering::Relaxed);
                    }
                    // sqlx logs this error.
                    sqlx::Error::Protocol("cannot verify myctx_runtime login".into())
                })
            })
        })
        .after_release(|conn, _meta| Box::pin(reset(conn)))
        .connect_with(options)
        .await
        .map_err(|error| {
            if refused.load(Ordering::Relaxed) {
                anyhow::anyhow!(message)
            } else {
                DatabaseUnreachable::redact(error, unix_socket, message)
            }
        })
}

/// Clear the role, all settings and locks before a connection returns to the pool. `RESET ALL`
/// leaves the role. `DISCARD ALL` would also drop the prepared statements that sqlx remembers.
async fn reset(conn: &mut PgConnection) -> sqlx::Result<bool> {
    // After an error, sqlx logs it and closes the connection.
    conn.execute("RESET ROLE; RESET ALL; SELECT pg_catalog.pg_advisory_unlock_all()")
        .await?;
    Ok(true)
}

/// The connections to PostgreSQL. Old files that are still in the database have a pool of their own. A connection keeps
/// the memory for the largest contents that it read, so that pool soon closes its idle ones.
#[derive(Debug, Clone)]
pub struct DbPools {
    main: PgPool,
    old_contents: PgPool,
    quotas: Option<Arc<str>>,
    statement_timeout: Duration,
    file_statement_timeout: Duration,
}

impl DbPools {
    pub async fn connect(options: &PoolOptions) -> Result<Self> {
        let connect_opts: PgConnectOptions = options
            .url
            .as_ref()
            .expose()
            .parse()
            .map_err(|_secret| anyhow::anyhow!("cannot use the address of the database"))?;

        let main = connect_pool(
            PgPoolOptions::new().max_connections(options.max_connections),
            connect_opts.clone(),
            "failed to connect main PostgreSQL pool as myctx_runtime",
        )
        .await?;
        let old_contents = connect_pool(
            PgPoolOptions::new()
                .max_connections(options.file_max_connections)
                .idle_timeout(Duration::from_secs(30)),
            connect_opts,
            "failed to connect the PostgreSQL pool for old files as myctx_runtime",
        )
        .await?;

        Ok(Self {
            main,
            old_contents,
            quotas: options.quotas.as_deref().map(Arc::from),
            statement_timeout: options.statement_timeout,
            file_statement_timeout: options.file_statement_timeout,
        })
    }

    /// Only for tests, which bring pools with other logins or limits. Nothing cleans their connections for the next
    /// user, unless the pool does it itself.
    pub fn from_pools(
        main: PgPool,
        old_contents: PgPool,
        statement_timeout: Duration,
        file_statement_timeout: Duration,
    ) -> Self {
        Self {
            main,
            old_contents,
            quotas: None,
            statement_timeout,
            file_statement_timeout,
        }
    }

    /// Runs single statements of the server without a person. The database allows them the same as a [`SystemTx`]. It
    /// has no method that starts a transaction or takes a connection.
    pub(crate) fn system(&self) -> impl PgExecutor<'_> + Copy + use<'_> {
        &self.main
    }

    /// [`Self::system`] for a function that takes a `Caller`. PostgreSQL does not see who asks here, so this refuses
    /// everybody but the person in the console.
    pub(crate) fn system_for_person(
        &self,
        caller: &Caller,
    ) -> Result<impl PgExecutor<'_> + Copy + use<'_>, ServiceError> {
        if caller.scopes().is_console_full() {
            Ok(self.system())
        } else {
            Err(ServiceError::person_required())
        }
    }

    /// [`Self::system_for_person`] for more than one statement.
    pub(crate) async fn begin_system_tx_for_person(
        &self,
        caller: &Caller,
    ) -> Result<SystemTx, ServiceError> {
        self.system_for_person(caller)?;
        self.begin_system_tx().await
    }

    /// A transaction without a person, for sign-in, links, uploads and the queues of background work.
    pub(crate) async fn begin_system_tx(&self) -> Result<SystemTx, ServiceError> {
        let mut tx = self.main.begin().await.map_err(from_sqlx)?;
        crate::maintenance::lock_if_claimed(&mut tx)
            .await
            .map_err(from_sqlx)?;
        Ok(SystemTx::new(tx))
    }

    #[must_use]
    pub fn maintenance(&self) -> crate::maintenance::Maintenance {
        crate::maintenance::Maintenance::new(self.main.clone())
    }

    /// The same pools with more time for a statement, for work with the contents of files.
    #[must_use]
    pub fn with_file_timeout(&self) -> Self {
        Self {
            statement_timeout: self.file_statement_timeout,
            ..self.clone()
        }
    }

    /// Read with the rights of the caller. PostgreSQL refuses every change. Nothing has to be committed.
    pub(crate) async fn begin_read_tx(&self, caller: &Caller) -> Result<UserTx, ServiceError> {
        self.begin(&self.main, self.statement_timeout, caller, READ_ONLY)
            .await
    }

    /// Read and change with the rights of the caller. A read with an approval needs this too, because it is logged.
    /// Dropping the transaction rolls back.
    pub(crate) async fn begin_write_tx(&self, caller: &Caller) -> Result<UserTx, ServiceError> {
        self.begin(&self.main, self.statement_timeout, caller, READ_WRITE)
            .await
    }

    /// Like [`Self::begin_read_tx`], for work that owns what it needs.
    pub(crate) async fn with_read_tx<T, F>(&self, caller: &Caller, f: F) -> Result<T, ServiceError>
    where
        F: for<'c> FnOnce(&'c mut UserTx) -> BoxFuture<'c, Result<T, ServiceError>>,
    {
        run(self.begin_read_tx(caller).await?, f).await
    }

    /// Like [`Self::begin_write_tx`], for work that owns what it needs. An error undoes it, and otherwise it is
    /// committed.
    pub(crate) async fn with_write_tx<T, F>(&self, caller: &Caller, f: F) -> Result<T, ServiceError>
    where
        F: for<'c> FnOnce(&'c mut UserTx) -> BoxFuture<'c, Result<T, ServiceError>>,
    {
        run(self.begin_write_tx(caller).await?, f).await
    }

    /// [`Self::begin_read_tx`] for contents that are still in the database: on their pool, and with the time for files.
    pub(crate) async fn begin_old_contents_read_tx(
        &self,
        caller: &Caller,
    ) -> Result<UserTx, ServiceError> {
        self.begin(
            &self.old_contents,
            self.file_statement_timeout,
            caller,
            READ_ONLY,
        )
        .await
    }

    /// The same as [`Self::begin_old_contents_read_tx`], for a read that is logged.
    pub(crate) async fn begin_old_contents_write_tx(
        &self,
        caller: &Caller,
    ) -> Result<UserTx, ServiceError> {
        self.begin(
            &self.old_contents,
            self.file_statement_timeout,
            caller,
            READ_WRITE,
        )
        .await
    }

    async fn begin(
        &self,
        pool: &PgPool,
        statement_timeout: Duration,
        caller: &Caller,
        begin_sql: &'static str,
    ) -> Result<UserTx, ServiceError> {
        let mut tx = pool.begin_with(begin_sql).await.map_err(from_sqlx)?;
        let timeout_str = format!("{}ms", statement_timeout.as_millis());
        let scopes_guc = caller.scopes().to_guc_value();

        // One statement checks the account and sets the rights, so nobody gets them without the check. They end with
        // the transaction. The access rules make the plans look expensive. Then PostgreSQL would compile the short
        // queries first, which can take longer than to run them.
        let refused = match sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'myctx_request', true),
               pg_catalog.set_config('myctx.user_id', u.user_id::text, true),
               pg_catalog.set_config('myctx.scopes', $2, true),
               pg_catalog.set_config('myctx.credential_id', COALESCE($3, ''), true),
               pg_catalog.set_config('search_path', 'pg_catalog, context, public', true),
               pg_catalog.set_config('statement_timeout', $4, true),
               pg_catalog.set_config('lock_timeout', '2s', true),
               pg_catalog.set_config('idle_in_transaction_session_timeout', '30s', true),
               pg_catalog.set_config('jit', 'off', true),
               pg_catalog.set_config('myctx.actor', $5, true),
               pg_catalog.set_config('myctx.reason', COALESCE($6, ''), true),
               pg_catalog.set_config('myctx.quotas', $7, true) IS NOT NULL,
               pg_catalog.set_config('myctx.secret_client', $8, true),
               pg_catalog.set_config('myctx.agent_id', COALESCE($9, ''), true),
               pg_catalog.set_config('myctx.caller', $10, true)
             FROM mcp.users_ro u
             WHERE u.user_id = $1 AND u.enabled = TRUE
             LIMIT 1",
        )
        .bind(caller.user_id().as_uuid())
        .bind(&scopes_guc)
        .bind(caller.credential_id())
        .bind(&timeout_str)
        .bind(caller.actor())
        .bind(caller.reason())
        .bind(self.quotas.as_deref().unwrap_or_default())
        .bind(
            caller
                .secret_client()
                .map(|client| client.as_ref().expose())
                .unwrap_or_default(),
        )
        .bind(caller.scopes().agent_id().map(myctx_types::AgentId::as_str))
        .bind(if caller.scopes().is_background() {
            "background"
        } else {
            ""
        })
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(Some(_)) => return Ok(UserTx::new(tx)),
            // Also if there is no such account.
            Ok(None) => BrokenRule::UserDisabled.answer(),
            Err(err) => from_sqlx(err),
        };
        tx::rollback_or_log(tx).await;
        Err(refused)
    }

    /// Whether there are limits that PostgreSQL enforces.
    pub(crate) fn has_quotas(&self) -> bool {
        self.quotas.is_some()
    }

    pub async fn close(&self) {
        self.main.close().await;
        self.old_contents.close().await;
    }
}

async fn run<T, F>(mut tx: UserTx, f: F) -> Result<T, ServiceError>
where
    F: for<'c> FnOnce(&'c mut UserTx) -> BoxFuture<'c, Result<T, ServiceError>>,
{
    match f(&mut tx).await {
        Ok(val) => {
            tx.commit().await?;
            Ok(val)
        }
        Err(err) => {
            tx.rollback_or_log().await;
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests;
