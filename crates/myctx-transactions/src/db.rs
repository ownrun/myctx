mod session_lock;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_caller::{Caller, ServiceError};
use myctx_types::BoxFuture;
use sqlx::postgres::{PgConnectOptions, PgConnection, PgPoolOptions};
use sqlx::{Executor, PgExecutor, PgPool};

use crate::error::from_sqlx;
use crate::options::PoolOptions;
use crate::tx::{self, SystemTx, UserTx};

const READ_ONLY: &str = "BEGIN TRANSACTION READ ONLY";
const READ_WRITE: &str = "BEGIN TRANSACTION READ WRITE";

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
    file: PgPool,
    quotas: Arc<str>,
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
            .context("invalid MYCTX_DB_URL")?;

        let main = PgPoolOptions::new()
            .max_connections(options.max_connections)
            .acquire_timeout(Duration::from_secs(5))
            .after_release(|conn, _meta| Box::pin(reset(conn)))
            .connect_with(connect_opts.clone())
            .await
            .context("failed to connect main PostgreSQL pool")?;

        let file = PgPoolOptions::new()
            .max_connections(options.file_max_connections)
            .idle_timeout(Duration::from_secs(30))
            .acquire_timeout(Duration::from_secs(5))
            .after_release(|conn, _meta| Box::pin(reset(conn)))
            .connect_with(connect_opts)
            .await
            .context("failed to connect the PostgreSQL pool for old files")?;

        Ok(Self {
            main,
            file,
            quotas: Arc::from(options.quotas.as_str()),
            statement_timeout: options.statement_timeout,
            file_statement_timeout: options.file_statement_timeout,
        })
    }

    /// Only for tests, which bring pools with other logins or limits.
    pub fn from_pools(
        main: PgPool,
        file: PgPool,
        statement_timeout: Duration,
        file_statement_timeout: Duration,
    ) -> Self {
        Self {
            main,
            file,
            quotas: Arc::from(""),
            statement_timeout,
            file_statement_timeout,
        }
    }

    /// Runs single statements of the server without a person. The database allows them the same as a [`SystemTx`]. It
    /// has no method that starts a transaction or takes a connection.
    ///
    /// ```compile_fail,E0599
    /// async fn clean_up(pools: &myctx_transactions::db::DbPools) {
    ///     use sqlx::Acquire as _;
    ///     let _tx = pools.system().begin().await; // Expected error: this cannot start a transaction.
    /// }
    /// ```
    pub fn system(&self) -> impl PgExecutor<'_> + Copy + use<'_> {
        &self.main
    }

    /// A transaction without a person, for sign-in, links, uploads and the queues of background work.
    pub async fn begin_system_tx(&self) -> sqlx::Result<SystemTx> {
        self.main.begin().await.map(SystemTx::new)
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
    pub async fn begin_read_tx(&self, caller: &Caller) -> Result<UserTx, ServiceError> {
        self.begin(&self.main, caller, READ_ONLY).await
    }

    /// Read and change with the rights of the caller. A read with an approval needs this too, because it is logged.
    /// Dropping the transaction rolls back.
    pub async fn begin_write_tx(&self, caller: &Caller) -> Result<UserTx, ServiceError> {
        self.begin(&self.main, caller, READ_WRITE).await
    }

    /// Like [`Self::begin_read_tx`], for work that owns what it needs.
    pub async fn with_read_tx<T, F>(&self, caller: &Caller, f: F) -> Result<T, ServiceError>
    where
        F: for<'c> FnOnce(&'c mut UserTx) -> BoxFuture<'c, Result<T, ServiceError>>,
    {
        run(self.begin_read_tx(caller).await?, f).await
    }

    /// Like [`Self::begin_write_tx`], for work that owns what it needs. An error undoes it, and otherwise it is
    /// committed.
    pub async fn with_write_tx<T, F>(&self, caller: &Caller, f: F) -> Result<T, ServiceError>
    where
        F: for<'c> FnOnce(&'c mut UserTx) -> BoxFuture<'c, Result<T, ServiceError>>,
    {
        self.with_write_tx_err(caller, f).await
    }

    /// [`Self::with_write_tx`] for work with its own error type.
    pub async fn with_write_tx_err<T, E, F>(&self, caller: &Caller, f: F) -> Result<T, E>
    where
        E: From<ServiceError>,
        F: for<'c> FnOnce(&'c mut UserTx) -> BoxFuture<'c, Result<T, E>>,
    {
        run(self.begin_write_tx(caller).await?, f).await
    }

    /// [`Self::begin_read_tx`] on the pool for contents that are still in the database.
    pub async fn begin_file_read_tx(&self, caller: &Caller) -> Result<UserTx, ServiceError> {
        self.begin(&self.file, caller, READ_ONLY).await
    }

    /// [`Self::begin_write_tx`] on the pool for contents that are still in the database.
    pub async fn begin_file_write_tx(&self, caller: &Caller) -> Result<UserTx, ServiceError> {
        self.begin(&self.file, caller, READ_WRITE).await
    }

    async fn begin(
        &self,
        pool: &PgPool,
        caller: &Caller,
        begin_sql: &'static str,
    ) -> Result<UserTx, ServiceError> {
        let mut tx = pool.begin_with(begin_sql).await.map_err(from_sqlx)?;
        let timeout_str = format!("{}ms", self.statement_timeout.as_millis());
        let scopes_guc = caller.scopes().to_guc_value();

        // One statement checks the account and sets the rights, so nobody gets them without the check. They end with
        // the transaction. The access rules make the plans look expensive. Then PostgreSQL would compile the short
        // queries first, which can take longer than to run them.
        let refused = match sqlx::query(
            "SELECT
               pg_catalog.set_config('role', 'myctx_user', true),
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
        .bind(&*self.quotas)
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
            Ok(None) => {
                ServiceError::NotAllowed("User account is disabled or does not exist.".to_string())
            }
            Err(err) => from_sqlx(err),
        };
        tx::undo(tx).await;
        Err(refused)
    }

    /// Whether there are limits that PostgreSQL enforces.
    pub fn has_quotas(&self) -> bool {
        !self.quotas.is_empty()
    }

    pub async fn close(&self) {
        self.main.close().await;
        self.file.close().await;
    }
}

async fn run<T, E, F>(mut tx: UserTx, f: F) -> Result<T, E>
where
    E: From<ServiceError>,
    F: for<'c> FnOnce(&'c mut UserTx) -> BoxFuture<'c, Result<T, E>>,
{
    match f(&mut tx).await {
        Ok(val) => {
            tx.commit().await.map_err(from_sqlx)?;
            Ok(val)
        }
        Err(err) => {
            tx.undo_or_log().await;
            Err(err)
        }
    }
}
