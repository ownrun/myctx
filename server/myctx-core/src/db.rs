use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff::Timestamp;
use secrecy::ExposeSecret;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow};
use sqlx::{Executor, PgPool, Postgres, Row, Transaction};
use tokio::sync::{Notify, watch};
use uuid::Uuid;

use crate::RowTimestamp;
use crate::config::{Config, DbRole};
use crate::error::{AppError, McpErrorCode};
use crate::types::BoxFuture;
use crate::validated::{DisplayName, DocumentUuid, EffectiveScopes, UserId};

/// Validated flat peer user record loaded from PostgreSQL `mcp.users_ro`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbUser {
    pub user_id: UserId,
    pub username: DbRole,
    pub display_name: DisplayName,
    pub enabled: bool,
    pub tokens_valid_after: Option<Timestamp>,
    pub merged_into_user_id: Option<UserId>,
}

/// Transaction access mode for `with_user_tx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxMode {
    ReadOnly,
    ReadWrite,
}

/// Per-request database execution context bound as transaction-local GUCs (`is_local = true`).
#[derive(Debug, Clone)]
pub struct TxContext {
    pub user_id: UserId,
    pub scopes: EffectiveScopes,
    pub credential_id: Option<String>,
    pub secret_client: Option<secrecy::SecretString>,
    pub actor: String,
    pub reason: Option<String>,
    pub mode: TxMode,
    pub statement_timeout: Duration,
}

impl TxContext {
    pub fn read_only(
        user_id: UserId,
        scopes: EffectiveScopes,
        actor: String,
        statement_timeout: Duration,
    ) -> Self {
        Self {
            user_id,
            scopes,
            credential_id: None,
            secret_client: None,
            actor,
            reason: None,
            mode: TxMode::ReadOnly,
            statement_timeout,
        }
    }

    pub fn read_write(
        user_id: UserId,
        scopes: EffectiveScopes,
        actor: String,
        reason: Option<String>,
        statement_timeout: Duration,
    ) -> Self {
        Self {
            user_id,
            scopes,
            credential_id: None,
            secret_client: None,
            actor,
            reason,
            mode: TxMode::ReadWrite,
            statement_timeout,
        }
    }

    pub fn with_credential_id(mut self, credential_id: Option<String>) -> Self {
        self.credential_id = credential_id;
        self
    }
}

/// What will be published alongside the uploaded files.
#[derive(Clone, Copy)]
pub enum UploadTarget {
    Attachment,
    NewDocument,
    Edit(DocumentUuid),
}

/// Snapshot for early rejection. Publication rechecks the actual deltas in SQL.
#[derive(Clone, Copy, Default)]
pub struct UploadBudget {
    file_bytes: Option<i64>,
    content_bytes: Option<i64>,
}

impl UploadBudget {
    pub fn check_content(&self, title: &str, body: &str) -> Result<(), AppError> {
        if self
            .content_bytes
            .is_some_and(|limit| title.trim_matches(' ').len() + body.len() > limit as usize)
        {
            return Err(AppError::quota_exceeded("content_bytes"));
        }
        Ok(())
    }

    pub fn file_limit(&self, maximum: u64) -> u64 {
        self.file_bytes
            .map_or(maximum, |cap| maximum.min(cap as u64))
    }

    pub fn check_size(&self, bytes: u64) -> Result<(), AppError> {
        if self.file_limit(bytes) < bytes {
            return Err(AppError::quota_exceeded("file_bytes"));
        }
        Ok(())
    }

    pub fn stream_error(&self, maximum: u64, err: AppError) -> AppError {
        if matches!(err, AppError::PayloadTooLarge(_)) && self.file_limit(maximum) < maximum {
            return AppError::quota_exceeded("file_bytes");
        }
        err
    }
}

/// Dual PostgreSQL connection pools:
/// - `main`: metadata, text queries, `mcp.*` sessions/transactions/audit, and `blob_dir` commits (`max_connections = 8`).
/// - `file`: dedicated legacy `BYTEA` pool (`max_connections = 2`, `idle_timeout = 30s`) so 25 MiB wire
///   buffers are freed promptly without bloating normal MCP query connections.
#[derive(Debug, Clone)]
pub struct DbPools {
    main: PgPool,
    file: PgPool,
    embedding_work: watch::Sender<()>,
    extraction_work: Arc<Notify>,
    quota_policy: Arc<str>,
    limit_embeddings: bool,
    limit_files: bool,
    default_statement_timeout: Duration,
    file_statement_timeout: Duration,
}

impl DbPools {
    pub async fn connect(config: &Config) -> Result<Self> {
        let connect_opts: PgConnectOptions = config
            .secrets
            .db_url
            .expose_secret()
            .parse()
            .context("invalid MYCTX_DB_URL")?;

        let main = PgPoolOptions::new()
            .max_connections(config.server.db_max_connections)
            .acquire_timeout(Duration::from_secs(5))
            .after_release(|conn, _meta| {
                Box::pin(async move {
                    // Reset role and session GUCs cleanly without DISCARD ALL (which breaks sqlx statement cache).
                    // Note: RESET ALL does not reset ROLE in PostgreSQL, so both statements are mandatory.
                    if conn.execute("RESET ROLE").await.is_err() {
                        return Ok(false);
                    }
                    if conn.execute("RESET ALL").await.is_err() {
                        return Ok(false);
                    }
                    Ok(true)
                })
            })
            .connect_with(connect_opts.clone())
            .await
            .context("failed to connect main PostgreSQL pool")?;

        let file = PgPoolOptions::new()
            .max_connections(config.server.db_file_pool_connections)
            .idle_timeout(Duration::from_secs(30))
            .acquire_timeout(Duration::from_secs(5))
            .after_release(|conn, _meta| {
                Box::pin(async move {
                    if conn.execute("RESET ROLE").await.is_err() {
                        return Ok(false);
                    }
                    if conn.execute("RESET ALL").await.is_err() {
                        return Ok(false);
                    }
                    Ok(true)
                })
            })
            .connect_with(connect_opts)
            .await
            .context("failed to connect legacy BYTEA PostgreSQL pool")?;

        let quotas = &config.quotas;
        let quota_policy = if quotas == &Default::default() {
            Arc::from("")
        } else {
            // The runtime login has no USAGE on context or vault. Check the
            // catalog directly so enabling caps on an old schema fails closed.
            let ready: bool = sqlx::query_scalar(
                "SELECT count(*) = 2 AND EXISTS (
                   SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                   WHERE n.nspname = 'context' AND p.proname = 'upload_budget')
                 FROM pg_catalog.pg_trigger t
                 JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE (n.nspname, c.relname, t.tgname) IN
                    (('context','documents','track_document_quota'),('vault','files','track_file_quota'))
                   AND t.tgenabled IN ('O','A')",
            )
            .fetch_one(&main)
            .await?;
            if !ready {
                anyhow::bail!("quota enforcement requires the usage quotas migration");
            }
            Arc::from(serde_json::to_string(quotas)?)
        };
        Ok(Self {
            main,
            file,
            embedding_work: watch::channel(()).0,
            extraction_work: Arc::default(),
            quota_policy,
            limit_embeddings: quotas.any_limit(|l| l.embedding_bytes),
            limit_files: quotas.any_limit(|l| l.file_bytes),
            default_statement_timeout: config.server.db_statement_timeout,
            file_statement_timeout: config.server.db_file_statement_timeout,
        })
    }

    /// Construct from pre-built pools (convenient for integration tests).
    pub fn from_pools(
        main: PgPool,
        file: PgPool,
        default_statement_timeout: Duration,
        file_statement_timeout: Duration,
    ) -> Self {
        Self {
            main,
            file,
            embedding_work: watch::channel(()).0,
            extraction_work: Arc::default(),
            quota_policy: Arc::from(""),
            limit_embeddings: false,
            limit_files: false,
            default_statement_timeout,
            file_statement_timeout,
        }
    }

    /// Every profile observes its own pending change, including commits
    /// during a scan. Bursts coalesce and the work itself lives in Postgres.
    pub fn wake_embeddings(&self) {
        self.embedding_work.send_replace(());
    }

    /// A published file has a searchable name before its pages are extracted.
    pub fn wake_file_indexing(&self) {
        self.extraction_work.notify_one();
        self.wake_embeddings();
    }

    pub fn subscribe_embedding_work(&self) -> watch::Receiver<()> {
        self.embedding_work.subscribe()
    }

    pub async fn wait_for_extraction_work(&self) {
        self.extraction_work.notified().await;
    }

    /// Raw main pool - ONLY for `mcp.*` queries, `ingest.sources_to_sync()` and `/readyz`.
    /// Never use this directly for `context.*`, `vault.*` or `ingest.*` tables; use `with_user_tx`.
    pub fn main_pool(&self) -> &PgPool {
        &self.main
    }

    pub fn default_statement_timeout(&self) -> Duration {
        self.default_statement_timeout
    }

    pub fn file_statement_timeout(&self) -> Duration {
        self.file_statement_timeout
    }

    /// Execute a closure inside an explicit RLS-isolated, scope-gated user transaction on the main pool.
    pub async fn with_user_tx<T, F>(&self, ctx: &TxContext, f: F) -> Result<T, AppError>
    where
        F: for<'c> FnOnce(&'c mut Transaction<'_, Postgres>) -> BoxFuture<'c, Result<T, AppError>>,
    {
        run_user_tx(&self.main, ctx, self.write_policy(ctx), f).await
    }

    /// Like `with_user_tx`, for work that borrows from its caller. Dropping the transaction rolls back.
    pub async fn begin_user_tx(
        &self,
        ctx: &TxContext,
    ) -> Result<Transaction<'static, Postgres>, AppError> {
        begin_user_tx(&self.main, ctx, self.write_policy(ctx)).await
    }

    /// Execute a closure inside an explicit RLS-isolated, scope-gated user transaction on the dedicated legacy `BYTEA` pool.
    pub async fn with_file_user_tx<T, F>(&self, ctx: &TxContext, f: F) -> Result<T, AppError>
    where
        F: for<'c> FnOnce(&'c mut Transaction<'_, Postgres>) -> BoxFuture<'c, Result<T, AppError>>,
    {
        run_user_tx(&self.file, ctx, self.write_policy(ctx), f).await
    }

    /// Reserve the whole input before the first provider request. A failure or
    /// timeout does not establish that the provider did no work.
    pub async fn reserve_embedding_bytes(
        &self,
        ctx: &TxContext,
        document: Option<DocumentUuid>,
        bytes: usize,
    ) -> Result<bool, AppError> {
        if !self.limit_embeddings {
            return Ok(true);
        }
        let mut charge = ctx.clone();
        charge.mode = TxMode::ReadWrite;
        let bytes = i64::try_from(bytes)
            .map_err(|_out_of_range| AppError::BadRequest("Invalid embedding size.".into()))?;
        let result = self
            .with_user_tx(&charge, move |tx| {
                Box::pin(async move {
                    sqlx::query("SELECT context.reserve_embedding_bytes($1, $2)")
                        .bind(bytes)
                        .bind(document.map(DocumentUuid::into_uuid))
                        .execute(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                    Ok(true)
                })
            })
            .await;
        match result {
            Err(AppError::Tool {
                code: McpErrorCode::QuotaExceeded,
                ..
            }) => Ok(false),
            other => other,
        }
    }

    fn write_policy(&self, ctx: &TxContext) -> &str {
        match ctx.mode {
            TxMode::ReadOnly => "",
            TxMode::ReadWrite => &self.quota_policy,
        }
    }

    pub async fn upload_budget(
        &self,
        ctx: &TxContext,
        target: UploadTarget,
    ) -> Result<UploadBudget, AppError> {
        if self.quota_policy.is_empty()
            || (!self.limit_files && matches!(target, UploadTarget::Attachment))
        {
            return Ok(UploadBudget::default());
        }
        let edited = match target {
            UploadTarget::Edit(id) => Some(id.into_uuid()),
            _ => None,
        };
        // The only read-only transaction that needs the policy.
        run_user_tx(&self.main, ctx, &self.quota_policy, move |tx| {
            Box::pin(async move {
                let (file_bytes, content_bytes) = sqlx::query_as(
                    "SELECT file_bytes, content_bytes FROM context.upload_budget($1, $2)",
                )
                .bind(matches!(target, UploadTarget::NewDocument))
                .bind(edited)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if file_bytes == Some(0) {
                    return Err(AppError::quota_exceeded("file_bytes"));
                }
                Ok(UploadBudget {
                    file_bytes,
                    content_bytes,
                })
            })
        })
        .await
    }

    pub async fn check_file_size(&self, ctx: &TxContext, bytes: u64) -> Result<(), AppError> {
        self.upload_budget(ctx, UploadTarget::Attachment)
            .await?
            .check_size(bytes)
    }

    /// Look up an enabled user in `mcp.users_ro` by immutable `user_id` UUID.
    pub async fn lookup_user_by_id(&self, user_id: UserId) -> Result<Option<DbUser>, AppError> {
        let row = sqlx::query(
            "SELECT
               user_id,
               username,
               display_name,
               enabled,
               NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
               merged_into_user_id
             FROM mcp.users_ro
             WHERE user_id = $1 AND enabled = TRUE",
        )
        .bind(user_id.as_uuid())
        .fetch_optional(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        row.map(parse_db_user_row).transpose()
    }

    /// Look up an enabled user in `mcp.users_ro` by current `username`.
    pub async fn lookup_user_by_username(
        &self,
        username: &str,
    ) -> Result<Option<DbUser>, AppError> {
        let row = sqlx::query(
            "SELECT
               user_id,
               username,
               display_name,
               enabled,
               NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
               merged_into_user_id
             FROM mcp.users_ro
             WHERE username = $1 AND enabled = TRUE",
        )
        .bind(username)
        .fetch_optional(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        row.map(parse_db_user_row).transpose()
    }

    /// List all enabled users from `mcp.users_ro`, validating every `user_id` and `username`.
    pub async fn list_enabled_users(&self) -> Result<Vec<DbUser>, AppError> {
        let rows = sqlx::query(
            "SELECT
               user_id,
               username,
               display_name,
               enabled,
               NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
               merged_into_user_id
             FROM mcp.users_ro
             WHERE enabled = TRUE
             ORDER BY username ASC",
        )
        .fetch_all(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        rows.into_iter().map(parse_db_user_row).collect()
    }

    pub async fn close(&self) {
        self.main.close().await;
        self.file.close().await;
    }
}

/// Parse a row that selects every `mcp.users_ro` column of `DbUser`.
pub fn parse_db_user_row(row: PgRow) -> Result<DbUser, AppError> {
    let raw_user_id: Uuid = row.get("user_id");
    let user_id = UserId::from_non_nil(raw_user_id).map_err(|err| {
        tracing::error!(user_id = %raw_user_id, "invalid user_id stored in mcp.users_ro");
        AppError::Internal(err.into())
    })?;
    let raw_username: String = row.get("username");
    let username = DbRole::parse(&raw_username).map_err(|err| {
        tracing::error!(username = %raw_username, "invalid username stored in mcp.users_ro");
        AppError::Internal(err.into())
    })?;
    let raw_merged: Option<Uuid> = row.get("merged_into_user_id");
    let merged_into_user_id = raw_merged
        .map(|u| UserId::from_non_nil(u).map_err(|err| AppError::Internal(err.into())))
        .transpose()?;
    let display_name =
        DisplayName::try_new(row.get::<String, _>("display_name")).map_err(|err| {
            AppError::Internal(anyhow::anyhow!(
                "invalid display_name stored in mcp.users_ro: {err}"
            ))
        })?;
    Ok(DbUser {
        user_id,
        username,
        display_name,
        enabled: row.get("enabled"),
        tokens_valid_after: row.opt_timestamp("tokens_valid_after"),
        merged_into_user_id,
    })
}

/// A failed rollback must not replace the caller's result. Dropping the connection also rolls back.
pub async fn roll_back(tx: Transaction<'_, Postgres>) {
    if let Err(err) = tx.rollback().await {
        tracing::warn!(error = %err, "transaction rollback failed");
    }
}

async fn begin_user_tx(
    pool: &PgPool,
    ctx: &TxContext,
    quota_policy: &str,
) -> Result<Transaction<'static, Postgres>, AppError> {
    let begin_sql = match ctx.mode {
        TxMode::ReadOnly => "BEGIN TRANSACTION READ ONLY",
        TxMode::ReadWrite => "BEGIN TRANSACTION READ WRITE",
    };

    let mut tx = pool
        .begin_with(begin_sql)
        .await
        .map_err(AppError::from_sqlx)?;
    let timeout_str = format!("{}ms", ctx.statement_timeout.as_millis());
    // Only approval calls and their verified client-name binding use
    // secret_client. Keep the original scopes so file RLS remains unchanged.
    let target_role = if ctx.scopes.needs_vault_role() || ctx.secret_client.is_some() {
        "myctx_vault"
    } else {
        "myctx_user"
    };
    let scopes_guc = ctx.scopes.to_guc_value();

    // Atomically verify `mcp.users_ro.enabled = TRUE` and bind the static capability
    // PG role for this operation plus transaction-local `myctx.{user_id,scopes,credential_id,actor,reason}` GUCs in 1 RTT.
    // RLS inflates plan costs enough to trigger JIT, which can take longer to compile than these short queries take to run.
    match sqlx::query(
        "SELECT
           pg_catalog.set_config('role', $2, true),
           pg_catalog.set_config('myctx.user_id', u.user_id::text, true),
           pg_catalog.set_config('myctx.scopes', $3, true),
           pg_catalog.set_config('myctx.credential_id', COALESCE($4, ''), true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true),
           pg_catalog.set_config('statement_timeout', $5, true),
           pg_catalog.set_config('lock_timeout', '2s', true),
           pg_catalog.set_config('idle_in_transaction_session_timeout', '30s', true),
           pg_catalog.set_config('jit', 'off', true),
           pg_catalog.set_config('myctx.actor', $6, true),
           pg_catalog.set_config('myctx.reason', COALESCE($7, ''), true),
           pg_catalog.set_config('myctx.quotas', $8, true) IS NOT NULL,
           pg_catalog.set_config('myctx.secret_client', $9, true),
           pg_catalog.set_config('myctx.agent_id', COALESCE($10, ''), true),
           pg_catalog.set_config('myctx.caller', $11, true)
         FROM mcp.users_ro u
         WHERE u.user_id = $1 AND u.enabled = TRUE
         LIMIT 1",
    )
    .bind(ctx.user_id.as_uuid())
    .bind(target_role)
    .bind(&scopes_guc)
    .bind(ctx.credential_id.as_deref())
    .bind(&timeout_str)
    .bind(&ctx.actor)
    .bind(ctx.reason.as_deref())
    .bind(quota_policy)
    .bind(
        ctx.secret_client
            .as_ref()
            .map(|v| v.expose_secret())
            .unwrap_or_default(),
    )
    .bind(ctx.scopes.agent_id().map(crate::validated::AgentId::as_str))
    .bind(if ctx.scopes.is_background() {
        "background"
    } else {
        ""
    })
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(_)) => Ok(tx),
        Ok(None) => {
            roll_back(tx).await;
            Err(AppError::Forbidden(
                "User account is disabled or does not exist.".to_string(),
            ))
        }
        Err(err) => {
            roll_back(tx).await;
            Err(AppError::from_sqlx(err))
        }
    }
}

async fn run_user_tx<T, F>(
    pool: &PgPool,
    ctx: &TxContext,
    quota_policy: &str,
    f: F,
) -> Result<T, AppError>
where
    F: for<'c> FnOnce(&'c mut Transaction<'_, Postgres>) -> BoxFuture<'c, Result<T, AppError>>,
{
    let mut tx = begin_user_tx(pool, ctx, quota_policy).await?;
    let result = f(&mut tx).await;
    match result {
        Ok(val) => {
            tx.commit().await.map_err(AppError::from_sqlx)?;
            Ok(val)
        }
        Err(err) => {
            roll_back(tx).await;
            Err(err)
        }
    }
}
