use std::time::Duration;

use anyhow::{Context, Result, bail};
use secrecy::ExposeSecret;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Executor, PgPool, Postgres, Row, Transaction};

use crate::config::{Config, DbRole};
use crate::error::AppError;
use crate::types::BoxFuture;

/// Validated user mapping row loaded from PostgreSQL `mcp.users`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpUser {
    pub rauthy_sub: String,
    pub db_role: DbRole,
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
    pub db_role: DbRole,
    pub actor: String,
    pub reason: Option<String>,
    pub mode: TxMode,
    pub statement_timeout_ms: u64,
}

impl TxContext {
    pub fn read_only(db_role: DbRole, actor: String, statement_timeout_ms: u64) -> Self {
        Self {
            db_role,
            actor,
            reason: None,
            mode: TxMode::ReadOnly,
            statement_timeout_ms,
        }
    }

    pub fn read_write(
        db_role: DbRole,
        actor: String,
        reason: Option<String>,
        statement_timeout_ms: u64,
    ) -> Self {
        Self {
            db_role,
            actor,
            reason,
            mode: TxMode::ReadWrite,
            statement_timeout_ms,
        }
    }
}

/// Dual PostgreSQL connection pools matching RFC Sec 5.3:
/// - `main`: metadata, text queries, `mcp.refresh_tokens`, and `blob_dir` commits (`max_connections = 8`).
/// - `file`: dedicated legacy `BYTEA` pool (`max_connections = 2`, `idle_timeout = 30s`) so 25 MiB wire
///   buffers are freed promptly without bloating normal MCP query connections.
#[derive(Debug, Clone)]
pub struct DbPools {
    main: PgPool,
    file: PgPool,
    default_statement_timeout_ms: u64,
    file_statement_timeout_ms: u64,
}

impl DbPools {
    pub async fn connect(config: &Config) -> Result<Self> {
        let connect_opts: PgConnectOptions = config
            .secrets
            .db_url
            .expose_secret()
            .parse()
            .context("invalid LIFECONTEXT_DB_URL")?;

        let main = PgPoolOptions::new()
            .max_connections(config.server.db_max_connections)
            .acquire_timeout(Duration::from_secs(5))
            .after_release(|conn, _meta| {
                Box::pin(async move {
                    // Reset role and session GUCs cleanly without DISCARD ALL (which breaks sqlx statement cache).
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

        Ok(Self {
            main,
            file,
            default_statement_timeout_ms: config.server.db_statement_timeout_ms,
            file_statement_timeout_ms: config.server.db_file_statement_timeout_ms,
        })
    }

    /// Construct from pre-built pools (convenient for integration tests).
    pub fn from_pools(
        main: PgPool,
        file: PgPool,
        default_statement_timeout_ms: u64,
        file_statement_timeout_ms: u64,
    ) -> Self {
        Self {
            main,
            file,
            default_statement_timeout_ms,
            file_statement_timeout_ms,
        }
    }

    /// Raw main pool - ONLY for `oauth/store.rs` (`mcp.refresh_tokens` as `lifecontext_mcp`) and `/readyz`.
    /// Never use this directly for `context.*` or `vault.*` queries; use `with_user_tx`.
    pub fn main_pool(&self) -> &PgPool {
        &self.main
    }

    pub fn default_statement_timeout_ms(&self) -> u64 {
        self.default_statement_timeout_ms
    }

    pub fn file_statement_timeout_ms(&self) -> u64 {
        self.file_statement_timeout_ms
    }

    /// Execute a closure inside an explicit RLS-isolated user transaction on the main pool.
    pub async fn with_user_tx<T, F>(&self, ctx: &TxContext, f: F) -> Result<T, AppError>
    where
        F: for<'c> FnOnce(&'c mut Transaction<'_, Postgres>) -> BoxFuture<'c, Result<T, AppError>>,
    {
        run_user_tx(&self.main, ctx, f).await
    }

    /// Execute a closure inside an explicit RLS-isolated user transaction on the dedicated legacy `BYTEA` pool.
    pub async fn with_file_user_tx<T, F>(&self, ctx: &TxContext, f: F) -> Result<T, AppError>
    where
        F: for<'c> FnOnce(&'c mut Transaction<'_, Postgres>) -> BoxFuture<'c, Result<T, AppError>>,
    {
        run_user_tx(&self.file, ctx, f).await
    }

    /// Look up an enabled user in `mcp.users` by immutable Rauthy `sub` UUID.
    pub async fn lookup_user_by_sub(&self, rauthy_sub: &str) -> Result<Option<McpUser>, AppError> {
        let row = sqlx::query(
            "SELECT rauthy_sub, db_role
             FROM mcp.users
             WHERE rauthy_sub = $1 AND enabled = TRUE",
        )
        .bind(rauthy_sub)
        .fetch_optional(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        row.map(parse_mcp_user_row).transpose()
    }

    /// Look up an enabled user in `mcp.users` by PostgreSQL `db_role`.
    pub async fn lookup_user_by_role(&self, db_role: &str) -> Result<Option<McpUser>, AppError> {
        let row = sqlx::query(
            "SELECT rauthy_sub, db_role
             FROM mcp.users
             WHERE db_role = $1 AND enabled = TRUE",
        )
        .bind(db_role)
        .fetch_optional(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        row.map(parse_mcp_user_row).transpose()
    }

    /// List all enabled users from `mcp.users`, validating every `db_role` through `DbRole::parse`.
    pub async fn list_enabled_users(&self) -> Result<Vec<McpUser>, AppError> {
        let rows = sqlx::query(
            "SELECT rauthy_sub, db_role
             FROM mcp.users
             WHERE enabled = TRUE
             ORDER BY db_role ASC",
        )
        .fetch_all(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        rows.into_iter().map(parse_mcp_user_row).collect()
    }

    /// Mandatory fail-closed startup self-check (RFC Sec 5.2). Exits non-zero if any invariant is violated.
    /// Returns the list of verified enabled users from `mcp.users`.
    pub async fn boot_self_check(&self) -> Result<Vec<McpUser>> {
        let row = sqlx::query(
            "SELECT
               current_user::text AS usr,
               r.rolsuper,
               r.rolbypassrls,
               r.rolinherit,
               pg_catalog.has_schema_privilege(current_user, 'context', 'USAGE') AS has_context,
               pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')   AS has_vault,
               pg_catalog.has_schema_privilege(current_user, 'mcp', 'USAGE')     AS has_mcp
             FROM pg_catalog.pg_roles r
             WHERE r.rolname = current_user",
        )
        .fetch_one(&self.main)
        .await
        .context("boot self-check failed querying current proxy role")?;

        let current_usr: String = row.get("usr");
        let rolsuper: bool = row.get("rolsuper");
        let rolbypassrls: bool = row.get("rolbypassrls");
        let rolinherit: bool = row.get("rolinherit");
        let has_context: bool = row.get("has_context");
        let has_vault: bool = row.get("has_vault");
        let has_mcp: bool = row.get("has_mcp");

        if current_usr != "lifecontext_mcp" {
            bail!(
                "boot self-check failed: expected current_user = 'lifecontext_mcp', got {current_usr:?}"
            );
        }
        if rolsuper || rolbypassrls || rolinherit {
            bail!(
                "boot self-check failed: proxy role must be NOSUPERUSER, NOBYPASSRLS, NOINHERIT (got super={rolsuper}, bypassrls={rolbypassrls}, inherit={rolinherit})"
            );
        }
        if has_context || has_vault {
            bail!(
                "boot self-check failed: proxy role must have ZERO grants on context/vault schemas (has_context={has_context}, has_vault={has_vault})"
            );
        }
        if !has_mcp {
            bail!("boot self-check failed: proxy role lacks USAGE on schema mcp");
        }

        let has_refresh_privs: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(current_user, 'mcp.refresh_tokens', 'SELECT, INSERT, UPDATE, DELETE')",
        )
        .fetch_one(&self.main)
        .await
        .context("boot self-check failed checking mcp.refresh_tokens privileges")?;
        if !has_refresh_privs {
            bail!(
                "boot self-check failed: proxy role lacks SELECT/INSERT/UPDATE/DELETE on mcp.refresh_tokens"
            );
        }

        let has_oauth_clients_privs: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(current_user, 'mcp.oauth_clients', 'SELECT, INSERT, UPDATE, DELETE')",
        )
        .fetch_one(&self.main)
        .await
        .context("boot self-check failed checking mcp.oauth_clients privileges")?;
        if !has_oauth_clients_privs {
            bail!(
                "boot self-check failed: proxy role lacks SELECT/INSERT/UPDATE/DELETE on mcp.oauth_clients"
            );
        }

        // Verify lifecontext_mcp has SELECT ONLY on mcp.users (never INSERT/UPDATE/DELETE)
        let users_privs = sqlx::query(
            "SELECT
               pg_catalog.has_table_privilege(current_user, 'mcp.users', 'SELECT') AS can_select,
               pg_catalog.has_table_privilege(current_user, 'mcp.users', 'INSERT') AS can_insert,
               pg_catalog.has_table_privilege(current_user, 'mcp.users', 'UPDATE') AS can_update,
               pg_catalog.has_table_privilege(current_user, 'mcp.users', 'DELETE') AS can_delete",
        )
        .fetch_one(&self.main)
        .await
        .context("boot self-check failed checking mcp.users privileges")?;

        let can_select_users: bool = users_privs.get("can_select");
        let can_write_users = users_privs.get::<bool, _>("can_insert")
            || users_privs.get::<bool, _>("can_update")
            || users_privs.get::<bool, _>("can_delete");
        if !can_select_users || can_write_users {
            bail!(
                "boot self-check failed: lifecontext_mcp must have SELECT ONLY on mcp.users (select={can_select_users}, write={can_write_users})"
            );
        }

        let enabled_users = self
            .list_enabled_users()
            .await
            .context("boot self-check failed reading enabled users from mcp.users")?;

        if enabled_users.is_empty() {
            tracing::warn!(
                "mcp.users has 0 enabled users; server will reject OAuth/MCP requests until users are inserted"
            );
            return Ok(enabled_users);
        }

        // Verify every enabled user in mcp.users
        for user in &enabled_users {
            let role_name = user.db_role.as_str();
            let target = sqlx::query(
                "SELECT
                   r.rolsuper,
                   r.rolbypassrls,
                   pg_catalog.pg_has_role(current_user, r.oid, 'SET')        AS can_set,
                   pg_catalog.has_schema_privilege(r.oid, 'mcp', 'USAGE')    AS target_has_mcp
                 FROM pg_catalog.pg_roles r
                 WHERE r.rolname = $1",
            )
            .bind(role_name)
            .fetch_optional(&self.main)
            .await
            .with_context(|| format!("boot self-check failed inspecting role {role_name:?}"))?
            .with_context(|| {
                format!("boot self-check failed: enabled mcp.users db_role {role_name:?} does not exist in PostgreSQL")
            })?;

            let target_super: bool = target.get("rolsuper");
            let target_bypass: bool = target.get("rolbypassrls");
            let can_set: bool = target.get("can_set");
            let target_has_mcp: bool = target.get("target_has_mcp");

            if target_super || target_bypass {
                bail!(
                    "boot self-check failed: enabled mcp.users db_role {role_name:?} must not be SUPERUSER or BYPASSRLS"
                );
            }
            if !can_set {
                bail!(
                    "boot self-check failed: lifecontext_mcp lacks SET membership on enabled db_role {role_name:?}"
                );
            }
            if target_has_mcp {
                bail!(
                    "boot self-check failed: enabled db_role {role_name:?} must NOT have USAGE on schema mcp"
                );
            }

            // Rolled-back probe verifying set_config('role', ...), context.whoami(),
            // context.my_circles(), and least-privilege ACL table grants (RFC 0002).
            let mut tx = self
                .main
                .begin_with("BEGIN TRANSACTION READ ONLY")
                .await
                .with_context(|| {
                    format!("boot self-check probe failed to begin tx for {role_name:?}")
                })?;

            sqlx::query(
                "SELECT
                   pg_catalog.set_config('role', $1, true),
                   pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
            )
            .bind(role_name)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("boot self-check probe failed switching to {role_name:?}"))?;

            let whoami_user: String = sqlx::query_scalar("SELECT db_user FROM context.whoami()")
                .fetch_one(&mut *tx)
                .await
                .with_context(|| {
                    format!(
                        "boot self-check probe failed calling context.whoami() as {role_name:?}"
                    )
                })?;

            let _circle_count: i64 =
                sqlx::query_scalar("SELECT count(*)::bigint FROM context.my_circles()")
                    .fetch_one(&mut *tx)
                    .await
                    .with_context(|| {
                        format!(
                            "boot self-check probe failed calling context.my_circles() as {role_name:?} (apply migration 07 and docs/roles.sql ACL grants)"
                        )
                    })?;

            let acl_privs = sqlx::query(
                "SELECT
                   pg_catalog.has_table_privilege(current_user, 'context.circles', 'SELECT, INSERT, UPDATE')                AS circles_rw,
                   pg_catalog.has_table_privilege(current_user, 'context.circles', 'DELETE')                                AS circles_del,
                   pg_catalog.has_table_privilege(current_user, 'context.circle_members', 'SELECT, INSERT, UPDATE, DELETE') AS circle_members_rw,
                   pg_catalog.has_table_privilege(current_user, 'context.item_members', 'SELECT, INSERT, UPDATE, DELETE')   AS item_members_rw,
                   pg_catalog.has_table_privilege(current_user, 'context.item_circles', 'SELECT, INSERT, UPDATE, DELETE')   AS item_circles_rw,
                   pg_catalog.has_table_privilege(current_user, 'context.item_links', 'SELECT, INSERT, UPDATE, DELETE')     AS item_links_rw",
            )
            .fetch_one(&mut *tx)
            .await
            .with_context(|| {
                format!("boot self-check probe failed checking circles/ACL/item_links table privileges as {role_name:?}")
            })?;

            let circles_rw: bool = acl_privs.get("circles_rw");
            let circles_del: bool = acl_privs.get("circles_del");
            let circle_members_rw: bool = acl_privs.get("circle_members_rw");
            let item_members_rw: bool = acl_privs.get("item_members_rw");
            let item_circles_rw: bool = acl_privs.get("item_circles_rw");
            let item_links_rw: bool = acl_privs.get("item_links_rw");

            tx.rollback().await.ok();

            if whoami_user != role_name {
                bail!(
                    "boot self-check probe mismatch for {role_name:?}: context.whoami() returned {whoami_user:?}"
                );
            }
            if !circles_rw || circles_del {
                bail!(
                    "boot self-check failed for {role_name:?}: context.circles must have SELECT/INSERT/UPDATE and NO DELETE (rw={circles_rw}, del={circles_del})"
                );
            }
            if !circle_members_rw || !item_members_rw || !item_circles_rw || !item_links_rw {
                bail!(
                    "boot self-check failed for {role_name:?}: missing SELECT/INSERT/UPDATE/DELETE grants on ACL/link tables (circle_members={circle_members_rw}, item_members={item_members_rw}, item_circles={item_circles_rw}, item_links={item_links_rw})"
                );
            }
        }

        Ok(enabled_users)
    }

    /// Fail-closed verification of `ingest.sources` & `ingest.imap_cursors` privileges and mutual
    /// isolation (called at startup and by `doctor` when `sources.enabled = true`).
    pub async fn verify_ingest_schema(&self, enabled_users: &[McpUser]) -> Result<()> {
        let has_ingest: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_schema_privilege(current_user, 'ingest', 'USAGE')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking USAGE on schema ingest (run `cargo migrate` and apply `docs/roles.sql` grants)")?;
        if !has_ingest {
            bail!("ingest self-check failed: lifecontext_mcp lacks USAGE on schema ingest");
        }

        let public_has_ingest: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_schema_privilege('public', 'ingest', 'USAGE')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking PUBLIC privilege on schema ingest")?;
        if public_has_ingest {
            bail!("ingest self-check failed: PUBLIC must NOT have USAGE on schema ingest");
        }

        for tbl in ["ingest.sources", "ingest.imap_cursors"] {
            let ok: bool = sqlx::query_scalar(
                "SELECT pg_catalog.has_table_privilege(current_user, $1, 'SELECT, INSERT, UPDATE, DELETE')",
            )
            .bind(tbl)
            .fetch_one(&self.main)
            .await
            .with_context(|| format!("ingest self-check failed checking privileges on {tbl}"))?;
            if !ok {
                bail!("ingest self-check failed: lifecontext_mcp lacks rw privileges on {tbl}");
            }
        }

        let audit_select_insert: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(current_user, 'ingest.audit_log', 'SELECT, INSERT')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking SELECT/INSERT privileges on ingest.audit_log")?;
        if !audit_select_insert {
            bail!(
                "ingest self-check failed: lifecontext_mcp lacks SELECT/INSERT on ingest.audit_log"
            );
        }

        let audit_can_update: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(current_user, 'ingest.audit_log', 'UPDATE')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking UPDATE privilege on ingest.audit_log")?;
        let audit_can_delete: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(current_user, 'ingest.audit_log', 'DELETE')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking DELETE privilege on ingest.audit_log")?;
        if audit_can_update || audit_can_delete {
            bail!(
                "ingest self-check failed: lifecontext_mcp must have SELECT/INSERT ONLY (no UPDATE/DELETE) on ingest.audit_log"
            );
        }

        let triage_privs: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(current_user, 'ingest.email_triage', 'SELECT, INSERT, DELETE')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking SELECT/INSERT/DELETE privileges on ingest.email_triage (apply migration 20261214000001_email_triage.sql and docs/roles.sql grants)")?;
        if !triage_privs {
            bail!(
                "ingest self-check failed: lifecontext_mcp lacks SELECT/INSERT/DELETE on ingest.email_triage"
            );
        }

        let triage_can_update: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(current_user, 'ingest.email_triage', 'UPDATE')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking UPDATE privilege on ingest.email_triage")?;
        if triage_can_update {
            bail!(
                "ingest self-check failed: lifecontext_mcp must have SELECT/INSERT/DELETE ONLY (no UPDATE) on ingest.email_triage"
            );
        }

        for user in enabled_users {
            let role_name = user.db_role.as_str();
            let user_has_ingest: bool =
                sqlx::query_scalar("SELECT pg_catalog.has_schema_privilege($1, 'ingest', 'USAGE')")
                    .bind(role_name)
                    .fetch_one(&self.main)
                    .await
                    .with_context(|| {
                        format!("ingest self-check failed inspecting role {role_name:?}")
                    })?;
            if user_has_ingest {
                bail!(
                    "ingest self-check failed: enabled db_role {role_name:?} must NOT have USAGE on schema ingest"
                );
            }
        }

        Ok(())
    }

    pub async fn close(&self) {
        self.main.close().await;
        self.file.close().await;
    }
}

fn parse_mcp_user_row(row: sqlx::postgres::PgRow) -> Result<McpUser, AppError> {
    let rauthy_sub: String = row.get("rauthy_sub");
    let raw_role: String = row.get("db_role");
    let db_role = DbRole::parse(&raw_role).map_err(|err| {
        tracing::error!(db_role = %raw_role, "invalid db_role stored in mcp.users");
        AppError::Internal(err)
    })?;
    Ok(McpUser {
        rauthy_sub,
        db_role,
    })
}

async fn run_user_tx<T, F>(pool: &PgPool, ctx: &TxContext, f: F) -> Result<T, AppError>
where
    F: for<'c> FnOnce(&'c mut Transaction<'_, Postgres>) -> BoxFuture<'c, Result<T, AppError>>,
{
    let begin_sql = match ctx.mode {
        TxMode::ReadOnly => "BEGIN TRANSACTION READ ONLY",
        TxMode::ReadWrite => "BEGIN TRANSACTION READ WRITE",
    };

    let mut tx = pool
        .begin_with(begin_sql)
        .await
        .map_err(AppError::from_sqlx)?;
    let timeout_str = format!("{}ms", ctx.statement_timeout_ms);

    // Atomically verify `mcp.users.enabled = TRUE` before dropping privileges via `set_config('role', ...)`
    // in a single round-trip. Disabling a user immediately blocks MCP tools, file links, and sync writes.
    match sqlx::query(
        "SELECT
           pg_catalog.set_config('role', u.db_role, true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true),
           pg_catalog.set_config('statement_timeout', $2, true),
           pg_catalog.set_config('lock_timeout', '2s', true),
           pg_catalog.set_config('idle_in_transaction_session_timeout', '30s', true),
           pg_catalog.set_config('lifecontext.actor', $3, true),
           pg_catalog.set_config('lifecontext.reason', COALESCE($4, ''), true)
         FROM mcp.users u
         WHERE u.db_role = $1 AND u.enabled = TRUE
         LIMIT 1",
    )
    .bind(ctx.db_role.as_str())
    .bind(&timeout_str)
    .bind(&ctx.actor)
    .bind(ctx.reason.as_deref())
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(_)) => {}
        Ok(None) => {
            let _ = tx.rollback().await;
            return Err(AppError::Forbidden(
                "User account is disabled or not registered.".to_string(),
            ));
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(AppError::from_sqlx(err));
        }
    }

    match f(&mut tx).await {
        Ok(val) => {
            tx.commit().await.map_err(AppError::from_sqlx)?;
            Ok(val)
        }
        Err(err) => {
            let _ = tx.rollback().await;
            Err(err)
        }
    }
}
