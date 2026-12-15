use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use secrecy::ExposeSecret;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow};
use sqlx::{Executor, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::config::{Config, DbRole};
use crate::error::{AppError, McpErrorCode};
use crate::types::BoxFuture;
use crate::validated::{CircleName, UserId, Username};

/// Validated user record loaded from PostgreSQL `mcp.users_ro`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbUser {
    pub user_id: UserId,
    pub username: DbRole,
    pub display_name: String,
    pub can_access_vault: bool,
    pub is_admin: bool,
    pub enabled: bool,
    pub tokens_valid_after: Option<DateTime<Utc>>,
}

/// Validated external OIDC identity joined with `mcp.users_ro`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdentity {
    pub issuer: String,
    pub subject: String,
    pub email: String,
    pub user: DbUser,
}

impl UserIdentity {
    pub const fn user_id(&self) -> UserId {
        self.user.user_id
    }

    pub fn username(&self) -> &Username {
        &self.user.username
    }
}

/// Outcome of looking up an external OIDC `(issuer, subject)` identity without filtering out disabled users.
/// Distinguishes unknown identities from disabled accounts so OAuth callbacks fail closed and
/// never auto-provision a second account for a disabled user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityLookupStatus {
    NotFound,
    Enabled(UserIdentity),
    Disabled,
}

/// Parameters for `DbPools::provision_oidc_user` (`mcp.provision_oidc_user`).
#[derive(Debug, Clone)]
pub struct ProvisionOidcUserParams<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
    pub preferred_username: &'a str,
    pub display_name: &'a str,
    pub email: &'a str,
    pub can_access_vault: bool,
    pub starter_circles: &'a [CircleName],
}

/// Result of `DbPools::provision_oidc_user`: the active `UserIdentity` and whether the user was newly created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedUser {
    pub identity: UserIdentity,
    pub created: bool,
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
    pub actor: String,
    pub reason: Option<String>,
    pub mode: TxMode,
    pub statement_timeout_ms: u64,
}

impl TxContext {
    pub fn read_only(user_id: UserId, actor: String, statement_timeout_ms: u64) -> Self {
        Self {
            user_id,
            actor,
            reason: None,
            mode: TxMode::ReadOnly,
            statement_timeout_ms,
        }
    }

    pub fn read_write(
        user_id: UserId,
        actor: String,
        reason: Option<String>,
        statement_timeout_ms: u64,
    ) -> Self {
        Self {
            user_id,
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

    /// Raw main pool - ONLY for `mcp.*` / `ingest.*` queries as `lifecontext_mcp` and `/readyz`.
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

    /// Look up an external OIDC `(issuer, subject)` distinguishing `NotFound`, `Enabled(UserIdentity)`,
    /// and `Disabled` so OAuth callbacks never auto-provision a second account for a disabled user.
    pub async fn lookup_identity_status(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<IdentityLookupStatus, AppError> {
        let row = sqlx::query(
            "SELECT
               ui.issuer,
               ui.subject,
               ui.email,
               u.user_id,
               u.username,
               u.display_name,
               u.can_access_vault,
               u.is_admin,
               u.enabled,
               NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after
             FROM mcp.user_identities ui
             JOIN mcp.users_ro u ON u.user_id = ui.user_id
             WHERE ui.issuer = $1
               AND ui.subject = $2",
        )
        .bind(issuer)
        .bind(subject)
        .fetch_optional(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(row) = row else {
            return Ok(IdentityLookupStatus::NotFound);
        };
        let enabled: bool = row.get("enabled");
        if !enabled {
            return Ok(IdentityLookupStatus::Disabled);
        }
        Ok(IdentityLookupStatus::Enabled(parse_user_identity_row(row)?))
    }

    /// Look up an enabled user by external OIDC `(issuer, subject)` in `mcp.user_identities JOIN mcp.users_ro`.
    pub async fn lookup_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserIdentity>, AppError> {
        match self.lookup_identity_status(issuer, subject).await? {
            IdentityLookupStatus::Enabled(identity) => Ok(Some(identity)),
            IdentityLookupStatus::NotFound | IdentityLookupStatus::Disabled => Ok(None),
        }
    }

    /// Atomically look up or auto-provision an OIDC user via `mcp.provision_oidc_user(...)`.
    /// Always inserts `is_admin = FALSE`, joins existing active `starter_circles` as `write`,
    /// and fails closed with `McpErrorCode::UserDisabled` if `(issuer, subject)` belongs to a disabled user.
    pub async fn provision_oidc_user(
        &self,
        params: &ProvisionOidcUserParams<'_>,
    ) -> Result<ProvisionedUser, AppError> {
        let starter_circles: Vec<&str> = params
            .starter_circles
            .iter()
            .map(CircleName::as_str)
            .collect();

        let row = sqlx::query(
            "SELECT
               user_id,
               username,
               display_name,
               can_access_vault,
               is_admin,
               enabled,
               created
             FROM mcp.provision_oidc_user($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(params.issuer)
        .bind(params.subject)
        .bind(params.preferred_username)
        .bind(params.display_name)
        .bind(params.email)
        .bind(params.can_access_vault)
        .bind(&starter_circles)
        .fetch_one(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        let created: bool = row.get("created");
        let raw_user_id: Uuid = row.get("user_id");
        let user_id = UserId::from_non_nil(raw_user_id).map_err(|err| {
            tracing::error!(
                user_id = %raw_user_id,
                "invalid user_id returned by mcp.provision_oidc_user"
            );
            AppError::Internal(err.into())
        })?;
        let raw_username: String = row.get("username");
        let username = DbRole::parse(&raw_username).map_err(|err| {
            tracing::error!(
                username = %raw_username,
                "invalid username returned by mcp.provision_oidc_user"
            );
            AppError::Internal(err.into())
        })?;
        let issuer = params.issuer.trim().to_string();
        let subject = params.subject.trim().to_string();

        if !created {
            match self.lookup_identity_status(&issuer, &subject).await? {
                IdentityLookupStatus::Enabled(identity) => {
                    return Ok(ProvisionedUser {
                        identity,
                        created: false,
                    });
                }
                IdentityLookupStatus::Disabled => {
                    return Err(AppError::tool(
                        McpErrorCode::UserDisabled,
                        "User account is disabled.",
                    ));
                }
                IdentityLookupStatus::NotFound => {}
            }
        }

        let user = DbUser {
            user_id,
            username,
            display_name: row.get("display_name"),
            can_access_vault: row.get("can_access_vault"),
            is_admin: row.get("is_admin"),
            enabled: row.get("enabled"),
            tokens_valid_after: None,
        };
        Ok(ProvisionedUser {
            identity: UserIdentity {
                issuer,
                subject,
                email: params.email.trim().to_string(),
                user,
            },
            created,
        })
    }

    /// Look up an enabled user identity matching exact `(user_id, issuer, subject)`.
    pub async fn lookup_user_identity(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserIdentity>, AppError> {
        let row = sqlx::query(
            "SELECT
               ui.issuer,
               ui.subject,
               ui.email,
               u.user_id,
               u.username,
               u.display_name,
               u.can_access_vault,
               u.is_admin,
               u.enabled,
               NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after
             FROM mcp.user_identities ui
             JOIN mcp.users_ro u ON u.user_id = ui.user_id
             WHERE u.user_id = $1
               AND ui.issuer = $2
               AND ui.subject = $3
               AND u.enabled = TRUE",
        )
        .bind(user_id.as_uuid())
        .bind(issuer)
        .bind(subject)
        .fetch_optional(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        row.map(parse_user_identity_row).transpose()
    }

    /// Look up an enabled user in `mcp.users_ro` by immutable `user_id` UUID.
    pub async fn lookup_user_by_id(&self, user_id: UserId) -> Result<Option<DbUser>, AppError> {
        let row = sqlx::query(
            "SELECT
               user_id,
               username,
               display_name,
               can_access_vault,
               is_admin,
               enabled,
               NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after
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
               can_access_vault,
               is_admin,
               enabled,
               NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after
             FROM mcp.users_ro
             WHERE username = $1 AND enabled = TRUE",
        )
        .bind(username)
        .fetch_optional(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        row.map(parse_db_user_row).transpose()
    }

    /// Fail-closed check whether `user_id` exists and is enabled in `mcp.users_ro`.
    pub async fn is_user_enabled_by_id(&self, user_id: UserId) -> Result<bool, AppError> {
        Ok(self.lookup_user_by_id(user_id).await?.is_some())
    }

    /// Fail-closed check whether `username` exists and is enabled in `mcp.users_ro`.
    pub async fn is_user_enabled(&self, username: &str) -> Result<bool, AppError> {
        Ok(self.lookup_user_by_username(username).await?.is_some())
    }

    /// List all enabled users from `mcp.users_ro`, validating every `user_id` and `username`.
    pub async fn list_enabled_users(&self) -> Result<Vec<DbUser>, AppError> {
        let rows = sqlx::query(
            "SELECT
               user_id,
               username,
               display_name,
               can_access_vault,
               is_admin,
               enabled,
               NULLIF(tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after
             FROM mcp.users_ro
             WHERE enabled = TRUE
             ORDER BY username ASC",
        )
        .fetch_all(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        rows.into_iter().map(parse_db_user_row).collect()
    }

    /// One-time upgrade helper: replace `'__legacy__'` issuer sentinel in `mcp.user_identities`
    /// and `mcp.refresh_tokens` with the verified canonical OIDC issuer. Must ONLY be called by `serve`.
    pub async fn bind_legacy_issuer(&self, issuer: &str) -> Result<u64, AppError> {
        let count: i64 = sqlx::query_scalar("SELECT mcp.bind_legacy_issuer($1)")
            .bind(issuer)
            .fetch_one(&self.main)
            .await
            .map_err(AppError::from_sqlx)?;
        Ok(count.max(0) as u64)
    }

    /// Refresh `last_login_at` (and non-empty email) for an existing external identity.
    pub async fn touch_identity_login(
        &self,
        issuer: &str,
        subject: &str,
        email: Option<&str>,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT mcp.touch_identity_login($1, $2, $3)")
            .bind(issuer)
            .bind(subject)
            .bind(email)
            .execute(&self.main)
            .await
            .map_err(AppError::from_sqlx)?;
        Ok(())
    }

    /// Mandatory O(1) fail-closed startup self-check (RFC 0003 Sec 4.2). Exits non-zero if any
    /// privilege or empty-GUC RLS invariant is violated. Returns the list of enabled users.
    pub async fn boot_self_check(&self) -> Result<Vec<DbUser>> {
        // Stage 1: Verify runtime proxy role (`lifecontext_mcp`) firewall & mcp.* grants.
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

        for tbl in [
            "mcp.refresh_tokens",
            "mcp.oauth_clients",
            "mcp.blob_uploads",
            "mcp.blob_upload_parts",
        ] {
            let ok: bool = sqlx::query_scalar(
                "SELECT pg_catalog.has_table_privilege(current_user, $1, 'SELECT, INSERT, UPDATE, DELETE')",
            )
            .bind(tbl)
            .fetch_one(&self.main)
            .await
            .with_context(|| format!("boot self-check failed checking {tbl} privileges"))?;
            if !ok {
                bail!(
                    "boot self-check failed: proxy role lacks SELECT/INSERT/UPDATE/DELETE on {tbl}"
                );
            }
        }

        let mcp_can_check_pub = self
            .role_has_function_priv_oid(
                "lifecontext_mcp",
                "mcp",
                "check_file_published",
                "uuid, text",
                "EXECUTE",
            )
            .await?;
        if !mcp_can_check_pub {
            bail!(
                "boot self-check failed: proxy role lacks EXECUTE on mcp.check_file_published(uuid, text)"
            );
        }
        let mcp_can_assert_pub = self
            .role_has_function_priv_oid(
                "lifecontext_mcp",
                "context",
                "assert_upload_publishable",
                "uuid, text",
                "EXECUTE",
            )
            .await?;
        if mcp_can_assert_pub {
            bail!(
                "boot self-check failed: proxy role must NOT have EXECUTE on context.assert_upload_publishable(uuid, text)"
            );
        }

        // Verify lifecontext_mcp has SELECT ONLY on mcp.users_ro, mcp.user_identities, mcp.user_invites.
        for tbl in ["mcp.users_ro", "mcp.user_identities", "mcp.user_invites"] {
            let privs = sqlx::query(
                "SELECT
                   pg_catalog.has_table_privilege(current_user, $1, 'SELECT') AS can_select,
                   pg_catalog.has_table_privilege(current_user, $1, 'INSERT') AS can_insert,
                   pg_catalog.has_table_privilege(current_user, $1, 'UPDATE') AS can_update,
                   pg_catalog.has_table_privilege(current_user, $1, 'DELETE') AS can_delete",
            )
            .bind(tbl)
            .fetch_one(&self.main)
            .await
            .with_context(|| format!("boot self-check failed checking {tbl} privileges"))?;

            let can_select: bool = privs.get("can_select");
            let can_write = privs.get::<bool, _>("can_insert")
                || privs.get::<bool, _>("can_update")
                || privs.get::<bool, _>("can_delete");
            if !can_select || can_write {
                bail!(
                    "boot self-check failed: lifecontext_mcp must have SELECT ONLY on {tbl} (select={can_select}, write={can_write})"
                );
            }
        }

        // Stage 2: O(1) verification of static capability roles (`lifecontext_user` & `lifecontext_vault`)
        // using OID overloads so zero schema USAGE on `context`/`vault` for `lifecontext_mcp` is preserved.
        for role_name in ["lifecontext_user", "lifecontext_vault"] {
            let target = sqlx::query(
                "SELECT
                   r.rolsuper,
                   r.rolbypassrls,
                   r.rolcanlogin,
                   pg_catalog.pg_has_role(current_user, r.oid, 'SET') AS can_set,
                   COALESCE((
                     SELECT pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
                     FROM pg_catalog.pg_namespace n WHERE n.nspname = 'context'
                   ), FALSE) AS has_context,
                   COALESCE((
                     SELECT pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
                     FROM pg_catalog.pg_namespace n WHERE n.nspname = 'vault'
                   ), FALSE) AS has_vault,
                   COALESCE((
                     SELECT pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
                     FROM pg_catalog.pg_namespace n WHERE n.nspname = 'mcp'
                   ), FALSE) AS has_mcp,
                   COALESCE((
                     SELECT pg_catalog.has_schema_privilege(r.oid, n.oid, 'USAGE')
                     FROM pg_catalog.pg_namespace n WHERE n.nspname = 'ingest'
                   ), FALSE) AS has_ingest
                 FROM pg_catalog.pg_roles r
                 WHERE r.rolname = $1",
            )
            .bind(role_name)
            .fetch_optional(&self.main)
            .await
            .with_context(|| format!("boot self-check failed inspecting role {role_name:?}"))?
            .with_context(|| {
                format!(
                    "boot self-check failed: static role {role_name:?} does not exist (run: lifecontext roles-sql | psql -U postgres -d context -v ON_ERROR_STOP=1)"
                )
            })?;

            let target_super: bool = target.get("rolsuper");
            let target_bypass: bool = target.get("rolbypassrls");
            let target_login: bool = target.get("rolcanlogin");
            let can_set: bool = target.get("can_set");
            let target_has_context: bool = target.get("has_context");
            let target_has_vault: bool = target.get("has_vault");
            let target_has_mcp: bool = target.get("has_mcp");
            let target_has_ingest: bool = target.get("has_ingest");

            if target_super || target_bypass || target_login {
                bail!(
                    "boot self-check failed: static role {role_name:?} must be NOSUPERUSER, NOBYPASSRLS, NOLOGIN (super={target_super}, bypassrls={target_bypass}, login={target_login})"
                );
            }
            if !can_set {
                bail!(
                    "boot self-check failed: lifecontext_mcp lacks SET membership on static role {role_name:?}"
                );
            }
            if !target_has_context {
                bail!(
                    "boot self-check failed: static role {role_name:?} lacks USAGE on schema context"
                );
            }
            if target_has_mcp || target_has_ingest {
                bail!(
                    "boot self-check failed: static role {role_name:?} must NOT have USAGE on mcp/ingest (mcp={target_has_mcp}, ingest={target_has_ingest})"
                );
            }
            let expect_vault = role_name == "lifecontext_vault";
            if target_has_vault != expect_vault {
                bail!(
                    "boot self-check failed: static role {role_name:?} vault USAGE mismatch (expected={expect_vault}, actual={target_has_vault})"
                );
            }

            // Neither capability role may hold direct grants on `context.users`.
            for priv_name in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
                if self
                    .role_has_table_priv_oid(role_name, "context", "users", priv_name)
                    .await?
                {
                    bail!(
                        "boot self-check failed: static role {role_name:?} must NOT have direct {priv_name} grant on context.users"
                    );
                }
            }

            // Neither capability role may hold direct table grants on `mcp.blob_uploads` /
            // `mcp.blob_upload_parts` or EXECUTE on `mcp.check_file_published(uuid, text)`.
            for tbl in ["blob_uploads", "blob_upload_parts"] {
                for priv_name in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
                    if self
                        .role_has_table_priv_oid(role_name, "mcp", tbl, priv_name)
                        .await?
                    {
                        bail!(
                            "boot self-check failed: static role {role_name:?} must NOT have direct {priv_name} grant on mcp.{tbl}"
                        );
                    }
                }
            }
            if self
                .role_has_function_priv_oid(
                    role_name,
                    "mcp",
                    "check_file_published",
                    "uuid, text",
                    "EXECUTE",
                )
                .await?
            {
                bail!(
                    "boot self-check failed: static role {role_name:?} must NOT have EXECUTE on mcp.check_file_published(uuid, text)"
                );
            }

            // Both capability roles must have EXECUTE on `context.assert_upload_publishable(uuid, text)`.
            if !self
                .role_has_function_priv_oid(
                    role_name,
                    "context",
                    "assert_upload_publishable",
                    "uuid, text",
                    "EXECUTE",
                )
                .await?
            {
                bail!(
                    "boot self-check failed: static role {role_name:?} lacks EXECUTE on context.assert_upload_publishable(uuid, text)"
                );
            }

            // Both capability roles must have SELECT ONLY (no write) on `context.user_directory`.
            let dir_sel = self
                .role_has_table_priv_oid(role_name, "context", "user_directory", "SELECT")
                .await?;
            let dir_write = self
                .role_has_table_priv_oid(role_name, "context", "user_directory", "INSERT")
                .await?
                || self
                    .role_has_table_priv_oid(role_name, "context", "user_directory", "UPDATE")
                    .await?
                || self
                    .role_has_table_priv_oid(role_name, "context", "user_directory", "DELETE")
                    .await?;
            if !dir_sel || dir_write {
                bail!(
                    "boot self-check failed: static role {role_name:?} must have SELECT ONLY on context.user_directory (select={dir_sel}, write={dir_write})"
                );
            }
        }

        // Verify `lifecontext_user` table grants (OID overloads).
        for tbl in ["items", "circles"] {
            let rw = self
                .role_has_table_priv_oid(
                    "lifecontext_user",
                    "context",
                    tbl,
                    "SELECT, INSERT, UPDATE",
                )
                .await?;
            let del = self
                .role_has_table_priv_oid("lifecontext_user", "context", tbl, "DELETE")
                .await?;
            if !rw || del {
                bail!(
                    "boot self-check failed: lifecontext_user must have SELECT/INSERT/UPDATE and NO DELETE on context.{tbl} (rw={rw}, del={del})"
                );
            }
        }
        for tbl in [
            "circle_members",
            "item_members",
            "item_circles",
            "item_links",
        ] {
            let rw = self
                .role_has_table_priv_oid(
                    "lifecontext_user",
                    "context",
                    tbl,
                    "SELECT, INSERT, UPDATE, DELETE",
                )
                .await?;
            if !rw {
                bail!(
                    "boot self-check failed: lifecontext_user lacks SELECT/INSERT/UPDATE/DELETE on context.{tbl}"
                );
            }
        }
        let audit_sel = self
            .role_has_table_priv_oid("lifecontext_user", "context", "audit_log", "SELECT")
            .await?;
        let audit_ins = self
            .role_has_table_priv_oid("lifecontext_user", "context", "audit_log", "INSERT")
            .await?;
        let audit_upd = self
            .role_has_table_priv_oid("lifecontext_user", "context", "audit_log", "UPDATE")
            .await?;
        let audit_del = self
            .role_has_table_priv_oid("lifecontext_user", "context", "audit_log", "DELETE")
            .await?;
        if !audit_sel || audit_ins || audit_upd || audit_del {
            bail!(
                "boot self-check failed: lifecontext_user must have SELECT ONLY on context.audit_log"
            );
        }

        // Verify `lifecontext_vault` vault table grants (OID overloads).
        for tbl in ["secrets", "files"] {
            let rw = self
                .role_has_table_priv_oid(
                    "lifecontext_vault",
                    "vault",
                    tbl,
                    "SELECT, INSERT, UPDATE",
                )
                .await?;
            let del = self
                .role_has_table_priv_oid("lifecontext_vault", "vault", tbl, "DELETE")
                .await?;
            if !rw || del {
                bail!(
                    "boot self-check failed: lifecontext_vault must have SELECT/INSERT/UPDATE and NO DELETE on vault.{tbl} (rw={rw}, del={del})"
                );
            }
        }
        let sv_sel = self
            .role_has_table_priv_oid("lifecontext_vault", "vault", "secret_versions", "SELECT")
            .await?;
        let sv_ins = self
            .role_has_table_priv_oid("lifecontext_vault", "vault", "secret_versions", "INSERT")
            .await?;
        let sv_upd = self
            .role_has_table_priv_oid("lifecontext_vault", "vault", "secret_versions", "UPDATE")
            .await?;
        let sv_del = self
            .role_has_table_priv_oid("lifecontext_vault", "vault", "secret_versions", "DELETE")
            .await?;
        if !sv_sel || sv_ins || sv_upd || sv_del {
            bail!(
                "boot self-check failed: lifecontext_vault must have SELECT ONLY on vault.secret_versions"
            );
        }

        // Stage 3: Empty-GUC fail-closed probes (rolled-back READ ONLY and READ WRITE transactions).
        self.probe_empty_guc_fail_closed().await?;

        // Stage 4: Read enabled users from `mcp.users_ro`.
        let enabled_users = self
            .list_enabled_users()
            .await
            .context("boot self-check failed reading enabled users from mcp.users_ro")?;

        if enabled_users.is_empty() {
            tracing::warn!(
                "context.users has 0 enabled users; run `lifecontext bootstrap --username <name>` before first login"
            );
        }

        Ok(enabled_users)
    }

    async fn role_has_table_priv_oid(
        &self,
        role_name: &str,
        schema: &str,
        table: &str,
        priv_spec: &str,
    ) -> Result<bool> {
        let res: Option<bool> = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(r.oid, c.oid, $4)
             FROM pg_catalog.pg_roles r
             JOIN pg_catalog.pg_namespace n ON n.nspname = $2
             JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = $3
             WHERE r.rolname = $1",
        )
        .bind(role_name)
        .bind(schema)
        .bind(table)
        .bind(priv_spec)
        .fetch_optional(&self.main)
        .await
        .with_context(|| {
            format!(
                "boot self-check failed checking {priv_spec} for {role_name} on {schema}.{table}"
            )
        })?;

        res.with_context(|| {
            format!(
                "boot self-check failed: relation {schema}.{table} or role {role_name} not found"
            )
        })
    }

    async fn role_has_function_priv_oid(
        &self,
        role_name: &str,
        schema: &str,
        func_name: &str,
        arg_types: &str,
        priv_spec: &str,
    ) -> Result<bool> {
        let res: Option<bool> = sqlx::query_scalar(
            "SELECT pg_catalog.has_function_privilege(r.oid, p.oid, $5)
             FROM pg_catalog.pg_roles r
             JOIN pg_catalog.pg_namespace n ON n.nspname = $2
             JOIN pg_catalog.pg_proc p ON p.pronamespace = n.oid AND p.proname = $3
             WHERE r.rolname = $1
               AND pg_catalog.oidvectortypes(p.proargtypes) = $4",
        )
        .bind(role_name)
        .bind(schema)
        .bind(func_name)
        .bind(arg_types)
        .bind(priv_spec)
        .fetch_optional(&self.main)
        .await
        .with_context(|| {
            format!(
                "boot self-check failed checking {priv_spec} for {role_name} on {schema}.{func_name}({arg_types})"
            )
        })?;

        res.with_context(|| {
            format!(
                "boot self-check failed: function {schema}.{func_name}({arg_types}) or role {role_name} not found"
            )
        })
    }

    async fn probe_empty_guc_fail_closed(&self) -> Result<()> {
        // 3a. READ ONLY probe as `lifecontext_user` with unset, empty `''`, and invalid `'not-a-uuid'`
        // `lifecontext.user_id`.
        {
            let mut tx = self
                .main
                .begin_with("BEGIN TRANSACTION READ ONLY")
                .await
                .context("boot self-check empty-GUC probe failed to begin tx (lifecontext_user)")?;

            sqlx::query(
                "SELECT
                   pg_catalog.set_config('role', 'lifecontext_user', true),
                   pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
            )
            .execute(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed switching to lifecontext_user")?;

            let acting_id: Option<Uuid> = sqlx::query_scalar("SELECT context.acting_user_id()")
                .fetch_one(&mut *tx)
                .await
                .context(
                    "boot self-check empty-GUC probe failed calling context.acting_user_id()",
                )?;
            let acting: Option<String> = sqlx::query_scalar("SELECT context.acting_user()")
                .fetch_one(&mut *tx)
                .await
                .context("boot self-check empty-GUC probe failed calling context.acting_user()")?;
            if acting_id.is_some() || acting.is_some() {
                let _ = tx.rollback().await;
                bail!(
                    "boot self-check failed: context.acting_user_id()/acting_user() must return NULL when GUC is unset (got id={acting_id:?}, user={acting:?})"
                );
            }

            let whoami_row = sqlx::query(
                "SELECT user_id, username, allowed_spaces, can_access_vault FROM context.whoami()",
            )
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed calling context.whoami()")?;
            let whoami_id: Option<Uuid> = whoami_row.get("user_id");
            let whoami_user: Option<String> = whoami_row.get("username");
            let whoami_spaces: Vec<String> = whoami_row.get("allowed_spaces");
            let whoami_vault: bool = whoami_row.get("can_access_vault");
            if whoami_id.is_some()
                || whoami_user.is_some()
                || !whoami_spaces.is_empty()
                || whoami_vault
            {
                let _ = tx.rollback().await;
                bail!(
                    "boot self-check failed: context.whoami() must return (NULL, NULL, {{}}, false) with unset GUC (got id={whoami_id:?}, user={whoami_user:?}, spaces={whoami_spaces:?}, vault={whoami_vault})"
                );
            }

            let counts = sqlx::query(
                "SELECT
                   (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
                   (SELECT count(*)::bigint FROM context.items)          AS items_cnt,
                   (SELECT count(*)::bigint FROM context.circles)        AS circles_cnt,
                   (SELECT count(*)::bigint FROM context.audit_log)      AS audit_cnt",
            )
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed counting context.* rows")?;
            let dir_cnt: i64 = counts.get("dir_cnt");
            let items_cnt: i64 = counts.get("items_cnt");
            let circles_cnt: i64 = counts.get("circles_cnt");
            let audit_cnt: i64 = counts.get("audit_cnt");
            if dir_cnt != 0 || items_cnt != 0 || circles_cnt != 0 || audit_cnt != 0 {
                let _ = tx.rollback().await;
                bail!(
                    "boot self-check failed: empty-GUC SELECT as lifecontext_user leaked rows (user_directory={dir_cnt}, items={items_cnt}, circles={circles_cnt}, audit_log={audit_cnt})"
                );
            }

            // Explicitly verify clearing GUC to empty string '' still resolves to NULL and 0 rows.
            let probe_uuid = Uuid::now_v7().to_string();
            sqlx::query(
                "SELECT
                   pg_catalog.set_config('lifecontext.user_id', $1, true),
                   pg_catalog.set_config('lifecontext.user_id', '', true)",
            )
            .bind(&probe_uuid)
            .execute(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed clearing lifecontext.user_id")?;

            let cleared = sqlx::query(
                "SELECT
                   context.acting_user_id() AS uid,
                   context.acting_user()    AS uname,
                   (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
                   (SELECT count(*)::bigint FROM context.items)          AS items_cnt",
            )
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed verifying cleared GUC")?;
            let cleared_uid: Option<Uuid> = cleared.get("uid");
            let cleared_uname: Option<String> = cleared.get("uname");
            let cleared_dir: i64 = cleared.get("dir_cnt");
            let cleared_items: i64 = cleared.get("items_cnt");
            if cleared_uid.is_some()
                || cleared_uname.is_some()
                || cleared_dir != 0
                || cleared_items != 0
            {
                let _ = tx.rollback().await;
                bail!(
                    "boot self-check failed: cleared lifecontext.user_id GUC must fail closed (uid={cleared_uid:?}, uname={cleared_uname:?}, user_directory={cleared_dir}, items={cleared_items})"
                );
            }

            // Explicitly verify invalid non-UUID GUC `'not-a-uuid'` fails closed cleanly (no 22P02 crash, 0 rows).
            sqlx::query("SELECT pg_catalog.set_config('lifecontext.user_id', 'not-a-uuid', true)")
                .execute(&mut *tx)
                .await
                .context("boot self-check invalid-GUC probe failed setting lifecontext.user_id")?;

            let invalid = sqlx::query(
                "SELECT
                   context.acting_user_id() AS uid,
                   context.acting_user()    AS uname,
                   (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
                   (SELECT count(*)::bigint FROM context.items)          AS items_cnt",
            )
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check invalid-GUC probe failed querying with invalid UUID")?;
            let invalid_uid: Option<Uuid> = invalid.get("uid");
            let invalid_uname: Option<String> = invalid.get("uname");
            let invalid_dir: i64 = invalid.get("dir_cnt");
            let invalid_items: i64 = invalid.get("items_cnt");
            let _ = tx.rollback().await;
            if invalid_uid.is_some()
                || invalid_uname.is_some()
                || invalid_dir != 0
                || invalid_items != 0
            {
                bail!(
                    "boot self-check failed: invalid lifecontext.user_id GUC must fail closed (uid={invalid_uid:?}, uname={invalid_uname:?}, user_directory={invalid_dir}, items={invalid_items})"
                );
            }
        }

        // 3b. READ ONLY probe as `lifecontext_vault` with empty `''` and invalid `'not-a-uuid'` `lifecontext.user_id`.
        for bad_guc in ["", "not-a-uuid"] {
            let mut tx = self
                .main
                .begin_with("BEGIN TRANSACTION READ ONLY")
                .await
                .context(
                    "boot self-check empty-GUC probe failed to begin tx (lifecontext_vault)",
                )?;

            sqlx::query(
                "SELECT
                   pg_catalog.set_config('role', 'lifecontext_vault', true),
                   pg_catalog.set_config('lifecontext.user_id', $1, true),
                   pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
            )
            .bind(bad_guc)
            .execute(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed switching to lifecontext_vault")?;

            let can_vault: bool = sqlx::query_scalar("SELECT context.my_can_access_vault()")
                .fetch_one(&mut *tx)
                .await
                .context(
                    "boot self-check empty-GUC probe failed calling context.my_can_access_vault()",
                )?;
            if can_vault {
                let _ = tx.rollback().await;
                bail!(
                    "boot self-check failed: context.my_can_access_vault() must return false with GUC {bad_guc:?}"
                );
            }

            let counts = sqlx::query(
                "SELECT
                   (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
                   (SELECT count(*)::bigint FROM context.items)          AS items_cnt,
                   (SELECT count(*)::bigint FROM vault.secrets)          AS secrets_cnt,
                   (SELECT count(*)::bigint FROM vault.files)            AS files_cnt,
                   (SELECT count(*)::bigint FROM vault.secret_versions)  AS secret_versions_cnt",
            )
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed counting vault.* rows")?;
            let dir_cnt: i64 = counts.get("dir_cnt");
            let items_cnt: i64 = counts.get("items_cnt");
            let secrets_cnt: i64 = counts.get("secrets_cnt");
            let files_cnt: i64 = counts.get("files_cnt");
            let sv_cnt: i64 = counts.get("secret_versions_cnt");
            let _ = tx.rollback().await;
            if dir_cnt != 0 || items_cnt != 0 || secrets_cnt != 0 || files_cnt != 0 || sv_cnt != 0 {
                bail!(
                    "boot self-check failed: bad-GUC ({bad_guc:?}) SELECT as lifecontext_vault leaked rows (user_directory={dir_cnt}, items={items_cnt}, secrets={secrets_cnt}, files={files_cnt}, secret_versions={sv_cnt})"
                );
            }
        }

        // 3c. READ WRITE probe as `lifecontext_vault` with empty/invalid GUC: INSERT into context.items MUST fail with 42501.
        for bad_guc in ["", "not-a-uuid"] {
            let mut tx = self
                .main
                .begin_with("BEGIN TRANSACTION READ WRITE")
                .await
                .context("boot self-check empty-GUC write probe failed to begin tx (items)")?;

            sqlx::query(
                "SELECT
                   pg_catalog.set_config('role', 'lifecontext_vault', true),
                   pg_catalog.set_config('lifecontext.user_id', $1, true),
                   pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
            )
            .bind(bad_guc)
            .execute(&mut *tx)
            .await
            .context(
                "boot self-check empty-GUC write probe failed switching to lifecontext_vault",
            )?;

            let insert_res = sqlx::query(
                "INSERT INTO context.items (space, title, body) VALUES ('__lc_probe_empty_guc', 'probe', 'probe')",
            )
            .execute(&mut *tx)
            .await;
            let _ = tx.rollback().await;

            match insert_res {
                Ok(_) => bail!(
                    "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.items unexpectedly succeeded"
                ),
                Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42501") => {
                }
                Err(err) => bail!(
                    "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.items returned unexpected error: {err}"
                ),
            }
        }

        // 3d. READ WRITE probe as `lifecontext_user` with empty/invalid GUC: INSERT into context.circles MUST fail with 42501.
        for bad_guc in ["", "not-a-uuid"] {
            let mut tx = self
                .main
                .begin_with("BEGIN TRANSACTION READ WRITE")
                .await
                .context("boot self-check empty-GUC write probe failed to begin tx (circles)")?;

            sqlx::query(
                "SELECT
                   pg_catalog.set_config('role', 'lifecontext_user', true),
                   pg_catalog.set_config('lifecontext.user_id', $1, true),
                   pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
            )
            .bind(bad_guc)
            .execute(&mut *tx)
            .await
            .context(
                "boot self-check empty-GUC write probe failed switching to lifecontext_user",
            )?;

            let insert_res =
                sqlx::query("INSERT INTO context.circles (name) VALUES ('__lc_probe_empty_guc')")
                    .execute(&mut *tx)
                    .await;
            let _ = tx.rollback().await;

            match insert_res {
                Ok(_) => bail!(
                    "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.circles unexpectedly succeeded"
                ),
                Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42501") => {
                }
                Err(err) => bail!(
                    "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.circles returned unexpected error: {err}"
                ),
            }
        }

        // 3e. Assert Row-Level Security (`relrowsecurity = TRUE`) is enabled on all
        // `context.*` (except `context.users`, unexposed to runtime capability roles) and `vault.*` tables.
        {
            let rls_rows = sqlx::query(
                "SELECT n.nspname AS schema_name, c.relname AS table_name, c.relrowsecurity
                 FROM pg_catalog.pg_class c
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                 WHERE c.relkind IN ('r', 'p')
                   AND (
                     (n.nspname = 'context' AND c.relname <> 'users')
                     OR n.nspname = 'vault'
                   )
                 ORDER BY n.nspname, c.relname",
            )
            .fetch_all(&self.main)
            .await
            .context("boot self-check failed querying pg_class.relrowsecurity")?;

            let mut checked = 0usize;
            for row in rls_rows {
                let schema: String = row.get("schema_name");
                let table: String = row.get("table_name");
                let rls_enabled: bool = row.get("relrowsecurity");
                if !rls_enabled {
                    bail!(
                        "boot self-check failed: Row-Level Security is disabled on {schema}.{table}"
                    );
                }
                checked += 1;
            }
            if checked < 10 {
                bail!(
                    "boot self-check failed: expected at least 10 RLS-protected tables in context/vault, found {checked}"
                );
            }
        }

        Ok(())
    }

    /// O(1) fail-closed verification of `ingest.*` privileges and mutual isolation
    /// (called at startup and by `doctor` when `sources.enabled = true`).
    pub async fn verify_ingest_schema(&self) -> Result<()> {
        let has_ingest: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_schema_privilege(current_user, 'ingest', 'USAGE')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking USAGE on schema ingest (run `lifecontext migrate` and `lifecontext roles-sql | psql -U postgres -d context -v ON_ERROR_STOP=1`)")?;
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
        .context("ingest self-check failed checking SELECT/INSERT/DELETE privileges on ingest.email_triage")?;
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

        for role_name in ["lifecontext_user", "lifecontext_vault"] {
            let role_has_ingest: bool =
                sqlx::query_scalar("SELECT pg_catalog.has_schema_privilege($1, 'ingest', 'USAGE')")
                    .bind(role_name)
                    .fetch_one(&self.main)
                    .await
                    .with_context(|| {
                        format!("ingest self-check failed inspecting role {role_name:?}")
                    })?;
            if role_has_ingest {
                bail!(
                    "ingest self-check failed: static role {role_name:?} must NOT have USAGE on schema ingest"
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

fn parse_db_user_row(row: PgRow) -> Result<DbUser, AppError> {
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
    Ok(DbUser {
        user_id,
        username,
        display_name: row.get("display_name"),
        can_access_vault: row.get("can_access_vault"),
        is_admin: row.get("is_admin"),
        enabled: row.get("enabled"),
        tokens_valid_after: row.get("tokens_valid_after"),
    })
}

fn parse_user_identity_row(row: PgRow) -> Result<UserIdentity, AppError> {
    let issuer: String = row.get("issuer");
    let subject: String = row.get("subject");
    let email: String = row.get("email");
    let user = parse_db_user_row(row)?;
    Ok(UserIdentity {
        issuer,
        subject,
        email,
        user,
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

    // Atomically verify `mcp.users_ro.enabled = TRUE` and set both the static capability PG role
    // (`lifecontext_vault` vs `lifecontext_user`) and `lifecontext.user_id` GUC in a single round-trip.
    match sqlx::query(
        "SELECT
           pg_catalog.set_config(
             'role',
             CASE WHEN u.can_access_vault THEN 'lifecontext_vault' ELSE 'lifecontext_user' END,
             true
           ),
           pg_catalog.set_config('lifecontext.user_id', u.user_id::text, true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true),
           pg_catalog.set_config('statement_timeout', $2, true),
           pg_catalog.set_config('lock_timeout', '2s', true),
           pg_catalog.set_config('idle_in_transaction_session_timeout', '30s', true),
           pg_catalog.set_config('lifecontext.actor', $3, true),
           pg_catalog.set_config('lifecontext.reason', COALESCE($4, ''), true)
         FROM mcp.users_ro u
         WHERE u.user_id = $1 AND u.enabled = TRUE
         LIMIT 1",
    )
    .bind(ctx.user_id.as_uuid())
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
