use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use secrecy::ExposeSecret;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgRow};
use sqlx::{Executor, PgPool, Postgres, Row, Transaction};
use tokio::sync::{Notify, watch};
use uuid::Uuid;

use crate::RowTimestamp;
use crate::config::{Config, DbRole};
use crate::error::{AppError, McpErrorCode};
use crate::types::{
    AuthTransactionPurpose, AuthTransactionRecord, BoxFuture, NewAuthTransaction,
    OidcIdentityRecord, WebSessionRecord,
};
use crate::validated::{
    CircleName, DisplayName, EffectiveScopes, OidcSubject, StoredOidcIssuer, UserId, Username,
};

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

/// Validated external OIDC identity joined with `mcp.users_ro`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdentity {
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub email: String,
    pub email_verified: bool,
    pub tokens_valid_after: Option<Timestamp>,
    pub user: DbUser,
}

impl UserIdentity {
    pub const fn user_id(&self) -> UserId {
        self.user.user_id
    }

    pub fn username(&self) -> &Username {
        &self.user.username
    }

    /// Effective token cutoff considering both user-wide and identity-specific revocations.
    pub fn effective_tokens_valid_after(&self) -> Option<Timestamp> {
        match (self.user.tokens_valid_after, self.tokens_valid_after) {
            (Some(u), Some(i)) => Some(u.max(i)),
            (Some(u), None) => Some(u),
            (None, Some(i)) => Some(i),
            (None, None) => None,
        }
    }
}

/// Outcome of looking up an external OIDC `(issuer, subject)` identity without filtering out disabled users.
/// Distinguishes unknown identities from disabled accounts so auth flows fail closed and
/// never auto-provision a second account for a disabled user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityLookupStatus {
    NotFound,
    Enabled(Box<UserIdentity>),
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
    pub email_verified: bool,
    pub starter_circles: &'a [CircleName],
}

/// Result of `DbPools::provision_oidc_user`: the active `UserIdentity` and whether the user was newly created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedUser {
    pub identity: UserIdentity,
    pub created: bool,
}

/// Result of redeeming an invite via `mcp.redeem_invite`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemedInvite {
    pub user_id: UserId,
    pub username: DbRole,
    pub display_name: DisplayName,
}

/// Parameters for creating a durable Web Console session in `mcp.web_sessions`.
#[derive(Debug, Clone)]
pub struct NewWebSession {
    pub id: Uuid,
    pub token_hash: [u8; 32],
    pub user_id: UserId,
    pub identity_issuer: StoredOidcIssuer,
    pub identity_subject: OidcSubject,
    pub upstream_sid: Option<String>,
    pub csrf_secret: [u8; 32],
    pub authenticated_at: Timestamp,
    pub eligibility_checked_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub idle_expires_at: Timestamp,
    pub absolute_expires_at: Timestamp,
    pub user_agent: String,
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
    pub statement_timeout_ms: u64,
}

impl TxContext {
    pub fn read_only(
        user_id: UserId,
        scopes: EffectiveScopes,
        actor: String,
        statement_timeout_ms: u64,
    ) -> Self {
        Self {
            user_id,
            scopes,
            credential_id: None,
            secret_client: None,
            actor,
            reason: None,
            mode: TxMode::ReadOnly,
            statement_timeout_ms,
        }
    }

    pub fn read_write(
        user_id: UserId,
        scopes: EffectiveScopes,
        actor: String,
        reason: Option<String>,
        statement_timeout_ms: u64,
    ) -> Self {
        Self {
            user_id,
            scopes,
            credential_id: None,
            secret_client: None,
            actor,
            reason,
            mode: TxMode::ReadWrite,
            statement_timeout_ms,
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
    Edit(Uuid),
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
            embedding_work: watch::channel(()).0,
            extraction_work: Arc::default(),
            quota_policy: Arc::from(""),
            limit_embeddings: false,
            limit_files: false,
            default_statement_timeout_ms,
            file_statement_timeout_ms,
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

    /// Raw main pool - ONLY for `mcp.*` / `ingest.*` queries as `myctx_mcp` and `/readyz`.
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

    /// Execute a closure inside an explicit RLS-isolated, scope-gated user transaction on the main pool.
    pub async fn with_user_tx<T, F>(&self, ctx: &TxContext, f: F) -> Result<T, AppError>
    where
        F: for<'c> FnOnce(&'c mut Transaction<'_, Postgres>) -> BoxFuture<'c, Result<T, AppError>>,
    {
        run_user_tx(&self.main, ctx, self.write_policy(ctx), f).await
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
        document: Option<Uuid>,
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
                        .bind(document)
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
            UploadTarget::Edit(id) => Some(id),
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

    /// Look up an external OIDC `(issuer, subject)` distinguishing `NotFound`, `Enabled(UserIdentity)`,
    /// and `Disabled` so auth flows never auto-provision a second account for a disabled user.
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
               ui.email_verified,
               NULLIF(ui.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS identity_tokens_valid_after,
               u.user_id,
               u.username,
               u.display_name,
               u.enabled,
               NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
               u.merged_into_user_id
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
        Ok(IdentityLookupStatus::Enabled(Box::new(
            parse_user_identity_row(row)?,
        )))
    }

    /// Look up an enabled user by external OIDC `(issuer, subject)` in `mcp.user_identities JOIN mcp.users_ro`.
    pub async fn lookup_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserIdentity>, AppError> {
        match self.lookup_identity_status(issuer, subject).await? {
            IdentityLookupStatus::Enabled(identity) => Ok(Some(*identity)),
            IdentityLookupStatus::NotFound | IdentityLookupStatus::Disabled => Ok(None),
        }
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
               ui.email_verified,
               NULLIF(ui.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS identity_tokens_valid_after,
               u.user_id,
               u.username,
               u.display_name,
               u.enabled,
               NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
               u.merged_into_user_id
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

    /// List all OIDC identities linked to `user_id` (ordered oldest-first).
    pub async fn list_user_identities(
        &self,
        user_id: UserId,
    ) -> Result<Vec<OidcIdentityRecord>, AppError> {
        let rows = sqlx::query(
            "SELECT issuer, subject, email, email_verified, created_at, last_login_at
             FROM mcp.user_identities
             WHERE user_id = $1
             ORDER BY created_at ASC, issuer ASC, subject ASC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        rows.into_iter()
            .map(|row| {
                let raw_issuer: String = row.get("issuer");
                let raw_subject: String = row.get("subject");
                Ok(OidcIdentityRecord {
                    issuer: crate::validated::StoredOidcIssuer::try_new(raw_issuer).map_err(
                        |err| {
                            AppError::Internal(anyhow::anyhow!(
                                "invalid mcp.user_identities.issuer: {err}"
                            ))
                        },
                    )?,
                    subject: crate::validated::OidcSubject::try_new(raw_subject).map_err(
                        |err| {
                            AppError::Internal(anyhow::anyhow!(
                                "invalid mcp.user_identities.subject: {err}"
                            ))
                        },
                    )?,
                    email: row.get("email"),
                    email_verified: row.get("email_verified"),
                    created_at: row.timestamp("created_at"),
                    last_login_at: row.opt_timestamp("last_login_at"),
                })
            })
            .collect()
    }

    /// Atomically look up or auto-provision a flat peer OIDC user via `mcp.provision_oidc_user(...)`.
    /// Enforces verified-email duplicate protection atomically inside PostgreSQL advisory locks,
    /// joins existing active `starter_circles` as `write`, and fails closed with
    /// `McpErrorCode::UserDisabled` if `(issuer, subject)` belongs to a disabled user.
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
            "SELECT user_id, username, display_name, enabled, created
             FROM mcp.provision_oidc_user($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(params.issuer)
        .bind(params.subject)
        .bind(params.preferred_username)
        .bind(params.display_name)
        .bind(params.email)
        .bind(params.email_verified)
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
        let issuer = StoredOidcIssuer::try_new(params.issuer).map_err(|err| {
            AppError::Internal(anyhow::anyhow!(
                "invalid issuer passed to mcp.provision_oidc_user: {err}"
            ))
        })?;
        let subject = OidcSubject::try_new(params.subject).map_err(|err| {
            AppError::Internal(anyhow::anyhow!(
                "invalid subject passed to mcp.provision_oidc_user: {err}"
            ))
        })?;

        if !created {
            match self
                .lookup_identity_status(issuer.as_str(), subject.as_str())
                .await?
            {
                IdentityLookupStatus::Enabled(identity) => {
                    return Ok(ProvisionedUser {
                        identity: *identity,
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

        let stored_email = if params.email_verified {
            params.email.trim().to_string()
        } else {
            String::new()
        };
        let email_verified = params.email_verified && !stored_email.is_empty();
        let display_name =
            DisplayName::try_new(row.get::<String, _>("display_name")).map_err(|err| {
                AppError::Internal(anyhow::anyhow!(
                    "invalid display_name returned by mcp.provision_oidc_user: {err}"
                ))
            })?;

        let user = DbUser {
            user_id,
            username,
            display_name,
            enabled: row.get("enabled"),
            tokens_valid_after: None,
            merged_into_user_id: None,
        };
        Ok(ProvisionedUser {
            identity: UserIdentity {
                issuer,
                subject,
                email: stored_email,
                email_verified,
                tokens_valid_after: None,
                user,
            },
            created,
        })
    }

    /// Atomically redeem an invite token via `mcp.redeem_invite(...)`.
    pub async fn redeem_invite(
        &self,
        token_hash: &[u8; 32],
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> Result<RedeemedInvite, AppError> {
        let row = sqlx::query(
            "SELECT user_id, username, display_name
             FROM mcp.redeem_invite($1, $2, $3, $4, $5)",
        )
        .bind(token_hash.as_slice())
        .bind(issuer)
        .bind(subject)
        .bind(email)
        .bind(email_verified)
        .fetch_one(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        let raw_user_id: Uuid = row.get("user_id");
        let user_id =
            UserId::from_non_nil(raw_user_id).map_err(|err| AppError::Internal(err.into()))?;
        let raw_username: String = row.get("username");
        let username =
            DbRole::parse(&raw_username).map_err(|err| AppError::Internal(err.into()))?;
        let display_name =
            DisplayName::try_new(row.get::<String, _>("display_name")).map_err(|err| {
                AppError::Internal(anyhow::anyhow!(
                    "invalid display_name returned by mcp.redeem_invite: {err}"
                ))
            })?;
        Ok(RedeemedInvite {
            user_id,
            username,
            display_name,
        })
    }

    /// Atomically link an additional OIDC identity to an enabled user via `mcp.link_oidc_identity(...)`.
    pub async fn link_oidc_identity(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT mcp.link_oidc_identity($1, $2, $3, $4, $5)")
            .bind(user_id.as_uuid())
            .bind(issuer)
            .bind(subject)
            .bind(email)
            .bind(email_verified)
            .execute(&self.main)
            .await
            .map_err(AppError::from_sqlx)?;
        Ok(())
    }

    /// Atomically unlink an OIDC identity (refusing to remove the last remaining identity)
    /// via `mcp.unlink_oidc_identity(...)`.
    pub async fn unlink_oidc_identity(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> Result<(), AppError> {
        sqlx::query("SELECT mcp.unlink_oidc_identity($1, $2, $3)")
            .bind(user_id.as_uuid())
            .bind(issuer)
            .bind(subject)
            .execute(&self.main)
            .await
            .map_err(AppError::from_sqlx)?;
        Ok(())
    }

    /// Refresh `last_login_at` for an existing external identity via `mcp.touch_identity_login(TEXT, TEXT)`.
    pub async fn touch_identity_login(&self, issuer: &str, subject: &str) -> Result<(), AppError> {
        sqlx::query("SELECT mcp.touch_identity_login($1, $2)")
            .bind(issuer)
            .bind(subject)
            .execute(&self.main)
            .await
            .map_err(AppError::from_sqlx)?;
        Ok(())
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

    // ========================================================================
    // Durable Console Sessions (`mcp.web_sessions`)
    // ========================================================================

    pub async fn create_web_session(
        &self,
        session: &NewWebSession,
    ) -> Result<WebSessionRecord, AppError> {
        let row = sqlx::query(
            "INSERT INTO mcp.web_sessions (
               id, token_hash, user_id, identity_issuer, identity_subject, upstream_sid,
               csrf_secret, authenticated_at, eligibility_checked_at, last_seen_at,
               idle_expires_at, absolute_expires_at, user_agent
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             RETURNING
               id, user_id, identity_issuer, identity_subject, upstream_sid, csrf_secret,
               authenticated_at, eligibility_checked_at, last_seen_at, idle_expires_at,
               absolute_expires_at, revoked_at, user_agent, created_at",
        )
        .bind(session.id)
        .bind(session.token_hash.as_slice())
        .bind(session.user_id.as_uuid())
        .bind(session.identity_issuer.as_str())
        .bind(session.identity_subject.as_str())
        .bind(session.upstream_sid.as_deref())
        .bind(session.csrf_secret.as_slice())
        .bind(session.authenticated_at.to_sqlx())
        .bind(session.eligibility_checked_at.to_sqlx())
        .bind(session.last_seen_at.to_sqlx())
        .bind(session.idle_expires_at.to_sqlx())
        .bind(session.absolute_expires_at.to_sqlx())
        .bind(&session.user_agent)
        .fetch_one(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        parse_web_session_row(row)
    }

    pub async fn lookup_web_session_by_hash(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<WebSessionRecord>, AppError> {
        let row = sqlx::query(
            "SELECT
               id, user_id, identity_issuer, identity_subject, upstream_sid, csrf_secret,
               authenticated_at, eligibility_checked_at, last_seen_at, idle_expires_at,
               absolute_expires_at, revoked_at, user_agent, created_at
             FROM mcp.web_sessions
             WHERE token_hash = $1",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        row.map(parse_web_session_row).transpose()
    }

    pub async fn touch_web_session(
        &self,
        session_id: Uuid,
        last_seen_at: Timestamp,
        idle_expires_at: Timestamp,
    ) -> Result<(), AppError> {
        sqlx::query(
            "UPDATE mcp.web_sessions
             SET last_seen_at = $2,
                 idle_expires_at = LEAST($3, absolute_expires_at)
             WHERE id = $1
               AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(last_seen_at.to_sqlx())
        .bind(idle_expires_at.to_sqlx())
        .execute(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;
        Ok(())
    }

    pub async fn update_web_session_eligibility(
        &self,
        session_id: Uuid,
        checked_at: Timestamp,
    ) -> Result<(), AppError> {
        sqlx::query(
            "UPDATE mcp.web_sessions
             SET eligibility_checked_at = $2
             WHERE id = $1
               AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(checked_at.to_sqlx())
        .execute(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;
        Ok(())
    }

    pub async fn list_user_web_sessions(
        &self,
        user_id: UserId,
    ) -> Result<Vec<WebSessionRecord>, AppError> {
        let rows = sqlx::query(
            "SELECT
               id, user_id, identity_issuer, identity_subject, upstream_sid, csrf_secret,
               authenticated_at, eligibility_checked_at, last_seen_at, idle_expires_at,
               absolute_expires_at, revoked_at, user_agent, created_at
             FROM mcp.web_sessions
             WHERE user_id = $1
               AND revoked_at IS NULL
               AND idle_expires_at > now()
               AND absolute_expires_at > now()
             ORDER BY last_seen_at DESC, created_at DESC",
        )
        .bind(user_id.as_uuid())
        .fetch_all(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        rows.into_iter().map(parse_web_session_row).collect()
    }

    pub async fn revoke_web_session(
        &self,
        session_id: Uuid,
        user_id: UserId,
    ) -> Result<bool, AppError> {
        let res = sqlx::query(
            "UPDATE mcp.web_sessions
             SET revoked_at = now()
             WHERE id = $1
               AND user_id = $2
               AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(user_id.as_uuid())
        .execute(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn revoke_web_session_by_id(&self, session_id: Uuid) -> Result<bool, AppError> {
        let res = sqlx::query(
            "UPDATE mcp.web_sessions
             SET revoked_at = now()
             WHERE id = $1
               AND revoked_at IS NULL",
        )
        .bind(session_id)
        .execute(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn revoke_user_web_sessions(&self, user_id: UserId) -> Result<u64, AppError> {
        let res = sqlx::query(
            "UPDATE mcp.web_sessions
             SET revoked_at = now()
             WHERE user_id = $1
               AND revoked_at IS NULL",
        )
        .bind(user_id.as_uuid())
        .execute(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;
        Ok(res.rows_affected())
    }

    pub async fn prune_expired_web_sessions(&self) -> Result<u64, AppError> {
        let res = sqlx::query(
            "DELETE FROM mcp.web_sessions
             WHERE absolute_expires_at <= now()
                OR (revoked_at IS NOT NULL AND revoked_at <= now() - interval '7 days')",
        )
        .execute(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;
        Ok(res.rows_affected())
    }

    // ========================================================================
    // Durable OIDC Browser Transactions (`mcp.auth_transactions`)
    // ========================================================================

    pub async fn create_auth_transaction(
        &self,
        tx: &NewAuthTransaction,
    ) -> Result<AuthTransactionRecord, AppError> {
        let row = sqlx::query(
            "INSERT INTO mcp.auth_transactions (
               id, tx_hash, purpose, provider_id, state_hash, nonce, pkce_verifier,
               return_to, invite_token_hash, link_user_id, require_fresh_auth, expires_at
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             RETURNING
               id, purpose, provider_id, nonce, pkce_verifier, return_to,
               invite_token_hash, link_user_id, require_fresh_auth, created_at,
               expires_at, consumed_at",
        )
        .bind(tx.id)
        .bind(tx.tx_hash.as_slice())
        .bind(tx.purpose.as_str())
        .bind(tx.provider_id.as_str())
        .bind(tx.state_hash.as_slice())
        .bind(&tx.nonce)
        .bind(&tx.pkce_verifier)
        .bind(&tx.return_to)
        .bind(tx.invite_token_hash.as_ref().map(|h| h.as_slice()))
        .bind(tx.link_user_id.map(UserId::into_uuid))
        .bind(tx.require_fresh_auth)
        .bind(tx.expires_at.to_sqlx())
        .fetch_one(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        parse_auth_transaction_row(row)
    }

    /// Atomically consume a single-use unexpired OIDC transaction matching both `tx_hash` (browser
    /// cookie) and `state_hash` (callback query parameter).
    pub async fn consume_auth_transaction(
        &self,
        tx_hash: &[u8; 32],
        state_hash: &[u8; 32],
    ) -> Result<Option<AuthTransactionRecord>, AppError> {
        let row = sqlx::query(
            "UPDATE mcp.auth_transactions
             SET consumed_at = now()
             WHERE tx_hash = $1
               AND state_hash = $2
               AND consumed_at IS NULL
               AND expires_at > now()
             RETURNING
               id, purpose, provider_id, nonce, pkce_verifier, return_to,
               invite_token_hash, link_user_id, require_fresh_auth, created_at,
               expires_at, consumed_at",
        )
        .bind(tx_hash.as_slice())
        .bind(state_hash.as_slice())
        .fetch_optional(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;

        row.map(parse_auth_transaction_row).transpose()
    }

    pub async fn prune_expired_auth_transactions(&self) -> Result<u64, AppError> {
        let res = sqlx::query(
            "DELETE FROM mcp.auth_transactions
             WHERE expires_at <= now()
                OR (consumed_at IS NOT NULL AND consumed_at <= now() - interval '1 hour')",
        )
        .execute(&self.main)
        .await
        .map_err(AppError::from_sqlx)?;
        Ok(res.rows_affected())
    }

    // ========================================================================
    // OIDC Back-Channel Logout JTI Replay Cache (`mcp.logout_token_jtis`)
    // ========================================================================

    pub async fn prune_expired_logout_token_jtis(&self) -> Result<u64, AppError> {
        let res = sqlx::query("DELETE FROM mcp.logout_token_jtis WHERE expires_at <= now()")
            .execute(&self.main)
            .await
            .map_err(AppError::from_sqlx)?;
        Ok(res.rows_affected())
    }

    /// Check runtime privileges, empty identity settings and scope isolation before
    /// returning enabled users. Fail startup if any check fails.
    pub async fn boot_self_check(&self) -> Result<Vec<DbUser>> {
        // Stage 1: Verify runtime proxy role (`myctx_mcp`) firewall & mcp.* grants.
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

        if current_usr != "myctx_mcp" {
            anyhow::bail!(
                "boot self-check failed: expected current_user = 'myctx_mcp', got {current_usr:?}"
            );
        }
        if rolsuper || rolbypassrls || rolinherit {
            anyhow::bail!(
                "boot self-check failed: proxy role must be NOSUPERUSER, NOBYPASSRLS, NOINHERIT (got super={rolsuper}, bypassrls={rolbypassrls}, inherit={rolinherit})"
            );
        }
        if has_context || has_vault {
            anyhow::bail!(
                "boot self-check failed: proxy role must have ZERO grants on context/vault schemas (has_context={has_context}, has_vault={has_vault})"
            );
        }
        if !has_mcp {
            anyhow::bail!("boot self-check failed: proxy role lacks USAGE on schema mcp");
        }

        for tbl in [
            "mcp.web_sessions",
            "mcp.auth_transactions",
            "mcp.logout_token_jtis",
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
                anyhow::bail!(
                    "boot self-check failed: proxy role lacks SELECT/INSERT/UPDATE/DELETE on {tbl}"
                );
            }
        }

        let mcp_can_check_pub = self
            .role_has_function_priv_oid(
                "myctx_mcp",
                "mcp",
                "check_file_published",
                "uuid, text",
                "EXECUTE",
            )
            .await?;
        if !mcp_can_check_pub {
            anyhow::bail!(
                "boot self-check failed: proxy role lacks EXECUTE on mcp.check_file_published(uuid, text)"
            );
        }
        let mcp_can_assert_pub = self
            .role_has_function_priv_oid(
                "myctx_mcp",
                "context",
                "assert_upload_publishable",
                "uuid, text",
                "EXECUTE",
            )
            .await?;
        if mcp_can_assert_pub {
            anyhow::bail!(
                "boot self-check failed: proxy role must NOT have EXECUTE on context.assert_upload_publishable(uuid, text)"
            );
        }

        // Verify myctx_mcp has SELECT/INSERT ONLY (no UPDATE/DELETE) on mcp.auth_audit_log.
        {
            let privs = sqlx::query(
                "SELECT
                   pg_catalog.has_table_privilege(current_user, 'mcp.auth_audit_log', 'SELECT, INSERT') AS can_si,
                   pg_catalog.has_table_privilege(current_user, 'mcp.auth_audit_log', 'UPDATE') AS can_update,
                   pg_catalog.has_table_privilege(current_user, 'mcp.auth_audit_log', 'DELETE') AS can_delete",
            )
            .fetch_one(&self.main)
            .await
            .context("boot self-check failed checking mcp.auth_audit_log privileges")?;
            let can_si: bool = privs.get("can_si");
            let can_ud = privs.get::<bool, _>("can_update") || privs.get::<bool, _>("can_delete");
            if !can_si || can_ud {
                anyhow::bail!(
                    "boot self-check failed: myctx_mcp must have SELECT/INSERT ONLY on mcp.auth_audit_log (si={can_si}, ud={can_ud})"
                );
            }
        }

        // Verify myctx_mcp has SELECT ONLY on mcp.users_ro, mcp.user_identities, mcp.user_invites.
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
                anyhow::bail!(
                    "boot self-check failed: myctx_mcp must have SELECT ONLY on {tbl} (select={can_select}, write={can_write})"
                );
            }
        }

        // Stage 2: O(1) verification of static capability roles (`myctx_user` & `myctx_vault`)
        // using OID overloads so zero schema USAGE on `context`/`vault` for `myctx_mcp` is preserved.
        for role_name in ["myctx_user", "myctx_vault"] {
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
                    "boot self-check failed: static role {role_name:?} does not exist (run: myctx db roles-sql | psql -U postgres -d context -v ON_ERROR_STOP=1, then myctx db migrate)"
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
                anyhow::bail!(
                    "boot self-check failed: static role {role_name:?} must be NOSUPERUSER, NOBYPASSRLS, NOLOGIN (super={target_super}, bypassrls={target_bypass}, login={target_login})"
                );
            }
            if !can_set {
                anyhow::bail!(
                    "boot self-check failed: myctx_mcp lacks SET membership on static role {role_name:?}"
                );
            }
            if !target_has_context {
                anyhow::bail!(
                    "boot self-check failed: static role {role_name:?} lacks USAGE on schema context"
                );
            }
            if target_has_mcp || target_has_ingest {
                anyhow::bail!(
                    "boot self-check failed: static role {role_name:?} must NOT have USAGE on mcp/ingest (mcp={target_has_mcp}, ingest={target_has_ingest})"
                );
            }
            let expect_vault = role_name == "myctx_vault";
            if target_has_vault != expect_vault {
                anyhow::bail!(
                    "boot self-check failed: static role {role_name:?} vault USAGE mismatch (expected={expect_vault}, actual={target_has_vault})"
                );
            }

            // Neither capability role may hold direct grants on `context.users`.
            for priv_name in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
                if self
                    .role_has_table_priv_oid(role_name, "context", "users", priv_name)
                    .await?
                {
                    anyhow::bail!(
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
                        anyhow::bail!(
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
                anyhow::bail!(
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
                anyhow::bail!(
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
                anyhow::bail!(
                    "boot self-check failed: static role {role_name:?} must have SELECT ONLY on context.user_directory (select={dir_sel}, write={dir_write})"
                );
            }
        }

        // Verify `myctx_user` table grants (OID overloads).
        for tbl in ["documents", "circles"] {
            let rw = self
                .role_has_table_priv_oid("myctx_user", "context", tbl, "SELECT, INSERT, UPDATE")
                .await?;
            let del = self
                .role_has_table_priv_oid("myctx_user", "context", tbl, "DELETE")
                .await?;
            if !rw || del {
                anyhow::bail!(
                    "boot self-check failed: myctx_user must have SELECT/INSERT/UPDATE and NO DELETE on context.{tbl} (rw={rw}, del={del})"
                );
            }
        }
        for tbl in [
            "circle_members",
            "document_members",
            "document_circles",
            "document_links",
        ] {
            let rw = self
                .role_has_table_priv_oid(
                    "myctx_user",
                    "context",
                    tbl,
                    "SELECT, INSERT, UPDATE, DELETE",
                )
                .await?;
            if !rw {
                anyhow::bail!(
                    "boot self-check failed: myctx_user lacks SELECT/INSERT/UPDATE/DELETE on context.{tbl}"
                );
            }
        }
        let audit_sel = self
            .role_has_table_priv_oid("myctx_user", "context", "audit_log", "SELECT")
            .await?;
        let audit_ins = self
            .role_has_table_priv_oid("myctx_user", "context", "audit_log", "INSERT")
            .await?;
        let audit_upd = self
            .role_has_table_priv_oid("myctx_user", "context", "audit_log", "UPDATE")
            .await?;
        let audit_del = self
            .role_has_table_priv_oid("myctx_user", "context", "audit_log", "DELETE")
            .await?;
        if !audit_sel || audit_ins || audit_upd || audit_del {
            anyhow::bail!(
                "boot self-check failed: myctx_user must have SELECT ONLY on context.audit_log"
            );
        }

        // Verify `myctx_vault` vault table grants (OID overloads).
        for tbl in ["secrets", "files"] {
            let rw = self
                .role_has_table_priv_oid("myctx_vault", "vault", tbl, "SELECT, INSERT, UPDATE")
                .await?;
            let del = self
                .role_has_table_priv_oid("myctx_vault", "vault", tbl, "DELETE")
                .await?;
            if !rw || del {
                anyhow::bail!(
                    "boot self-check failed: myctx_vault must have SELECT/INSERT/UPDATE and NO DELETE on vault.{tbl} (rw={rw}, del={del})"
                );
            }
        }
        let sv_sel = self
            .role_has_table_priv_oid("myctx_vault", "vault", "secret_versions", "SELECT")
            .await?;
        let sv_ins = self
            .role_has_table_priv_oid("myctx_vault", "vault", "secret_versions", "INSERT")
            .await?;
        let sv_upd = self
            .role_has_table_priv_oid("myctx_vault", "vault", "secret_versions", "UPDATE")
            .await?;
        let sv_del = self
            .role_has_table_priv_oid("myctx_vault", "vault", "secret_versions", "DELETE")
            .await?;
        if !sv_sel || sv_ins || sv_upd || sv_del {
            anyhow::bail!(
                "boot self-check failed: myctx_vault must have SELECT ONLY on vault.secret_versions"
            );
        }

        // Stage 3: Empty-GUC & scope-isolation fail-closed probes.
        self.probe_empty_guc_fail_closed().await?;

        // Stage 4: Read enabled users from `mcp.users_ro`.
        let enabled_users = self
            .list_enabled_users()
            .await
            .context("boot self-check failed reading enabled users from mcp.users_ro")?;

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
        // 3a. READ ONLY probe as `myctx_user` with unset, empty `''`, and invalid `'not-a-uuid'`
        // `myctx.user_id`, plus empty `myctx.scopes`.
        {
            let mut tx = self
                .main
                .begin_with("BEGIN TRANSACTION READ ONLY")
                .await
                .context("boot self-check empty-GUC probe failed to begin tx (myctx_user)")?;

            sqlx::query(
                "SELECT
                   pg_catalog.set_config('role', 'myctx_user', true),
                   pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
            )
            .execute(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed switching to myctx_user")?;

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
                roll_back(tx).await;
                anyhow::bail!(
                    "boot self-check failed: context.acting_user_id()/acting_user() must return NULL when GUC is unset (got id={acting_id:?}, user={acting:?})"
                );
            }

            let whoami_row = sqlx::query(
                "SELECT user_id, username, allowed_spaces, active_scopes FROM context.whoami()",
            )
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed calling context.whoami()")?;
            let whoami_id: Option<Uuid> = whoami_row.get("user_id");
            let whoami_user: Option<String> = whoami_row.get("username");
            let whoami_spaces: Vec<String> = whoami_row.get("allowed_spaces");
            let whoami_scopes: Vec<String> = whoami_row.get("active_scopes");
            if whoami_id.is_some()
                || whoami_user.is_some()
                || !whoami_spaces.is_empty()
                || !whoami_scopes.is_empty()
            {
                roll_back(tx).await;
                anyhow::bail!(
                    "boot self-check failed: context.whoami() must return (NULL, NULL, {{}}, {{}}) with unset GUC (got id={whoami_id:?}, user={whoami_user:?}, spaces={whoami_spaces:?}, scopes={whoami_scopes:?})"
                );
            }

            // Leave out context.audit_log: its policies run per row and it only grows, so
            // counting it would eventually hit the role's statement timeout.
            let counts = sqlx::query(
                "SELECT
                   (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
                   (SELECT count(*)::bigint FROM context.documents)          AS documents_cnt,
                   (SELECT count(*)::bigint FROM context.circles)        AS circles_cnt",
            )
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed counting context.* rows")?;
            let dir_cnt: i64 = counts.get("dir_cnt");
            let documents_cnt: i64 = counts.get("documents_cnt");
            let circles_cnt: i64 = counts.get("circles_cnt");
            if dir_cnt != 0 || documents_cnt != 0 || circles_cnt != 0 {
                roll_back(tx).await;
                anyhow::bail!(
                    "boot self-check failed: empty-GUC SELECT as myctx_user leaked rows (user_directory={dir_cnt}, documents={documents_cnt}, circles={circles_cnt})"
                );
            }

            // Explicitly verify clearing GUC to empty string '' still resolves to NULL and 0 rows.
            let probe_uuid = Uuid::now_v7().to_string();
            sqlx::query(
                "SELECT
                   pg_catalog.set_config('myctx.user_id', $1, true),
                   pg_catalog.set_config('myctx.user_id', '', true),
                   pg_catalog.set_config('myctx.scopes', '', true)",
            )
            .bind(&probe_uuid)
            .execute(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed clearing myctx.user_id")?;

            let cleared = sqlx::query(
                "SELECT
                   context.acting_user_id() AS uid,
                   context.acting_user()    AS uname,
                   context.has_scope('context:read') AS has_read,
                   (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
                   (SELECT count(*)::bigint FROM context.documents)          AS documents_cnt",
            )
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed verifying cleared GUC")?;
            let cleared_uid: Option<Uuid> = cleared.get("uid");
            let cleared_uname: Option<String> = cleared.get("uname");
            let cleared_has_read: bool = cleared.get("has_read");
            let cleared_dir: i64 = cleared.get("dir_cnt");
            let cleared_documents: i64 = cleared.get("documents_cnt");
            if cleared_uid.is_some()
                || cleared_uname.is_some()
                || cleared_has_read
                || cleared_dir != 0
                || cleared_documents != 0
            {
                roll_back(tx).await;
                anyhow::bail!(
                    "boot self-check failed: cleared GUC must fail closed (uid={cleared_uid:?}, uname={cleared_uname:?}, has_read={cleared_has_read}, user_directory={cleared_dir}, documents={cleared_documents})"
                );
            }

            // Explicitly verify invalid non-UUID GUC `'not-a-uuid'` fails closed cleanly (no 22P02 crash, 0 rows).
            sqlx::query("SELECT pg_catalog.set_config('myctx.user_id', 'not-a-uuid', true)")
                .execute(&mut *tx)
                .await
                .context("boot self-check invalid-GUC probe failed setting myctx.user_id")?;

            let invalid = sqlx::query(
                "SELECT
                   context.acting_user_id() AS uid,
                   context.acting_user()    AS uname,
                   (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
                   (SELECT count(*)::bigint FROM context.documents)          AS documents_cnt",
            )
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check invalid-GUC probe failed querying with invalid UUID")?;
            let invalid_uid: Option<Uuid> = invalid.get("uid");
            let invalid_uname: Option<String> = invalid.get("uname");
            let invalid_dir: i64 = invalid.get("dir_cnt");
            let invalid_documents: i64 = invalid.get("documents_cnt");
            roll_back(tx).await;
            if invalid_uid.is_some()
                || invalid_uname.is_some()
                || invalid_dir != 0
                || invalid_documents != 0
            {
                anyhow::bail!(
                    "boot self-check failed: invalid myctx.user_id GUC must fail closed (uid={invalid_uid:?}, uname={invalid_uname:?}, user_directory={invalid_dir}, documents={invalid_documents})"
                );
            }
        }

        // 3b. READ ONLY probe as `myctx_vault`:
        //     - empty/invalid `myctx.user_id` sees 0 rows across context.* and vault.*
        //     - `myctx.scopes = 'vault:read'` cannot read `context.documents` or `context.user_directory`.
        for (bad_guc, scopes_val) in [("", ""), ("not-a-uuid", ""), ("", "vault:read")] {
            let mut tx = self
                .main
                .begin_with("BEGIN TRANSACTION READ ONLY")
                .await
                .context("boot self-check empty-GUC probe failed to begin tx (myctx_vault)")?;

            sqlx::query(
                "SELECT
                   pg_catalog.set_config('role', 'myctx_vault', true),
                   pg_catalog.set_config('myctx.user_id', $1, true),
                   pg_catalog.set_config('myctx.scopes', $2, true),
                   pg_catalog.set_config('myctx.caller', 'background', true),
                   pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
            )
            .bind(bad_guc)
            .bind(scopes_val)
            .execute(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed switching to myctx_vault")?;

            let has_ctx_read: bool = sqlx::query_scalar("SELECT context.has_scope('context:read')")
                .fetch_one(&mut *tx)
                .await
                .context(
                    "boot self-check probe failed calling context.has_scope('context:read')",
                )?;
            if has_ctx_read {
                roll_back(tx).await;
                anyhow::bail!(
                    "boot self-check failed: context.has_scope('context:read') must return false for scopes={scopes_val:?}"
                );
            }

            let counts = sqlx::query(
                "SELECT
                   (SELECT count(*)::bigint FROM context.user_directory) AS dir_cnt,
                   (SELECT count(*)::bigint FROM context.documents)          AS documents_cnt,
                   (SELECT count(*)::bigint FROM vault.secrets)          AS secrets_cnt,
                   (SELECT count(*)::bigint FROM vault.files)            AS files_cnt,
                   (SELECT count(*)::bigint FROM vault.secret_versions)  AS secret_versions_cnt",
            )
            .fetch_one(&mut *tx)
            .await
            .context("boot self-check empty-GUC probe failed counting vault.* rows")?;
            let dir_cnt: i64 = counts.get("dir_cnt");
            let documents_cnt: i64 = counts.get("documents_cnt");
            let secrets_cnt: i64 = counts.get("secrets_cnt");
            let files_cnt: i64 = counts.get("files_cnt");
            let sv_cnt: i64 = counts.get("secret_versions_cnt");
            roll_back(tx).await;
            if dir_cnt != 0
                || documents_cnt != 0
                || secrets_cnt != 0
                || files_cnt != 0
                || sv_cnt != 0
            {
                anyhow::bail!(
                    "boot self-check failed: probe ({bad_guc:?}, scopes={scopes_val:?}) SELECT as myctx_vault leaked rows (user_directory={dir_cnt}, documents={documents_cnt}, secrets={secrets_cnt}, files={files_cnt}, secret_versions={sv_cnt})"
                );
            }
        }

        // 3c. READ WRITE probe as `myctx_vault` with empty/invalid GUC: INSERT into context.documents MUST fail with 42501.
        for bad_guc in ["", "not-a-uuid"] {
            let mut tx = self
                .main
                .begin_with("BEGIN TRANSACTION READ WRITE")
                .await
                .context("boot self-check empty-GUC write probe failed to begin tx (documents)")?;

            sqlx::query(
                "SELECT
                   pg_catalog.set_config('role', 'myctx_vault', true),
                   pg_catalog.set_config('myctx.user_id', $1, true),
                   pg_catalog.set_config('myctx.scopes', '', true),
                   pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
            )
            .bind(bad_guc)
            .execute(&mut *tx)
            .await
            .context("boot self-check empty-GUC write probe failed switching to myctx_vault")?;

            let insert_res = sqlx::query(
                "INSERT INTO context.documents (space, title, body) VALUES ('__lc_probe_empty_guc', 'probe', 'probe')",
            )
            .execute(&mut *tx)
            .await;
            roll_back(tx).await;

            match insert_res {
                Ok(_) => anyhow::bail!(
                    "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.documents unexpectedly succeeded"
                ),
                Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42501") => {
                }
                Err(err) => anyhow::bail!(
                    "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.documents returned unexpected error: {err}"
                ),
            }
        }

        // 3d. READ WRITE probe as `myctx_user` with empty/invalid GUC: INSERT into context.circles MUST fail with 42501.
        for bad_guc in ["", "not-a-uuid"] {
            let mut tx = self
                .main
                .begin_with("BEGIN TRANSACTION READ WRITE")
                .await
                .context("boot self-check empty-GUC write probe failed to begin tx (circles)")?;

            sqlx::query(
                "SELECT
                   pg_catalog.set_config('role', 'myctx_user', true),
                   pg_catalog.set_config('myctx.user_id', $1, true),
                   pg_catalog.set_config('myctx.scopes', '', true),
                   pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
            )
            .bind(bad_guc)
            .execute(&mut *tx)
            .await
            .context("boot self-check empty-GUC write probe failed switching to myctx_user")?;

            let insert_res =
                sqlx::query("INSERT INTO context.circles (name) VALUES ('__lc_probe_empty_guc')")
                    .execute(&mut *tx)
                    .await;
            roll_back(tx).await;

            match insert_res {
                Ok(_) => anyhow::bail!(
                    "boot self-check failed: bad-GUC ({bad_guc:?}) INSERT into context.circles unexpectedly succeeded"
                ),
                Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42501") => {
                }
                Err(err) => anyhow::bail!(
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

            rls_rows.iter().try_for_each(|row| {
                let schema: String = row.get("schema_name");
                let table: String = row.get("table_name");
                let rls_enabled: bool = row.get("relrowsecurity");
                if !rls_enabled {
                    anyhow::bail!(
                        "boot self-check failed: Row-Level Security is disabled on {schema}.{table}"
                    );
                }
                Ok(())
            })?;
            let checked = rls_rows.len();
            if checked < 10 {
                anyhow::bail!(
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
        .context("ingest self-check failed checking USAGE on schema ingest (run `myctx db roles-sql | psql -U postgres -d context -v ON_ERROR_STOP=1`, then `myctx db migrate`)")?;
        if !has_ingest {
            anyhow::bail!("ingest self-check failed: myctx_mcp lacks USAGE on schema ingest");
        }

        let public_has_ingest: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_schema_privilege('public', 'ingest', 'USAGE')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking PUBLIC privilege on schema ingest")?;
        if public_has_ingest {
            anyhow::bail!("ingest self-check failed: PUBLIC must NOT have USAGE on schema ingest");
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
                anyhow::bail!("ingest self-check failed: myctx_mcp lacks rw privileges on {tbl}");
            }
        }

        let audit_select_insert: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(current_user, 'ingest.audit_log', 'SELECT, INSERT')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking SELECT/INSERT privileges on ingest.audit_log")?;
        if !audit_select_insert {
            anyhow::bail!(
                "ingest self-check failed: myctx_mcp lacks SELECT/INSERT on ingest.audit_log"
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
            anyhow::bail!(
                "ingest self-check failed: myctx_mcp must have SELECT/INSERT ONLY (no UPDATE/DELETE) on ingest.audit_log"
            );
        }

        let triage_privs: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(current_user, 'ingest.email_triage', 'SELECT, INSERT, DELETE')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking SELECT/INSERT/DELETE privileges on ingest.email_triage")?;
        if !triage_privs {
            anyhow::bail!(
                "ingest self-check failed: myctx_mcp lacks SELECT/INSERT/DELETE on ingest.email_triage"
            );
        }

        let triage_can_update: bool = sqlx::query_scalar(
            "SELECT pg_catalog.has_table_privilege(current_user, 'ingest.email_triage', 'UPDATE')",
        )
        .fetch_one(&self.main)
        .await
        .context("ingest self-check failed checking UPDATE privilege on ingest.email_triage")?;
        if triage_can_update {
            anyhow::bail!(
                "ingest self-check failed: myctx_mcp must have SELECT/INSERT/DELETE ONLY (no UPDATE) on ingest.email_triage"
            );
        }

        for role_name in ["myctx_user", "myctx_vault"] {
            let role_has_ingest: bool =
                sqlx::query_scalar("SELECT pg_catalog.has_schema_privilege($1, 'ingest', 'USAGE')")
                    .bind(role_name)
                    .fetch_one(&self.main)
                    .await
                    .with_context(|| {
                        format!("ingest self-check failed inspecting role {role_name:?}")
                    })?;
            if role_has_ingest {
                anyhow::bail!(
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

fn parse_user_identity_row(row: PgRow) -> Result<UserIdentity, AppError> {
    let issuer = StoredOidcIssuer::try_new(row.get::<String, _>("issuer")).map_err(|err| {
        AppError::Internal(anyhow::anyhow!("invalid mcp.user_identities.issuer: {err}"))
    })?;
    let subject = OidcSubject::try_new(row.get::<String, _>("subject")).map_err(|err| {
        AppError::Internal(anyhow::anyhow!(
            "invalid mcp.user_identities.subject: {err}"
        ))
    })?;
    let email: String = row.get("email");
    let email_verified: bool = row.get("email_verified");
    let tokens_valid_after: Option<Timestamp> = row.opt_timestamp("identity_tokens_valid_after");
    let user = parse_db_user_row(row)?;
    Ok(UserIdentity {
        issuer,
        subject,
        email,
        email_verified,
        tokens_valid_after,
        user,
    })
}

fn parse_bytes_32(raw: Vec<u8>, label: &str) -> Result<[u8; 32], AppError> {
    raw.try_into().map_err(|_invalid| {
        AppError::Internal(anyhow::anyhow!("invalid 32-byte column value for {label}"))
    })
}

fn parse_web_session_row(row: PgRow) -> Result<WebSessionRecord, AppError> {
    let raw_uid: Uuid = row.get("user_id");
    let user_id = UserId::from_non_nil(raw_uid).map_err(|err| AppError::Internal(err.into()))?;
    let csrf_bytes: Vec<u8> = row.get("csrf_secret");
    let csrf_secret = parse_bytes_32(csrf_bytes, "mcp.web_sessions.csrf_secret")?;
    Ok(WebSessionRecord {
        id: row.get("id"),
        user_id,
        identity_issuer: crate::validated::StoredOidcIssuer::try_new(
            row.get::<String, _>("identity_issuer"),
        )
        .map_err(|err| {
            AppError::Internal(anyhow::anyhow!(
                "invalid mcp.web_sessions.identity_issuer: {err}"
            ))
        })?,
        identity_subject: crate::validated::OidcSubject::try_new(
            row.get::<String, _>("identity_subject"),
        )
        .map_err(|err| {
            AppError::Internal(anyhow::anyhow!(
                "invalid mcp.web_sessions.identity_subject: {err}"
            ))
        })?,
        upstream_sid: row.get("upstream_sid"),
        csrf_secret,
        authenticated_at: row.timestamp("authenticated_at"),
        eligibility_checked_at: row.timestamp("eligibility_checked_at"),
        last_seen_at: row.timestamp("last_seen_at"),
        idle_expires_at: row.timestamp("idle_expires_at"),
        absolute_expires_at: row.timestamp("absolute_expires_at"),
        revoked_at: row.opt_timestamp("revoked_at"),
        user_agent: row.get("user_agent"),
        created_at: row.timestamp("created_at"),
    })
}

fn parse_auth_transaction_row(row: PgRow) -> Result<AuthTransactionRecord, AppError> {
    let raw_purpose: String = row.get("purpose");
    let purpose = AuthTransactionPurpose::parse(&raw_purpose).ok_or_else(|| {
        AppError::Internal(anyhow::anyhow!(
            "invalid mcp.auth_transactions.purpose: {raw_purpose:?}"
        ))
    })?;
    let raw_invite: Option<Vec<u8>> = row.get("invite_token_hash");
    let invite_token_hash = raw_invite
        .map(|b| parse_bytes_32(b, "mcp.auth_transactions.invite_token_hash"))
        .transpose()?;
    let raw_link_uid: Option<Uuid> = row.get("link_user_id");
    let link_user_id = raw_link_uid
        .map(|u| UserId::from_non_nil(u).map_err(|err| AppError::Internal(err.into())))
        .transpose()?;
    Ok(AuthTransactionRecord {
        id: row.get("id"),
        purpose,
        provider_id: crate::validated::OidcProviderId::try_new(row.get::<String, _>("provider_id"))
            .map_err(|err| {
                AppError::Internal(anyhow::anyhow!(
                    "invalid mcp.auth_transactions.provider_id: {err}"
                ))
            })?,
        nonce: row.get("nonce"),
        pkce_verifier: row.get("pkce_verifier"),
        return_to: row.get("return_to"),
        invite_token_hash,
        link_user_id,
        require_fresh_auth: row.get("require_fresh_auth"),
        created_at: row.timestamp("created_at"),
        expires_at: row.timestamp("expires_at"),
        consumed_at: row.opt_timestamp("consumed_at"),
    })
}

/// A failed rollback must not replace the caller's result. Dropping the connection also rolls back.
async fn roll_back(tx: Transaction<'_, Postgres>) {
    if let Err(err) = tx.rollback().await {
        tracing::warn!(error = %err, "transaction rollback failed");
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
    let begin_sql = match ctx.mode {
        TxMode::ReadOnly => "BEGIN TRANSACTION READ ONLY",
        TxMode::ReadWrite => "BEGIN TRANSACTION READ WRITE",
    };

    let mut tx = pool
        .begin_with(begin_sql)
        .await
        .map_err(AppError::from_sqlx)?;
    let timeout_str = format!("{}ms", ctx.statement_timeout_ms);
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
        Ok(Some(_)) => {}
        Ok(None) => {
            roll_back(tx).await;
            return Err(AppError::Forbidden(
                "User account is disabled or does not exist.".to_string(),
            ));
        }
        Err(err) => {
            roll_back(tx).await;
            return Err(AppError::from_sqlx(err));
        }
    }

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
