use jiff::Timestamp;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::RowTimestamp;
use crate::error::AppError;
use crate::types::{AuthAuditAction, AuthAuditRow};
use crate::validated::UserId;

pub const AUDIT_ACTOR_UI: &str = "sources-ui";
pub const AUDIT_ACTOR_SCHEDULER: &str = "sync-scheduler";
pub const AUDIT_ACTOR_CLI: &str = "sync-cli";

/// Typed audit event actions persisted in `ingest.audit_log.action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceAuditAction {
    SessionLogin,
    SessionLogout,
    McpSessionRevoked,
    McpSessionRevokedAll,
    SourceDraftCreated,
    SourceCreated,
    SourceUpdated,
    SourceToggled,
    SourceTested,
    SourceDeleted,
    SourceSynced,
    SourceSyncFailed,
    EmailImported,
    EmailDismissed,
    EmailUndismissed,
}

impl SourceAuditAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionLogin => "session.login",
            Self::SessionLogout => "session.logout",
            Self::McpSessionRevoked => "mcp_session.revoked",
            Self::McpSessionRevokedAll => "mcp_session.revoked_all",
            Self::SourceDraftCreated => "source.draft_created",
            Self::SourceCreated => "source.created",
            Self::SourceUpdated => "source.updated",
            Self::SourceToggled => "source.toggled",
            Self::SourceTested => "source.tested",
            Self::SourceDeleted => "source.deleted",
            Self::SourceSynced => "source.synced",
            Self::SourceSyncFailed => "source.sync_failed",
            Self::EmailImported => "import_email",
            Self::EmailDismissed => "email.dismissed",
            Self::EmailUndismissed => "email.undismissed",
        }
    }
}

/// Typed audit actors persisted in `ingest.audit_log.actor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceAuditActor<'a> {
    Ui,
    Scheduler,
    Cli,
    McpClient(&'a str),
}

impl<'a> SourceAuditActor<'a> {
    pub fn as_str(self) -> &'a str {
        match self {
            Self::Ui => AUDIT_ACTOR_UI,
            Self::Scheduler => AUDIT_ACTOR_SCHEDULER,
            Self::Cli => AUDIT_ACTOR_CLI,
            Self::McpClient(actor) => actor,
        }
    }
}

/// Attribution metadata attached to transactional source mutations (`ingest.audit_log`).
#[derive(Debug, Clone, Copy)]
pub struct SourceAuditMeta<'a> {
    pub actor: SourceAuditActor<'a>,
    pub auth_key_id: Option<&'a str>,
    pub session_jti: Option<&'a str>,
    pub enc_key_id: Option<&'a str>,
}

/// Structured audit event appended to `ingest.audit_log` (zero secrets, passwords, cookies, or ciphertext).
#[derive(Debug, Clone)]
pub struct AuditEvent<'a> {
    pub owner_user_id: Option<UserId>,
    pub owner_role: &'a str,
    pub source_id: Option<Uuid>,
    pub action: SourceAuditAction,
    pub actor: SourceAuditActor<'a>,
    pub auth_key_id: Option<&'a str>,
    pub session_jti: Option<&'a str>,
    pub enc_key_id: Option<&'a str>,
    pub details: serde_json::Value,
}

fn normalized_audit_details(details: &serde_json::Value) -> serde_json::Value {
    if details.is_object() {
        details.clone()
    } else {
        serde_json::json!({})
    }
}

fn log_audit_event(event: &AuditEvent<'_>, details: &serde_json::Value) {
    tracing::info!(
        audit = true,
        action = event.action.as_str(),
        actor = event.actor.as_str(),
        owner_user_id = ?event.owner_user_id,
        owner_role = event.owner_role,
        source_id = ?event.source_id,
        auth_key_id = ?event.auth_key_id,
        session_jti = ?event.session_jti,
        enc_key_id = ?event.enc_key_id,
        details = %details,
        "ingest audit event"
    );
}

/// Append a row to `ingest.audit_log` inside an existing PostgreSQL transaction so state
/// mutations and security audit records commit or roll back atomically.
pub async fn insert_audit_event_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    event: &AuditEvent<'_>,
) -> Result<(), AppError> {
    let details = normalized_audit_details(&event.details);
    log_audit_event(event, &details);

    sqlx::query(
        "INSERT INTO ingest.audit_log (
           owner_user_id, owner_role, source_id, action, actor, auth_key_id, session_jti,
           enc_key_id, details
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(event.owner_user_id.map(UserId::into_uuid))
    .bind(event.owner_role)
    .bind(event.source_id)
    .bind(event.action.as_str())
    .bind(event.actor.as_str())
    .bind(event.auth_key_id)
    .bind(event.session_jti)
    .bind(event.enc_key_id)
    .bind(details)
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(())
}

/// Emit a structured `tracing::info!(audit = true, ...)` log and append a row to `ingest.audit_log`.
/// Never breaks auth or sync on DB write failures (logs a warning instead).
pub async fn insert_audit_event(pool: &PgPool, event: &AuditEvent<'_>) {
    let details = normalized_audit_details(&event.details);
    log_audit_event(event, &details);

    if let Err(err) = sqlx::query(
        "INSERT INTO ingest.audit_log (
           owner_user_id, owner_role, source_id, action, actor, auth_key_id, session_jti,
           enc_key_id, details
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(event.owner_user_id.map(UserId::into_uuid))
    .bind(event.owner_role)
    .bind(event.source_id)
    .bind(event.action.as_str())
    .bind(event.actor.as_str())
    .bind(event.auth_key_id)
    .bind(event.session_jti)
    .bind(event.enc_key_id)
    .bind(details)
    .execute(pool)
    .await
    {
        tracing::warn!(
            action = event.action.as_str(),
            owner_user_id = ?event.owner_user_id,
            owner_role = event.owner_role,
            error = %err,
            "failed writing ingest.audit_log row"
        );
    }
}

/// Persisted row from `ingest.audit_log` returned to the Console Auth tab.
#[derive(Debug, Clone)]
pub struct AuditLogRow {
    pub id: i64,
    pub occurred_at: Timestamp,
    pub action: String,
    pub actor: String,
    pub source_id: Option<Uuid>,
    pub auth_key_id: Option<String>,
    pub session_jti: Option<String>,
    pub enc_key_id: Option<String>,
    pub details: serde_json::Value,
}

/// List recent `ingest.audit_log` entries for a single user (newest first, keyed by immutable `owner_user_id`).
pub async fn list_user_audit_log(
    pool: &PgPool,
    owner_user_id: UserId,
    limit: i64,
) -> Result<Vec<AuditLogRow>, AppError> {
    let clamped = limit.clamp(1, 100);
    let rows = sqlx::query(
        "SELECT id, occurred_at, action, actor, source_id, auth_key_id, session_jti, enc_key_id, details
         FROM ingest.audit_log
         WHERE owner_user_id = $1
         ORDER BY occurred_at DESC, id DESC
         LIMIT $2",
    )
    .bind(owner_user_id.as_uuid())
    .bind(clamped)
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(rows
        .into_iter()
        .map(|row| AuditLogRow {
            id: row.get("id"),
            occurred_at: row.timestamp("occurred_at"),
            action: row.get("action"),
            actor: row.get("actor"),
            source_id: row.get("source_id"),
            auth_key_id: row.get("auth_key_id"),
            session_jti: row.get("session_jti"),
            enc_key_id: row.get("enc_key_id"),
            details: row.get("details"),
        })
        .collect())
}

/// Structured auth lifecycle event appended to always-on `mcp.auth_audit_log` (independent of
/// `[sources].enabled`; never contains raw cookies, tokens, passwords, or secrets).
#[derive(Debug, Clone)]
pub struct NewAuthAuditEvent<'a> {
    pub user_id: Option<UserId>,
    pub action: AuthAuditAction,
    pub actor: &'a str,
    pub provider_id: Option<&'a str>,
    pub session_id: Option<Uuid>,
    pub details: serde_json::Value,
}

/// Emit structured tracing and append a row to always-on `mcp.auth_audit_log`.
/// Never fails an auth flow on DB write error (logs a warning instead).
pub async fn insert_auth_audit_event(pool: &PgPool, event: &NewAuthAuditEvent<'_>) {
    let details = normalized_audit_details(&event.details);
    tracing::info!(
        audit = true,
        action = event.action.as_str(),
        actor = event.actor,
        user_id = ?event.user_id,
        provider_id = ?event.provider_id,
        session_id = ?event.session_id,
        details = %details,
        "auth audit event"
    );

    if let Err(err) = sqlx::query(
        "INSERT INTO mcp.auth_audit_log (user_id, action, actor, provider_id, session_id, details)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(event.user_id.map(UserId::into_uuid))
    .bind(event.action.as_str())
    .bind(event.actor)
    .bind(event.provider_id)
    .bind(event.session_id)
    .bind(details)
    .execute(pool)
    .await
    {
        tracing::warn!(
            action = event.action.as_str(),
            user_id = ?event.user_id,
            error = %err,
            "failed writing mcp.auth_audit_log row"
        );
    }
}

/// List recent always-on `mcp.auth_audit_log` entries for a single user (newest first).
pub async fn list_user_auth_audit_log(
    pool: &PgPool,
    user_id: UserId,
    limit: i64,
) -> Result<Vec<AuthAuditRow>, AppError> {
    let clamped = limit.clamp(1, 100);
    let rows = sqlx::query(
        "SELECT id, occurred_at, user_id,
                CASE WHEN c.event_id IS NULL THEN action ELSE 'secret.invalidate' END AS action,
                CASE WHEN c.event_id IS NULL THEN actor ELSE 'system' END AS actor,
                provider_id, session_id, details
         FROM mcp.auth_audit_log e LEFT JOIN mcp.approval_audit_corrections c ON c.event_id = e.id
         WHERE user_id = $1
         ORDER BY occurred_at DESC, id DESC
         LIMIT $2",
    )
    .bind(user_id.as_uuid())
    .bind(clamped)
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    rows.into_iter()
        .map(|row| {
            let raw_uid: Option<Uuid> = row.get("user_id");
            let parsed_uid = raw_uid
                .map(|u| UserId::from_non_nil(u).map_err(|e| AppError::Internal(e.into())))
                .transpose()?;
            Ok(AuthAuditRow {
                id: row.get("id"),
                occurred_at: row.timestamp("occurred_at"),
                user_id: parsed_uid,
                action: row.get("action"),
                actor: row.get("actor"),
                provider_id: row.get("provider_id"),
                session_id: row.get("session_id"),
                details: row.get("details"),
            })
        })
        .collect()
}
