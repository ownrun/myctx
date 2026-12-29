use myctx_caller::{Caller, ServiceError};
use myctx_db::from_sqlx;
use myctx_db::tx::UserTx;
use myctx_types::{AUDIT_ACTOR_UI, PluginUuid, UserId};

use crate::Connections;

pub const AUDIT_ACTOR_SCHEDULER: &str = "sync-scheduler";
pub const AUDIT_ACTOR_CLI: &str = "sync-cli";

/// Typed audit event actions persisted in `ingest.audit_log.action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginAuditAction {
    SessionLogin,
    SessionLogout,
    McpSessionRevoked,
    McpSessionRevokedAll,
    PluginDraftCreated,
    PluginCreated,
    PluginUpdated,
    PluginToggled,
    PluginTested,
    PluginDeleted,
    PluginSynced,
    PluginSyncFailed,
    PasswordListUpdated,
    EmailImported,
    EmailDismissed,
    EmailUndismissed,
}

impl PluginAuditAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionLogin => "session.login",
            Self::SessionLogout => "session.logout",
            Self::McpSessionRevoked => "mcp_session.revoked",
            Self::McpSessionRevokedAll => "mcp_session.revoked_all",
            Self::PluginDraftCreated => "plugin.draft_created",
            Self::PluginCreated => "plugin.created",
            Self::PluginUpdated => "plugin.updated",
            Self::PluginToggled => "plugin.toggled",
            Self::PluginTested => "plugin.tested",
            Self::PluginDeleted => "plugin.deleted",
            Self::PluginSynced => "plugin.synced",
            Self::PluginSyncFailed => "plugin.sync_failed",
            Self::PasswordListUpdated => "password_list.updated",
            Self::EmailImported => "import_email",
            Self::EmailDismissed => "email.dismissed",
            Self::EmailUndismissed => "email.undismissed",
        }
    }
}

/// Typed audit actors persisted in `ingest.audit_log.actor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginAuditActor<'a> {
    Ui,
    Scheduler,
    Cli,
    McpClient(&'a str),
}

impl<'a> PluginAuditActor<'a> {
    pub fn as_str(self) -> &'a str {
        match self {
            Self::Ui => AUDIT_ACTOR_UI,
            Self::Scheduler => AUDIT_ACTOR_SCHEDULER,
            Self::Cli => AUDIT_ACTOR_CLI,
            Self::McpClient(actor) => actor,
        }
    }
}

/// Attribution metadata attached to transactional plugin mutations (`ingest.audit_log`).
#[derive(Debug, Clone, Copy)]
pub struct PluginAuditMeta<'a> {
    pub actor: PluginAuditActor<'a>,
    pub auth_key_id: Option<&'a str>,
    pub session_jti: Option<&'a str>,
    pub enc_key_id: Option<&'a str>,
}

/// Structured audit event appended to `ingest.audit_log` (zero secrets, passwords, cookies, or ciphertext).
#[derive(Debug, Clone)]
pub struct AuditEvent<'a> {
    pub owner_user_id: Option<UserId>,
    pub owner_role: &'a str,
    pub plugin_id: Option<PluginUuid>,
    pub action: PluginAuditAction,
    pub actor: PluginAuditActor<'a>,
    pub auth_key_id: Option<&'a str>,
    pub session_jti: Option<&'a str>,
    pub enc_key_id: Option<&'a str>,
    pub details: serde_json::Value,
}

/// The table only takes a JSON object.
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
        plugin_id = ?event.plugin_id,
        auth_key_id = ?event.auth_key_id,
        session_jti = ?event.session_jti,
        enc_key_id = ?event.enc_key_id,
        details = %details,
        "ingest audit event"
    );
}

async fn insert_audit_row(
    tx: &mut UserTx,
    event: &AuditEvent<'_>,
    details: serde_json::Value,
) -> Result<(), ServiceError> {
    sqlx::query(
        "INSERT INTO ingest.audit_log (
           owner_user_id, owner_role, plugin_id, action, actor, auth_key_id, session_jti,
           enc_key_id, details
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(event.owner_user_id.map(UserId::into_uuid))
    .bind(event.owner_role)
    .bind(event.plugin_id.map(PluginUuid::into_uuid))
    .bind(event.action.as_str())
    .bind(event.actor.as_str())
    .bind(event.auth_key_id)
    .bind(event.session_jti)
    .bind(event.enc_key_id)
    .bind(details)
    .execute(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(())
}

/// Append a row to `ingest.audit_log` inside an existing PostgreSQL transaction so state
/// mutations and security audit records commit or roll back atomically.
pub async fn insert_audit_event_in_tx(
    tx: &mut UserTx,
    event: &AuditEvent<'_>,
) -> Result<(), ServiceError> {
    let details = normalized_audit_details(&event.details);
    log_audit_event(event, &details);
    insert_audit_row(tx, event, details).await
}

/// Emit a structured `tracing::info!(audit = true, ...)` log and append a row to `ingest.audit_log`.
/// Never breaks auth or sync on DB write failures (logs a warning instead).
pub async fn insert_audit_event(
    Connections { pools, .. }: &Connections,
    caller: &Caller,
    event: &AuditEvent<'_>,
) {
    let details = normalized_audit_details(&event.details);
    log_audit_event(event, &details);

    let written = async {
        let mut tx = pools.begin_write_tx(caller).await?;
        insert_audit_row(&mut tx, event, details).await?;
        tx.commit().await.map_err(from_sqlx)
    }
    .await;
    if let Err(err) = written {
        tracing::warn!(
            action = event.action.as_str(),
            owner_user_id = ?event.owner_user_id,
            owner_role = event.owner_role,
            error = %err,
            "failed writing ingest.audit_log row"
        );
    }
}
