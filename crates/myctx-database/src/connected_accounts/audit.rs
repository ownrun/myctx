//! The log of connected accounts.

use myctx_caller::{AuthUser, Caller, ServiceError};
use myctx_types::{AUDIT_ACTOR_UI, ConnectedAccountUuid, UserId, Username};

use crate::tx::UserTx;
use crate::{Database, from_sqlx};

pub const AUDIT_ACTOR_SCHEDULER: &str = "sync-scheduler";
pub const AUDIT_ACTOR_CLI: &str = "sync-cli";

/// A connected account belongs to an immutable user ID. Audit records also carry the current username.
#[derive(Clone, Copy)]
pub struct ConnectedAccountOwner<'a> {
    pub id: UserId,
    pub username: &'a Username,
}

impl<'a> From<&'a AuthUser> for ConnectedAccountOwner<'a> {
    fn from(auth: &'a AuthUser) -> Self {
        Self {
            id: auth.caller.user_id(),
            username: &auth.db_role,
        }
    }
}

/// Typed audit event actions persisted in `ingest.audit_log.action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectedAccountAuditAction {
    ConnectedAccountDraftCreated,
    ConnectedAccountCreated,
    ConnectedAccountUpdated,
    ConnectedAccountToggled,
    ConnectedAccountTested,
    ConnectedAccountDeleted,
    ConnectedAccountSynced,
    ConnectedAccountSyncFailed,
    PasswordListUpdated,
    EmailImported,
    EmailDismissed,
    EmailUndismissed,
}

impl ConnectedAccountAuditAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConnectedAccountDraftCreated => "connected_account.draft_created",
            Self::ConnectedAccountCreated => "connected_account.created",
            Self::ConnectedAccountUpdated => "connected_account.updated",
            Self::ConnectedAccountToggled => "connected_account.toggled",
            Self::ConnectedAccountTested => "connected_account.tested",
            Self::ConnectedAccountDeleted => "connected_account.deleted",
            Self::ConnectedAccountSynced => "connected_account.synced",
            Self::ConnectedAccountSyncFailed => "connected_account.sync_failed",
            Self::PasswordListUpdated => "password_list.updated",
            Self::EmailImported => "import_email",
            Self::EmailDismissed => "email.dismissed",
            Self::EmailUndismissed => "email.undismissed",
        }
    }
}

/// Typed audit actors persisted in `ingest.audit_log.actor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectedAccountAuditActor<'a> {
    Ui,
    Scheduler,
    Cli,
    McpClient(&'a str),
}

impl<'a> ConnectedAccountAuditActor<'a> {
    pub fn as_str(self) -> &'a str {
        match self {
            Self::Ui => AUDIT_ACTOR_UI,
            Self::Scheduler => AUDIT_ACTOR_SCHEDULER,
            Self::Cli => AUDIT_ACTOR_CLI,
            Self::McpClient(actor) => actor,
        }
    }
}

/// Attribution metadata attached to transactional connected account mutations (`ingest.audit_log`).
#[derive(Debug, Clone, Copy)]
pub struct ConnectedAccountAuditMeta<'a> {
    pub actor: ConnectedAccountAuditActor<'a>,
    pub auth_key_id: Option<&'a str>,
    pub session_jti: Option<&'a str>,
    pub enc_key_id: Option<&'a str>,
}

/// Structured audit event appended to `ingest.audit_log` (zero secrets, passwords, cookies, or ciphertext).
#[derive(Debug, Clone)]
pub struct AuditEvent<'a> {
    pub owner_user_id: Option<UserId>,
    pub owner_role: &'a str,
    pub connected_account_id: Option<ConnectedAccountUuid>,
    pub action: ConnectedAccountAuditAction,
    pub actor: ConnectedAccountAuditActor<'a>,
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
        connected_account_id = ?event.connected_account_id,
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
           owner_user_id, owner_role, connected_account_id, action, actor, auth_key_id, session_jti,
           enc_key_id, details
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(event.owner_user_id.map(UserId::into_uuid))
    .bind(event.owner_role)
    .bind(
        event
            .connected_account_id
            .map(ConnectedAccountUuid::into_uuid),
    )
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
async fn insert_audit_event_in_tx(
    tx: &mut UserTx,
    event: &AuditEvent<'_>,
) -> Result<(), ServiceError> {
    let details = normalized_audit_details(&event.details);
    log_audit_event(event, &details);
    insert_audit_row(tx, event, details).await
}

pub(super) async fn insert_connected_account_audit_in_tx(
    tx: &mut UserTx,
    owner: ConnectedAccountOwner<'_>,
    connected_account_id: ConnectedAccountUuid,
    action: ConnectedAccountAuditAction,
    audit_meta: ConnectedAccountAuditMeta<'_>,
    details: serde_json::Value,
) -> Result<(), ServiceError> {
    insert_audit_event_in_tx(
        tx,
        &AuditEvent {
            owner_user_id: Some(owner.id),
            owner_role: owner.username.as_str(),
            connected_account_id: Some(connected_account_id),
            action,
            actor: audit_meta.actor,
            auth_key_id: audit_meta.auth_key_id,
            session_jti: audit_meta.session_jti,
            enc_key_id: if matches!(
                action,
                ConnectedAccountAuditAction::ConnectedAccountCreated
                    | ConnectedAccountAuditAction::ConnectedAccountUpdated
            ) {
                audit_meta.enc_key_id
            } else {
                None
            },
            details,
        },
    )
    .await
}

/// Emit a structured `tracing::info!(audit = true, ...)` log and append a row to `ingest.audit_log`.
/// Never breaks auth or sync on DB write failures (logs a warning instead).
pub async fn insert_audit_event(
    Database { pools, .. }: &Database,
    caller: &Caller,
    event: &AuditEvent<'_>,
) {
    let details = normalized_audit_details(&event.details);
    log_audit_event(event, &details);

    let written = async {
        let mut tx = pools.begin_write_tx(caller).await?;
        insert_audit_row(&mut tx, event, details).await?;
        tx.commit().await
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
