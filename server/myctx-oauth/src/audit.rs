use jiff::Timestamp;
use myctx_caller::ServiceError;
use myctx_core::db::DbPools;
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_types::{AuditAction, SessionUuid, UserId};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::SignIns;

/// Always-on authentication & account lifecycle audit actions (`mcp.auth_audit_log`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthAuditAction {
    SessionLogin,
    SessionLogout,
    SessionRevoked,
    SessionRevokedAll,
    BackchannelLogout,
    IdentityLinked,
    IdentityUnlinked,
    InviteRedeemed,
    UserProvisioned,
}

impl AuthAuditAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionLogin => "session.login",
            Self::SessionLogout => "session.logout",
            Self::SessionRevoked => "session.revoked",
            Self::SessionRevokedAll => "session.revoked_all",
            Self::BackchannelLogout => "session.backchannel_logout",
            Self::IdentityLinked => "identity.linked",
            Self::IdentityUnlinked => "identity.unlinked",
            Self::InviteRedeemed => "invite.redeemed",
            Self::UserProvisioned => "user.provisioned",
        }
    }
}

/// Persisted row from always-on `mcp.auth_audit_log`.
#[derive(Debug, Clone)]
pub struct AuthAuditRow {
    pub id: i64,
    pub occurred_at: Timestamp,
    pub user_id: Option<UserId>,
    pub action: AuditAction,
    pub actor: String,
    pub provider_id: Option<String>,
    pub session_id: Option<SessionUuid>,
    pub details: serde_json::Value,
}

/// Structured auth lifecycle event appended to always-on `mcp.auth_audit_log` (independent of
/// `[sources].enabled`; never contains raw cookies, tokens, passwords, or secrets).
#[derive(Debug, Clone)]
pub struct NewAuthAuditEvent<'a> {
    pub user_id: Option<UserId>,
    pub action: AuthAuditAction,
    pub actor: &'a str,
    pub provider_id: Option<&'a str>,
    pub session_id: Option<SessionUuid>,
    pub details: serde_json::Value,
}

/// Emit structured tracing and append a row to always-on `mcp.auth_audit_log`.
/// Never fails an auth flow on DB write error (logs a warning instead).
#[expect(clippy::disallowed_methods, reason = "the sign-in log lives in mcp.*")]
pub async fn insert_auth_audit_event(pools: &DbPools, event: &NewAuthAuditEvent<'_>) {
    // The table only takes a JSON object.
    let details = if event.details.is_object() {
        event.details.clone()
    } else {
        serde_json::json!({})
    };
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
    .bind(event.session_id.map(SessionUuid::into_uuid))
    .bind(details)
    .execute(pools.main_pool())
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
    SignIns { pools }: &SignIns,
    user_id: UserId,
    limit: i64,
) -> Result<Vec<AuthAuditRow>, ServiceError> {
    list(pools, user_id, limit, "").await
}

/// Only sign-ins, sign-outs and linked sign-ins, not what assistants asked for.
pub async fn list_user_sign_ins(
    SignIns { pools }: &SignIns,
    user_id: UserId,
    limit: i64,
) -> Result<Vec<AuthAuditRow>, ServiceError> {
    list(pools, user_id, limit, "^(session|identity|invite|user)[.]").await
}

#[expect(clippy::disallowed_methods, reason = "the sign-in log lives in mcp.*")]
async fn list(
    pools: &DbPools,
    user_id: UserId,
    limit: i64,
    actions: &str,
) -> Result<Vec<AuthAuditRow>, ServiceError> {
    let clamped = limit.clamp(1, 100);
    let rows = sqlx::query(
        "SELECT id, occurred_at, user_id,
                CASE WHEN c.event_id IS NULL THEN action ELSE 'secret.invalidate' END AS action,
                CASE WHEN c.event_id IS NULL THEN actor ELSE 'system' END AS actor,
                provider_id, session_id, details
         FROM mcp.auth_audit_log e LEFT JOIN mcp.approval_audit_corrections c ON c.event_id = e.id
         WHERE user_id = $1 AND action ~ $3
         ORDER BY occurred_at DESC, id DESC
         LIMIT $2",
    )
    .bind(user_id.as_uuid())
    .bind(clamped)
    .bind(actions)
    .fetch_all(pools.main_pool())
    .await
    .map_err(from_sqlx)?;

    rows.into_iter()
        .map(|row| {
            Ok(AuthAuditRow {
                id: row.get("id"),
                occurred_at: row.timestamp("occurred_at"),
                user_id: row.opt_entity_uuid("user_id")?,
                action: row.validated("action")?,
                actor: row.get("actor"),
                provider_id: row.get("provider_id"),
                session_id: row.opt_entity_uuid("session_id")?,
                details: row.get("details"),
            })
        })
        .collect()
}
