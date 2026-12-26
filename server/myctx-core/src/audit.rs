use myctx_types::{SessionUuid, UserId};
use sqlx::Row;

use crate::db::DbPools;
use crate::error::AppError;
use crate::types::{AuthAuditAction, AuthAuditRow};
use crate::{RowEntityUuid, RowTimestamp, RowValidated};

/// Audit tables only take a JSON object.
pub fn normalized_audit_details(details: &serde_json::Value) -> serde_json::Value {
    if details.is_object() {
        details.clone()
    } else {
        serde_json::json!({})
    }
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
#[expect(clippy::disallowed_methods, reason = "the sign-in log lives in mcp.*")]
pub async fn list_user_auth_audit_log(
    pools: &DbPools,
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
    .fetch_all(pools.main_pool())
    .await
    .map_err(AppError::from_sqlx)?;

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
