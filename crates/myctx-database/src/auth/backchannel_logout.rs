//! Logouts that a provider tells us about. Each one counts only once.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::ServiceError;
use myctx_types::UserId;
use uuid::Uuid;

use crate::auth::audit::{AuthAuditAction, NewAuthAuditEvent};
use crate::db::DbPools;
use crate::from_sqlx;

pub struct BackchannelLogout<'a> {
    pub provider_id: &'a str,
    pub issuer: &'a str,
    pub jti: &'a str,
    /// By the clock of the provider.
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub sid: Option<&'a str>,
    pub subject: Option<&'a str>,
}

/// `false` means the notification was already applied.
pub async fn apply_backchannel_logout(
    pools: &DbPools,
    request: &BackchannelLogout<'_>,
) -> anyhow::Result<bool> {
    // A failed revocation must leave the notification available for retry.
    let mut tx = pools.begin_system_tx().await?;
    let fresh = sqlx::query(
        "INSERT INTO mcp.logout_token_jtis (issuer, jti, expires_at)
         VALUES ($1, $2, $3) ON CONFLICT (issuer, jti) DO NOTHING",
    )
    .bind(request.issuer)
    .bind(request.jti)
    .bind(request.expires_at.to_sqlx())
    .execute(&mut *tx)
    .await?;
    if fresh.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    let revoked_sessions = sqlx::query(
        "UPDATE mcp.web_sessions SET revoked_at = now()
         WHERE identity_issuer = $1 AND revoked_at IS NULL
           AND (upstream_sid = $2 OR identity_subject = $3)",
    )
    .bind(request.issuer)
    .bind(request.sid)
    .bind(request.subject)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let user_id = if let Some(subject) = request.subject {
        sqlx::query("SELECT mcp.advance_identity_tokens_valid_after($1, $2, $3)")
            .bind(request.issuer)
            .bind(subject)
            .bind(request.issued_at.to_sqlx())
            .execute(&mut *tx)
            .await?;
        sqlx::query_scalar::<_, Uuid>(
            "SELECT u.user_id FROM mcp.user_identities i
             JOIN mcp.users_ro u ON u.user_id = i.user_id
             WHERE i.issuer = $1 AND i.subject = $2 AND u.enabled",
        )
        .bind(request.issuer)
        .bind(subject)
        .fetch_optional(&mut *tx)
        .await?
        .map(UserId::from_non_nil)
        .transpose()?
    } else {
        None
    };
    let event = NewAuthAuditEvent {
        user_id,
        action: AuthAuditAction::BackchannelLogout,
        actor: "backchannel-logout",
        provider_id: Some(request.provider_id),
        session_id: None,
        details: serde_json::json!({
            "revoked_sessions": revoked_sessions,
            "has_sid": request.sid.is_some(),
            "has_sub": request.subject.is_some(),
        }),
    };
    event.commit_with(tx).await?;
    Ok(true)
}

pub async fn prune_expired_logout_token_jtis(pools: &DbPools) -> Result<u64, ServiceError> {
    let res = sqlx::query("DELETE FROM mcp.logout_token_jtis WHERE expires_at <= now()")
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(res.rows_affected())
}
