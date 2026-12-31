//! Invites that let somebody sign in to an account that an administrator made.

use anyhow::Context as _;
use jiff::Timestamp;
use myctx_caller::ServiceError;
use myctx_types::{DbRole, DisplayName, TokenHash, UserId};
use sqlx::Row;

use crate::db::DbPools;
use crate::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};

/// Result of redeeming an invite via `mcp.redeem_invite`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemedInvite {
    pub user_id: UserId,
    pub username: DbRole,
    pub display_name: DisplayName,
}

pub struct InviteSummary {
    pub username: String,
    pub display_name: String,
    pub allowed_issuer: Option<String>,
    pub expires_at: Timestamp,
}

pub async fn lookup_pending_invite_summary(
    pools: &DbPools,
    token_hash: &TokenHash,
) -> anyhow::Result<Option<InviteSummary>> {
    let row = sqlx::query(
        "SELECT u.username, u.display_name, i.allowed_issuer, i.expires_at
         FROM mcp.user_invites i
         JOIN mcp.users_ro u ON u.user_id = i.user_id
         WHERE i.token_hash = $1
           AND i.revoked_at IS NULL
           AND i.redeemed_at IS NULL
           AND i.expires_at > now()
           AND u.enabled = TRUE",
    )
    .bind(token_hash.to_bytes())
    .fetch_optional(pools.system())
    .await
    .context("failed querying mcp.user_invites")?;

    Ok(row.map(|r| InviteSummary {
        username: r.get("username"),
        display_name: r.get("display_name"),
        allowed_issuer: r.get("allowed_issuer"),
        expires_at: r.timestamp("expires_at"),
    }))
}

/// Atomically redeem an invite token via `mcp.redeem_invite(...)`.
pub async fn redeem_invite(
    pools: &DbPools,
    token_hash: &TokenHash,
    issuer: &str,
    subject: &str,
    email: &str,
    email_verified: bool,
) -> Result<RedeemedInvite, ServiceError> {
    let row = sqlx::query(
        "SELECT user_id, username, display_name
         FROM mcp.redeem_invite($1, $2, $3, $4, $5)",
    )
    .bind(token_hash.to_bytes())
    .bind(issuer)
    .bind(subject)
    .bind(email)
    .bind(email_verified)
    .fetch_one(pools.system())
    .await
    .map_err(from_sqlx)?;

    let user_id = row.entity_uuid("user_id")?;
    let username = row.validated("username")?;
    let display_name = row.validated("display_name")?;
    Ok(RedeemedInvite {
        user_id,
        username,
        display_name,
    })
}
