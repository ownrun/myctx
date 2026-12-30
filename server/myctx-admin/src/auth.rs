use std::collections::BTreeSet;
use std::fmt;

use anyhow::{Context, Result};
use clap::Args;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_db::RowTimestamp;
use myctx_secret::SecretText;
use myctx_types::{
    CircleName, InviteTtlHours, OidcEmail, OidcIssuer, OidcSubject, TokenHash, UserId,
};
use serde::Serialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::owner::{assert_owner, begin_owner_tx};
use crate::users::{USERS_LOCK_KEY, resolve_user};

const INVITE_LOCK_KEY: i64 = 7103;

#[derive(Debug, Clone, Args)]
#[group(required = true, multiple = false)]
pub struct UsersRevokeSessionsArgs {
    /// Target username slug or UUID
    pub user: Option<String>,
    /// Revoke all sessions across every user
    #[arg(long)]
    pub all: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UsersInviteArgs {
    /// Target enabled username slug or UUID
    pub user: String,
    /// Optional allowed OIDC issuer URL that must redeem this invite
    #[arg(long)]
    pub provider: Option<String>,
    /// Optional expected verified email address required on redemption
    #[arg(long)]
    pub email: Option<String>,
    /// Optional starter circle(s) to join on redemption (repeatable)
    #[arg(long = "circle")]
    pub circles: Vec<String>,
    /// Invite lifetime in hours (1..=168, default: 72)
    #[arg(long, default_value_t = 72)]
    pub ttl_hours: u32,
    /// Optional public base URL (e.g. `https://ctx.example.com`) to print full invite URL
    #[arg(long)]
    pub public_base_url: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct UsersIdentitiesArgs {
    /// Target username slug or UUID
    pub user: String,
    /// Emit machine-readable JSON output
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UsersLinkArgs {
    /// Target enabled username slug or UUID
    pub user: String,
    /// OIDC issuer URL
    #[arg(long)]
    pub issuer: String,
    /// OIDC subject identifier
    #[arg(long)]
    pub sub: String,
    /// Optional email address associated with this identity
    #[arg(long, default_value = "")]
    pub email: String,
    /// Mark the supplied email address as verified by the IdP
    #[arg(long)]
    pub email_verified: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UsersUnlinkArgs {
    /// Target username slug or UUID
    pub user: String,
    /// OIDC issuer URL
    #[arg(long)]
    pub issuer: String,
    /// OIDC subject identifier
    #[arg(long)]
    pub sub: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserIdentityListItem {
    pub issuer: String,
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
    pub tokens_valid_after: Option<Timestamp>,
    pub created_at: Timestamp,
    pub last_login_at: Option<Timestamp>,
}

#[derive(Clone)]
pub struct CreatedInvite {
    pub invite_id: Uuid,
    pub user_id: UserId,
    pub username: String,
    pub token: String,
    pub invite_url: String,
    pub allowed_issuer: Option<String>,
    pub expected_email: Option<String>,
    pub starter_circles: Vec<String>,
    pub expires_at: Timestamp,
}

/// Leaves out the token and the address, because they let somebody in.
impl fmt::Debug for CreatedInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatedInvite")
            .field("invite_id", &self.invite_id)
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for CreatedInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeSessionsOutcome {
    pub users_updated: u64,
    pub web_sessions_revoked: u64,
}

fn format_invite_url(public_base_url: Option<&str>, token: &str) -> Result<String> {
    match public_base_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base) => {
            if !base.starts_with("https://") && !base.starts_with("http://") {
                anyhow::bail!("--public-base-url must start with https:// or http://");
            }
            Ok(format!("{}/invite/{token}", base.trim_end_matches('/')))
        }
        None => Ok(format!("/invite/{token}")),
    }
}

/// Advance `tokens_valid_after` (whole-second precision) and revoke active `mcp.web_sessions`
/// for either one user or all users (requires a login as `context`).
pub async fn revoke_user_sessions(
    pool: &PgPool,
    target_user: Option<&str>,
) -> Result<RevokeSessionsOutcome> {
    assert_owner(pool).await?;

    let mut tx = begin_owner_tx(pool, "CLI revoke sessions").await?;

    let outcome = if let Some(raw) = target_user {
        let user = resolve_user(&mut *tx, raw, true).await?;
        if let Some(merged_into) = user.merged_into_user_id {
            anyhow::bail!(
                "cannot revoke sessions of retired user {:?} (merged into {merged_into})",
                user.username
            );
        }
        sqlx::query(
            "UPDATE context.users
             SET tokens_valid_after = mcp.next_cutoff(tokens_valid_after)
             WHERE id = $1",
        )
        .bind(user.id.as_uuid())
        .execute(&mut *tx)
        .await?;
        let revoked: i64 = sqlx::query_scalar("SELECT mcp.revoke_web_sessions($1)")
            .bind(user.id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;
        RevokeSessionsOutcome {
            users_updated: 1,
            web_sessions_revoked: revoked.max(0) as u64,
        }
    } else {
        // A merge locks two accounts in its own order.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(USERS_LOCK_KEY)
            .execute(&mut *tx)
            .await?;
        let updated = sqlx::query(
            "UPDATE context.users
             SET tokens_valid_after = mcp.next_cutoff(tokens_valid_after)",
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        let revoked: i64 = sqlx::query_scalar(
            "SELECT COALESCE(sum(mcp.revoke_web_sessions(id)), 0)::bigint FROM context.users",
        )
        .fetch_one(&mut *tx)
        .await?;
        RevokeSessionsOutcome {
            users_updated: updated,
            web_sessions_revoked: revoked.max(0) as u64,
        }
    };

    tx.commit().await?;
    Ok(outcome)
}

pub async fn create_user_invite(pool: &PgPool, args: &UsersInviteArgs) -> Result<CreatedInvite> {
    assert_owner(pool).await?;
    let ttl_hours = InviteTtlHours::try_new(args.ttl_hours)?;

    let allowed_issuer = match args.provider.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(OidcIssuer::try_new(raw)?.into_inner()),
        _ => None,
    };
    let expected_email = args
        .email
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(OidcEmail::try_new)
        .transpose()?
        .map(|email| email.as_str().to_ascii_lowercase());

    let mut circle_set = BTreeSet::new();
    args.circles.iter().try_for_each(|raw| {
        if raw.trim().is_empty() {
            return anyhow::Ok(());
        }
        circle_set.insert(CircleName::try_new(raw)?.into_inner());
        anyhow::Ok(())
    })?;
    let circles: Vec<String> = circle_set.into_iter().collect();

    let token = SecretText::generate();
    let invite_url = format_invite_url(args.public_base_url.as_deref(), token.expose())?;

    let mut tx = begin_owner_tx(pool, "CLI users invite").await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(INVITE_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    // The row lock waits for a `disable` that is still running, which ends all invites.
    let target = resolve_user(&mut *tx, &args.user, true).await?;
    if !target.enabled {
        anyhow::bail!(
            "cannot create invite for disabled user {:?}",
            target.username
        );
    }
    if let Some(merged_into) = target.merged_into_user_id {
        anyhow::bail!(
            "cannot create invite for retired user {:?} (merged into {merged_into})",
            target.username
        );
    }

    let counts = sqlx::query(
        "SELECT
           COUNT(*) FILTER (WHERE user_id = $1)::bigint AS user_cnt,
           COUNT(*)::bigint AS global_cnt
         FROM mcp.user_invites
         WHERE redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(target.id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;
    let user_cnt: i64 = counts.get("user_cnt");
    let global_cnt: i64 = counts.get("global_cnt");
    if user_cnt >= 5 || global_cnt >= 100 {
        anyhow::bail!("active invite limit exceeded (user={user_cnt}/5, global={global_cnt}/100)");
    }

    for circle in &circles {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT 1 FROM context.circles WHERE name = $1 AND archived_at IS NULL
             )",
        )
        .bind(circle)
        .fetch_one(&mut *tx)
        .await?;
        if !active {
            anyhow::bail!("starter circle {circle:?} does not exist or is archived");
        }
    }

    let ttl_secs = ttl_hours.as_secs_i32();

    let inv_row = sqlx::query(
        "INSERT INTO mcp.user_invites (
           token_hash, user_id, starter_circles, allowed_issuer, expected_email, expires_at
         )
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))
         RETURNING id, expires_at",
    )
    .bind(TokenHash::of(token.expose()).to_bytes())
    .bind(target.id.as_uuid())
    .bind(&circles)
    .bind(allowed_issuer.as_deref())
    .bind(expected_email.as_deref())
    .bind(ttl_secs)
    .fetch_one(&mut *tx)
    .await
    .context("failed inserting invite")?;

    let invite_id: Uuid = inv_row.get("id");
    let expires_at: Timestamp = inv_row.timestamp("expires_at");

    sqlx::query(
        "INSERT INTO context.audit_log (
           table_name, action, record_id, revision, space,
           actor_app, change_reason, changed_fields, old_data, new_data
         )
         VALUES (
           'mcp.user_invites', 'INSERT', NULL, NULL, $1,
           'myctx-cli', 'CLI users invite',
           ARRAY['allowed_issuer', 'expected_email', 'expires_at', 'invite_id', 'starter_circles', 'status', 'user_id'],
           NULL,
           jsonb_build_object(
             'user_id',         $5,
             'invite_id',       $2,
             'starter_circles', to_jsonb($3::text[]),
             'allowed_issuer',  $6,
             'expected_email',  $7,
             'expires_at',      $4,
             'status',          'pending'
           )
         )",
    )
    .bind(&target.username)
    .bind(invite_id)
    .bind(&circles)
    .bind(expires_at.to_sqlx())
    .bind(target.id.as_uuid())
    .bind(allowed_issuer.as_deref())
    .bind(expected_email.as_deref())
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(CreatedInvite {
        invite_id,
        user_id: target.id,
        username: target.username,
        token: token.expose().to_owned(),
        invite_url,
        allowed_issuer,
        expected_email,
        starter_circles: circles,
        expires_at,
    })
}

pub async fn list_user_identities(
    pool: &PgPool,
    raw_user: &str,
) -> Result<(UserId, String, Vec<UserIdentityListItem>)> {
    assert_owner(pool).await?;
    let target = resolve_user(pool, raw_user, false).await?;
    let rows = sqlx::query(
        "SELECT issuer, subject, email, email_verified, tokens_valid_after, created_at, last_login_at
         FROM mcp.user_identities
         WHERE user_id = $1
         ORDER BY created_at ASC, issuer ASC, subject ASC",
    )
    .bind(target.id.as_uuid())
    .fetch_all(pool)
    .await?;

    let documents = rows
        .into_iter()
        .map(|r| UserIdentityListItem {
            issuer: r.get("issuer"),
            subject: r.get("subject"),
            email: r.get::<Option<_>, _>("email").unwrap_or_default(),
            email_verified: r.get("email_verified"),
            tokens_valid_after: r.opt_timestamp("tokens_valid_after"),
            created_at: r.timestamp("created_at"),
            last_login_at: r.opt_timestamp("last_login_at"),
        })
        .collect();
    Ok((target.id, target.username, documents))
}

pub async fn link_user_identity(pool: &PgPool, args: &UsersLinkArgs) -> Result<()> {
    assert_owner(pool).await?;
    let issuer = OidcIssuer::try_new(&args.issuer)?.into_inner();
    let subject = OidcSubject::try_new(&args.sub)?.into_inner();
    let email = Some(args.email.trim())
        .filter(|email| !email.is_empty())
        .map(OidcEmail::try_new)
        .transpose()?
        .map(OidcEmail::into_inner);
    if args.email_verified && email.is_none() {
        anyhow::bail!("--email-verified requires a non-empty --email");
    }

    let mut tx = begin_owner_tx(pool, "CLI users link").await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let target = resolve_user(&mut *tx, &args.user, true).await?;
    if !target.enabled {
        anyhow::bail!(
            "cannot link identity to disabled user {:?}",
            target.username
        );
    }
    if let Some(merged_into) = target.merged_into_user_id {
        anyhow::bail!(
            "cannot link identity to retired user {:?} (merged into {merged_into})",
            target.username
        );
    }

    if args.email_verified {
        let conflicting: Option<Uuid> = sqlx::query_scalar(
            "SELECT user_id
             FROM mcp.user_identities
             WHERE email_verified = TRUE
               AND lower(btrim(email)) = lower(btrim($1))
               AND user_id <> $2
             LIMIT 1",
        )
        .bind(&email)
        .bind(target.id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(other_uid) = conflicting {
            anyhow::bail!(
                "verified email {:?} is already linked to another user ({other_uid}); use `myctx users merge` instead",
                args.email.trim()
            );
        }
    }

    sqlx::query(
        "INSERT INTO mcp.user_identities (issuer, subject, user_id, email, email_verified)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&issuer)
    .bind(&subject)
    .bind(target.id.as_uuid())
    .bind(&email)
    .bind(args.email_verified)
    .execute(&mut *tx)
    .await
    .with_context(|| format!("failed linking OIDC identity ({issuer}, {subject})"))?;

    sqlx::query(
        "INSERT INTO context.audit_log (
           table_name, action, record_id, revision, space,
           actor_app, change_reason, changed_fields, old_data, new_data
         )
         VALUES (
           'mcp.user_identities', 'INSERT', NULL, NULL, $1,
           'myctx-cli', 'CLI users link',
           ARRAY['email', 'email_verified', 'issuer', 'subject'],
           NULL,
           jsonb_build_object(
             'user_id', $2, 'issuer', $3, 'subject', $4, 'email', $5, 'email_verified', $6
           )
         )",
    )
    .bind(&target.username)
    .bind(target.id.as_uuid())
    .bind(&issuer)
    .bind(&subject)
    .bind(&email)
    .bind(args.email_verified)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

pub async fn unlink_user_identity(pool: &PgPool, args: &UsersUnlinkArgs) -> Result<u64> {
    assert_owner(pool).await?;
    let issuer = OidcIssuer::try_new(&args.issuer)?.into_inner();
    let subject = OidcSubject::try_new(&args.sub)?.into_inner();

    let mut tx = begin_owner_tx(pool, "CLI users unlink").await?;
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
        .bind(USERS_LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let target = resolve_user(&mut *tx, &args.user, true).await?;

    let deleted = sqlx::query(
        "DELETE FROM mcp.user_identities
         WHERE user_id = $1 AND issuer = $2 AND subject = $3",
    )
    .bind(target.id.as_uuid())
    .bind(&issuer)
    .bind(&subject)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if deleted == 0 {
        anyhow::bail!(
            "identity ({issuer}, {subject}) is not linked to user {:?}",
            target.username
        );
    }

    let revoked_sessions: i64 = sqlx::query_scalar(
        "WITH revoked AS (
           UPDATE mcp.web_sessions
           SET revoked_at = now()
           WHERE user_id = $1
             AND identity_issuer = $2
             AND identity_subject = $3
             AND revoked_at IS NULL
           RETURNING (idle_expires_at > now() AND absolute_expires_at > now()) AS was_active
         )
         SELECT COUNT(*) FILTER (WHERE was_active)::bigint FROM revoked",
    )
    .bind(target.id.as_uuid())
    .bind(&issuer)
    .bind(&subject)
    .fetch_one(&mut *tx)
    .await?;
    let revoked_sessions = revoked_sessions.max(0) as u64;

    sqlx::query(
        "INSERT INTO context.audit_log (
           table_name, action, record_id, revision, space,
           actor_app, change_reason, changed_fields, old_data, new_data
         )
         VALUES (
           'mcp.user_identities', 'DELETE', NULL, NULL, $1,
           'myctx-cli', 'CLI users unlink',
           ARRAY['issuer', 'subject'],
           jsonb_build_object('user_id', $2, 'issuer', $3, 'subject', $4),
           NULL
         )",
    )
    .bind(&target.username)
    .bind(target.id.as_uuid())
    .bind(&issuer)
    .bind(&subject)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(revoked_sessions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_text_shows_the_invite_link() -> Result<()> {
        let invite = CreatedInvite {
            invite_id: Uuid::now_v7(),
            user_id: UserId::from_non_nil(Uuid::now_v7())?,
            username: "alice".to_owned(),
            token: "secret".to_owned(),
            invite_url: "https://example.com/invite/secret".to_owned(),
            allowed_issuer: None,
            expected_email: None,
            starter_circles: Vec::new(),
            expires_at: Timestamp::UNIX_EPOCH,
        };
        let text = format!("{invite:?} {invite}");
        assert!(!text.contains("secret"), "{text}");
        Ok(())
    }
}
