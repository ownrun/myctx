use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use lifecontext_core::config::Config;
use lifecontext_core::error::AppError;
use lifecontext_core::validated::{UserId, Username};
use rand::Rng as _;
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Grace window for benign duplicate refresh attempts (parallel cloud requests / cellular retries)
/// before treating reuse of an already-rotated token as theft and revoking the token family.
pub const REFRESH_ROTATION_GRACE_SECS: i64 = 15;

/// Compute the 32-byte SHA-256 digest stored in `mcp.refresh_tokens.token_hash`.
pub fn hash_token(token: &str) -> [u8; 32] {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub use lifecontext_core::types::generate_random_token;

/// Parameters for inserting a freshly issued refresh token into `mcp.refresh_tokens`.
#[derive(Debug, Clone)]
pub struct NewRefreshToken {
    pub token_hash: [u8; 32],
    pub family_id: Uuid,
    pub oidc_issuer: String,
    pub oidc_subject: String,
    pub user_id: UserId,
    pub client_id: String,
    pub scope: String,
    pub expires_at: DateTime<Utc>,
    /// Optional creation timestamp floor (e.g. clamped `authenticated_at` after same-second
    /// re-revocation) so a fresh login immediately after revocation is never falsely rejected
    /// while any subsequent revocation still strictly supersedes it.
    pub created_at: Option<DateTime<Utc>>,
}

/// Outcome of a `grant_type=refresh_token` rotation attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotateOutcome {
    Rotated {
        oidc_issuer: String,
        oidc_subject: String,
        user_id: UserId,
        username: Username,
        scope: String,
        new_refresh_token: String,
        tokens_valid_after: Option<DateTime<Utc>>,
    },
    InvalidGrant,
}

/// Insert a new refresh token row directly as `lifecontext_mcp`.
pub async fn insert_refresh_token(pool: &PgPool, row: &NewRefreshToken) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO mcp.refresh_tokens
           (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, GREATEST(now(), COALESCE($9, now())))",
    )
    .bind(row.token_hash.as_slice())
    .bind(row.family_id)
    .bind(&row.oidc_issuer)
    .bind(&row.oidc_subject)
    .bind(row.user_id.as_uuid())
    .bind(&row.client_id)
    .bind(&row.scope)
    .bind(row.expires_at)
    .bind(row.created_at)
    .execute(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(())
}

const REFRESH_FAMILY_LOCK_SEED: i64 = 0x6c63_5f72;

async fn lock_refresh_family_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    family_id: Uuid,
) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, $2::bigint))")
        .bind(family_id)
        .bind(REFRESH_FAMILY_LOCK_SEED)
        .execute(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    Ok(())
}

/// Atomically validate and rotate a refresh token inside an explicit PostgreSQL transaction
/// serialized per `family_id` (preventing READ COMMITTED rotation-vs-revocation races),
/// enforcing the 15-second rotation grace window and family-wide revocation on suspected theft.
pub async fn rotate_refresh_token(
    pool: &PgPool,
    config: &Config,
    presented_token: &str,
    client_id: &str,
) -> Result<RotateOutcome, AppError> {
    let token_hash = hash_token(presented_token);

    // Fast non-transactional lookup to avoid opening a write transaction on bogus tokens
    // and to learn `family_id` so we can acquire the family advisory lock first.
    let family_id: Option<Uuid> =
        sqlx::query_scalar("SELECT family_id FROM mcp.refresh_tokens WHERE token_hash = $1")
            .bind(token_hash.as_slice())
            .fetch_optional(pool)
            .await
            .map_err(AppError::from_sqlx)?;

    let Some(family_id) = family_id else {
        return Ok(RotateOutcome::InvalidGrant);
    };

    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    lock_refresh_family_in_tx(&mut tx, family_id).await?;

    let row = sqlx::query(
        "SELECT
           family_id,
           oidc_issuer,
           oidc_subject,
           user_id,
           client_id,
           scope,
           created_at,
           expires_at,
           replaced_by,
           replaced_at,
           revoked_at,
           now() AS db_now
         FROM mcp.refresh_tokens
         WHERE token_hash = $1
         FOR UPDATE",
    )
    .bind(token_hash.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(row) = row else {
        let _ = tx.rollback().await;
        return Ok(RotateOutcome::InvalidGrant);
    };

    let family_id: Uuid = row.get("family_id");
    let oidc_issuer: String = row.get("oidc_issuer");
    let oidc_subject: String = row.get("oidc_subject");
    let raw_user_id: Uuid = row.get("user_id");
    let user_id = UserId::from_non_nil(raw_user_id).map_err(|err| {
        tracing::error!(user_id = %raw_user_id, "invalid user_id in mcp.refresh_tokens");
        AppError::Internal(err.into())
    })?;
    let stored_client_id: String = row.get("client_id");
    let scope: String = row.get("scope");
    let created_at: DateTime<Utc> = row.get("created_at");
    let expires_at: DateTime<Utc> = row.get("expires_at");
    let replaced_by: Option<Vec<u8>> = row.get("replaced_by");
    let replaced_at: Option<DateTime<Utc>> = row.get("replaced_at");
    let revoked_at: Option<DateTime<Utc>> = row.get("revoked_at");
    let db_now: DateTime<Utc> = row.get("db_now");

    if stored_client_id != client_id {
        let _ = tx.rollback().await;
        return Ok(RotateOutcome::InvalidGrant);
    }

    // Explicitly revoked token presented -> revoke entire family defensively.
    if revoked_at.is_some() {
        revoke_family_in_tx(&mut tx, family_id).await?;
        tx.commit().await.map_err(AppError::from_sqlx)?;
        tracing::warn!(
            family_id = %family_id,
            user_id = %user_id,
            "revoked refresh token presented; ensured family revocation"
        );
        return Ok(RotateOutcome::InvalidGrant);
    }

    // Already-rotated token presented -> apply 15s rotation grace window.
    if replaced_by.is_some() {
        let within_grace = replaced_at
            .map(|at| {
                db_now.signed_duration_since(at) <= Duration::seconds(REFRESH_ROTATION_GRACE_SECS)
            })
            .unwrap_or(false);

        if within_grace {
            let _ = tx.rollback().await;
            tracing::info!(
                family_id = %family_id,
                user_id = %user_id,
                "duplicate refresh within 15s grace window; rejecting without revoking family"
            );
            return Ok(RotateOutcome::InvalidGrant);
        }

        revoke_family_in_tx(&mut tx, family_id).await?;
        tx.commit().await.map_err(AppError::from_sqlx)?;
        tracing::warn!(
            family_id = %family_id,
            user_id = %user_id,
            "refresh token reuse detected past grace window; revoked token family"
        );
        return Ok(RotateOutcome::InvalidGrant);
    }

    if expires_at <= db_now {
        let _ = tx.rollback().await;
        return Ok(RotateOutcome::InvalidGrant);
    }

    // Verify user is still enabled in mcp.users_ro and (oidc_issuer, oidc_subject) is still linked
    // in mcp.user_identities, and check tokens_valid_after atomically in the same transaction.
    let user_row = sqlx::query(
        "SELECT u.username, NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after
         FROM mcp.user_identities ui
         JOIN mcp.users_ro u ON u.user_id = ui.user_id
         WHERE u.user_id = $1
           AND ui.issuer = $2
           AND ui.subject = $3
           AND u.enabled = TRUE",
    )
    .bind(user_id.as_uuid())
    .bind(&oidc_issuer)
    .bind(&oidc_subject)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(user_row) = user_row else {
        revoke_family_in_tx(&mut tx, family_id).await?;
        tx.commit().await.map_err(AppError::from_sqlx)?;
        tracing::warn!(
            family_id = %family_id,
            user_id = %user_id,
            "refresh denied because user is disabled or identity unlinked; revoked family"
        );
        return Ok(RotateOutcome::InvalidGrant);
    };

    let raw_username: String = user_row.get("username");
    let username = Username::parse(&raw_username).map_err(|err| {
        tracing::error!(username = %raw_username, "invalid username in mcp.users_ro");
        AppError::Internal(err.into())
    })?;

    let tokens_valid_after: Option<DateTime<Utc>> = user_row.get("tokens_valid_after");
    if let Some(cutoff) = tokens_valid_after
        && created_at <= cutoff
    {
        revoke_family_in_tx(&mut tx, family_id).await?;
        tx.commit().await.map_err(AppError::from_sqlx)?;
        tracing::warn!(
            family_id = %family_id,
            user_id = %user_id,
            "refresh denied because token predates tokens_valid_after; revoked family"
        );
        return Ok(RotateOutcome::InvalidGrant);
    }

    // Mint rotated refresh token and atomically replace old row.
    let new_refresh_token = generate_random_token();
    let new_hash = hash_token(&new_refresh_token);
    let new_expires_at = db_now + Duration::seconds(config.auth.refresh_token_ttl_secs as i64);

    sqlx::query(
        "UPDATE mcp.refresh_tokens
         SET replaced_by = $2, replaced_at = now(), last_used_at = now()
         WHERE token_hash = $1",
    )
    .bind(token_hash.as_slice())
    .bind(new_hash.as_slice())
    .execute(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    sqlx::query(
        "INSERT INTO mcp.refresh_tokens
           (token_hash, family_id, oidc_issuer, oidc_subject, user_id, client_id, scope, expires_at, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, GREATEST(now(), $9))",
    )
    .bind(new_hash.as_slice())
    .bind(family_id)
    .bind(&oidc_issuer)
    .bind(&oidc_subject)
    .bind(user_id.as_uuid())
    .bind(client_id)
    .bind(&scope)
    .bind(new_expires_at)
    .bind(created_at)
    .execute(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    tx.commit().await.map_err(AppError::from_sqlx)?;

    // Opportunistic cleanup of rows expired more than 7 days ago (non-fatal).
    if let Err(err) = prune_expired_tokens(pool).await {
        tracing::warn!(error = %err, "opportunistic pruning of expired refresh tokens failed");
    }

    Ok(RotateOutcome::Rotated {
        oidc_issuer,
        oidc_subject,
        user_id,
        username,
        scope,
        new_refresh_token,
        tokens_valid_after,
    })
}

async fn revoke_family_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    family_id: Uuid,
) -> Result<u64, AppError> {
    let res = sqlx::query(
        "UPDATE mcp.refresh_tokens
         SET revoked_at = now()
         WHERE family_id = $1 AND revoked_at IS NULL",
    )
    .bind(family_id)
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(res.rows_affected())
}

/// Revoke a refresh token (and its entire token family) by raw token value (RFC 7009).
/// Unknown tokens return `Ok(0)` without opening a write transaction so `/oauth/revoke` stays cheap.
pub async fn revoke_token_by_value(
    pool: &PgPool,
    token: &str,
    client_id: Option<&str>,
) -> Result<u64, AppError> {
    let token_hash = hash_token(token);

    let row = sqlx::query(
        "SELECT family_id, client_id
         FROM mcp.refresh_tokens
         WHERE token_hash = $1",
    )
    .bind(token_hash.as_slice())
    .fetch_optional(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(row) = row else {
        return Ok(0);
    };

    let family_id: Uuid = row.get("family_id");
    let stored_client_id: String = row.get("client_id");
    if let Some(expected_client) = client_id
        && stored_client_id != expected_client
    {
        return Ok(0);
    }

    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    lock_refresh_family_in_tx(&mut tx, family_id).await?;
    let revoked = revoke_family_in_tx(&mut tx, family_id).await?;
    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(revoked)
}

/// Revoke all active refresh tokens for a user UUID (`lifecontext-mcp revoke --user`).
pub async fn revoke_user_tokens(pool: &PgPool, user_id: UserId) -> Result<u64, AppError> {
    let (_, tokens) = revoke_all_user_session_families(pool, user_id, "", None).await?;
    Ok(tokens)
}

/// Aggregated view of one active OAuth 2.1 refresh-token session family for a user.
#[derive(Debug, Clone)]
pub struct UserMcpSession {
    pub family_id: Uuid,
    pub client_id: String,
    pub client_name: Option<String>,
    pub scope: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}

/// List active (non-revoked, non-expired) OAuth 2.1 refresh-token families for `user_id`.
pub async fn list_user_active_sessions(
    pool: &PgPool,
    user_id: UserId,
) -> Result<Vec<UserMcpSession>, AppError> {
    let rows = sqlx::query(
        "SELECT
           r.family_id,
           MIN(r.client_id) AS client_id,
           NULLIF(btrim(MAX(COALESCE(c.client_name, ''))), '') AS client_name,
           MAX(r.scope) AS scope,
           MIN(r.created_at) AS created_at,
           MAX(r.last_used_at) AS last_used_at,
           MAX(r.expires_at) AS expires_at
         FROM mcp.refresh_tokens r
         LEFT JOIN mcp.oauth_clients c ON c.client_id = r.client_id
         WHERE r.user_id = $1
           AND r.revoked_at IS NULL
           AND r.expires_at > now()
         GROUP BY r.family_id
         ORDER BY COALESCE(MAX(r.last_used_at), MIN(r.created_at)) DESC
         LIMIT 50",
    )
    .bind(user_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(rows
        .into_iter()
        .map(|row| UserMcpSession {
            family_id: row.get("family_id"),
            client_id: row.get("client_id"),
            client_name: row.get("client_name"),
            scope: row.get("scope"),
            created_at: row.get("created_at"),
            last_used_at: row.get("last_used_at"),
            expires_at: row.get("expires_at"),
        })
        .collect())
}

/// Revoke one refresh-token family owned by `user_id`. Returns the number of token rows revoked
/// (`0` if the family does not exist, is already revoked, or belongs to a different user).
/// When `audit_meta` is supplied, appends `mcp_session.revoked` inside the same transaction.
pub async fn revoke_user_session_family(
    pool: &PgPool,
    user_id: UserId,
    owner_username: &str,
    family_id: Uuid,
    audit_meta: Option<lifecontext_core::audit::SourceAuditMeta<'_>>,
) -> Result<u64, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    lock_refresh_family_in_tx(&mut tx, family_id).await?;
    let res = sqlx::query(
        "UPDATE mcp.refresh_tokens
         SET revoked_at = now()
         WHERE user_id = $1 AND family_id = $2 AND revoked_at IS NULL",
    )
    .bind(user_id.as_uuid())
    .bind(family_id)
    .execute(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;
    let revoked_tokens = res.rows_affected();
    if revoked_tokens > 0
        && let Some(meta) = audit_meta
    {
        lifecontext_core::audit::insert_audit_event_in_tx(
            &mut tx,
            &lifecontext_core::audit::AuditEvent {
                owner_user_id: Some(user_id),
                owner_role: owner_username,
                source_id: None,
                action: lifecontext_core::audit::SourceAuditAction::McpSessionRevoked,
                actor: meta.actor,
                auth_key_id: meta.auth_key_id,
                session_jti: meta.session_jti,
                enc_key_id: None,
                details: serde_json::json!({
                    "family_id": family_id.to_string(),
                    "revoked_tokens": revoked_tokens,
                }),
            },
        )
        .await?;
    }
    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(revoked_tokens)
}

/// Revoke all active refresh-token families for `user_id`, returning `(revoked_families, revoked_tokens)`.
/// When `audit_meta` is supplied, records `mcp_session.revoked_all` atomically in the same transaction.
pub async fn revoke_all_user_session_families(
    pool: &PgPool,
    user_id: UserId,
    owner_username: &str,
    audit_meta: Option<lifecontext_core::audit::SourceAuditMeta<'_>>,
) -> Result<(u64, u64), AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    let family_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT family_id
         FROM mcp.refresh_tokens
         WHERE user_id = $1 AND revoked_at IS NULL
         ORDER BY family_id",
    )
    .bind(user_id.as_uuid())
    .fetch_all(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    for fid in &family_ids {
        lock_refresh_family_in_tx(&mut tx, *fid).await?;
    }

    let row = sqlx::query(
        "WITH updated AS (
           UPDATE mcp.refresh_tokens
           SET revoked_at = now()
           WHERE user_id = $1 AND revoked_at IS NULL
           RETURNING family_id
         )
         SELECT COUNT(DISTINCT family_id)::bigint AS families,
                COUNT(*)::bigint AS tokens
         FROM updated",
    )
    .bind(user_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let families = row.get::<i64, _>("families").max(0) as u64;
    let tokens = row.get::<i64, _>("tokens").max(0) as u64;

    if let Some(meta) = audit_meta {
        lifecontext_core::audit::insert_audit_event_in_tx(
            &mut tx,
            &lifecontext_core::audit::AuditEvent {
                owner_user_id: Some(user_id),
                owner_role: owner_username,
                source_id: None,
                action: lifecontext_core::audit::SourceAuditAction::McpSessionRevokedAll,
                actor: meta.actor,
                auth_key_id: meta.auth_key_id,
                session_jti: meta.session_jti,
                enc_key_id: None,
                details: serde_json::json!({
                    "revoked_sessions": families,
                    "revoked_tokens": tokens,
                }),
            },
        )
        .await?;
    }

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok((families, tokens))
}

/// Revoke all active refresh tokens across all users (`lifecontext-mcp revoke --all`).
pub async fn revoke_all_tokens(pool: &PgPool) -> Result<u64, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    let family_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT family_id
         FROM mcp.refresh_tokens
         WHERE revoked_at IS NULL
         ORDER BY family_id",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    for fid in &family_ids {
        lock_refresh_family_in_tx(&mut tx, *fid).await?;
    }

    let res = sqlx::query(
        "UPDATE mcp.refresh_tokens
         SET revoked_at = now()
         WHERE revoked_at IS NULL",
    )
    .execute(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;
    tx.commit().await.map_err(AppError::from_sqlx)?;

    Ok(res.rows_affected())
}

/// Prune refresh token rows that expired more than 7 days ago.
pub async fn prune_expired_tokens(pool: &PgPool) -> Result<u64, AppError> {
    let res = sqlx::query(
        "DELETE FROM mcp.refresh_tokens
         WHERE expires_at < now() - interval '7 days'",
    )
    .execute(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(res.rows_affected())
}

/// Hard cap on dynamically registered OAuth clients in `mcp.oauth_clients`.
pub const MAX_DCR_CLIENTS: i64 = 100;

/// A dynamically registered public PKCE OAuth 2.1 client persisted in `mcp.oauth_clients`.
#[derive(Debug, Clone)]
pub struct DynamicOAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub actor: String,
    pub created_at: DateTime<Utc>,
}

/// Result of attempting to insert a new RFC 7591 client into `mcp.oauth_clients`.
#[derive(Debug, Clone)]
pub enum RegisterClientOutcome {
    Created(DynamicOAuthClient),
    CapacityExceeded,
}

/// Generate a random RFC 7591 client ID: `dcr_` + 24 URL-safe base64url chars (144 bits of entropy).
pub fn generate_dcr_client_id() -> String {
    let mut bytes = [0u8; 18];
    rand::rng().fill_bytes(&mut bytes);
    format!("dcr_{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// Prune never-authorized DCR clients (>15m without a completed user grant) and stale authorized
/// DCR clients (>90d unused), reuse an existing client with identical `(client_name, redirect_uris)`
/// WITHOUT promoting `last_used_at`, or evict the oldest never-authorized row before rejecting
/// when `>= MAX_DCR_CLIENTS` authorized clients exist.
pub async fn register_dynamic_client(
    pool: &PgPool,
    client_id: &str,
    client_name: &str,
    redirect_uris: &[String],
    actor: &str,
) -> Result<RegisterClientOutcome, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;

    // Serialize concurrent deduplication/capacity checks/inserts cleanly with a transaction-scoped advisory lock.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('mcp.oauth_clients.dcr'))")
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    // Aggressively prune never-authorized spam registrations (>15m) and stale authorized rows (>90d).
    sqlx::query(
        "DELETE FROM mcp.oauth_clients
         WHERE (last_used_at IS NULL AND created_at < now() - interval '15 minutes')
            OR (last_used_at IS NOT NULL AND last_used_at < now() - interval '90 days')",
    )
    .execute(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    // Deduplicate retries from the same client metadata without bumping `last_used_at`
    // (`last_used_at` is reserved strictly for real Rauthy-authenticated grants).
    if let Some(existing) = sqlx::query(
        "SELECT client_id, client_name, redirect_uris, actor, created_at
         FROM mcp.oauth_clients
         WHERE client_name = $1 AND redirect_uris = $2
         ORDER BY COALESCE(last_used_at, created_at) DESC, created_at ASC
         LIMIT 1",
    )
    .bind(client_name)
    .bind(redirect_uris)
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?
    {
        tx.commit().await.map_err(AppError::from_sqlx)?;
        return Ok(RegisterClientOutcome::Created(DynamicOAuthClient {
            client_id: existing.get("client_id"),
            client_name: existing.get("client_name"),
            redirect_uris: existing.get("redirect_uris"),
            actor: existing.get("actor"),
            created_at: existing.get("created_at"),
        }));
    }

    let current_count: i64 = sqlx::query_scalar("SELECT COUNT(*)::bigint FROM mcp.oauth_clients")
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    if current_count >= MAX_DCR_CLIENTS {
        // Evict the oldest never-authorized registration before refusing new clients,
        // protecting authorized clients while neutralizing 90-day capacity-exhaustion floods.
        let evicted = sqlx::query(
            "DELETE FROM mcp.oauth_clients
             WHERE client_id = (
                 SELECT client_id
                 FROM mcp.oauth_clients
                 WHERE last_used_at IS NULL
                 ORDER BY created_at ASC
                 LIMIT 1
             )",
        )
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;
        if evicted.rows_affected() == 0 {
            let _ = tx.rollback().await;
            return Ok(RegisterClientOutcome::CapacityExceeded);
        }
    }

    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO mcp.oauth_clients (client_id, client_name, redirect_uris, actor)
         VALUES ($1, $2, $3, $4)
         RETURNING created_at",
    )
    .bind(client_id)
    .bind(client_name)
    .bind(redirect_uris)
    .bind(actor)
    .fetch_one(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    tx.commit().await.map_err(AppError::from_sqlx)?;

    Ok(RegisterClientOutcome::Created(DynamicOAuthClient {
        client_id: client_id.to_string(),
        client_name: client_name.to_string(),
        redirect_uris: redirect_uris.to_vec(),
        actor: actor.to_string(),
        created_at,
    }))
}

/// Look up a dynamically registered OAuth client in `mcp.oauth_clients`.
pub async fn find_dynamic_client(
    pool: &PgPool,
    client_id: &str,
) -> Result<Option<DynamicOAuthClient>, AppError> {
    let row = sqlx::query(
        "SELECT client_id, client_name, redirect_uris, actor, created_at
         FROM mcp.oauth_clients
         WHERE client_id = $1",
    )
    .bind(client_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(row.map(|r| DynamicOAuthClient {
        client_id: r.get("client_id"),
        client_name: r.get("client_name"),
        redirect_uris: r.get("redirect_uris"),
        actor: r.get("actor"),
        created_at: r.get("created_at"),
    }))
}

/// Update `last_used_at = now()` on a dynamically registered client (best-effort).
pub async fn touch_dynamic_client_last_used(
    pool: &PgPool,
    client_id: &str,
) -> Result<(), AppError> {
    sqlx::query("UPDATE mcp.oauth_clients SET last_used_at = now() WHERE client_id = $1")
        .bind(client_id)
        .execute(pool)
        .await
        .map_err(AppError::from_sqlx)?;
    Ok(())
}
