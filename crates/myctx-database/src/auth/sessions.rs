//! Sessions of the console in a browser.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ServiceError};
use myctx_secret::{KeyLengthError, SecretKey};
use myctx_types::{AUTH_ACTOR_UI, OidcSubject, SessionUuid, StoredOidcIssuer, TokenHash, UserId};
use nutype::nutype;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::auth::audit::{AuthAuditAction, NewAuthAuditEvent};
use crate::db::DbPools;
use crate::{Database, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};

/// Whether a row of `mcp.web_sessions` is a session that has not ended.
macro_rules! is_active {
    () => {
        "revoked_at IS NULL AND idle_expires_at > now() AND absolute_expires_at > now()"
    };
}

/// Shows that a request comes from our own page. The database keeps the one of each session.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub struct CsrfSecret(SecretKey<32>);

impl CsrfSecret {
    pub fn generate() -> Self {
        Self::new(SecretKey::generate())
    }
}

/// Parameters for creating a durable Web Console session in `mcp.web_sessions`.
#[derive(Debug)]
pub struct NewWebSession {
    pub id: SessionUuid,
    pub token_hash: TokenHash,
    pub user_id: UserId,
    pub identity_issuer: StoredOidcIssuer,
    pub identity_subject: OidcSubject,
    pub upstream_sid: Option<String>,
    pub csrf_secret: CsrfSecret,
    pub authenticated_at: Timestamp,
    pub eligibility_checked_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub idle_expires_at: Timestamp,
    pub absolute_expires_at: Timestamp,
    pub user_agent: String,
}

/// A session that has not ended, with the secret that the page has to know.
#[derive(Debug)]
pub struct ActiveWebSession {
    pub id: SessionUuid,
    pub user_id: UserId,
    pub identity_issuer: StoredOidcIssuer,
    pub identity_subject: OidcSubject,
    pub csrf_secret: CsrfSecret,
    pub authenticated_at: Timestamp,
    pub eligibility_checked_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub created_at: Timestamp,
}

impl ActiveWebSession {
    fn from_row(row: PgRow) -> Result<Self, ServiceError> {
        Ok(Self {
            id: row.entity_uuid("id")?,
            user_id: row.entity_uuid("user_id")?,
            identity_issuer: row.validated("identity_issuer")?,
            identity_subject: row.validated("identity_subject")?,
            csrf_secret: row
                .try_get::<Vec<u8>, _>("csrf_secret")
                .map_err(from_sqlx)?
                .try_into()
                .map(CsrfSecret::new)
                .map_err(|err: KeyLengthError| ServiceError::Internal(err.into()))?,
            authenticated_at: row.timestamp("authenticated_at"),
            eligibility_checked_at: row.timestamp("eligibility_checked_at"),
            last_seen_at: row.timestamp("last_seen_at"),
            created_at: row.timestamp("created_at"),
        })
    }
}

/// What a person sees of an active session of theirs. It has no secret.
#[derive(Debug, Clone)]
pub struct WebSessionSummary {
    pub id: SessionUuid,
    pub identity_issuer: StoredOidcIssuer,
    pub last_seen_at: Timestamp,
    pub idle_expires_at: Timestamp,
    pub absolute_expires_at: Timestamp,
    pub user_agent: String,
    pub created_at: Timestamp,
}

/// `event` is the entry in the log. The session starts only if it can be saved.
pub async fn create_web_session(
    pools: &DbPools,
    session: &NewWebSession,
    event: &NewAuthAuditEvent<'_>,
) -> Result<(), ServiceError> {
    let mut tx = pools.begin_system_tx().await?;
    sqlx::query(
        "INSERT INTO mcp.web_sessions (
           id, token_hash, user_id, identity_issuer, identity_subject, upstream_sid,
           csrf_secret, authenticated_at, eligibility_checked_at, last_seen_at,
           idle_expires_at, absolute_expires_at, user_agent
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(session.id.as_uuid())
    .bind(session.token_hash.to_bytes())
    .bind(session.user_id.as_uuid())
    .bind(session.identity_issuer.as_str())
    .bind(session.identity_subject.as_str())
    .bind(session.upstream_sid.as_deref())
    .bind(session.csrf_secret.as_ref().expose().as_slice())
    .bind(session.authenticated_at.to_sqlx())
    .bind(session.eligibility_checked_at.to_sqlx())
    .bind(session.last_seen_at.to_sqlx())
    .bind(session.idle_expires_at.to_sqlx())
    .bind(session.absolute_expires_at.to_sqlx())
    .bind(&session.user_agent)
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    event.commit_with(tx).await
}

/// `None` also if the session has ended.
pub async fn find_active_web_session(
    pools: &DbPools,
    token_hash: &TokenHash,
) -> Result<Option<ActiveWebSession>, ServiceError> {
    sqlx::query(concat!(
        "SELECT
           id, user_id, identity_issuer, identity_subject, csrf_secret,
           authenticated_at, eligibility_checked_at, last_seen_at, created_at
         FROM mcp.web_sessions
         WHERE token_hash = $1 AND ",
        is_active!()
    ))
    .bind(token_hash.to_bytes())
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?
    .map(ActiveWebSession::from_row)
    .transpose()
}

/// The session was just used, so it stays open for longer, but never past `absolute_expires_at`.
pub async fn touch_web_session(
    pools: &DbPools,
    session_id: SessionUuid,
    last_seen_at: Timestamp,
    idle_expires_at: Timestamp,
) -> Result<(), ServiceError> {
    sqlx::query(
        "UPDATE mcp.web_sessions
         SET last_seen_at = $2,
             idle_expires_at = LEAST($3, absolute_expires_at)
         WHERE id = $1
           AND revoked_at IS NULL",
    )
    .bind(session_id.as_uuid())
    .bind(last_seen_at.to_sqlx())
    .bind(idle_expires_at.to_sqlx())
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(())
}

/// The active sessions of the caller, the last used first. Only for the person, because it reads them
/// with the rights of the server.
pub async fn list_my_web_sessions(
    Database { pools, .. }: &Database,
    caller: &Caller,
) -> Result<Vec<WebSessionSummary>, ServiceError> {
    let system = pools.system_for_person(caller)?;
    let rows = sqlx::query(concat!(
        "SELECT
           id, identity_issuer, last_seen_at, idle_expires_at, absolute_expires_at,
           user_agent, created_at
         FROM mcp.web_sessions
         WHERE user_id = $1 AND ",
        is_active!(),
        " ORDER BY last_seen_at DESC, created_at DESC"
    ))
    .bind(caller.user_id().as_uuid())
    .fetch_all(system)
    .await
    .map_err(from_sqlx)?;

    rows.into_iter()
        .map(|row| {
            Ok(WebSessionSummary {
                id: row.entity_uuid("id")?,
                identity_issuer: row.validated("identity_issuer")?,
                last_seen_at: row.timestamp("last_seen_at"),
                idle_expires_at: row.timestamp("idle_expires_at"),
                absolute_expires_at: row.timestamp("absolute_expires_at"),
                user_agent: row.get("user_agent"),
                created_at: row.timestamp("created_at"),
            })
        })
        .collect()
}

/// `false` if the caller has no such session, or it was already revoked. Only for the person,
/// because it uses the rights of the server.
///
/// `event` is the entry in the log. The session ends only if it can be saved, and without a session there is none.
pub async fn revoke_my_web_session(
    pools: &DbPools,
    caller: &Caller,
    session_id: SessionUuid,
    event: &NewAuthAuditEvent<'_>,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_system_tx_for_person(caller).await?;
    let res = sqlx::query(
        "UPDATE mcp.web_sessions
         SET revoked_at = now()
         WHERE id = $1
           AND user_id = $2
           AND revoked_at IS NULL",
    )
    .bind(session_id.as_uuid())
    .bind(caller.user_id().as_uuid())
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    if res.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    event.commit_with(tx).await?;
    Ok(true)
}

/// Ends all sessions of the caller and refuses their older tokens. `session_id` is the one that asks for it, and
/// `provider_id` is where it began. PostgreSQL writes the entry in the log.
pub async fn revoke_my_sessions(
    pools: &DbPools,
    caller: &Caller,
    session_id: SessionUuid,
    provider_id: Option<&str>,
) -> Result<(), ServiceError> {
    let provider = provider_id.map(ToOwned::to_owned);
    let cutoff = pools
        .with_write_tx(caller, |tx| {
            Box::pin(async move {
                let ts: jiff_sqlx::Timestamp =
                    sqlx::query_scalar("SELECT context.revoke_my_sessions($1, $2)")
                        .bind(session_id.as_uuid())
                        .bind(provider)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(from_sqlx)?;
                Ok(ts.to_jiff())
            })
        })
        .await?;
    let event = NewAuthAuditEvent {
        user_id: Some(caller.user_id()),
        action: AuthAuditAction::SessionRevokedAll,
        actor: AUTH_ACTOR_UI,
        provider_id,
        session_id: Some(session_id),
        details: serde_json::json!({ "tokens_valid_after": cutoff }),
    };
    event.trace();
    Ok(())
}

pub async fn prune_expired_web_sessions(pools: &DbPools) -> Result<u64, ServiceError> {
    let res = sqlx::query(
        "DELETE FROM mcp.web_sessions
         WHERE absolute_expires_at <= now()
            OR (revoked_at IS NOT NULL AND revoked_at <= now() - interval '7 days')",
    )
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(res.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_text_shows_a_secret() {
        assert_eq!(
            format!("{:?}", CsrfSecret::generate()),
            "CsrfSecret([REDACTED])"
        );
    }
}
