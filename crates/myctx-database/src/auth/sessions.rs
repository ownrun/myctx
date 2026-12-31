//! Sessions of the console in a browser.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ServiceError};
use myctx_secret::{KeyLengthError, SecretKey, SecretText};
use myctx_types::{OidcSubject, SessionUuid, StoredOidcIssuer, TokenHash, UserId};
use nutype::nutype;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::db::DbPools;
use crate::{Database, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};

/// Makes a [`CsrfToken`]. The database keeps the one of each session.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub struct CsrfSecret(SecretKey<32>);

impl CsrfSecret {
    pub fn generate() -> Self {
        Self::new(SecretKey::generate())
    }

    pub fn token(&self) -> CsrfToken {
        CsrfToken::new(URL_SAFE_NO_PAD.encode(self.as_ref().expose()).into())
    }
}

/// Shows that a request comes from our own page and not from another site.
#[nutype(constructor(visibility = private), derive(Debug, Clone, AsRef, PartialEq))]
pub struct CsrfToken(SecretText);

impl CsrfToken {
    /// What a request sends in a header, a form or a cookie. `None` if it is empty.
    pub fn from_request(value: &str) -> Option<Self> {
        let value = value.trim();
        (!value.is_empty()).then(|| Self::new(value.into()))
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

/// Durable sliding Web Console BFF session stored in `mcp.web_sessions`.
#[derive(Debug)]
pub struct WebSessionRecord {
    pub id: SessionUuid,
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
    pub revoked_at: Option<Timestamp>,
    pub user_agent: String,
    pub created_at: Timestamp,
}

/// What a person sees of an active session of theirs. It has no secret.
#[derive(Debug, Clone)]
pub struct ActiveWebSession {
    pub id: SessionUuid,
    pub identity_issuer: StoredOidcIssuer,
    pub last_seen_at: Timestamp,
    pub idle_expires_at: Timestamp,
    pub absolute_expires_at: Timestamp,
    pub user_agent: String,
    pub created_at: Timestamp,
}

pub async fn create_web_session(
    pools: &DbPools,
    session: &NewWebSession,
) -> Result<WebSessionRecord, ServiceError> {
    let row = sqlx::query(
        "INSERT INTO mcp.web_sessions (
           id, token_hash, user_id, identity_issuer, identity_subject, upstream_sid,
           csrf_secret, authenticated_at, eligibility_checked_at, last_seen_at,
           idle_expires_at, absolute_expires_at, user_agent
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         RETURNING
           id, user_id, identity_issuer, identity_subject, upstream_sid, csrf_secret,
           authenticated_at, eligibility_checked_at, last_seen_at, idle_expires_at,
           absolute_expires_at, revoked_at, user_agent, created_at",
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
    .fetch_one(pools.system())
    .await
    .map_err(from_sqlx)?;

    parse_web_session_row(row)
}

pub async fn lookup_web_session_by_hash(
    pools: &DbPools,
    token_hash: &TokenHash,
) -> Result<Option<WebSessionRecord>, ServiceError> {
    let row = sqlx::query(
        "SELECT
           id, user_id, identity_issuer, identity_subject, upstream_sid, csrf_secret,
           authenticated_at, eligibility_checked_at, last_seen_at, idle_expires_at,
           absolute_expires_at, revoked_at, user_agent, created_at
         FROM mcp.web_sessions
         WHERE token_hash = $1",
    )
    .bind(token_hash.to_bytes())
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?;

    row.map(parse_web_session_row).transpose()
}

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

/// The active sessions of the caller, the last used first. It reads them with the rights of the server.
pub async fn list_user_web_sessions(
    Database { pools }: &Database,
    caller: &Caller,
) -> Result<Vec<ActiveWebSession>, ServiceError> {
    let rows = sqlx::query(
        "SELECT
           id, identity_issuer, last_seen_at, idle_expires_at, absolute_expires_at,
           user_agent, created_at
         FROM mcp.web_sessions
         WHERE user_id = $1
           AND revoked_at IS NULL
           AND idle_expires_at > now()
           AND absolute_expires_at > now()
         ORDER BY last_seen_at DESC, created_at DESC",
    )
    .bind(caller.user_id().as_uuid())
    .fetch_all(pools.system())
    .await
    .map_err(from_sqlx)?;

    rows.into_iter()
        .map(|row| {
            Ok(ActiveWebSession {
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

/// `false` if the caller has no such session that is still active. It uses the rights of the server.
pub async fn revoke_web_session(
    pools: &DbPools,
    caller: &Caller,
    session_id: SessionUuid,
) -> Result<bool, ServiceError> {
    let res = sqlx::query(
        "UPDATE mcp.web_sessions
         SET revoked_at = now()
         WHERE id = $1
           AND user_id = $2
           AND revoked_at IS NULL",
    )
    .bind(session_id.as_uuid())
    .bind(caller.user_id().as_uuid())
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub async fn revoke_web_session_by_id(
    pools: &DbPools,
    session_id: SessionUuid,
) -> Result<bool, ServiceError> {
    let res = sqlx::query(
        "UPDATE mcp.web_sessions
         SET revoked_at = now()
         WHERE id = $1
           AND revoked_at IS NULL",
    )
    .bind(session_id.as_uuid())
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(res.rows_affected() > 0)
}

/// Ends all sessions of the caller and refuses their older tokens. Returns the time of the cutoff.
pub async fn revoke_my_sessions(
    pools: &DbPools,
    caller: &Caller,
) -> Result<Timestamp, ServiceError> {
    pools
        .with_write_tx(caller, |tx| {
            Box::pin(async move {
                let ts: jiff_sqlx::Timestamp =
                    sqlx::query_scalar("SELECT context.revoke_my_sessions()")
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(from_sqlx)?;
                Ok(ts.to_jiff())
            })
        })
        .await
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

fn parse_web_session_row(row: PgRow) -> Result<WebSessionRecord, ServiceError> {
    Ok(WebSessionRecord {
        id: row.entity_uuid("id")?,
        user_id: row.entity_uuid("user_id")?,
        identity_issuer: row.validated("identity_issuer")?,
        identity_subject: row.validated("identity_subject")?,
        upstream_sid: row.get("upstream_sid"),
        csrf_secret: row
            .try_get::<Vec<u8>, _>("csrf_secret")
            .map_err(from_sqlx)?
            .try_into()
            .map(CsrfSecret::new)
            .map_err(|err: KeyLengthError| ServiceError::Internal(err.into()))?,
        authenticated_at: row.timestamp("authenticated_at"),
        eligibility_checked_at: row.timestamp("eligibility_checked_at"),
        last_seen_at: row.timestamp("last_seen_at"),
        idle_expires_at: row.timestamp("idle_expires_at"),
        absolute_expires_at: row.timestamp("absolute_expires_at"),
        revoked_at: row.opt_timestamp("revoked_at"),
        user_agent: row.get("user_agent"),
        created_at: row.timestamp("created_at"),
    })
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use uuid::Uuid;

    use super::*;

    #[test]
    fn no_text_shows_a_secret() -> Result<()> {
        let now = Timestamp::now();
        let user_id = UserId::from_non_nil(Uuid::now_v7())?;
        let issuer = StoredOidcIssuer::try_new("https://auth.example.com")?;
        let subject = OidcSubject::try_new("alice")?;
        let new_session = NewWebSession {
            id: SessionUuid::now_v7(),
            token_hash: TokenHash::of("token"),
            user_id,
            identity_issuer: issuer.clone(),
            identity_subject: subject.clone(),
            upstream_sid: None,
            csrf_secret: CsrfSecret::generate(),
            authenticated_at: now,
            eligibility_checked_at: now,
            last_seen_at: now,
            idle_expires_at: now,
            absolute_expires_at: now,
            user_agent: String::new(),
        };
        let session = WebSessionRecord {
            id: new_session.id,
            user_id,
            identity_issuer: issuer,
            identity_subject: subject,
            upstream_sid: None,
            csrf_secret: CsrfSecret::generate(),
            authenticated_at: now,
            eligibility_checked_at: now,
            last_seen_at: now,
            idle_expires_at: now,
            absolute_expires_at: now,
            revoked_at: None,
            user_agent: String::new(),
            created_at: now,
        };
        [format!("{new_session:?}"), format!("{session:?}")]
            .iter()
            .for_each(|text| assert!(text.contains("CsrfSecret([REDACTED])"), "{text}"));
        Ok(())
    }

    #[test]
    fn an_empty_text_is_no_token_against_forged_requests() -> Result<()> {
        assert!(CsrfToken::from_request("").is_none());
        assert!(CsrfToken::from_request("  ").is_none());
        let token = CsrfSecret::generate().token();
        let sent = format!(" {} ", token.as_ref().expose());
        assert_eq!(
            CsrfToken::from_request(&sent).context("our own token")?,
            token
        );
        Ok(())
    }
}
