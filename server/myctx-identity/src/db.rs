use std::fmt;

use anyhow::Context as _;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::db::{DbPools, DbUser, parse_db_user_row};
use myctx_db::{RowEntityUuid, RowTimestamp, from_sqlx};
use myctx_types::{
    AuthTransactionPurpose, AuthTxUuid, CircleName, DbRole, DisplayName, OidcProviderId,
    OidcSubject, SessionUuid, StoredOidcIssuer, TokenHash, UserId,
};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::SignIns;

/// Validated external OIDC identity joined with `mcp.users_ro`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdentity {
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub email: String,
    pub email_verified: bool,
    pub tokens_valid_after: Option<Timestamp>,
    pub user: DbUser,
}

impl UserIdentity {
    /// Effective token cutoff considering both user-wide and identity-specific revocations.
    pub fn effective_tokens_valid_after(&self) -> Option<Timestamp> {
        match (self.user.tokens_valid_after, self.tokens_valid_after) {
            (Some(u), Some(i)) => Some(u.max(i)),
            (Some(u), None) => Some(u),
            (None, Some(i)) => Some(i),
            (None, None) => None,
        }
    }
}

/// Outcome of looking up an external OIDC `(issuer, subject)` identity without filtering out disabled users.
/// Distinguishes unknown identities from disabled accounts so auth flows fail closed and
/// never auto-provision a second account for a disabled user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityLookupStatus {
    NotFound,
    Enabled(Box<UserIdentity>),
    Disabled,
}

/// Parameters for `provision_oidc_user` (`mcp.provision_oidc_user`).
#[derive(Debug, Clone)]
pub struct ProvisionOidcUserParams<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
    pub preferred_username: &'a str,
    pub display_name: &'a str,
    pub email: &'a str,
    pub email_verified: bool,
    pub starter_circles: &'a [CircleName],
}

/// Result of `provision_oidc_user`: the active `UserIdentity` and whether the user was newly created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedUser {
    pub identity: UserIdentity,
    pub created: bool,
}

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

/// Parameters for creating a durable Web Console session in `mcp.web_sessions`.
#[derive(Clone)]
pub struct NewWebSession {
    pub id: SessionUuid,
    pub token_hash: TokenHash,
    pub user_id: UserId,
    pub identity_issuer: StoredOidcIssuer,
    pub identity_subject: OidcSubject,
    pub upstream_sid: Option<String>,
    pub csrf_secret: [u8; 32],
    pub authenticated_at: Timestamp,
    pub eligibility_checked_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub idle_expires_at: Timestamp,
    pub absolute_expires_at: Timestamp,
    pub user_agent: String,
}

/// Leaves out the token against forged requests.
impl fmt::Debug for NewWebSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewWebSession")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for NewWebSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Durable sliding Web Console BFF session stored in `mcp.web_sessions`.
#[derive(Clone)]
pub struct WebSessionRecord {
    pub id: SessionUuid,
    pub user_id: UserId,
    pub identity_issuer: StoredOidcIssuer,
    pub identity_subject: OidcSubject,
    pub upstream_sid: Option<String>,
    pub csrf_secret: [u8; 32],
    pub authenticated_at: Timestamp,
    pub eligibility_checked_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub idle_expires_at: Timestamp,
    pub absolute_expires_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
    pub user_agent: String,
    pub created_at: Timestamp,
}

/// Leaves out the token against forged requests.
impl fmt::Debug for WebSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSessionRecord")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for WebSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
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

/// Durable OIDC PKCE / invite / link / reauth transaction stored in `mcp.auth_transactions`.
#[derive(Clone)]
pub struct AuthTransactionRecord {
    pub id: AuthTxUuid,
    pub purpose: AuthTransactionPurpose,
    pub provider_id: OidcProviderId,
    pub nonce: String,
    pub pkce_verifier: String,
    pub return_to: String,
    pub invite_token_hash: Option<TokenHash>,
    pub link_user_id: Option<UserId>,
    pub require_fresh_auth: bool,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub consumed_at: Option<Timestamp>,
}

/// Leaves out the nonce and the PKCE verifier.
impl fmt::Debug for AuthTransactionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthTransactionRecord")
            .field("id", &self.id)
            .field("purpose", &self.purpose)
            .field("provider_id", &self.provider_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for AuthTransactionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Parameters for creating a new durable row in `mcp.auth_transactions`.
#[derive(Clone)]
pub struct NewAuthTransaction {
    pub id: AuthTxUuid,
    pub tx_hash: TokenHash,
    pub purpose: AuthTransactionPurpose,
    pub provider_id: OidcProviderId,
    pub state_hash: TokenHash,
    pub nonce: String,
    pub pkce_verifier: String,
    pub return_to: String,
    pub invite_token_hash: Option<TokenHash>,
    pub link_user_id: Option<UserId>,
    pub require_fresh_auth: bool,
    pub expires_at: Timestamp,
}

/// Leaves out the nonce and the PKCE verifier.
impl fmt::Debug for NewAuthTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewAuthTransaction")
            .field("id", &self.id)
            .field("purpose", &self.purpose)
            .field("provider_id", &self.provider_id)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for NewAuthTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

pub(crate) struct LogoutRequest<'a> {
    pub issuer: &'a str,
    pub jti: &'a str,
    /// By the clock of the provider.
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub sid: Option<&'a str>,
    pub subject: Option<&'a str>,
}

pub(crate) struct LogoutResult {
    pub user_id: Option<UserId>,
    pub revoked_sessions: u64,
}

/// Linked OIDC identity metadata stored in `mcp.user_identities`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIdentityRecord {
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub email: String,
    pub email_verified: bool,
    pub created_at: Timestamp,
    pub last_login_at: Option<Timestamp>,
}

/// Look up an external OIDC `(issuer, subject)` distinguishing `NotFound`, `Enabled(UserIdentity)`,
/// and `Disabled` so auth flows never auto-provision a second account for a disabled user.
pub(crate) async fn lookup_identity_status(
    pools: &DbPools,
    issuer: &str,
    subject: &str,
) -> Result<IdentityLookupStatus, ServiceError> {
    let row = sqlx::query(
        "SELECT
           ui.issuer,
           ui.subject,
           ui.email,
           ui.email_verified,
           NULLIF(ui.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS identity_tokens_valid_after,
           u.user_id,
           u.username,
           u.display_name,
           u.enabled,
           NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
           u.merged_into_user_id
         FROM mcp.user_identities ui
         JOIN mcp.users_ro u ON u.user_id = ui.user_id
         WHERE ui.issuer = $1
           AND ui.subject = $2",
    )
    .bind(issuer)
    .bind(subject)
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?;

    let Some(row) = row else {
        return Ok(IdentityLookupStatus::NotFound);
    };
    let enabled: bool = row.get("enabled");
    if !enabled {
        return Ok(IdentityLookupStatus::Disabled);
    }
    Ok(IdentityLookupStatus::Enabled(Box::new(
        parse_user_identity_row(row)?,
    )))
}

/// Look up an enabled user identity matching exact `(user_id, issuer, subject)`.
pub(crate) async fn lookup_user_identity(
    pools: &DbPools,
    user_id: UserId,
    issuer: &str,
    subject: &str,
) -> Result<Option<UserIdentity>, ServiceError> {
    let row = sqlx::query(
        "SELECT
           ui.issuer,
           ui.subject,
           ui.email,
           ui.email_verified,
           NULLIF(ui.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS identity_tokens_valid_after,
           u.user_id,
           u.username,
           u.display_name,
           u.enabled,
           NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after,
           u.merged_into_user_id
         FROM mcp.user_identities ui
         JOIN mcp.users_ro u ON u.user_id = ui.user_id
         WHERE u.user_id = $1
           AND ui.issuer = $2
           AND ui.subject = $3
           AND u.enabled = TRUE",
    )
    .bind(user_id.as_uuid())
    .bind(issuer)
    .bind(subject)
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?;

    row.map(parse_user_identity_row).transpose()
}

/// List all OIDC identities linked to `user_id` (ordered oldest-first).
pub async fn list_user_identities(
    SignIns { pools }: &SignIns,
    user_id: UserId,
) -> Result<Vec<OidcIdentityRecord>, ServiceError> {
    let rows = sqlx::query(
        "SELECT issuer, subject, email, email_verified, created_at, last_login_at
         FROM mcp.user_identities
         WHERE user_id = $1
         ORDER BY created_at ASC, issuer ASC, subject ASC",
    )
    .bind(user_id.as_uuid())
    .fetch_all(pools.system())
    .await
    .map_err(from_sqlx)?;

    rows.into_iter()
        .map(|row| {
            let raw_issuer: String = row.get("issuer");
            let raw_subject: String = row.get("subject");
            Ok(OidcIdentityRecord {
                issuer: StoredOidcIssuer::try_new(raw_issuer).map_err(|err| {
                    ServiceError::Internal(anyhow::anyhow!(
                        "invalid mcp.user_identities.issuer: {err}"
                    ))
                })?,
                subject: OidcSubject::try_new(raw_subject).map_err(|err| {
                    ServiceError::Internal(anyhow::anyhow!(
                        "invalid mcp.user_identities.subject: {err}"
                    ))
                })?,
                email: row.get::<Option<_>, _>("email").unwrap_or_default(),
                email_verified: row.get("email_verified"),
                created_at: row.timestamp("created_at"),
                last_login_at: row.opt_timestamp("last_login_at"),
            })
        })
        .collect()
}

/// Atomically look up or auto-provision a flat peer OIDC user via `mcp.provision_oidc_user(...)`.
/// Enforces verified-email duplicate protection atomically inside PostgreSQL advisory locks,
/// joins existing active `starter_circles` as `write`, and fails closed with
/// `ErrorCode::UserDisabled` if `(issuer, subject)` belongs to a disabled user.
pub(crate) async fn provision_oidc_user(
    pools: &DbPools,
    params: &ProvisionOidcUserParams<'_>,
) -> Result<ProvisionedUser, ServiceError> {
    let starter_circles: Vec<&str> = params
        .starter_circles
        .iter()
        .map(CircleName::as_str)
        .collect();

    let row = sqlx::query(
        "SELECT user_id, username, display_name, enabled, created
         FROM mcp.provision_oidc_user($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(params.issuer)
    .bind(params.subject)
    .bind(params.preferred_username)
    .bind(params.display_name)
    .bind(params.email)
    .bind(params.email_verified)
    .bind(&starter_circles)
    .fetch_one(pools.system())
    .await
    .map_err(from_sqlx)?;

    let created: bool = row.get("created");
    let raw_user_id: Uuid = row.get("user_id");
    let user_id = UserId::from_non_nil(raw_user_id).map_err(|err| {
        tracing::error!(
            user_id = %raw_user_id,
            "invalid user_id returned by mcp.provision_oidc_user"
        );
        ServiceError::Internal(err.into())
    })?;
    let raw_username: String = row.get("username");
    let username = DbRole::parse(&raw_username).map_err(|err| {
        tracing::error!(
            username = %raw_username,
            "invalid username returned by mcp.provision_oidc_user"
        );
        ServiceError::Internal(err.into())
    })?;
    let issuer = StoredOidcIssuer::try_new(params.issuer).map_err(|err| {
        ServiceError::Internal(anyhow::anyhow!(
            "invalid issuer passed to mcp.provision_oidc_user: {err}"
        ))
    })?;
    let subject = OidcSubject::try_new(params.subject).map_err(|err| {
        ServiceError::Internal(anyhow::anyhow!(
            "invalid subject passed to mcp.provision_oidc_user: {err}"
        ))
    })?;

    if !created {
        match lookup_identity_status(pools, issuer.as_str(), subject.as_str()).await? {
            IdentityLookupStatus::Enabled(identity) => {
                return Ok(ProvisionedUser {
                    identity: *identity,
                    created: false,
                });
            }
            IdentityLookupStatus::Disabled => {
                return Err(ServiceError::tool(
                    ErrorCode::UserDisabled,
                    "User account is disabled.",
                ));
            }
            IdentityLookupStatus::NotFound => {}
        }
    }

    let stored_email = if params.email_verified {
        params.email.trim().to_string()
    } else {
        String::new()
    };
    let email_verified = params.email_verified && !stored_email.is_empty();
    let display_name =
        DisplayName::try_new(row.get::<String, _>("display_name")).map_err(|err| {
            ServiceError::Internal(anyhow::anyhow!(
                "invalid display_name returned by mcp.provision_oidc_user: {err}"
            ))
        })?;

    let user = DbUser {
        user_id,
        username,
        display_name,
        enabled: row.get("enabled"),
        tokens_valid_after: None,
        merged_into_user_id: None,
    };
    Ok(ProvisionedUser {
        identity: UserIdentity {
            issuer,
            subject,
            email: stored_email,
            email_verified,
            tokens_valid_after: None,
            user,
        },
        created,
    })
}

pub(crate) async fn lookup_pending_invite_summary(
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
pub(crate) async fn redeem_invite(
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

    let raw_user_id: Uuid = row.get("user_id");
    let user_id =
        UserId::from_non_nil(raw_user_id).map_err(|err| ServiceError::Internal(err.into()))?;
    let raw_username: String = row.get("username");
    let username =
        DbRole::parse(&raw_username).map_err(|err| ServiceError::Internal(err.into()))?;
    let display_name =
        DisplayName::try_new(row.get::<String, _>("display_name")).map_err(|err| {
            ServiceError::Internal(anyhow::anyhow!(
                "invalid display_name returned by mcp.redeem_invite: {err}"
            ))
        })?;
    Ok(RedeemedInvite {
        user_id,
        username,
        display_name,
    })
}

/// Atomically link an additional OIDC identity to an enabled user via `mcp.link_oidc_identity(...)`.
pub(crate) async fn link_oidc_identity(
    pools: &DbPools,
    user_id: UserId,
    issuer: &str,
    subject: &str,
    email: &str,
    email_verified: bool,
) -> Result<(), ServiceError> {
    sqlx::query("SELECT mcp.link_oidc_identity($1, $2, $3, $4, $5)")
        .bind(user_id.as_uuid())
        .bind(issuer)
        .bind(subject)
        .bind(email)
        .bind(email_verified)
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Atomically unlink an OIDC identity (refusing to remove the last remaining identity)
/// via `mcp.unlink_oidc_identity(...)`.
pub(crate) async fn unlink_oidc_identity(
    pools: &DbPools,
    user_id: UserId,
    issuer: &str,
    subject: &str,
) -> Result<(), ServiceError> {
    sqlx::query("SELECT mcp.unlink_oidc_identity($1, $2, $3)")
        .bind(user_id.as_uuid())
        .bind(issuer)
        .bind(subject)
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Refresh `last_login_at` for an existing external identity via `mcp.touch_identity_login(TEXT, TEXT)`.
pub(crate) async fn touch_identity_login(
    pools: &DbPools,
    issuer: &str,
    subject: &str,
) -> Result<(), ServiceError> {
    sqlx::query("SELECT mcp.touch_identity_login($1, $2)")
        .bind(issuer)
        .bind(subject)
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

// ========================================================================
// Durable Console Sessions (`mcp.web_sessions`)
// ========================================================================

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
    .bind(session.csrf_secret.as_slice())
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

pub(crate) async fn lookup_web_session_by_hash(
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

pub(crate) async fn touch_web_session(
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

pub async fn list_user_web_sessions(
    SignIns { pools }: &SignIns,
    user_id: UserId,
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
    .bind(user_id.as_uuid())
    .fetch_all(pools.system())
    .await
    .map_err(from_sqlx)?;

    rows.into_iter()
        .map(|row| {
            Ok(ActiveWebSession {
                id: row.entity_uuid("id")?,
                identity_issuer: session_issuer(&row)?,
                last_seen_at: row.timestamp("last_seen_at"),
                idle_expires_at: row.timestamp("idle_expires_at"),
                absolute_expires_at: row.timestamp("absolute_expires_at"),
                user_agent: row.get("user_agent"),
                created_at: row.timestamp("created_at"),
            })
        })
        .collect()
}

pub(crate) async fn revoke_web_session(
    pools: &DbPools,
    session_id: SessionUuid,
    user_id: UserId,
) -> Result<bool, ServiceError> {
    let res = sqlx::query(
        "UPDATE mcp.web_sessions
         SET revoked_at = now()
         WHERE id = $1
           AND user_id = $2
           AND revoked_at IS NULL",
    )
    .bind(session_id.as_uuid())
    .bind(user_id.as_uuid())
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(res.rows_affected() > 0)
}

pub(crate) async fn revoke_web_session_by_id(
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
pub(crate) async fn revoke_my_sessions(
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

pub(crate) async fn prune_expired_web_sessions(pools: &DbPools) -> Result<u64, ServiceError> {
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

// ========================================================================
// Durable OIDC Browser Transactions (`mcp.auth_transactions`)
// ========================================================================

pub(crate) async fn create_auth_transaction(
    pools: &DbPools,
    tx: &NewAuthTransaction,
) -> Result<AuthTransactionRecord, ServiceError> {
    let row = sqlx::query(
        "INSERT INTO mcp.auth_transactions (
           id, tx_hash, purpose, provider_id, state_hash, nonce, pkce_verifier,
           return_to, invite_token_hash, link_user_id, require_fresh_auth, expires_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING
           id, purpose, provider_id, nonce, pkce_verifier, return_to,
           invite_token_hash, link_user_id, require_fresh_auth, created_at,
           expires_at, consumed_at",
    )
    .bind(tx.id.as_uuid())
    .bind(tx.tx_hash.to_bytes())
    .bind(tx.purpose.as_str())
    .bind(tx.provider_id.as_str())
    .bind(tx.state_hash.to_bytes())
    .bind(&tx.nonce)
    .bind(&tx.pkce_verifier)
    .bind(&tx.return_to)
    .bind(tx.invite_token_hash.map(TokenHash::to_bytes))
    .bind(tx.link_user_id.map(UserId::into_uuid))
    .bind(tx.require_fresh_auth)
    .bind(tx.expires_at.to_sqlx())
    .fetch_one(pools.system())
    .await
    .map_err(from_sqlx)?;

    parse_auth_transaction_row(row)
}

/// Atomically consume a single-use unexpired OIDC transaction matching both `tx_hash` (browser
/// cookie) and `state_hash` (callback query parameter).
pub(crate) async fn consume_auth_transaction(
    pools: &DbPools,
    tx_hash: &TokenHash,
    state_hash: &TokenHash,
) -> Result<Option<AuthTransactionRecord>, ServiceError> {
    let row = sqlx::query(
        "UPDATE mcp.auth_transactions
         SET consumed_at = now()
         WHERE tx_hash = $1
           AND state_hash = $2
           AND consumed_at IS NULL
           AND expires_at > now()
         RETURNING
           id, purpose, provider_id, nonce, pkce_verifier, return_to,
           invite_token_hash, link_user_id, require_fresh_auth, created_at,
           expires_at, consumed_at",
    )
    .bind(tx_hash.to_bytes())
    .bind(state_hash.to_bytes())
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?;

    row.map(parse_auth_transaction_row).transpose()
}

pub(crate) async fn prune_expired_auth_transactions(pools: &DbPools) -> Result<u64, ServiceError> {
    let res = sqlx::query(
        "DELETE FROM mcp.auth_transactions
         WHERE expires_at <= now()
            OR (consumed_at IS NOT NULL AND consumed_at <= now() - interval '1 hour')",
    )
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(res.rows_affected())
}

// ========================================================================
// OIDC Back-Channel Logout JTI Replay Cache (`mcp.logout_token_jtis`)
// ========================================================================

/// None means the notification was already applied.
pub(crate) async fn apply_logout(
    pools: &DbPools,
    request: &LogoutRequest<'_>,
) -> anyhow::Result<Option<LogoutResult>> {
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
        return Ok(None);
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
    tx.commit().await?;
    Ok(Some(LogoutResult {
        user_id,
        revoked_sessions,
    }))
}

pub(crate) async fn prune_expired_logout_token_jtis(pools: &DbPools) -> Result<u64, ServiceError> {
    let res = sqlx::query("DELETE FROM mcp.logout_token_jtis WHERE expires_at <= now()")
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(res.rows_affected())
}

pub(crate) async fn approval_binding_key(
    pools: &DbPools,
) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    let bytes = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT key_bytes FROM mcp.approval_binding_key WHERE singleton",
    )
    .fetch_one(pools.system())
    .await?;
    Ok(zeroize::Zeroizing::new(bytes))
}

fn parse_user_identity_row(row: PgRow) -> Result<UserIdentity, ServiceError> {
    let issuer = StoredOidcIssuer::try_new(row.get::<String, _>("issuer")).map_err(|err| {
        ServiceError::Internal(anyhow::anyhow!("invalid mcp.user_identities.issuer: {err}"))
    })?;
    let subject = OidcSubject::try_new(row.get::<String, _>("subject")).map_err(|err| {
        ServiceError::Internal(anyhow::anyhow!(
            "invalid mcp.user_identities.subject: {err}"
        ))
    })?;
    let email = row.get::<Option<String>, _>("email").unwrap_or_default();
    let email_verified: bool = row.get("email_verified");
    let tokens_valid_after: Option<Timestamp> = row.opt_timestamp("identity_tokens_valid_after");
    let user = parse_db_user_row(row)?;
    Ok(UserIdentity {
        issuer,
        subject,
        email,
        email_verified,
        tokens_valid_after,
        user,
    })
}

fn session_issuer(row: &PgRow) -> Result<StoredOidcIssuer, ServiceError> {
    StoredOidcIssuer::try_new(row.get::<String, _>("identity_issuer")).map_err(|err| {
        ServiceError::Internal(anyhow::anyhow!(
            "invalid mcp.web_sessions.identity_issuer: {err}"
        ))
    })
}

fn parse_web_session_row(row: PgRow) -> Result<WebSessionRecord, ServiceError> {
    let raw_uid: Uuid = row.get("user_id");
    let user_id =
        UserId::from_non_nil(raw_uid).map_err(|err| ServiceError::Internal(err.into()))?;
    Ok(WebSessionRecord {
        id: row.entity_uuid("id")?,
        user_id,
        identity_issuer: session_issuer(&row)?,
        identity_subject: OidcSubject::try_new(row.get::<String, _>("identity_subject")).map_err(
            |err| {
                ServiceError::Internal(anyhow::anyhow!(
                    "invalid mcp.web_sessions.identity_subject: {err}"
                ))
            },
        )?,
        upstream_sid: row.get("upstream_sid"),
        csrf_secret: row.try_get("csrf_secret").map_err(from_sqlx)?,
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

fn parse_auth_transaction_row(row: PgRow) -> Result<AuthTransactionRecord, ServiceError> {
    let raw_purpose: String = row.get("purpose");
    let purpose = AuthTransactionPurpose::parse(&raw_purpose).ok_or_else(|| {
        ServiceError::Internal(anyhow::anyhow!(
            "invalid mcp.auth_transactions.purpose: {raw_purpose:?}"
        ))
    })?;
    let raw_link_uid: Option<Uuid> = row.get("link_user_id");
    let link_user_id = raw_link_uid
        .map(|u| UserId::from_non_nil(u).map_err(|err| ServiceError::Internal(err.into())))
        .transpose()?;
    Ok(AuthTransactionRecord {
        id: row.entity_uuid("id")?,
        purpose,
        provider_id: OidcProviderId::try_new(row.get::<String, _>("provider_id")).map_err(
            |err| {
                ServiceError::Internal(anyhow::anyhow!(
                    "invalid mcp.auth_transactions.provider_id: {err}"
                ))
            },
        )?,
        nonce: row.get("nonce"),
        pkce_verifier: row.get("pkce_verifier"),
        return_to: row.get("return_to"),
        invite_token_hash: row
            .try_get::<Option<[u8; 32]>, _>("invite_token_hash")
            .map_err(from_sqlx)?
            .map(TokenHash::from),
        link_user_id,
        require_fresh_auth: row.get("require_fresh_auth"),
        created_at: row.timestamp("created_at"),
        expires_at: row.timestamp("expires_at"),
        consumed_at: row.opt_timestamp("consumed_at"),
    })
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;

    #[test]
    fn no_text_shows_a_secret() -> Result<()> {
        let now = Timestamp::now();
        let user_id = UserId::from_non_nil(Uuid::now_v7())?;
        let issuer = StoredOidcIssuer::try_new("https://auth.example.com")?;
        let subject = OidcSubject::try_new("alice")?;
        let provider_id = OidcProviderId::try_new("example")?;
        let new_session = NewWebSession {
            id: SessionUuid::now_v7(),
            token_hash: TokenHash::of("token"),
            user_id,
            identity_issuer: issuer.clone(),
            identity_subject: subject.clone(),
            upstream_sid: None,
            csrf_secret: [42; 32],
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
            csrf_secret: [42; 32],
            authenticated_at: now,
            eligibility_checked_at: now,
            last_seen_at: now,
            idle_expires_at: now,
            absolute_expires_at: now,
            revoked_at: None,
            user_agent: String::new(),
            created_at: now,
        };
        let new_sign_in = NewAuthTransaction {
            id: AuthTxUuid::now_v7(),
            tx_hash: TokenHash::of("cookie"),
            purpose: AuthTransactionPurpose::Login,
            provider_id: provider_id.clone(),
            state_hash: TokenHash::of("state"),
            nonce: "secret-nonce".to_owned(),
            pkce_verifier: "secret-verifier".to_owned(),
            return_to: "/".to_owned(),
            invite_token_hash: None,
            link_user_id: None,
            require_fresh_auth: false,
            expires_at: now,
        };
        let sign_in = AuthTransactionRecord {
            id: new_sign_in.id,
            purpose: AuthTransactionPurpose::Login,
            provider_id,
            nonce: "secret-nonce".to_owned(),
            pkce_verifier: "secret-verifier".to_owned(),
            return_to: "/".to_owned(),
            invite_token_hash: None,
            link_user_id: None,
            require_fresh_auth: false,
            created_at: now,
            expires_at: now,
            consumed_at: None,
        };
        [
            format!("{new_session:?} {new_session}"),
            format!("{session:?} {session}"),
            format!("{new_sign_in:?} {new_sign_in}"),
            format!("{sign_in:?} {sign_in}"),
        ]
        .iter()
        .for_each(|text| {
            assert!(
                !text.contains("secret") && !text.contains("42, 42"),
                "{text}"
            );
        });
        Ok(())
    }
}
