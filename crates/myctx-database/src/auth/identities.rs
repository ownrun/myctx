//! Who somebody is at a provider, and which account that opens.

use jiff::Timestamp;
use myctx_caller::{Caller, ServiceError};
use myctx_types::{OidcEmail, OidcSubject, StoredOidcIssuer, UserId};
use sqlx::Row;

use crate::auth::require_person;
use crate::auth::users::EnabledUser;
use crate::db::DbPools;
use crate::{BrokenRule, Database, RowTimestamp, RowValidated, from_sqlx};

/// Validated external OIDC identity joined with `mcp.users_ro`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnabledIdentity {
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    tokens_valid_after: Option<Timestamp>,
    pub user: EnabledUser,
}

impl EnabledIdentity {
    /// Effective token cutoff considering both user-wide and identity-specific revocations.
    pub fn effective_tokens_valid_after(&self) -> Option<Timestamp> {
        // `None` is less than any time.
        self.user.tokens_valid_after.max(self.tokens_valid_after)
    }
}

/// Outcome of looking up an external OIDC `(issuer, subject)` identity without filtering out disabled users.
/// Distinguishes unknown identities from disabled accounts so auth flows fail closed and
/// never auto-provision a second account for a disabled user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityStatus {
    NotFound,
    Enabled(Box<EnabledIdentity>),
    Disabled,
}

/// Parameters for `provision_oidc_user` (`mcp.provision_oidc_user`).
#[derive(Debug, Clone)]
pub struct ProvisionOidcUserParams<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
    pub preferred_username: &'a str,
    pub display_name: &'a str,
    pub verified_email: Option<&'a OidcEmail>,
}

/// Result of `provision_oidc_user`: the active `EnabledIdentity` and whether the user was newly created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedUser {
    pub identity: EnabledIdentity,
    pub created: bool,
}

/// Linked OIDC identity metadata stored in `mcp.user_identities`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedIdentity {
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub email: String,
    pub email_verified: bool,
    pub created_at: Timestamp,
    pub last_login_at: Option<Timestamp>,
}

/// Look up an external OIDC `(issuer, subject)` distinguishing `NotFound`, `Enabled(EnabledIdentity)`,
/// and `Disabled` so auth flows never auto-provision a second account for a disabled user.
pub async fn find_identity(
    pools: &DbPools,
    issuer: &str,
    subject: &str,
) -> Result<IdentityStatus, ServiceError> {
    let row = sqlx::query(
        "SELECT
           ui.issuer,
           ui.subject,
           NULLIF(ui.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS identity_tokens_valid_after,
           u.user_id,
           u.username,
           u.display_name,
           u.enabled,
           NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after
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
        return Ok(IdentityStatus::NotFound);
    };
    let enabled: bool = row.get("enabled");
    if !enabled {
        return Ok(IdentityStatus::Disabled);
    }
    Ok(IdentityStatus::Enabled(Box::new(EnabledIdentity {
        issuer: row.validated("issuer")?,
        subject: row.validated("subject")?,
        tokens_valid_after: row.opt_timestamp("identity_tokens_valid_after"),
        user: EnabledUser::from_row(&row)?,
    })))
}

/// Look up an enabled user identity matching exact `(user_id, issuer, subject)`.
pub async fn find_enabled_identity(
    pools: &DbPools,
    user_id: UserId,
    issuer: &str,
    subject: &str,
) -> Result<Option<EnabledIdentity>, ServiceError> {
    Ok(match find_identity(pools, issuer, subject).await? {
        IdentityStatus::Enabled(identity) if identity.user.user_id == user_id => Some(*identity),
        _ => None,
    })
}

/// All identities of the caller, the oldest first. Only for the person, because it reads them with the
/// rights of the server.
pub async fn list_my_identities(
    Database { pools }: &Database,
    caller: &Caller,
) -> Result<Vec<LinkedIdentity>, ServiceError> {
    require_person(caller)?;
    let rows = sqlx::query(
        "SELECT issuer, subject, email, email_verified, created_at, last_login_at
         FROM mcp.user_identities
         WHERE user_id = $1
         ORDER BY created_at ASC, issuer ASC, subject ASC",
    )
    .bind(caller.user_id().as_uuid())
    .fetch_all(pools.system())
    .await
    .map_err(from_sqlx)?;

    rows.into_iter()
        .map(|row| {
            Ok(LinkedIdentity {
                issuer: row.validated("issuer")?,
                subject: row.validated("subject")?,
                email: row.get::<Option<_>, _>("email").unwrap_or_default(),
                email_verified: row.get("email_verified"),
                created_at: row.timestamp("created_at"),
                last_login_at: row.opt_timestamp("last_login_at"),
            })
        })
        .collect()
}

/// Makes an account for this identity if there is none, and then reads it in a second step. The first step is atomic:
/// `mcp.provision_oidc_user` makes only one account for an identity and refuses a verified email that another account
/// has. Fails with `ErrorCode::UserDisabled` if the account is disabled.
pub async fn provision_oidc_user(
    pools: &DbPools,
    params: &ProvisionOidcUserParams<'_>,
) -> Result<ProvisionedUser, ServiceError> {
    let created: bool =
        sqlx::query_scalar("SELECT created FROM mcp.provision_oidc_user($1, $2, $3, $4, $5, $6)")
            .bind(params.issuer)
            .bind(params.subject)
            .bind(params.preferred_username)
            .bind(params.display_name)
            .bind(params.verified_email.map(OidcEmail::as_str))
            .bind(params.verified_email.is_some())
            .fetch_one(pools.system())
            .await
            .map_err(from_sqlx)?;

    match find_identity(pools, params.issuer, params.subject).await? {
        IdentityStatus::Enabled(identity) => Ok(ProvisionedUser {
            identity: *identity,
            created,
        }),
        IdentityStatus::Disabled => Err(BrokenRule::UserDisabled.answer()),
        IdentityStatus::NotFound => Err(ServiceError::Internal(anyhow::anyhow!(
            "the identity was removed before its account could be read"
        ))),
    }
}

/// Atomically link an additional OIDC identity to an enabled user via `mcp.link_oidc_identity(...)`.
pub async fn link_oidc_identity(
    pools: &DbPools,
    user_id: UserId,
    issuer: &str,
    subject: &str,
    verified_email: Option<&OidcEmail>,
) -> Result<(), ServiceError> {
    sqlx::query("SELECT mcp.link_oidc_identity($1, $2, $3, $4, $5)")
        .bind(user_id.as_uuid())
        .bind(issuer)
        .bind(subject)
        .bind(verified_email.map(OidcEmail::as_str))
        .bind(verified_email.is_some())
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Atomically unlink an OIDC identity of the caller (refusing to remove the last remaining identity)
/// via `mcp.unlink_oidc_identity(...)`. Only for the person, because it uses the rights of the server.
pub async fn unlink_my_oidc_identity(
    pools: &DbPools,
    caller: &Caller,
    issuer: &str,
    subject: &str,
) -> Result<(), ServiceError> {
    require_person(caller)?;
    sqlx::query("SELECT mcp.unlink_oidc_identity($1, $2, $3)")
        .bind(caller.user_id().as_uuid())
        .bind(issuer)
        .bind(subject)
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Refresh `last_login_at` for an existing external identity via `mcp.touch_identity_login(TEXT, TEXT)`.
pub async fn touch_identity_login(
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
