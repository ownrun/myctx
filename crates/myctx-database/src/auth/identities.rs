//! Who somebody is at a provider, and which account that opens.

use jiff::Timestamp;
use myctx_caller::{BrokenRule, Caller, ServiceError};
use myctx_types::{CircleName, DisplayName, OidcSubject, StoredOidcIssuer, UserId};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::auth::users::EnabledUser;
use crate::db::DbPools;
use crate::{Database, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};

/// Validated external OIDC identity joined with `mcp.users_ro`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnabledIdentity {
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub email: String,
    pub email_verified: bool,
    pub tokens_valid_after: Option<Timestamp>,
    pub user: EnabledUser,
}

impl EnabledIdentity {
    /// Effective token cutoff considering both user-wide and identity-specific revocations.
    pub fn effective_tokens_valid_after(&self) -> Option<Timestamp> {
        match (self.user.tokens_valid_after, self.tokens_valid_after) {
            (Some(u), Some(i)) => Some(u.max(i)),
            (Some(u), None) => Some(u),
            (None, Some(i)) => Some(i),
            (None, None) => None,
        }
    }

    fn from_row(row: PgRow) -> Result<Self, ServiceError> {
        let issuer = row.validated("issuer")?;
        let subject = row.validated("subject")?;
        let email = row.get::<Option<String>, _>("email").unwrap_or_default();
        let email_verified: bool = row.get("email_verified");
        let tokens_valid_after: Option<Timestamp> =
            row.opt_timestamp("identity_tokens_valid_after");
        let user = EnabledUser::from_row(&row)?;
        Ok(Self {
            issuer,
            subject,
            email,
            email_verified,
            tokens_valid_after,
            user,
        })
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
    pub email: &'a str,
    pub email_verified: bool,
    pub starter_circles: &'a [CircleName],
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
           ui.email,
           ui.email_verified,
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
    Ok(IdentityStatus::Enabled(Box::new(
        EnabledIdentity::from_row(row)?,
    )))
}

/// Look up an enabled user identity matching exact `(user_id, issuer, subject)`.
pub async fn find_enabled_identity(
    pools: &DbPools,
    user_id: UserId,
    issuer: &str,
    subject: &str,
) -> Result<Option<EnabledIdentity>, ServiceError> {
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
           NULLIF(u.tokens_valid_after, '-infinity'::TIMESTAMPTZ) AS tokens_valid_after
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

    row.map(EnabledIdentity::from_row).transpose()
}

/// All identities of the caller, the oldest first. It reads them with the rights of the server.
pub async fn list_my_identities(
    Database { pools }: &Database,
    caller: &Caller,
) -> Result<Vec<LinkedIdentity>, ServiceError> {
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

/// Atomically look up or auto-provision a flat peer OIDC user via `mcp.provision_oidc_user(...)`.
/// Enforces verified-email duplicate protection atomically inside PostgreSQL advisory locks,
/// joins existing active `starter_circles` as `write`, and fails closed with
/// `ErrorCode::UserDisabled` if `(issuer, subject)` belongs to a disabled user.
pub async fn provision_oidc_user(
    pools: &DbPools,
    params: &ProvisionOidcUserParams<'_>,
) -> Result<ProvisionedUser, ServiceError> {
    let starter_circles: Vec<&str> = params
        .starter_circles
        .iter()
        .map(CircleName::as_str)
        .collect();

    let row = sqlx::query(
        "SELECT user_id, username, display_name, created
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
    let user_id = row.entity_uuid("user_id")?;
    let username = row.validated("username")?;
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
        match find_identity(pools, issuer.as_str(), subject.as_str()).await? {
            IdentityStatus::Enabled(identity) => {
                return Ok(ProvisionedUser {
                    identity: *identity,
                    created: false,
                });
            }
            IdentityStatus::Disabled => {
                return Err(BrokenRule::UserDisabled.answer());
            }
            IdentityStatus::NotFound => {}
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

    let user = EnabledUser {
        user_id,
        username,
        display_name,
        tokens_valid_after: None,
    };
    Ok(ProvisionedUser {
        identity: EnabledIdentity {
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

/// Atomically link an additional OIDC identity to an enabled user via `mcp.link_oidc_identity(...)`.
pub async fn link_oidc_identity(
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

/// Atomically unlink an OIDC identity of the caller (refusing to remove the last remaining identity)
/// via `mcp.unlink_oidc_identity(...)`. It uses the rights of the server.
pub async fn unlink_my_oidc_identity(
    pools: &DbPools,
    caller: &Caller,
    issuer: &str,
    subject: &str,
) -> Result<(), ServiceError> {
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
