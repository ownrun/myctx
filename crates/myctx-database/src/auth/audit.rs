//! The log of sign-ins and changes of accounts.

use jiff::Timestamp;
use myctx_types::{SessionUuid, UserId};
use nutype::nutype;
use sqlx::{PgExecutor, Row};

use crate::db::DbPools;
use crate::tx::SystemTx;
use crate::{Caller, Database, RowEntityUuid, RowTimestamp, RowValidated, ServiceError, from_sqlx};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditActionError {
    #[error("audit action must not be empty")]
    Empty,
    #[error("audit action exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("audit action must match ^[a-z][a-z_.]*$")]
    InvalidCharacters,
}

/// What a log records, such as `session.login`. The logs keep names that the server no longer writes.
#[nutype(
    validate(with = AuditAction::validate, error = AuditActionError),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Display,
        AsRef,
        Deref,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct AuditAction(String);

impl AuditAction {
    const MAX_CHARS: usize = 64;

    fn validate(s: &str) -> Result<(), AuditActionError> {
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err(AuditActionError::Empty);
        };
        if !first.is_ascii_lowercase()
            || !chars.all(|c| c.is_ascii_lowercase() || matches!(c, '_' | '.'))
        {
            return Err(AuditActionError::InvalidCharacters);
        }
        let actual = s.chars().count();
        if actual > Self::MAX_CHARS {
            return Err(AuditActionError::TooLong {
                max: Self::MAX_CHARS,
                actual,
            });
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

/// Always-on authentication & account lifecycle audit actions (`mcp.auth_audit_log`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthAuditAction {
    SessionLogin,
    SessionLogout,
    SessionRevoked,
    SessionRevokedAll,
    BackchannelLogout,
    IdentityLinked,
    IdentityUnlinked,
    InviteRedeemed,
    UserProvisioned,
}

impl AuthAuditAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionLogin => "session.login",
            Self::SessionLogout => "session.logout",
            Self::SessionRevoked => "session.revoked",
            Self::SessionRevokedAll => "session.revoked_all",
            Self::BackchannelLogout => "session.backchannel_logout",
            Self::IdentityLinked => "identity.linked",
            Self::IdentityUnlinked => "identity.unlinked",
            Self::InviteRedeemed => "invite.redeemed",
            Self::UserProvisioned => "user.provisioned",
        }
    }
}

/// Persisted row from always-on `mcp.auth_audit_log`.
#[derive(Debug, Clone)]
pub struct AuthAuditEvent {
    pub id: i64,
    pub occurred_at: Timestamp,
    pub action: AuditAction,
    pub actor: String,
    pub provider_id: Option<String>,
    pub session_id: Option<SessionUuid>,
    pub details: serde_json::Value,
}

/// Structured auth lifecycle event appended to always-on `mcp.auth_audit_log` (independent of
/// `[connectors].enabled`; never contains raw cookies, tokens, passwords, or secrets).
#[derive(Debug, Clone)]
pub struct NewAuthAuditEvent<'a> {
    pub user_id: Option<UserId>,
    pub action: AuthAuditAction,
    pub actor: &'a str,
    pub provider_id: Option<&'a str>,
    pub session_id: Option<SessionUuid>,
    /// The table only takes a JSON object.
    pub details: serde_json::Value,
}

impl NewAuthAuditEvent<'_> {
    /// Ends the transaction of the change that this entry describes. Without the entry, the change does not happen.
    pub(super) async fn commit_with(&self, mut tx: SystemTx) -> Result<(), ServiceError> {
        self.insert(&mut *tx).await.map_err(from_sqlx)?;
        tx.commit().await?;
        self.trace();
        Ok(())
    }

    pub(crate) fn trace(&self) {
        tracing::info!(
            audit = true,
            action = self.action.as_str(),
            actor = self.actor,
            user_id = ?self.user_id,
            provider_id = ?self.provider_id,
            session_id = ?self.session_id,
            details = %self.details,
            "auth audit event"
        );
    }

    async fn insert(&self, executor: impl PgExecutor<'_>) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO mcp.auth_audit_log (user_id, action, actor, provider_id, session_id, details)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(self.user_id.map(UserId::into_uuid))
        .bind(self.action.as_str())
        .bind(self.actor)
        .bind(self.provider_id)
        .bind(self.session_id.map(SessionUuid::into_uuid))
        .bind(&self.details)
        .execute(executor)
        .await?;
        Ok(())
    }
}

/// For a change that has an entry in `context.audit_log` already, in its own transaction. So this one may fail, with a
/// warning.
pub async fn insert_auth_audit_event(pools: &DbPools, event: &NewAuthAuditEvent<'_>) {
    event.trace();
    if let Err(err) = event.insert(pools.system()).await {
        tracing::warn!(
            action = event.action.as_str(),
            user_id = ?event.user_id,
            error = %err,
            "failed writing mcp.auth_audit_log row"
        );
    }
}

/// The latest entries about the caller, newest first. Only for the person, because it
/// reads them with the rights of the server.
pub async fn list_my_auth_audit_events(
    Database { pools, .. }: &Database,
    caller: &Caller,
    limit: i64,
) -> Result<Vec<AuthAuditEvent>, ServiceError> {
    let system = pools.system_for_person(caller)?;
    let rows = sqlx::query(
        "SELECT id, occurred_at,
                CASE WHEN c.event_id IS NULL THEN action ELSE 'secret.invalidate' END AS action,
                CASE WHEN c.event_id IS NULL THEN actor ELSE 'system' END AS actor,
                provider_id, session_id, details
         FROM mcp.auth_audit_log e LEFT JOIN mcp.approval_audit_corrections c ON c.event_id = e.id
         WHERE user_id = $1
         ORDER BY occurred_at DESC, id DESC
         LIMIT $2",
    )
    .bind(caller.user_id().as_uuid())
    .bind(limit)
    .fetch_all(system)
    .await
    .map_err(from_sqlx)?;

    rows.into_iter()
        .map(|row| {
            Ok(AuthAuditEvent {
                id: row.get("id"),
                occurred_at: row.timestamp("occurred_at"),
                action: row.validated("action")?,
                actor: row.get("actor"),
                provider_id: row.get("provider_id"),
                session_id: row.opt_entity_uuid("session_id")?,
                details: row.get("details"),
            })
        })
        .collect()
}
