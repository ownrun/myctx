use anyhow::{Context, Result};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_access::agents::observe_agent;
use myctx_caller::{Caller, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::{RowTimestamp, from_sqlx};
use myctx_types::{EffectiveScopes, SessionUuid, TokenHash, UserId};
use sqlx::Row as _;
use uuid::Uuid;

use super::session::{AuthPruneCounts, WebSessionUser};
use crate::SignIns;
use crate::audit::{AuthAuditAction, NewAuthAuditEvent, insert_auth_audit_event};
use crate::db::{
    self, AuthTransactionRecord, IdentityLookupStatus, NewAuthTransaction, NewWebSession,
    ProvisionOidcUserParams, ProvisionedUser, RedeemedInvite, UserIdentity, WebSessionRecord,
};

pub struct InviteSummary {
    pub username: String,
    pub display_name: String,
    pub allowed_issuer: Option<String>,
    pub expires_at: Timestamp,
}

pub struct LogoutRequest<'a> {
    pub issuer: &'a str,
    pub jti: &'a str,
    /// By the clock of the provider.
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub sid: Option<&'a str>,
    pub subject: Option<&'a str>,
}

pub struct LogoutResult {
    pub user_id: Option<UserId>,
    pub revoked_sessions: u64,
}

/// What sign-in reads and writes in PostgreSQL.
pub struct AuthRepo {
    pools: DbPools,
}

impl AuthRepo {
    pub fn new(pools: DbPools) -> Self {
        Self { pools }
    }

    pub async fn observe_agent(
        &self,
        uid: UserId,
        scopes: EffectiveScopes,
        client: myctx_types::AgentClientIdentity,
        expiry: Timestamp,
    ) -> Result<EffectiveScopes> {
        #[expect(clippy::disallowed_methods, reason = "sign-in of an assistant")]
        let caller = Caller::new(uid, scopes, "mcp");
        observe_agent(&self.pools, &caller, client, expiry).await
    }

    pub async fn approval_binding_key(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let bytes = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT key_bytes FROM mcp.approval_binding_key WHERE singleton",
        )
        .fetch_one(self.pools.system())
        .await?;
        Ok(zeroize::Zeroizing::new(bytes))
    }

    pub async fn record_auth_audit(
        &self,
        user_id: Option<UserId>,
        action: AuthAuditAction,
        actor: &str,
        provider_id: Option<&str>,
        session_id: Option<SessionUuid>,
        details: serde_json::Value,
    ) {
        let event = NewAuthAuditEvent {
            user_id,
            action,
            actor,
            provider_id,
            session_id,
            details,
        };
        insert_auth_audit_event(&self.pools, &event).await;
    }

    pub async fn lookup_identity_status(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<IdentityLookupStatus> {
        db::lookup_identity_status(&self.pools, issuer, subject)
            .await
            .context("failed querying mcp.user_identities")
    }

    pub async fn lookup_user_identity(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserIdentity>> {
        db::lookup_user_identity(&self.pools, user_id, issuer, subject)
            .await
            .context("failed querying mcp.user_identities by user_id")
    }

    pub async fn provision_oidc_user(
        &self,
        params: &ProvisionOidcUserParams<'_>,
    ) -> std::result::Result<ProvisionedUser, ServiceError> {
        db::provision_oidc_user(&self.pools, params).await
    }

    pub async fn touch_identity_login(&self, issuer: &str, subject: &str) {
        if let Err(err) = db::touch_identity_login(&self.pools, issuer, subject).await {
            tracing::warn!(error = %err, "failed updating mcp.user_identities.last_login_at");
        }
    }

    pub async fn create_auth_tx(&self, tx: &NewAuthTransaction) -> Result<AuthTransactionRecord> {
        db::create_auth_transaction(&self.pools, tx)
            .await
            .context("failed creating mcp.auth_transactions row")
    }

    pub async fn consume_auth_tx(
        &self,
        tx_hash: &TokenHash,
        state_hash: &TokenHash,
    ) -> Result<Option<AuthTransactionRecord>> {
        db::consume_auth_transaction(&self.pools, tx_hash, state_hash)
            .await
            .context("failed consuming mcp.auth_transactions row")
    }

    pub async fn insert_web_session(&self, session: &NewWebSession) -> Result<WebSessionRecord> {
        db::create_web_session(&self.pools, session)
            .await
            .context("failed creating mcp.web_sessions row")
    }

    pub async fn lookup_web_session(
        &self,
        token_hash: &TokenHash,
    ) -> Result<Option<WebSessionRecord>> {
        db::lookup_web_session_by_hash(&self.pools, token_hash)
            .await
            .context("failed looking up mcp.web_sessions row")
    }

    pub async fn touch_web_session_row(
        &self,
        session_id: SessionUuid,
        last_seen_at: Timestamp,
        idle_expires_at: Timestamp,
    ) {
        if let Err(err) =
            db::touch_web_session(&self.pools, session_id, last_seen_at, idle_expires_at).await
        {
            tracing::warn!(
                error = %err,
                session_id = %session_id,
                "failed sliding mcp.web_sessions expiry"
            );
        }
    }

    pub async fn revoke_web_session_by_id(&self, session_id: SessionUuid) -> Result<bool> {
        db::revoke_web_session_by_id(&self.pools, session_id)
            .await
            .context("failed revoking web session")
    }

    pub async fn revoke_web_session_owned(
        &self,
        session_id: SessionUuid,
        user_id: UserId,
    ) -> Result<bool> {
        db::revoke_web_session(&self.pools, session_id, user_id)
            .await
            .context("failed revoking owned web session")
    }

    /// None means the notification was already applied.
    pub async fn apply_logout(&self, request: &LogoutRequest<'_>) -> Result<Option<LogoutResult>> {
        // A failed revocation must leave the notification available for retry.
        let mut tx = self.pools.begin_system_tx().await?;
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

    pub async fn redeem_invite_row(
        &self,
        token_hash: &TokenHash,
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<RedeemedInvite, ServiceError> {
        db::redeem_invite(
            &self.pools,
            token_hash,
            issuer,
            subject,
            email,
            email_verified,
        )
        .await
    }

    pub async fn link_identity_row(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<(), ServiceError> {
        db::link_oidc_identity(&self.pools, user_id, issuer, subject, email, email_verified).await
    }

    pub async fn unlink_identity_row(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> std::result::Result<(), ServiceError> {
        db::unlink_oidc_identity(&self.pools, user_id, issuer, subject).await
    }

    pub async fn revoke_all_user_sessions(
        &self,
        session: &WebSessionUser,
    ) -> Result<(u64, Timestamp)> {
        #[expect(clippy::disallowed_methods, reason = "the console, not a worker")]
        let caller = session
            .caller()
            .with_actor("console-ui")
            .with_credential_id(Some(session.session_id.to_string()))
            .with_reason("user requested logout-all");

        let active_before =
            db::list_user_web_sessions(&SignIns::new(self.pools.clone()), session.user_id)
                .await
                .map(|v| v.len() as u64)
                .unwrap_or(0);

        let cutoff: Timestamp = self
            .pools
            .with_write_tx(&caller, |tx| {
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
            .context("failed executing context.revoke_my_sessions()")?;

        Ok((active_before, cutoff))
    }

    pub async fn lookup_pending_invite_summary(
        &self,
        token_hash: &TokenHash,
    ) -> Result<Option<InviteSummary>> {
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
        .fetch_optional(self.pools.system())
        .await
        .context("failed querying mcp.user_invites")?;

        Ok(row.map(|r| InviteSummary {
            username: r.get("username"),
            display_name: r.get("display_name"),
            allowed_issuer: r.get("allowed_issuer"),
            expires_at: r.timestamp("expires_at"),
        }))
    }

    pub async fn prune_expired_auth_rows(&self) -> Result<AuthPruneCounts> {
        let mut counts = AuthPruneCounts::default();
        let mut errors: Vec<String> = Vec::new();

        match db::prune_expired_web_sessions(&self.pools).await {
            Ok(n) => counts.web_sessions = n,
            Err(e) => {
                tracing::warn!(error = %e, "failed to prune expired mcp.web_sessions");
                errors.push(format!("mcp.web_sessions: {e}"));
            }
        }
        match db::prune_expired_auth_transactions(&self.pools).await {
            Ok(n) => counts.auth_transactions = n,
            Err(e) => {
                tracing::warn!(error = %e, "failed to prune expired mcp.auth_transactions");
                errors.push(format!("mcp.auth_transactions: {e}"));
            }
        }
        match db::prune_expired_logout_token_jtis(&self.pools).await {
            Ok(n) => counts.logout_token_jtis = n,
            Err(e) => {
                tracing::warn!(error = %e, "failed to prune expired mcp.logout_token_jtis");
                errors.push(format!("mcp.logout_token_jtis: {e}"));
            }
        }

        if errors.is_empty() {
            Ok(counts)
        } else {
            anyhow::bail!(
                "expired auth row pruning encountered {} error(s): {}",
                errors.len(),
                errors.join("; ")
            )
        }
    }
}
