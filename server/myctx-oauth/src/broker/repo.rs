use anyhow::{Context, Result};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_core::RowTimestamp;
use myctx_core::audit::{NewAuthAuditEvent, insert_auth_audit_event};
#[cfg(any(test, feature = "test-util"))]
use myctx_core::config::DbRole;
use myctx_core::db::{
    DbPools, IdentityLookupStatus, NewWebSession, ProvisionOidcUserParams, ProvisionedUser,
    RedeemedInvite, TxContext, UserIdentity,
};
use myctx_core::error::AppError;
#[cfg(any(test, feature = "test-util"))]
use myctx_core::error::McpErrorCode;
use myctx_core::types::{
    AuthAuditAction, AuthTransactionRecord, NewAuthTransaction, WebSessionRecord,
};
#[cfg(any(test, feature = "test-util"))]
use myctx_core::validated::{DisplayName, OidcSubject, StoredOidcIssuer};
use myctx_core::validated::{EffectiveScopes, SessionUuid, UserId};
use sqlx::Row as _;
#[cfg(any(test, feature = "test-util"))]
use tokio::sync::RwLock;
use uuid::Uuid;

use super::session::{AuthPruneCounts, WebSessionUser};

pub struct InviteSummary {
    pub username: String,
    pub display_name: String,
    pub allowed_issuer: Option<String>,
    pub expires_at: Timestamp,
}

pub struct LogoutRequest<'a> {
    pub issuer: &'a str,
    pub jti: &'a str,
    pub expires_at: Timestamp,
    pub sid: Option<&'a str>,
    pub subject: Option<&'a str>,
}

pub struct LogoutResult {
    pub user_id: Option<UserId>,
    pub revoked_sessions: u64,
}

trait AuthRepoBackend {
    async fn record_auth_audit(
        &self,
        user_id: Option<UserId>,
        action: AuthAuditAction,
        actor: &str,
        provider_id: Option<&str>,
        session_id: Option<SessionUuid>,
        details: serde_json::Value,
    );

    async fn lookup_identity_status(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<IdentityLookupStatus>;

    async fn lookup_user_identity(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserIdentity>>;

    async fn provision_oidc_user(
        &self,
        params: &ProvisionOidcUserParams<'_>,
    ) -> std::result::Result<ProvisionedUser, AppError>;

    async fn touch_identity_login(&self, issuer: &str, subject: &str);

    async fn create_auth_tx(&self, tx: &NewAuthTransaction) -> Result<AuthTransactionRecord>;

    async fn consume_auth_tx(
        &self,
        tx_hash: &[u8; 32],
        state_hash: &[u8; 32],
    ) -> Result<Option<AuthTransactionRecord>>;

    async fn insert_web_session(&self, session: &NewWebSession) -> Result<WebSessionRecord>;

    async fn lookup_web_session(&self, token_hash: &[u8; 32]) -> Result<Option<WebSessionRecord>>;

    async fn touch_web_session_row(
        &self,
        session_id: SessionUuid,
        last_seen_at: Timestamp,
        idle_expires_at: Timestamp,
    );

    async fn revoke_web_session_by_id(&self, session_id: SessionUuid) -> Result<bool>;

    async fn revoke_web_session_owned(
        &self,
        session_id: SessionUuid,
        user_id: UserId,
    ) -> Result<bool>;

    /// None means the notification was already applied.
    async fn apply_logout(&self, request: &LogoutRequest<'_>) -> Result<Option<LogoutResult>>;

    async fn redeem_invite_row(
        &self,
        token_hash: &[u8; 32],
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<RedeemedInvite, AppError>;

    async fn link_identity_row(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<(), AppError>;

    async fn unlink_identity_row(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> std::result::Result<(), AppError>;

    async fn revoke_all_user_sessions(&self, session: &WebSessionUser) -> Result<(u64, Timestamp)>;

    async fn lookup_pending_invite_summary(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<InviteSummary>>;

    async fn prune_expired_auth_rows(&self) -> Result<AuthPruneCounts>;
}

pub struct PgAuthRepo {
    pools: DbPools,
}

impl AuthRepoBackend for PgAuthRepo {
    #[expect(clippy::disallowed_methods, reason = "sign-in state lives in mcp.*")]
    async fn record_auth_audit(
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
        insert_auth_audit_event(self.pools.main_pool(), &event).await;
    }

    async fn lookup_identity_status(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<IdentityLookupStatus> {
        self.pools
            .lookup_identity_status(issuer, subject)
            .await
            .context("failed querying mcp.user_identities")
    }

    async fn lookup_user_identity(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserIdentity>> {
        self.pools
            .lookup_user_identity(user_id, issuer, subject)
            .await
            .context("failed querying mcp.user_identities by user_id")
    }

    async fn provision_oidc_user(
        &self,
        params: &ProvisionOidcUserParams<'_>,
    ) -> std::result::Result<ProvisionedUser, AppError> {
        self.pools.provision_oidc_user(params).await
    }

    async fn touch_identity_login(&self, issuer: &str, subject: &str) {
        if let Err(err) = self.pools.touch_identity_login(issuer, subject).await {
            tracing::warn!(error = %err, "failed updating mcp.user_identities.last_login_at");
        }
    }

    async fn create_auth_tx(&self, tx: &NewAuthTransaction) -> Result<AuthTransactionRecord> {
        self.pools
            .create_auth_transaction(tx)
            .await
            .context("failed creating mcp.auth_transactions row")
    }

    async fn consume_auth_tx(
        &self,
        tx_hash: &[u8; 32],
        state_hash: &[u8; 32],
    ) -> Result<Option<AuthTransactionRecord>> {
        self.pools
            .consume_auth_transaction(tx_hash, state_hash)
            .await
            .context("failed consuming mcp.auth_transactions row")
    }

    async fn insert_web_session(&self, session: &NewWebSession) -> Result<WebSessionRecord> {
        self.pools
            .create_web_session(session)
            .await
            .context("failed creating mcp.web_sessions row")
    }

    async fn lookup_web_session(&self, token_hash: &[u8; 32]) -> Result<Option<WebSessionRecord>> {
        self.pools
            .lookup_web_session_by_hash(token_hash)
            .await
            .context("failed looking up mcp.web_sessions row")
    }

    async fn touch_web_session_row(
        &self,
        session_id: SessionUuid,
        last_seen_at: Timestamp,
        idle_expires_at: Timestamp,
    ) {
        if let Err(err) = self
            .pools
            .touch_web_session(session_id, last_seen_at, idle_expires_at)
            .await
        {
            tracing::warn!(
                error = %err,
                session_id = %session_id,
                "failed sliding mcp.web_sessions expiry"
            );
        }
    }

    async fn revoke_web_session_by_id(&self, session_id: SessionUuid) -> Result<bool> {
        self.pools
            .revoke_web_session_by_id(session_id)
            .await
            .context("failed revoking web session")
    }

    async fn revoke_web_session_owned(
        &self,
        session_id: SessionUuid,
        user_id: UserId,
    ) -> Result<bool> {
        self.pools
            .revoke_web_session(session_id, user_id)
            .await
            .context("failed revoking owned web session")
    }

    #[expect(clippy::disallowed_methods, reason = "sign-in state lives in mcp.*")]
    async fn apply_logout(&self, request: &LogoutRequest<'_>) -> Result<Option<LogoutResult>> {
        // A failed revocation must leave the notification available for retry.
        let mut tx = self.pools.main_pool().begin().await?;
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
            sqlx::query("SELECT mcp.advance_identity_tokens_valid_after($1, $2)")
                .bind(request.issuer)
                .bind(subject)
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

    async fn redeem_invite_row(
        &self,
        token_hash: &[u8; 32],
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<RedeemedInvite, AppError> {
        self.pools
            .redeem_invite(token_hash, issuer, subject, email, email_verified)
            .await
    }

    async fn link_identity_row(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<(), AppError> {
        self.pools
            .link_oidc_identity(user_id, issuer, subject, email, email_verified)
            .await
    }

    async fn unlink_identity_row(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> std::result::Result<(), AppError> {
        self.pools
            .unlink_oidc_identity(user_id, issuer, subject)
            .await
    }

    async fn revoke_all_user_sessions(&self, session: &WebSessionUser) -> Result<(u64, Timestamp)> {
        let ctx = TxContext::read_write(
            session.user_id,
            EffectiveScopes::console_full(),
            "console-ui".to_string(),
            Some("user requested logout-all".to_string()),
            self.pools.default_statement_timeout(),
        )
        .with_credential_id(Some(session.session_id.to_string()));

        let active_before = self
            .pools
            .list_user_web_sessions(session.user_id)
            .await
            .map(|v| v.len() as u64)
            .unwrap_or(0);

        let cutoff: Timestamp = self
            .pools
            .with_user_tx(&ctx, |tx| {
                Box::pin(async move {
                    let ts: jiff_sqlx::Timestamp =
                        sqlx::query_scalar("SELECT context.revoke_my_sessions()")
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                    Ok(ts.to_jiff())
                })
            })
            .await
            .context("failed executing context.revoke_my_sessions()")?;

        Ok((active_before, cutoff))
    }

    #[expect(clippy::disallowed_methods, reason = "sign-in state lives in mcp.*")]
    async fn lookup_pending_invite_summary(
        &self,
        token_hash: &[u8; 32],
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
        .bind(token_hash.as_slice())
        .fetch_optional(self.pools.main_pool())
        .await
        .context("failed querying mcp.user_invites")?;

        Ok(row.map(|r| InviteSummary {
            username: r.get("username"),
            display_name: r.get("display_name"),
            allowed_issuer: r.get("allowed_issuer"),
            expires_at: r.timestamp("expires_at"),
        }))
    }

    async fn prune_expired_auth_rows(&self) -> Result<AuthPruneCounts> {
        let mut counts = AuthPruneCounts::default();
        let mut errors: Vec<String> = Vec::new();

        match self.pools.prune_expired_web_sessions().await {
            Ok(n) => counts.web_sessions = n,
            Err(e) => {
                tracing::warn!(error = %e, "failed to prune expired mcp.web_sessions");
                errors.push(format!("mcp.web_sessions: {e}"));
            }
        }
        match self.pools.prune_expired_auth_transactions().await {
            Ok(n) => counts.auth_transactions = n,
            Err(e) => {
                tracing::warn!(error = %e, "failed to prune expired mcp.auth_transactions");
                errors.push(format!("mcp.auth_transactions: {e}"));
            }
        }
        match self.pools.prune_expired_logout_token_jtis().await {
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

pub enum AuthRepo {
    Pg(PgAuthRepo),
    #[cfg(any(test, feature = "test-util"))]
    Memory(InMemoryAuthRepo),
}

macro_rules! dispatch_repo {
    ($self:expr, $method:ident ( $($arg:expr),* $(,)? )) => {
        match $self {
            AuthRepo::Pg(pg) => pg.$method($($arg),*).await,
            #[cfg(any(test, feature = "test-util"))]
            AuthRepo::Memory(mem) => mem.$method($($arg),*).await,
        }
    };
}

impl AuthRepo {
    pub async fn observe_agent(
        &self,
        uid: UserId,
        scopes: EffectiveScopes,
        client: myctx_core::types::AgentClientIdentity,
        expiry: Timestamp,
    ) -> Result<EffectiveScopes> {
        let pg = match self {
            Self::Pg(pg) => pg,
            #[cfg(any(test, feature = "test-util"))]
            Self::Memory(_) => return Ok(scopes),
        };
        let tx = TxContext::read_write(
            uid,
            scopes,
            "mcp".into(),
            None,
            pg.pools.default_statement_timeout(),
        );
        let (id, effective): (String, Vec<String>) = pg
            .pools
            .with_user_tx(&tx, move |tx| {
                Box::pin(async move {
                    sqlx::query_as("SELECT id,effective FROM context.observe_agent($1,$2)")
                        .bind(sqlx::types::Json(client))
                        .bind(expiry.as_second())
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)
                })
            })
            .await?;
        let agent_id = myctx_core::validated::AgentId::try_new(id)
            .map_err(|err| anyhow::anyhow!("invalid agent_id from context.observe_agent: {err}"))?;
        Ok(
            EffectiveScopes::from_external_scope_str(&effective.join(" "))?
                .with_agent(Some(agent_id)),
        )
    }

    #[expect(clippy::disallowed_methods, reason = "sign-in state lives in mcp.*")]
    pub async fn approval_binding_key(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let bytes = match self {
            Self::Pg(pg) => {
                sqlx::query_scalar::<_, Vec<u8>>(
                    "SELECT key_bytes FROM mcp.approval_binding_key WHERE singleton",
                )
                .fetch_one(pg.pools.main_pool())
                .await?
            }
            #[cfg(any(test, feature = "test-util"))]
            Self::Memory(mem) => mem.binding_key.to_vec(),
        };
        Ok(zeroize::Zeroizing::new(bytes))
    }

    pub fn pg(pools: DbPools) -> Self {
        Self::Pg(PgAuthRepo { pools })
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn in_memory(users: Vec<UserIdentity>) -> Self {
        Self::Memory(InMemoryAuthRepo::new(users))
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn set_test_invites(&self, invites: Vec<TestInvite>) {
        if let Self::Memory(mem) = self {
            mem.store.write().await.invites = invites;
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_store_snapshot(&self) -> TestAuthStore {
        if let Self::Memory(mem) = self {
            let guard = mem.store.read().await;
            TestAuthStore {
                users: guard.users.clone(),
                sessions: guard.sessions.clone(),
                auth_txs: guard.auth_txs.clone(),
                logout_jtis: guard.logout_jtis.clone(),
                invites: guard.invites.clone(),
                audit_actions: guard.audit_actions.clone(),
            }
        } else {
            TestAuthStore::default()
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn mutate_test_store<F>(&self, f: F)
    where
        F: FnOnce(&mut TestAuthStore),
    {
        if let Self::Memory(mem) = self {
            let mut guard = mem.store.write().await;
            f(&mut guard);
        }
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
        dispatch_repo!(
            self,
            record_auth_audit(user_id, action, actor, provider_id, session_id, details)
        );
    }

    pub async fn lookup_identity_status(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<IdentityLookupStatus> {
        dispatch_repo!(self, lookup_identity_status(issuer, subject))
    }

    pub async fn lookup_user_identity(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserIdentity>> {
        dispatch_repo!(self, lookup_user_identity(user_id, issuer, subject))
    }

    pub async fn provision_oidc_user(
        &self,
        params: &ProvisionOidcUserParams<'_>,
    ) -> std::result::Result<ProvisionedUser, AppError> {
        dispatch_repo!(self, provision_oidc_user(params))
    }

    pub async fn touch_identity_login(&self, issuer: &str, subject: &str) {
        dispatch_repo!(self, touch_identity_login(issuer, subject));
    }

    pub async fn create_auth_tx(&self, tx: &NewAuthTransaction) -> Result<AuthTransactionRecord> {
        dispatch_repo!(self, create_auth_tx(tx))
    }

    pub async fn consume_auth_tx(
        &self,
        tx_hash: &[u8; 32],
        state_hash: &[u8; 32],
    ) -> Result<Option<AuthTransactionRecord>> {
        dispatch_repo!(self, consume_auth_tx(tx_hash, state_hash))
    }

    pub async fn insert_web_session(&self, session: &NewWebSession) -> Result<WebSessionRecord> {
        dispatch_repo!(self, insert_web_session(session))
    }

    pub async fn lookup_web_session(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<WebSessionRecord>> {
        dispatch_repo!(self, lookup_web_session(token_hash))
    }

    pub async fn touch_web_session_row(
        &self,
        session_id: SessionUuid,
        last_seen_at: Timestamp,
        idle_expires_at: Timestamp,
    ) {
        dispatch_repo!(
            self,
            touch_web_session_row(session_id, last_seen_at, idle_expires_at)
        );
    }

    pub async fn revoke_web_session_by_id(&self, session_id: SessionUuid) -> Result<bool> {
        dispatch_repo!(self, revoke_web_session_by_id(session_id))
    }

    pub async fn revoke_web_session_owned(
        &self,
        session_id: SessionUuid,
        user_id: UserId,
    ) -> Result<bool> {
        dispatch_repo!(self, revoke_web_session_owned(session_id, user_id))
    }

    pub async fn apply_logout(&self, request: &LogoutRequest<'_>) -> Result<Option<LogoutResult>> {
        dispatch_repo!(self, apply_logout(request))
    }

    pub async fn redeem_invite_row(
        &self,
        token_hash: &[u8; 32],
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<RedeemedInvite, AppError> {
        dispatch_repo!(
            self,
            redeem_invite_row(token_hash, issuer, subject, email, email_verified)
        )
    }

    pub async fn link_identity_row(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<(), AppError> {
        dispatch_repo!(
            self,
            link_identity_row(user_id, issuer, subject, email, email_verified)
        )
    }

    pub async fn unlink_identity_row(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> std::result::Result<(), AppError> {
        dispatch_repo!(self, unlink_identity_row(user_id, issuer, subject))
    }

    pub async fn revoke_all_user_sessions(
        &self,
        session: &WebSessionUser,
    ) -> Result<(u64, Timestamp)> {
        dispatch_repo!(self, revoke_all_user_sessions(session))
    }

    pub async fn lookup_pending_invite_summary(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<InviteSummary>> {
        dispatch_repo!(self, lookup_pending_invite_summary(token_hash))
    }

    pub async fn prune_expired_auth_rows(&self) -> Result<AuthPruneCounts> {
        dispatch_repo!(self, prune_expired_auth_rows())
    }
}

#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone)]
pub struct TestInvite {
    pub token_hash: [u8; 32],
    pub user_id: UserId,
    pub username: DbRole,
    pub display_name: String,
    pub enabled: bool,
    pub allowed_issuer: Option<String>,
    pub expected_email: Option<String>,
    pub expires_at: Timestamp,
    pub redeemed_at: Option<Timestamp>,
    pub revoked_at: Option<Timestamp>,
}

#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default)]
pub struct TestAuthStore {
    pub users: Vec<UserIdentity>,
    pub sessions: Vec<([u8; 32], WebSessionRecord)>,
    pub auth_txs: Vec<([u8; 32], [u8; 32], AuthTransactionRecord)>,
    pub logout_jtis: Vec<(String, String, Timestamp)>,
    pub invites: Vec<TestInvite>,
    pub audit_actions: Vec<AuthAuditAction>,
}

#[cfg(any(test, feature = "test-util"))]
pub struct InMemoryAuthRepo {
    binding_key: [u8; 32],
    store: RwLock<TestAuthStore>,
}

#[cfg(any(test, feature = "test-util"))]
impl InMemoryAuthRepo {
    fn new(users: Vec<UserIdentity>) -> Self {
        Self {
            binding_key: rand::random(),
            store: RwLock::new(TestAuthStore {
                users,
                ..Default::default()
            }),
        }
    }
}

#[cfg(any(test, feature = "test-util"))]
impl AuthRepoBackend for InMemoryAuthRepo {
    async fn record_auth_audit(
        &self,
        _user_id: Option<UserId>,
        action: AuthAuditAction,
        _actor: &str,
        _provider_id: Option<&str>,
        _session_id: Option<SessionUuid>,
        _details: serde_json::Value,
    ) {
        self.store.write().await.audit_actions.push(action);
    }

    async fn lookup_identity_status(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<IdentityLookupStatus> {
        let store = self.store.read().await;
        Ok(
            match store
                .users
                .iter()
                .find(|u| u.issuer.as_str() == issuer && u.subject.as_str() == subject)
            {
                None => IdentityLookupStatus::NotFound,
                Some(u) if !u.user.enabled => IdentityLookupStatus::Disabled,
                Some(u) => IdentityLookupStatus::Enabled(Box::new(u.clone())),
            },
        )
    }

    async fn lookup_user_identity(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserIdentity>> {
        let store = self.store.read().await;
        Ok(store
            .users
            .iter()
            .find(|u| {
                u.user.user_id == user_id
                    && u.issuer.as_str() == issuer
                    && u.subject.as_str() == subject
                    && u.user.enabled
            })
            .cloned())
    }

    async fn provision_oidc_user(
        &self,
        params: &ProvisionOidcUserParams<'_>,
    ) -> std::result::Result<ProvisionedUser, AppError> {
        let mut store = self.store.write().await;
        if let Some(existing) = store
            .users
            .iter()
            .find(|u| u.issuer.as_str() == params.issuer && u.subject.as_str() == params.subject)
            .cloned()
        {
            if !existing.user.enabled {
                return Err(AppError::tool(
                    McpErrorCode::UserDisabled,
                    "User account is disabled.",
                ));
            }
            return Ok(ProvisionedUser {
                identity: existing,
                created: false,
            });
        }
        let trimmed_email = params.email.trim();
        if params.email_verified && !trimmed_email.is_empty() {
            let dup = store.users.iter().any(|u| {
                u.email_verified
                    && !u.email.trim().is_empty()
                    && u.email.trim().eq_ignore_ascii_case(trimmed_email)
            });
            if dup {
                return Err(AppError::tool(
                    McpErrorCode::VerifiedEmailExists,
                    "An account with this verified email already exists.",
                ));
            }
        }
        let base = params.preferred_username.trim();
        let candidate = std::iter::once(base.to_string())
            .chain((2..=u32::MAX).map(|suffix| format!("{base}_{suffix}")))
            .find(|name| !store.users.iter().any(|u| u.user.username.as_str() == name))
            .unwrap_or_else(|| base.to_string());
        let user_id =
            UserId::from_non_nil(Uuid::now_v7()).map_err(|err| AppError::Internal(err.into()))?;
        let username = DbRole::parse(&candidate).map_err(|err| AppError::Internal(err.into()))?;
        let stored_email = if params.email_verified && !trimmed_email.is_empty() {
            trimmed_email.to_string()
        } else {
            String::new()
        };
        let identity = UserIdentity {
            issuer: StoredOidcIssuer::try_new(params.issuer)
                .map_err(|err| AppError::Internal(err.into()))?,
            subject: OidcSubject::try_new(params.subject)
                .map_err(|err| AppError::Internal(err.into()))?,
            email: stored_email.clone(),
            email_verified: params.email_verified && !stored_email.is_empty(),
            tokens_valid_after: None,
            user: myctx_core::db::DbUser {
                user_id,
                username,
                display_name: DisplayName::try_new(params.display_name)
                    .map_err(|err| AppError::Internal(err.into()))?,
                enabled: true,
                tokens_valid_after: None,
                merged_into_user_id: None,
            },
        };
        store.users.push(identity.clone());
        Ok(ProvisionedUser {
            identity,
            created: true,
        })
    }

    async fn touch_identity_login(&self, _issuer: &str, _subject: &str) {}

    async fn create_auth_tx(&self, tx: &NewAuthTransaction) -> Result<AuthTransactionRecord> {
        let rec = AuthTransactionRecord {
            id: tx.id,
            purpose: tx.purpose,
            provider_id: tx.provider_id.clone(),
            nonce: tx.nonce.clone(),
            pkce_verifier: tx.pkce_verifier.clone(),
            return_to: tx.return_to.clone(),
            invite_token_hash: tx.invite_token_hash,
            link_user_id: tx.link_user_id,
            require_fresh_auth: tx.require_fresh_auth,
            created_at: Timestamp::now(),
            expires_at: tx.expires_at,
            consumed_at: None,
        };
        self.store
            .write()
            .await
            .auth_txs
            .push((tx.tx_hash, tx.state_hash, rec.clone()));
        Ok(rec)
    }

    async fn consume_auth_tx(
        &self,
        tx_hash: &[u8; 32],
        state_hash: &[u8; 32],
    ) -> Result<Option<AuthTransactionRecord>> {
        let mut store = self.store.write().await;
        let now = Timestamp::now();
        let found = store.auth_txs.iter_mut().find(|(th, sh, rec)| {
            th == tx_hash && sh == state_hash && rec.consumed_at.is_none() && rec.expires_at > now
        });
        Ok(found.map(|(_, _, rec)| {
            rec.consumed_at = Some(now);
            rec.clone()
        }))
    }

    async fn insert_web_session(&self, session: &NewWebSession) -> Result<WebSessionRecord> {
        let rec = WebSessionRecord {
            id: session.id,
            user_id: session.user_id,
            identity_issuer: session.identity_issuer.clone(),
            identity_subject: session.identity_subject.clone(),
            upstream_sid: session.upstream_sid.clone(),
            csrf_secret: session.csrf_secret,
            authenticated_at: session.authenticated_at,
            eligibility_checked_at: session.eligibility_checked_at,
            last_seen_at: session.last_seen_at,
            idle_expires_at: session.idle_expires_at,
            absolute_expires_at: session.absolute_expires_at,
            revoked_at: None,
            user_agent: session.user_agent.clone(),
            created_at: Timestamp::now(),
        };
        self.store
            .write()
            .await
            .sessions
            .push((session.token_hash, rec.clone()));
        Ok(rec)
    }

    async fn lookup_web_session(&self, token_hash: &[u8; 32]) -> Result<Option<WebSessionRecord>> {
        let store = self.store.read().await;
        Ok(store
            .sessions
            .iter()
            .find(|(h, _)| h == token_hash)
            .map(|(_, s)| s.clone()))
    }

    async fn touch_web_session_row(
        &self,
        session_id: SessionUuid,
        last_seen_at: Timestamp,
        idle_expires_at: Timestamp,
    ) {
        let mut store = self.store.write().await;
        store
            .sessions
            .iter_mut()
            .filter(|(_, s)| s.id == session_id && s.revoked_at.is_none())
            .for_each(|(_, s)| {
                s.last_seen_at = last_seen_at;
                s.idle_expires_at = idle_expires_at.min(s.absolute_expires_at);
            });
    }

    async fn revoke_web_session_by_id(&self, session_id: SessionUuid) -> Result<bool> {
        let mut store = self.store.write().await;
        let session = store
            .sessions
            .iter_mut()
            .find(|(_, s)| s.id == session_id && s.revoked_at.is_none());
        Ok(session
            .map(|(_, s)| s.revoked_at = Some(Timestamp::now()))
            .is_some())
    }

    async fn revoke_web_session_owned(
        &self,
        session_id: SessionUuid,
        user_id: UserId,
    ) -> Result<bool> {
        let mut store = self.store.write().await;
        let session = store
            .sessions
            .iter_mut()
            .find(|(_, s)| s.id == session_id && s.user_id == user_id && s.revoked_at.is_none());
        Ok(session
            .map(|(_, s)| s.revoked_at = Some(Timestamp::now()))
            .is_some())
    }

    async fn apply_logout(&self, request: &LogoutRequest<'_>) -> Result<Option<LogoutResult>> {
        let mut store = self.store.write().await;
        if store
            .logout_jtis
            .iter()
            .any(|(issuer, jti, _)| issuer == request.issuer && jti == request.jti)
        {
            return Ok(None);
        }
        store.logout_jtis.push((
            request.issuer.into(),
            request.jti.into(),
            request.expires_at,
        ));
        let now = Timestamp::now();
        let revoked_sessions = store
            .sessions
            .iter_mut()
            .filter(|(_, session)| {
                session.identity_issuer.as_str() == request.issuer
                    && session.revoked_at.is_none()
                    && (request
                        .sid
                        .is_some_and(|sid| session.upstream_sid.as_deref() == Some(sid))
                        || request.subject == Some(session.identity_subject.as_str()))
            })
            .fold(0, |count, (_, session)| {
                session.revoked_at = Some(now);
                count + 1
            });
        let mut user_id = None;
        if let Some(subject) = request.subject
            && let Some(identity) = store
                .users
                .iter_mut()
                .find(|i| i.issuer.as_str() == request.issuer && i.subject.as_str() == subject)
        {
            let cutoff = Timestamp::from_second(now.as_second() + 1).unwrap_or(now);
            identity.tokens_valid_after = Some(
                identity
                    .tokens_valid_after
                    .map_or(cutoff, |prev| prev.max(cutoff)),
            );
            user_id = identity.user.enabled.then_some(identity.user.user_id);
        }
        Ok(Some(LogoutResult {
            user_id,
            revoked_sessions,
        }))
    }

    async fn redeem_invite_row(
        &self,
        token_hash: &[u8; 32],
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<RedeemedInvite, AppError> {
        let mut store = self.store.write().await;
        let now = Timestamp::now();
        if store
            .users
            .iter()
            .any(|u| u.issuer.as_str() == issuer && u.subject.as_str() == subject)
        {
            return Err(AppError::tool(
                McpErrorCode::IdentityAlreadyLinked,
                "This OIDC identity is already linked to another user account.",
            ));
        }
        let Some(inv) = store
            .invites
            .iter_mut()
            .find(|i| &i.token_hash == token_hash)
        else {
            return Err(AppError::tool(
                McpErrorCode::InviteInvalidOrExpired,
                "Invite link is invalid, expired, revoked, or already redeemed.",
            ));
        };
        if inv.revoked_at.is_some() || inv.redeemed_at.is_some() || inv.expires_at <= now {
            return Err(AppError::tool(
                McpErrorCode::InviteInvalidOrExpired,
                "Invite link is invalid, expired, revoked, or already redeemed.",
            ));
        }
        if !inv.enabled {
            return Err(AppError::tool(
                McpErrorCode::UserDisabled,
                "User account is disabled.",
            ));
        }
        if let Some(ref allowed_iss) = inv.allowed_issuer
            && allowed_iss.trim_end_matches('/') != issuer.trim_end_matches('/')
        {
            return Err(AppError::tool(
                McpErrorCode::InviteIssuerMismatch,
                "This invite link is restricted to a different identity provider.",
            ));
        }
        if let Some(ref expected) = inv.expected_email
            && (!email_verified || !email.trim().eq_ignore_ascii_case(expected.trim()))
        {
            return Err(AppError::tool(
                McpErrorCode::InviteEmailMismatch,
                "This invite link requires a matching verified email address.",
            ));
        }
        inv.redeemed_at = Some(now);
        let display_name = DisplayName::try_new(inv.display_name.clone())
            .map_err(|err| AppError::Internal(err.into()))?;
        let out = RedeemedInvite {
            user_id: inv.user_id,
            username: inv.username.clone(),
            display_name,
        };
        let stored_email = if email_verified {
            email.trim().to_string()
        } else {
            String::new()
        };
        store.users.push(UserIdentity {
            issuer: StoredOidcIssuer::try_new(issuer)
                .map_err(|err| AppError::Internal(err.into()))?,
            subject: OidcSubject::try_new(subject).map_err(|err| AppError::Internal(err.into()))?,
            email: stored_email.clone(),
            email_verified: email_verified && !stored_email.is_empty(),
            tokens_valid_after: None,
            user: myctx_core::db::DbUser {
                user_id: out.user_id,
                username: out.username.clone(),
                display_name: out.display_name.clone(),
                enabled: true,
                tokens_valid_after: None,
                merged_into_user_id: None,
            },
        });
        Ok(out)
    }

    async fn link_identity_row(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<(), AppError> {
        let mut store = self.store.write().await;
        let Some(existing_user) = store
            .users
            .iter()
            .find(|u| u.user.user_id == user_id)
            .map(|u| u.user.clone())
        else {
            return Err(AppError::tool(
                McpErrorCode::UserDisabled,
                "User account is disabled.",
            ));
        };
        if !existing_user.enabled {
            return Err(AppError::tool(
                McpErrorCode::UserDisabled,
                "User account is disabled.",
            ));
        }
        if store.users.iter().any(|u| {
            u.issuer.as_str() == issuer
                && u.subject.as_str() == subject
                && u.user.user_id != user_id
        }) {
            return Err(AppError::tool(
                McpErrorCode::IdentityAlreadyLinked,
                "This OIDC identity is already linked to another user account.",
            ));
        }
        let trimmed_email = email.trim();
        if email_verified
            && !trimmed_email.is_empty()
            && store.users.iter().any(|u| {
                u.user.user_id != user_id
                    && u.email_verified
                    && u.email.trim().eq_ignore_ascii_case(trimmed_email)
            })
        {
            return Err(AppError::tool(
                McpErrorCode::VerifiedEmailExists,
                "An account with this verified email already exists.",
            ));
        }
        if !store
            .users
            .iter()
            .any(|u| u.issuer.as_str() == issuer && u.subject.as_str() == subject)
        {
            let stored_email = if email_verified {
                trimmed_email.to_string()
            } else {
                String::new()
            };
            store.users.push(UserIdentity {
                issuer: StoredOidcIssuer::try_new(issuer)
                    .map_err(|err| AppError::Internal(err.into()))?,
                subject: OidcSubject::try_new(subject)
                    .map_err(|err| AppError::Internal(err.into()))?,
                email: stored_email.clone(),
                email_verified: email_verified && !stored_email.is_empty(),
                tokens_valid_after: None,
                user: existing_user,
            });
        }
        Ok(())
    }

    async fn unlink_identity_row(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> std::result::Result<(), AppError> {
        let mut store = self.store.write().await;
        let count = store
            .users
            .iter()
            .filter(|u| u.user.user_id == user_id)
            .count();
        if count <= 1 {
            return Err(AppError::tool(
                McpErrorCode::LastIdentityProtected,
                "Cannot unlink your last remaining identity; link another identity first.",
            ));
        }
        let before = store.users.len();
        store.users.retain(|u| {
            !(u.user.user_id == user_id
                && u.issuer.as_str() == issuer
                && u.subject.as_str() == subject)
        });
        if store.users.len() == before {
            return Err(AppError::tool(
                McpErrorCode::NotFound,
                "Identity not found.",
            ));
        }
        store
            .sessions
            .iter_mut()
            .filter(|(_, s)| {
                s.user_id == user_id
                    && s.identity_issuer.as_str() == issuer
                    && s.identity_subject.as_str() == subject
                    && s.revoked_at.is_none()
            })
            .for_each(|(_, s)| s.revoked_at = Some(Timestamp::now()));
        Ok(())
    }

    async fn revoke_all_user_sessions(&self, session: &WebSessionUser) -> Result<(u64, Timestamp)> {
        let mut store = self.store.write().await;
        let now = Timestamp::now();
        let cutoff = Timestamp::from_second(now.as_second() + 1).unwrap_or(now);
        let count = store
            .sessions
            .iter_mut()
            .filter(|(_, s)| s.user_id == session.user_id && s.revoked_at.is_none())
            .fold(0u64, |count, (_, s)| {
                s.revoked_at = Some(now);
                count + 1
            });
        store
            .users
            .iter_mut()
            .filter(|u| u.user.user_id == session.user_id)
            .for_each(|u| u.user.tokens_valid_after = Some(cutoff));
        Ok((count, cutoff))
    }

    async fn lookup_pending_invite_summary(
        &self,
        token_hash: &[u8; 32],
    ) -> Result<Option<InviteSummary>> {
        let store = self.store.read().await;
        let now = Timestamp::now();
        Ok(store
            .invites
            .iter()
            .find(|i| {
                &i.token_hash == token_hash
                    && i.enabled
                    && i.revoked_at.is_none()
                    && i.redeemed_at.is_none()
                    && i.expires_at > now
            })
            .map(|i| InviteSummary {
                username: i.username.as_str().to_string(),
                display_name: i.display_name.clone(),
                allowed_issuer: i.allowed_issuer.clone(),
                expires_at: i.expires_at,
            }))
    }

    fn prune_expired_auth_rows(&self) -> impl Future<Output = Result<AuthPruneCounts>> {
        std::future::ready(Ok(AuthPruneCounts::default()))
    }
}
