use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use axum::extract::{DefaultBodyLimit, Form, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{
    Json, Router,
    routing::{get, post},
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::jwk::{
    AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse,
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use lifecontext_core::audit::{NewAuthAuditEvent, insert_auth_audit_event};
use lifecontext_core::config::{
    ClientAuthMethod, Config, DbRole, ExternalAsConfig, OidcProviderConfig,
    ProviderRegistrationMode, sanitize_actor,
};
use lifecontext_core::db::{
    DbPools, IdentityLookupStatus, NewWebSession, ProvisionOidcUserParams, ProvisionedUser,
    RedeemedInvite, TxContext, UserIdentity,
};
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::http_util::{escape_html, extract_cookie};
use lifecontext_core::types::{
    AuthAuditAction, AuthTransactionPurpose, AuthTransactionRecord, AuthUser, NewAuthTransaction,
    WebSessionRecord,
};
use lifecontext_core::validated::{
    AuthScope, EffectiveScopes, InvalidScopeCombination, UserId, Username,
    derive_username_candidate, is_loopback_url, sanitize_display_name,
};
use rand::Rng as _;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use subtle::ConstantTimeEq as _;
use tokio::sync::RwLock;
use url::{Host, Url};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const WEB_SESSION_COOKIE_NAME: &str = "lc_session";
pub const AUTH_TX_COOKIE_NAME: &str = "lc_tx";
const WEB_SESSION_TOKEN_PREFIX: &str = "lc_ws_";
const AUTH_TX_TOKEN_PREFIX: &str = "lc_tx_";
const BCL_EVENT_URI: &str = "http://schemas.openid.net/event/backchannel-logout";

const MAX_INVITE_BODY_BYTES: usize = 4 * 1024;
const MAX_BCL_BODY_BYTES: usize = 16 * 1024;
const MAX_WEB_RETURN_TO_LEN: usize = 1024;
const MAX_OIDC_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_USER_AGENT_CHARS: usize = 256;

const AUTH_TX_TTL_SECS: u64 = 300;
const INVITE_CSRF_TTL_SECS: u64 = 600;
const SESSION_SLIDING_DEBOUNCE_SECS: i64 = 300;
const DISCOVERY_CACHE_TTL: StdDuration = StdDuration::from_secs(3600);
const DISCOVERY_REFRESH_COOLDOWN: StdDuration = StdDuration::from_secs(60);
const JWKS_CACHE_TTL: StdDuration = StdDuration::from_secs(600);
const JWKS_REFRESH_COOLDOWN: StdDuration = StdDuration::from_secs(60);
const JWT_CLOCK_SKEW_SECS: u64 = 30;
const BCL_JTI_RETENTION_SECS: i64 = 86_400;

/// Typed first-party authentication cookies issued by the OIDC RP BFF.
/// Enforces consistent `__Host-` prefix, `Path=/`, `HttpOnly`, `SameSite=Lax`, and `Secure`
/// attributes across HTTPS production and loopback HTTP development.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthCookie {
    WebSession,
    AuthTx,
    InviteCsrf,
}

impl AuthCookie {
    pub const fn name(self, is_https: bool) -> &'static str {
        match (self, is_https) {
            (Self::WebSession, true) => "__Host-lc_session",
            (Self::WebSession, false) => WEB_SESSION_COOKIE_NAME,
            (Self::AuthTx, true) => "__Host-lc_tx",
            (Self::AuthTx, false) => AUTH_TX_COOKIE_NAME,
            (Self::InviteCsrf, true) => "__Host-lc_invite_csrf",
            (Self::InviteCsrf, false) => "lc_invite_csrf",
        }
    }

    pub fn build_set(self, is_https: bool, value: &str, max_age_secs: u64) -> String {
        let name = self.name(is_https);
        let secure = if is_https { "; Secure" } else { "" };
        format!("{name}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{secure}")
    }

    pub fn build_clear(self, is_https: bool) -> String {
        self.build_set(is_https, "", 0)
    }
}

/// Per-table deleted row counts returned by `OAuthState::run_prune_expired_auth_rows`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthPruneCounts {
    pub web_sessions: u64,
    pub auth_transactions: u64,
    pub logout_token_jtis: u64,
}

impl AuthPruneCounts {
    pub fn total(&self) -> u64 {
        self.web_sessions
            .saturating_add(self.auth_transactions)
            .saturating_add(self.logout_token_jtis)
    }
}

/// Generate a 256-bit OS CSPRNG opaque token encoded as 43-char URL-safe unpadded base64.
pub fn generate_random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Generate 32 random bytes from OS CSPRNG.
fn generate_random_bytes_32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

/// SHA-256 digest of a raw opaque token/cookie for database storage (`BYTEA` 32 bytes).
pub fn hash_token(raw: &str) -> [u8; 32] {
    let digest = Sha256::digest(raw.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute RFC 7636 PKCE `S256` code challenge (`BASE64URL(SHA256(verifier))`).
pub fn compute_pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Encode an `(issuer, subject)` pair into an opaque base64url identity handle (`b64url(issuer|subject)`).
pub fn encode_identity_id(issuer: &str, subject: &str) -> String {
    URL_SAFE_NO_PAD.encode(format!("{issuer}|{subject}"))
}

/// Decode an opaque identity handle (`b64url(issuer|subject)`) back into `(issuer, subject)`.
pub fn decode_identity_id(id: &str) -> Option<(String, String)> {
    let bytes = URL_SAFE_NO_PAD.decode(id.trim()).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (issuer, subject) = decoded.split_once('|')?;
    if issuer.trim().is_empty() || subject.trim().is_empty() {
        return None;
    }
    Some((issuer.to_string(), subject.to_string()))
}

/// Verified durable browser session identity for Web Console routes (`/` and `/api/*`).
#[derive(Debug, Clone)]
pub struct WebSessionUser {
    pub session_id: Uuid,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub display_name: String,
    pub provider_id: Option<String>,
    pub oidc_issuer: String,
    pub subject: String,
    pub csrf_token: String,
    pub authenticated_at: DateTime<Utc>,
    pub eligibility_checked_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
    pub absolute_expires_at: DateTime<Utc>,
}

impl WebSessionUser {
    pub fn username(&self) -> &Username {
        &self.db_role
    }

    /// Returns `true` when the session's `authenticated_at` is within `fresh_auth_ttl_secs`.
    pub fn is_fresh(&self, fresh_auth_ttl_secs: u64) -> bool {
        Utc::now() <= self.fresh_auth_until(fresh_auth_ttl_secs)
    }

    /// Timestamp until which this session satisfies fresh-auth checks for sensitive mutations.
    pub fn fresh_auth_until(&self, fresh_auth_ttl_secs: u64) -> DateTime<Utc> {
        self.authenticated_at + Duration::seconds(fresh_auth_ttl_secs as i64)
    }

    /// Constant-time CSRF token verification against the session's persisted secret.
    pub fn verify_csrf(&self, submitted: &str) -> bool {
        let a = self.csrf_token.as_bytes();
        let b = submitted.trim().as_bytes();
        !a.is_empty() && a.len() == b.len() && bool::from(a.ct_eq(b))
    }
}

/// Typed failure returned by `OAuthState::verify_web_session` so Console `/api/*` can distinguish
/// normal unauthenticated requests from stale group-eligibility sessions requiring re-auth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleSessionError {
    Unauthorized,
    EligibilityRecheckRequired {
        provider_id: String,
        reauth_url: String,
    },
}

/// Validated OIDC Discovery metadata (`/.well-known/openid-configuration`).
#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscoveryDoc {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    #[serde(default)]
    pub introspection_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: Option<bool>,
}

/// Summary returned by `probe_oidc_discovery_and_jwks` for `lifecontext doctor`.
#[derive(Debug, Clone)]
pub struct OidcProbeSummary {
    pub issuer: String,
    pub total_keys: usize,
    pub supported_sig_keys: usize,
    pub algorithms: Vec<String>,
}

#[derive(Debug, Default)]
struct DiscoveryCache {
    doc: Option<OidcDiscoveryDoc>,
    fetched_at: Option<Instant>,
    last_refresh_attempt: Option<Instant>,
}

#[derive(Debug, Default)]
struct JwksCache {
    jwks: Option<JwkSet>,
    fetched_at: Option<Instant>,
    last_refresh_attempt: Option<Instant>,
}

struct OidcProviderRuntime {
    config: OidcProviderConfig,
    client_secret: Option<SecretString>,
    discovery: RwLock<DiscoveryCache>,
    jwks: RwLock<JwksCache>,
}

#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct TestInvite {
    pub(crate) token_hash: [u8; 32],
    pub(crate) user_id: UserId,
    pub(crate) username: DbRole,
    pub(crate) display_name: String,
    pub(crate) enabled: bool,
    pub(crate) allowed_issuer: Option<String>,
    pub(crate) expected_email: Option<String>,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) redeemed_at: Option<DateTime<Utc>>,
    pub(crate) revoked_at: Option<DateTime<Utc>>,
}

#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct TestAuthStore {
    pub(crate) users: Vec<UserIdentity>,
    pub(crate) sessions: Vec<([u8; 32], WebSessionRecord)>,
    pub(crate) auth_txs: Vec<([u8; 32], [u8; 32], AuthTransactionRecord)>,
    pub(crate) logout_jtis: Vec<(String, String, DateTime<Utc>)>,
    pub(crate) invites: Vec<TestInvite>,
    pub(crate) audit_actions: Vec<AuthAuditAction>,
}

/// Shared external-AS Resource Server, OIDC RP BFF, Back-Channel Logout, and Invite state.
pub struct OAuthState {
    config: Arc<Config>,
    pools: DbPools,
    http_client: reqwest::Client,
    providers: Vec<Arc<OidcProviderRuntime>>,
    providers_by_id: HashMap<String, Arc<OidcProviderRuntime>>,
    #[cfg(test)]
    test_store: Option<RwLock<TestAuthStore>>,
}

impl OAuthState {
    pub fn new(config: Arc<Config>, pools: DbPools) -> Result<Self> {
        let http_client = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build reqwest client for OIDC")?;

        let raw_providers = config.auth.providers();
        if raw_providers.is_empty() {
            bail!("at least one OIDC provider must be configured");
        }
        let mut providers = Vec::with_capacity(raw_providers.len());
        let mut providers_by_id = HashMap::with_capacity(raw_providers.len());
        for provider_cfg in raw_providers {
            let id_key = provider_cfg.id.as_str().to_string();
            let client_secret = config.secrets.oidc_client_secret(&id_key).cloned();
            let runtime = Arc::new(OidcProviderRuntime {
                config: provider_cfg.clone(),
                client_secret,
                discovery: RwLock::new(DiscoveryCache::default()),
                jwks: RwLock::new(JwksCache::default()),
            });
            providers_by_id.insert(id_key, Arc::clone(&runtime));
            providers.push(runtime);
        }

        Ok(Self {
            config,
            pools,
            http_client,
            providers,
            providers_by_id,
            #[cfg(test)]
            test_store: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_test_users(
        config: Arc<Config>,
        pools: DbPools,
        users: Vec<UserIdentity>,
    ) -> Result<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut state = Self::new(config, pools)?;
        state.test_store = Some(RwLock::new(TestAuthStore {
            users,
            ..Default::default()
        }));
        Ok(state)
    }

    #[cfg(test)]
    pub(crate) async fn set_test_invites(&self, invites: Vec<TestInvite>) {
        if let Some(ref lock) = self.test_store {
            lock.write().await.invites = invites;
        }
    }

    #[cfg(test)]
    pub(crate) async fn test_store_snapshot(&self) -> TestAuthStore {
        if let Some(ref lock) = self.test_store {
            let guard = lock.read().await;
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

    #[cfg(test)]
    pub(crate) async fn mutate_test_store<F>(&self, f: F)
    where
        F: FnOnce(&mut TestAuthStore),
    {
        if let Some(ref lock) = self.test_store {
            let mut guard = lock.write().await;
            f(&mut guard);
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn has_multiple_providers(&self) -> bool {
        self.providers.len() > 1
    }

    pub fn has_provider(&self, provider_id: &str) -> bool {
        self.resolve_provider(provider_id).is_some()
    }

    fn resolve_provider(&self, provider_id: &str) -> Option<Arc<OidcProviderRuntime>> {
        let key = provider_id.trim().to_ascii_lowercase();
        self.providers_by_id.get(&key).cloned()
    }

    fn resolve_provider_by_issuer(&self, issuer: &str) -> Option<Arc<OidcProviderRuntime>> {
        let canonical = issuer.trim().trim_end_matches('/');
        self.providers
            .iter()
            .find(|p| p.config.issuer_trimmed() == canonical)
            .cloned()
    }

    fn default_provider(&self) -> Arc<OidcProviderRuntime> {
        Arc::clone(&self.providers[0])
    }

    pub fn is_https(&self) -> bool {
        self.config
            .server
            .public_base_url_trimmed()
            .starts_with("https://")
    }

    pub fn web_session_cookie_name(&self) -> &'static str {
        AuthCookie::WebSession.name(self.is_https())
    }

    pub fn auth_tx_cookie_name(&self) -> &'static str {
        AuthCookie::AuthTx.name(self.is_https())
    }

    pub fn invite_csrf_cookie_name(&self) -> &'static str {
        AuthCookie::InviteCsrf.name(self.is_https())
    }

    pub fn build_web_session_cookie(&self, raw_token: &str) -> String {
        AuthCookie::WebSession.build_set(
            self.is_https(),
            raw_token,
            self.config.auth.sessions.absolute_ttl_secs,
        )
    }

    pub fn build_clear_web_session_cookie(&self) -> String {
        AuthCookie::WebSession.build_clear(self.is_https())
    }

    pub fn build_auth_tx_cookie(&self, raw_tx: &str) -> String {
        AuthCookie::AuthTx.build_set(self.is_https(), raw_tx, AUTH_TX_TTL_SECS)
    }

    pub fn build_clear_auth_tx_cookie(&self) -> String {
        AuthCookie::AuthTx.build_clear(self.is_https())
    }

    fn build_invite_csrf_cookie(&self, csrf_token: &str) -> String {
        AuthCookie::InviteCsrf.build_set(self.is_https(), csrf_token, INVITE_CSRF_TTL_SECS)
    }

    fn build_clear_invite_csrf_cookie(&self) -> String {
        AuthCookie::InviteCsrf.build_clear(self.is_https())
    }

    // ========================================================================
    // Internal DB/Test Store Bridges
    // ========================================================================

    async fn record_auth_audit(
        &self,
        user_id: Option<UserId>,
        action: AuthAuditAction,
        actor: &str,
        provider_id: Option<&str>,
        session_id: Option<Uuid>,
        details: serde_json::Value,
    ) {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            lock.write().await.audit_actions.push(action);
            return;
        }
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
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let store = lock.read().await;
            return Ok(
                match store
                    .users
                    .iter()
                    .find(|u| u.issuer == issuer && u.subject == subject)
                {
                    None => IdentityLookupStatus::NotFound,
                    Some(u) if !u.user.enabled => IdentityLookupStatus::Disabled,
                    Some(u) => IdentityLookupStatus::Enabled(u.clone()),
                },
            );
        }
        self.pools
            .lookup_identity_status(issuer, subject)
            .await
            .map_err(|e| anyhow!("failed querying mcp.user_identities: {e}"))
    }

    async fn lookup_user_identity(
        &self,
        user_id: UserId,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<UserIdentity>> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let store = lock.read().await;
            return Ok(store
                .users
                .iter()
                .find(|u| {
                    u.user.user_id == user_id
                        && u.issuer == issuer
                        && u.subject == subject
                        && u.user.enabled
                })
                .cloned());
        }
        self.pools
            .lookup_user_identity(user_id, issuer, subject)
            .await
            .map_err(|e| anyhow!("failed querying mcp.user_identities by user_id: {e}"))
    }

    async fn provision_oidc_user(
        &self,
        params: &ProvisionOidcUserParams<'_>,
    ) -> std::result::Result<ProvisionedUser, AppError> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            if let Some(existing) = store
                .users
                .iter()
                .find(|u| u.issuer == params.issuer && u.subject == params.subject)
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
            let mut candidate = base.to_string();
            let mut suffix = 2u32;
            while store
                .users
                .iter()
                .any(|u| u.user.username.as_str() == candidate)
            {
                candidate = format!("{base}_{suffix}");
                suffix = suffix.saturating_add(1);
            }
            let user_id = UserId::from_non_nil(Uuid::now_v7())
                .map_err(|err| AppError::Internal(err.into()))?;
            let username =
                DbRole::parse(&candidate).map_err(|err| AppError::Internal(err.into()))?;
            let stored_email = if params.email_verified && !trimmed_email.is_empty() {
                trimmed_email.to_string()
            } else {
                String::new()
            };
            let identity = UserIdentity {
                issuer: params.issuer.to_string(),
                subject: params.subject.to_string(),
                email: stored_email.clone(),
                email_verified: params.email_verified && !stored_email.is_empty(),
                tokens_valid_after: None,
                user: lifecontext_core::db::DbUser {
                    user_id,
                    username,
                    display_name: params.display_name.to_string(),
                    enabled: true,
                    tokens_valid_after: None,
                    merged_into_user_id: None,
                },
            };
            store.users.push(identity.clone());
            return Ok(ProvisionedUser {
                identity,
                created: true,
            });
        }
        self.pools.provision_oidc_user(params).await
    }

    async fn touch_identity_login(&self, issuer: &str, subject: &str) {
        #[cfg(test)]
        if self.test_store.is_some() {
            return;
        }
        if let Err(err) = self.pools.touch_identity_login(issuer, subject).await {
            tracing::warn!(error = %err, "failed updating mcp.user_identities.last_login_at");
        }
    }

    async fn advance_identity_tokens_valid_after(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<DateTime<Utc>>> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            let now_ts = Utc::now().timestamp() + 1;
            let cutoff = DateTime::from_timestamp(now_ts, 0).unwrap_or_else(Utc::now);
            let mut updated = None;
            for entry in &mut store.users {
                if entry.issuer == issuer && entry.subject == subject {
                    let next = entry
                        .tokens_valid_after
                        .map(|prev| prev.max(cutoff))
                        .unwrap_or(cutoff);
                    entry.tokens_valid_after = Some(next);
                    updated = Some(next);
                }
            }
            return Ok(updated);
        }
        self.pools
            .advance_identity_tokens_valid_after(issuer, subject)
            .await
            .map_err(|e| anyhow!("failed advancing identity tokens_valid_after: {e}"))
    }

    async fn create_auth_tx(&self, tx: &NewAuthTransaction) -> Result<AuthTransactionRecord> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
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
                created_at: Utc::now(),
                expires_at: tx.expires_at,
                consumed_at: None,
            };
            lock.write()
                .await
                .auth_txs
                .push((tx.tx_hash, tx.state_hash, rec.clone()));
            return Ok(rec);
        }
        self.pools
            .create_auth_transaction(tx)
            .await
            .map_err(|e| anyhow!("failed creating mcp.auth_transactions row: {e}"))
    }

    async fn consume_auth_tx(
        &self,
        tx_hash: &[u8; 32],
        state_hash: &[u8; 32],
    ) -> Result<Option<AuthTransactionRecord>> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            let now = Utc::now();
            for (th, sh, rec) in &mut store.auth_txs {
                if th == tx_hash
                    && sh == state_hash
                    && rec.consumed_at.is_none()
                    && rec.expires_at > now
                {
                    rec.consumed_at = Some(now);
                    return Ok(Some(rec.clone()));
                }
            }
            return Ok(None);
        }
        self.pools
            .consume_auth_transaction(tx_hash, state_hash)
            .await
            .map_err(|e| anyhow!("failed consuming mcp.auth_transactions row: {e}"))
    }

    async fn insert_web_session(&self, session: &NewWebSession) -> Result<WebSessionRecord> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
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
                created_at: Utc::now(),
            };
            lock.write()
                .await
                .sessions
                .push((session.token_hash, rec.clone()));
            return Ok(rec);
        }
        self.pools
            .create_web_session(session)
            .await
            .map_err(|e| anyhow!("failed creating mcp.web_sessions row: {e}"))
    }

    async fn lookup_web_session(&self, token_hash: &[u8; 32]) -> Result<Option<WebSessionRecord>> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let store = lock.read().await;
            return Ok(store
                .sessions
                .iter()
                .find(|(h, _)| h == token_hash)
                .map(|(_, s)| s.clone()));
        }
        self.pools
            .lookup_web_session_by_hash(token_hash)
            .await
            .map_err(|e| anyhow!("failed looking up mcp.web_sessions row: {e}"))
    }

    async fn touch_web_session_row(
        &self,
        session_id: Uuid,
        last_seen_at: DateTime<Utc>,
        idle_expires_at: DateTime<Utc>,
    ) {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            for (_, s) in &mut store.sessions {
                if s.id == session_id && s.revoked_at.is_none() {
                    s.last_seen_at = last_seen_at;
                    s.idle_expires_at = idle_expires_at.min(s.absolute_expires_at);
                }
            }
            return;
        }
        if let Err(err) = self
            .pools
            .touch_web_session(session_id, last_seen_at, idle_expires_at)
            .await
        {
            tracing::warn!(error = %err, session_id = %session_id, "failed sliding mcp.web_sessions expiry");
        }
    }

    async fn revoke_web_session_by_id(&self, session_id: Uuid) -> Result<bool> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            for (_, s) in &mut store.sessions {
                if s.id == session_id && s.revoked_at.is_none() {
                    s.revoked_at = Some(Utc::now());
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        self.pools
            .revoke_web_session_by_id(session_id)
            .await
            .map_err(|e| anyhow!("failed revoking web session: {e}"))
    }

    async fn revoke_web_session_owned(&self, session_id: Uuid, user_id: UserId) -> Result<bool> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            for (_, s) in &mut store.sessions {
                if s.id == session_id && s.user_id == user_id && s.revoked_at.is_none() {
                    s.revoked_at = Some(Utc::now());
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        self.pools
            .revoke_web_session(session_id, user_id)
            .await
            .map_err(|e| anyhow!("failed revoking owned web session: {e}"))
    }

    async fn revoke_sessions_by_sid(&self, issuer: &str, sid: &str) -> Result<u64> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            let mut n = 0u64;
            for (_, s) in &mut store.sessions {
                if s.identity_issuer == issuer
                    && s.upstream_sid.as_deref() == Some(sid)
                    && s.revoked_at.is_none()
                {
                    s.revoked_at = Some(Utc::now());
                    n += 1;
                }
            }
            return Ok(n);
        }
        self.pools
            .revoke_web_sessions_by_upstream_sid(issuer, sid)
            .await
            .map_err(|e| anyhow!("failed revoking sessions by sid: {e}"))
    }

    async fn revoke_sessions_by_identity(&self, issuer: &str, subject: &str) -> Result<u64> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            let mut n = 0u64;
            for (_, s) in &mut store.sessions {
                if s.identity_issuer == issuer
                    && s.identity_subject == subject
                    && s.revoked_at.is_none()
                {
                    s.revoked_at = Some(Utc::now());
                    n += 1;
                }
            }
            return Ok(n);
        }
        self.pools
            .revoke_web_sessions_by_identity(issuer, subject)
            .await
            .map_err(|e| anyhow!("failed revoking sessions by identity: {e}"))
    }

    async fn record_bcl_jti(
        &self,
        issuer: &str,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            if store
                .logout_jtis
                .iter()
                .any(|(i, j, _)| i == issuer && j == jti)
            {
                return Ok(false);
            }
            store
                .logout_jtis
                .push((issuer.to_string(), jti.to_string(), expires_at));
            return Ok(true);
        }
        self.pools
            .record_logout_token_jti(issuer, jti, expires_at)
            .await
            .map_err(|e| anyhow!("failed recording logout_token jti: {e}"))
    }

    async fn redeem_invite_row(
        &self,
        token_hash: &[u8; 32],
        issuer: &str,
        subject: &str,
        email: &str,
        email_verified: bool,
    ) -> std::result::Result<RedeemedInvite, AppError> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            let now = Utc::now();
            if store
                .users
                .iter()
                .any(|u| u.issuer == issuer && u.subject == subject)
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
            let out = RedeemedInvite {
                user_id: inv.user_id,
                username: inv.username.clone(),
                display_name: inv.display_name.clone(),
            };
            let stored_email = if email_verified {
                email.trim().to_string()
            } else {
                String::new()
            };
            store.users.push(UserIdentity {
                issuer: issuer.to_string(),
                subject: subject.to_string(),
                email: stored_email.clone(),
                email_verified: email_verified && !stored_email.is_empty(),
                tokens_valid_after: None,
                user: lifecontext_core::db::DbUser {
                    user_id: out.user_id,
                    username: out.username.clone(),
                    display_name: out.display_name.clone(),
                    enabled: true,
                    tokens_valid_after: None,
                    merged_into_user_id: None,
                },
            });
            return Ok(out);
        }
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
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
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
            if store
                .users
                .iter()
                .any(|u| u.issuer == issuer && u.subject == subject && u.user.user_id != user_id)
            {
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
                .any(|u| u.issuer == issuer && u.subject == subject)
            {
                let stored_email = if email_verified {
                    trimmed_email.to_string()
                } else {
                    String::new()
                };
                store.users.push(UserIdentity {
                    issuer: issuer.to_string(),
                    subject: subject.to_string(),
                    email: stored_email.clone(),
                    email_verified: email_verified && !stored_email.is_empty(),
                    tokens_valid_after: None,
                    user: existing_user,
                });
            }
            return Ok(());
        }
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
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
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
                !(u.user.user_id == user_id && u.issuer == issuer && u.subject == subject)
            });
            if store.users.len() == before {
                return Err(AppError::tool(
                    McpErrorCode::NotFound,
                    "Identity not found.",
                ));
            }
            for (_, s) in &mut store.sessions {
                if s.user_id == user_id
                    && s.identity_issuer == issuer
                    && s.identity_subject == subject
                    && s.revoked_at.is_none()
                {
                    s.revoked_at = Some(Utc::now());
                }
            }
            return Ok(());
        }
        self.pools
            .unlink_oidc_identity(user_id, issuer, subject)
            .await
    }

    // ========================================================================
    // External-AS `/mcp` Bearer JWT Verification
    // ========================================================================

    /// Verify an external-AS Bearer JWT on `/mcp` and resolve an enabled `AuthUser`.
    pub async fn verify_access_token(&self, token: &str) -> Result<AuthUser> {
        self.verify_access_token_detailed(token)
            .await
            .map_err(|err| match err {
                AccessTokenVerifyError::InvalidToken(e)
                | AccessTokenVerifyError::AccessDenied { detail: e, .. }
                | AccessTokenVerifyError::InsufficientScope { detail: e, .. } => e,
            })
    }

    async fn verify_access_token_detailed(
        &self,
        token: &str,
    ) -> std::result::Result<AuthUser, AccessTokenVerifyError> {
        let ext = &self.config.auth.external_as;
        let provider = self
            .resolve_provider(ext.provider_id.as_str())
            .ok_or_else(|| {
                AccessTokenVerifyError::InvalidToken(anyhow!(
                    "configured external_as provider {:?} not found",
                    ext.provider_id
                ))
            })?;

        let header = decode_header(token)
            .context("malformed external AS JWT header")
            .map_err(AccessTokenVerifyError::InvalidToken)?;
        if !is_allowed_oidc_alg(header.alg) {
            return Err(AccessTokenVerifyError::InvalidToken(anyhow!(
                "external AS access token used unsupported alg {:?} (allowed: EdDSA, ES256, RS256)",
                header.alg
            )));
        }
        if let Some(ref typ) = header.typ
            && !is_allowed_external_access_token_typ(typ)
        {
            return Err(AccessTokenVerifyError::InvalidToken(anyhow!(
                "external AS access token used unsupported header typ {typ:?}"
            )));
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                AccessTokenVerifyError::InvalidToken(anyhow!(
                    "external AS access token missing kid header"
                ))
            })?
            .to_string();

        let doc = self
            .discover_oidc_provider(&provider)
            .await
            .map_err(AccessTokenVerifyError::InvalidToken)?;
        let decoding_key = self
            .get_oidc_decoding_key(&provider, &doc.jwks_uri, &kid, header.alg)
            .await
            .map_err(AccessTokenVerifyError::InvalidToken)?;

        let issuer_no_slash = provider.config.issuer_trimmed();
        let issuer_with_slash = format!("{issuer_no_slash}/");
        let mcp_resource = self.config.server.mcp_resource_uri();

        let mut validation = Validation::new(header.alg);
        validation.leeway = JWT_CLOCK_SKEW_SECS;
        validation.validate_nbf = true;
        validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
        validation.set_audience(&[mcp_resource.as_str()]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);

        let data = decode::<ExternalAccessTokenClaims>(token, &decoding_key, &validation)
            .context("invalid or expired external AS JWT")
            .map_err(AccessTokenVerifyError::InvalidToken)?;
        let claims = data.claims;

        let sub = claims.sub.trim();
        if sub.is_empty() {
            return Err(AccessTokenVerifyError::InvalidToken(anyhow!(
                "external AS access token sub must not be empty"
            )));
        }
        if !claims.aud.contains(&mcp_resource) {
            return Err(AccessTokenVerifyError::InvalidToken(anyhow!(
                "external AS access token aud does not contain {mcp_resource}"
            )));
        }
        if claims.nonce.is_some() {
            return Err(AccessTokenVerifyError::InvalidToken(anyhow!(
                "external AS JWT with nonce claim is not a valid access token"
            )));
        }
        if claims.events.is_some() {
            return Err(AccessTokenVerifyError::InvalidToken(anyhow!(
                "external AS JWT with events claim is not a valid access token"
            )));
        }
        if let Some(ref claim_typ) = claims.typ
            && !claim_typ.eq_ignore_ascii_case("bearer")
            && !claim_typ.eq_ignore_ascii_case("access")
            && !claim_typ.eq_ignore_ascii_case("at+jwt")
        {
            return Err(AccessTokenVerifyError::InvalidToken(anyhow!(
                "external AS JWT has non-access-token typ claim {claim_typ:?}"
            )));
        }

        // Optional RFC 7662 token introspection for real-time revocation checks.
        if ext.introspect {
            self.verify_token_introspection(&provider, &doc, ext, token)
                .await
                .map_err(AccessTokenVerifyError::InvalidToken)?;
        }

        let token_scope =
            extract_external_token_scope(claims.scope.as_deref(), claims.scp.as_deref());
        let token_effective_scopes = match EffectiveScopes::from_external_scope_str(&token_scope) {
            Ok(s) => s,
            Err(InvalidScopeCombination::InternalScopeForbidden) => {
                return Err(AccessTokenVerifyError::AccessDenied {
                    description: "Token contains forbidden internal scope.".to_string(),
                    detail: anyhow!("external AS access token attempted console:full scope"),
                });
            }
            Err(InvalidScopeCombination::WriteRequiresRead {
                write_scope,
                read_scope,
            }) => {
                return Err(AccessTokenVerifyError::AccessDenied {
                    description: format!("Scope {write_scope} requires {read_scope}."),
                    detail: anyhow!("external AS access token had invalid write-only scope"),
                });
            }
        };
        // When configured for stock OIDC IdPs without custom MCP scopes, fall back to
        // `default_scopes` ONLY if the token carries no explicit canonical lifecontext scopes
        // (never escalate an explicitly restricted client token).
        let effective_scopes =
            if token_effective_scopes.is_empty() && !ext.default_scopes.is_empty() {
                ext.default_scopes.clone()
            } else {
                token_effective_scopes
            };

        let group_gate_required = provider.config.registration == ProviderRegistrationMode::Group;
        let groups_ok = if group_gate_required {
            let token_groups =
                extract_groups_from_claims(&claims.extra, &provider.config.groups_claim);
            provider.config.matches_allowed_groups(&token_groups)
        } else {
            true
        };

        let identity = match self
            .lookup_identity_status(issuer_no_slash, sub)
            .await
            .map_err(AccessTokenVerifyError::InvalidToken)?
        {
            IdentityLookupStatus::Enabled(identity) => {
                if let Some(cutoff) = identity.effective_tokens_valid_after()
                    && claims.iat < cutoff.timestamp()
                {
                    return Err(AccessTokenVerifyError::InvalidToken(anyhow!(
                        "external AS access token invalidated by tokens_valid_after"
                    )));
                }
                if !groups_ok {
                    return Err(AccessTokenVerifyError::AccessDenied {
                        description: "Token does not satisfy required group membership."
                            .to_string(),
                        detail: anyhow!(
                            "external AS access token failed live group gate on claim {:?}",
                            provider.config.groups_claim
                        ),
                    });
                }
                check_required_external_scopes(ext, &token_scope, &effective_scopes)?;
                identity
            }
            IdentityLookupStatus::Disabled => {
                return Err(AccessTokenVerifyError::AccessDenied {
                    description: "User account is disabled.".to_string(),
                    detail: anyhow!("external AS subject user is disabled in mcp.users_ro"),
                });
            }
            IdentityLookupStatus::NotFound => {
                if !provider.config.allows_jit_provisioning() {
                    return Err(AccessTokenVerifyError::AccessDenied {
                        description: "Account is not registered on this server.".to_string(),
                        detail: anyhow!(
                            "external AS subject is not linked in mcp.user_identities (registration = invite_only)"
                        ),
                    });
                }
                if !groups_ok {
                    return Err(AccessTokenVerifyError::AccessDenied {
                        description: "Token does not satisfy required group membership."
                            .to_string(),
                        detail: anyhow!(
                            "external AS access token failed live group gate on claim {:?}",
                            provider.config.groups_claim
                        ),
                    });
                }
                check_required_external_scopes(ext, &token_scope, &effective_scopes)?;

                let email_verified = claims.email_verified_bool() == Some(true);
                let truncated_email: String = if email_verified {
                    claims
                        .email
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .chars()
                        .take(320)
                        .collect()
                } else {
                    String::new()
                };
                let (preferred, display) = derive_jit_username_and_display(
                    issuer_no_slash,
                    sub,
                    claims.preferred_username.as_deref(),
                    (!truncated_email.is_empty()).then_some(truncated_email.as_str()),
                    claims.name.as_deref(),
                );
                let params = ProvisionOidcUserParams {
                    issuer: issuer_no_slash,
                    subject: sub,
                    preferred_username: &preferred,
                    display_name: &display,
                    email: &truncated_email,
                    email_verified,
                    starter_circles: &[],
                };
                let provisioned = match self.provision_oidc_user(&params).await {
                    Ok(p) => p,
                    Err(AppError::Tool {
                        code: McpErrorCode::UserDisabled,
                        ..
                    }) => {
                        return Err(AccessTokenVerifyError::AccessDenied {
                            description: "User account is disabled.".to_string(),
                            detail: anyhow!("external AS subject user is disabled"),
                        });
                    }
                    Err(AppError::Tool {
                        code: McpErrorCode::VerifiedEmailExists,
                        message,
                        ..
                    }) => {
                        return Err(AccessTokenVerifyError::AccessDenied {
                            description: message,
                            detail: anyhow!(
                                "external AS JIT blocked by atomic verified-email duplicate guard"
                            ),
                        });
                    }
                    Err(err) => {
                        return Err(AccessTokenVerifyError::InvalidToken(anyhow!(
                            "failed JIT auto-provisioning external AS user: {err}"
                        )));
                    }
                };
                if let Some(cutoff) = provisioned.identity.effective_tokens_valid_after()
                    && claims.iat < cutoff.timestamp()
                {
                    return Err(AccessTokenVerifyError::InvalidToken(anyhow!(
                        "external AS access token invalidated by tokens_valid_after"
                    )));
                }
                if provisioned.created {
                    self.record_auth_audit(
                        Some(provisioned.identity.user.user_id),
                        AuthAuditAction::UserProvisioned,
                        "mcp-jit",
                        Some(provider.config.id_str()),
                        None,
                        serde_json::json!({ "via": "mcp" }),
                    )
                    .await;
                }
                provisioned.identity
            }
        };

        let client_id = claims
            .client_id
            .as_deref()
            .or(claims.azp.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("external-as")
            .to_string();
        let actor = derive_external_as_actor(&client_id);

        Ok(AuthUser {
            user_id: identity.user.user_id,
            subject: identity.subject,
            issuer: identity.issuer,
            db_role: identity.user.username,
            client_id,
            actor,
            scopes: effective_scopes,
            credential_id: claims.jti.filter(|s| !s.trim().is_empty()),
        })
    }

    async fn verify_token_introspection(
        &self,
        provider: &OidcProviderRuntime,
        doc: &OidcDiscoveryDoc,
        ext: &ExternalAsConfig,
        token: &str,
    ) -> Result<()> {
        let introspect_url = ext
            .introspection_url
            .as_deref()
            .or(doc.introspection_endpoint.as_deref())
            .context(
                "auth.external_as.introspect = true but neither introspection_url nor discovered introspection_endpoint is available",
            )?;
        let client_id = ext
            .introspection_client_id
            .as_deref()
            .context("missing introspection_client_id")?;
        let secret = self
            .config
            .secrets
            .introspection_client_secret()
            .context("missing introspection client secret")?;

        let enc_id: String = url::form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
        let enc_secret: Zeroizing<String> = Zeroizing::new(
            url::form_urlencoded::byte_serialize(secret.expose_secret().as_bytes()).collect(),
        );
        let raw_creds = Zeroizing::new(format!("{enc_id}:{}", enc_secret.as_str()));
        let auth_hdr = Zeroizing::new(format!("Basic {}", STANDARD.encode(raw_creds.as_bytes())));
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("token", token);
            form.append_pair("token_type_hint", "access_token");
            Zeroizing::new(form.finish())
        };

        let resp = build_oidc_request(
            &self.http_client,
            &provider.config,
            reqwest::Method::POST,
            introspect_url,
        )?
        .header(header::AUTHORIZATION, auth_hdr.as_str())
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.as_bytes().to_vec())
        .send()
        .await
        .context("failed contacting RFC 7662 introspection endpoint")?;

        let parsed: IntrospectionResponse =
            read_bounded_json(resp, "RFC 7662 introspection response").await?;
        if !parsed.active {
            bail!("RFC 7662 token introspection reported active=false");
        }
        Ok(())
    }

    // ========================================================================
    // Web Console OIDC RP BFF (Login / Link / Sessions / Logout)
    // ========================================================================

    /// Start an OIDC PKCE browser login (or fresh re-auth) using the default provider.
    pub async fn begin_web_login(&self, return_to: &str, fresh: bool) -> Result<(String, String)> {
        let provider = self.default_provider();
        let purpose = if fresh {
            AuthTransactionPurpose::Reauth
        } else {
            AuthTransactionPurpose::Login
        };
        self.begin_oidc_browser_tx(&provider, purpose, return_to, None, None, fresh)
            .await
    }

    /// Start an OIDC PKCE browser login (or fresh re-auth) for a specific `provider_id`.
    pub async fn begin_web_login_for_provider(
        &self,
        provider_id: &str,
        return_to: &str,
        fresh: bool,
    ) -> Result<(String, String)> {
        let provider = self
            .resolve_provider(provider_id)
            .ok_or_else(|| anyhow!("unknown OIDC provider: {provider_id}"))?;
        let purpose = if fresh {
            AuthTransactionPurpose::Reauth
        } else {
            AuthTransactionPurpose::Login
        };
        self.begin_oidc_browser_tx(&provider, purpose, return_to, None, None, fresh)
            .await
    }

    /// Start an OIDC PKCE identity-linking transaction bound to `user_id`.
    pub async fn begin_identity_link(
        &self,
        user_id: UserId,
        provider_id: &str,
        return_to: &str,
    ) -> Result<(String, String)> {
        let provider = self
            .resolve_provider(provider_id)
            .ok_or_else(|| anyhow!("unknown OIDC provider: {provider_id}"))?;
        self.begin_oidc_browser_tx(
            &provider,
            AuthTransactionPurpose::Link,
            return_to,
            None,
            Some(user_id),
            false,
        )
        .await
    }

    async fn begin_oidc_browser_tx(
        &self,
        provider: &OidcProviderRuntime,
        purpose: AuthTransactionPurpose,
        return_to: &str,
        invite_token_hash: Option<[u8; 32]>,
        link_user_id: Option<UserId>,
        require_fresh_auth: bool,
    ) -> Result<(String, String)> {
        let safe_return = sanitize_web_return_to(return_to);
        let doc = self.discover_oidc_provider(provider).await?;

        let raw_tx = format!("{AUTH_TX_TOKEN_PREFIX}{}", generate_random_token());
        let tx_hash = hash_token(&raw_tx);
        let upstream_state = generate_random_token();
        let state_hash = hash_token(&upstream_state);
        let upstream_nonce = generate_random_token();
        let upstream_code_verifier = generate_random_token();
        let upstream_code_challenge = compute_pkce_s256(&upstream_code_verifier);
        let expires_at = Utc::now() + Duration::seconds(AUTH_TX_TTL_SECS as i64);

        let new_tx = NewAuthTransaction {
            id: Uuid::now_v7(),
            tx_hash,
            purpose,
            provider_id: provider.config.id_str().to_string(),
            state_hash,
            nonce: upstream_nonce.clone(),
            pkce_verifier: upstream_code_verifier,
            return_to: safe_return,
            invite_token_hash,
            link_user_id,
            require_fresh_auth,
            expires_at,
        };
        let _ = self.create_auth_tx(&new_tx).await?;

        let max_age = require_fresh_auth.then_some(self.config.auth.sessions.fresh_auth_ttl_secs);
        let url = self.build_oidc_authorize_url(
            &provider.config,
            &doc.authorization_endpoint,
            &upstream_state,
            &upstream_nonce,
            &upstream_code_challenge,
            max_age,
        )?;
        let set_cookie = self.build_auth_tx_cookie(&raw_tx);
        Ok((url.into(), set_cookie))
    }

    fn build_oidc_authorize_url(
        &self,
        provider: &OidcProviderConfig,
        authorization_endpoint: &str,
        upstream_state: &str,
        upstream_nonce: &str,
        upstream_code_challenge: &str,
        max_age_secs: Option<u64>,
    ) -> Result<Url> {
        let base = self.config.server.public_base_url_trimmed();
        let callback = format!("{base}/oauth/callback");
        let scopes = provider.scopes_param();
        let mut url = Url::parse(authorization_endpoint)
            .context("invalid OIDC authorization_endpoint URL")?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("client_id", &provider.client_id)
                .append_pair("redirect_uri", &callback)
                .append_pair("response_type", "code")
                .append_pair("scope", &scopes)
                .append_pair("state", upstream_state)
                .append_pair("nonce", upstream_nonce)
                .append_pair("code_challenge", upstream_code_challenge)
                .append_pair("code_challenge_method", "S256");
            if let Some(max_age) = max_age_secs {
                qp.append_pair("max_age", &max_age.to_string());
            }
        }
        Ok(url)
    }

    /// Render the self-contained HTML provider-chooser page for `/login` when multiple
    /// OIDC providers are configured and `?provider=` was omitted.
    pub fn render_web_provider_chooser_response(&self, return_to: &str, fresh: bool) -> Response {
        let safe_return = sanitize_web_return_to(return_to);
        let options: Vec<(String, String)> = self
            .providers
            .iter()
            .map(|p| {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                ser.append_pair("provider", p.config.id_str());
                if safe_return != "/" {
                    ser.append_pair("return_to", &safe_return);
                }
                if fresh {
                    ser.append_pair("fresh", "1");
                }
                let href = format!("/login?{}", ser.finish());
                (p.config.display_name.clone(), href)
            })
            .collect();
        provider_chooser_html_response(
            "Sign in to lifecontext",
            "Choose an identity provider to sign in to the lifecontext console.",
            &options,
        )
    }

    /// Render an HTTP 400 HTML error page for an unknown `?provider=` query parameter.
    pub fn render_unknown_provider_response(&self) -> Response {
        error_html_response(
            StatusCode::BAD_REQUEST,
            "Unknown identity provider",
            "The requested identity provider is not configured on this server.",
        )
    }

    /// Verify an opaque Console BFF session cookie (`lc_ws_...`), enforce idle/absolute expiry,
    /// live user + identity status, `tokens_valid_after`, group eligibility recheck TTL, and
    /// debounced 5-minute sliding extension.
    pub async fn verify_web_session(
        &self,
        raw_token: &str,
    ) -> std::result::Result<WebSessionUser, ConsoleSessionError> {
        let trimmed = raw_token.trim();
        if !trimmed.starts_with(WEB_SESSION_TOKEN_PREFIX) {
            return Err(ConsoleSessionError::Unauthorized);
        }
        let token_hash = hash_token(trimmed);
        let Some(session) = self
            .lookup_web_session(&token_hash)
            .await
            .map_err(|_| ConsoleSessionError::Unauthorized)?
        else {
            return Err(ConsoleSessionError::Unauthorized);
        };

        let now = Utc::now();
        if session.revoked_at.is_some()
            || session.idle_expires_at <= now
            || session.absolute_expires_at <= now
        {
            return Err(ConsoleSessionError::Unauthorized);
        }

        let Some(identity) = self
            .lookup_user_identity(
                session.user_id,
                &session.identity_issuer,
                &session.identity_subject,
            )
            .await
            .map_err(|_| ConsoleSessionError::Unauthorized)?
        else {
            return Err(ConsoleSessionError::Unauthorized);
        };

        if let Some(cutoff) = identity.effective_tokens_valid_after()
            && session.authenticated_at.timestamp() < cutoff.timestamp()
        {
            return Err(ConsoleSessionError::Unauthorized);
        }

        let provider = self.resolve_provider_by_issuer(&session.identity_issuer);
        let provider_id = provider.as_ref().map(|p| p.config.id_str().to_string());

        // Enforce continuing group eligibility recheck TTL for `registration = "group"` providers.
        if let Some(ref prov) = provider
            && prov.config.registration == ProviderRegistrationMode::Group
        {
            let recheck_secs = self.config.auth.sessions.eligibility_recheck_ttl_secs as i64;
            if (now - session.eligibility_checked_at).num_seconds() > recheck_secs {
                let pid = prov.config.id_str().to_string();
                let reauth_url = format!("/login?provider={pid}");
                return Err(ConsoleSessionError::EligibilityRecheckRequired {
                    provider_id: pid,
                    reauth_url,
                });
            }
        }

        // Debounced 5-minute sliding extension (NEVER touches authenticated_at or eligibility_checked_at).
        let mut last_seen_at = session.last_seen_at;
        let mut idle_expires_at = session.idle_expires_at;
        if (now - session.last_seen_at).num_seconds() >= SESSION_SLIDING_DEBOUNCE_SECS {
            let next_idle = (now
                + Duration::seconds(self.config.auth.sessions.idle_ttl_secs as i64))
            .min(session.absolute_expires_at);
            self.touch_web_session_row(session.id, now, next_idle).await;
            last_seen_at = now;
            idle_expires_at = next_idle;
        }

        Ok(WebSessionUser {
            session_id: session.id,
            user_id: identity.user.user_id,
            db_role: identity.user.username,
            display_name: identity.user.display_name,
            provider_id,
            oidc_issuer: identity.issuer,
            subject: identity.subject,
            csrf_token: URL_SAFE_NO_PAD.encode(session.csrf_secret),
            authenticated_at: session.authenticated_at,
            eligibility_checked_at: session.eligibility_checked_at,
            last_seen_at,
            idle_expires_at,
            absolute_expires_at: session.absolute_expires_at,
        })
    }

    /// Revoke the current browser session, record `SessionLogout` audit, and optionally return an
    /// RP-Initiated Logout redirect URL if the session's provider enables `rp_initiated_logout`.
    pub async fn logout_web_session(&self, raw_token: &str) -> Result<Option<String>> {
        let trimmed = raw_token.trim();
        if !trimmed.starts_with(WEB_SESSION_TOKEN_PREFIX) {
            return Ok(None);
        }
        let token_hash = hash_token(trimmed);
        let Some(session) = self.lookup_web_session(&token_hash).await? else {
            return Ok(None);
        };
        let _ = self.revoke_web_session_by_id(session.id).await?;
        let provider = self.resolve_provider_by_issuer(&session.identity_issuer);
        let provider_id = provider.as_ref().map(|p| p.config.id_str());

        self.record_auth_audit(
            Some(session.user_id),
            AuthAuditAction::SessionLogout,
            "console-ui",
            provider_id,
            Some(session.id),
            serde_json::json!({}),
        )
        .await;

        if let Some(prov) = provider
            && prov.config.rp_initiated_logout
            && let Ok(doc) = self.discover_oidc_provider(&prov).await
            && let Some(ref end_session) = doc.end_session_endpoint
            && let Ok(mut url) = Url::parse(end_session)
        {
            let post_logout = format!("{}/", self.config.server.public_base_url_trimmed());
            url.query_pairs_mut()
                .append_pair("client_id", &prov.config.client_id)
                .append_pair("post_logout_redirect_uri", &post_logout);
            return Ok(Some(url.into()));
        }

        Ok(None)
    }

    /// Revoke all sessions and advance user `tokens_valid_after` via `context.revoke_my_sessions()`,
    /// recording `SessionRevokedAll` in `mcp.auth_audit_log`.
    pub async fn logout_all_sessions(&self, session: &WebSessionUser) -> Result<u64> {
        #[cfg(test)]
        if let Some(ref lock) = self.test_store {
            let mut store = lock.write().await;
            let now = Utc::now();
            let cutoff = DateTime::from_timestamp(now.timestamp() + 1, 0).unwrap_or(now);
            let mut count = 0u64;
            for (_, s) in &mut store.sessions {
                if s.user_id == session.user_id && s.revoked_at.is_none() {
                    s.revoked_at = Some(now);
                    count += 1;
                }
            }
            for u in &mut store.users {
                if u.user.user_id == session.user_id {
                    u.user.tokens_valid_after = Some(cutoff);
                }
            }
            store.audit_actions.push(AuthAuditAction::SessionRevokedAll);
            return Ok(count);
        }

        let ctx = TxContext::read_write(
            session.user_id,
            EffectiveScopes::console_full(),
            "console-ui".to_string(),
            Some("user requested logout-all".to_string()),
            self.pools.default_statement_timeout_ms(),
        )
        .with_credential_id(Some(session.session_id.to_string()));

        let active_before = self
            .pools
            .list_user_web_sessions(session.user_id)
            .await
            .map(|v| v.len() as u64)
            .unwrap_or(0);

        let cutoff: DateTime<Utc> = self
            .pools
            .with_user_tx(&ctx, |tx| {
                Box::pin(async move {
                    let ts: DateTime<Utc> =
                        sqlx::query_scalar("SELECT context.revoke_my_sessions()")
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                    Ok(ts)
                })
            })
            .await
            .map_err(|e| anyhow!("failed executing context.revoke_my_sessions(): {e}"))?;

        self.record_auth_audit(
            Some(session.user_id),
            AuthAuditAction::SessionRevokedAll,
            "console-ui",
            session.provider_id.as_deref(),
            Some(session.session_id),
            serde_json::json!({ "tokens_valid_after": cutoff.to_rfc3339() }),
        )
        .await;

        Ok(active_before)
    }

    /// Revoke a single owned browser session (`DELETE /api/auth/sessions/{id}`).
    pub async fn revoke_single_session(
        &self,
        session: &WebSessionUser,
        target_session_id: Uuid,
    ) -> Result<bool> {
        let revoked = self
            .revoke_web_session_owned(target_session_id, session.user_id)
            .await?;
        if revoked {
            self.record_auth_audit(
                Some(session.user_id),
                AuthAuditAction::SessionRevoked,
                "console-ui",
                session.provider_id.as_deref(),
                Some(session.session_id),
                serde_json::json!({ "revoked_session_id": target_session_id.to_string() }),
            )
            .await;
        }
        Ok(revoked)
    }

    /// Unlink an owned identity by opaque `identity_id` (`b64url(issuer|subject)`).
    pub async fn unlink_identity(
        &self,
        session: &WebSessionUser,
        identity_id: &str,
    ) -> std::result::Result<(), AppError> {
        let Some((issuer, subject)) = decode_identity_id(identity_id) else {
            return Err(AppError::BadRequest(
                "Invalid identity identifier.".to_string(),
            ));
        };
        self.unlink_identity_row(session.user_id, &issuer, &subject)
            .await?;
        let provider_id = self
            .resolve_provider_by_issuer(&issuer)
            .map(|p| p.config.id_str().to_string());
        self.record_auth_audit(
            Some(session.user_id),
            AuthAuditAction::IdentityUnlinked,
            "console-ui",
            provider_id.as_deref(),
            Some(session.session_id),
            serde_json::json!({ "issuer": issuer }),
        )
        .await;
        Ok(())
    }

    /// Cleanup of expired rows in `mcp.{web_sessions,auth_transactions,logout_token_jtis}`.
    /// Runs each prune independently so a failure on one table does not starve the others,
    /// logs any errors with `tracing::warn!`, and returns an error if any table failed.
    pub async fn run_prune_expired_auth_rows(&self) -> Result<AuthPruneCounts> {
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
            bail!(
                "expired auth row pruning encountered {} error(s): {}",
                errors.len(),
                errors.join("; ")
            )
        }
    }

    // ========================================================================
    // OIDC Discovery & JWKS Verification
    // ========================================================================

    pub async fn discover_oidc(&self) -> Result<OidcDiscoveryDoc> {
        let provider = self.default_provider();
        self.discover_oidc_provider(&provider).await
    }

    pub async fn discover_all_oidc_providers(
        &self,
    ) -> Vec<(String, String, Result<OidcDiscoveryDoc>)> {
        let mut out = Vec::with_capacity(self.providers.len());
        for provider in &self.providers {
            let res = self.discover_oidc_provider(provider).await;
            out.push((
                provider.config.id_str().to_string(),
                provider.config.issuer_trimmed().to_string(),
                res,
            ));
        }
        out
    }

    async fn discover_oidc_provider(
        &self,
        provider: &OidcProviderRuntime,
    ) -> Result<OidcDiscoveryDoc> {
        let cached_doc = {
            let cache = provider.discovery.read().await;
            if let (Some(doc), Some(fetched_at)) = (&cache.doc, cache.fetched_at)
                && fetched_at.elapsed() < DISCOVERY_CACHE_TTL
            {
                Some(doc.clone())
            } else {
                None
            }
        };
        if let Some(doc) = cached_doc {
            return Ok(doc);
        }

        let mut cache = provider.discovery.write().await;
        if let (Some(doc), Some(fetched_at)) = (&cache.doc, cache.fetched_at)
            && fetched_at.elapsed() < DISCOVERY_CACHE_TTL
        {
            return Ok(doc.clone());
        }
        if let Some(last_attempt) = cache.last_refresh_attempt
            && last_attempt.elapsed() < DISCOVERY_REFRESH_COOLDOWN
            && let Some(doc) = &cache.doc
        {
            return Ok(doc.clone());
        }
        cache.last_refresh_attempt = Some(Instant::now());
        let fetched = fetch_oidc_discovery(&self.http_client, &provider.config).await?;
        cache.doc = Some(fetched.clone());
        cache.fetched_at = Some(Instant::now());
        Ok(fetched)
    }

    async fn get_oidc_decoding_key(
        &self,
        provider: &OidcProviderRuntime,
        jwks_uri: &str,
        kid: &str,
        header_alg: Algorithm,
    ) -> Result<DecodingKey> {
        {
            let cache = provider.jwks.read().await;
            if let (Some(jwks), Some(fetched_at)) = (&cache.jwks, cache.fetched_at)
                && fetched_at.elapsed() < JWKS_CACHE_TTL
                && let Some(res) = find_matching_jwk_for_algorithm(jwks, kid, header_alg)
            {
                return res;
            }
        }

        let mut cache = provider.jwks.write().await;
        if let (Some(jwks), Some(fetched_at)) = (&cache.jwks, cache.fetched_at)
            && fetched_at.elapsed() < JWKS_CACHE_TTL
        {
            if let Some(res) = find_matching_jwk_for_algorithm(jwks, kid, header_alg) {
                return res;
            }
            if let Some(last_attempt) = cache.last_refresh_attempt
                && last_attempt.elapsed() < JWKS_REFRESH_COOLDOWN
            {
                return Err(anyhow!("unknown OIDC JWK kid (refresh on cooldown)"));
            }
        }

        cache.last_refresh_attempt = Some(Instant::now());
        let resp = build_oidc_request(
            &self.http_client,
            &provider.config,
            reqwest::Method::GET,
            jwks_uri,
        )?
        .send()
        .await
        .context("failed to fetch OIDC JWKS")?;

        let jwks: JwkSet = read_bounded_json(resp, "OIDC JWKS").await?;
        let decoding_key = find_matching_jwk_for_algorithm(&jwks, kid, header_alg)
            .ok_or_else(|| anyhow!("kid not found in refreshed OIDC JWKS"))??;

        cache.jwks = Some(jwks);
        cache.fetched_at = Some(Instant::now());
        Ok(decoding_key)
    }

    async fn verify_oidc_id_token(
        &self,
        provider: &OidcProviderRuntime,
        jwks_uri: &str,
        id_token: &str,
        expected_nonce: &str,
    ) -> Result<(OidcIdTokenClaims, String)> {
        let header = decode_header(id_token).context("malformed OIDC id_token header")?;
        if !is_allowed_oidc_alg(header.alg) {
            return Err(anyhow!(
                "OIDC id_token used unsupported alg {:?} (allowed: EdDSA, ES256, RS256)",
                header.alg
            ));
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| anyhow!("OIDC id_token missing kid header"))?
            .to_string();

        let decoding_key = self
            .get_oidc_decoding_key(provider, jwks_uri, &kid, header.alg)
            .await?;

        let mut validation = Validation::new(header.alg);
        validation.leeway = JWT_CLOCK_SKEW_SECS;
        validation.validate_nbf = true;
        let issuer_no_slash = provider.config.issuer_trimmed();
        let issuer_with_slash = format!("{issuer_no_slash}/");
        validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
        validation.set_audience(&[provider.config.client_id.as_str()]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);

        let data = decode::<OidcIdTokenClaims>(id_token, &decoding_key, &validation)
            .context("invalid OIDC id_token")?;
        let claims = data.claims;

        if claims.sub.trim().is_empty() {
            return Err(anyhow!("OIDC id_token sub must not be empty"));
        }

        let client_id = provider.config.client_id.as_str();
        if !claims.aud.contains(client_id) {
            return Err(anyhow!("OIDC id_token aud does not contain client_id"));
        }
        if claims.aud.len() > 1 {
            if claims.azp.as_deref() != Some(client_id) {
                return Err(anyhow!(
                    "OIDC id_token with multiple aud values missing matching azp claim"
                ));
            }
        } else if let Some(azp) = claims.azp.as_deref()
            && azp != client_id
        {
            return Err(anyhow!("OIDC id_token azp does not match client_id"));
        }

        let nonce_ok = claims
            .nonce
            .as_deref()
            .map(|n| bool::from(n.as_bytes().ct_eq(expected_nonce.as_bytes())))
            .unwrap_or(false);
        if !nonce_ok {
            return Err(anyhow!("OIDC id_token nonce mismatch"));
        }

        Ok((claims, kid))
    }

    async fn verify_backchannel_logout_token(
        &self,
        provider: &OidcProviderRuntime,
        jwks_uri: &str,
        logout_token: &str,
    ) -> Result<BackchannelLogoutClaims> {
        let header = decode_header(logout_token).context("malformed logout_token header")?;
        if !is_allowed_oidc_alg(header.alg) {
            return Err(anyhow!(
                "logout_token used unsupported alg {:?}",
                header.alg
            ));
        }
        if let Some(ref typ) = header.typ
            && !typ.eq_ignore_ascii_case("logout+jwt")
            && !typ.eq_ignore_ascii_case("application/logout+jwt")
            && !typ.eq_ignore_ascii_case("jwt")
            && !typ.eq_ignore_ascii_case("application/jwt")
        {
            return Err(anyhow!("logout_token used unsupported header typ {typ:?}"));
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| anyhow!("logout_token missing kid header"))?
            .to_string();

        let decoding_key = self
            .get_oidc_decoding_key(provider, jwks_uri, &kid, header.alg)
            .await?;

        let mut validation = Validation::new(header.alg);
        validation.leeway = JWT_CLOCK_SKEW_SECS;
        validation.validate_nbf = true;
        // OIDC Back-Channel Logout 1.0 Sec 2.4: `exp` MAY be present (validated if present) or omitted.
        validation.validate_exp = true;
        let issuer_no_slash = provider.config.issuer_trimmed();
        let issuer_with_slash = format!("{issuer_no_slash}/");
        validation.set_issuer(&[issuer_no_slash, issuer_with_slash.as_str()]);
        validation.set_audience(&[provider.config.client_id.as_str()]);
        validation.set_required_spec_claims(&["iat", "iss", "aud"]);

        let data = decode::<BackchannelLogoutClaims>(logout_token, &decoding_key, &validation)
            .context("invalid OIDC logout_token")?;
        let claims = data.claims;

        if claims.nonce.is_some() {
            return Err(anyhow!("OIDC logout_token MUST NOT contain nonce claim"));
        }
        if claims.jti.trim().is_empty() {
            return Err(anyhow!("OIDC logout_token missing jti claim"));
        }
        let has_bcl_event = claims
            .events
            .as_object()
            .and_then(|map| map.get(BCL_EVENT_URI))
            .is_some_and(|v| v.is_object());
        if !has_bcl_event {
            return Err(anyhow!(
                "OIDC logout_token missing required backchannel-logout events entry"
            ));
        }
        let has_sub = claims.sub.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_sid = claims.sid.as_deref().is_some_and(|s| !s.trim().is_empty());
        if !has_sub && !has_sid {
            return Err(anyhow!("OIDC logout_token must include sub or sid"));
        }
        if !claims.aud.contains(&provider.config.client_id) {
            return Err(anyhow!("OIDC logout_token aud does not contain client_id"));
        }

        Ok(claims)
    }
}

// ============================================================================
// Claim & Helper Structs
// ============================================================================

enum AccessTokenVerifyError {
    InvalidToken(anyhow::Error),
    AccessDenied {
        description: String,
        detail: anyhow::Error,
    },
    InsufficientScope {
        required_scopes: String,
        detail: anyhow::Error,
    },
}

#[derive(Debug, Deserialize)]
struct IntrospectionResponse {
    active: bool,
}

#[derive(Debug, Deserialize)]
struct ExternalAccessTokenClaims {
    sub: String,
    aud: AudClaim,
    iat: i64,
    #[serde(default)]
    jti: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    scp: Option<Vec<String>>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<serde_json::Value>,
    #[serde(default)]
    events: Option<serde_json::Value>,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

impl ExternalAccessTokenClaims {
    fn email_verified_bool(&self) -> Option<bool> {
        match &self.email_verified {
            Some(serde_json::Value::Bool(b)) => Some(*b),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudClaim {
    fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multiple(list) => list.len(),
        }
    }

    fn contains(&self, target: &str) -> bool {
        match self {
            Self::Single(s) => s == target,
            Self::Multiple(list) => list.iter().any(|s| s == target),
        }
    }
}

#[derive(Debug, Deserialize)]
struct OidcIdTokenClaims {
    sub: String,
    nonce: Option<String>,
    #[serde(default)]
    auth_time: Option<i64>,
    #[serde(default)]
    sid: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    name: Option<String>,
    aud: AudClaim,
    azp: Option<String>,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

impl OidcIdTokenClaims {
    fn email_verified_bool(&self) -> Option<bool> {
        match &self.email_verified {
            Some(serde_json::Value::Bool(b)) => Some(*b),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct BackchannelLogoutClaims {
    jti: String,
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    sid: Option<String>,
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    nonce: Option<serde_json::Value>,
    aud: AudClaim,
    events: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct OidcTokenResponse {
    id_token: Option<String>,
}

fn check_required_external_scopes(
    ext: &ExternalAsConfig,
    token_scope: &str,
    effective_scopes: &EffectiveScopes,
) -> std::result::Result<(), AccessTokenVerifyError> {
    let mut missing = Vec::new();
    for req in &ext.required_scopes {
        let satisfied = if let Some(canonical) = AuthScope::parse_external(req) {
            effective_scopes.has(canonical)
        } else {
            scope_contains(token_scope, req)
        };
        if !satisfied {
            missing.push(req.as_str());
        }
    }
    if !missing.is_empty() {
        return Err(AccessTokenVerifyError::InsufficientScope {
            required_scopes: ext.required_scopes_param(),
            detail: anyhow!(
                "external AS access token missing required scope(s): {}",
                missing.join(" ")
            ),
        });
    }
    Ok(())
}

fn scope_contains(scope: &str, required: &str) -> bool {
    scope.split_ascii_whitespace().any(|s| s == required)
}

fn is_allowed_external_access_token_typ(typ: &str) -> bool {
    typ.eq_ignore_ascii_case("at+jwt")
        || typ.eq_ignore_ascii_case("application/at+jwt")
        || typ.eq_ignore_ascii_case("jwt")
        || typ.eq_ignore_ascii_case("application/jwt")
}

fn extract_external_token_scope(scope: Option<&str>, scp: Option<&[String]>) -> String {
    let mut out = Vec::new();
    if let Some(raw) = scope {
        for tok in raw.split_ascii_whitespace() {
            if !out.iter().any(|existing: &String| existing == tok) {
                out.push(tok.to_string());
            }
        }
    }
    if let Some(list) = scp {
        for raw in list {
            for tok in raw.split_ascii_whitespace() {
                if !out.iter().any(|existing: &String| existing == tok) {
                    out.push(tok.to_string());
                }
            }
        }
    }
    out.join(" ")
}

fn extract_groups_from_claims(
    extra: &serde_json::Map<String, serde_json::Value>,
    claim_path: &str,
) -> Vec<String> {
    let resolved = if let Some(direct) = extra.get(claim_path) {
        Some(direct)
    } else if claim_path.contains('.') {
        let mut segments = claim_path.split('.');
        let first = segments.next();
        let mut cur = first.and_then(|seg| extra.get(seg));
        for seg in segments {
            cur = cur.and_then(|v| v.get(seg));
        }
        cur
    } else {
        None
    };

    let Some(serde_json::Value::Array(items)) = resolved else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn derive_jit_username_and_display(
    issuer: &str,
    sub: &str,
    preferred_username: Option<&str>,
    email: Option<&str>,
    name: Option<&str>,
) -> (String, String) {
    let fallback_sub_slug = || {
        let mut hasher = Sha256::new();
        hasher.update(issuer.as_bytes());
        hasher.update([0x1f]);
        hasher.update(sub.as_bytes());
        let digest = hasher.finalize();
        let mut out = String::with_capacity(14);
        out.push_str("u_");
        for byte in &digest[..6] {
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    };
    let has_hint = [preferred_username, email, name]
        .into_iter()
        .flatten()
        .any(|s| !s.trim().is_empty());
    let preferred = if has_hint {
        let candidate = derive_username_candidate(preferred_username, email, name);
        if candidate == "u_user" {
            fallback_sub_slug()
        } else {
            candidate
        }
    } else {
        fallback_sub_slug()
    };
    let display = sanitize_display_name(
        name,
        preferred_username.or(email).or(Some(preferred.as_str())),
    );
    (preferred, display.into_inner())
}

fn derive_external_as_actor(client_id: &str) -> String {
    if let Ok(parsed) = Url::parse(client_id)
        && matches!(parsed.scheme(), "https" | "http")
        && let Some(host) = parsed.host_str()
    {
        return sanitize_actor(&format!("cimd-{host}"));
    }
    sanitize_actor(client_id)
}

fn is_allowed_oidc_alg(alg: Algorithm) -> bool {
    matches!(alg, Algorithm::EdDSA | Algorithm::ES256 | Algorithm::RS256)
}

fn oidc_alg_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::EdDSA => "EdDSA",
        Algorithm::ES256 => "ES256",
        Algorithm::RS256 => "RS256",
        _ => "unsupported",
    }
}

pub(crate) fn validate_jwk_for_algorithm(jwk: &Jwk, header_alg: Algorithm) -> Result<DecodingKey> {
    if !is_allowed_oidc_alg(header_alg) {
        bail!("unsupported OIDC JWT algorithm {header_alg:?}");
    }
    if let Some(ref key_use) = jwk.common.public_key_use
        && *key_use != PublicKeyUse::Signature
    {
        bail!("JWK has disallowed public_key_use {key_use:?} (expected 'sig' or omitted)");
    }
    if let Some(ref key_ops) = jwk.common.key_operations
        && !key_ops.contains(&KeyOperations::Verify)
    {
        bail!("JWK key_operations does not include 'verify'");
    }
    if let Some(jwk_alg) = jwk.common.key_algorithm {
        let expected: KeyAlgorithm = header_alg.into();
        if jwk_alg != expected {
            bail!("JWK alg {jwk_alg:?} does not match JWT header alg {header_alg:?}");
        }
    }
    match (header_alg, &jwk.algorithm) {
        (Algorithm::EdDSA, AlgorithmParameters::OctetKeyPair(okp))
            if okp.curve == EllipticCurve::Ed25519 => {}
        (Algorithm::ES256, AlgorithmParameters::EllipticCurve(ec))
            if ec.curve == EllipticCurve::P256 => {}
        (Algorithm::RS256, AlgorithmParameters::RSA(_)) => {}
        _ => {
            bail!("JWK key parameters do not match JWT header alg {header_alg:?}");
        }
    }
    DecodingKey::from_jwk(jwk).context("invalid JWK key material")
}

pub(crate) fn find_matching_jwk_for_algorithm(
    jwks: &JwkSet,
    kid: &str,
    header_alg: Algorithm,
) -> Option<Result<DecodingKey>> {
    let mut last_err: Option<anyhow::Error> = None;
    for jwk in jwks
        .keys
        .iter()
        .filter(|k| k.common.key_id.as_deref() == Some(kid))
    {
        match validate_jwk_for_algorithm(jwk, header_alg) {
            Ok(key) => return Some(Ok(key)),
            Err(err) => last_err = Some(err),
        }
    }
    last_err.map(Err)
}

fn jwk_supported_signature_alg(jwk: &Jwk) -> Option<Algorithm> {
    if let Some(ref key_use) = jwk.common.public_key_use
        && *key_use != PublicKeyUse::Signature
    {
        return None;
    }
    let candidate = match &jwk.algorithm {
        AlgorithmParameters::OctetKeyPair(okp) if okp.curve == EllipticCurve::Ed25519 => {
            Algorithm::EdDSA
        }
        AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P256 => {
            Algorithm::ES256
        }
        AlgorithmParameters::RSA(_) => Algorithm::RS256,
        _ => return None,
    };
    validate_jwk_for_algorithm(jwk, candidate).ok()?;
    Some(candidate)
}

fn is_link_local_or_unspecified_ip(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_link_local() || ip.is_unspecified(),
        Some(Host::Ipv6(ip)) => {
            (ip.segments()[0] & 0xffc0) == 0xfe80
                || ip.is_unspecified()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_link_local() || v4.is_unspecified())
        }
        _ => false,
    }
}

fn is_non_public_ip_or_localhost(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_documentation()
                || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64)
        }
        Some(Host::Ipv6(ip)) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || (ip.segments()[0] & 0xffc0) == 0xfe80
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || ip.to_ipv4_mapped().is_some_and(|v4| {
                    v4.is_loopback()
                        || v4.is_private()
                        || v4.is_link_local()
                        || v4.is_unspecified()
                        || v4.is_broadcast()
                        || v4.is_documentation()
                        || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
                })
        }
        None => true,
    }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    if a.scheme() != b.scheme() || a.port_or_known_default() != b.port_or_known_default() {
        return false;
    }
    match (a.host(), b.host()) {
        (Some(Host::Domain(da)), Some(Host::Domain(db))) => da.eq_ignore_ascii_case(db),
        (Some(Host::Ipv4(ia)), Some(Host::Ipv4(ib))) => ia == ib,
        (Some(Host::Ipv6(ia)), Some(Host::Ipv6(ib))) => ia == ib,
        _ => false,
    }
}

pub(crate) fn validate_oidc_endpoint_url(
    raw: &str,
    label: &str,
    issuer_url: &Url,
    allow_internal_rewrite: bool,
) -> Result<Url> {
    let parsed = Url::parse(raw).with_context(|| format!("invalid {label} URL: {raw}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("{label} must not contain userinfo: {raw}");
    }
    if parsed.fragment().is_some() {
        bail!("{label} must not contain a fragment: {raw}");
    }
    if parsed.host_str().is_none() {
        bail!("{label} missing host: {raw}");
    }

    let issuer_is_loopback_http = issuer_url.scheme() == "http" && is_loopback_url(issuer_url);
    match parsed.scheme() {
        "https" => {}
        "http" if issuer_is_loopback_http && is_loopback_url(&parsed) => {}
        _ => {
            bail!(
                "{label} must use https:// (loopback http:// is permitted only when provider issuer is loopback http://): {raw}"
            );
        }
    }

    if same_origin(&parsed, issuer_url) {
        if !allow_internal_rewrite && is_link_local_or_unspecified_ip(&parsed) {
            bail!("{label} must not target link-local or unspecified IP addresses: {raw}");
        }
    } else if issuer_is_loopback_http && is_loopback_url(&parsed) {
        // Local loopback test IdP targeting another local loopback port.
    } else if is_non_public_ip_or_localhost(&parsed) {
        bail!(
            "{label} on a non-issuer origin must not target loopback, private, or link-local addresses: {raw}"
        );
    }

    Ok(parsed)
}

pub(crate) fn rewrite_oidc_backend_url_for_provider(
    target_raw: &str,
    provider: &OidcProviderConfig,
) -> Result<(Url, bool)> {
    let issuer_url =
        Url::parse(provider.issuer_trimmed()).context("invalid provider issuer URL")?;
    let target_url = validate_oidc_endpoint_url(
        target_raw,
        "OIDC endpoint",
        &issuer_url,
        provider.internal_url.is_some(),
    )?;

    if let Some(ref raw_internal) = provider.internal_url {
        if same_origin(&target_url, &issuer_url) {
            let internal_url = Url::parse(raw_internal).context("invalid provider internal_url")?;
            let mut rewritten = target_url.clone();
            rewritten
                .set_scheme(internal_url.scheme())
                .map_err(|()| anyhow!("failed rewriting scheme for OIDC internal_url"))?;
            let internal_host = internal_url
                .host_str()
                .context("provider internal_url missing host")?;
            rewritten
                .set_host(Some(internal_host))
                .context("failed rewriting host for OIDC internal_url")?;
            rewritten
                .set_port(internal_url.port())
                .map_err(|()| anyhow!("failed rewriting port for OIDC internal_url"))?;
            return Ok((rewritten, provider.forward_public_host));
        }
        return Ok((target_url, false));
    }

    Ok((target_url, false))
}

fn build_oidc_request(
    client: &reqwest::Client,
    provider: &OidcProviderConfig,
    method: reqwest::Method,
    target_url: &str,
) -> Result<reqwest::RequestBuilder> {
    let (url, forward_host) = rewrite_oidc_backend_url_for_provider(target_url, provider)?;
    let mut req = client.request(method, url);
    if forward_host {
        let public_host = provider.public_host()?;
        let issuer_scheme = Url::parse(provider.issuer_trimmed())
            .map(|u| u.scheme().to_string())
            .unwrap_or_else(|_| "https".to_string());
        req = req
            .header(header::HOST, public_host)
            .header("X-Forwarded-Proto", issuer_scheme)
            .header("X-Forwarded-For", "127.0.0.1");
    }
    Ok(req)
}

async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
    label: &str,
) -> Result<T> {
    if resp.status().is_redirection() {
        bail!(
            "{label} returned HTTP {} redirect (redirects are forbidden)",
            resp.status()
        );
    }
    if !resp.status().is_success() {
        bail!("{label} returned HTTP {}", resp.status());
    }
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_OIDC_RESPONSE_BYTES as u64)
    {
        bail!("{label} response exceeds {MAX_OIDC_RESPONSE_BYTES} byte limit");
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("failed reading {label} response body"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_OIDC_RESPONSE_BYTES {
            bail!("{label} response exceeds {MAX_OIDC_RESPONSE_BYTES} byte limit");
        }
        buf.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&buf).with_context(|| format!("failed to parse {label} JSON"))
}

async fn fetch_oidc_discovery(
    client: &reqwest::Client,
    provider: &OidcProviderConfig,
) -> Result<OidcDiscoveryDoc> {
    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        provider.issuer_trimmed()
    );
    let resp = build_oidc_request(client, provider, reqwest::Method::GET, &discovery_url)?
        .send()
        .await
        .context("failed to reach OIDC discovery endpoint")?;
    let doc: OidcDiscoveryDoc = read_bounded_json(resp, "OIDC discovery document").await?;

    let expected_issuer = provider.issuer_trimmed();
    let discovered_issuer = doc.issuer.trim_end_matches('/');
    if discovered_issuer != expected_issuer {
        bail!(
            "OIDC discovery issuer mismatch: expected {expected_issuer:?}, got {discovered_issuer:?}"
        );
    }

    let issuer_url = Url::parse(expected_issuer).context("invalid provider issuer URL")?;
    let allow_internal = provider.internal_url.is_some();
    let _ = validate_oidc_endpoint_url(
        &doc.authorization_endpoint,
        "OIDC authorization_endpoint",
        &issuer_url,
        false,
    )?;
    let _ = validate_oidc_endpoint_url(
        &doc.token_endpoint,
        "OIDC token_endpoint",
        &issuer_url,
        allow_internal,
    )?;
    let _ =
        validate_oidc_endpoint_url(&doc.jwks_uri, "OIDC jwks_uri", &issuer_url, allow_internal)?;
    if let Some(ref end_session) = doc.end_session_endpoint {
        let _ = validate_oidc_endpoint_url(
            end_session,
            "OIDC end_session_endpoint",
            &issuer_url,
            false,
        )?;
    }
    if let Some(ref introspect_ep) = doc.introspection_endpoint {
        let _ = validate_oidc_endpoint_url(
            introspect_ep,
            "OIDC introspection_endpoint",
            &issuer_url,
            allow_internal,
        )?;
    }

    Ok(doc)
}

fn apply_oidc_token_client_auth(
    mut req: reqwest::RequestBuilder,
    form: &mut url::form_urlencoded::Serializer<'_, String>,
    provider: &OidcProviderConfig,
    client_secret: Option<&SecretString>,
) -> Result<reqwest::RequestBuilder> {
    match provider.client_auth {
        ClientAuthMethod::None => {
            form.append_pair("client_id", provider.client_id.as_str());
        }
        ClientAuthMethod::ClientSecretBasic => {
            let secret = client_secret
                .context("missing OIDC client secret for client_auth = \"client_secret_basic\"")?;
            let enc_id: String =
                url::form_urlencoded::byte_serialize(provider.client_id.as_bytes()).collect();
            let enc_secret: Zeroizing<String> = Zeroizing::new(
                url::form_urlencoded::byte_serialize(secret.expose_secret().as_bytes()).collect(),
            );
            let raw_creds = Zeroizing::new(format!("{enc_id}:{}", enc_secret.as_str()));
            let creds = Zeroizing::new(STANDARD.encode(raw_creds.as_bytes()));
            let auth_value = Zeroizing::new(format!("Basic {}", creds.as_str()));
            req = req.header(header::AUTHORIZATION, auth_value.as_str());
        }
        ClientAuthMethod::ClientSecretPost => {
            let secret = client_secret
                .context("missing OIDC client secret for client_auth = \"client_secret_post\"")?;
            form.append_pair("client_id", provider.client_id.as_str());
            form.append_pair("client_secret", secret.expose_secret());
        }
    }
    Ok(req)
}

/// Standalone OIDC Discovery & JWKS reachability probe for one `OidcProviderConfig`.
pub async fn probe_oidc_provider_discovery_and_jwks(
    provider: &OidcProviderConfig,
) -> Result<OidcProbeSummary> {
    let client = reqwest::Client::builder()
        .timeout(StdDuration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build HTTP client for OIDC discovery probe")?;

    let doc = fetch_oidc_discovery(&client, provider).await?;
    let resp = build_oidc_request(&client, provider, reqwest::Method::GET, &doc.jwks_uri)?
        .send()
        .await
        .context("failed to reach OIDC JWKS endpoint")?;

    let jwks: JwkSet = read_bounded_json(resp, "OIDC JWKS").await?;
    let mut supported_sig_keys = 0usize;
    let mut algorithms = Vec::new();
    for key in &jwks.keys {
        if let Some(alg) = jwk_supported_signature_alg(key) {
            supported_sig_keys += 1;
            let name = oidc_alg_name(alg).to_string();
            if !algorithms.contains(&name) {
                algorithms.push(name);
            }
        }
    }
    if supported_sig_keys == 0 {
        bail!(
            "OIDC JWKS returned zero supported signature keys (expected EdDSA, ES256, or RS256 with use='sig' or omitted)"
        );
    }

    Ok(OidcProbeSummary {
        issuer: doc.issuer.trim_end_matches('/').to_string(),
        total_keys: jwks.keys.len(),
        supported_sig_keys,
        algorithms,
    })
}

/// Standalone OIDC Discovery & JWKS reachability probe for the configured external-AS provider.
pub async fn probe_oidc_discovery_and_jwks(config: &Config) -> Result<OidcProbeSummary> {
    probe_oidc_provider_discovery_and_jwks(config.auth.external_as_provider()).await
}

// ============================================================================
// HTTP Routers & Middleware
// ============================================================================

/// Build the Axum router serving RFC 9728 Protected Resource Metadata, OIDC RP `/oauth/callback`,
/// and OIDC Back-Channel Logout `POST /oauth/backchannel-logout/{provider_id}`.
/// Built-in OAuth AS routes (`/.well-known/oauth-authorization-server`, `/oauth/authorize`,
/// `/oauth/consent`, `/oauth/token`, `/oauth/revoke`, `/oauth/register`) are permanently absent.
pub fn router(state: Arc<OAuthState>) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route("/oauth/callback", get(oauth_callback))
        .route(
            "/oauth/backchannel-logout/{provider_id}",
            post(backchannel_logout).layer(DefaultBodyLimit::max(MAX_BCL_BODY_BYTES)),
        )
        .with_state(state)
}

/// Build the Axum router serving double-CSRF-protected `/invite/{token}` and `POST /invite/accept`.
pub fn invite_router(state: Arc<OAuthState>) -> Router {
    Router::new()
        .route("/invite/{token}", get(invite_get))
        .route(
            "/invite/accept",
            post(invite_accept).layer(DefaultBodyLimit::max(MAX_INVITE_BODY_BYTES)),
        )
        .with_state(state)
}

/// Axum middleware enforcing external-AS Bearer JWT auth on `/mcp` and injecting `AuthUser`.
pub async fn bearer_auth_middleware(
    State(state): State<Arc<OAuthState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                Some(rest.trim())
            } else {
                None
            }
        })
        .filter(|t| !t.is_empty())
        .map(str::to_owned);

    let Some(token) = token else {
        return unauthorized_response(&state.config);
    };

    match state.verify_access_token_detailed(&token).await {
        Ok(auth_user) => {
            req.extensions_mut().insert(auth_user);
            next.run(req).await
        }
        Err(AccessTokenVerifyError::AccessDenied {
            description,
            detail,
        }) => {
            tracing::debug!(error = %detail, "bearer token denied");
            access_denied_response(&description)
        }
        Err(AccessTokenVerifyError::InsufficientScope {
            required_scopes,
            detail,
        }) => {
            tracing::debug!(error = %detail, "bearer token rejected due to insufficient_scope");
            insufficient_scope_response(&state.config, &required_scopes)
        }
        Err(AccessTokenVerifyError::InvalidToken(err)) => {
            tracing::debug!(error = %err, "bearer token rejected");
            unauthorized_response(&state.config)
        }
    }
}

/// Format the RFC 9728 / RFC 6750 initial `401 WWW-Authenticate` challenge header value.
/// Advertises `required_scopes` (initial scopes), NOT the full `scopes_supported` list.
pub fn www_authenticate_header(config: &Config) -> String {
    let base = config.server.public_base_url_trimmed();
    let scopes = config.auth.external_as.required_scopes_param();
    format!(
        r#"Bearer realm="lifecontext", resource_metadata="{base}/.well-known/oauth-protected-resource/mcp", scope="{scopes}""#
    )
}

fn unauthorized_response(config: &Config) -> Response {
    let www_auth = www_authenticate_header(config);
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "invalid_token",
            "error_description": "Missing or invalid Bearer access token."
        })),
    )
        .into_response();

    if let Ok(val) = HeaderValue::from_str(&www_auth) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    add_no_store_headers(&mut resp);
    resp
}

fn access_denied_response(description: &str) -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "access_denied",
            "error_description": description,
        })),
    )
        .into_response();
    add_no_store_headers(&mut resp);
    resp
}

fn insufficient_scope_response(config: &Config, required_scopes: &str) -> Response {
    let base = config.server.public_base_url_trimmed();
    let www_auth = format!(
        r#"Bearer realm="lifecontext", resource_metadata="{base}/.well-known/oauth-protected-resource/mcp", error="insufficient_scope", scope="{required_scopes}""#
    );
    let mut resp = (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "insufficient_scope",
            "error_description": "Bearer access token lacks required scope."
        })),
    )
        .into_response();

    if let Ok(val) = HeaderValue::from_str(&www_auth) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    add_no_store_headers(&mut resp);
    resp
}

#[derive(Serialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    scopes_supported: Vec<String>,
    bearer_methods_supported: Vec<&'static str>,
    resource_name: &'static str,
}

async fn protected_resource_metadata(State(state): State<Arc<OAuthState>>) -> Response {
    let ext = &state.config.auth.external_as;
    let body = ProtectedResourceMetadata {
        resource: state.config.server.mcp_resource_uri(),
        authorization_servers: vec![ext.issuer.clone()],
        scopes_supported: ext.scopes_supported.clone(),
        bearer_methods_supported: vec!["header"],
        resource_name: "lifecontext",
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    add_no_store_headers(&mut resp);
    resp
}

// ============================================================================
// GET /oauth/callback (Login / Reauth / Link / Invite)
// ============================================================================

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

async fn oauth_callback(
    State(state): State<Arc<OAuthState>>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let clear_tx_cookie = state.build_clear_auth_tx_cookie();
    let attach_clear = |mut resp: Response| -> Response {
        if let Ok(val) = HeaderValue::from_str(&clear_tx_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        resp
    };

    let Some(upstream_state) = q.state.as_deref().filter(|s| !s.is_empty()) else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid sign-in callback",
            "Missing OIDC state parameter.",
        ));
    };
    let Some(raw_tx_cookie) = extract_cookie(&headers, state.auth_tx_cookie_name())
        .filter(|c| c.starts_with(AUTH_TX_TOKEN_PREFIX))
    else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Session expired",
            "Missing or expired browser login transaction cookie. Please start sign-in again.",
        ));
    };

    let tx_hash = hash_token(raw_tx_cookie);
    let state_hash = hash_token(upstream_state);
    let tx = match state.consume_auth_tx(&tx_hash, &state_hash).await {
        Ok(Some(tx)) => tx,
        Ok(None) => {
            return attach_clear(error_html_response(
                StatusCode::BAD_REQUEST,
                "Expired sign-in request",
                "This sign-in flow has expired or was already completed. Please try again.",
            ));
        }
        Err(err) => {
            tracing::error!(error = %err, "failed consuming auth transaction");
            return attach_clear(error_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Sign-in error",
                "Failed to verify browser sign-in transaction.",
            ));
        }
    };

    let Some(provider) = state.resolve_provider(&tx.provider_id) else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Unknown identity provider",
            "The identity provider for this login flow is no longer configured.",
        ));
    };

    if let Some(raw_iss) = q.iss.as_deref()
        && raw_iss.trim().trim_end_matches('/') != provider.config.issuer_trimmed()
    {
        tracing::warn!(
            provider_id = %provider.config.id,
            "rejected /oauth/callback: RFC 9207 iss mismatch"
        );
        return attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "Sign-in rejected",
            "Identity provider issuer parameter did not match.",
        ));
    }

    if let Some(err) = q.error.as_deref() {
        let msg = if err == "access_denied" {
            "Sign-in was canceled or denied."
        } else {
            "Upstream sign-in failed."
        };
        return attach_clear(redirect_with_error(&tx.return_to, msg));
    }

    let Some(upstream_code) = q.code.as_deref().filter(|s| !s.is_empty()) else {
        return attach_clear(redirect_with_error(
            &tx.return_to,
            "Missing upstream authorization code.",
        ));
    };

    let discovery = match state.discover_oidc_provider(&provider).await {
        Ok(doc) => doc,
        Err(err) => {
            tracing::error!(provider_id = %provider.config.id, error = %err, "OIDC discovery failed");
            return attach_clear(redirect_with_error(
                &tx.return_to,
                "Failed to contact identity provider.",
            ));
        }
    };

    if discovery.authorization_response_iss_parameter_supported == Some(true) && q.iss.is_none() {
        tracing::warn!(
            provider_id = %provider.config.id,
            "rejected /oauth/callback: RFC 9207 iss missing despite provider advertising support"
        );
        return attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "Sign-in rejected",
            "Identity provider issuer parameter was missing.",
        ));
    }

    let callback_uri = format!(
        "{}/oauth/callback",
        state.config.server.public_base_url_trimmed()
    );
    let token_req = match build_oidc_request(
        &state.http_client,
        &provider.config,
        reqwest::Method::POST,
        &discovery.token_endpoint,
    ) {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(provider_id = %provider.config.id, error = %err, "token request build failed");
            return attach_clear(redirect_with_error(
                &tx.return_to,
                "Upstream IdP configuration error.",
            ));
        }
    };

    let (token_req, form_body) = {
        let mut form_ser = url::form_urlencoded::Serializer::new(String::new());
        form_ser
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", upstream_code)
            .append_pair("redirect_uri", &callback_uri)
            .append_pair("code_verifier", &tx.pkce_verifier);
        match apply_oidc_token_client_auth(
            token_req,
            &mut form_ser,
            &provider.config,
            provider.client_secret.as_ref(),
        ) {
            Ok(req) => (req, Zeroizing::new(form_ser.finish())),
            Err(err) => {
                tracing::error!(provider_id = %provider.config.id, error = %err, "token client auth failed");
                return attach_clear(redirect_with_error(
                    &tx.return_to,
                    "Upstream IdP client authentication error.",
                ));
            }
        }
    };

    let upstream_resp = match token_req
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form_body.as_bytes().to_vec())
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(provider_id = %provider.config.id, error = %err, "token endpoint unreachable");
            return attach_clear(redirect_with_error(
                &tx.return_to,
                "Failed to contact identity provider.",
            ));
        }
    };

    let token_body: OidcTokenResponse = match read_bounded_json(
        upstream_resp,
        "OIDC token response",
    )
    .await
    {
        Ok(b) => b,
        Err(err) => {
            tracing::warn!(provider_id = %provider.config.id, error = %err, "OIDC token exchange failed");
            return attach_clear(redirect_with_error(
                &tx.return_to,
                "Identity provider rejected authorization code.",
            ));
        }
    };

    let Some(id_token) = token_body.id_token.as_deref() else {
        return attach_clear(redirect_with_error(
            &tx.return_to,
            "Identity provider response missing id_token.",
        ));
    };

    let (id_claims, oidc_kid) = match state
        .verify_oidc_id_token(&provider, &discovery.jwks_uri, id_token, &tx.nonce)
        .await
    {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(provider_id = %provider.config.id, error = %err, "OIDC id_token verification failed");
            return attach_clear(redirect_with_error(
                &tx.return_to,
                "Identity token verification failed.",
            ));
        }
    };

    let now = Utc::now();
    // Strict fresh-auth check: when `require_fresh_auth = true` (from `/login?fresh=1`),
    // `auth_time` MUST be present and recent (NEVER falls back to `iat`).
    let authenticated_at = if tx.require_fresh_auth {
        let Some(auth_time_ts) = id_claims.auth_time else {
            tracing::warn!(
                provider_id = %provider.config.id,
                "rejected fresh re-auth callback: id_token missing auth_time claim"
            );
            return attach_clear(error_html_response(
                StatusCode::FORBIDDEN,
                "Fresh authentication required",
                "The identity provider did not confirm a recent authentication timestamp (auth_time).",
            ));
        };
        let max_age = (state.config.auth.sessions.fresh_auth_ttl_secs + JWT_CLOCK_SKEW_SECS) as i64;
        if now.timestamp() - auth_time_ts > max_age {
            return attach_clear(error_html_response(
                StatusCode::FORBIDDEN,
                "Fresh authentication required",
                "Your sign-in was not recent enough. Please authenticate again.",
            ));
        }
        DateTime::from_timestamp(auth_time_ts, 0)
            .map(|ts| ts.min(now))
            .unwrap_or(now)
    } else {
        id_claims
            .auth_time
            .and_then(|ts| DateTime::from_timestamp(ts, 0))
            .map(|ts| ts.min(now))
            .unwrap_or(now)
    };

    let canonical_issuer = provider.config.issuer_trimmed();
    let email_verified = id_claims.email_verified_bool() == Some(true);
    let truncated_email: String = if email_verified {
        id_claims
            .email
            .as_deref()
            .unwrap_or("")
            .trim()
            .chars()
            .take(320)
            .collect()
    } else {
        String::new()
    };

    // 1. Identity link flow (`purpose = link`): attach identity to existing signed-in user.
    if tx.purpose == AuthTransactionPurpose::Link {
        let Some(link_user_id) = tx.link_user_id else {
            return attach_clear(error_html_response(
                StatusCode::BAD_REQUEST,
                "Invalid link request",
                "Missing target user for identity link transaction.",
            ));
        };
        if let Err(err) = state
            .link_identity_row(
                link_user_id,
                canonical_issuer,
                &id_claims.sub,
                &truncated_email,
                email_verified,
            )
            .await
        {
            return attach_clear(error_html_response(
                err.status_code(),
                "Unable to link identity",
                &err.to_string(),
            ));
        }
        state
            .record_auth_audit(
                Some(link_user_id),
                AuthAuditAction::IdentityLinked,
                "console-ui",
                Some(provider.config.id_str()),
                None,
                serde_json::json!({ "issuer": canonical_issuer, "oidc_kid": oidc_kid }),
            )
            .await;
        return attach_clear(redirect_see_other(&tx.return_to));
    }

    // Enforce live group gate when `registration = "group"` (for both Login/Reauth and Invite).
    if provider.config.registration == ProviderRegistrationMode::Group {
        let token_groups =
            extract_groups_from_claims(&id_claims.extra, &provider.config.groups_claim);
        if !provider.config.matches_allowed_groups(&token_groups) {
            tracing::warn!(
                provider_id = %provider.config.id,
                groups_claim = %provider.config.groups_claim,
                "OIDC login denied: account is not in an allowed group"
            );
            return attach_clear(error_html_response(
                StatusCode::FORBIDDEN,
                "Group membership required",
                "Your account is not a member of an authorized group for this server.",
            ));
        }
    }

    // 2. Invite redemption flow (`purpose = invite`).
    let (user_id, via_label) = if tx.purpose == AuthTransactionPurpose::Invite {
        let Some(invite_hash) = tx.invite_token_hash else {
            return attach_clear(error_html_response(
                StatusCode::BAD_REQUEST,
                "Invalid invite request",
                "Missing invite token binding.",
            ));
        };
        let redeemed = match state
            .redeem_invite_row(
                &invite_hash,
                canonical_issuer,
                &id_claims.sub,
                &truncated_email,
                email_verified,
            )
            .await
        {
            Ok(u) => u,
            Err(err) => {
                return attach_clear(error_html_response(
                    err.status_code(),
                    "Invite could not be accepted",
                    &err.to_string(),
                ));
            }
        };
        state
            .record_auth_audit(
                Some(redeemed.user_id),
                AuthAuditAction::InviteRedeemed,
                "console-ui",
                Some(provider.config.id_str()),
                None,
                serde_json::json!({ "oidc_kid": oidc_kid }),
            )
            .await;
        (redeemed.user_id, "invite")
    } else {
        // 3. Login / Reauth flow: lookup existing or JIT-provision flat peer user.
        match state
            .lookup_identity_status(canonical_issuer, &id_claims.sub)
            .await
        {
            Ok(IdentityLookupStatus::Enabled(identity)) => {
                state
                    .touch_identity_login(&identity.issuer, &identity.subject)
                    .await;
                (identity.user.user_id, "login")
            }
            Ok(IdentityLookupStatus::Disabled) => {
                return attach_clear(error_html_response(
                    StatusCode::FORBIDDEN,
                    "Account disabled",
                    "This lifecontext account is disabled.",
                ));
            }
            Ok(IdentityLookupStatus::NotFound) => {
                if !provider.config.allows_jit_provisioning() {
                    return attach_clear(error_html_response(
                        StatusCode::FORBIDDEN,
                        "Account not registered",
                        "Your account is not registered on this server. Ask an operator for an invite link.",
                    ));
                }
                let (preferred, display) = derive_jit_username_and_display(
                    canonical_issuer,
                    &id_claims.sub,
                    id_claims.preferred_username.as_deref(),
                    (!truncated_email.is_empty()).then_some(truncated_email.as_str()),
                    id_claims.name.as_deref(),
                );
                let params = ProvisionOidcUserParams {
                    issuer: canonical_issuer,
                    subject: &id_claims.sub,
                    preferred_username: &preferred,
                    display_name: &display,
                    email: &truncated_email,
                    email_verified,
                    starter_circles: &[],
                };
                match state.provision_oidc_user(&params).await {
                    Ok(provisioned) => {
                        if provisioned.created {
                            state
                                .record_auth_audit(
                                    Some(provisioned.identity.user.user_id),
                                    AuthAuditAction::UserProvisioned,
                                    "console-ui",
                                    Some(provider.config.id_str()),
                                    None,
                                    serde_json::json!({ "via": "console", "oidc_kid": oidc_kid }),
                                )
                                .await;
                        }
                        (provisioned.identity.user.user_id, "jit")
                    }
                    Err(err) => {
                        return attach_clear(error_html_response(
                            err.status_code(),
                            "Registration not permitted",
                            &err.to_string(),
                        ));
                    }
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "failed querying mcp.user_identities");
                return attach_clear(redirect_with_error(
                    &tx.return_to,
                    "Failed to verify user mapping.",
                ));
            }
        }
    };

    // Mint durable sliding Web Console session in `mcp.web_sessions`.
    let raw_session_token = format!("{WEB_SESSION_TOKEN_PREFIX}{}", generate_random_token());
    let session_id = Uuid::now_v7();
    let sessions_cfg = state.config.auth.sessions;
    let absolute_expires_at = now + Duration::seconds(sessions_cfg.absolute_ttl_secs as i64);
    let idle_expires_at =
        (now + Duration::seconds(sessions_cfg.idle_ttl_secs as i64)).min(absolute_expires_at);
    let user_agent: String = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_USER_AGENT_CHARS)
        .collect();

    let new_session = NewWebSession {
        id: session_id,
        token_hash: hash_token(&raw_session_token),
        user_id,
        identity_issuer: canonical_issuer.to_string(),
        identity_subject: id_claims.sub.clone(),
        upstream_sid: id_claims.sid.clone(),
        csrf_secret: generate_random_bytes_32(),
        authenticated_at,
        eligibility_checked_at: now,
        last_seen_at: now,
        idle_expires_at,
        absolute_expires_at,
        user_agent,
    };
    if let Err(err) = state.insert_web_session(&new_session).await {
        tracing::error!(error = %err, "failed persisting mcp.web_sessions row");
        return attach_clear(redirect_with_error(
            &tx.return_to,
            "Failed to create browser session.",
        ));
    }

    state
        .record_auth_audit(
            Some(user_id),
            AuthAuditAction::SessionLogin,
            "console-ui",
            Some(provider.config.id_str()),
            Some(session_id),
            serde_json::json!({ "via": via_label, "oidc_kid": oidc_kid, "fresh": tx.require_fresh_auth }),
        )
        .await;

    let session_cookie = state.build_web_session_cookie(&raw_session_token);
    let mut resp = redirect_see_other(&tx.return_to);
    if let Ok(val) = HeaderValue::from_str(&session_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    attach_clear(resp)
}

// ============================================================================
// POST /oauth/backchannel-logout/{provider_id} (OIDC BCL 1.0)
// ============================================================================

async fn backchannel_logout(
    State(state): State<Arc<OAuthState>>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(provider) = state.resolve_provider(&provider_id) else {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        add_no_store_headers(&mut resp);
        return resp;
    };
    if !provider.config.backchannel_logout {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        add_no_store_headers(&mut resp);
        return resp;
    }

    let content_type_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|mime| {
            mime.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !content_type_ok {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Expected application/x-www-form-urlencoded content type.",
        );
    }

    let logout_token = url::form_urlencoded::parse(&body)
        .find(|(k, _)| k == "logout_token")
        .map(|(_, v)| v.into_owned())
        .filter(|t| !t.trim().is_empty());

    let Some(logout_token) = logout_token else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing logout_token parameter.",
        );
    };

    let discovery = match state.discover_oidc_provider(&provider).await {
        Ok(doc) => doc,
        Err(err) => {
            tracing::warn!(provider_id = %provider.config.id, error = %err, "BCL discovery failed");
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Unable to verify logout token issuer.",
            );
        }
    };

    let claims = match state
        .verify_backchannel_logout_token(&provider, &discovery.jwks_uri, &logout_token)
        .await
    {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(provider_id = %provider.config.id, error = %err, "rejected BCL logout_token");
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid logout_token.",
            );
        }
    };

    let canonical_issuer = provider.config.issuer_trimmed();
    let jti_expires_at = claims
        .exp
        .and_then(|ts| DateTime::from_timestamp(ts + JWT_CLOCK_SKEW_SECS as i64, 0))
        .unwrap_or_else(|| Utc::now() + Duration::seconds(BCL_JTI_RETENTION_SECS));

    match state
        .record_bcl_jti(canonical_issuer, claims.jti.trim(), jti_expires_at)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Replayed logout_token jti.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed persisting BCL logout_token jti");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed processing logout notification.",
            );
        }
    }

    let mut revoked_sessions = 0u64;
    if let Some(ref sid) = claims.sid
        && !sid.trim().is_empty()
        && let Ok(n) = state
            .revoke_sessions_by_sid(canonical_issuer, sid.trim())
            .await
    {
        revoked_sessions = revoked_sessions.saturating_add(n);
    }

    let mut affected_user_id = None;
    if let Some(ref sub) = claims.sub
        && !sub.trim().is_empty()
    {
        let sub_trimmed = sub.trim();
        if let Ok(IdentityLookupStatus::Enabled(id)) = state
            .lookup_identity_status(canonical_issuer, sub_trimmed)
            .await
        {
            affected_user_id = Some(id.user.user_id);
        }
        if let Ok(n) = state
            .revoke_sessions_by_identity(canonical_issuer, sub_trimmed)
            .await
        {
            revoked_sessions = revoked_sessions.saturating_add(n);
        }
        let _ = state
            .advance_identity_tokens_valid_after(canonical_issuer, sub_trimmed)
            .await;
    }

    state
        .record_auth_audit(
            affected_user_id,
            AuthAuditAction::BackchannelLogout,
            "backchannel-logout",
            Some(provider.config.id_str()),
            None,
            serde_json::json!({
                "revoked_sessions": revoked_sessions,
                "has_sid": claims.sid.is_some(),
                "has_sub": claims.sub.is_some(),
            }),
        )
        .await;

    let mut resp = StatusCode::OK.into_response();
    add_no_store_headers(&mut resp);
    resp
}

// ============================================================================
// Self-Service Invite Redemption (`/invite/{token}`, `POST /invite/accept`)
// ============================================================================

struct InviteSummary {
    username: String,
    display_name: String,
    allowed_issuer: Option<String>,
    expires_at: DateTime<Utc>,
}

async fn lookup_pending_invite_summary(
    state: &OAuthState,
    token_hash: &[u8; 32],
) -> Result<Option<InviteSummary>> {
    #[cfg(test)]
    if let Some(ref lock) = state.test_store {
        let store = lock.read().await;
        let now = Utc::now();
        return Ok(store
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
            }));
    }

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
    .fetch_optional(state.pools.main_pool())
    .await
    .context("failed querying mcp.user_invites")?;

    Ok(row.map(|r| InviteSummary {
        username: r.get("username"),
        display_name: r.get("display_name"),
        allowed_issuer: r.get("allowed_issuer"),
        expires_at: r.get("expires_at"),
    }))
}

async fn invite_get(State(state): State<Arc<OAuthState>>, Path(token): Path<String>) -> Response {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite link",
            "This invite link is malformed.",
        );
    }
    let token_hash = hash_token(trimmed);
    let summary = match lookup_pending_invite_summary(&state, &token_hash).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return error_html_response(
                StatusCode::GONE,
                "Invite expired or unavailable",
                "This invite link is invalid, expired, or has already been redeemed.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed checking invite status");
            return error_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Server error",
                "Unable to load invite details.",
            );
        }
    };

    let eligible_providers: Vec<&Arc<OidcProviderRuntime>> = match summary.allowed_issuer.as_deref()
    {
        Some(allowed) => {
            let canonical = allowed.trim().trim_end_matches('/');
            state
                .providers
                .iter()
                .filter(|p| p.config.issuer_trimmed() == canonical)
                .collect()
        }
        None => state.providers.iter().collect(),
    };
    if eligible_providers.is_empty() {
        return error_html_response(
            StatusCode::FORBIDDEN,
            "Identity provider unavailable",
            "No configured identity provider matches this invite's allowed issuer.",
        );
    }

    let csrf_token = generate_random_token();
    let label = if summary.display_name.trim().is_empty() {
        summary.username.clone()
    } else {
        format!("{} ({})", summary.display_name, summary.username)
    };
    let mut buttons_html = String::new();
    for p in eligible_providers {
        let pid = escape_html(p.config.id_str());
        let pname = escape_html(&p.config.display_name);
        let _ = write!(
            &mut buttons_html,
            r#"<button type="submit" name="provider" value="{pid}" class="btn">Continue with {pname}</button>"#
        );
    }
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Accept lifecontext invite</title><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:64px auto;padding:0 20px;color:#111}}h1{{font-size:1.35rem}}p{{color:#444;line-height:1.5}}.btn{{display:block;width:100%;margin-top:12px;padding:12px 16px;border:0;border-radius:8px;background:#111;color:#fff;font-size:1rem;cursor:pointer}}</style></head><body><h1>Accept lifecontext invite</h1><p>Sign in to link your account for <strong>{}</strong>. Expires {}.</p><form method="post" action="/invite/accept"><input type="hidden" name="token" value="{}"><input type="hidden" name="csrf" value="{}">{}</form></body></html>"#,
        escape_html(&label),
        escape_html(&summary.expires_at.to_rfc3339()),
        escape_html(trimmed),
        escape_html(&csrf_token),
        buttons_html
    );

    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    if let Ok(val) = HeaderValue::from_str(&state.build_invite_csrf_cookie(&csrf_token)) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    add_no_store_headers(&mut resp);
    resp
}

#[derive(Debug, Deserialize)]
struct InviteAcceptForm {
    token: Option<String>,
    csrf: Option<String>,
    provider: Option<String>,
}

async fn invite_accept(
    State(state): State<Arc<OAuthState>>,
    headers: HeaderMap,
    Form(form): Form<InviteAcceptForm>,
) -> Response {
    let clear_csrf = state.build_clear_invite_csrf_cookie();
    let attach_clear = |mut resp: Response| -> Response {
        if let Ok(val) = HeaderValue::from_str(&clear_csrf) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        resp
    };

    let Some(token) = form
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite request",
            "Missing invite token.",
        ));
    };
    let Some(submitted_csrf) = form
        .csrf
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite request",
            "Missing CSRF token.",
        ));
    };
    let Some(cookie_csrf) = extract_cookie(&headers, state.invite_csrf_cookie_name()) else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite request",
            "Missing CSRF cookie. Reload the invite link and try again.",
        ));
    };
    let csrf_ok = cookie_csrf.len() == submitted_csrf.len()
        && bool::from(cookie_csrf.as_bytes().ct_eq(submitted_csrf.as_bytes()));
    if !csrf_ok {
        return attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "CSRF validation failed",
            "Reload the invite link and try again.",
        ));
    }

    let token_hash = hash_token(token);
    let summary = match lookup_pending_invite_summary(&state, &token_hash).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return attach_clear(error_html_response(
                StatusCode::GONE,
                "Invite expired or unavailable",
                "This invite link is invalid, expired, or has already been redeemed.",
            ));
        }
        Err(err) => {
            tracing::error!(error = %err, "failed checking invite on accept");
            return attach_clear(error_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Server error",
                "Unable to process invite.",
            ));
        }
    };

    let provider = match form
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        Some(pid) => match state.resolve_provider(pid) {
            Some(p) => p,
            None => return attach_clear(state.render_unknown_provider_response()),
        },
        None => match summary.allowed_issuer.as_deref() {
            Some(iss) => match state.resolve_provider_by_issuer(iss) {
                Some(p) => p,
                None => {
                    return attach_clear(error_html_response(
                        StatusCode::FORBIDDEN,
                        "Identity provider unavailable",
                        "No configured identity provider matches this invite's allowed issuer.",
                    ));
                }
            },
            None => state.default_provider(),
        },
    };

    if let Some(ref allowed) = summary.allowed_issuer
        && allowed.trim().trim_end_matches('/') != provider.config.issuer_trimmed()
    {
        return attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "Identity provider mismatch",
            "This invite link is restricted to a different identity provider.",
        ));
    }

    match state
        .begin_oidc_browser_tx(
            &provider,
            AuthTransactionPurpose::Invite,
            "/",
            Some(token_hash),
            None,
            false,
        )
        .await
    {
        Ok((authorize_url, set_tx_cookie)) => {
            let mut resp = redirect_found(&authorize_url);
            if let Ok(val) = HeaderValue::from_str(&set_tx_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            attach_clear(resp)
        }
        Err(err) => {
            tracing::error!(error = %err, "failed initiating invite OIDC flow");
            attach_clear(error_html_response(
                StatusCode::BAD_GATEWAY,
                "Identity provider unavailable",
                "Failed to initiate sign-in with identity provider.",
            ))
        }
    }
}

// ============================================================================
// Response & Redirect Utilities
// ============================================================================

fn sanitize_web_return_to(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_WEB_RETURN_TO_LEN
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/\\")
        || trimmed.chars().any(char::is_control)
    {
        return "/".to_string();
    }
    trimmed.to_string()
}

fn redirect_with_error(return_to: &str, message: &str) -> Response {
    let safe = sanitize_web_return_to(return_to);
    let sep = if safe.contains('?') { '&' } else { '?' };
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("err", message);
    let target = format!("{safe}{sep}{}", ser.finish());
    redirect_see_other(&target)
}

fn json_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut resp = (
        status,
        Json(serde_json::json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response();
    add_no_store_headers(&mut resp);
    resp
}

fn error_html_response(status: StatusCode, title: &str, message: &str) -> Response {
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:64px auto;padding:0 20px;color:#111}}h1{{font-size:1.35rem}}p{{color:#444;line-height:1.5}}a{{color:#111}}</style></head><body><h1>{}</h1><p>{}</p><p><a href="/">Return to lifecontext</a></p></body></html>"#,
        escape_html(title),
        escape_html(title),
        escape_html(message)
    );
    let mut resp = (status, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    add_no_store_headers(&mut resp);
    resp
}

fn provider_chooser_html_response(
    title: &str,
    subtitle: &str,
    options: &[(String, String)],
) -> Response {
    let mut links = String::new();
    for (name, href) in options {
        let _ = write!(
            &mut links,
            r#"<a class="btn" href="{}">Continue with {}</a>"#,
            escape_html(href),
            escape_html(name)
        );
    }
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:64px auto;padding:0 20px;color:#111}}h1{{font-size:1.35rem}}p{{color:#444;line-height:1.5}}.btn{{display:block;text-align:center;text-decoration:none;margin-top:12px;padding:12px 16px;border-radius:8px;background:#111;color:#fff;font-size:1rem}}</style></head><body><h1>{}</h1><p>{}</p>{}</body></html>"#,
        escape_html(title),
        escape_html(title),
        escape_html(subtitle),
        links
    );
    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    add_no_store_headers(&mut resp);
    resp
}

fn redirect_found(location: &str) -> Response {
    let Ok(loc) = HeaderValue::from_str(location) else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Invalid redirect target.",
        );
    };
    let mut resp = StatusCode::FOUND.into_response();
    resp.headers_mut().insert(header::LOCATION, loc);
    add_no_store_headers(&mut resp);
    resp
}

fn redirect_see_other(location: &str) -> Response {
    let Ok(loc) = HeaderValue::from_str(location) else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Invalid redirect target.",
        );
    };
    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut().insert(header::LOCATION, loc);
    add_no_store_headers(&mut resp);
    resp
}

fn add_no_store_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}
