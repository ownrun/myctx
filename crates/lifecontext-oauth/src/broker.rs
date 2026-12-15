use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
use jsonwebtoken::{
    Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode,
};
use lifecontext_core::config::{Config, DbRole, OidcProviderConfig, sanitize_actor};
use lifecontext_core::db::{DbPools, IdentityLookupStatus, ProvisionOidcUserParams, UserIdentity};
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::AuthUser;
use lifecontext_core::validated::{
    UserId, Username, derive_username_candidate, sanitize_display_name,
};
use lifecontext_files::security::{escape_html, extract_cookie};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use subtle::ConstantTimeEq as _;
use tokio::sync::RwLock;
use url::{Host, Url};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::store::{
    NewRefreshToken, RegisterClientOutcome, RotateOutcome, find_dynamic_client,
    generate_dcr_client_id, generate_random_token, hash_token, insert_refresh_token,
    register_dynamic_client, revoke_token_by_value, rotate_refresh_token,
    touch_dynamic_client_last_used,
};

pub const SCOPE_LIFECONTEXT: &str = "lifecontext";
pub const SCOPE_OFFLINE_ACCESS: &str = "offline_access";
pub const WEB_SESSION_COOKIE_NAME: &str = "lc_session";
pub const WEB_LOGIN_COOKIE_NAME: &str = "lc_web_login";
const WEB_SESSION_TYP: &str = "sources_session";

/// Typed first-party authentication cookies issued by the OAuth broker.
/// Enforces consistent `__Host-` prefix, `Path=/`, `HttpOnly`, `SameSite`, and `Secure` attributes
/// across every set, read, and clear operation so cookie attributes can never drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthCookie {
    WebSession,
    WebLogin,
    OAuthLogin,
    Consent,
    InviteCsrf,
}

impl AuthCookie {
    pub const fn name(self, is_https: bool) -> &'static str {
        match (self, is_https) {
            (Self::WebSession, true) => "__Host-lc_session",
            (Self::WebSession, false) => WEB_SESSION_COOKIE_NAME,
            (Self::WebLogin, true) => "__Host-lc_web_login",
            (Self::WebLogin, false) => WEB_LOGIN_COOKIE_NAME,
            (Self::OAuthLogin, true) => "__Host-lc_oauth_login",
            (Self::OAuthLogin, false) => "lc_oauth_login",
            (Self::Consent, true) => "__Host-lc_consent",
            (Self::Consent, false) => "lc_consent",
            (Self::InviteCsrf, true) => "__Host-lc_invite_csrf",
            (Self::InviteCsrf, false) => "lc_invite_csrf",
        }
    }

    const fn same_site(self) -> &'static str {
        match self {
            // `SameSite=Lax` blocks 100% of cross-site POSTs (RFC 6265bis) while remaining
            // compatible with WebKit/iOS Safari tainted-origin navigation after the cross-origin
            // redirect from the OIDC provider (`/oauth/callback` -> POST `/oauth/consent`).
            Self::WebSession
            | Self::WebLogin
            | Self::OAuthLogin
            | Self::Consent
            | Self::InviteCsrf => "Lax",
        }
    }

    pub fn build_set(self, is_https: bool, value: &str, max_age_secs: u64) -> String {
        let name = self.name(is_https);
        let same_site = self.same_site();
        let secure = if is_https { "; Secure" } else { "" };
        format!(
            "{name}={value}; HttpOnly; SameSite={same_site}; Path=/; Max-Age={max_age_secs}{secure}"
        )
    }

    pub fn build_clear(self, is_https: bool) -> String {
        self.build_set(is_https, "", 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsentDecision {
    Approve,
    Deny,
}

impl ConsentDecision {
    fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some("approve") => Self::Approve,
            _ => Self::Deny,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OAuthGrantType {
    AuthorizationCode,
    RefreshToken,
}

impl OAuthGrantType {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "authorization_code" => Some(Self::AuthorizationCode),
            "refresh_token" => Some(Self::RefreshToken),
            _ => None,
        }
    }
}

/// Classification of an accepted RFC 7591 Dynamic Client Registration `redirect_uri`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DcrRedirectKind {
    ExactBuiltIn,
    GoogleDedicatedPrefix,
    ConfiguredExact,
    ExtraConfiguredHost,
    LoopbackHttp,
}

const MAX_DCR_BODY_BYTES: usize = 16 * 1024;
const MAX_CONSENT_BODY_BYTES: usize = 4 * 1024;
const MAX_INVITE_BODY_BYTES: usize = 4 * 1024;
const MAX_DCR_REDIRECT_URIS: usize = 8;
const MAX_DCR_REDIRECT_URI_LEN: usize = 512;
const MAX_DCR_CLIENT_NAME_LEN: usize = 128;
const MAX_CLIENT_STATE_LEN: usize = 512;
const MAX_WEB_RETURN_TO_LEN: usize = 1024;
const MAX_OIDC_RESPONSE_BYTES: usize = 256 * 1024;

/// Exact trusted HTTPS redirect URIs permitted for RFC 7591 Dynamic Client Registration
/// (default port 443, no query string, no fragment). Additional exact HTTPS URIs may be
/// configured via `auth.clients[].redirect_uris` or `auth.dcr_allowed_redirect_uris`, and
/// additional trusted hosts via `auth.extra_dcr_hosts`.
const TRUSTED_DCR_HTTPS_REDIRECT_URIS: &[&str] = &[
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
    "https://grok.com/connectors-oauth-exchange-code",
    "https://grok.com/connectors-oauth-exchange-code/",
    "https://www.grok.com/connectors-oauth-exchange-code",
    "https://www.grok.com/connectors-oauth-exchange-code/",
    "https://console.x.ai/connectors-oauth-exchange-code",
    "https://console.x.ai/connectors-oauth-exchange-code/",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chat.openai.com/aip/oauth/callback",
    "https://antigravity.google/oauth/callback",
    "https://gemini.google.com/oauth/callback",
    "https://vertexaisearch.cloud.google.com/oauth-redirect",
];

/// Dedicated Google OAuth redirect hosts that embed a per-connector suffix under `/r/...` or `/a/...`.
const TRUSTED_DCR_GOOGLE_REDIRECT_HOSTS: &[&str] = &[
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
];

const PENDING_AUTH_TTL: StdDuration = StdDuration::from_secs(300);
const PENDING_CONSENT_TTL: StdDuration = StdDuration::from_secs(120);
const INVITE_CSRF_TTL: StdDuration = StdDuration::from_secs(600);
const AUTH_CODE_TTL: StdDuration = StdDuration::from_secs(60);
const MAX_PENDING_AUTH: usize = 500;
const MAX_PENDING_WEB_AUTH: usize = 200;
const MAX_PENDING_CONSENTS: usize = 500;
const MAX_AUTH_CODES: usize = 500;
const MAX_REVOKED_WEB_SESSIONS: usize = 10_000;
const DISCOVERY_CACHE_TTL: StdDuration = StdDuration::from_secs(3600);
const DISCOVERY_REFRESH_COOLDOWN: StdDuration = StdDuration::from_secs(60);
const JWKS_CACHE_TTL: StdDuration = StdDuration::from_secs(600);
const JWKS_REFRESH_COOLDOWN: StdDuration = StdDuration::from_secs(60);
const JWT_CLOCK_SKEW_SECS: u64 = 30;

/// Claims carried by our self-signed 15-minute Ed25519 MCP access tokens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    /// Immutable user UUID (`context.users.id`, validated against `mcp.users_ro`).
    pub sub: UserId,
    /// External OIDC issuer URL (cross-checked against `mcp.user_identities`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc_issuer: Option<String>,
    /// Immutable external OIDC subject (cross-checked against `mcp.user_identities`).
    pub rauthy_sub: String,
    pub aud: Vec<String>,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub scope: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

/// Claims carried by the signed `HttpOnly` browser session cookie for the root web Console (`/`).
/// Uses a distinct `aud` (`<base>/console`) and `typ` so it can never be confused with an `/mcp` JWT.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct WebSessionClaims {
    iss: String,
    sub: UserId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oidc_issuer: Option<String>,
    rauthy_sub: String,
    aud: Vec<String>,
    typ: String,
    csrf: String,
    iat: i64,
    exp: i64,
    jti: String,
}

/// Verified browser session identity for Console routes (`/` and `/api/*`).
#[derive(Debug, Clone)]
pub struct WebSessionUser {
    /// Immutable user UUID (`context.users.id`).
    pub user_id: UserId,
    /// Current live username (`context.users.username`, synced from `mcp.users_ro` on verification).
    pub db_role: DbRole,
    /// Current live display name (`context.users.display_name`, synced on verification).
    pub display_name: String,
    pub oidc_issuer: String,
    pub rauthy_sub: String,
    pub csrf_token: String,
    pub jti: String,
    pub jwt_kid: String,
}

impl WebSessionUser {
    pub fn username(&self) -> &Username {
        &self.db_role
    }
}

#[derive(Debug, Clone)]
enum PendingAuthKind {
    OAuthClient {
        client_id: String,
        client_name: String,
        is_dynamic: bool,
        redirect_uri: String,
        client_state: Option<String>,
        client_code_challenge: String,
        resource: String,
        scope: String,
        binding_nonce_hash: [u8; 32],
    },
    WebSession {
        return_to: String,
        binding_nonce_hash: [u8; 32],
    },
    InviteRedeem {
        token_hash: [u8; 32],
        binding_nonce_hash: [u8; 32],
    },
}

#[derive(Debug, Clone)]
struct PendingConsent {
    client_id: String,
    is_dynamic: bool,
    redirect_uri: String,
    client_state: Option<String>,
    client_code_challenge: String,
    resource: String,
    scope: String,
    oidc_issuer: String,
    rauthy_sub: String,
    user_id: UserId,
    authenticated_at: DateTime<Utc>,
    binding_nonce_hash: [u8; 32],
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct PendingOidcFlow {
    provider_id: String,
    kind: PendingAuthKind,
    upstream_nonce: String,
    upstream_code_verifier: String,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct IssuedAuthCode {
    client_id: String,
    redirect_uri: String,
    client_code_challenge: String,
    resource: String,
    scope: String,
    oidc_issuer: String,
    rauthy_sub: String,
    user_id: UserId,
    authenticated_at: DateTime<Utc>,
    expires_at: Instant,
}

/// Validated OIDC Discovery metadata (`/.well-known/openid-configuration`).
#[derive(Debug, Clone, Deserialize)]
pub struct OidcDiscoveryDoc {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    pub authorization_response_iss_parameter_supported: Option<bool>,
}

/// Summary returned by `probe_oidc_discovery_and_jwks` for `lifecontext-mcp doctor`.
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

#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct TestInvite {
    pub(crate) id: Uuid,
    pub(crate) token_hash: [u8; 32],
    pub(crate) user_id: UserId,
    pub(crate) username: DbRole,
    pub(crate) display_name: String,
    pub(crate) enabled: bool,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) redeemed_at: Option<DateTime<Utc>>,
    pub(crate) revoked_at: Option<DateTime<Utc>>,
}

/// Per-provider OIDC runtime state (configuration, optional confidential client secret,
/// and isolated Discovery + JWKS caches).
struct OidcProviderRuntime {
    config: OidcProviderConfig,
    client_secret: Option<SecretString>,
    discovery: RwLock<DiscoveryCache>,
    jwks: RwLock<JwksCache>,
}

/// Shared OAuth 2.1 broker & Bearer verification state.
pub struct OAuthState {
    config: Arc<Config>,
    pools: DbPools,
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
    jwt_kid: String,
    http_client: reqwest::Client,
    providers: Vec<Arc<OidcProviderRuntime>>,
    providers_by_id: HashMap<String, Arc<OidcProviderRuntime>>,
    bind_legacy_on_discovery: AtomicBool,
    legacy_issuer_bound: AtomicBool,
    pending_auth: RwLock<HashMap<String, PendingOidcFlow>>,
    pending_web_auth: RwLock<HashMap<String, PendingOidcFlow>>,
    pending_consents: RwLock<HashMap<String, PendingConsent>>,
    auth_codes: RwLock<HashMap<String, IssuedAuthCode>>,
    revoked_web_sessions: RwLock<HashMap<String, i64>>,
    #[cfg(test)]
    static_users: Option<RwLock<Vec<UserIdentity>>>,
    #[cfg(test)]
    static_invites: Option<RwLock<Vec<TestInvite>>>,
}

/// Clamp newly minted JWT `iat` strictly past `tokens_valid_after` (at most +1s ahead of wall
/// clock, well inside `JWT_CLOCK_SKEW_SECS`) so immediate re-login in the same second as
/// `revoke_user_sessions` is never falsely rejected while old same-second tokens stay blocked.
fn clamped_iat(now: i64, tokens_valid_after: Option<DateTime<Utc>>) -> i64 {
    match tokens_valid_after {
        Some(cutoff) => now.max(cutoff.timestamp().saturating_add(1)),
        None => now,
    }
}

/// RFC 8410 ASN.1 DER prefix for Ed25519 PKCS#8 v1 PrivateKeyInfo (16 bytes + 32-byte seed).
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// RFC 8410 ASN.1 DER prefix for Ed25519 SubjectPublicKeyInfo (12 bytes + 32-byte public key).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

pub(crate) fn ed25519_pkcs8_der(signing_key: &ed25519_dalek::SigningKey) -> [u8; 48] {
    let mut der = [0u8; 48];
    der[..16].copy_from_slice(&ED25519_PKCS8_PREFIX);
    der[16..].copy_from_slice(&signing_key.to_bytes());
    der
}

pub(crate) fn ed25519_spki_der(verifying_key: &ed25519_dalek::VerifyingKey) -> [u8; 44] {
    let mut der = [0u8; 44];
    der[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
    der[12..].copy_from_slice(verifying_key.as_bytes());
    der
}

#[derive(Debug, Clone)]
struct ResolvedClient {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    actor: String,
    is_dynamic: bool,
}

impl ResolvedClient {
    fn allows_redirect_uri(&self, uri: &str) -> bool {
        self.redirect_uris.iter().any(|allowed| allowed == uri)
    }
}

impl OAuthState {
    pub fn new(
        config: Arc<Config>,
        pools: DbPools,
        signing_key: ed25519_dalek::SigningKey,
    ) -> Result<Self> {
        let pkcs8_der = ed25519_pkcs8_der(&signing_key);
        let encoding_key = EncodingKey::from_ed_der(&pkcs8_der);

        // Derive public key from the Ed25519 signing key for local JWT verification.
        let verifying_key = signing_key.verifying_key();
        let spki_der = ed25519_spki_der(&verifying_key);
        let decoding_key = DecodingKey::from_ed_der(verifying_key.as_bytes());

        // Short deterministic key ID from SPKI SHA-256 fingerprint (no secret material).
        let spki_hash = Sha256::digest(spki_der);
        let jwt_kid = URL_SAFE_NO_PAD.encode(&spki_hash[..8]);

        let http_client = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build reqwest client for OIDC")?;

        let raw_providers = config.auth.oidc_providers();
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
            encoding_key,
            decoding_key,
            jwt_kid,
            http_client,
            providers,
            providers_by_id,
            bind_legacy_on_discovery: AtomicBool::new(false),
            legacy_issuer_bound: AtomicBool::new(false),
            pending_auth: RwLock::new(HashMap::new()),
            pending_web_auth: RwLock::new(HashMap::new()),
            pending_consents: RwLock::new(HashMap::new()),
            auth_codes: RwLock::new(HashMap::new()),
            revoked_web_sessions: RwLock::new(HashMap::new()),
            #[cfg(test)]
            static_users: None,
            #[cfg(test)]
            static_invites: None,
        })
    }

    /// Returns `true` when more than one OIDC identity provider is configured.
    pub fn has_multiple_providers(&self) -> bool {
        self.providers.len() > 1
    }

    /// Returns `true` if `provider_id` matches a configured OIDC provider.
    pub fn has_provider(&self, provider_id: &str) -> bool {
        self.resolve_provider(provider_id).is_some()
    }

    fn resolve_provider(&self, provider_id: &str) -> Option<Arc<OidcProviderRuntime>> {
        let key = provider_id.trim().to_ascii_lowercase();
        self.providers_by_id.get(&key).cloned()
    }

    fn default_provider(&self) -> Arc<OidcProviderRuntime> {
        Arc::clone(&self.providers[0])
    }

    /// Enable one-time `mcp.bind_legacy_issuer(canonical_issuer)` after OIDC Discovery verifies
    /// the configured issuer. Must ONLY be called by `serve` (never `doctor`).
    pub fn enable_legacy_issuer_binding(&self) {
        self.bind_legacy_on_discovery.store(true, Ordering::Release);
    }

    /// Construct an `OAuthState` with an in-memory user list for offline unit tests (no Postgres).
    #[cfg(test)]
    pub(crate) fn with_test_users(
        config: Arc<Config>,
        pools: DbPools,
        signing_key: ed25519_dalek::SigningKey,
        users: Vec<UserIdentity>,
    ) -> Result<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut state = Self::new(config, pools, signing_key)?;
        state.static_users = Some(RwLock::new(users));
        Ok(state)
    }

    /// Rename a test user in memory while preserving its immutable `user_id`.
    #[cfg(test)]
    pub(crate) async fn rename_test_user(
        &self,
        user_id: UserId,
        new_username: DbRole,
        new_display_name: &str,
    ) {
        if let Some(ref lock) = self.static_users {
            let mut users = lock.write().await;
            for entry in users.iter_mut() {
                if entry.user.user_id == user_id {
                    entry.user.username = new_username.clone();
                    entry.user.display_name = new_display_name.to_string();
                }
            }
        }
    }

    /// Attach an in-memory invite list for offline unit tests.
    #[cfg(test)]
    pub(crate) fn set_test_invites(&mut self, invites: Vec<TestInvite>) {
        self.static_invites = Some(RwLock::new(invites));
    }

    async fn lookup_identity_status(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<IdentityLookupStatus> {
        #[cfg(test)]
        if let Some(ref lock) = self.static_users {
            let users = lock.read().await;
            return Ok(
                match users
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
        if let Some(ref lock) = self.static_users {
            let users = lock.read().await;
            return Ok(users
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

    pub fn config(&self) -> &Config {
        &self.config
    }

    async fn resolve_client(&self, client_id: &str) -> Result<Option<ResolvedClient>> {
        if let Some(static_client) = self.config.auth.find_client(client_id) {
            return Ok(Some(ResolvedClient {
                client_id: static_client.client_id.clone(),
                client_name: static_client.client_id.clone(),
                redirect_uris: static_client.redirect_uris.clone(),
                actor: static_client.sanitized_actor(),
                is_dynamic: false,
            }));
        }

        #[cfg(test)]
        if self.static_users.is_some() {
            return Ok(None);
        }

        let dyn_client = find_dynamic_client(self.pools.main_pool(), client_id)
            .await
            .map_err(|e| anyhow!("failed querying mcp.oauth_clients: {e}"))?;

        Ok(dyn_client.map(|c| {
            let display_name = if c.client_name.trim().is_empty() {
                c.client_id.clone()
            } else {
                c.client_name.clone()
            };
            ResolvedClient {
                client_id: c.client_id,
                client_name: display_name,
                redirect_uris: c.redirect_uris,
                actor: sanitize_actor(&c.actor),
                is_dynamic: true,
            }
        }))
    }

    /// Mint a 15-minute self-signed Ed25519 access token for an authenticated user & client.
    pub fn mint_access_token(
        &self,
        user_id: UserId,
        rauthy_sub: &str,
        client_id: &str,
        scope: &str,
    ) -> Result<String> {
        self.mint_access_token_with_actor(
            user_id,
            self.config.auth.rauthy_issuer_trimmed(),
            rauthy_sub,
            client_id,
            None,
            scope,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mint_access_token_with_actor(
        &self,
        user_id: UserId,
        oidc_issuer: &str,
        rauthy_sub: &str,
        client_id: &str,
        actor: Option<String>,
        scope: &str,
        tokens_valid_after: Option<DateTime<Utc>>,
    ) -> Result<String> {
        let iat = clamped_iat(Utc::now().timestamp(), tokens_valid_after);
        let exp = iat + self.config.auth.access_token_ttl_secs as i64;
        let claims = AccessTokenClaims {
            iss: self.config.server.public_base_url_trimmed().to_string(),
            sub: user_id,
            oidc_issuer: Some(oidc_issuer.to_string()),
            rauthy_sub: rauthy_sub.to_string(),
            aud: vec![self.config.server.mcp_resource_uri()],
            client_id: client_id.to_string(),
            actor,
            scope: scope.to_string(),
            iat,
            exp,
            jti: Uuid::now_v7().to_string(),
        };

        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.jwt_kid.clone());

        encode(&header, &claims, &self.encoding_key).context("failed to sign Ed25519 access token")
    }

    /// Verify an Ed25519 Bearer JWT and resolve an enabled `AuthUser` from PostgreSQL `mcp.user_identities JOIN mcp.users_ro`.
    pub async fn verify_access_token(&self, token: &str) -> Result<AuthUser> {
        let header = decode_header(token).context("malformed JWT header")?;
        if header.alg != Algorithm::EdDSA {
            return Err(anyhow!("unsupported JWT algorithm {:?}", header.alg));
        }

        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.leeway = JWT_CLOCK_SKEW_SECS;
        validation.validate_nbf = true;
        validation.set_issuer(&[self.config.server.public_base_url_trimmed()]);
        validation.set_audience(&[self.config.server.mcp_resource_uri()]);
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);

        let data = decode::<AccessTokenClaims>(token, &self.decoding_key, &validation)
            .context("invalid or expired JWT")?;
        let claims = data.claims;

        if !scope_contains(&claims.scope, SCOPE_LIFECONTEXT) {
            return Err(anyhow!("JWT missing required scope {SCOPE_LIFECONTEXT}"));
        }

        let oidc_issuer = claims
            .oidc_issuer
            .as_deref()
            .unwrap_or_else(|| self.config.auth.rauthy_issuer_trimmed());
        let identity = self
            .lookup_user_identity(claims.sub, oidc_issuer, &claims.rauthy_sub)
            .await?
            .ok_or_else(|| {
                anyhow!(
                    "JWT subject user is disabled or identity is not linked in mcp.user_identities"
                )
            })?;

        if let Some(cutoff) = identity.user.tokens_valid_after
            && claims.iat <= cutoff.timestamp()
        {
            return Err(anyhow!("access token invalidated by tokens_valid_after"));
        }

        let base_actor = claims
            .actor
            .as_deref()
            .map(sanitize_actor)
            .or_else(|| {
                self.config
                    .auth
                    .find_client(&claims.client_id)
                    .map(|c| c.sanitized_actor())
            })
            .unwrap_or_else(|| {
                if claims.client_id.starts_with("dcr_") {
                    "mcp-dcr".to_string()
                } else {
                    sanitize_actor(&claims.client_id)
                }
            });
        let actor = format_audit_actor(&base_actor, &claims.client_id);

        Ok(AuthUser {
            user_id: identity.user.user_id,
            rauthy_sub: identity.subject,
            db_role: identity.user.username,
            client_id: claims.client_id,
            actor,
            scope: claims.scope,
        })
    }

    /// Start an OIDC PKCE browser login flow using the default provider, returning
    /// `(authorize_url, set_cookie_header)` (reuses `/oauth/callback` and binds the flow
    /// to the initiating browser via `lc_web_login`).
    pub async fn begin_web_login(&self, return_to: &str) -> Result<(String, String)> {
        let provider = self.default_provider();
        self.begin_web_login_with_runtime(&provider, return_to)
            .await
    }

    /// Start an OIDC PKCE browser login flow for a specific configured `provider_id`.
    pub async fn begin_web_login_for_provider(
        &self,
        provider_id: &str,
        return_to: &str,
    ) -> Result<(String, String)> {
        let provider = self
            .resolve_provider(provider_id)
            .ok_or_else(|| anyhow!("unknown OIDC provider: {provider_id}"))?;
        self.begin_web_login_with_runtime(&provider, return_to)
            .await
    }

    async fn begin_web_login_with_runtime(
        &self,
        provider: &OidcProviderRuntime,
        return_to: &str,
    ) -> Result<(String, String)> {
        let safe_return = sanitize_web_return_to(return_to);
        let doc = self.discover_oidc_provider(provider).await?;

        let upstream_state = generate_random_token();
        let upstream_nonce = generate_random_token();
        let upstream_code_verifier = generate_random_token();
        let upstream_code_challenge = compute_pkce_s256(&upstream_code_verifier);
        let binding_nonce = generate_random_token();
        let binding_nonce_hash = hash_token(&binding_nonce);

        self.insert_pending_web_auth(
            upstream_state.clone(),
            PendingOidcFlow {
                provider_id: provider.config.id.as_str().to_string(),
                kind: PendingAuthKind::WebSession {
                    return_to: safe_return,
                    binding_nonce_hash,
                },
                upstream_nonce: upstream_nonce.clone(),
                upstream_code_verifier,
                expires_at: Instant::now() + PENDING_AUTH_TTL,
            },
        )
        .await;

        let url = self.build_oidc_authorize_url(
            &provider.config,
            &doc.authorization_endpoint,
            &upstream_state,
            &upstream_nonce,
            &upstream_code_challenge,
        )?;
        let set_cookie = self.build_web_login_cookie(&binding_nonce);
        Ok((url.into(), set_cookie))
    }

    /// Render the self-contained HTML provider-chooser page for Console `/login` when multiple
    /// OIDC providers are configured and `?provider=` was omitted.
    pub fn render_web_provider_chooser_response(&self, return_to: &str) -> Response {
        let safe_return = sanitize_web_return_to(return_to);
        let options: Vec<(String, String)> = self
            .providers
            .iter()
            .map(|p| {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                ser.append_pair("provider", p.config.id.as_str());
                if safe_return != "/" {
                    ser.append_pair("return_to", &safe_return);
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
        invite_error_html_response(
            StatusCode::BAD_REQUEST,
            "Unknown identity provider",
            "The requested identity provider is not configured on this server.",
        )
    }

    async fn insert_pending_web_auth(&self, upstream_state: String, entry: PendingOidcFlow) {
        let mut pending = self.pending_web_auth.write().await;
        let now = Instant::now();
        pending.retain(|_, v| v.expires_at > now);
        while pending.len() >= MAX_PENDING_WEB_AUTH {
            if let Some(oldest_key) = pending
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
            {
                pending.remove(&oldest_key);
            } else {
                break;
            }
        }
        pending.insert(upstream_state, entry);
    }

    fn build_oidc_authorize_url(
        &self,
        provider: &OidcProviderConfig,
        authorization_endpoint: &str,
        upstream_state: &str,
        upstream_nonce: &str,
        upstream_code_challenge: &str,
    ) -> Result<Url> {
        let issuer = self.config.server.public_base_url_trimmed();
        let broker_callback = format!("{issuer}/oauth/callback");
        let scopes = provider.scopes_param();
        let mut url = Url::parse(authorization_endpoint)
            .context("invalid OIDC authorization_endpoint URL")?;
        url.query_pairs_mut()
            .append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", &broker_callback)
            .append_pair("response_type", "code")
            .append_pair("scope", &scopes)
            .append_pair("state", upstream_state)
            .append_pair("nonce", upstream_nonce)
            .append_pair("code_challenge", upstream_code_challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url)
    }

    fn is_https(&self) -> bool {
        self.config
            .server
            .public_base_url_trimmed()
            .starts_with("https://")
    }

    pub fn cookie_name(&self, cookie: AuthCookie) -> &'static str {
        cookie.name(self.is_https())
    }

    /// Cookie name for the `/sources` session cookie (`__Host-lc_session` on HTTPS, `lc_session` on HTTP).
    pub fn web_session_cookie_name(&self) -> &'static str {
        self.cookie_name(AuthCookie::WebSession)
    }

    /// Cookie name for the `/sources/login` CSRF binding cookie.
    pub fn web_login_cookie_name(&self) -> &'static str {
        self.cookie_name(AuthCookie::WebLogin)
    }

    /// Cookie name for the `/oauth/authorize` CSRF binding cookie.
    pub fn oauth_login_cookie_name(&self) -> &'static str {
        self.cookie_name(AuthCookie::OAuthLogin)
    }

    /// Cookie name for the `/oauth/consent` CSRF binding cookie.
    pub fn oauth_consent_cookie_name(&self) -> &'static str {
        self.cookie_name(AuthCookie::Consent)
    }

    /// Cookie name for the `/invite/{token}` -> `POST /invite/accept` double-submit CSRF cookie.
    pub fn invite_csrf_cookie_name(&self) -> &'static str {
        self.cookie_name(AuthCookie::InviteCsrf)
    }

    /// Format the `Set-Cookie` header value for the 300s OAuth login CSRF binding cookie.
    pub fn build_web_login_cookie(&self, nonce: &str) -> String {
        AuthCookie::WebLogin.build_set(self.is_https(), nonce, PENDING_AUTH_TTL.as_secs())
    }

    /// Format a `Set-Cookie` header value that immediately clears the web login binding cookie.
    pub fn build_clear_web_login_cookie(&self) -> String {
        AuthCookie::WebLogin.build_clear(self.is_https())
    }

    fn build_oauth_login_cookie(&self, nonce: &str) -> String {
        AuthCookie::OAuthLogin.build_set(self.is_https(), nonce, PENDING_AUTH_TTL.as_secs())
    }

    fn build_clear_oauth_login_cookie(&self) -> String {
        AuthCookie::OAuthLogin.build_clear(self.is_https())
    }

    fn build_oauth_consent_cookie(&self, nonce: &str) -> String {
        AuthCookie::Consent.build_set(self.is_https(), nonce, PENDING_CONSENT_TTL.as_secs())
    }

    fn build_clear_oauth_consent_cookie(&self) -> String {
        AuthCookie::Consent.build_clear(self.is_https())
    }

    fn build_invite_csrf_cookie(&self, csrf_token: &str) -> String {
        AuthCookie::InviteCsrf.build_set(self.is_https(), csrf_token, INVITE_CSRF_TTL.as_secs())
    }

    fn build_clear_invite_csrf_cookie(&self) -> String {
        AuthCookie::InviteCsrf.build_clear(self.is_https())
    }

    /// Non-secret Ed25519 JWT signing key ID (`kid`) used for access & web session tokens.
    pub fn jwt_kid(&self) -> &str {
        &self.jwt_kid
    }

    fn has_static_test_users(&self) -> bool {
        #[cfg(test)]
        {
            self.static_users.is_some()
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    /// Mint a signed Ed25519 browser session token for the Console (`/`).
    pub fn mint_web_session_token(&self, user_id: UserId, rauthy_sub: &str) -> Result<String> {
        self.mint_web_session_token_with_jti(user_id, rauthy_sub)
            .map(|(tok, _)| tok)
    }

    /// Mint a signed Ed25519 browser session token for the Console (`/`), returning `(token, jti)`.
    pub fn mint_web_session_token_with_jti(
        &self,
        user_id: UserId,
        rauthy_sub: &str,
    ) -> Result<(String, String)> {
        self.mint_web_session_token_with_cutoff(
            user_id,
            self.config.auth.rauthy_issuer_trimmed(),
            rauthy_sub,
            None,
        )
    }

    pub fn mint_web_session_token_with_cutoff(
        &self,
        user_id: UserId,
        oidc_issuer: &str,
        rauthy_sub: &str,
        tokens_valid_after: Option<DateTime<Utc>>,
    ) -> Result<(String, String)> {
        let iat = clamped_iat(Utc::now().timestamp(), tokens_valid_after);
        let exp = iat + self.config.sources.session_ttl_secs as i64;
        let base = self.config.server.public_base_url_trimmed();
        let jti = Uuid::now_v7().to_string();
        let claims = WebSessionClaims {
            iss: base.to_string(),
            sub: user_id,
            oidc_issuer: Some(oidc_issuer.to_string()),
            rauthy_sub: rauthy_sub.to_string(),
            aud: vec![format!("{base}/console")],
            typ: WEB_SESSION_TYP.to_string(),
            csrf: generate_random_token(),
            iat,
            exp,
            jti: jti.clone(),
        };
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(self.jwt_kid.clone());
        let token = encode(&header, &claims, &self.encoding_key)
            .context("failed to sign web session token")?;
        Ok((token, jti))
    }

    /// Format the `Set-Cookie` header value for a root Console (`Path=/`) browser session.
    pub fn build_web_session_cookie(&self, token: &str) -> String {
        AuthCookie::WebSession.build_set(
            self.is_https(),
            token,
            self.config.sources.session_ttl_secs,
        )
    }

    /// Format a `Set-Cookie` header value that immediately expires the root Console (`Path=/`) session cookie.
    pub fn build_clear_web_session_cookie(&self) -> String {
        AuthCookie::WebSession.build_clear(self.is_https())
    }

    /// Format a `Set-Cookie` header value that clears any legacy `Path=/sources` `lc_session` cookie.
    pub fn build_clear_legacy_web_session_cookie(&self) -> String {
        let secure = if self.is_https() { "; Secure" } else { "" };
        format!("lc_session=; HttpOnly; SameSite=Lax; Path=/sources; Max-Age=0{secure}")
    }

    fn decode_web_session_claims(&self, token: &str) -> Result<WebSessionClaims> {
        let header = decode_header(token).context("malformed session cookie header")?;
        if header.alg != Algorithm::EdDSA {
            return Err(anyhow!("unsupported session JWT algorithm"));
        }

        let base = self.config.server.public_base_url_trimmed();
        let console_aud = format!("{base}/console");
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.leeway = JWT_CLOCK_SKEW_SECS;
        validation.validate_nbf = true;
        validation.set_issuer(&[base]);
        validation.set_audience(&[console_aud.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);

        let data = decode::<WebSessionClaims>(token, &self.decoding_key, &validation)
            .context("invalid or expired session cookie")?;
        let claims = data.claims;

        if claims.typ != WEB_SESSION_TYP {
            return Err(anyhow!("invalid session token type"));
        }

        Ok(claims)
    }

    /// Revoke a valid `/sources` session JWT by recording its `jti` until expiration (+ clock skew).
    pub async fn revoke_web_session_token(&self, token: &str) {
        let Ok(claims) = self.decode_web_session_claims(token) else {
            return;
        };
        let now = Utc::now().timestamp();
        let retain_until = claims.exp.saturating_add(JWT_CLOCK_SKEW_SECS as i64);
        let mut revoked = self.revoked_web_sessions.write().await;
        revoked.retain(|_, &mut exp| exp > now);
        while revoked.len() >= MAX_REVOKED_WEB_SESSIONS {
            if let Some(oldest_key) = revoked
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                revoked.remove(&oldest_key);
            } else {
                break;
            }
        }
        revoked.insert(claims.jti, retain_until);
    }

    /// Verify a Console session cookie JWT and re-verify live `mcp.user_identities` + `mcp.users_ro` membership.
    pub async fn verify_web_session_token(&self, token: &str) -> Result<WebSessionUser> {
        let claims = self.decode_web_session_claims(token)?;

        {
            let now = Utc::now().timestamp();
            let revoked = self.revoked_web_sessions.read().await;
            if revoked.get(&claims.jti).is_some_and(|&exp| exp > now) {
                return Err(anyhow!("session token has been revoked"));
            }
        }

        let oidc_issuer = claims
            .oidc_issuer
            .as_deref()
            .unwrap_or_else(|| self.config.auth.rauthy_issuer_trimmed());
        let identity = self
            .lookup_user_identity(claims.sub, oidc_issuer, &claims.rauthy_sub)
            .await?
            .ok_or_else(|| {
                anyhow!("session user is disabled or identity is unlinked from mcp.user_identities")
            })?;

        if let Some(cutoff) = identity.user.tokens_valid_after
            && claims.iat <= cutoff.timestamp()
        {
            return Err(anyhow!("session token invalidated by tokens_valid_after"));
        }

        Ok(WebSessionUser {
            user_id: identity.user.user_id,
            db_role: identity.user.username,
            display_name: identity.user.display_name,
            oidc_issuer: identity.issuer,
            rauthy_sub: identity.subject,
            csrf_token: claims.csrf,
            jti: claims.jti,
            jwt_kid: self.jwt_kid.clone(),
        })
    }

    /// Fetch or return cached OIDC Discovery metadata for the default provider.
    pub async fn discover_oidc(&self) -> Result<OidcDiscoveryDoc> {
        let provider = self.default_provider();
        self.discover_oidc_provider(&provider).await
    }

    /// Attempt OIDC Discovery across every configured provider (for startup warm-up).
    pub async fn discover_all_oidc_providers(
        &self,
    ) -> Vec<(String, String, Result<OidcDiscoveryDoc>)> {
        let mut out = Vec::with_capacity(self.providers.len());
        for provider in &self.providers {
            let res = self.discover_oidc_provider(provider).await;
            out.push((
                provider.config.id.as_str().to_string(),
                provider.config.issuer_trimmed().to_string(),
                res,
            ));
        }
        out
    }

    /// Fetch or return cached OIDC Discovery metadata (`<issuer>/.well-known/openid-configuration`)
    /// for a specific provider, enforcing issuer equality, no-redirect, `<= 256 KiB` body cap,
    /// and SSRF URL guards.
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
            self.maybe_bind_legacy_issuer(&doc).await;
            return Ok(doc);
        }

        let doc = {
            let mut cache = provider.discovery.write().await;
            if let (Some(doc), Some(fetched_at)) = (&cache.doc, cache.fetched_at)
                && fetched_at.elapsed() < DISCOVERY_CACHE_TTL
            {
                doc.clone()
            } else if let Some(last_attempt) = cache.last_refresh_attempt
                && last_attempt.elapsed() < DISCOVERY_REFRESH_COOLDOWN
                && let Some(doc) = &cache.doc
            {
                doc.clone()
            } else {
                cache.last_refresh_attempt = Some(Instant::now());
                let fetched = fetch_oidc_discovery(&self.http_client, &provider.config).await?;
                cache.doc = Some(fetched.clone());
                cache.fetched_at = Some(Instant::now());
                fetched
            }
        };

        self.maybe_bind_legacy_issuer(&doc).await;
        Ok(doc)
    }

    async fn maybe_bind_legacy_issuer(&self, doc: &OidcDiscoveryDoc) {
        if !self.bind_legacy_on_discovery.load(Ordering::Acquire)
            || self.legacy_issuer_bound.load(Ordering::Acquire)
            || self.has_static_test_users()
        {
            return;
        }
        // Only auto-bind '__legacy__' rows when exactly one OIDC provider is configured;
        // with multiple providers we must not guess which issuer owns legacy rows.
        if self.providers.len() != 1 {
            if !self.legacy_issuer_bound.swap(true, Ordering::AcqRel) {
                tracing::warn!(
                    provider_count = self.providers.len(),
                    "skipping automatic '__legacy__' OIDC issuer binding because multiple OIDC providers are configured"
                );
            }
            return;
        }
        let canonical_issuer = doc.issuer.trim_end_matches('/');
        match self.pools.bind_legacy_issuer(canonical_issuer).await {
            Ok(rebound) => {
                self.legacy_issuer_bound.store(true, Ordering::Release);
                if rebound > 0 {
                    tracing::info!(
                        rebound_rows = rebound,
                        issuer = %canonical_issuer,
                        "bound legacy OIDC issuer sentinel to verified OIDC issuer"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    issuer = %canonical_issuer,
                    "failed binding legacy OIDC issuer sentinel after discovery"
                );
            }
        }
    }

    /// Fetch or return a cached OIDC decoding key matching `(kid, header_alg)` from the discovered
    /// `jwks_uri` of `provider`, enforcing `EdDSA`/`ES256`/`RS256` allowlist, `use`, `alg`, and
    /// `kty`/`crv` checks.
    async fn get_oidc_decoding_key(
        &self,
        provider: &OidcProviderRuntime,
        jwks_uri: &str,
        kid: &str,
        header_alg: Algorithm,
    ) -> Result<DecodingKey> {
        // 1. Check fresh cache first (iterating all JWKs matching `kid`).
        {
            let cache = provider.jwks.read().await;
            if let (Some(jwks), Some(fetched_at)) = (&cache.jwks, cache.fetched_at)
                && fetched_at.elapsed() < JWKS_CACHE_TTL
                && let Some(res) = find_matching_jwk_for_algorithm(jwks, kid, header_alg)
            {
                return res;
            }
        }

        // 2. Refresh if cache is missing, expired, or cooldown allows an unknown-kid refresh.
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

    /// Verify an OIDC `id_token` (`EdDSA`/`ES256`/`RS256`, `iss`, `aud`/`azp`, `exp`, `nbf`, `nonce`)
    /// strictly against `provider` (RFC 9207 cross-provider mix-up protection) and return `(claims, kid)`.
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

        // Pass ONLY the single verified algorithm to Validation::new(header.alg).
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

        // OIDC Core Section 3.1.3.7: `aud` MUST contain `client_id`; if `aud` contains multiple
        // audiences, `azp` MUST match `client_id`. If `azp` is present, it must also match.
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
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    name: Option<String>,
    aud: AudClaim,
    azp: Option<String>,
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
struct OidcTokenResponse {
    id_token: Option<String>,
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

/// Validate a JWK against an allowlisted JWT header algorithm (`EdDSA`, `ES256`, `RS256`).
/// Rejects `use != "sig"` (blocks `"enc"` keys), `key_ops` missing `"verify"`, `jwk.alg != header_alg`,
/// and mismatched `kty`/`crv`.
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

/// Inspect all JWKs matching `kid` in `jwks` so an IdP that publishes both `"enc"` and `"sig"`
/// keys sharing the same thumbprint `kid` resolves cleanly to the valid signature key.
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

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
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
                "{label} must use https:// (loopback http:// is permitted only when auth.oidc.issuer is loopback http://): {raw}"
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

/// Rewrite `(scheme, host, port)` of a discovered OIDC backend URL to `provider.internal_url`
/// while preserving its path prefix (e.g. `/auth/v1`, `/realms/<r>`, `/application/o/<app>`).
/// Rewriting and `forward_public_host` headers are applied ONLY when `target_raw` shares the
/// exact same origin as `provider.issuer`.
pub(crate) fn rewrite_oidc_backend_url_for_provider(
    target_raw: &str,
    provider: &OidcProviderConfig,
) -> Result<(Url, bool)> {
    let issuer_url =
        Url::parse(provider.issuer_trimmed()).context("invalid auth.oidc.issuer URL")?;
    let target_url = validate_oidc_endpoint_url(
        target_raw,
        "OIDC endpoint",
        &issuer_url,
        provider.internal_url.is_some(),
    )?;

    if let Some(ref raw_internal) = provider.internal_url {
        if same_origin(&target_url, &issuer_url) {
            let internal_url =
                Url::parse(raw_internal).context("invalid auth.oidc.internal_url")?;
            let mut rewritten = target_url.clone();
            rewritten
                .set_scheme(internal_url.scheme())
                .map_err(|()| anyhow!("failed rewriting scheme for OIDC internal_url"))?;
            let internal_host = internal_url
                .host_str()
                .context("auth.oidc.internal_url missing host")?;
            rewritten
                .set_host(Some(internal_host))
                .context("failed rewriting host for OIDC internal_url")?;
            rewritten
                .set_port(internal_url.port())
                .map_err(|()| anyhow!("failed rewriting port for OIDC internal_url"))?;
            return Ok((rewritten, provider.forward_public_host));
        }
        // Third-party origin: never rewrite to internal_url, never forward public Host.
        return Ok((target_url, false));
    }

    Ok((target_url, false))
}

/// Backwards-compatible wrapper rewriting a backend URL for the primary configured OIDC provider.
#[cfg(test)]
pub(crate) fn rewrite_oidc_backend_url(target_raw: &str, config: &Config) -> Result<(Url, bool)> {
    rewrite_oidc_backend_url_for_provider(target_raw, config.auth.default_oidc_provider())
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

    let issuer_url = Url::parse(expected_issuer).context("invalid auth.oidc.issuer URL")?;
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

    Ok(doc)
}

fn apply_oidc_token_client_auth(
    mut req: reqwest::RequestBuilder,
    form: &mut url::form_urlencoded::Serializer<'_, String>,
    provider: &OidcProviderConfig,
    client_secret: Option<&SecretString>,
    doc: &OidcDiscoveryDoc,
) -> reqwest::RequestBuilder {
    if let Some(secret) = client_secret {
        let use_basic = match doc.token_endpoint_auth_methods_supported.as_deref() {
            None => true,
            Some(methods) => {
                methods.iter().any(|m| m == "client_secret_basic")
                    || !methods.iter().any(|m| m == "client_secret_post")
            }
        };
        if use_basic {
            let enc_id: String =
                url::form_urlencoded::byte_serialize(provider.client_id.as_bytes()).collect();
            let enc_secret: Zeroizing<String> = Zeroizing::new(
                url::form_urlencoded::byte_serialize(secret.expose_secret().as_bytes()).collect(),
            );
            let raw_creds = Zeroizing::new(format!("{enc_id}:{}", enc_secret.as_str()));
            let creds = Zeroizing::new(STANDARD.encode(raw_creds.as_bytes()));
            let auth_value = Zeroizing::new(format!("Basic {}", creds.as_str()));
            req = req.header(header::AUTHORIZATION, auth_value.as_str());
        } else {
            form.append_pair("client_id", provider.client_id.as_str());
            form.append_pair("client_secret", secret.expose_secret());
        }
    } else {
        form.append_pair("client_id", provider.client_id.as_str());
    }
    req
}

/// Format `AuthUser.actor` recorded in `lifecontext.actor` (`context.audit_log` / `vault.secret_versions`).
///
/// Static clients keep their sanitized actor (e.g. `claude-mcp`); dynamic (DCR) clients (`dcr_*`)
/// append the non-secret 12-char client_id prefix (`<actor>:<dcr_prefix>`, capped at 64 chars).
pub(crate) fn format_audit_actor(base_actor: &str, client_id: &str) -> String {
    let base = sanitize_actor(base_actor);
    if client_id.starts_with("dcr_") {
        let prefix: String = client_id
            .chars()
            .take(12)
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .collect();
        if !prefix.is_empty() {
            let max_base = 64usize.saturating_sub(1 + prefix.len());
            let trimmed_base: String = base.chars().take(max_base).collect();
            return format!("{trimmed_base}:{prefix}");
        }
    }
    base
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

/// Standalone OIDC Discovery & JWKS reachability probe for the default configured OIDC provider.
pub async fn probe_oidc_discovery_and_jwks(config: &Config) -> Result<OidcProbeSummary> {
    probe_oidc_provider_discovery_and_jwks(config.auth.default_oidc_provider()).await
}

/// Backwards-compatible wrapper for `probe_oidc_discovery_and_jwks` returning supported key count.
pub async fn probe_rauthy_jwks(config: &Config) -> Result<usize> {
    Ok(probe_oidc_discovery_and_jwks(config)
        .await?
        .supported_sig_keys)
}

/// Build the Axum router serving RFC 9728 / RFC 8414 metadata and the OAuth 2.1 broker endpoints.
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
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/oauth/authorize", get(oauth_authorize))
        .route("/oauth/callback", get(oauth_callback))
        .route(
            "/oauth/consent",
            post(oauth_consent).layer(DefaultBodyLimit::max(MAX_CONSENT_BODY_BYTES)),
        )
        .route("/oauth/token", post(oauth_token))
        .route("/oauth/revoke", post(oauth_revoke))
        .route(
            "/oauth/register",
            post(oauth_register).layer(DefaultBodyLimit::max(MAX_DCR_BODY_BYTES)),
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

/// Axum middleware enforcing Ed25519 Bearer JWT auth on `/mcp` and injecting `AuthUser`.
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
        .filter(|t| !t.is_empty());

    let Some(token) = token else {
        return unauthorized_response(&state.config);
    };

    match state.verify_access_token(token).await {
        Ok(auth_user) => {
            req.extensions_mut().insert(auth_user);
            next.run(req).await
        }
        Err(err) => {
            tracing::debug!(error = %err, "bearer token rejected");
            unauthorized_response(&state.config)
        }
    }
}

/// Format the RFC 9728 / RFC 6750 `WWW-Authenticate` challenge header value.
pub fn www_authenticate_header(config: &Config) -> String {
    format!(
        r#"Bearer realm="lifecontext", resource_metadata="{}/.well-known/oauth-protected-resource", scope="{SCOPE_LIFECONTEXT} {SCOPE_OFFLINE_ACCESS}""#,
        config.server.public_base_url_trimmed()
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

#[derive(Serialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    scopes_supported: Vec<&'static str>,
    bearer_methods_supported: Vec<&'static str>,
    resource_name: &'static str,
}

async fn protected_resource_metadata(State(state): State<Arc<OAuthState>>) -> Response {
    let base = state.config.server.public_base_url_trimmed().to_string();
    let body = ProtectedResourceMetadata {
        resource: state.config.server.mcp_resource_uri(),
        authorization_servers: vec![base],
        scopes_supported: vec![SCOPE_LIFECONTEXT, SCOPE_OFFLINE_ACCESS],
        bearer_methods_supported: vec!["header"],
        resource_name: "lifecontext",
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    add_no_store_headers(&mut resp);
    resp
}

#[derive(Serialize)]
struct AuthorizationServerMetadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    revocation_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_endpoint: Option<String>,
    response_types_supported: Vec<&'static str>,
    grant_types_supported: Vec<&'static str>,
    code_challenge_methods_supported: Vec<&'static str>,
    token_endpoint_auth_methods_supported: Vec<&'static str>,
    scopes_supported: Vec<&'static str>,
    authorization_response_iss_parameter_supported: bool,
}

async fn authorization_server_metadata(State(state): State<Arc<OAuthState>>) -> Response {
    let base = state.config.server.public_base_url_trimmed();
    let registration_endpoint = state
        .config
        .auth
        .dcr_enabled
        .then(|| format!("{base}/oauth/register"));
    let body = AuthorizationServerMetadata {
        issuer: base.to_string(),
        authorization_endpoint: format!("{base}/oauth/authorize"),
        token_endpoint: format!("{base}/oauth/token"),
        revocation_endpoint: format!("{base}/oauth/revoke"),
        registration_endpoint,
        response_types_supported: vec!["code"],
        grant_types_supported: vec!["authorization_code", "refresh_token"],
        code_challenge_methods_supported: vec!["S256"],
        token_endpoint_auth_methods_supported: vec!["none"],
        scopes_supported: vec![SCOPE_LIFECONTEXT, SCOPE_OFFLINE_ACCESS],
        authorization_response_iss_parameter_supported: true,
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    add_no_store_headers(&mut resp);
    resp
}

/// Validate a single RFC 7591 `redirect_uri`:
/// - `http`: ONLY loopback (`127.0.0.1`, `localhost`, `[::1]`) without query string, for local CLI/desktop agents
/// - `https`: ONLY exact trusted AI client callback URIs (default port 443, no query string; built-in allowlist +
///   exact URIs configured in `auth.clients` or `auth.dcr_allowed_redirect_uris`)
/// - Rejects empty/whitespace, `>512` chars, userinfo (`user:pass@`), fragments (`#...`), query strings, and all other schemes/hosts.
pub fn validate_dcr_redirect_uri(
    raw: &str,
    config: &Config,
) -> std::result::Result<String, &'static str> {
    classify_dcr_redirect_uri(raw, config).map(|_| raw.to_string())
}

/// Validate and classify an RFC 7591 Dynamic Client Registration `redirect_uri`.
pub fn classify_dcr_redirect_uri(
    raw: &str,
    config: &Config,
) -> std::result::Result<DcrRedirectKind, &'static str> {
    if raw.is_empty() || raw.len() > MAX_DCR_REDIRECT_URI_LEN || raw.trim() != raw {
        return Err("redirect_uri must be 1..=512 non-padded characters.");
    }
    let parsed = Url::parse(raw).map_err(|_| "redirect_uri is not a valid URL.")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("redirect_uri must not contain userinfo.");
    }
    if parsed.fragment().is_some() {
        return Err("redirect_uri must not contain a fragment.");
    }
    if parsed.query().is_some() {
        return Err("redirect_uri must not contain a query string.");
    }
    let Some(host) = parsed.host() else {
        return Err("redirect_uri missing host.");
    };

    match parsed.scheme() {
        "http" => {
            let is_loopback = match host {
                Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
                Host::Ipv4(ip) => ip == Ipv4Addr::LOCALHOST,
                Host::Ipv6(ip) => ip == Ipv6Addr::LOCALHOST,
            };
            if !is_loopback {
                return Err(
                    "http redirect_uri is only permitted for loopback hosts (127.0.0.1, localhost, [::1]).",
                );
            }
            Ok(DcrRedirectKind::LoopbackHttp)
        }
        "https" => {
            let Host::Domain(domain) = host else {
                return Err("https redirect_uri must use a trusted domain name.");
            };
            if parsed.port().is_some() {
                return Err("https redirect_uri must use the default port 443.");
            }
            let exact_match = |allowed: &str| {
                Url::parse(allowed)
                    .ok()
                    .filter(|u| u.scheme() == "https" && u.port().is_none() && u.query().is_none())
                    .map(|u| {
                        u.host_str()
                            .zip(parsed.host_str())
                            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
                            && u.path() == parsed.path()
                    })
                    .unwrap_or(false)
            };
            if TRUSTED_DCR_HTTPS_REDIRECT_URIS
                .iter()
                .copied()
                .any(exact_match)
            {
                return Ok(DcrRedirectKind::ExactBuiltIn);
            }
            if TRUSTED_DCR_GOOGLE_REDIRECT_HOSTS
                .iter()
                .any(|h| domain.eq_ignore_ascii_case(h))
                && (parsed.path().starts_with("/r/") || parsed.path().starts_with("/a/"))
                && parsed.path().len() > 3
                && !parsed.path().contains("..")
                && !parsed.path().contains("//")
            {
                return Ok(DcrRedirectKind::GoogleDedicatedPrefix);
            }
            if config
                .auth
                .clients
                .iter()
                .flat_map(|c| c.redirect_uris.iter().map(String::as_str))
                .chain(
                    config
                        .auth
                        .dcr_allowed_redirect_uris
                        .iter()
                        .map(String::as_str),
                )
                .any(exact_match)
            {
                return Ok(DcrRedirectKind::ConfiguredExact);
            }
            if config
                .auth
                .extra_dcr_hosts
                .iter()
                .any(|h| domain.eq_ignore_ascii_case(h))
            {
                return Ok(DcrRedirectKind::ExtraConfiguredHost);
            }
            Err("https redirect_uri is not in the trusted AI client callback allowlist.")
        }
        _ => Err("redirect_uri must use https (trusted AI callback) or http (loopback only)."),
    }
}

#[derive(Debug, Deserialize)]
struct RegisterClientRequest {
    #[serde(default)]
    client_name: Option<String>,
    redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    response_types: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

#[derive(Debug, Serialize)]
struct RegisterClientResponse {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<&'static str>,
    response_types: Vec<&'static str>,
    token_endpoint_auth_method: &'static str,
    client_id_issued_at: i64,
}

async fn oauth_register(
    State(state): State<Arc<OAuthState>>,
    Json(req): Json<RegisterClientRequest>,
) -> Response {
    if !state.config.auth.dcr_enabled {
        return oauth_json_error(
            StatusCode::NOT_FOUND,
            "invalid_request",
            "Dynamic client registration is disabled on this server.",
        );
    }

    // 1. Public PKCE clients only (`none` or omitted).
    if let Some(auth_method) = req.token_endpoint_auth_method.as_deref()
        && auth_method != "none"
    {
        tracing::warn!(
            token_endpoint_auth_method = %auth_method,
            "rejected DCR client with unsupported token_endpoint_auth_method"
        );
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "Only public clients with token_endpoint_auth_method=\"none\" are supported.",
        );
    }

    // 2. Validate grant_types if supplied.
    if let Some(ref grants) = req.grant_types
        && (grants.is_empty()
            || !grants
                .iter()
                .all(|g| matches!(g.as_str(), "authorization_code" | "refresh_token")))
    {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "grant_types must be a non-empty subset of [\"authorization_code\", \"refresh_token\"].",
        );
    }

    // 3. Validate response_types if supplied.
    if let Some(ref rtypes) = req.response_types
        && (rtypes.is_empty() || !rtypes.iter().all(|r| r == "code"))
    {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            "response_types must be [\"code\"].",
        );
    }

    // 4. Validate redirect_uris (1..=8, deduplicated, strict loopback or trusted https allowlist).
    let Some(raw_uris) = req.redirect_uris else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris is required.",
        );
    };
    if raw_uris.is_empty() || raw_uris.len() > MAX_DCR_REDIRECT_URIS {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris must contain between 1 and 8 URIs.",
        );
    }
    let mut validated_uris = Vec::with_capacity(raw_uris.len());
    for raw in &raw_uris {
        match validate_dcr_redirect_uri(raw, &state.config) {
            Ok(uri) => {
                if !validated_uris.contains(&uri) {
                    validated_uris.push(uri);
                }
            }
            Err(msg) => {
                let (scheme, host) = Url::parse(raw)
                    .ok()
                    .map(|u| {
                        (
                            u.scheme().to_string(),
                            u.host_str().unwrap_or("<none>").to_string(),
                        )
                    })
                    .unwrap_or_else(|| ("<invalid>".to_string(), "<invalid>".to_string()));
                tracing::warn!(
                    redirect_scheme = %scheme,
                    redirect_host = %host,
                    reason = msg,
                    "rejected DCR redirect_uri"
                );
                return oauth_json_error(StatusCode::BAD_REQUEST, "invalid_redirect_uri", msg);
            }
        }
    }

    let client_name: String = req
        .client_name
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .chars()
        .filter(|c| !is_unsafe_display_char(*c))
        .take(MAX_DCR_CLIENT_NAME_LEN)
        .collect();

    let actor = if client_name.is_empty() {
        "mcp-dcr".to_string()
    } else {
        let cleaned = sanitize_actor(&client_name);
        if cleaned == "mcp-remote" {
            "mcp-dcr".to_string()
        } else {
            cleaned
        }
    };

    let client_id = generate_dcr_client_id();
    match register_dynamic_client(
        state.pools.main_pool(),
        &client_id,
        &client_name,
        &validated_uris,
        &actor,
    )
    .await
    {
        Ok(RegisterClientOutcome::Created(created)) => {
            let body = RegisterClientResponse {
                client_id: created.client_id,
                client_name: created.client_name,
                redirect_uris: created.redirect_uris,
                grant_types: vec!["authorization_code", "refresh_token"],
                response_types: vec!["code"],
                token_endpoint_auth_method: "none",
                client_id_issued_at: created.created_at.timestamp(),
            };
            let mut resp = (StatusCode::CREATED, Json(body)).into_response();
            add_no_store_headers(&mut resp);
            resp
        }
        Ok(RegisterClientOutcome::CapacityExceeded) => oauth_json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            "Dynamic client registration capacity reached; retry later.",
        ),
        Err(err) => {
            tracing::error!(error = %err, "failed registering dynamic OAuth client");
            oauth_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to register OAuth client.",
            )
        }
    }
}

#[derive(Debug, Deserialize)]
struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    resource: Option<String>,
    provider: Option<String>,
}

async fn oauth_authorize(
    State(state): State<Arc<OAuthState>>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    // 1. Validate client_id and exact redirect_uri BEFORE any redirect (prevents open redirects).
    let Some(client_id) = q.client_id.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing client_id.",
        );
    };
    let client = match state.resolve_client(client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return oauth_json_error(
                StatusCode::BAD_REQUEST,
                "unauthorized_client",
                "Unknown client_id.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed resolving OAuth client on /oauth/authorize");
            return oauth_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to validate OAuth client.",
            );
        }
    };
    let Some(redirect_uri) = q.redirect_uri.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing redirect_uri.",
        );
    };
    if !client.allows_redirect_uri(redirect_uri) {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "redirect_uri is not registered for this client.",
        );
    }

    let issuer = state.config.server.public_base_url_trimmed();

    // 2. Validate OAuth 2.1 + PKCE S256 + RFC 8707 resource + scope; safe to redirect errors now.
    if q.response_type.as_deref() != Some("code") {
        return redirect_oauth_error(
            redirect_uri,
            "unsupported_response_type",
            "Only response_type=code is supported.",
            q.state.as_deref(),
            issuer,
        );
    }

    if q.code_challenge_method.as_deref() != Some("S256") {
        return redirect_oauth_error(
            redirect_uri,
            "invalid_request",
            "PKCE code_challenge_method=S256 is required.",
            q.state.as_deref(),
            issuer,
        );
    }

    let Some(code_challenge) = q.code_challenge.as_deref() else {
        return redirect_oauth_error(
            redirect_uri,
            "invalid_request",
            "Missing code_challenge.",
            q.state.as_deref(),
            issuer,
        );
    };
    if !is_valid_pkce_challenge(code_challenge) {
        return redirect_oauth_error(
            redirect_uri,
            "invalid_request",
            "Malformed PKCE S256 code_challenge.",
            q.state.as_deref(),
            issuer,
        );
    }

    let expected_resource = state.config.server.mcp_resource_uri();
    if let Some(res) = q.resource.as_deref().filter(|s| !s.is_empty())
        && !is_matching_mcp_resource(res, &expected_resource, issuer)
    {
        return redirect_oauth_error(
            redirect_uri,
            "invalid_target",
            "Requested resource does not match this MCP server.",
            q.state.as_deref(),
            issuer,
        );
    }

    if q.state
        .as_deref()
        .is_some_and(|st| st.len() > MAX_CLIENT_STATE_LEN || st.chars().any(char::is_control))
    {
        return redirect_oauth_error(
            redirect_uri,
            "invalid_request",
            "state parameter exceeds 512 bytes or contains control characters.",
            None,
            issuer,
        );
    }

    let normalized_scope = match normalize_scope(q.scope.as_deref()) {
        Ok(s) => s,
        Err(desc) => {
            return redirect_oauth_error(
                redirect_uri,
                "invalid_scope",
                desc,
                q.state.as_deref(),
                issuer,
            );
        }
    };

    // 2b. Select OIDC provider (seamless single-provider redirect, explicit ?provider=<id>,
    // or self-contained HTML provider chooser when >1 providers are configured).
    let requested_provider = q
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let provider = match requested_provider {
        Some(raw_id) => match state.resolve_provider(raw_id) {
            Some(p) => p,
            None => {
                return oauth_json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Unknown OIDC provider.",
                );
            }
        },
        None if !state.has_multiple_providers() => state.default_provider(),
        None => {
            let options: Vec<(String, String)> = state
                .providers
                .iter()
                .map(|p| {
                    let mut ser = url::form_urlencoded::Serializer::new(String::new());
                    ser.append_pair("response_type", "code")
                        .append_pair("client_id", client_id)
                        .append_pair("redirect_uri", redirect_uri)
                        .append_pair("code_challenge", code_challenge)
                        .append_pair("code_challenge_method", "S256")
                        .append_pair("provider", p.config.id.as_str());
                    if let Some(ref st) = q.state {
                        ser.append_pair("state", st);
                    }
                    if let Some(ref sc) = q.scope
                        && !sc.is_empty()
                    {
                        ser.append_pair("scope", sc);
                    }
                    if let Some(ref res) = q.resource
                        && !res.is_empty()
                    {
                        ser.append_pair("resource", res);
                    }
                    let href = format!("/oauth/authorize?{}", ser.finish());
                    (p.config.display_name.clone(), href)
                })
                .collect();
            let subtitle = format!(
                "Choose an identity provider to sign in and authorize {}.",
                client.client_name
            );
            return provider_chooser_html_response("Sign in to lifecontext", &subtitle, &options);
        }
    };

    // 3. Discover upstream OIDC authorization endpoint before allocating pending state.
    let discovery = match state.discover_oidc_provider(&provider).await {
        Ok(doc) => doc,
        Err(err) => {
            tracing::error!(
                provider_id = %provider.config.id,
                error = format!("{err:#}"),
                "OIDC discovery failed on /oauth/authorize"
            );
            return redirect_oauth_error(
                redirect_uri,
                "temporarily_unavailable",
                "Identity provider discovery is currently unavailable.",
                q.state.as_deref(),
                issuer,
            );
        }
    };

    // 4. Mint broker -> IdP PKCE S256 + state + nonce + browser-binding cookie and store pending transaction.
    let upstream_state = generate_random_token();
    let upstream_nonce = generate_random_token();
    let upstream_code_verifier = generate_random_token();
    let upstream_code_challenge = compute_pkce_s256(&upstream_code_verifier);
    let binding_nonce = generate_random_token();
    let binding_nonce_hash = hash_token(&binding_nonce);

    let Ok(url) = state.build_oidc_authorize_url(
        &provider.config,
        &discovery.authorization_endpoint,
        &upstream_state,
        &upstream_nonce,
        &upstream_code_challenge,
    ) else {
        return oauth_json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Invalid OIDC authorization URL configuration.",
        );
    };

    {
        let mut pending = state.pending_auth.write().await;
        let now = Instant::now();
        pending.retain(|_, v| v.expires_at > now);
        if pending.len() >= MAX_PENDING_AUTH {
            return redirect_oauth_error(
                redirect_uri,
                "temporarily_unavailable",
                "Too many pending authorizations; please retry.",
                q.state.as_deref(),
                issuer,
            );
        }
        pending.insert(
            upstream_state.clone(),
            PendingOidcFlow {
                provider_id: provider.config.id.as_str().to_string(),
                kind: PendingAuthKind::OAuthClient {
                    client_id: client.client_id.clone(),
                    client_name: client.client_name.clone(),
                    is_dynamic: client.is_dynamic,
                    redirect_uri: redirect_uri.to_string(),
                    client_state: q.state,
                    client_code_challenge: code_challenge.to_string(),
                    resource: expected_resource,
                    scope: normalized_scope,
                    binding_nonce_hash,
                },
                upstream_nonce,
                upstream_code_verifier,
                expires_at: now + PENDING_AUTH_TTL,
            },
        );
    }

    let mut resp = redirect_found(url.as_str());
    let binding_cookie = state.build_oauth_login_cookie(&binding_nonce);
    if let Ok(val) = HeaderValue::from_str(&binding_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}

async fn oauth_callback(
    State(state): State<Arc<OAuthState>>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(upstream_state) = q.state.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_json_error(StatusCode::BAD_REQUEST, "invalid_request", "Missing state.");
    };

    // Atomically remove pending auth transaction (single-use prevents replay/CSRF).
    // Check OAuth client map first, then the isolated web-login map.
    let pending = {
        let now = Instant::now();
        let from_oauth = {
            let mut map = state.pending_auth.write().await;
            map.retain(|_, v| v.expires_at > now);
            map.remove(upstream_state)
        };
        match from_oauth {
            Some(p) => Some(p),
            None => {
                let mut map = state.pending_web_auth.write().await;
                map.retain(|_, v| v.expires_at > now);
                map.remove(upstream_state)
            }
        }
    };

    let Some(pending) = pending else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Unknown or expired authorization state.",
        );
    };

    let issuer = state.config.server.public_base_url_trimmed();
    let clear_web_login_cookie = state.build_clear_web_login_cookie();
    let clear_oauth_login_cookie = state.build_clear_oauth_login_cookie();

    let fail_callback = |kind: &PendingAuthKind, error: &str, desc: &str| -> Response {
        match kind {
            PendingAuthKind::OAuthClient {
                redirect_uri,
                client_state,
                ..
            } => {
                let mut resp = redirect_oauth_error(
                    redirect_uri,
                    error,
                    desc,
                    client_state.as_deref(),
                    issuer,
                );
                if let Ok(val) = HeaderValue::from_str(&clear_oauth_login_cookie) {
                    resp.headers_mut().append(header::SET_COOKIE, val);
                }
                resp
            }
            PendingAuthKind::WebSession { .. } | PendingAuthKind::InviteRedeem { .. } => {
                let encoded = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("err", desc)
                    .finish();
                let mut resp = redirect_see_other(&format!("/?{encoded}"));
                if let Ok(val) = HeaderValue::from_str(&clear_web_login_cookie) {
                    resp.headers_mut().append(header::SET_COOKIE, val);
                }
                resp
            }
        }
    };

    let forbidden_callback = |kind: &PendingAuthKind, title: &str, message: &str| -> Response {
        let mut resp = invite_error_html_response(StatusCode::FORBIDDEN, title, message);
        let clear_cookie = match kind {
            PendingAuthKind::OAuthClient { .. } => &clear_oauth_login_cookie,
            PendingAuthKind::WebSession { .. } | PendingAuthKind::InviteRedeem { .. } => {
                &clear_web_login_cookie
            }
        };
        if let Ok(val) = HeaderValue::from_str(clear_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        resp
    };

    // Resolve the exact OIDC provider bound to this server-side state (RFC 9207 mix-up protection).
    let Some(provider) = state.resolve_provider(&pending.provider_id) else {
        tracing::error!(
            provider_id = %pending.provider_id,
            "pending OIDC flow referenced unknown provider_id"
        );
        return fail_callback(
            &pending.kind,
            "server_error",
            "Identity provider configuration is no longer available.",
        );
    };

    // Verify the HttpOnly browser-binding cookie in constant time BEFORE processing upstream errors
    // or exchanging the code (blocks OAuth Login CSRF / session fixation for web, invite, and MCP flows).
    match &pending.kind {
        PendingAuthKind::WebSession {
            binding_nonce_hash, ..
        }
        | PendingAuthKind::InviteRedeem {
            binding_nonce_hash, ..
        } => {
            let cookie_ok = extract_cookie(&headers, state.web_login_cookie_name())
                .filter(|v| !v.is_empty())
                .map(|raw| bool::from(hash_token(raw).ct_eq(binding_nonce_hash)))
                .unwrap_or(false);
            if !cookie_ok {
                tracing::warn!(
                    "rejected /oauth/callback for web/invite login: missing or mismatched binding cookie"
                );
                return fail_callback(
                    &pending.kind,
                    "access_denied",
                    "Sign-in verification failed (browser session mismatch). Please retry.",
                );
            }
        }
        PendingAuthKind::OAuthClient {
            binding_nonce_hash, ..
        } => {
            let cookie_ok = extract_cookie(&headers, state.oauth_login_cookie_name())
                .filter(|v| !v.is_empty())
                .map(|raw| bool::from(hash_token(raw).ct_eq(binding_nonce_hash)))
                .unwrap_or(false);
            if !cookie_ok {
                tracing::warn!(
                    "rejected /oauth/callback for OAuth client: missing or mismatched binding cookie"
                );
                return fail_callback(
                    &pending.kind,
                    "access_denied",
                    "Authorization verification failed (browser session mismatch). Please retry.",
                );
            }
        }
    }

    // RFC 9207: if the upstream authorization response carries `iss` (even empty), verify it matches
    // the exact provider bound to this state before exchanging the authorization code.
    if let Some(raw_cb_iss) = q.iss.as_deref()
        && raw_cb_iss.trim().trim_end_matches('/') != provider.config.issuer_trimmed()
    {
        tracing::warn!(
            provider_id = %provider.config.id,
            "rejected /oauth/callback: RFC 9207 iss parameter did not match expected provider issuer"
        );
        return fail_callback(
            &pending.kind,
            "access_denied",
            "Identity provider issuer mismatch.",
        );
    }

    if let Some(err) = q.error.as_deref() {
        let (oauth_err, desc) = if err == "access_denied" {
            ("access_denied", "Sign-in was canceled or denied.")
        } else {
            ("server_error", "Upstream sign-in failed.")
        };
        return fail_callback(&pending.kind, oauth_err, desc);
    }

    let Some(upstream_code) = q.code.as_deref().filter(|s| !s.is_empty()) else {
        return fail_callback(
            &pending.kind,
            "server_error",
            "Missing upstream authorization code.",
        );
    };

    let discovery = match state.discover_oidc_provider(&provider).await {
        Ok(doc) => doc,
        Err(err) => {
            tracing::error!(
                provider_id = %provider.config.id,
                error = format!("{err:#}"),
                "OIDC discovery failed on /oauth/callback"
            );
            return fail_callback(
                &pending.kind,
                "temporarily_unavailable",
                "Failed to contact identity provider.",
            );
        }
    };

    // RFC 9207 Section 2.4: when the authorization server advertises
    // `authorization_response_iss_parameter_supported = true`, `iss` MUST be present on callback.
    if discovery.authorization_response_iss_parameter_supported == Some(true) && q.iss.is_none() {
        tracing::warn!(
            provider_id = %provider.config.id,
            "rejected /oauth/callback: RFC 9207 iss parameter missing despite provider advertising support"
        );
        return fail_callback(
            &pending.kind,
            "access_denied",
            "Identity provider issuer parameter missing.",
        );
    }

    // Exchange code at discovered token_endpoint (with optional confidential client auth + PKCE).
    let broker_callback = format!("{issuer}/oauth/callback");
    let token_req = match build_oidc_request(
        &state.http_client,
        &provider.config,
        reqwest::Method::POST,
        &discovery.token_endpoint,
    ) {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(
                provider_id = %provider.config.id,
                error = %err,
                "failed to construct OIDC token request"
            );
            return fail_callback(
                &pending.kind,
                "server_error",
                "Upstream IdP configuration error.",
            );
        }
    };

    let (token_req, form_body) = {
        let mut form_ser = url::form_urlencoded::Serializer::new(String::new());
        form_ser
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", upstream_code)
            .append_pair("redirect_uri", broker_callback.as_str())
            .append_pair("code_verifier", pending.upstream_code_verifier.as_str());
        let token_req = apply_oidc_token_client_auth(
            token_req,
            &mut form_ser,
            &provider.config,
            provider.client_secret.as_ref(),
            &discovery,
        );
        (token_req, Zeroizing::new(form_ser.finish()))
    };

    let upstream_resp = match token_req
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form_body.as_bytes().to_vec())
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(
                provider_id = %provider.config.id,
                error = %err,
                "failed contacting OIDC token endpoint"
            );
            return fail_callback(
                &pending.kind,
                "temporarily_unavailable",
                "Failed to contact identity provider.",
            );
        }
    };

    if upstream_resp.status().is_redirection() {
        tracing::warn!(
            provider_id = %provider.config.id,
            status = %upstream_resp.status(),
            "OIDC token endpoint returned disallowed redirect"
        );
        return fail_callback(
            &pending.kind,
            "server_error",
            "Identity provider returned an unexpected redirect.",
        );
    }

    if !upstream_resp.status().is_success() {
        tracing::warn!(
            provider_id = %provider.config.id,
            status = %upstream_resp.status(),
            "OIDC token exchange rejected"
        );
        return fail_callback(
            &pending.kind,
            "access_denied",
            "Identity provider rejected authorization code.",
        );
    }

    let token_body: OidcTokenResponse =
        match read_bounded_json(upstream_resp, "OIDC token response").await {
            Ok(b) => b,
            Err(err) => {
                tracing::error!(
                    provider_id = %provider.config.id,
                    error = format!("{err:#}"),
                    "invalid response from OIDC token endpoint"
                );
                return fail_callback(
                    &pending.kind,
                    "server_error",
                    "Malformed response from identity provider.",
                );
            }
        };

    let Some(id_token) = token_body.id_token.as_deref() else {
        return fail_callback(
            &pending.kind,
            "server_error",
            "Identity provider response missing id_token.",
        );
    };

    let (id_claims, oidc_kid) = match state
        .verify_oidc_id_token(
            &provider,
            &discovery.jwks_uri,
            id_token,
            &pending.upstream_nonce,
        )
        .await
    {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(
                provider_id = %provider.config.id,
                error = format!("{err:#}"),
                "OIDC id_token verification failed"
            );
            return fail_callback(
                &pending.kind,
                "access_denied",
                "Identity token verification failed.",
            );
        }
    };
    let auth_now = if state.has_static_test_users() {
        Utc::now()
    } else {
        sqlx::query_scalar::<_, DateTime<Utc>>("SELECT now()")
            .fetch_one(state.pools.main_pool())
            .await
            .unwrap_or_else(|_| Utc::now())
    };

    let canonical_issuer = provider.config.issuer_trimmed();
    let truncated_email: String = id_claims
        .email
        .as_deref()
        .unwrap_or("")
        .trim()
        .chars()
        .take(320)
        .collect();

    // Invite redemption path: atomically link (issuer, subject) via mcp.redeem_invite and sign in.
    if let PendingAuthKind::InviteRedeem { token_hash, .. } = pending.kind {
        let redeemed = match redeem_invite_in_db(
            &state,
            &token_hash,
            canonical_issuer,
            &id_claims.sub,
            &truncated_email,
        )
        .await
        {
            Ok(user) => user,
            Err(InviteRedeemFailure::InvalidOrExpired) => {
                return fail_callback(
                    &PendingAuthKind::InviteRedeem {
                        token_hash,
                        binding_nonce_hash: [0u8; 32],
                    },
                    "access_denied",
                    "This invite link is invalid, expired, or has already been used.",
                );
            }
            Err(InviteRedeemFailure::IdentityAlreadyLinked) => {
                return fail_callback(
                    &PendingAuthKind::InviteRedeem {
                        token_hash,
                        binding_nonce_hash: [0u8; 32],
                    },
                    "access_denied",
                    "This identity is already linked to another lifecontext account.",
                );
            }
            Err(InviteRedeemFailure::UserDisabled) => {
                return fail_callback(
                    &PendingAuthKind::InviteRedeem {
                        token_hash,
                        binding_nonce_hash: [0u8; 32],
                    },
                    "access_denied",
                    "This user account is disabled.",
                );
            }
            Err(InviteRedeemFailure::Internal(err)) => {
                tracing::error!(error = %err, "failed redeeming invite");
                return fail_callback(
                    &PendingAuthKind::InviteRedeem {
                        token_hash,
                        binding_nonce_hash: [0u8; 32],
                    },
                    "server_error",
                    "Failed to redeem invite.",
                );
            }
        };

        let tokens_valid_after = if state.has_static_test_users() {
            None
        } else {
            state
                .pools
                .lookup_user_by_id(redeemed.user_id)
                .await
                .ok()
                .flatten()
                .and_then(|u| u.tokens_valid_after)
        };

        let (session_token, session_jti) = match state.mint_web_session_token_with_cutoff(
            redeemed.user_id,
            canonical_issuer,
            &id_claims.sub,
            tokens_valid_after,
        ) {
            Ok(t) => t,
            Err(err) => {
                tracing::error!(error = %err, "failed minting web session token after invite redemption");
                let mut resp = redirect_see_other("/?err=Failed+to+create+session.");
                if let Ok(val) = HeaderValue::from_str(&clear_web_login_cookie) {
                    resp.headers_mut().append(header::SET_COOKIE, val);
                }
                return resp;
            }
        };

        let login_details = serde_json::json!({ "oidc_kid": oidc_kid, "via": "invite" });
        record_console_login_audit(
            &state,
            redeemed.user_id,
            redeemed.username.as_str(),
            &session_jti,
            login_details,
        )
        .await;

        let cookie = state.build_web_session_cookie(&session_token);
        let mut resp = redirect_see_other("/");
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        if let Ok(val) = HeaderValue::from_str(&clear_web_login_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        return resp;
    }

    // Map (issuer, subject) -> enabled user, fail closed on Disabled, or optionally JIT-provision
    // when this provider explicitly enables `auto_provision = true`.
    let (identity, auto_provisioned) = match state
        .lookup_identity_status(canonical_issuer, &id_claims.sub)
        .await
    {
        Ok(IdentityLookupStatus::Enabled(identity)) => {
            if !state.has_static_test_users()
                && let Err(err) = state
                    .pools
                    .touch_identity_login(
                        &identity.issuer,
                        &identity.subject,
                        (!truncated_email.is_empty()).then_some(truncated_email.as_str()),
                    )
                    .await
            {
                tracing::warn!(error = %err, username = %identity.user.username, "failed updating identity last_login_at");
            }
            (identity, false)
        }
        Ok(IdentityLookupStatus::Disabled) => {
            // FAIL CLOSED: disabled users MUST NEVER trigger auto-provisioning or duplicate accounts.
            tracing::warn!(
                provider_id = %provider.config.id,
                "OIDC identity belongs to a disabled lifecontext account; denying access"
            );
            return forbidden_callback(
                &pending.kind,
                "Account disabled",
                "This lifecontext account is disabled. Contact an administrator.",
            );
        }
        Ok(IdentityLookupStatus::NotFound) => {
            if !provider.config.auto_provision {
                tracing::warn!(
                    provider_id = %provider.config.id,
                    "unregistered OIDC identity denied (auto_provision = false)"
                );
                return forbidden_callback(
                    &pending.kind,
                    "Account not registered",
                    "Your account is not registered on this server. Ask an administrator for an invite link.",
                );
            }
            let email_verified = id_claims.email_verified_bool();
            if !provider
                .config
                .allows_auto_provision_email(id_claims.email.as_deref(), email_verified)
            {
                tracing::warn!(
                    provider_id = %provider.config.id,
                    email_verified = ?email_verified,
                    "OIDC identity denied auto-registration by email verification or allowlist policy"
                );
                return forbidden_callback(
                    &pending.kind,
                    "Registration not permitted",
                    "Your email address is not permitted for automatic registration on this server.",
                );
            }
            let preferred = derive_username_candidate(
                id_claims.preferred_username.as_deref(),
                id_claims.email.as_deref(),
                id_claims.name.as_deref(),
            );
            let display = sanitize_display_name(
                id_claims.name.as_deref(),
                id_claims.preferred_username.as_deref(),
            );
            let params = ProvisionOidcUserParams {
                issuer: canonical_issuer,
                subject: &id_claims.sub,
                preferred_username: &preferred,
                display_name: display.as_str(),
                email: truncated_email.as_str(),
                can_access_vault: provider.config.auto_provision_vault,
                starter_circles: &provider.config.auto_provision_circles,
            };
            match state.pools.provision_oidc_user(&params).await {
                Ok(provisioned) => {
                    tracing::info!(
                        provider_id = %provider.config.id,
                        username = %provisioned.identity.user.username,
                        created = provisioned.created,
                        can_access_vault = provisioned.identity.user.can_access_vault,
                        "OIDC user resolved via JIT auto-provisioning"
                    );
                    (provisioned.identity, provisioned.created)
                }
                Err(AppError::Tool {
                    code: McpErrorCode::UserDisabled,
                    ..
                }) => {
                    tracing::warn!(
                        provider_id = %provider.config.id,
                        "OIDC auto-provisioning blocked: existing account is disabled"
                    );
                    return forbidden_callback(
                        &pending.kind,
                        "Account disabled",
                        "This lifecontext account is disabled. Contact an administrator.",
                    );
                }
                Err(err) => {
                    tracing::error!(
                        provider_id = %provider.config.id,
                        error = %err,
                        "failed JIT auto-provisioning OIDC user"
                    );
                    return fail_callback(
                        &pending.kind,
                        "server_error",
                        "Failed to provision user account.",
                    );
                }
            }
        }
        Err(err) => {
            tracing::error!(error = %err, "failed looking up user in mcp.user_identities");
            return fail_callback(
                &pending.kind,
                "server_error",
                "Failed to verify user mapping.",
            );
        }
    };

    match pending.kind {
        PendingAuthKind::InviteRedeem { .. } => unreachable!("handled above"),
        PendingAuthKind::WebSession { return_to, .. } => {
            let (session_token, session_jti) = match state.mint_web_session_token_with_cutoff(
                identity.user.user_id,
                &identity.issuer,
                &identity.subject,
                identity.user.tokens_valid_after,
            ) {
                Ok(t) => t,
                Err(err) => {
                    tracing::error!(error = %err, "failed minting web session token");
                    let mut resp = redirect_see_other("/?err=Failed+to+create+session.");
                    if let Ok(val) = HeaderValue::from_str(&clear_web_login_cookie) {
                        resp.headers_mut().append(header::SET_COOKIE, val);
                    }
                    return resp;
                }
            };
            let login_details = if auto_provisioned {
                serde_json::json!({
                    "oidc_kid": oidc_kid,
                    "provider_id": provider.config.id.as_str(),
                    "auto_provisioned": true,
                })
            } else {
                serde_json::json!({
                    "oidc_kid": oidc_kid,
                    "provider_id": provider.config.id.as_str(),
                })
            };
            record_console_login_audit(
                &state,
                identity.user.user_id,
                identity.user.username.as_str(),
                &session_jti,
                login_details,
            )
            .await;
            let cookie = state.build_web_session_cookie(&session_token);
            let mut resp = redirect_see_other(&return_to);
            if let Ok(val) = HeaderValue::from_str(&cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            if let Ok(val) = HeaderValue::from_str(&clear_web_login_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            resp
        }
        PendingAuthKind::OAuthClient {
            client_id,
            client_name,
            is_dynamic,
            redirect_uri,
            client_state,
            client_code_challenge,
            resource,
            scope,
            ..
        } => {
            // Require explicit per-client consent before minting `mcp_code` (prevents OAuth Proxy
            // Confused Deputy silent SSO grants to rogue loopback or DCR clients).
            let authenticated_at = match identity.user.tokens_valid_after {
                Some(cutoff) if cutoff >= auth_now => cutoff + Duration::microseconds(1),
                _ => auth_now,
            };
            let consent_token = generate_random_token();
            let consent_binding = generate_random_token();
            let consent_binding_hash = hash_token(&consent_binding);
            {
                let mut consents = state.pending_consents.write().await;
                let now = Instant::now();
                consents.retain(|_, v| v.expires_at > now);
                if consents.len() >= MAX_PENDING_CONSENTS {
                    let mut resp = redirect_oauth_error(
                        &redirect_uri,
                        "temporarily_unavailable",
                        "Too many pending authorization confirmations; please retry.",
                        client_state.as_deref(),
                        issuer,
                    );
                    if let Ok(val) = HeaderValue::from_str(&clear_oauth_login_cookie) {
                        resp.headers_mut().append(header::SET_COOKIE, val);
                    }
                    return resp;
                }
                consents.insert(
                    consent_token.clone(),
                    PendingConsent {
                        client_id: client_id.clone(),
                        is_dynamic,
                        redirect_uri: redirect_uri.clone(),
                        client_state,
                        client_code_challenge,
                        resource,
                        scope: scope.clone(),
                        oidc_issuer: identity.issuer.clone(),
                        rauthy_sub: identity.subject.clone(),
                        user_id: identity.user.user_id,
                        authenticated_at,
                        binding_nonce_hash: consent_binding_hash,
                        expires_at: now + PENDING_CONSENT_TTL,
                    },
                );
            }

            let html = render_consent_page(
                identity.user.username.as_str(),
                &client_name,
                &client_id,
                is_dynamic,
                &redirect_uri,
                &scope,
                &consent_token,
            );
            let mut resp = (
                StatusCode::OK,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                )],
                html,
            )
                .into_response();
            add_no_store_headers(&mut resp);
            resp.headers_mut()
                .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            let consent_csp = build_consent_csp(&redirect_uri);
            let csp_header = HeaderValue::from_str(&consent_csp)
                .unwrap_or_else(|_| HeaderValue::from_static(CONSENT_CSP_FALLBACK));
            resp.headers_mut()
                .insert(header::CONTENT_SECURITY_POLICY, csp_header);
            let consent_cookie = state.build_oauth_consent_cookie(&consent_binding);
            if let Ok(val) = HeaderValue::from_str(&clear_oauth_login_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            if let Ok(val) = HeaderValue::from_str(&consent_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            resp
        }
    }
}

async fn record_console_login_audit(
    state: &OAuthState,
    owner_user_id: UserId,
    username: &str,
    session_jti: &str,
    login_details: serde_json::Value,
) {
    if !state.has_static_test_users() && state.config.sources.enabled {
        lifecontext_core::audit::insert_audit_event(
            state.pools.main_pool(),
            &lifecontext_core::audit::AuditEvent {
                owner_user_id: Some(owner_user_id),
                owner_role: username,
                source_id: None,
                action: lifecontext_core::audit::SourceAuditAction::SessionLogin,
                actor: lifecontext_core::audit::SourceAuditActor::Ui,
                auth_key_id: Some(state.jwt_kid()),
                session_jti: Some(session_jti),
                enc_key_id: None,
                details: login_details,
            },
        )
        .await;
    } else {
        tracing::info!(
            audit = true,
            action = lifecontext_core::audit::SourceAuditAction::SessionLogin.as_str(),
            actor = lifecontext_core::audit::SourceAuditActor::Ui.as_str(),
            owner_role = username,
            auth_key_id = state.jwt_kid(),
            session_jti = session_jti,
            details = %login_details,
            "console login event"
        );
    }
}

#[derive(Debug, Clone)]
struct InvitePreview {
    invite_id: Uuid,
    username: DbRole,
    display_name: String,
}

#[derive(Debug, Clone)]
struct RedeemedInviteUser {
    user_id: UserId,
    username: DbRole,
}

#[derive(Debug)]
enum InviteRedeemFailure {
    InvalidOrExpired,
    IdentityAlreadyLinked,
    UserDisabled,
    Internal(anyhow::Error),
}

async fn lookup_invite_preview(
    state: &OAuthState,
    token_hash: &[u8; 32],
) -> Result<Option<InvitePreview>> {
    #[cfg(test)]
    if let Some(ref invites) = state.static_invites {
        let now = Utc::now();
        let list = invites.read().await;
        return Ok(list
            .iter()
            .find(|inv| {
                inv.token_hash == *token_hash
                    && inv.enabled
                    && inv.redeemed_at.is_none()
                    && inv.revoked_at.is_none()
                    && inv.expires_at > now
            })
            .map(|inv| InvitePreview {
                invite_id: inv.id,
                username: inv.username.clone(),
                display_name: inv.display_name.clone(),
            }));
    }

    let row = sqlx::query(
        "SELECT
           inv.id,
           u.username,
           u.display_name
         FROM mcp.user_invites inv
         JOIN mcp.users_ro u ON u.user_id = inv.user_id
         WHERE inv.token_hash = $1
           AND inv.redeemed_at IS NULL
           AND inv.revoked_at IS NULL
           AND inv.expires_at > now()
           AND u.enabled = TRUE",
    )
    .bind(token_hash.as_slice())
    .fetch_optional(state.pools.main_pool())
    .await
    .context("failed querying mcp.user_invites")?;

    let Some(row) = row else {
        return Ok(None);
    };
    let invite_id: Uuid = row.try_get("id")?;
    let raw_username: String = row.try_get("username")?;
    let display_name: String = row.try_get("display_name")?;
    let username = DbRole::parse(&raw_username)?;
    Ok(Some(InvitePreview {
        invite_id,
        username,
        display_name,
    }))
}

async fn redeem_invite_in_db(
    state: &OAuthState,
    token_hash: &[u8; 32],
    issuer: &str,
    subject: &str,
    email: &str,
) -> std::result::Result<RedeemedInviteUser, InviteRedeemFailure> {
    #[cfg(test)]
    if let Some(ref invites) = state.static_invites {
        let now = Utc::now();
        let mut list = invites.write().await;
        let Some(inv) = list.iter_mut().find(|i| i.token_hash == *token_hash) else {
            return Err(InviteRedeemFailure::InvalidOrExpired);
        };
        if inv.redeemed_at.is_some() || inv.revoked_at.is_some() || inv.expires_at <= now {
            return Err(InviteRedeemFailure::InvalidOrExpired);
        }
        if !inv.enabled {
            return Err(InviteRedeemFailure::UserDisabled);
        }
        if let Some(ref users_lock) = state.static_users {
            let users = users_lock.read().await;
            if users.iter().any(|u| {
                u.issuer == issuer && u.subject == subject && u.user.user_id != inv.user_id
            }) {
                return Err(InviteRedeemFailure::IdentityAlreadyLinked);
            }
        }
        inv.redeemed_at = Some(now);
        return Ok(RedeemedInviteUser {
            user_id: inv.user_id,
            username: inv.username.clone(),
        });
    }

    let res = sqlx::query(
        "SELECT user_id, username, display_name, can_access_vault, is_admin
         FROM mcp.redeem_invite($1, $2, $3, $4)",
    )
    .bind(token_hash.as_slice())
    .bind(issuer)
    .bind(subject)
    .bind(email)
    .fetch_one(state.pools.main_pool())
    .await;

    match res {
        Ok(row) => {
            let raw_user_id: Uuid = row
                .try_get("user_id")
                .map_err(|e| InviteRedeemFailure::Internal(e.into()))?;
            let user_id = UserId::from_non_nil(raw_user_id)
                .map_err(|e| InviteRedeemFailure::Internal(e.into()))?;
            let raw_username: String = row
                .try_get("username")
                .map_err(|e| InviteRedeemFailure::Internal(e.into()))?;
            let username = DbRole::parse(&raw_username)
                .map_err(|e| InviteRedeemFailure::Internal(e.into()))?;
            Ok(RedeemedInviteUser { user_id, username })
        }
        Err(sqlx::Error::Database(db_err)) => {
            let code = db_err.code().unwrap_or_default();
            let detail = db_err
                .try_downcast_ref::<sqlx::postgres::PgDatabaseError>()
                .and_then(|pg| pg.detail())
                .unwrap_or_default();
            match (code.as_ref(), detail) {
                ("23505", _) => Err(InviteRedeemFailure::IdentityAlreadyLinked),
                ("23514", "invite_invalid_or_expired") => {
                    Err(InviteRedeemFailure::InvalidOrExpired)
                }
                ("42501", "user_disabled") => Err(InviteRedeemFailure::UserDisabled),
                _ => Err(InviteRedeemFailure::Internal(anyhow!(
                    "database error redeeming invite (SQLSTATE {code})"
                ))),
            }
        }
        Err(err) => Err(InviteRedeemFailure::Internal(err.into())),
    }
}

fn is_valid_raw_invite_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 256
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

async fn invite_get(
    State(state): State<Arc<OAuthState>>,
    Path(raw_token): Path<String>,
) -> Response {
    if !is_valid_raw_invite_token(&raw_token) {
        return invite_error_html_response(
            StatusCode::NOT_FOUND,
            "Invalid or expired invite",
            "This invite link is invalid, expired, or has already been used.",
        );
    }

    let token_hash = hash_token(&raw_token);
    let preview = match lookup_invite_preview(&state, &token_hash).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return invite_error_html_response(
                StatusCode::NOT_FOUND,
                "Invalid or expired invite",
                "This invite link is invalid, expired, or has already been used.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed looking up invite preview");
            return invite_error_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to load invite",
                "Something went wrong while checking this invite link. Please try again.",
            );
        }
    };

    tracing::debug!(invite_id = %preview.invite_id, "serving invite confirmation page");

    let invite_csrf = generate_random_token();
    let csrf_cookie = state.build_invite_csrf_cookie(&invite_csrf);

    let mut csp_targets = Vec::with_capacity(state.providers.len());
    for provider in &state.providers {
        let cached_auth_endpoint = {
            let cached = provider.discovery.read().await;
            cached
                .doc
                .as_ref()
                .map(|d| d.authorization_endpoint.clone())
        };
        let target = match cached_auth_endpoint {
            Some(endpoint) => endpoint,
            None => match state.discover_oidc_provider(provider).await {
                Ok(doc) => doc.authorization_endpoint,
                Err(err) => {
                    tracing::debug!(
                        provider_id = %provider.config.id,
                        error = %err,
                        "OIDC discovery unavailable while building invite CSP; falling back to issuer"
                    );
                    provider.config.issuer_trimmed().to_string()
                }
            },
        };
        csp_targets.push(target);
    }
    let invite_csp = build_multi_origin_csp(&csp_targets);

    let provider_configs: Vec<&OidcProviderConfig> =
        state.providers.iter().map(|p| &p.config).collect();
    let html = render_invite_page(
        preview.username.as_str(),
        &preview.display_name,
        &provider_configs,
        &raw_token,
        &invite_csrf,
    );

    let mut resp = (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        html,
    )
        .into_response();
    add_no_store_headers(&mut resp);
    resp.headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    let csp_header = HeaderValue::from_str(&invite_csp)
        .unwrap_or_else(|_| HeaderValue::from_static(CONSENT_CSP_FALLBACK));
    resp.headers_mut()
        .insert(header::CONTENT_SECURITY_POLICY, csp_header);
    if let Ok(val) = HeaderValue::from_str(&csrf_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Debug, Deserialize)]
struct InviteAcceptForm {
    token: Option<String>,
    invite_csrf: Option<String>,
    provider: Option<String>,
}

async fn invite_accept(
    State(state): State<Arc<OAuthState>>,
    headers: HeaderMap,
    Form(form): Form<InviteAcceptForm>,
) -> Response {
    let issuer = state.config.server.public_base_url_trimmed();
    let clear_invite_csrf = state.build_clear_invite_csrf_cookie();

    let with_cleared_csrf = |mut resp: Response| -> Response {
        if let Ok(val) = HeaderValue::from_str(&clear_invite_csrf) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        resp
    };

    if let Err(rej) = verify_consent_submission_origin(&headers, issuer) {
        tracing::warn!(
            origin_kind = rej.origin_kind,
            sec_fetch_site = rej.sec_fetch_site,
            "rejected POST /invite/accept: origin check failed"
        );
        return with_cleared_csrf(invite_error_html_response(
            StatusCode::FORBIDDEN,
            "Cross-origin request rejected",
            "Cross-origin invite acceptance is not permitted. Open your invite link directly and try again.",
        ));
    }

    // Double-submit CSRF check in constant time BEFORE querying the invite or starting OIDC login.
    let cookie_csrf = extract_cookie(&headers, state.invite_csrf_cookie_name())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let form_csrf = form
        .invite_csrf
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let csrf_ok = match (cookie_csrf, form_csrf) {
        (Some(c), Some(f)) => bool::from(c.as_bytes().ct_eq(f.as_bytes())),
        _ => false,
    };
    if !csrf_ok {
        tracing::warn!("rejected POST /invite/accept: missing or mismatched invite_csrf cookie");
        return with_cleared_csrf(invite_error_html_response(
            StatusCode::FORBIDDEN,
            "Verification failed",
            "Invite confirmation session expired or did not match. Reload your invite link and try again.",
        ));
    }

    let Some(raw_token) = form
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| is_valid_raw_invite_token(t))
    else {
        return with_cleared_csrf(invite_error_html_response(
            StatusCode::NOT_FOUND,
            "Invalid or expired invite",
            "This invite link is invalid, expired, or has already been used.",
        ));
    };

    let token_hash = hash_token(raw_token);
    let preview = match lookup_invite_preview(&state, &token_hash).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            return with_cleared_csrf(invite_error_html_response(
                StatusCode::NOT_FOUND,
                "Invalid or expired invite",
                "This invite link is invalid, expired, or has already been used.",
            ));
        }
        Err(err) => {
            tracing::error!(error = %err, "failed validating invite on POST /invite/accept");
            return with_cleared_csrf(invite_error_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Unable to process invite",
                "Something went wrong while checking this invite link. Please try again.",
            ));
        }
    };

    let requested_provider = form
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let provider = match requested_provider {
        Some(raw_id) => match state.resolve_provider(raw_id) {
            Some(p) => p,
            None => {
                return with_cleared_csrf(invite_error_html_response(
                    StatusCode::BAD_REQUEST,
                    "Unknown identity provider",
                    "The selected identity provider is not configured on this server.",
                ));
            }
        },
        None if !state.has_multiple_providers() => state.default_provider(),
        None => {
            return with_cleared_csrf(invite_error_html_response(
                StatusCode::BAD_REQUEST,
                "Identity provider required",
                "Please choose an identity provider from your invite link and try again.",
            ));
        }
    };

    let discovery = match state.discover_oidc_provider(&provider).await {
        Ok(doc) => doc,
        Err(err) => {
            tracing::error!(
                invite_id = %preview.invite_id,
                provider_id = %provider.config.id,
                error = format!("{err:#}"),
                "OIDC discovery failed on POST /invite/accept"
            );
            return with_cleared_csrf(invite_error_html_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Identity provider unavailable",
                "Could not reach the identity provider right now. Please try again shortly.",
            ));
        }
    };

    let upstream_state = generate_random_token();
    let upstream_nonce = generate_random_token();
    let upstream_code_verifier = generate_random_token();
    let upstream_code_challenge = compute_pkce_s256(&upstream_code_verifier);
    let binding_nonce = generate_random_token();
    let binding_nonce_hash = hash_token(&binding_nonce);

    let Ok(auth_url) = state.build_oidc_authorize_url(
        &provider.config,
        &discovery.authorization_endpoint,
        &upstream_state,
        &upstream_nonce,
        &upstream_code_challenge,
    ) else {
        return with_cleared_csrf(invite_error_html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Configuration error",
            "Invalid OIDC authorization endpoint configuration.",
        ));
    };

    state
        .insert_pending_web_auth(
            upstream_state,
            PendingOidcFlow {
                provider_id: provider.config.id.as_str().to_string(),
                kind: PendingAuthKind::InviteRedeem {
                    token_hash,
                    binding_nonce_hash,
                },
                upstream_nonce,
                upstream_code_verifier,
                expires_at: Instant::now() + PENDING_AUTH_TTL,
            },
        )
        .await;

    tracing::debug!(
        invite_id = %preview.invite_id,
        provider_id = %provider.config.id,
        "redirecting invitee to OIDC login"
    );

    let mut resp = redirect_see_other(auth_url.as_str());
    let web_login_cookie = state.build_web_login_cookie(&binding_nonce);
    if let Ok(val) = HeaderValue::from_str(&web_login_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    with_cleared_csrf(resp)
}

fn invite_error_html_response(status: StatusCode, title: &str, message: &str) -> Response {
    let html = render_invite_error_page(title, message);
    let mut resp = (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        html,
    )
        .into_response();
    add_no_store_headers(&mut resp);
    resp.headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONSENT_CSP_FALLBACK),
    );
    resp
}

fn render_invite_page(
    username: &str,
    display_name: &str,
    providers: &[&OidcProviderConfig],
    raw_token: &str,
    invite_csrf: &str,
) -> String {
    let user_label = if display_name.trim().is_empty() {
        escape_html(username)
    } else {
        format!(
            "{} (@{})",
            escape_html(display_name.trim()),
            escape_html(username)
        )
    };
    let token_esc = escape_html(raw_token);
    let csrf_esc = escape_html(invite_csrf);
    let buttons_html = if providers.len() <= 1 {
        let idp_esc = providers
            .first()
            .map(|p| escape_html(&p.display_name))
            .unwrap_or_else(|| "SSO".to_string());
        format!(r#"    <button type="submit">Continue with {idp_esc}</button>"#)
    } else {
        let mut out = String::from(r#"    <div class="provider-list">"#);
        for (idx, provider) in providers.iter().enumerate() {
            let id_esc = escape_html(provider.id.as_str());
            let label_esc = escape_html(&provider.display_name);
            let cls = if idx == 0 {
                "provider-btn primary"
            } else {
                "provider-btn"
            };
            out.push_str(&format!(
                "\n      <button type=\"submit\" name=\"provider\" value=\"{id_esc}\" class=\"{cls}\">Continue with {label_esc}</button>"
            ));
        }
        out.push_str("\n    </div>");
        out
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Accept Invitation - lifecontext</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#f4f7f8; color:#0f172a; margin:0; padding:24px; display:flex; justify-content:center; align-items:center; min-height:100vh; box-sizing:border-box; }}
  .card {{ background:#fff; border:1px solid #dbe4ea; border-radius:12px; max-width:460px; width:100%; padding:28px; box-shadow:0 8px 24px rgba(15,23,42,.06); }}
  h1 {{ font-size:20px; margin:0 0 10px; }}
  p {{ color:#475569; font-size:14px; line-height:1.5; margin:0 0 20px; }}
  .provider-list {{ display:flex; flex-direction:column; gap:10px; }}
  button {{ width:100%; border-radius:8px; padding:11px 18px; font-size:14px; font-weight:600; cursor:pointer; border:1px solid transparent; background:#0d9488; color:#fff; }}
  button.provider-btn {{ background:#fff; color:#0f172a; border-color:#cbd5e1; }}
  button.provider-btn.primary {{ background:#0d9488; color:#fff; border-color:transparent; }}
</style>
</head>
<body>
<main class="card">
  <h1>Join lifecontext</h1>
  <p>You have been invited to join lifecontext as <strong>{user_label}</strong>. Continue below to link your identity and sign in.</p>
  <form method="POST" action="/invite/accept">
    <input type="hidden" name="token" value="{token_esc}">
    <input type="hidden" name="invite_csrf" value="{csrf_esc}">
{buttons_html}
  </form>
</main>
</body>
</html>"#
    )
}

fn provider_chooser_html_response(
    title: &str,
    subtitle: &str,
    options: &[(String, String)],
) -> Response {
    let html = render_provider_chooser_page(title, subtitle, options);
    let mut resp = (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        html,
    )
        .into_response();
    add_no_store_headers(&mut resp);
    resp.headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONSENT_CSP_FALLBACK),
    );
    resp
}

fn render_provider_chooser_page(
    title: &str,
    subtitle: &str,
    options: &[(String, String)],
) -> String {
    let title_esc = escape_html(title);
    let subtitle_esc = escape_html(subtitle);
    let mut links = String::new();
    for (idx, (display_name, href)) in options.iter().enumerate() {
        let label_esc = escape_html(display_name);
        let href_esc = escape_html(href);
        let cls = if idx == 0 {
            "provider-btn primary"
        } else {
            "provider-btn"
        };
        links.push_str(&format!(
            "    <a class=\"{cls}\" href=\"{href_esc}\">Continue with {label_esc}</a>\n"
        ));
    }
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{title_esc} - lifecontext</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#f4f7f8; color:#0f172a; margin:0; padding:24px; display:flex; justify-content:center; align-items:center; min-height:100vh; box-sizing:border-box; }}
  .card {{ background:#fff; border:1px solid #dbe4ea; border-radius:12px; max-width:460px; width:100%; padding:28px; box-shadow:0 8px 24px rgba(15,23,42,.06); }}
  h1 {{ font-size:20px; margin:0 0 10px; }}
  p {{ color:#475569; font-size:14px; line-height:1.5; margin:0 0 20px; }}
  .provider-list {{ display:flex; flex-direction:column; gap:10px; }}
  a.provider-btn {{ display:block; box-sizing:border-box; width:100%; text-align:center; text-decoration:none; border-radius:8px; padding:11px 18px; font-size:14px; font-weight:600; border:1px solid #cbd5e1; background:#fff; color:#0f172a; }}
  a.provider-btn.primary {{ background:#0d9488; color:#fff; border-color:transparent; }}
</style>
</head>
<body>
<main class="card">
  <h1>{title_esc}</h1>
  <p>{subtitle_esc}</p>
  <div class="provider-list">
{links}  </div>
</main>
</body>
</html>"#
    )
}

fn render_invite_error_page(title: &str, message: &str) -> String {
    let title_esc = escape_html(title);
    let msg_esc = escape_html(message);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{title_esc} - lifecontext</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#f4f7f8; color:#0f172a; margin:0; padding:24px; display:flex; justify-content:center; align-items:center; min-height:100vh; box-sizing:border-box; }}
  .card {{ background:#fff; border:1px solid #dbe4ea; border-radius:12px; max-width:460px; width:100%; padding:28px; box-shadow:0 8px 24px rgba(15,23,42,.06); }}
  h1 {{ font-size:20px; margin:0 0 10px; }}
  p {{ color:#475569; font-size:14px; line-height:1.5; margin:0; }}
</style>
</head>
<body>
<main class="card">
  <h1>{title_esc}</h1>
  <p>{msg_esc}</p>
</main>
</body>
</html>"#
    )
}

#[derive(Debug, Deserialize)]
struct ConsentForm {
    consent_token: Option<String>,
    decision: Option<String>,
}

async fn oauth_consent(
    State(state): State<Arc<OAuthState>>,
    headers: HeaderMap,
    Form(form): Form<ConsentForm>,
) -> Response {
    let issuer = state.config.server.public_base_url_trimmed();
    let clear_consent_cookie = state.build_clear_oauth_consent_cookie();

    if let Err(rej) = verify_consent_submission_origin(&headers, issuer) {
        tracing::warn!(
            origin_kind = rej.origin_kind,
            sec_fetch_site = rej.sec_fetch_site,
            "rejected /oauth/consent: origin check failed"
        );
        let mut resp = oauth_json_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "Cross-origin consent submission rejected.",
        );
        if let Ok(val) = HeaderValue::from_str(&clear_consent_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        return resp;
    }

    let Some(token) = form.consent_token.as_deref().filter(|s| !s.is_empty()) else {
        let mut resp = oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing consent_token.",
        );
        if let Ok(val) = HeaderValue::from_str(&clear_consent_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        return resp;
    };

    // Single-use atomic removal prevents replay.
    let pending = {
        let mut consents = state.pending_consents.write().await;
        let now = Instant::now();
        consents.retain(|_, v| v.expires_at > now);
        consents.remove(token)
    };

    let Some(pending) = pending else {
        let mut resp = oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Authorization confirmation expired or already used. Please restart sign-in from your client.",
        );
        if let Ok(val) = HeaderValue::from_str(&clear_consent_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        return resp;
    };

    let cookie_ok = extract_cookie(&headers, state.oauth_consent_cookie_name())
        .filter(|v| !v.is_empty())
        .map(|raw| bool::from(hash_token(raw).ct_eq(&pending.binding_nonce_hash)))
        .unwrap_or(false);
    if !cookie_ok {
        tracing::warn!("rejected /oauth/consent: missing or mismatched binding cookie");
        let mut resp = redirect_oauth_error(
            &pending.redirect_uri,
            "access_denied",
            "Authorization confirmation failed (browser session mismatch).",
            pending.client_state.as_deref(),
            issuer,
        );
        if let Ok(val) = HeaderValue::from_str(&clear_consent_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        return resp;
    }

    if ConsentDecision::parse(form.decision.as_deref()) != ConsentDecision::Approve {
        let mut resp = redirect_oauth_error(
            &pending.redirect_uri,
            "access_denied",
            "User denied authorization.",
            pending.client_state.as_deref(),
            issuer,
        );
        if let Ok(val) = HeaderValue::from_str(&clear_consent_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        return resp;
    }

    let identity = match state
        .lookup_user_identity(pending.user_id, &pending.oidc_issuer, &pending.rauthy_sub)
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => {
            let mut resp = redirect_oauth_error(
                &pending.redirect_uri,
                "access_denied",
                "User account is disabled or identity is no longer linked.",
                pending.client_state.as_deref(),
                issuer,
            );
            if let Ok(val) = HeaderValue::from_str(&clear_consent_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            return resp;
        }
        Err(err) => {
            tracing::error!(error = %err, "failed verifying user identity on consent");
            let mut resp = redirect_oauth_error(
                &pending.redirect_uri,
                "server_error",
                "Failed to verify user account.",
                pending.client_state.as_deref(),
                issuer,
            );
            if let Ok(val) = HeaderValue::from_str(&clear_consent_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            return resp;
        }
    };
    if identity
        .user
        .tokens_valid_after
        .is_some_and(|cutoff| pending.authenticated_at <= cutoff)
    {
        tracing::warn!(
            user_id = %pending.user_id,
            "rejected /oauth/consent: login predates tokens_valid_after"
        );
        let mut resp = redirect_oauth_error(
            &pending.redirect_uri,
            "access_denied",
            "Session was revoked; please sign in again.",
            pending.client_state.as_deref(),
            issuer,
        );
        if let Ok(val) = HeaderValue::from_str(&clear_consent_cookie) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        return resp;
    }

    // Mark dynamically registered client as genuinely user-authorized (`last_used_at = now()`).
    if pending.is_dynamic && !state.has_static_test_users() {
        let _ = touch_dynamic_client_last_used(state.pools.main_pool(), &pending.client_id).await;
    }

    // Mint single-use 60s MCP authorization code.
    let mcp_code = generate_random_token();
    {
        let mut codes = state.auth_codes.write().await;
        let now = Instant::now();
        codes.retain(|_, v| v.expires_at > now);
        if codes.len() >= MAX_AUTH_CODES {
            let mut resp = redirect_oauth_error(
                &pending.redirect_uri,
                "temporarily_unavailable",
                "Too many pending authorization codes; please retry.",
                pending.client_state.as_deref(),
                issuer,
            );
            if let Ok(val) = HeaderValue::from_str(&clear_consent_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            return resp;
        }
        codes.insert(
            mcp_code.clone(),
            IssuedAuthCode {
                client_id: pending.client_id,
                redirect_uri: pending.redirect_uri.clone(),
                client_code_challenge: pending.client_code_challenge,
                resource: pending.resource,
                scope: pending.scope,
                oidc_issuer: pending.oidc_issuer,
                rauthy_sub: pending.rauthy_sub,
                user_id: pending.user_id,
                authenticated_at: pending.authenticated_at,
                expires_at: now + AUTH_CODE_TTL,
            },
        );
    }

    let Ok(mut dest) = Url::parse(&pending.redirect_uri) else {
        return oauth_json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Invalid registered redirect_uri.",
        );
    };
    {
        let mut qp = dest.query_pairs_mut();
        qp.append_pair("code", &mcp_code);
        if let Some(ref client_state) = pending.client_state {
            qp.append_pair("state", client_state);
        }
        qp.append_pair("iss", issuer);
    }

    let mut resp = redirect_found(dest.as_str());
    if let Ok(val) = HeaderValue::from_str(&clear_consent_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    resp
}

const CONSENT_CSP_FALLBACK: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Structured reason for rejecting a `POST /oauth/consent` submission's origin headers.
/// Contains only static classification labels - never raw header values, cookies, or tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConsentOriginRejection {
    pub(crate) origin_kind: &'static str,
    pub(crate) sec_fetch_site: &'static str,
}

fn classify_sec_fetch_site(headers: &HeaderMap) -> Result<Option<&'static str>, &'static str> {
    let mut iter = headers.get_all("sec-fetch-site").iter();
    let Some(first) = iter.next() else {
        return Ok(None);
    };
    if iter.next().is_some() {
        return Err("duplicate");
    }
    let Ok(raw) = first.to_str() else {
        return Err("invalid_utf8");
    };
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("same-origin") {
        Ok(Some("same-origin"))
    } else if trimmed.eq_ignore_ascii_case("none") {
        Ok(Some("none"))
    } else if trimmed.eq_ignore_ascii_case("same-site") {
        Ok(Some("same-site"))
    } else if trimmed.eq_ignore_ascii_case("cross-site") {
        Ok(Some("cross-site"))
    } else {
        Err("other")
    }
}

/// Validate `Origin` and `Sec-Fetch-Site` headers for `POST /oauth/consent`.
///
/// Unlike `/api/*` XHR endpoints (which use strict `verify_same_origin`), `/oauth/callback`
/// is reached via a cross-origin redirect from Rauthy (`id.ts.example.com`), which taints the
/// navigation origin in WebKit/iOS Safari (`ASWebAuthenticationSession` / Safari 18+) so the
/// consent `<form method="POST">` sends `Origin: null` (or omits `Origin`).
///
/// `POST /oauth/consent` independently enforces BOTH a 256-bit single-use `consent_token`
/// form field AND a 256-bit `HttpOnly` `__Host-lc_consent` binding cookie in constant time.
/// This check blocks all concrete cross-origin submissions and any `cross-site`/`same-site`
/// `Sec-Fetch-Site` submissions while permitting WebKit's tainted `Origin: null` POSTs.
pub(crate) fn verify_consent_submission_origin(
    headers: &HeaderMap,
    public_base_url: &str,
) -> Result<(), ConsentOriginRejection> {
    let expected = public_base_url.trim_end_matches('/');

    let sfs = match classify_sec_fetch_site(headers) {
        Ok(val) => val,
        Err(bad_sfs) => {
            return Err(ConsentOriginRejection {
                origin_kind: "unchecked",
                sec_fetch_site: bad_sfs,
            });
        }
    };
    let sfs_label = sfs.unwrap_or("absent");

    let mut origin_iter = headers.get_all(header::ORIGIN).iter();
    if let Some(origin_val) = origin_iter.next() {
        if origin_iter.next().is_some() {
            return Err(ConsentOriginRejection {
                origin_kind: "duplicate",
                sec_fetch_site: sfs_label,
            });
        }
        let Ok(raw_origin) = origin_val.to_str() else {
            return Err(ConsentOriginRejection {
                origin_kind: "invalid_utf8",
                sec_fetch_site: sfs_label,
            });
        };
        let origin = raw_origin.trim().trim_end_matches('/');
        if origin.is_empty() {
            return Err(ConsentOriginRejection {
                origin_kind: "empty",
                sec_fetch_site: sfs_label,
            });
        }
        if origin.eq_ignore_ascii_case("null") {
            return match sfs {
                None | Some("same-origin" | "none") => Ok(()),
                Some(_) => Err(ConsentOriginRejection {
                    origin_kind: "null",
                    sec_fetch_site: sfs_label,
                }),
            };
        }
        if !origin.eq_ignore_ascii_case(expected) {
            return Err(ConsentOriginRejection {
                origin_kind: "mismatch",
                sec_fetch_site: sfs_label,
            });
        }
        return match sfs {
            None | Some("same-origin" | "none") => Ok(()),
            Some(_) => Err(ConsentOriginRejection {
                origin_kind: "exact",
                sec_fetch_site: sfs_label,
            }),
        };
    }

    match sfs {
        None | Some("same-origin" | "none") => Ok(()),
        Some(_) => Err(ConsentOriginRejection {
            origin_kind: "absent",
            sec_fetch_site: sfs_label,
        }),
    }
}

/// Build the Content-Security-Policy header for the `/oauth/callback` consent page.
///
/// CSP3 (enforced by WebKit/iOS Safari and Chromium) applies `form-action` to every URL
/// in the `302` redirect chain following `<form method="POST" action="/oauth/consent">`.
/// Including the validated `redirect_uri`'s exact `http`/`https` origin allows the final
/// redirect back to the OAuth client (e.g. `https://claude.ai` or `http://127.0.0.1:<port>`)
/// while keeping every other origin blocked.
pub(crate) fn build_multi_origin_csp(redirect_uris: &[String]) -> String {
    let mut origins: Vec<String> = Vec::new();
    for raw in redirect_uris {
        let Ok(parsed) = Url::parse(raw) else {
            continue;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            continue;
        }
        let origin = parsed.origin().ascii_serialization();
        if origin.is_empty()
            || origin == "null"
            || origin
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b';' || b == b'\'')
        {
            continue;
        }
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    if origins.is_empty() {
        return CONSENT_CSP_FALLBACK.to_string();
    }
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {}; frame-ancestors 'none'; base-uri 'none'",
        origins.join(" ")
    )
}

pub(crate) fn build_consent_csp(redirect_uri: &str) -> String {
    build_multi_origin_csp(&[redirect_uri.to_string()])
}

fn render_consent_page(
    db_role: &str,
    client_name: &str,
    client_id: &str,
    is_dynamic: bool,
    redirect_uri: &str,
    scope: &str,
    consent_token: &str,
) -> String {
    let role_esc = escape_html(db_role);
    let name_esc = escape_html(client_name);
    let id_esc = escape_html(client_id);
    let uri_esc = escape_html(redirect_uri);
    let scope_esc = escape_html(scope);
    let token_esc = escape_html(consent_token);
    let badge = if is_dynamic {
        r#"<span class="badge dcr">Dynamically Registered (DCR)</span>"#
    } else {
        r#"<span class="badge static">Pre-configured Client</span>"#
    };
    let offline_note = if scope_contains(scope, SCOPE_OFFLINE_ACCESS) {
        "<li><strong>offline_access</strong> - rotating 30-day refresh token for persistent access</li>"
    } else {
        ""
    };
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize Client - lifecontext</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#f4f7f8; color:#0f172a; margin:0; padding:24px; display:flex; justify-content:center; align-items:center; min-height:100vh; box-sizing:border-box; }}
  .card {{ background:#fff; border:1px solid #dbe4ea; border-radius:12px; max-width:520px; width:100%; padding:28px; box-shadow:0 8px 24px rgba(15,23,42,.06); }}
  h1 {{ font-size:20px; margin:0 0 8px; }}
  p {{ color:#475569; font-size:14px; line-height:1.5; margin:0 0 16px; }}
  .badge {{ display:inline-block; font-size:12px; font-weight:600; padding:3px 8px; border-radius:999px; margin-bottom:14px; }}
  .badge.static {{ background:#e0f2fe; color:#0369a1; }}
  .badge.dcr {{ background:#fef3c7; color:#92400e; }}
  dl {{ background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:12px 14px; margin:0 0 16px; font-size:13px; }}
  dt {{ font-weight:600; color:#64748b; margin-top:8px; }}
  dt:first-child {{ margin-top:0; }}
  dd {{ margin:2px 0 0; word-break:break-all; font-family:ui-monospace, SFMono-Regular, monospace; }}
  ul {{ margin:0 0 20px; padding-left:18px; font-size:13px; color:#334155; }}
  li {{ margin-bottom:6px; }}
  .actions {{ display:flex; gap:10px; justify-content:flex-end; }}
  button {{ border-radius:8px; padding:10px 18px; font-size:14px; font-weight:600; cursor:pointer; border:1px solid transparent; }}
  button.deny {{ background:#fff; color:#334155; border-color:#cbd5e1; }}
  button.approve {{ background:#0d9488; color:#fff; }}
</style>
</head>
<body>
<main class="card">
  <h1>Authorize access to lifecontext</h1>
  {badge}
  <p>Signed in as <strong>{role_esc}</strong>. Review the client details below before granting access to your context and vault.</p>
  <dl>
    <dt>Client</dt><dd>{name_esc}</dd>
    <dt>Client ID</dt><dd>{id_esc}</dd>
    <dt>Redirect URI</dt><dd>{uri_esc}</dd>
    <dt>Requested Scope</dt><dd>{scope_esc}</dd>
  </dl>
  <ul>
    <li><strong>lifecontext</strong> - read and write items, files, and vault data permitted for <code>{role_esc}</code></li>
    {offline_note}
  </ul>
  <form method="POST" action="/oauth/consent" class="actions">
    <input type="hidden" name="consent_token" value="{token_esc}">
    <button type="submit" name="decision" value="deny" class="deny">Deny</button>
    <button type="submit" name="decision" value="approve" class="approve">Approve</button>
  </form>
</main>
</body>
</html>"#
    )
}

#[derive(Debug, Deserialize)]
struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    resource: Option<String>,
}

#[derive(Debug, Serialize)]
struct TokenResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
}

async fn oauth_token(
    State(state): State<Arc<OAuthState>>,
    Form(form): Form<TokenForm>,
) -> Response {
    let Some(raw_grant_type) = form.grant_type.as_deref() else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing grant_type.",
        );
    };

    match OAuthGrantType::parse(raw_grant_type) {
        Some(OAuthGrantType::AuthorizationCode) => {
            handle_authorization_code_grant(state, form).await
        }
        Some(OAuthGrantType::RefreshToken) => handle_refresh_token_grant(state, form).await,
        None => oauth_json_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Supported grant types are authorization_code and refresh_token.",
        ),
    }
}

async fn handle_authorization_code_grant(state: Arc<OAuthState>, form: TokenForm) -> Response {
    let Some(code) = form.code.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_json_error(StatusCode::BAD_REQUEST, "invalid_request", "Missing code.");
    };
    let Some(client_id) = form.client_id.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing client_id.",
        );
    };
    let Some(redirect_uri) = form.redirect_uri.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing redirect_uri.",
        );
    };
    let Some(code_verifier) = form.code_verifier.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing PKCE code_verifier.",
        );
    };

    // Atomically consume authorization code (single-use).
    let issued = {
        let mut codes = state.auth_codes.write().await;
        let now = Instant::now();
        codes.retain(|_, v| v.expires_at > now);
        codes.remove(code)
    };

    let Some(issued) = issued else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Invalid or expired authorization code.",
        );
    };

    if issued.client_id != client_id || issued.redirect_uri != redirect_uri {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Authorization code client_id or redirect_uri mismatch.",
        );
    }

    let issuer = state.config.server.public_base_url_trimmed();
    if let Some(res) = form.resource.as_deref().filter(|s| !s.is_empty())
        && !is_matching_mcp_resource(res, &issued.resource, issuer)
    {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "Requested resource does not match authorization.",
        );
    }

    if !verify_pkce_s256(code_verifier, &issued.client_code_challenge) {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE S256 verification failed.",
        );
    }

    let resolved_client = match state.resolve_client(&issued.client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return oauth_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "Unknown client_id.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed resolving OAuth client on token exchange");
            return oauth_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to resolve OAuth client.",
            );
        }
    };

    let identity = match state
        .lookup_user_identity(issued.user_id, &issued.oidc_issuer, &issued.rauthy_sub)
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => {
            return oauth_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "User account is disabled or identity is no longer linked.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed verifying user identity on token exchange");
            return oauth_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to verify user account.",
            );
        }
    };

    if identity
        .user
        .tokens_valid_after
        .is_some_and(|cutoff| issued.authenticated_at <= cutoff)
    {
        tracing::warn!(
            user_id = %issued.user_id,
            "rejected authorization_code grant: login predates tokens_valid_after"
        );
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Session was revoked; please sign in again.",
        );
    }

    let access_token = match state.mint_access_token_with_actor(
        identity.user.user_id,
        &issued.oidc_issuer,
        &issued.rauthy_sub,
        &issued.client_id,
        Some(resolved_client.actor.clone()),
        &issued.scope,
        identity.user.tokens_valid_after,
    ) {
        Ok(t) => t,
        Err(err) => {
            tracing::error!(error = %err, "failed to mint access token");
            return oauth_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to issue access token.",
            );
        }
    };

    if resolved_client.is_dynamic
        && let Err(err) =
            touch_dynamic_client_last_used(state.pools.main_pool(), &issued.client_id).await
    {
        tracing::warn!(error = %err, client_id = %issued.client_id, "failed updating DCR client last_used_at");
    }

    let refresh_token = if scope_contains(&issued.scope, SCOPE_OFFLINE_ACCESS) {
        let raw_refresh = generate_random_token();
        let row = NewRefreshToken {
            token_hash: hash_token(&raw_refresh),
            family_id: Uuid::now_v7(),
            oidc_issuer: issued.oidc_issuer.clone(),
            oidc_subject: issued.rauthy_sub.clone(),
            user_id: identity.user.user_id,
            client_id: issued.client_id.clone(),
            scope: issued.scope.clone(),
            expires_at: Utc::now()
                + Duration::seconds(state.config.auth.refresh_token_ttl_secs as i64),
            created_at: Some(issued.authenticated_at),
        };
        if let Err(err) = insert_refresh_token(state.pools.main_pool(), &row).await {
            tracing::error!(error = %err, user_id = %identity.user.user_id, "failed to persist refresh token");
            return oauth_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to persist refresh token.",
            );
        }
        Some(raw_refresh)
    } else {
        None
    };

    let body = TokenResponse {
        access_token,
        token_type: "Bearer",
        expires_in: state.config.auth.access_token_ttl_secs,
        scope: issued.scope,
        refresh_token,
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    add_no_store_headers(&mut resp);
    resp
}

async fn handle_refresh_token_grant(state: Arc<OAuthState>, form: TokenForm) -> Response {
    let Some(refresh_token) = form.refresh_token.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing refresh_token.",
        );
    };
    let Some(client_id) = form.client_id.as_deref().filter(|s| !s.is_empty()) else {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing client_id.",
        );
    };
    let resolved_client = match state.resolve_client(client_id).await {
        Ok(Some(c)) => c,
        Ok(None) => {
            return oauth_json_error(
                StatusCode::BAD_REQUEST,
                "invalid_client",
                "Unknown client_id.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed resolving OAuth client on refresh");
            return oauth_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to validate OAuth client.",
            );
        }
    };

    let issuer = state.config.server.public_base_url_trimmed();
    let expected_resource = state.config.server.mcp_resource_uri();
    if let Some(res) = form.resource.as_deref().filter(|s| !s.is_empty())
        && !is_matching_mcp_resource(res, &expected_resource, issuer)
    {
        return oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "Requested resource does not match this MCP server.",
        );
    }

    match rotate_refresh_token(
        state.pools.main_pool(),
        &state.config,
        refresh_token,
        client_id,
    )
    .await
    {
        Ok(RotateOutcome::Rotated {
            oidc_issuer,
            oidc_subject,
            user_id,
            username: _,
            scope,
            new_refresh_token,
            tokens_valid_after,
        }) => {
            if resolved_client.is_dynamic
                && let Err(err) =
                    touch_dynamic_client_last_used(state.pools.main_pool(), client_id).await
            {
                tracing::warn!(error = %err, client_id = %client_id, "failed updating DCR client last_used_at on refresh");
            }
            let access_token = match state.mint_access_token_with_actor(
                user_id,
                &oidc_issuer,
                &oidc_subject,
                client_id,
                Some(resolved_client.actor),
                &scope,
                tokens_valid_after,
            ) {
                Ok(t) => t,
                Err(err) => {
                    tracing::error!(error = %err, "failed to mint refreshed access token");
                    return oauth_json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "Failed to issue access token.",
                    );
                }
            };
            let body = TokenResponse {
                access_token,
                token_type: "Bearer",
                expires_in: state.config.auth.access_token_ttl_secs,
                scope,
                refresh_token: Some(new_refresh_token),
            };
            let mut resp = (StatusCode::OK, Json(body)).into_response();
            add_no_store_headers(&mut resp);
            resp
        }
        Ok(RotateOutcome::InvalidGrant) => oauth_json_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Refresh token is invalid, expired, or revoked.",
        ),
        Err(err) => {
            tracing::error!(error = %err, "database error during refresh token rotation");
            oauth_json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed to rotate refresh token.",
            )
        }
    }
}

#[derive(Debug, Deserialize)]
struct RevokeForm {
    token: Option<String>,
    client_id: Option<String>,
    #[serde(rename = "token_type_hint")]
    _token_type_hint: Option<String>,
}

async fn oauth_revoke(
    State(state): State<Arc<OAuthState>>,
    Form(form): Form<RevokeForm>,
) -> Response {
    if let Some(token) = form.token.as_deref().filter(|s| !s.is_empty())
        && let Err(err) = revoke_token_by_value(
            state.pools.main_pool(),
            token,
            form.client_id.as_deref().filter(|s| !s.is_empty()),
        )
        .await
    {
        tracing::error!(error = %err, "failed to revoke refresh token");
        return oauth_json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Failed to revoke token.",
        );
    }

    // Per RFC 7009 Section 2.2, return 200 OK even for unknown/invalid tokens.
    let mut resp = StatusCode::OK.into_response();
    add_no_store_headers(&mut resp);
    resp
}

/// Filter out ASCII/Unicode control, bidi override, and invisible tag characters from user-visible names.
fn is_unsafe_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c as u32,
            0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x206F
                | 0xFEFF
                | 0xE0000..=0xE007F
        )
}

/// Restrict post-login redirect targets to `/` (with optional query string `/?...`) or legacy
/// `/sources` (normalized to `/?tab=sources` or `/?...`), bounded to `MAX_WEB_RETURN_TO_LEN`
/// bytes with valid ASCII header characters (prevents open redirects and header injection).
pub(crate) fn sanitize_web_return_to(return_to: &str) -> String {
    if return_to.len() > MAX_WEB_RETURN_TO_LEN
        || return_to.contains(['\r', '\n', '\\'])
        || return_to.chars().any(char::is_control)
        || HeaderValue::from_str(return_to).is_err()
    {
        return "/".to_string();
    }
    if return_to == "/" || return_to.starts_with("/?") {
        return return_to.to_string();
    }
    if return_to == "/sources" || return_to == "/sources/" {
        return "/?tab=sources".to_string();
    }
    if let Some(qs) = return_to.strip_prefix("/sources?") {
        return format!("/?{qs}");
    }
    "/".to_string()
}

/// Compute RFC 7636 `S256` code challenge (`BASE64URL-NOPAD(SHA256(verifier))`).
pub fn compute_pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Constant-time RFC 7636 `S256` PKCE verification.
pub fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    if !(43..=128).contains(&verifier.len()) {
        return false;
    }
    if !verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    if !is_valid_pkce_challenge(expected_challenge) {
        return false;
    }
    let computed = compute_pkce_s256(verifier);
    bool::from(computed.as_bytes().ct_eq(expected_challenge.as_bytes()))
}

/// Validate a base64url-unpadded SHA-256 PKCE `code_challenge` (43 ASCII chars).
pub fn is_valid_pkce_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

const MAX_SCOPE_LEN: usize = 512;

/// Match an RFC 8707 `resource` indicator against this MCP server's canonical resource URI.
///
/// Accepts the exact MCP URI (`https://host/mcp`), a single trailing slash (`https://host/mcp/`),
/// the base issuer (`https://host`), or the base issuer with a single trailing slash
/// (`https://host/`), while rejecting any different origin, query, fragment, double slash,
/// or unrelated path. Callers still store and mint JWT `aud` with canonical `expected_mcp_uri`.
pub(crate) fn is_matching_mcp_resource(
    raw: &str,
    expected_mcp_uri: &str,
    issuer_base: &str,
) -> bool {
    let base = issuer_base.trim_end_matches('/');
    let mcp = expected_mcp_uri.trim_end_matches('/');
    raw == mcp
        || raw.strip_suffix('/') == Some(mcp)
        || raw == base
        || raw.strip_suffix('/') == Some(base)
}

/// Normalize an OAuth 2.1 `scope` parameter with RFC 6749 Section 3.3 down-scoping:
/// - Rejects strings over 512 bytes, control/non-ASCII bytes, or tokens outside RFC 6749 `NQCHAR`.
/// - Omitted, empty, or containing only unrecognized valid scope tokens (e.g. `claudeai`,
///   `openid profile`, `mcp:tools`) grants `"lifecontext offline_access"` so AI apps still
///   receive rotating 30-day refresh tokens.
/// - Explicit `"lifecontext"` without `"offline_access"` grants `"lifecontext"`.
/// - Explicit `"offline_access"` (with or without `"lifecontext"` or unrecognized tokens)
///   grants `"lifecontext offline_access"`.
pub fn normalize_scope(raw: Option<&str>) -> std::result::Result<String, &'static str> {
    let default_scope = || format!("{SCOPE_LIFECONTEXT} {SCOPE_OFFLINE_ACCESS}");
    let Some(raw) = raw else {
        return Ok(default_scope());
    };
    if raw.len() > MAX_SCOPE_LEN {
        return Err("Scope exceeds maximum allowed length.");
    }
    if raw.bytes().any(|b| !(0x20..0x7F).contains(&b)) {
        return Err("Scope contains invalid characters.");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(default_scope());
    }

    let mut has_lifecontext = false;
    let mut has_offline = false;
    for tok in trimmed.split(' ').filter(|t| !t.is_empty()) {
        // RFC 6749 Section 3.3 NQCHAR = %x21 / %x23-5B / %x5D-7E (excludes SP, '"', '\').
        if !tok
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
        {
            return Err("Scope contains malformed token.");
        }
        match tok {
            SCOPE_LIFECONTEXT => has_lifecontext = true,
            SCOPE_OFFLINE_ACCESS => has_offline = true,
            _ => {}
        }
    }

    if has_lifecontext && !has_offline {
        Ok(SCOPE_LIFECONTEXT.to_string())
    } else {
        Ok(default_scope())
    }
}

pub fn scope_contains(scope: &str, required: &str) -> bool {
    scope.split_ascii_whitespace().any(|s| s == required)
}

fn oauth_json_error(status: StatusCode, error: &str, description: &str) -> Response {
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

fn redirect_oauth_error(
    redirect_uri: &str,
    error: &str,
    description: &str,
    client_state: Option<&str>,
    issuer: &str,
) -> Response {
    let Ok(mut url) = Url::parse(redirect_uri) else {
        return oauth_json_error(StatusCode::BAD_REQUEST, error, description);
    };
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("error", error);
        qp.append_pair("error_description", description);
        if let Some(st) = client_state {
            qp.append_pair("state", st);
        }
        qp.append_pair("iss", issuer);
    }
    redirect_found(url.as_str())
}

fn redirect_found(location: &str) -> Response {
    let Ok(loc) = HeaderValue::from_str(location) else {
        return oauth_json_error(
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
        return oauth_json_error(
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
