mod callback;
mod invite;
mod logout;
mod oidc;
mod repo;
mod session;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use anyhow::{Context, Result, bail};
use myctx_core::config::Config;
use myctx_core::db::DbPools;
#[cfg(any(test, feature = "test-util"))]
use myctx_core::db::UserIdentity;
use tokio::sync::{Mutex, RwLock};

pub use self::callback::{CallbackError, CallbackQuery, SignIn, complete_callback};
pub use self::invite::{InviteError, PendingInvite};
pub use self::logout::{Backchannel, LogoutError};
pub use self::oidc::{AccessTokenVerifyError, verify_access_token_detailed};
use self::oidc::{DiscoveryCache, JwksCache, OidcProviderRuntime};
pub use self::oidc::{
    OidcDiscoveryDoc, OidcProbeSummary, probe_oidc_discovery_and_jwks,
    probe_oidc_provider_discovery_and_jwks,
};
#[cfg(any(test, feature = "test-util"))]
pub use self::oidc::{
    find_matching_jwk_for_algorithm, rewrite_oidc_backend_url_for_provider,
    validate_jwk_for_algorithm, validate_oidc_endpoint_url,
};
use self::repo::AuthRepo;
pub use self::repo::InviteSummary;
#[cfg(any(test, feature = "test-util"))]
pub use self::repo::{TestAuthStore, TestInvite};
pub use self::session::sanitize_web_return_to;
pub use self::session::{
    AUTH_TX_COOKIE_NAME, AuthCookie, AuthPruneCounts, ConsoleSessionError, WEB_SESSION_COOKIE_NAME,
    WebSessionUser, compute_pkce_s256, decode_identity_id, encode_identity_id,
    generate_random_token, hash_token,
};
use self::session::{AUTH_TX_TTL_SECS, INVITE_CSRF_TTL_SECS};

/// Shared external-AS Resource Server, OIDC RP BFF, Back-Channel Logout, and Invite state.
pub struct OAuthState {
    config: Arc<Config>,
    repo: AuthRepo,
    http_client: reqwest::Client,
    providers: Vec<Arc<OidcProviderRuntime>>,
    providers_by_id: HashMap<String, Arc<OidcProviderRuntime>>,
}

impl OAuthState {
    pub fn new(config: Arc<Config>, pools: DbPools) -> Result<Self> {
        Self::with_repo(config, AuthRepo::pg(pools))
    }

    fn with_repo(config: Arc<Config>, repo: AuthRepo) -> Result<Self> {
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
                discovery_refresh_lock: Mutex::new(()),
                jwks: RwLock::new(JwksCache::default()),
                jwks_refresh_lock: Mutex::new(()),
            });
            providers_by_id.insert(id_key, Arc::clone(&runtime));
            providers.push(runtime);
        }

        Ok(Self {
            config,
            repo,
            http_client,
            providers,
            providers_by_id,
        })
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn with_test_users(
        config: Arc<Config>,
        _pools: DbPools,
        users: Vec<UserIdentity>,
    ) -> Result<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        Self::with_repo(config, AuthRepo::in_memory(users))
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn set_test_invites(&self, invites: Vec<TestInvite>) {
        self.repo.set_test_invites(invites).await;
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_store_snapshot(&self) -> TestAuthStore {
        self.repo.test_store_snapshot().await
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn mutate_test_store<F>(&self, f: F)
    where
        F: FnOnce(&mut TestAuthStore),
    {
        self.repo.mutate_test_store(f).await;
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn clear_oidc_refresh_cooldowns_for_test(&self) {
        for provider in &self.providers {
            provider.discovery.write().await.last_refresh_attempt = None;
            provider.jwks.write().await.last_refresh_attempt = None;
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// RFC 8414 section 3.3 requires the exact issuer from discovery.
    pub async fn authorization_server_issuer(&self) -> Result<Option<String>> {
        let id = self.config.auth.external_as.provider_id.as_str();
        let Some(provider) = self.resolve_provider(id) else {
            return Ok(None);
        };
        Ok(Some(
            oidc::discover_oidc_provider(self, &provider).await?.issuer,
        ))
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

    pub fn build_invite_csrf_cookie(&self, csrf_token: &str) -> String {
        AuthCookie::InviteCsrf.build_set(self.is_https(), csrf_token, INVITE_CSRF_TTL_SECS)
    }

    pub fn build_clear_invite_csrf_cookie(&self) -> String {
        AuthCookie::InviteCsrf.build_clear(self.is_https())
    }
}
