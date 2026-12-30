mod callback;
mod invite;
mod logout;
mod oidc;
mod session;

use std::collections::HashMap;
use std::time::Duration as StdDuration;

use anyhow::{Context, Result};
use myctx_db::db::DbPools;
use myctx_types::{SessionUuid, UserId};
use tokio::sync::{Mutex, RwLock};

pub use self::callback::{
    CallbackError, CallbackQuery, CallbackRedirectError, SignIn, complete_callback,
};
pub use self::invite::{InviteError, PendingInvite};
pub use self::logout::{Backchannel, LogoutError};
pub use self::oidc::{AccessTokenVerifyError, verify_access_token_detailed};
use self::oidc::{DiscoveryCache, JwksCache, OidcProviderRuntime};
pub use self::oidc::{OidcDiscoveryDoc, OidcProbeSummary, probe_oidc_provider_discovery_and_jwks};
pub use self::session::sanitize_web_return_to;
pub use self::session::{
    AUTH_TX_TTL, AuthPruneCounts, AuthTxToken, ConsoleSessionError, CsrfSecret, CsrfToken,
    SessionToken, SignInStart, WebSessionUser, decode_identity_id, encode_identity_id,
};
pub(crate) use self::session::{PkceVerifier, SignInNonce};
use crate::audit::{AuthAuditAction, NewAuthAuditEvent, insert_auth_audit_event};
use crate::options::{ExternalAsOptions, OAuthOptions, SessionOptions};

/// Shared external-AS Resource Server, OIDC RP BFF, Back-Channel Logout, and Invite state.
pub struct OAuthState {
    public_base_url: String,
    mcp_resource: String,
    external_as: ExternalAsOptions,
    sessions: SessionOptions,
    pools: DbPools,
    http_client: reqwest::Client,
    providers: Vec<OidcProviderRuntime>,
    providers_by_id: HashMap<String, usize>,
}

impl OAuthState {
    pub fn new(options: OAuthOptions, pools: DbPools) -> Result<Self> {
        let http_client = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build reqwest client for OIDC")?;

        if options.providers.is_empty() {
            anyhow::bail!("at least one OIDC provider must be configured");
        }
        let providers_by_id = options
            .providers
            .iter()
            .enumerate()
            .map(|(idx, provider)| (provider.id.as_str().to_string(), idx))
            .collect();
        let providers = options
            .providers
            .into_iter()
            .map(|options| OidcProviderRuntime {
                options,
                discovery: RwLock::new(DiscoveryCache::default()),
                discovery_refresh_lock: Mutex::new(()),
                jwks: RwLock::new(JwksCache::default()),
                jwks_refresh_lock: Mutex::new(()),
            })
            .collect();

        Ok(Self {
            public_base_url: options.public_base_url,
            mcp_resource: options.mcp_resource,
            external_as: options.external_as,
            sessions: options.sessions,
            pools,
            http_client,
            providers,
            providers_by_id,
        })
    }

    /// RFC 8414 section 3.3 requires the exact issuer from discovery.
    pub async fn authorization_server_issuer(&self) -> Result<Option<String>> {
        let id = self.external_as.provider_id.as_str();
        let Some(provider) = self.resolve_provider(id) else {
            return Ok(None);
        };
        Ok(Some(
            oidc::discover_oidc_provider(self, provider).await?.issuer,
        ))
    }

    pub fn has_multiple_providers(&self) -> bool {
        self.providers.len() > 1
    }

    pub fn has_provider(&self, provider_id: &str) -> bool {
        self.resolve_provider(provider_id).is_some()
    }

    fn resolve_provider(&self, provider_id: &str) -> Option<&OidcProviderRuntime> {
        let key = provider_id.trim().to_ascii_lowercase();
        self.providers.get(*self.providers_by_id.get(&key)?)
    }

    fn resolve_provider_by_issuer(&self, issuer: &str) -> Option<&OidcProviderRuntime> {
        let canonical = issuer.trim().trim_end_matches('/');
        self.providers
            .iter()
            .find(|p| p.options.issuer.as_str() == canonical)
    }

    fn default_provider(&self) -> &OidcProviderRuntime {
        &self.providers[0]
    }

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
        insert_auth_audit_event(&self.pools, &event).await;
    }
}
