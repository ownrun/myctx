mod access_token;
mod callback;
mod invite;
mod logout;
mod person;
mod session;

use anyhow::{Context as _, Result};
use myctx_database::auth::audit::{AuthAuditAction, NewAuthAuditEvent, insert_auth_audit_event};
use myctx_database::db::DbPools;
use myctx_oidc::{Discovery, Provider};
use myctx_types::{OidcProviderId, ProviderRegistrationMode, SessionUuid, UserId};

pub use self::access_token::{AccessTokenVerifyError, verify_access_token};
pub use self::callback::{
    CallbackError, CallbackQuery, CallbackRedirectError, SignIn, complete_callback,
};
pub use self::invite::{InviteError, PendingInvite};
pub use self::logout::{Backchannel, LogoutError};
pub use self::session::{
    AUTH_TX_TTL, AuthPruneCounts, ConsoleSessionError, SessionToEnd, SignInStart, StartError,
    UnlinkError, WebSessionUser, encode_identity_id,
};
use crate::options::{ExternalAsOptions, OAuthOptions, ProviderOptions, SessionOptions};

struct SignInProvider {
    client: Provider,
    display_name: String,
    registration: ProviderRegistrationMode,
    groups_claim: String,
    allowed_groups: Vec<String>,
    backchannel_logout: bool,
    rp_initiated_logout: bool,
}

impl SignInProvider {
    fn new(options: ProviderOptions) -> Result<Self> {
        let ProviderOptions {
            client,
            display_name,
            registration,
            groups_claim,
            allowed_groups,
            backchannel_logout,
            rp_initiated_logout,
        } = options;
        Ok(Self {
            client: Provider::new(client)?,
            display_name,
            registration,
            groups_claim,
            allowed_groups,
            backchannel_logout,
            rp_initiated_logout,
        })
    }

    fn id(&self) -> &OidcProviderId {
        &self.client.options().id
    }

    fn issuer(&self) -> &str {
        self.client.options().issuer.as_str()
    }

    fn matches_allowed_groups(&self, groups: &[String]) -> bool {
        groups.iter().any(|g| self.allowed_groups.contains(g))
    }
}

/// The providers, and what sign-in needs from the settings and the database.
pub struct OAuthState {
    public_base_url: String,
    mcp_resource: String,
    external_as: ExternalAsOptions,
    sessions: SessionOptions,
    pools: DbPools,
    providers: Vec<SignInProvider>,
    /// Which of the providers issues the tokens of assistants.
    external_as_provider: usize,
}

impl OAuthState {
    pub fn new(options: OAuthOptions, pools: DbPools) -> Result<Self> {
        if options.providers.is_empty() {
            anyhow::bail!("at least one OIDC provider must be configured");
        }
        let external_as_provider = options
            .providers
            .iter()
            .position(|provider| provider.client.id == options.external_as.provider_id)
            .context("the provider for the tokens of assistants is not configured")?;
        let providers = options
            .providers
            .into_iter()
            .map(SignInProvider::new)
            .collect::<Result<_>>()?;

        Ok(Self {
            public_base_url: options.public_base_url,
            mcp_resource: options.mcp_resource,
            external_as: options.external_as,
            sessions: options.sessions,
            pools,
            providers,
            external_as_provider,
        })
    }

    /// RFC 8414 section 3.3 requires the exact issuer from discovery.
    pub async fn authorization_server_issuer(&self) -> Result<String> {
        Ok(self.external_as_provider().client.discover().await?.issuer)
    }

    pub async fn discover_all_oidc_providers(&self) -> Vec<(String, String, Result<Discovery>)> {
        let mut out = Vec::with_capacity(self.providers.len());
        for provider in &self.providers {
            let res = provider.client.discover().await;
            out.push((
                provider.id().as_str().to_string(),
                provider.issuer().to_string(),
                res,
            ));
        }
        out
    }

    pub fn has_multiple_providers(&self) -> bool {
        self.providers.len() > 1
    }

    /// Where a provider sends the browser after a sign-in.
    fn callback_uri(&self) -> String {
        format!("{}/oauth/callback", self.public_base_url)
    }

    fn resolve_provider(&self, provider_id: &str) -> Option<&SignInProvider> {
        let key = provider_id.trim().to_ascii_lowercase();
        self.providers.iter().find(|p| p.id().as_str() == key)
    }

    fn resolve_provider_by_issuer(&self, issuer: &str) -> Option<&SignInProvider> {
        let canonical = issuer.trim().trim_end_matches('/');
        self.providers.iter().find(|p| p.issuer() == canonical)
    }

    fn default_provider(&self) -> &SignInProvider {
        &self.providers[0]
    }

    fn external_as_provider(&self) -> &SignInProvider {
        &self.providers[self.external_as_provider]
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
