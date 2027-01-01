mod access_token;
mod callback;
mod invite;
mod logout;
mod person;
mod session;

use std::collections::HashMap;

use anyhow::Result;
use myctx_database::auth::audit::{AuthAuditAction, NewAuthAuditEvent, insert_auth_audit_event};
use myctx_database::db::DbPools;
use myctx_oidc::{Discovery, Provider};
use myctx_types::{OidcProviderId, ProviderRegistrationMode, SessionUuid, UserId};

pub use self::access_token::{AccessTokenVerifyError, verify_access_token_detailed};
pub use self::callback::{
    CallbackError, CallbackQuery, CallbackRedirectError, SignIn, complete_callback,
};
pub use self::invite::{InviteError, PendingInvite};
pub use self::logout::{Backchannel, LogoutError};
pub use self::session::{
    AUTH_TX_TTL, AuthPruneCounts, ConsoleSessionError, SessionToEnd, SignInStart, UnlinkError,
    WebSessionUser, decode_identity_id, encode_identity_id,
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

/// Shared external-AS Resource Server, OIDC RP BFF, Back-Channel Logout, and Invite state.
pub struct OAuthState {
    public_base_url: String,
    mcp_resource: String,
    external_as: ExternalAsOptions,
    sessions: SessionOptions,
    pools: DbPools,
    providers: Vec<SignInProvider>,
    providers_by_id: HashMap<String, usize>,
}

impl OAuthState {
    pub fn new(options: OAuthOptions, pools: DbPools) -> Result<Self> {
        if options.providers.is_empty() {
            anyhow::bail!("at least one OIDC provider must be configured");
        }
        let providers_by_id = options
            .providers
            .iter()
            .enumerate()
            .map(|(idx, provider)| (provider.client.id.as_str().to_string(), idx))
            .collect();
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
            providers_by_id,
        })
    }

    /// RFC 8414 section 3.3 requires the exact issuer from discovery.
    pub async fn authorization_server_issuer(&self) -> Result<Option<String>> {
        let id = self.external_as.provider_id.as_str();
        let Some(provider) = self.resolve_provider(id) else {
            return Ok(None);
        };
        Ok(Some(provider.client.discover().await?.issuer))
    }

    pub async fn discover_oidc(&self) -> Result<Discovery> {
        self.default_provider().client.discover().await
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

    pub fn has_provider(&self, provider_id: &str) -> bool {
        self.resolve_provider(provider_id).is_some()
    }

    /// Where a provider sends the browser after a sign-in.
    fn callback_uri(&self) -> String {
        format!("{}/oauth/callback", self.public_base_url)
    }

    fn resolve_provider(&self, provider_id: &str) -> Option<&SignInProvider> {
        let key = provider_id.trim().to_ascii_lowercase();
        self.providers.get(*self.providers_by_id.get(&key)?)
    }

    fn resolve_provider_by_issuer(&self, issuer: &str) -> Option<&SignInProvider> {
        let canonical = issuer.trim().trim_end_matches('/');
        self.providers.iter().find(|p| p.issuer() == canonical)
    }

    fn default_provider(&self) -> &SignInProvider {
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
