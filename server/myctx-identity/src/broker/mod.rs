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
use myctx_types::{SessionUuid, UserId};

pub use self::access_token::{AccessTokenVerifyError, verify_access_token_detailed};
pub use self::callback::{
    CallbackError, CallbackQuery, CallbackRedirectError, SignIn, complete_callback,
};
pub use self::invite::{InviteError, PendingInvite};
pub use self::logout::{Backchannel, LogoutError};
pub use self::session::{
    AUTH_TX_TTL, AuthPruneCounts, ConsoleSessionError, SessionToEnd, SignInStart, WebSessionUser,
    decode_identity_id, encode_identity_id,
};
use crate::oidc::{Discovery, Provider};
use crate::options::{ExternalAsOptions, OAuthOptions, ProviderOptions, SessionOptions};

struct SignInProvider {
    options: ProviderOptions,
    client: Provider,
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
            .map(|options| {
                Ok(SignInProvider {
                    client: Provider::new(options.client.clone())?,
                    options,
                })
            })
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
                provider.options.client.id.as_str().to_string(),
                provider.options.client.issuer.as_str().to_string(),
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

    fn resolve_provider(&self, provider_id: &str) -> Option<&SignInProvider> {
        let key = provider_id.trim().to_ascii_lowercase();
        self.providers.get(*self.providers_by_id.get(&key)?)
    }

    fn resolve_provider_by_issuer(&self, issuer: &str) -> Option<&SignInProvider> {
        let canonical = issuer.trim().trim_end_matches('/');
        self.providers
            .iter()
            .find(|p| p.options.client.issuer.as_str() == canonical)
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
