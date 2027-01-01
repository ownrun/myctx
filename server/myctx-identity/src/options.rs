//! What sign-in needs to know. The caller reads its settings, checks them and fills in these types.

use std::time::Duration;

use myctx_types::{EffectiveScopes, OidcProviderId, ProviderRegistrationMode};

use crate::oidc::ClientOptions;

#[derive(Debug, Clone)]
pub struct OAuthOptions {
    /// The address of the server in the browser, without a slash at the end.
    pub public_base_url: String,
    /// The address for which a provider must have issued the token of an assistant.
    pub mcp_resource: String,
    /// The first one is used when a person does not choose.
    pub providers: Vec<ProviderOptions>,
    pub external_as: ExternalAsOptions,
    pub sessions: SessionOptions,
}

/// A service where people sign in.
#[derive(Debug, Clone)]
pub struct ProviderOptions {
    pub client: ClientOptions,
    /// The name on the sign-in button.
    pub display_name: String,
    /// Who may sign in without an invitation.
    pub registration: ProviderRegistrationMode,
    /// The claim with the groups of a person. Dots lead into nested claims.
    pub groups_claim: String,
    pub allowed_groups: Vec<String>,
    /// The provider may end sessions here.
    pub backchannel_logout: bool,
    /// Signing out here also signs out at the provider.
    pub rp_initiated_logout: bool,
}

impl ProviderOptions {
    pub(crate) fn matches_allowed_groups(&self, groups: &[String]) -> bool {
        groups.iter().any(|g| self.allowed_groups.contains(g))
    }
}

/// The provider that issues the tokens of assistants.
#[derive(Debug, Clone)]
pub struct ExternalAsOptions {
    pub provider_id: OidcProviderId,
    /// Every token needs these scopes.
    pub required_scopes: Vec<String>,
    /// The rights of a token that names none.
    pub default_scopes: EffectiveScopes,
}

/// How long a sign-in to the console lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionOptions {
    pub idle_ttl: Duration,
    pub absolute_ttl: Duration,
    /// After this time a person must show again that they are in an allowed group.
    pub eligibility_recheck_ttl: Duration,
    /// How recent a sign-in must be for a sensitive action.
    pub fresh_auth_ttl: Duration,
}
