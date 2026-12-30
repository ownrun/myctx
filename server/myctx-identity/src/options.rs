//! What sign-in needs to know. The caller reads its settings, checks them and fills in these types.

use std::time::Duration;

use anyhow::{Context, Result};
use myctx_secret::SecretText;
use myctx_types::{EffectiveScopes, OidcIssuer, OidcProviderId, ProviderRegistrationMode};
use nutype::nutype;
use url::Url;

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

/// How the server proves to a provider who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthMethod {
    None,
    ClientSecretBasic,
    ClientSecretPost,
}

/// With it the server proves to a provider who it is when somebody signs in.
#[nutype(derive(Debug, Clone, AsRef))]
pub struct OidcClientSecret(SecretText);

/// The same when it asks a provider about the token of an assistant.
#[nutype(derive(Debug, Clone, AsRef))]
pub struct IntrospectionClientSecret(SecretText);

/// A service where people sign in.
#[derive(Debug, Clone)]
pub struct ProviderOptions {
    pub id: OidcProviderId,
    /// The name on the sign-in button.
    pub display_name: String,
    pub issuer: OidcIssuer,
    pub client_id: String,
    pub client_auth: ClientAuthMethod,
    pub client_secret: Option<OidcClientSecret>,
    pub scopes: Vec<String>,
    /// Who may sign in without an invitation.
    pub registration: ProviderRegistrationMode,
    /// The claim with the groups of a person. Dots lead into nested claims.
    pub groups_claim: String,
    pub allowed_groups: Vec<String>,
    /// The provider may end sessions here.
    pub backchannel_logout: bool,
    /// Signing out here also signs out at the provider.
    pub rp_initiated_logout: bool,
    /// Where the server reaches the provider, if not at its public address.
    pub internal_url: Option<Url>,
    /// Name the public address of the provider in requests to `internal_url`.
    pub forward_public_host: bool,
}

impl ProviderOptions {
    /// The host of the issuer, and its port if it is not the usual one.
    pub(crate) fn public_host(&self) -> Result<String> {
        let parsed = Url::parse(self.issuer.as_str())
            .with_context(|| format!("invalid provider issuer: {}", self.issuer))?;
        let host = parsed.host_str().context("provider issuer missing host")?;
        Ok(match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        })
    }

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
    /// Ask the provider about each token, so that a revoked one stops working at once.
    pub introspect: bool,
    /// If not set, the provider names the address itself.
    pub introspection_url: Option<Url>,
    pub introspection_client_id: Option<String>,
    pub introspection_client_secret: Option<IntrospectionClientSecret>,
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
