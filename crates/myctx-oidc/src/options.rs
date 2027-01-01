use anyhow::{Context as _, Result};
use myctx_secret::SecretText;
use myctx_types::{OidcIssuer, OidcProviderId};
use nutype::nutype;
use url::Url;

/// How the server proves to a provider who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthMethod {
    None,
    ClientSecretBasic,
    ClientSecretPost,
}

/// With it the server proves to a provider who it is when somebody signs in.
#[nutype(derive(Debug, Clone, AsRef))]
pub struct ClientSecret(SecretText);

/// The same when it asks a provider about the token of an assistant.
#[nutype(derive(Debug, Clone, AsRef))]
pub struct IntrospectionSecret(SecretText);

/// What the server needs to know to talk to a provider.
#[derive(Debug, Clone)]
pub struct ClientOptions {
    /// Its name in the settings. The provider never gets it.
    pub id: OidcProviderId,
    pub issuer: OidcIssuer,
    pub client_id: String,
    pub client_auth: ClientAuthMethod,
    pub client_secret: Option<ClientSecret>,
    pub scopes: Vec<String>,
    /// Where the server reaches the provider, if not at its public address.
    pub internal_url: Option<Url>,
    /// Name the public address of the provider in requests to `internal_url`.
    pub forward_public_host: bool,
    /// Ask the provider about each access token, so that a revoked one stops working at once.
    pub introspection: Option<IntrospectionOptions>,
}

#[derive(Debug, Clone)]
pub struct IntrospectionOptions {
    /// If not set, the provider names the address itself.
    pub url: Option<Url>,
    /// No token is accepted without it.
    pub client_id: Option<String>,
    /// No token is accepted without it.
    pub client_secret: Option<IntrospectionSecret>,
}

impl ClientOptions {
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
}
