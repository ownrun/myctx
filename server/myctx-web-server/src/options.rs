//! What the web addresses need to know. The caller reads its settings, checks them and fills in these types.

use std::time::Duration;

use myctx_types::{OidcIssuer, OidcProviderId, ProviderRegistrationMode};

#[derive(Debug, Clone)]
pub struct HttpOptions {
    /// The address of the server in the browser, without a slash at the end.
    pub public_base_url: String,
    /// The address that assistants connect to.
    pub mcp_resource: String,
    /// The websites whose pages may call `/mcp`.
    pub mcp_allowed_origins: Vec<String>,
    /// How many requests of assistants run at once.
    pub mcp_max_concurrent: usize,
    pub mcp_request_timeout: Duration,
    /// Show the list of tools without a sign-in.
    pub public_tool_list: bool,
    /// The first one is used when a person does not choose. There must be one.
    pub providers: Vec<SignInProvider>,
    pub external_as: ExternalAsOptions,
    /// How long a browser keeps the cookie of a sign-in.
    pub session_absolute_ttl: Duration,
    /// How recent a sign-in must be for a sensitive action.
    pub fresh_auth_ttl: Duration,
    /// The limit for a request that saves a document.
    pub max_save_request_bytes: usize,
    /// How long a request for a file can take. Uploads get more if this is short.
    pub file_request_timeout: Duration,
    /// How long something deleted can be restored. Zero deletes it for good at once.
    pub trash_days: u16,
    /// The store for new files takes some. A store with old keys can be read only.
    pub accepts_files: bool,
    pub connected_account_defaults: ConnectedAccountDefaults,
}

/// A service where people sign in.
#[derive(Debug, Clone)]
pub struct SignInProvider {
    pub id: OidcProviderId,
    /// The name on the sign-in button.
    pub display_name: String,
    pub issuer: OidcIssuer,
    /// Who may sign in without an invitation.
    pub registration: ProviderRegistrationMode,
}

/// The provider that issues the tokens of assistants.
#[derive(Debug, Clone)]
pub struct ExternalAsOptions {
    pub issuer: OidcIssuer,
    /// What an assistant can ask for.
    pub scopes_supported: Vec<String>,
    /// What every token needs.
    pub required_scopes: Vec<String>,
}

/// For a new mailbox, if the person does not say otherwise.
#[derive(Debug, Clone, Copy)]
pub struct ConnectedAccountDefaults {
    /// How many messages the first sync reads. Nobody can choose more.
    pub max_initial_messages: u32,
    pub poll_interval: Duration,
}

impl HttpOptions {
    pub(crate) fn default_provider(&self) -> &SignInProvider {
        &self.providers[0]
    }

    pub(crate) fn provider_by_issuer(&self, issuer: &str) -> Option<&SignInProvider> {
        let canonical = issuer.trim().trim_end_matches('/');
        self.providers
            .iter()
            .find(|provider| provider.issuer.as_str() == canonical)
    }
}
