use std::collections::HashSet;

use anyhow::{Context, Result};
use myctx_types::validated::{
    AuthScope, EffectiveScopes, OidcIssuer, OidcProviderId, is_loopback_url,
};
use serde::{Deserialize, Deserializer};
use url::Url;

use crate::defaults::{
    default_external_as_required_scopes, default_external_as_scopes_supported,
    default_oidc_display_name, default_oidc_groups_claim, default_oidc_scopes,
    default_session_absolute_ttl_secs, default_session_eligibility_recheck_ttl_secs,
    default_session_fresh_auth_ttl_secs, default_session_idle_ttl_secs,
};

/// Default OIDC provider identifier used for single-provider `[auth.provider]` configs.
pub const DEFAULT_OIDC_PROVIDER_ID: &str = "default";

/// OIDC token-endpoint client authentication method for Console RP flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    /// Public PKCE S256 client (`client_secret_env` forbidden).
    #[default]
    None,
    /// Confidential client authenticating via HTTP Basic header (`client_secret_env` required).
    ClientSecretBasic,
    /// Confidential client authenticating via form body (`client_secret_env` required).
    ClientSecretPost,
}

/// Explicit provider-level registration policy for unknown OIDC / external-AS identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderRegistrationMode {
    /// Reject unknown identities unless linked via an explicit invite or CLI binding (default).
    #[default]
    InviteOnly,
    /// Require live group membership (`groups_claim` intersecting `allowed_groups`) on every login
    /// and `/mcp` call, and JIT auto-provision unknown eligible identities as flat peer users.
    Group,
    /// Allow any authenticated user from this provider to JIT auto-provision as a flat peer user.
    /// Rejected at startup for well-known public consumer issuers.
    Anyone,
}

/// OIDC identity provider configuration (from `[auth.provider]` or `[[auth.providers]]`).
#[derive(Debug, Clone)]
pub struct OidcProviderConfig {
    /// Stable provider identifier (`^[a-z0-9][a-z0-9_-]{0,31}$`).
    pub id: OidcProviderId,
    /// Human-readable IdP label shown on sign-in & invite buttons (e.g. `"Rauthy"`, `"Keycloak"`).
    pub display_name: String,
    /// Canonical public OIDC issuer URL (without trailing slash).
    pub issuer: String,
    /// OIDC client ID registered with the upstream identity provider for Web Console RP flows.
    pub client_id: String,
    /// OIDC token-endpoint client authentication method (`none`, `client_secret_basic`, `client_secret_post`).
    pub client_auth: ClientAuthMethod,
    /// Environment variable name holding this provider's client secret (required iff `client_auth != None`).
    pub client_secret_env: Option<String>,
    /// OIDC scopes requested during browser authorization (must include `openid`).
    pub scopes: Vec<String>,
    /// Explicit provider-level registration policy (`invite_only` | `group` | `anyone`).
    pub registration: ProviderRegistrationMode,
    /// JWT claim name or dot-separated path (e.g. `"groups"` or `"realm_access.roles"`)
    /// checked when `registration = "group"`. Defaults to `"groups"`.
    pub groups_claim: String,
    /// Allowed group names required when `registration = "group"`.
    pub allowed_groups: Vec<String>,
    /// Mount `POST /oauth/backchannel-logout/{provider_id}` for OIDC Back-Channel Logout 1.0.
    pub backchannel_logout: bool,
    /// Include `logout_url` (from discovered `end_session_endpoint`) on Console `POST /api/auth/logout`.
    pub rp_initiated_logout: bool,
    /// Optional private/loopback URL origin for server-to-IdP calls (discovery, JWKS, token exchange).
    pub internal_url: Option<String>,
    /// Forward `Host`, `X-Forwarded-Proto`, and `X-Forwarded-For` from `issuer` onto `internal_url`.
    pub forward_public_host: bool,
}

impl OidcProviderConfig {
    /// Stable lowercase provider ID string.
    pub fn id_str(&self) -> &str {
        self.id.as_str()
    }

    /// Canonical public OIDC issuer URL without trailing slash.
    pub fn issuer_trimmed(&self) -> &str {
        self.issuer.trim_end_matches('/')
    }

    /// Host (and optional non-default port) from `issuer` (e.g. `auth.example.com`).
    pub fn public_host(&self) -> Result<String> {
        let parsed = Url::parse(&self.issuer)
            .with_context(|| format!("invalid provider issuer: {}", self.issuer))?;
        let host = parsed.host_str().context("provider issuer missing host")?;
        Ok(match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        })
    }

    /// Space-delimited OIDC `scope` query parameter value.
    pub fn scopes_param(&self) -> String {
        self.scopes.join(" ")
    }

    /// Returns `true` when unknown identities may be JIT auto-provisioned (`group` or `anyone`).
    pub fn allows_jit_provisioning(&self) -> bool {
        matches!(
            self.registration,
            ProviderRegistrationMode::Group | ProviderRegistrationMode::Anyone
        )
    }

    /// Returns `true` when `groups` intersects `self.allowed_groups` (exact match).
    pub fn matches_allowed_groups(&self, groups: &[String]) -> bool {
        groups
            .iter()
            .any(|g| self.allowed_groups.iter().any(|allowed| allowed == g))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOidcProviderConfig {
    #[serde(default)]
    id: Option<String>,
    #[serde(default = "default_oidc_display_name")]
    display_name: String,
    issuer: String,
    client_id: String,
    #[serde(default)]
    client_auth: ClientAuthMethod,
    #[serde(default)]
    client_secret_env: Option<String>,
    #[serde(
        default = "default_oidc_scopes",
        deserialize_with = "deserialize_scopes"
    )]
    scopes: Vec<String>,
    #[serde(default)]
    registration: ProviderRegistrationMode,
    #[serde(default)]
    groups_claim: Option<String>,
    #[serde(default)]
    allowed_groups: Vec<String>,
    #[serde(default)]
    backchannel_logout: bool,
    #[serde(default)]
    rp_initiated_logout: bool,
    #[serde(default)]
    internal_url: Option<String>,
    #[serde(default)]
    forward_public_host: bool,
}

/// External MCP-capable OAuth 2.1 Authorization Server configuration (`[auth.external_as]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalAsConfig {
    /// Configured OIDC provider ID acting as the external MCP OAuth 2.1 Authorization Server.
    pub provider_id: OidcProviderId,
    /// Canonical external AS issuer URL without trailing slash (resolved from `provider_id`).
    pub issuer: String,
    /// Scopes advertised in RFC 9728 `scopes_supported`.
    pub scopes_supported: Vec<String>,
    /// Initial scopes advertised in `401 WWW-Authenticate` challenges and required on every `/mcp` token.
    pub required_scopes: Vec<String>,
    /// Optional fallback canonical capability scopes granted to valid external-AS `/mcp` tokens
    /// that carry no explicit canonical `myctx` scopes (for stock OIDC IdPs without custom scopes).
    /// Never escalates tokens that already carry explicit canonical scopes.
    pub default_scopes: EffectiveScopes,
    /// Optional RFC 7662 token introspection toggle for real-time revocation checks.
    pub introspect: bool,
    /// Optional explicit RFC 7662 introspection URL (otherwise discovered from AS metadata).
    pub introspection_url: Option<String>,
    /// Client ID used for RFC 7662 introspection (required when `introspect = true`).
    pub introspection_client_id: Option<String>,
    /// Environment variable name holding the introspection client secret (required when `introspect = true`).
    pub introspection_client_secret_env: Option<String>,
}

impl ExternalAsConfig {
    /// Space-delimited advertised scopes for RFC 9728 metadata.
    pub fn scopes_supported_param(&self) -> String {
        self.scopes_supported.join(" ")
    }

    /// Space-delimited initial/required scopes for `401 WWW-Authenticate` challenges.
    pub fn required_scopes_param(&self) -> String {
        self.required_scopes.join(" ")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawExternalAsConfig {
    #[serde(default)]
    provider: Option<String>,
    #[serde(
        default = "default_external_as_scopes_supported",
        deserialize_with = "deserialize_scopes"
    )]
    scopes_supported: Vec<String>,
    #[serde(
        default = "default_external_as_required_scopes",
        deserialize_with = "deserialize_scopes"
    )]
    required_scopes: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_scopes")]
    default_scopes: Vec<String>,
    #[serde(default)]
    introspect: bool,
    #[serde(default)]
    introspection_url: Option<String>,
    #[serde(default)]
    introspection_client_id: Option<String>,
    #[serde(default)]
    introspection_client_secret_env: Option<String>,
}

impl Default for RawExternalAsConfig {
    fn default() -> Self {
        Self {
            provider: None,
            scopes_supported: default_external_as_scopes_supported(),
            required_scopes: default_external_as_required_scopes(),
            default_scopes: Vec::new(),
            introspect: false,
            introspection_url: None,
            introspection_client_id: None,
            introspection_client_secret_env: None,
        }
    }
}

/// Sliding durable Web Console session lifetime & freshness policy (`[auth.sessions]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionsConfig {
    #[serde(default = "default_session_idle_ttl_secs")]
    pub idle_ttl_secs: u64,
    #[serde(default = "default_session_absolute_ttl_secs")]
    pub absolute_ttl_secs: u64,
    #[serde(default = "default_session_eligibility_recheck_ttl_secs")]
    pub eligibility_recheck_ttl_secs: u64,
    #[serde(default = "default_session_fresh_auth_ttl_secs")]
    pub fresh_auth_ttl_secs: u64,
}

impl Default for SessionsConfig {
    fn default() -> Self {
        Self {
            idle_ttl_secs: default_session_idle_ttl_secs(),
            absolute_ttl_secs: default_session_absolute_ttl_secs(),
            eligibility_recheck_ttl_secs: default_session_eligibility_recheck_ttl_secs(),
            fresh_auth_ttl_secs: default_session_fresh_auth_ttl_secs(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawAuthConfig {
    #[serde(default)]
    provider: Option<RawOidcProviderConfig>,
    #[serde(default)]
    providers: Option<Vec<RawOidcProviderConfig>>,
    #[serde(default)]
    external_as: RawExternalAsConfig,
    #[serde(default)]
    sessions: SessionsConfig,
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// All configured OIDC providers (non-empty, unique `id`, unique canonical `issuer`).
    pub providers: Vec<OidcProviderConfig>,
    /// External MCP OAuth 2.1 Authorization Server configuration.
    pub external_as: ExternalAsConfig,
    /// Sliding durable Web Console session policy.
    pub sessions: SessionsConfig,
}

impl AuthConfig {
    /// All configured OIDC identity providers.
    pub fn providers(&self) -> &[OidcProviderConfig] {
        &self.providers
    }

    /// Look up an OIDC provider by its canonical lowercase `id`.
    pub fn provider(&self, id: &str) -> Option<&OidcProviderConfig> {
        let needle = id.trim().to_ascii_lowercase();
        self.providers.iter().find(|p| p.id.as_str() == needle)
    }

    /// Look up an OIDC provider by its canonical issuer URL (trailing `/` ignored).
    pub fn provider_by_issuer(&self, issuer: &str) -> Option<&OidcProviderConfig> {
        let canonical = issuer.trim().trim_end_matches('/');
        self.providers
            .iter()
            .find(|p| p.issuer_trimmed() == canonical)
    }

    /// Primary / default OIDC provider (first entry in `providers`).
    pub fn default_provider(&self) -> &OidcProviderConfig {
        &self.providers[0]
    }

    /// Return the configured external-AS `OidcProviderConfig`.
    pub fn external_as_provider(&self) -> &OidcProviderConfig {
        self.provider(self.external_as.provider_id.as_str())
            .unwrap_or(&self.providers[0])
    }
}

fn validate_env_var_name(raw: &str, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        anyhow::bail!(
            "invalid {label} {trimmed:?}: must be an ASCII environment variable name (not a secret value)"
        );
    }
    Ok(trimmed.to_string())
}

fn validate_and_build_oidc_provider(
    raw: RawOidcProviderConfig,
    label: &str,
    require_explicit_id: bool,
) -> Result<OidcProviderConfig> {
    let raw_id = match raw.id {
        Some(id) => id,
        None if require_explicit_id => {
            anyhow::bail!("{label}.id is required when configuring multiple OIDC providers");
        }
        None => DEFAULT_OIDC_PROVIDER_ID.to_string(),
    };
    let id = OidcProviderId::try_new(&raw_id)
        .with_context(|| format!("invalid {label}.id: {raw_id:?}"))?;

    let canonical_issuer = OidcIssuer::try_new(&raw.issuer)
        .with_context(|| format!("invalid {label}.issuer: {}", raw.issuer))?;
    let issuer = canonical_issuer.into_inner();

    let internal_url = match raw.internal_url {
        Some(raw_internal) => {
            let trimmed = raw_internal.trim();
            if trimmed.is_empty() {
                None
            } else {
                let parsed = Url::parse(trimmed)
                    .with_context(|| format!("invalid {label}.internal_url: {trimmed}"))?;
                if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                    anyhow::bail!("{label}.internal_url must be http(s) with a host: {trimmed}");
                }
                if !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                    || (parsed.path() != "/" && !parsed.path().is_empty())
                {
                    anyhow::bail!(
                        "{label}.internal_url must be an origin (scheme + host[:port]) without path, userinfo, query, or fragment: {trimmed}"
                    );
                }
                Some(trimmed.trim_end_matches('/').to_string())
            }
        }
        None => None,
    };

    let client_id = raw.client_id.trim().to_string();
    if client_id.is_empty() {
        anyhow::bail!("{label}.client_id must not be empty");
    }

    let client_secret_env = match raw.client_secret_env {
        Some(raw_env) if !raw_env.trim().is_empty() => Some(validate_env_var_name(
            &raw_env,
            &format!("{label}.client_secret_env"),
        )?),
        _ => None,
    };

    match raw.client_auth {
        ClientAuthMethod::None => {
            if client_secret_env.is_some() {
                anyhow::bail!("{label}.client_secret_env is forbidden when client_auth = \"none\"");
            }
        }
        ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost => {
            if client_secret_env.is_none() {
                anyhow::bail!("{label}.client_secret_env is required when client_auth != \"none\"");
            }
        }
    }

    let mut normalized_scopes = Vec::with_capacity(raw.scopes.len());
    let mut seen_scopes = HashSet::new();
    raw.scopes.iter().try_for_each(|scope| {
        let trimmed = scope.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| (0x21..=0x7E).contains(&b) && b != b'"' && b != b'\\')
        {
            anyhow::bail!("invalid {label}.scopes entry: {scope:?}");
        }
        if seen_scopes.insert(trimmed.to_string()) {
            normalized_scopes.push(trimmed.to_string());
        }
        anyhow::Ok(())
    })?;
    if !normalized_scopes.iter().any(|s| s == "openid") {
        anyhow::bail!("{label}.scopes must include \"openid\"");
    }

    let trimmed_display = raw.display_name.trim().to_string();
    if trimmed_display.len() > 64 || trimmed_display.chars().any(char::is_control) {
        anyhow::bail!("{label}.display_name must be <= 64 chars without control characters");
    }
    let display_name = if trimmed_display.is_empty() {
        default_oidc_display_name()
    } else {
        trimmed_display
    };

    let groups_claim = match raw.groups_claim {
        Some(raw_claim) => {
            let trimmed = raw_claim.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
                || trimmed.starts_with('.')
                || trimmed.ends_with('.')
                || trimmed.contains("..")
            {
                anyhow::bail!("invalid {label}.groups_claim: {raw_claim:?}");
            }
            trimmed.to_string()
        }
        None => default_oidc_groups_claim(),
    };

    let mut allowed_groups = Vec::with_capacity(raw.allowed_groups.len());
    let mut seen_groups = HashSet::new();
    raw.allowed_groups.iter().try_for_each(|raw_group| {
        let trimmed = raw_group.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            anyhow::bail!("invalid {label}.allowed_groups entry: {raw_group:?}");
        }
        if seen_groups.insert(trimmed.to_string()) {
            allowed_groups.push(trimmed.to_string());
        }
        anyhow::Ok(())
    })?;

    match raw.registration {
        ProviderRegistrationMode::Group => {
            if allowed_groups.is_empty() {
                anyhow::bail!(
                    "{label}.allowed_groups must be non-empty when registration = \"group\""
                );
            }
        }
        ProviderRegistrationMode::Anyone => {
            if is_public_consumer_issuer(&issuer) {
                anyhow::bail!(
                    "{label}: registration = \"anyone\" is forbidden for public consumer issuer {issuer:?}; use registration = \"invite_only\" or \"group\""
                );
            }
        }
        ProviderRegistrationMode::InviteOnly => {}
    }

    let provider = OidcProviderConfig {
        id,
        display_name,
        issuer,
        client_id,
        client_auth: raw.client_auth,
        client_secret_env,
        scopes: normalized_scopes,
        registration: raw.registration,
        groups_claim,
        allowed_groups,
        backchannel_logout: raw.backchannel_logout,
        rp_initiated_logout: raw.rp_initiated_logout,
        internal_url,
        forward_public_host: raw.forward_public_host,
    };
    let _ = provider.public_host()?;
    Ok(provider)
}

fn is_public_consumer_issuer(canonical_issuer: &str) -> bool {
    let Ok(parsed) = Url::parse(canonical_issuer) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_ascii_lowercase();
    if matches!(
        host_lower.as_str(),
        "accounts.google.com" | "appleid.apple.com" | "github.com"
    ) {
        return true;
    }
    if host_lower == "login.microsoftonline.com" {
        let path_lower = parsed.path().trim_end_matches('/').to_ascii_lowercase();
        return ["/common", "/consumers", "/organizations"]
            .into_iter()
            .any(|blocked| {
                path_lower == blocked || path_lower.starts_with(&format!("{blocked}/"))
            });
    }
    false
}

fn validate_external_as_scope_list(raw_scopes: &[String], label: &str) -> Result<Vec<String>> {
    let mut normalized = Vec::with_capacity(raw_scopes.len());
    let mut seen = HashSet::new();
    raw_scopes.iter().try_for_each(|scope| {
        let trimmed = scope.trim();
        if trimmed == AuthScope::ConsoleFull.as_str() {
            anyhow::bail!("{label} must never include internal-only scope \"console:full\"");
        }
        if AuthScope::parse_external(trimmed).is_none()
            && !AuthScope::is_oidc_protocol_scope(trimmed)
        {
            anyhow::bail!(
                "invalid {label} entry {scope:?}: must be a canonical external scope (context:read, context:write, sharing:write, vault:read, vault:write, sources:read, sources:write) or OIDC protocol scope (openid, profile, email, groups, offline_access)"
            );
        }
        if seen.insert(trimmed.to_string()) {
            normalized.push(trimmed.to_string());
        }
        anyhow::Ok(())
    })?;
    if normalized.is_empty() {
        anyhow::bail!("{label} must contain at least one scope");
    }
    Ok(normalized)
}

fn validate_external_as_default_scopes(raw_scopes: &[String]) -> Result<EffectiveScopes> {
    if raw_scopes.is_empty() {
        return Ok(EffectiveScopes::default());
    }
    let parsed = raw_scopes.iter().map(|scope| {
        let trimmed = scope.trim();
        if trimmed == AuthScope::ConsoleFull.as_str() {
            anyhow::bail!(
                "auth.external_as.default_scopes must never include internal-only scope \"console:full\""
            );
        }
        let Some(canonical) = AuthScope::parse_external(trimmed) else {
            anyhow::bail!(
                "invalid auth.external_as.default_scopes entry {scope:?}: must be a canonical external capability scope (context:read, context:write, sharing:write, vault:read, vault:write, sources:read, sources:write)"
            );
        };
        Ok(canonical)
    }).collect::<Result<Vec<_>>>()?;
    EffectiveScopes::from_scopes(parsed)
        .context("invalid auth.external_as.default_scopes combination")
}

fn validate_and_build_external_as(
    raw: RawExternalAsConfig,
    providers: &[OidcProviderConfig],
) -> Result<ExternalAsConfig> {
    let provider = match raw.provider {
        Some(raw_id) => {
            let parsed_id = OidcProviderId::try_new(&raw_id)
                .with_context(|| format!("invalid auth.external_as.provider: {raw_id:?}"))?;
            providers
                .iter()
                .find(|p| p.id == parsed_id)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "auth.external_as.provider {parsed_id:?} does not match any configured OIDC provider"
                    )
                })?
        }
        None => {
            if providers.len() == 1 {
                &providers[0]
            } else {
                anyhow::bail!(
                    "auth.external_as.provider is required when multiple OIDC providers are configured"
                );
            }
        }
    };

    let scopes_supported = validate_external_as_scope_list(
        &raw.scopes_supported,
        "auth.external_as.scopes_supported",
    )?;
    let required_scopes =
        validate_external_as_scope_list(&raw.required_scopes, "auth.external_as.required_scopes")?;

    required_scopes.iter().try_for_each(|req| {
        if !scopes_supported.iter().any(|s| s == req) {
            anyhow::bail!(
                "auth.external_as.required_scopes entry {req:?} must also be listed in auth.external_as.scopes_supported"
            );
        }
        anyhow::Ok(())
    })?;

    // Ensure canonical scopes in required_scopes satisfy the write-requires-read lattice.
    let required_joined = required_scopes.join(" ");
    let _ = EffectiveScopes::from_external_scope_str(&required_joined)
        .context("invalid auth.external_as.required_scopes combination")?;

    let default_scopes = validate_external_as_default_scopes(&raw.default_scopes)?;

    let introspection_url = match raw.introspection_url {
        Some(raw_url) if !raw_url.trim().is_empty() => {
            let trimmed = raw_url.trim();
            let parsed = Url::parse(trimmed).with_context(|| {
                format!("invalid auth.external_as.introspection_url: {trimmed}")
            })?;
            if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
                anyhow::bail!(
                    "auth.external_as.introspection_url must be http(s) with a host: {trimmed}"
                );
            }
            if parsed.scheme() == "http" && !is_loopback_url(&parsed) {
                anyhow::bail!(
                    "auth.external_as.introspection_url must use https:// for non-loopback hosts: {trimmed}"
                );
            }
            if !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                anyhow::bail!(
                    "auth.external_as.introspection_url must not contain userinfo or fragment: {trimmed}"
                );
            }
            Some(trimmed.to_string())
        }
        _ => None,
    };

    let introspection_client_id = raw
        .introspection_client_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let introspection_client_secret_env = match raw.introspection_client_secret_env {
        Some(raw_env) if !raw_env.trim().is_empty() => Some(validate_env_var_name(
            &raw_env,
            "auth.external_as.introspection_client_secret_env",
        )?),
        _ => None,
    };

    if raw.introspect {
        if introspection_client_id.is_none() {
            anyhow::bail!(
                "auth.external_as.introspection_client_id is required when introspect = true"
            );
        }
        if introspection_client_secret_env.is_none() {
            anyhow::bail!(
                "auth.external_as.introspection_client_secret_env is required when introspect = true"
            );
        }
    } else if introspection_url.is_some()
        || introspection_client_id.is_some()
        || introspection_client_secret_env.is_some()
    {
        anyhow::bail!(
            "auth.external_as.introspection_* fields require auth.external_as.introspect = true"
        );
    }

    Ok(ExternalAsConfig {
        provider_id: provider.id.clone(),
        issuer: provider.issuer_trimmed().to_string(),
        scopes_supported,
        required_scopes,
        default_scopes,
        introspect: raw.introspect,
        introspection_url,
        introspection_client_id,
        introspection_client_secret_env,
    })
}

fn validate_sessions_config(sessions: SessionsConfig) -> Result<SessionsConfig> {
    if sessions.absolute_ttl_secs == 0 {
        anyhow::bail!("auth.sessions.absolute_ttl_secs must be > 0");
    }
    if sessions.idle_ttl_secs == 0 || sessions.idle_ttl_secs > sessions.absolute_ttl_secs {
        anyhow::bail!(
            "auth.sessions.idle_ttl_secs ({}) must be in 1..=absolute_ttl_secs ({})",
            sessions.idle_ttl_secs,
            sessions.absolute_ttl_secs
        );
    }
    if sessions.fresh_auth_ttl_secs == 0
        || sessions.fresh_auth_ttl_secs > sessions.absolute_ttl_secs
    {
        anyhow::bail!(
            "auth.sessions.fresh_auth_ttl_secs ({}) must be in 1..=absolute_ttl_secs ({})",
            sessions.fresh_auth_ttl_secs,
            sessions.absolute_ttl_secs
        );
    }
    if sessions.eligibility_recheck_ttl_secs == 0
        || sessions.eligibility_recheck_ttl_secs > sessions.absolute_ttl_secs
    {
        anyhow::bail!(
            "auth.sessions.eligibility_recheck_ttl_secs ({}) must be in 1..=absolute_ttl_secs ({})",
            sessions.eligibility_recheck_ttl_secs,
            sessions.absolute_ttl_secs
        );
    }
    Ok(sessions)
}

pub fn resolve_raw_auth(raw: RawAuthConfig) -> Result<AuthConfig> {
    let providers = match (raw.provider, raw.providers) {
        (Some(_), Some(_)) => {
            anyhow::bail!(
                "conflicting OIDC configuration: [auth.provider] cannot be combined with [[auth.providers]]"
            );
        }
        (None, None) => {
            anyhow::bail!(
                "missing OIDC provider configuration: configure [auth.provider] or [[auth.providers]]"
            );
        }
        (Some(single), None) => {
            vec![validate_and_build_oidc_provider(
                single,
                "auth.provider",
                false,
            )?]
        }
        (None, Some(list)) => {
            if list.is_empty() {
                anyhow::bail!("[[auth.providers]] must configure at least one OIDC provider");
            }
            let require_explicit_id = list.len() > 1;

            list.into_iter()
                .enumerate()
                .map(|(idx, item)| {
                    let label = format!("auth.providers[{idx}]");
                    validate_and_build_oidc_provider(item, &label, require_explicit_id)
                })
                .collect::<Result<Vec<_>>>()?
        }
    };

    let mut seen_ids = HashSet::with_capacity(providers.len());
    let mut seen_issuers = HashSet::with_capacity(providers.len());
    providers.iter().try_for_each(|provider| {
        if !seen_ids.insert(provider.id.clone()) {
            anyhow::bail!("duplicate OIDC provider id: {}", provider.id);
        }
        if !seen_issuers.insert(provider.issuer_trimmed().to_string()) {
            anyhow::bail!(
                "duplicate OIDC provider issuer: {}",
                provider.issuer_trimmed()
            );
        }
        anyhow::Ok(())
    })?;

    let external_as = validate_and_build_external_as(raw.external_as, &providers)?;
    let sessions = validate_sessions_config(raw.sessions)?;

    Ok(AuthConfig {
        providers,
        external_as,
        sessions,
    })
}

fn deserialize_scopes<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ScopesInput {
        SpaceSeparated(String),
        List(Vec<String>),
    }

    match ScopesInput::deserialize(deserializer)? {
        ScopesInput::SpaceSeparated(s) => Ok(s.split_whitespace().map(str::to_string).collect()),
        ScopesInput::List(list) => Ok(list),
    }
}
