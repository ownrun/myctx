use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use ed25519_dalek::pkcs8::DecodePrivateKey;
use rand::Rng as _;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer};
use url::Url;
use zeroize::Zeroizing;

use crate::validated::{
    AllowedEmail, CircleName, EmailDomain, OidcIssuer, OidcProviderId, is_loopback_url,
};
pub use crate::validated::{DbRole, Username};

/// Default OIDC provider identifier used for single-provider `[auth.oidc]` and legacy `[auth].rauthy_*` configs.
pub const DEFAULT_OIDC_PROVIDER_ID: &str = "default";

/// Primary default configuration file path when `LIFECONTEXT_CONFIG` is unset.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/lifecontext/config.toml";

/// Deprecated fallback configuration file path used only when neither `LIFECONTEXT_CONFIG` nor
/// `LIFECONTEXT_MCP_CONFIG` is set and `DEFAULT_CONFIG_PATH` does not exist.
pub const LEGACY_CONFIG_PATH: &str = "/etc/lifecontext/mcp.toml";

/// Resolve the active configuration file path with backwards-compatible fallback:
/// 1. `LIFECONTEXT_CONFIG` (if set and non-empty).
/// 2. `LIFECONTEXT_MCP_CONFIG` (deprecated; emits a `tracing::warn!` deprecation notice).
/// 3. `/etc/lifecontext/config.toml` (primary default).
/// 4. `/etc/lifecontext/mcp.toml` (deprecated fallback when primary default does not exist while
///    the legacy path exists; emits a `tracing::warn!` deprecation notice).
pub fn resolve_config_path() -> String {
    let (path, deprecation_warning) = resolve_config_path_with(
        |var| std::env::var(var).ok(),
        |p| p.exists(),
        DEFAULT_CONFIG_PATH,
        LEGACY_CONFIG_PATH,
    );
    if let Some(warning) = deprecation_warning {
        tracing::warn!("{warning}");
    }
    path
}

fn resolve_config_path_with<F, E>(
    lookup_var: F,
    path_exists: E,
    default_path: &str,
    legacy_path: &str,
) -> (String, Option<String>)
where
    F: Fn(&str) -> Option<String>,
    E: Fn(&Path) -> bool,
{
    if let Some(val) = lookup_var("LIFECONTEXT_CONFIG") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return (trimmed.to_string(), None);
        }
    }
    if let Some(val) = lookup_var("LIFECONTEXT_MCP_CONFIG") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return (
                trimmed.to_string(),
                Some(
                    "LIFECONTEXT_MCP_CONFIG is deprecated; set LIFECONTEXT_CONFIG instead"
                        .to_string(),
                ),
            );
        }
    }
    if !path_exists(Path::new(default_path)) && path_exists(Path::new(legacy_path)) {
        return (
            legacy_path.to_string(),
            Some(format!(
                "default config path {legacy_path} is deprecated; move it to {default_path}"
            )),
        );
    }
    (default_path.to_string(), None)
}

/// Secrets loaded strictly from environment variables or `*_FILE` paths (never from TOML).
#[derive(Clone)]
pub struct RuntimeSecrets {
    pub db_url: SecretString,
    pub oauth_signing_key_pem: SecretString,
    pub oauth_signing_key_path: Option<PathBuf>,
    /// Legacy/fallback single-provider OIDC client secret.
    pub oidc_client_secret: Option<SecretString>,
    pub oidc_client_secret_path: Option<PathBuf>,
    /// Per-provider OIDC client secrets keyed by `OidcProviderId` string.
    pub oidc_client_secrets: HashMap<String, SecretString>,
    /// File paths for per-provider OIDC client secrets loaded from `*_FILE` (checked for `0600` mode).
    pub oidc_client_secret_paths: HashMap<String, PathBuf>,
    pub sources_key: Option<SecretString>,
    pub sources_key_path: Option<PathBuf>,
}

impl fmt::Debug for RuntimeSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut secret_ids: Vec<&str> = self
            .oidc_client_secrets
            .keys()
            .map(String::as_str)
            .collect();
        secret_ids.sort_unstable();
        let redacted_map: Vec<(&str, &str)> = secret_ids
            .into_iter()
            .map(|id| (id, "[REDACTED]"))
            .collect();
        f.debug_struct("RuntimeSecrets")
            .field("db_url", &"[REDACTED]")
            .field("oauth_signing_key_pem", &"[REDACTED]")
            .field("oauth_signing_key_path", &self.oauth_signing_key_path)
            .field(
                "oidc_client_secret",
                &self.oidc_client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("oidc_client_secret_path", &self.oidc_client_secret_path)
            .field("oidc_client_secrets", &redacted_map)
            .field("oidc_client_secret_paths", &self.oidc_client_secret_paths)
            .field(
                "sources_key",
                &self.sources_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sources_key_path", &self.sources_key_path)
            .finish()
    }
}

impl RuntimeSecrets {
    pub fn load_from_env() -> Result<Self> {
        Self::load_from_env_for_state_dir(&default_state_dir(), false)
    }

    pub fn load_from_env_for_state_dir(state_dir: &Path, allow_autogenerate: bool) -> Result<Self> {
        Self::load_from_env_for_state_dir_and_providers(state_dir, allow_autogenerate, &[])
    }

    pub fn load_from_env_for_state_dir_and_providers(
        state_dir: &Path,
        allow_autogenerate: bool,
        providers: &[OidcProviderConfig],
    ) -> Result<Self> {
        let raw_db_url = load_env_or_file("LIFECONTEXT_DB_URL", "LIFECONTEXT_DB_URL_FILE")
            .context("missing LIFECONTEXT_DB_URL or LIFECONTEXT_DB_URL_FILE")?;
        let normalized_db_url = normalize_database_url(&raw_db_url);

        let key_path = std::env::var("LIFECONTEXT_OAUTH_SIGNING_KEY_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let (key_pem, resolved_key_path) = match load_optional_env_or_file(
            "LIFECONTEXT_OAUTH_SIGNING_KEY",
            "LIFECONTEXT_OAUTH_SIGNING_KEY_FILE",
        )? {
            Some(pem) => (pem, key_path),
            None => {
                let (pem, path) = resolve_or_generate_signing_key(state_dir, allow_autogenerate)?;
                (pem, Some(path))
            }
        };

        let mut oidc_client_secrets = HashMap::new();
        let mut oidc_client_secret_paths = HashMap::new();
        let mut oidc_client_secret = None;
        let mut oidc_client_secret_path = None;

        if providers.is_empty() {
            let (secret, path) =
                resolve_unscoped_oidc_secret(|k| std::env::var(k).ok(), |p| fs::read_to_string(p))?;
            oidc_client_secret = secret;
            oidc_client_secret_path = path;
        } else {
            let single_provider = providers.len() == 1;
            if !single_provider
                && (env_var_non_empty("LIFECONTEXT_OIDC_CLIENT_SECRET")
                    || env_var_non_empty("LIFECONTEXT_OIDC_CLIENT_SECRET_FILE"))
            {
                tracing::warn!(
                    "unscoped LIFECONTEXT_OIDC_CLIENT_SECRET(_FILE) is ignored when multiple OIDC providers are configured; use LIFECONTEXT_OIDC_CLIENT_SECRET_<UPPER_ID>(_FILE) or client_secret_env"
                );
            }
            for provider in providers {
                let (secret, path) = resolve_provider_client_secret(
                    provider,
                    single_provider,
                    |k| std::env::var(k).ok(),
                    |p| fs::read_to_string(p),
                )?;
                if let Some(sec) = secret {
                    if single_provider {
                        oidc_client_secret = Some(sec.clone());
                        oidc_client_secret_path = path.clone();
                    }
                    oidc_client_secrets.insert(provider.id.to_string(), sec);
                    if let Some(p) = path {
                        oidc_client_secret_paths.insert(provider.id.to_string(), p);
                    }
                }
            }
        }

        let sources_key_path = std::env::var("LIFECONTEXT_SOURCES_KEY_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let sources_key =
            load_optional_env_or_file("LIFECONTEXT_SOURCES_KEY", "LIFECONTEXT_SOURCES_KEY_FILE")?
                .map(SecretString::from);

        Ok(Self {
            db_url: SecretString::from(normalized_db_url),
            oauth_signing_key_pem: SecretString::from(key_pem),
            oauth_signing_key_path: resolved_key_path,
            oidc_client_secret,
            oidc_client_secret_path,
            oidc_client_secrets,
            oidc_client_secret_paths,
            sources_key,
            sources_key_path,
        })
    }

    /// Look up the OIDC client secret for `provider_id`.
    /// Checks `oidc_client_secrets[provider_id]` first, falling back to unscoped
    /// `oidc_client_secret` only when `oidc_client_secrets` is empty (single-provider callers/tests).
    pub fn oidc_client_secret(&self, provider_id: &str) -> Option<&SecretString> {
        if let Some(secret) = self.oidc_client_secrets.get(provider_id) {
            Some(secret)
        } else if self.oidc_client_secrets.is_empty() {
            self.oidc_client_secret.as_ref()
        } else {
            None
        }
    }

    /// Look up the optional `*_FILE` path from which `provider_id`'s OIDC client secret was loaded.
    pub fn oidc_client_secret_path(&self, provider_id: &str) -> Option<&PathBuf> {
        if let Some(path) = self.oidc_client_secret_paths.get(provider_id) {
            Some(path)
        } else if self.oidc_client_secret_paths.is_empty() {
            self.oidc_client_secret_path.as_ref()
        } else {
            None
        }
    }

    /// Validate that the PEM parses as a valid PKCS#8 Ed25519 signing key.
    pub fn validate_signing_key(&self) -> Result<ed25519_dalek::SigningKey> {
        ed25519_dalek::SigningKey::from_pkcs8_pem(self.oauth_signing_key_pem.expose_secret())
            .context("invalid PKCS#8 Ed25519 private key in LIFECONTEXT_OAUTH_SIGNING_KEY_FILE")
    }

    /// Parse the optional 32-byte AES-256-GCM master key for `ingest.sources` credentials.
    /// Accepts 64 hex characters or standard/URL-safe base64 encoding of 32 bytes.
    pub fn parse_sources_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let Some(ref secret) = self.sources_key else {
            return Ok(None);
        };
        let key = parse_32_byte_key(secret.expose_secret())
            .context("invalid LIFECONTEXT_SOURCES_KEY / LIFECONTEXT_SOURCES_KEY_FILE (expected 64 hex chars or base64-encoded 32 bytes)")?;
        Ok(Some(key))
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub auth: AuthConfig,
    pub files: FilesConfig,
    pub sources: SourcesConfig,
    pub admin: AdminConfig,
    pub secrets: RuntimeSecrets,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: ServerConfig,
    auth: RawAuthConfig,
    #[serde(default)]
    files: FilesConfig,
    #[serde(default)]
    sources: SourcesConfig,
    #[serde(default)]
    admin: AdminConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    #[serde(default = "default_true")]
    pub web_ui_enabled: bool,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            web_ui_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: SocketAddr,
    pub public_base_url: String,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_db_max_connections")]
    pub db_max_connections: u32,
    #[serde(default = "default_db_file_pool_connections")]
    pub db_file_pool_connections: u32,
    #[serde(default = "default_db_statement_timeout_ms")]
    pub db_statement_timeout_ms: u64,
    #[serde(default = "default_db_file_statement_timeout_ms")]
    pub db_file_statement_timeout_ms: u64,
    #[serde(default = "default_mcp_max_concurrent")]
    pub mcp_max_concurrent: usize,
    #[serde(default = "default_mcp_max_request_body_bytes")]
    pub mcp_max_request_body_bytes: usize,
    #[serde(default = "default_mcp_request_timeout_secs")]
    pub mcp_request_timeout_secs: u64,
    #[serde(default = "default_file_request_timeout_secs")]
    pub file_request_timeout_secs: u64,
    #[serde(default = "default_true")]
    pub allow_secrets: bool,
}

impl ServerConfig {
    /// Canonical base URL without trailing slash (e.g. `https://ctx.example.com`).
    pub fn public_base_url_trimmed(&self) -> &str {
        self.public_base_url.trim_end_matches('/')
    }

    /// Host header value for `rmcp`'s `with_allowed_hosts` (e.g. `ctx.example.com` or `127.0.0.1:8090`).
    pub fn public_host(&self) -> Result<String> {
        let parsed = Url::parse(&self.public_base_url)
            .with_context(|| format!("invalid server.public_base_url: {}", self.public_base_url))?;
        let host = parsed
            .host_str()
            .context("server.public_base_url missing host")?;
        Ok(match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        })
    }

    /// RFC 8707 MCP resource identifier (`https://ctx.example.com/mcp`).
    pub fn mcp_resource_uri(&self) -> String {
        format!("{}/mcp", self.public_base_url_trimmed())
    }
}

/// Built-in browser origins allowed for `/mcp` CORS and `rmcp` Origin validation when
/// `auth.allowed_origins` is omitted from `config.toml`.
pub const DEFAULT_ALLOWED_ORIGINS: &[&str] = &[
    "https://claude.ai",
    "https://claude.com",
    "https://grok.com",
    "https://www.grok.com",
    "https://console.x.ai",
    "https://chatgpt.com",
    "https://chat.openai.com",
    "https://gemini.google.com",
    "https://antigravity.google",
];

/// Generic OIDC identity provider configuration (from `[auth.oidc]` or `[[auth.oidc.providers]]`).
/// Client secrets are NEVER placed in TOML; configure `LIFECONTEXT_OIDC_CLIENT_SECRET_<UPPER_ID>(_FILE)`
/// (or `LIFECONTEXT_OIDC_CLIENT_SECRET(_FILE)` for single-provider setups) instead.
#[derive(Debug, Clone)]
pub struct OidcProviderConfig {
    /// Stable provider identifier (`^[a-z0-9][a-z0-9_-]{0,31}$`), defaulting to `"default"`.
    pub id: OidcProviderId,
    /// Canonical public OIDC issuer URL (Discovery fetches `<issuer>/.well-known/openid-configuration`).
    pub issuer: String,
    /// Optional private/loopback URL for server-to-IdP calls (discovery, JWKS, token exchange).
    /// Rewrites only `(scheme, host, port)` while preserving path prefixes.
    pub internal_url: Option<String>,
    /// OIDC client ID registered with the upstream identity provider.
    pub client_id: String,
    /// Optional custom environment variable name holding this provider's client secret (never the secret itself).
    pub client_secret_env: Option<String>,
    /// OIDC scopes requested during authorization (must include `openid`).
    pub scopes: Vec<String>,
    /// Forward `Host`, `X-Forwarded-Proto`, and `X-Forwarded-For` from `issuer` onto `internal_url`
    /// (needed for Rauthy `PROXY_MODE=true`). Defaults to `false` for `[auth.oidc]` and `true` when
    /// using deprecated `[auth].rauthy_*` aliases.
    pub forward_public_host: bool,
    /// Human-readable IdP label shown on sign-in & invite buttons (e.g. "Google", "Pocket ID", "SSO").
    pub display_name: String,
    /// Enable JIT auto-provisioning for unknown OIDC identities authenticating through this provider.
    pub auto_provision: bool,
    /// Grant `can_access_vault = true` to newly auto-provisioned users from this provider.
    pub auto_provision_vault: bool,
    /// Active starter circles newly auto-provisioned users automatically join as `write`.
    pub auto_provision_circles: Vec<CircleName>,
    /// Optional exact email allowlist for auto-provisioning (empty = no exact-email restriction).
    pub allowed_emails: Vec<AllowedEmail>,
    /// Optional email domain allowlist for auto-provisioning (empty = no domain restriction).
    pub allowed_email_domains: Vec<EmailDomain>,
    /// Require `email_verified = true` in ID token claims before auto-provisioning (default `true`).
    pub require_email_verified: bool,
}

/// Backwards-compatible alias for `OidcProviderConfig`.
pub type OidcConfig = OidcProviderConfig;

impl OidcProviderConfig {
    /// Stable lowercase provider ID string.
    pub fn id_str(&self) -> &str {
        self.id.as_str()
    }

    /// Canonical public OIDC issuer URL without trailing slash.
    pub fn issuer_trimmed(&self) -> &str {
        self.issuer.trim_end_matches('/')
    }

    /// Host (and optional non-default port) from `issuer` (e.g. `id.example.com`).
    pub fn public_host(&self) -> Result<String> {
        let parsed = Url::parse(&self.issuer)
            .with_context(|| format!("invalid auth.oidc.issuer: {}", self.issuer))?;
        let host = parsed.host_str().context("auth.oidc.issuer missing host")?;
        Ok(match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        })
    }

    /// Space-delimited OIDC `scope` query parameter value.
    pub fn scopes_param(&self) -> String {
        self.scopes.join(" ")
    }

    /// Check whether an OIDC login with `(email, email_verified)` satisfies this provider's
    /// auto-provisioning allowlist and email verification policy.
    pub fn allows_auto_provision_email(
        &self,
        email: Option<&str>,
        email_verified: Option<bool>,
    ) -> bool {
        if !self.auto_provision {
            return false;
        }
        if self.require_email_verified && email_verified != Some(true) {
            return false;
        }
        if self.allowed_emails.is_empty() && self.allowed_email_domains.is_empty() {
            return true;
        }
        let Some(raw_email) = email else {
            return false;
        };
        let Ok(parsed_email) = AllowedEmail::try_new(raw_email) else {
            return false;
        };
        if self.allowed_emails.contains(&parsed_email) {
            return true;
        }
        let domain = parsed_email.domain();
        self.allowed_email_domains
            .iter()
            .any(|allowed_domain| allowed_domain.as_str() == domain)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOidcProviderConfig {
    #[serde(default)]
    id: Option<String>,
    issuer: String,
    #[serde(default)]
    internal_url: Option<String>,
    #[serde(default = "default_oidc_client_id")]
    client_id: String,
    #[serde(default)]
    client_secret_env: Option<String>,
    #[serde(
        default = "default_oidc_scopes",
        deserialize_with = "deserialize_oidc_scopes"
    )]
    scopes: Vec<String>,
    #[serde(default)]
    forward_public_host: bool,
    #[serde(default = "default_oidc_display_name")]
    display_name: String,
    #[serde(default)]
    auto_provision: bool,
    #[serde(default)]
    auto_provision_vault: bool,
    #[serde(default)]
    auto_provision_circles: Vec<String>,
    #[serde(default)]
    allowed_emails: Vec<String>,
    #[serde(default)]
    allowed_email_domains: Vec<String>,
    #[serde(default = "default_true")]
    require_email_verified: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOidcSection {
    #[serde(default)]
    providers: Option<Vec<RawOidcProviderConfig>>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    internal_url: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret_env: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_oidc_scopes")]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    forward_public_host: Option<bool>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    auto_provision: Option<bool>,
    #[serde(default)]
    auto_provision_vault: Option<bool>,
    #[serde(default)]
    auto_provision_circles: Option<Vec<String>>,
    #[serde(default)]
    allowed_emails: Option<Vec<String>>,
    #[serde(default)]
    allowed_email_domains: Option<Vec<String>>,
    #[serde(default)]
    require_email_verified: Option<bool>,
}

impl RawOidcSection {
    fn has_top_level_fields(&self) -> bool {
        self.id.is_some()
            || self.issuer.is_some()
            || self.internal_url.is_some()
            || self.client_id.is_some()
            || self.client_secret_env.is_some()
            || self.scopes.is_some()
            || self.forward_public_host.is_some()
            || self.display_name.is_some()
            || self.auto_provision.is_some()
            || self.auto_provision_vault.is_some()
            || self.auto_provision_circles.is_some()
            || self.allowed_emails.is_some()
            || self.allowed_email_domains.is_some()
            || self.require_email_verified.is_some()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuthConfig {
    #[serde(default)]
    oidc: Option<RawOidcSection>,
    // Deprecated flat Rauthy aliases (kept 100% backwards-compatible when `[auth.oidc]` is omitted).
    #[serde(default)]
    rauthy_public_issuer: Option<String>,
    #[serde(default)]
    rauthy_internal_url: Option<String>,
    #[serde(default)]
    rauthy_client_id: Option<String>,
    #[serde(default = "default_access_token_ttl_secs")]
    access_token_ttl_secs: u64,
    #[serde(default = "default_refresh_token_ttl_secs")]
    refresh_token_ttl_secs: u64,
    #[serde(default = "default_true")]
    dcr_enabled: bool,
    #[serde(default)]
    dcr_allowed_redirect_uris: Vec<String>,
    #[serde(default = "default_allowed_origins")]
    allowed_origins: Vec<String>,
    #[serde(default)]
    extra_allowed_origins: Vec<String>,
    #[serde(default)]
    extra_dcr_hosts: Vec<String>,
    #[serde(default)]
    clients: Vec<OAuthClientConfig>,
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Primary / default OIDC provider (`oidc_providers[0]`), preserved for backwards-compatible single-provider callers.
    pub oidc: OidcProviderConfig,
    /// All configured OIDC providers (non-empty, unique `id`, unique canonical `issuer`).
    pub oidc_providers: Vec<OidcProviderConfig>,
    pub access_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    pub dcr_enabled: bool,
    pub dcr_allowed_redirect_uris: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub extra_allowed_origins: Vec<String>,
    pub extra_dcr_hosts: Vec<String>,
    pub clients: Vec<OAuthClientConfig>,
}

impl AuthConfig {
    /// All configured OIDC identity providers.
    pub fn oidc_providers(&self) -> &[OidcProviderConfig] {
        &self.oidc_providers
    }

    /// Look up an OIDC provider by its canonical lowercase `id`.
    pub fn oidc_provider(&self, id: &str) -> Option<&OidcProviderConfig> {
        let needle = id.trim().to_ascii_lowercase();
        self.oidc_providers.iter().find(|p| p.id.as_str() == needle)
    }

    /// Look up an OIDC provider by its canonical issuer URL (trailing `/` ignored).
    pub fn oidc_provider_by_issuer(&self, issuer: &str) -> Option<&OidcProviderConfig> {
        let canonical = issuer.trim().trim_end_matches('/');
        self.oidc_providers
            .iter()
            .find(|p| p.issuer_trimmed() == canonical)
    }

    /// Primary / default OIDC provider (first entry in `oidc_providers`).
    pub fn default_oidc_provider(&self) -> &OidcProviderConfig {
        &self.oidc_providers[0]
    }

    /// Canonical public OIDC issuer URL without trailing slash (default provider).
    pub fn oidc_issuer_trimmed(&self) -> &str {
        self.oidc.issuer_trimmed()
    }

    /// Backwards-compatible alias for `oidc_issuer_trimmed()`.
    pub fn rauthy_issuer_trimmed(&self) -> &str {
        self.oidc.issuer_trimmed()
    }

    /// Backwards-compatible alias for `oidc.public_host()`.
    pub fn rauthy_public_host(&self) -> Result<String> {
        self.oidc.public_host()
    }

    /// Canonical browser origins without default ports (used by `tower-http` CORS).
    pub fn canonical_allowed_origins(&self) -> &[String] {
        &self.allowed_origins
    }

    /// Origins with explicit default ports (`:443` / `:80`) appended for `rmcp 3.13`'s `with_allowed_origins`.
    pub fn rmcp_allowed_origins(&self) -> Result<Vec<String>> {
        let mut out = Vec::with_capacity(self.allowed_origins.len());
        for raw in &self.allowed_origins {
            out.push(origin_with_explicit_port(raw)?);
        }
        Ok(out)
    }

    pub fn find_client(&self, client_id: &str) -> Option<&OAuthClientConfig> {
        self.clients.iter().find(|c| c.client_id == client_id)
    }
}

fn validate_and_build_oidc_provider(
    raw: RawOidcProviderConfig,
    label: &str,
    require_explicit_id: bool,
) -> Result<OidcProviderConfig> {
    let raw_id = match raw.id {
        Some(id) => id,
        None if require_explicit_id => {
            bail!("{label}.id is required when configuring multiple OIDC providers");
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
                    bail!("{label}.internal_url must be http(s) with a host: {trimmed}");
                }
                if !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                    || (parsed.path() != "/" && !parsed.path().is_empty())
                {
                    bail!(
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
        bail!("{label}.client_id must not be empty");
    }

    let client_secret_env = match raw.client_secret_env {
        Some(raw_env) => {
            let trimmed = raw_env.trim();
            if trimmed.is_empty() {
                None
            } else {
                if trimmed.len() > 128
                    || !trimmed
                        .as_bytes()
                        .first()
                        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                    || !trimmed
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    bail!(
                        "invalid {label}.client_secret_env {trimmed:?}: must be an ASCII environment variable name (not a secret value)"
                    );
                }
                Some(trimmed.to_string())
            }
        }
        None => None,
    };

    let mut normalized_scopes = Vec::with_capacity(raw.scopes.len());
    let mut seen_scopes = HashSet::new();
    for scope in &raw.scopes {
        let trimmed = scope.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| (0x21..=0x7E).contains(&b) && b != b'"' && b != b'\\')
        {
            bail!("invalid {label}.scopes entry: {scope:?}");
        }
        if seen_scopes.insert(trimmed.to_string()) {
            normalized_scopes.push(trimmed.to_string());
        }
    }
    if !normalized_scopes.iter().any(|s| s == "openid") {
        bail!("{label}.scopes must include \"openid\"");
    }

    let trimmed_display = raw.display_name.trim().to_string();
    if trimmed_display.len() > 64 || trimmed_display.chars().any(char::is_control) {
        bail!("{label}.display_name must be <= 64 chars without control characters");
    }
    let display_name = if trimmed_display.is_empty() {
        default_oidc_display_name()
    } else {
        trimmed_display
    };

    let mut auto_provision_circles = Vec::with_capacity(raw.auto_provision_circles.len());
    let mut seen_circles = HashSet::new();
    for raw_circle in &raw.auto_provision_circles {
        let circle = CircleName::try_new(raw_circle).with_context(|| {
            format!("invalid {label}.auto_provision_circles entry: {raw_circle:?}")
        })?;
        if seen_circles.insert(circle.clone()) {
            auto_provision_circles.push(circle);
        }
    }

    let mut allowed_emails = Vec::with_capacity(raw.allowed_emails.len());
    let mut seen_emails = HashSet::new();
    for raw_email in &raw.allowed_emails {
        let email = AllowedEmail::try_new(raw_email)
            .with_context(|| format!("invalid {label}.allowed_emails entry: {raw_email:?}"))?;
        if seen_emails.insert(email.clone()) {
            allowed_emails.push(email);
        }
    }

    let mut allowed_email_domains = Vec::with_capacity(raw.allowed_email_domains.len());
    let mut seen_domains = HashSet::new();
    for raw_domain in &raw.allowed_email_domains {
        let domain = EmailDomain::try_new(raw_domain).with_context(|| {
            format!("invalid {label}.allowed_email_domains entry: {raw_domain:?}")
        })?;
        if seen_domains.insert(domain.clone()) {
            allowed_email_domains.push(domain);
        }
    }

    let provider = OidcProviderConfig {
        id,
        issuer,
        internal_url,
        client_id,
        client_secret_env,
        scopes: normalized_scopes,
        forward_public_host: raw.forward_public_host,
        display_name,
        auto_provision: raw.auto_provision,
        auto_provision_vault: raw.auto_provision_vault,
        auto_provision_circles,
        allowed_emails,
        allowed_email_domains,
        require_email_verified: raw.require_email_verified,
    };
    let _ = provider.public_host()?;
    Ok(provider)
}

fn resolve_raw_auth(raw: RawAuthConfig) -> Result<AuthConfig> {
    let has_legacy = raw.rauthy_public_issuer.is_some()
        || raw.rauthy_internal_url.is_some()
        || raw.rauthy_client_id.is_some();

    let oidc_providers = match (raw.oidc, has_legacy) {
        (Some(_), true) => {
            bail!(
                "conflicting OIDC configuration: [auth.oidc] cannot be combined with deprecated [auth].rauthy_* fields"
            );
        }
        (Some(section), false) => {
            if let Some(raw_providers) = section.providers.clone() {
                if section.has_top_level_fields() {
                    bail!(
                        "conflicting OIDC configuration: [[auth.oidc.providers]] cannot be combined with top-level [auth.oidc] fields"
                    );
                }
                if raw_providers.is_empty() {
                    bail!("[[auth.oidc.providers]] must configure at least one OIDC provider");
                }
                let require_explicit_id = raw_providers.len() > 1;
                let mut resolved = Vec::with_capacity(raw_providers.len());
                for (idx, raw_provider) in raw_providers.into_iter().enumerate() {
                    let label = format!("auth.oidc.providers[{idx}]");
                    resolved.push(validate_and_build_oidc_provider(
                        raw_provider,
                        &label,
                        require_explicit_id,
                    )?);
                }
                resolved
            } else {
                let Some(issuer) = section.issuer else {
                    bail!("missing [auth.oidc].issuer (or configure [[auth.oidc.providers]])");
                };
                let single_raw = RawOidcProviderConfig {
                    id: section.id,
                    issuer,
                    internal_url: section.internal_url,
                    client_id: section.client_id.unwrap_or_else(default_oidc_client_id),
                    client_secret_env: section.client_secret_env,
                    scopes: section.scopes.unwrap_or_else(default_oidc_scopes),
                    forward_public_host: section.forward_public_host.unwrap_or(false),
                    display_name: section
                        .display_name
                        .unwrap_or_else(default_oidc_display_name),
                    auto_provision: section.auto_provision.unwrap_or(false),
                    auto_provision_vault: section.auto_provision_vault.unwrap_or(false),
                    auto_provision_circles: section.auto_provision_circles.unwrap_or_default(),
                    allowed_emails: section.allowed_emails.unwrap_or_default(),
                    allowed_email_domains: section.allowed_email_domains.unwrap_or_default(),
                    require_email_verified: section.require_email_verified.unwrap_or(true),
                };
                vec![validate_and_build_oidc_provider(
                    single_raw,
                    "auth.oidc",
                    false,
                )?]
            }
        }
        (None, true) => {
            let Some(issuer) = raw.rauthy_public_issuer else {
                bail!("missing auth.rauthy_public_issuer (or migrate to [auth.oidc].issuer)");
            };
            let internal_url = raw
                .rauthy_internal_url
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(|s| match Url::parse(&s) {
                    // Legacy v2026.12.15 configs commonly wrote `http://127.0.0.1:8085/auth/v1`;
                    // strip any legacy path to its origin while keeping new [auth.oidc].internal_url strict.
                    Ok(mut parsed)
                        if matches!(parsed.scheme(), "http" | "https")
                            && parsed.host_str().is_some()
                            && parsed.username().is_empty()
                            && parsed.password().is_none()
                            && parsed.query().is_none()
                            && parsed.fragment().is_none() =>
                    {
                        parsed.set_path("");
                        parsed.as_str().trim_end_matches('/').to_string()
                    }
                    _ => s,
                });
            let forward_public_host = internal_url.is_some();
            tracing::warn!(
                "deprecated [auth].rauthy_* configuration fields detected; migrate to [auth.oidc]"
            );
            let legacy_raw = RawOidcProviderConfig {
                id: Some(DEFAULT_OIDC_PROVIDER_ID.to_string()),
                issuer,
                internal_url,
                client_id: raw.rauthy_client_id.unwrap_or_else(default_oidc_client_id),
                client_secret_env: None,
                scopes: default_oidc_scopes(),
                forward_public_host,
                display_name: default_oidc_display_name(),
                auto_provision: false,
                auto_provision_vault: false,
                auto_provision_circles: Vec::new(),
                allowed_emails: Vec::new(),
                allowed_email_domains: Vec::new(),
                require_email_verified: true,
            };
            vec![validate_and_build_oidc_provider(
                legacy_raw,
                "auth.oidc",
                false,
            )?]
        }
        (None, false) => {
            bail!(
                "missing [auth.oidc] configuration (set [auth.oidc].issuer or [[auth.oidc.providers]])"
            );
        }
    };

    // Enforce unique provider IDs and unique canonical issuers across all configured providers.
    let mut seen_ids = HashSet::with_capacity(oidc_providers.len());
    let mut seen_issuers = HashSet::with_capacity(oidc_providers.len());
    for provider in &oidc_providers {
        if !seen_ids.insert(provider.id.clone()) {
            bail!("duplicate OIDC provider id: {}", provider.id);
        }
        if !seen_issuers.insert(provider.issuer_trimmed().to_string()) {
            bail!(
                "duplicate OIDC provider issuer: {}",
                provider.issuer_trimmed()
            );
        }
    }

    let oidc = oidc_providers[0].clone();
    Ok(AuthConfig {
        oidc,
        oidc_providers,
        access_token_ttl_secs: raw.access_token_ttl_secs,
        refresh_token_ttl_secs: raw.refresh_token_ttl_secs,
        dcr_enabled: raw.dcr_enabled,
        dcr_allowed_redirect_uris: raw.dcr_allowed_redirect_uris,
        allowed_origins: raw.allowed_origins,
        extra_allowed_origins: raw.extra_allowed_origins,
        extra_dcr_hosts: raw.extra_dcr_hosts,
        clients: raw.clients,
    })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthClientConfig {
    pub client_id: String,
    pub actor: String,
    pub redirect_uris: Vec<String>,
}

impl OAuthClientConfig {
    pub fn sanitized_actor(&self) -> String {
        sanitize_actor(&self.actor)
    }

    pub fn allows_redirect_uri(&self, uri: &str) -> bool {
        self.redirect_uris.iter().any(|allowed| allowed == uri)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesConfig {
    #[serde(default = "default_blob_dir")]
    pub blob_dir: PathBuf,
    #[serde(default)]
    pub inline_threshold_bytes: u64,
    #[serde(default = "default_max_blob_bytes")]
    pub max_blob_bytes: u64,
    #[serde(default = "default_max_direct_upload_bytes")]
    pub max_direct_upload_bytes: usize,
    #[serde(default = "default_download_ttl_secs")]
    pub download_ttl_secs: u64,
    #[serde(default = "default_upload_ttl_secs")]
    pub upload_ttl_secs: u64,
    #[serde(default = "default_max_inline_image_bytes")]
    pub max_inline_image_bytes: usize,
    #[serde(default = "default_max_concurrent_transfers")]
    pub max_concurrent_transfers: usize,
    #[serde(default = "default_allow_inline_images")]
    pub allow_inline_images: bool,
    #[serde(default = "default_max_capabilities")]
    pub max_capabilities: usize,
}

impl Default for FilesConfig {
    fn default() -> Self {
        Self {
            blob_dir: default_blob_dir(),
            inline_threshold_bytes: 0,
            max_blob_bytes: default_max_blob_bytes(),
            max_direct_upload_bytes: default_max_direct_upload_bytes(),
            download_ttl_secs: default_download_ttl_secs(),
            upload_ttl_secs: default_upload_ttl_secs(),
            max_inline_image_bytes: default_max_inline_image_bytes(),
            max_concurrent_transfers: default_max_concurrent_transfers(),
            allow_inline_images: default_allow_inline_images(),
            max_capabilities: default_max_capabilities(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcesConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_sources_poll_tick_secs")]
    pub poll_tick_secs: u64,
    #[serde(default = "default_sources_poll_interval_secs")]
    pub default_poll_interval_secs: u64,
    #[serde(default = "default_sources_max_message_bytes")]
    pub max_message_bytes: usize,
    #[serde(default = "default_sources_max_initial_messages")]
    pub max_initial_messages: u32,
    #[serde(default = "default_sources_max_sources_per_user")]
    pub max_sources_per_user: usize,
    #[serde(default = "default_sources_session_ttl_secs")]
    pub session_ttl_secs: u64,
    #[serde(default)]
    pub allowed_private_hosts: Vec<String>,
}

impl Default for SourcesConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            poll_tick_secs: default_sources_poll_tick_secs(),
            default_poll_interval_secs: default_sources_poll_interval_secs(),
            max_message_bytes: default_sources_max_message_bytes(),
            max_initial_messages: default_sources_max_initial_messages(),
            max_sources_per_user: default_sources_max_sources_per_user(),
            session_ttl_secs: default_sources_session_ttl_secs(),
            allowed_private_hosts: Vec::new(),
        }
    }
}

impl Config {
    /// Load configuration and runtime secrets in strictly read-only mode (never auto-generates keys).
    pub fn load_from_env() -> Result<Self> {
        Self::load_from_env_with_keygen(false)
    }

    /// Load `config.toml` FIRST (so `server.state_dir` is known), then load runtime secrets.
    /// When `LIFECONTEXT_OAUTH_SIGNING_KEY(_FILE)` is unset:
    /// - `allow_autogenerate = true` (`serve`): atomically generates and persists a `0600` PKCS#8
    ///   Ed25519 signing key at `<state_dir>/oauth_ed25519.pem` if absent.
    /// - `allow_autogenerate = false` (`doctor` / read-only CLIs): reads an existing key if present
    ///   or reports a clear error without touching disk.
    pub fn load_from_env_with_keygen(allow_autogenerate: bool) -> Result<Self> {
        let config_path = resolve_config_path();
        let toml_str = fs::read_to_string(&config_path)
            .with_context(|| format!("failed to read config file {config_path}"))?;
        let mut raw: RawConfig = toml::from_str(&toml_str)
            .with_context(|| format!("failed to parse config file {config_path}"))?;
        if let Ok(state_dir) = std::env::var("LIFECONTEXT_STATE_DIR")
            && !state_dir.trim().is_empty()
        {
            raw.server.state_dir = PathBuf::from(state_dir.trim());
        }
        let auth = resolve_raw_auth(raw.auth)?;
        let secrets = RuntimeSecrets::load_from_env_for_state_dir_and_providers(
            &raw.server.state_dir,
            allow_autogenerate,
            &auth.oidc_providers,
        )?;
        Self::from_parts(raw.server, auth, raw.files, raw.sources, raw.admin, secrets)
    }

    pub fn from_toml_and_secrets(toml_str: &str, secrets: RuntimeSecrets) -> Result<Self> {
        let raw: RawConfig = toml::from_str(toml_str).context("failed to parse config.toml")?;
        Self::from_raw_and_secrets(raw, secrets)
    }

    fn from_raw_and_secrets(raw: RawConfig, secrets: RuntimeSecrets) -> Result<Self> {
        let auth = resolve_raw_auth(raw.auth)?;
        Self::from_parts(raw.server, auth, raw.files, raw.sources, raw.admin, secrets)
    }

    fn from_parts(
        server: ServerConfig,
        auth: AuthConfig,
        files: FilesConfig,
        sources: SourcesConfig,
        admin: AdminConfig,
        mut secrets: RuntimeSecrets,
    ) -> Result<Self> {
        if auth.oidc_providers.len() > 1 {
            // Never allow an unscoped single-provider secret to leak across multiple providers.
            secrets.oidc_client_secret = None;
            secrets.oidc_client_secret_path = None;
        } else if auth.oidc_providers.len() == 1
            && secrets.oidc_client_secrets.is_empty()
            && let Some(ref secret) = secrets.oidc_client_secret
        {
            let provider_id = auth.oidc_providers[0].id.to_string();
            secrets
                .oidc_client_secrets
                .insert(provider_id.clone(), secret.clone());
            if let Some(ref path) = secrets.oidc_client_secret_path {
                secrets
                    .oidc_client_secret_paths
                    .insert(provider_id, path.clone());
            }
        }
        let mut cfg = Self {
            server,
            auth,
            files,
            sources,
            admin,
            secrets,
        };
        cfg.validate_and_normalize()?;
        Ok(cfg)
    }

    fn validate_and_normalize(&mut self) -> Result<()> {
        // Validate public_base_url
        let public_url = Url::parse(&self.server.public_base_url).with_context(|| {
            format!(
                "invalid server.public_base_url: {}",
                self.server.public_base_url
            )
        })?;
        if !matches!(public_url.scheme(), "https" | "http") || public_url.host_str().is_none() {
            bail!(
                "server.public_base_url must be http(s) with a host: {}",
                self.server.public_base_url
            );
        }
        if public_url.scheme() == "http" && !is_loopback_url(&public_url) {
            bail!(
                "server.public_base_url must use https:// for non-loopback hosts: {}",
                self.server.public_base_url
            );
        }
        self.server.public_base_url = self
            .server
            .public_base_url
            .trim_end_matches('/')
            .to_string();

        if self.server.db_max_connections == 0 || self.server.db_file_pool_connections == 0 {
            bail!("database pool sizes must be >= 1");
        }
        if self.server.db_max_connections + self.server.db_file_pool_connections > 20 {
            bail!(
                "db_max_connections ({}) + db_file_pool_connections ({}) exceeds proxy CONNECTION LIMIT 20",
                self.server.db_max_connections,
                self.server.db_file_pool_connections
            );
        }

        if !(60..=3600).contains(&self.auth.access_token_ttl_secs) {
            bail!("auth.access_token_ttl_secs must be between 60 and 3600");
        }
        if !(300..=7_776_000).contains(&self.auth.refresh_token_ttl_secs) {
            bail!("auth.refresh_token_ttl_secs must be between 300 and 7776000 (90 days)");
        }

        // Normalize & validate allowed_origins + extra_allowed_origins (canonical without trailing slash or :443)
        let mut normalized_origins = Vec::with_capacity(
            self.auth.allowed_origins.len() + self.auth.extra_allowed_origins.len(),
        );
        let mut seen_origins = HashSet::new();
        for origin in self
            .auth
            .allowed_origins
            .iter()
            .chain(self.auth.extra_allowed_origins.iter())
        {
            let canonical = canonicalize_origin(origin)?;
            if seen_origins.insert(canonical.clone()) {
                normalized_origins.push(canonical);
            }
        }
        self.auth.allowed_origins = normalized_origins;
        self.auth.extra_allowed_origins.clear();

        // Normalize & validate extra_dcr_hosts (bare domain hostnames only; no scheme/port/path/IPs)
        let mut normalized_dcr_hosts = Vec::with_capacity(self.auth.extra_dcr_hosts.len());
        let mut seen_dcr_hosts = HashSet::new();
        for raw_host in &self.auth.extra_dcr_hosts {
            let host = canonicalize_dcr_host(raw_host)?;
            if seen_dcr_hosts.insert(host.clone()) {
                normalized_dcr_hosts.push(host);
            }
        }
        self.auth.extra_dcr_hosts = normalized_dcr_hosts;

        for uri in &self.auth.dcr_allowed_redirect_uris {
            let parsed = Url::parse(uri).with_context(|| {
                format!("invalid auth.dcr_allowed_redirect_uris entry: {uri:?}")
            })?;
            if parsed.scheme() != "https"
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
                || parsed.query().is_some()
                || parsed.port().is_some()
                || parsed.host_str().is_none()
            {
                bail!(
                    "auth.dcr_allowed_redirect_uris entries must be exact https:// URLs without port, query, fragment, or userinfo: {uri}"
                );
            }
        }

        // Validate OAuth clients
        let mut seen_clients = HashSet::new();
        for client in &self.auth.clients {
            if client.client_id.trim().is_empty() {
                bail!("auth.clients[].client_id must not be empty");
            }
            if !seen_clients.insert(client.client_id.clone()) {
                bail!("duplicate auth.clients[].client_id: {}", client.client_id);
            }
            if client.redirect_uris.is_empty() {
                bail!(
                    "auth.clients[{}] must configure at least one redirect_uri",
                    client.client_id
                );
            }
            for uri in &client.redirect_uris {
                let parsed = Url::parse(uri).with_context(|| {
                    format!(
                        "invalid redirect_uri {uri:?} for client {}",
                        client.client_id
                    )
                })?;
                if !matches!(parsed.scheme(), "https" | "http") {
                    bail!("redirect_uri must be http(s): {uri}");
                }
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    bail!("redirect_uri must not contain userinfo: {uri}");
                }
                if parsed.fragment().is_some() {
                    bail!("redirect_uri must not contain a fragment: {uri}");
                }
                if parsed.scheme() == "http" && !is_loopback_url(&parsed) {
                    bail!("http redirect_uri is only permitted for loopback hosts: {uri}");
                }
            }
        }

        if self.files.max_blob_bytes == 0 {
            bail!("files.max_blob_bytes must be > 0");
        }
        if self.files.max_direct_upload_bytes == 0 {
            bail!("files.max_direct_upload_bytes must be > 0");
        }
        if (self.files.max_direct_upload_bytes as u64) > self.files.max_blob_bytes {
            bail!(
                "files.max_direct_upload_bytes ({}) must be <= files.max_blob_bytes ({})",
                self.files.max_direct_upload_bytes,
                self.files.max_blob_bytes
            );
        }
        if self.files.max_direct_upload_bytes > self.server.mcp_max_request_body_bytes {
            bail!(
                "files.max_direct_upload_bytes ({}) must be <= server.mcp_max_request_body_bytes ({})",
                self.files.max_direct_upload_bytes,
                self.server.mcp_max_request_body_bytes
            );
        }
        if self.files.max_concurrent_transfers == 0 {
            bail!("files.max_concurrent_transfers must be >= 1");
        }

        if self.sources.poll_tick_secs < 10 {
            bail!("sources.poll_tick_secs must be >= 10");
        }
        if !(60..=86_400).contains(&self.sources.default_poll_interval_secs) {
            bail!("sources.default_poll_interval_secs must be between 60 and 86400");
        }
        if self.sources.max_message_bytes < 64 * 1024 {
            bail!("sources.max_message_bytes must be >= 65536");
        }
        if self.sources.max_initial_messages == 0 || self.sources.max_initial_messages > 500 {
            bail!("sources.max_initial_messages must be between 1 and 500");
        }
        if self.sources.max_sources_per_user == 0 || self.sources.max_sources_per_user > 100 {
            bail!("sources.max_sources_per_user must be between 1 and 100");
        }
        if !(60..=86_400).contains(&self.sources.session_ttl_secs) {
            bail!("sources.session_ttl_secs must be between 60 and 86400");
        }
        self.sources.allowed_private_hosts = self
            .sources
            .allowed_private_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();

        Ok(())
    }

    /// Verify Ed25519 key material, optional sources AEAD key, and `blob_dir` directory permissions (`0700`) at startup.
    pub fn verify_runtime_prereqs(&self) -> Result<ed25519_dalek::SigningKey> {
        let signing_key = self.secrets.validate_signing_key()?;

        #[cfg(unix)]
        if let Some(ref key_path) = self.secrets.oauth_signing_key_path {
            check_private_key_file_mode(key_path, "signing key file")?;
        }

        #[cfg(unix)]
        if let Some(ref secret_path) = self.secrets.oidc_client_secret_path {
            check_private_key_file_mode(secret_path, "OIDC client secret file")?;
        }

        #[cfg(unix)]
        for (provider_id, secret_path) in &self.secrets.oidc_client_secret_paths {
            let label = format!("OIDC client secret file for provider {provider_id:?}");
            check_private_key_file_mode(secret_path, &label)?;
        }

        if self.sources.enabled {
            let key = self.secrets.parse_sources_key()?;
            if key.is_none() {
                bail!(
                    "sources.enabled = true requires LIFECONTEXT_SOURCES_KEY_FILE or LIFECONTEXT_SOURCES_KEY"
                );
            }
        } else if self.secrets.sources_key.is_some() {
            let _ = self.secrets.parse_sources_key()?;
        }

        #[cfg(unix)]
        if let Some(ref key_path) = self.secrets.sources_key_path {
            check_private_key_file_mode(key_path, "sources encryption key file")?;
        }

        ensure_private_dir(&self.files.blob_dir)?;
        ensure_private_dir(&self.files.blob_dir.join("sha256"))?;
        ensure_private_dir(&self.files.blob_dir.join(".tmp"))?;

        Ok(signing_key)
    }
}

#[cfg(unix)]
fn check_private_key_file_mode(path: &Path, label: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta =
        fs::metadata(path).with_context(|| format!("failed to stat {label} {}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "{label} {} has overly permissive mode {:04o}; expected 0600 or stricter",
            path.display(),
            mode
        );
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("failed to create directory {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)
            .with_context(|| format!("failed to stat directory {}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).with_context(|| {
                format!("failed to set mode 0700 on directory {}", path.display())
            })?;
        }
    }
    // Verify writability with a tiny probe file
    let probe = path.join(format!(".probe-{}", uuid::Uuid::now_v7()));
    fs::write(&probe, b"")
        .with_context(|| format!("directory {} is not writable", path.display()))?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

/// Normalize a PostgreSQL DSN so the same connection string works in both `libpq`/`psql` and
/// `sqlx`:
/// 1. Strips `sslrootcert=system` (used by `libpq`, rejected by `sqlx` + `rustls-webpki`).
/// 2. Rewrites Unix-socket peer URLs of the form `postgres(ql)://<user>[:<pass>]@/<db>?...host=/...`
///    into `postgres(ql):///<db>?user=<user>&...` because `url::Url` rejects userinfo with an empty host.
pub fn normalize_database_url(raw: &str) -> String {
    let Some((base, query)) = raw.split_once('?') else {
        return raw.to_string();
    };

    let mut kept: Vec<String> = query
        .split('&')
        .filter(|kv| *kv != "sslrootcert=system" && !kv.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    let has_unix_socket_host = kept.iter().any(|kv| {
        kv.strip_prefix("host=")
            .is_some_and(|v| v.starts_with('/') || v.starts_with("%2F") || v.starts_with("%2f"))
    });

    let rewritten_base = if has_unix_socket_host {
        let scheme_split = base
            .strip_prefix("postgresql://")
            .map(|rest| ("postgresql://", rest))
            .or_else(|| {
                base.strip_prefix("postgres://")
                    .map(|rest| ("postgres://", rest))
            });
        if let Some((scheme, rest)) = scheme_split
            && let Some(slash_idx) = rest.find('/')
        {
            let authority = &rest[..slash_idx];
            let path = &rest[slash_idx..];
            if let Some(userinfo) = authority.strip_suffix('@')
                && !userinfo.is_empty()
            {
                let (user, pass) = match userinfo.split_once(':') {
                    Some((u, p)) => (u, Some(p)),
                    None => (userinfo, None),
                };
                let mut prefix = Vec::new();
                if !user.is_empty() && !kept.iter().any(|kv| kv.starts_with("user=")) {
                    prefix.push(format!("user={user}"));
                }
                if let Some(p) = pass
                    && !p.is_empty()
                    && !kept.iter().any(|kv| kv.starts_with("password="))
                {
                    prefix.push(format!("password={p}"));
                }
                if !prefix.is_empty() {
                    prefix.extend(kept);
                    kept = prefix;
                }
                Some(format!("{scheme}{path}"))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let final_base = rewritten_base.as_deref().unwrap_or(base);
    if kept.is_empty() {
        final_base.to_string()
    } else {
        format!("{final_base}?{}", kept.join("&"))
    }
}

/// Sanitize an OAuth actor string to `[a-z0-9._-]`, max 48 chars, fallback `"mcp-remote"`.
pub fn sanitize_actor(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "mcp-remote".to_string()
    } else {
        cleaned
    }
}

fn canonicalize_origin(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw).with_context(|| format!("invalid origin {raw:?}"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        bail!("origin must use http or https scheme: {raw:?}");
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        bail!("origin must not include a path: {raw:?}");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("origin must not include query or fragment: {raw:?}");
    }
    let host = parsed.host_str().context("origin missing host")?;
    let scheme = parsed.scheme();
    Ok(match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

fn canonicalize_dcr_host(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains(['/', ':', '@', '?', '#'])
        || trimmed.chars().any(char::is_whitespace)
    {
        bail!("auth.extra_dcr_hosts entry must be a bare domain name: {raw:?}");
    }
    let parsed = Url::parse(&format!("https://{trimmed}"))
        .with_context(|| format!("invalid auth.extra_dcr_hosts entry: {raw:?}"))?;
    match parsed.host() {
        Some(url::Host::Domain(domain)) if domain.contains('.') => Ok(domain.to_ascii_lowercase()),
        _ => bail!("auth.extra_dcr_hosts entry must be a valid domain name: {raw:?}"),
    }
}

fn origin_with_explicit_port(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw).with_context(|| format!("invalid origin {raw:?}"))?;
    let host = parsed.host_str().context("origin missing host")?;
    let scheme = parsed.scheme();
    let port = parsed
        .port_or_known_default()
        .context("origin missing port")?;
    Ok(format!("{scheme}://{host}:{port}"))
}

fn load_env_or_file(var_name: &str, file_var_name: &str) -> Result<String> {
    if let Ok(path) = std::env::var(file_var_name)
        && !path.trim().is_empty()
    {
        let path = path.trim();
        let contents = fs::read_to_string(path)
            .with_context(|| format!("failed to read {file_var_name} at {path}"))?;
        let trimmed = contents.trim().to_string();
        if trimmed.is_empty() {
            bail!("{file_var_name} at {path} is empty");
        }
        return Ok(trimmed);
    }
    if let Ok(val) = std::env::var(var_name)
        && !val.trim().is_empty()
    {
        return Ok(val.trim().to_string());
    }
    bail!("neither {file_var_name} nor {var_name} is set")
}

fn env_var_non_empty(var_name: &str) -> bool {
    std::env::var(var_name)
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

fn load_optional_var_or_file_with<F, R>(
    var_name: &str,
    file_var_name: &str,
    lookup_var: &F,
    read_file: &R,
) -> Result<(Option<SecretString>, Option<PathBuf>)>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    if let Some(path) = lookup_var(file_var_name)
        && !path.trim().is_empty()
    {
        let path = path.trim();
        let contents =
            read_file(path).with_context(|| format!("failed to read {file_var_name} at {path}"))?;
        let trimmed = contents.trim().to_string();
        if trimmed.is_empty() {
            bail!("{file_var_name} at {path} is empty");
        }
        return Ok((Some(SecretString::from(trimmed)), Some(PathBuf::from(path))));
    }
    if let Some(val) = lookup_var(var_name)
        && !val.trim().is_empty()
    {
        return Ok((Some(SecretString::from(val.trim().to_string())), None));
    }
    Ok((None, None))
}

fn resolve_unscoped_oidc_secret<F, R>(
    lookup_var: F,
    read_file: R,
) -> Result<(Option<SecretString>, Option<PathBuf>)>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    let primary = load_optional_var_or_file_with(
        "LIFECONTEXT_OIDC_CLIENT_SECRET",
        "LIFECONTEXT_OIDC_CLIENT_SECRET_FILE",
        &lookup_var,
        &read_file,
    )?;
    if primary.0.is_some() {
        return Ok(primary);
    }
    load_optional_var_or_file_with(
        "LIFECONTEXT_RAUTHY_CLIENT_SECRET",
        "LIFECONTEXT_RAUTHY_CLIENT_SECRET_FILE",
        &lookup_var,
        &read_file,
    )
}

fn resolve_provider_client_secret<F, R>(
    provider: &OidcProviderConfig,
    single_provider: bool,
    lookup_var: F,
    read_file: R,
) -> Result<(Option<SecretString>, Option<PathBuf>)>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    if let Some(ref env_name) = provider.client_secret_env {
        let file_env_name = format!("{env_name}_FILE");
        let res =
            load_optional_var_or_file_with(env_name, &file_env_name, &lookup_var, &read_file)?;
        if res.0.is_none() {
            tracing::warn!(
                provider_id = %provider.id,
                env_var = %env_name,
                "configured client_secret_env is unset; provider will operate as a public OIDC client"
            );
        }
        return Ok(res);
    }

    let suffix = provider.id.env_suffix();
    let scoped_var = format!("LIFECONTEXT_OIDC_CLIENT_SECRET_{suffix}");
    let scoped_file_var = format!("{scoped_var}_FILE");
    let scoped =
        load_optional_var_or_file_with(&scoped_var, &scoped_file_var, &lookup_var, &read_file)?;
    if scoped.0.is_some() {
        return Ok(scoped);
    }

    if single_provider {
        return resolve_unscoped_oidc_secret(lookup_var, read_file);
    }

    Ok((None, None))
}

fn load_optional_env_or_file(var_name: &str, file_var_name: &str) -> Result<Option<String>> {
    if let Ok(path) = std::env::var(file_var_name)
        && !path.trim().is_empty()
    {
        let path = path.trim();
        let contents = fs::read_to_string(path)
            .with_context(|| format!("failed to read {file_var_name} at {path}"))?;
        let trimmed = contents.trim().to_string();
        if trimmed.is_empty() {
            bail!("{file_var_name} at {path} is empty");
        }
        return Ok(Some(trimmed));
    }
    if let Ok(val) = std::env::var(var_name)
        && !val.trim().is_empty()
    {
        return Ok(Some(val.trim().to_string()));
    }
    Ok(None)
}

/// RFC 8410 ASN.1 DER prefix for Ed25519 PKCS#8 v1 PrivateKeyInfo (16 bytes + 32-byte seed).
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

fn generate_ed25519_pkcs8_pem() -> Result<Zeroizing<String>> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *seed);
    let mut der = Zeroizing::new([0u8; 48]);
    der[..16].copy_from_slice(&ED25519_PKCS8_PREFIX);
    der[16..].copy_from_slice(&*seed);
    let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(*der));
    let pem = Zeroizing::new(format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        b64.as_str()
    ));
    let _ = ed25519_dalek::SigningKey::from_pkcs8_pem(&pem)
        .context("internal error: generated Ed25519 PKCS#8 PEM failed validation")?;
    Ok(pem)
}

fn is_readonly_or_permission_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    )
}

/// Resolve `<state_dir>/oauth_ed25519.pem`, optionally auto-generating it atomically with `0600`
/// permissions when `allow_autogenerate` is `true` (`serve`). When `allow_autogenerate` is `false`
/// (`doctor`), this function is strictly read-only and never touches disk.
pub fn resolve_or_generate_signing_key(
    state_dir: &Path,
    allow_autogenerate: bool,
) -> Result<(String, PathBuf)> {
    let key_path = state_dir.join("oauth_ed25519.pem");
    match fs::read_to_string(&key_path) {
        Ok(contents) => {
            let trimmed = contents.trim().to_string();
            if trimmed.is_empty() {
                bail!("OAuth signing key file at {} is empty", key_path.display());
            }
            return Ok((trimmed, key_path));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to read OAuth signing key at {}", key_path.display())
            });
        }
    }

    if !allow_autogenerate {
        bail!(
            "OAuth signing key not found at {} (and neither LIFECONTEXT_OAUTH_SIGNING_KEY_FILE nor LIFECONTEXT_OAUTH_SIGNING_KEY is set). Start `lifecontext serve` once to auto-generate it, or provide LIFECONTEXT_OAUTH_SIGNING_KEY_FILE.",
            key_path.display()
        );
    }

    if let Err(err) = fs::create_dir_all(state_dir) {
        if is_readonly_or_permission_error(&err) {
            bail!(
                "cannot create server.state_dir {} ({err}): mount a writable state_dir or set LIFECONTEXT_OAUTH_SIGNING_KEY_FILE",
                state_dir.display()
            );
        }
        return Err(err)
            .with_context(|| format!("failed to create server.state_dir {}", state_dir.display()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(state_dir)
            .with_context(|| format!("failed to stat server.state_dir {}", state_dir.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0
            && let Err(err) = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))
        {
            if is_readonly_or_permission_error(&err) {
                bail!(
                    "cannot set mode 0700 on server.state_dir {} ({err}): mount a writable state_dir owned by the service user or set LIFECONTEXT_OAUTH_SIGNING_KEY_FILE",
                    state_dir.display()
                );
            }
            return Err(err).with_context(|| {
                format!(
                    "failed to set mode 0700 on server.state_dir {}",
                    state_dir.display()
                )
            });
        }
    }

    let pem = generate_ed25519_pkcs8_pem()?;
    let mut suffix_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut suffix_bytes);
    let suffix = u128::from_le_bytes(suffix_bytes);
    let tmp_path = state_dir.join(format!(
        ".oauth-signing-key.{}.{suffix:032x}.tmp",
        std::process::id()
    ));
    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let mut tmp_file = match open_opts.open(&tmp_path) {
        Ok(file) => file,
        Err(err) if is_readonly_or_permission_error(&err) => {
            bail!(
                "cannot create auto-generated OAuth signing key at {} ({err}): mount a writable server.state_dir or set LIFECONTEXT_OAUTH_SIGNING_KEY_FILE",
                key_path.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to create temporary OAuth signing key file at {}",
                    tmp_path.display()
                )
            });
        }
    };

    let write_res = tmp_file
        .write_all(pem.as_bytes())
        .and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        if is_readonly_or_permission_error(&err) {
            bail!(
                "cannot write auto-generated OAuth signing key to {} ({err}): mount a writable server.state_dir or set LIFECONTEXT_OAUTH_SIGNING_KEY_FILE",
                key_path.display()
            );
        }
        return Err(err).with_context(|| {
            format!(
                "failed writing auto-generated OAuth signing key to {}",
                key_path.display()
            )
        });
    }

    let link_res = fs::hard_link(&tmp_path, &key_path);
    let _ = fs::remove_file(&tmp_path);

    match link_res {
        Ok(()) => {
            tracing::info!(
                path = %key_path.display(),
                "auto-generated 0600 Ed25519 OAuth signing key"
            );
            Ok((pem.trim().to_string(), key_path))
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let contents = fs::read_to_string(&key_path).with_context(|| {
                format!(
                    "failed to read concurrently created OAuth signing key at {}",
                    key_path.display()
                )
            })?;
            let trimmed = contents.trim().to_string();
            if trimmed.is_empty() {
                bail!("OAuth signing key file at {} is empty", key_path.display());
            }
            Ok((trimmed, key_path))
        }
        Err(err) if is_readonly_or_permission_error(&err) => {
            bail!(
                "cannot create auto-generated OAuth signing key at {} ({err}): mount a writable server.state_dir or set LIFECONTEXT_OAUTH_SIGNING_KEY_FILE",
                key_path.display()
            );
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed to publish auto-generated OAuth signing key at {}",
                key_path.display()
            )
        }),
    }
}

fn deserialize_oidc_scopes<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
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

fn deserialize_opt_oidc_scopes<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum ScopesInput {
        SpaceSeparated(String),
        List(Vec<String>),
    }

    Option::<ScopesInput>::deserialize(deserializer).map(|opt| {
        opt.map(|val| match val {
            ScopesInput::SpaceSeparated(s) => s.split_whitespace().map(str::to_string).collect(),
            ScopesInput::List(list) => list,
        })
    })
}

/// Parse a 32-byte key from either 64 ASCII hex chars or standard/URL-safe base64.
pub fn parse_32_byte_key(raw: &str) -> Result<Zeroizing<[u8; 32]>> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = Zeroizing::new([0u8; 32]);
        for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let s = std::str::from_utf8(chunk).context("non-UTF8 hex chunk")?;
            out[i] = u8::from_str_radix(s, 16).context("invalid hex byte")?;
        }
        return Ok(out);
    }
    for engine in [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
    ] {
        if let Ok(decoded) = engine.decode(trimmed) {
            let decoded = Zeroizing::new(decoded);
            if decoded.len() == 32 {
                let mut out = Zeroizing::new([0u8; 32]);
                out.copy_from_slice(decoded.as_slice());
                return Ok(out);
            }
        }
    }
    bail!("key must be 64 hex characters or base64-encoded 32 bytes")
}

fn default_sources_poll_tick_secs() -> u64 {
    30
}
fn default_sources_poll_interval_secs() -> u64 {
    300
}
fn default_sources_max_message_bytes() -> usize {
    26_214_400
}
fn default_sources_max_initial_messages() -> u32 {
    50
}
fn default_sources_max_sources_per_user() -> usize {
    20
}
fn default_sources_session_ttl_secs() -> u64 {
    3600
}

fn default_bind_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8090))
}
fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/lifecontext")
}
fn default_db_max_connections() -> u32 {
    8
}
fn default_db_file_pool_connections() -> u32 {
    2
}
fn default_db_statement_timeout_ms() -> u64 {
    10_000
}
fn default_db_file_statement_timeout_ms() -> u64 {
    30_000
}
fn default_mcp_max_concurrent() -> usize {
    16
}
fn default_mcp_max_request_body_bytes() -> usize {
    2 * 1024 * 1024
}
fn default_mcp_request_timeout_secs() -> u64 {
    30
}
fn default_file_request_timeout_secs() -> u64 {
    120
}
fn default_true() -> bool {
    true
}
fn default_oidc_client_id() -> String {
    "lifecontext-mcp".to_string()
}
fn default_oidc_scopes() -> Vec<String> {
    vec![
        "openid".to_string(),
        "profile".to_string(),
        "email".to_string(),
    ]
}
fn default_oidc_display_name() -> String {
    "SSO".to_string()
}
fn default_allowed_origins() -> Vec<String> {
    DEFAULT_ALLOWED_ORIGINS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}
fn default_access_token_ttl_secs() -> u64 {
    900
}
fn default_refresh_token_ttl_secs() -> u64 {
    2_592_000
}
fn default_blob_dir() -> PathBuf {
    PathBuf::from("/var/lib/lifecontext/blobs")
}
fn default_max_blob_bytes() -> u64 {
    99_614_720
}
fn default_max_direct_upload_bytes() -> usize {
    1_048_576
}
fn default_download_ttl_secs() -> u64 {
    900
}
fn default_upload_ttl_secs() -> u64 {
    600
}
fn default_max_inline_image_bytes() -> usize {
    1_572_864
}
fn default_max_concurrent_transfers() -> usize {
    2
}
fn default_allow_inline_images() -> bool {
    true
}
fn default_max_capabilities() -> usize {
    500
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case::valid_alice("alice", true)]
    #[case::valid_underscore_digit("kid_1", true)]
    #[case::rejects_postgres("postgres", false)]
    #[case::rejects_context("context", false)]
    #[case::rejects_proxy_role("lifecontext_mcp", false)]
    #[case::rejects_static_user_role("lifecontext_user", false)]
    #[case::rejects_static_vault_role("lifecontext_vault", false)]
    #[case::rejects_static_app_role("lifecontext_app", false)]
    #[case::rejects_public_role("public", false)]
    #[case::rejects_pg_prefix("pg_monitor", false)]
    #[case::rejects_space_prefix("space_family", false)]
    #[case::rejects_uppercase("Alice", false)]
    #[case::rejects_hyphen("alice-1", false)]
    #[case::rejects_empty("", false)]
    fn db_role_validation_cases(#[case] role: &str, #[case] valid: bool) {
        assert_eq!(DbRole::parse(role).is_ok(), valid);
    }

    #[rstest]
    #[case::https_default_port("https://claude.ai", "https://claude.ai:443")]
    #[case::https_explicit_port("https://example.com:8443", "https://example.com:8443")]
    #[case::http_default_port("http://127.0.0.1", "http://127.0.0.1:80")]
    fn rmcp_origin_explicit_port_cases(
        #[case] raw: &str,
        #[case] expected: &str,
    ) -> anyhow::Result<()> {
        assert_eq!(origin_with_explicit_port(raw)?, expected);
        Ok(())
    }

    #[rstest]
    #[case::strips_trailing_system(
        "postgres://lifecontext_mcp:pw@127.0.0.1/context?sslmode=verify-full&sslrootcert=system",
        "postgres://lifecontext_mcp:pw@127.0.0.1/context?sslmode=verify-full"
    )]
    #[case::strips_only_system(
        "postgres://lifecontext_mcp:pw@127.0.0.1/context?sslrootcert=system",
        "postgres://lifecontext_mcp:pw@127.0.0.1/context"
    )]
    fn normalize_db_url_cases(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(normalize_database_url(raw), expected);
    }

    #[rstest]
    #[case::lowercases_and_strips_punct("Claude-MCP!", "claude-mcp")]
    #[case::blank_falls_back("   ", "mcp-remote")]
    fn sanitize_actor_cases(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(sanitize_actor(raw), expected);
    }

    #[test]
    fn parse_32_byte_key_accepts_hex_and_base64() -> anyhow::Result<()> {
        let hex_key = "0123456789abcdef".repeat(4);
        let parsed = parse_32_byte_key(&hex_key)?;
        assert_eq!(parsed[0], 0x01);
        assert_eq!(parsed[7], 0xef);

        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode([0xabu8; 32]);
        assert_eq!(*parse_32_byte_key(&b64)?, [0xabu8; 32]);

        assert!(parse_32_byte_key("too-short").is_err());
        assert!(parse_32_byte_key(&"z".repeat(64)).is_err());
        Ok(())
    }

    fn minimal_secrets() -> RuntimeSecrets {
        use base64::Engine as _;
        let key = ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]);
        let mut der = [0u8; 48];
        der[..16].copy_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        der[16..].copy_from_slice(&key.to_bytes());
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        );
        RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem),
            oauth_signing_key_path: None,
            oidc_client_secret: None,
            oidc_client_secret_path: None,
            oidc_client_secrets: HashMap::new(),
            oidc_client_secret_paths: HashMap::new(),
            sources_key: None,
            sources_key_path: None,
        }
    }

    fn base_toml(extra: &str) -> String {
        format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"
allowed_origins = ["https://claude.ai"]

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

[files]
blob_dir = "/tmp/lifecontext-cfg-test-blobs"
{extra}
"#
        )
    }

    #[test]
    fn minimal_config_uses_sane_builtin_defaults() -> anyhow::Result<()> {
        let minimal = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
"#;
        let cfg = Config::from_toml_and_secrets(minimal, minimal_secrets())?;
        assert_eq!(
            cfg.server.bind_addr,
            SocketAddr::from(([127, 0, 0, 1], 8090))
        );
        assert_eq!(cfg.auth.oidc.client_id, "lifecontext-mcp");
        assert!(cfg.auth.oidc.forward_public_host);
        assert_eq!(cfg.server.state_dir, PathBuf::from("/var/lib/lifecontext"));
        assert!(cfg.admin.web_ui_enabled);
        assert!(cfg.auth.clients.is_empty());
        assert_eq!(
            cfg.auth.allowed_origins.len(),
            DEFAULT_ALLOWED_ORIGINS.len()
        );
        assert!(
            cfg.auth
                .allowed_origins
                .iter()
                .any(|o| o == "https://claude.ai")
        );
        assert!(
            cfg.auth
                .allowed_origins
                .iter()
                .any(|o| o == "https://grok.com")
        );
        assert!(
            cfg.auth
                .allowed_origins
                .iter()
                .any(|o| o == "https://gemini.google.com")
        );
        assert_eq!(
            cfg.files.blob_dir,
            PathBuf::from("/var/lib/lifecontext/blobs")
        );
        assert_eq!(cfg.files.max_direct_upload_bytes, 1_048_576);
        assert!(!cfg.sources.enabled);
        Ok(())
    }

    #[rstest]
    #[case::valid_one_byte("max_direct_upload_bytes = 1\n", true)]
    #[case::valid_default_1mib("max_direct_upload_bytes = 1048576\n", true)]
    #[case::valid_at_mcp_body_cap("max_direct_upload_bytes = 2097152\n", true)]
    #[case::rejects_zero("max_direct_upload_bytes = 0\n", false)]
    #[case::rejects_exceeds_max_blob_bytes(
        "max_blob_bytes = 4096\nmax_direct_upload_bytes = 4097\n",
        false
    )]
    #[case::rejects_exceeds_mcp_request_body_bytes("max_direct_upload_bytes = 2097153\n", false)]
    fn max_direct_upload_bytes_bounds_cases(#[case] extra: &str, #[case] valid: bool) {
        let res = Config::from_toml_and_secrets(&base_toml(extra), minimal_secrets());
        assert_eq!(res.is_ok(), valid, "unexpected result for:\n{extra}");
    }

    #[test]
    fn extra_origins_and_dcr_hosts_extend_defaults_without_replacing() -> anyhow::Result<()> {
        let toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
extra_allowed_origins = ["https://new-ai.example/", "https://claude.ai"]
extra_dcr_hosts = ["Auth.New-AI.Example", "auth.new-ai.example"]
"#;
        let cfg = Config::from_toml_and_secrets(toml, minimal_secrets())?;
        assert_eq!(
            cfg.auth.allowed_origins.len(),
            DEFAULT_ALLOWED_ORIGINS.len() + 1
        );
        assert!(
            cfg.auth
                .allowed_origins
                .iter()
                .any(|o| o == "https://new-ai.example")
        );
        assert_eq!(cfg.auth.extra_dcr_hosts, vec!["auth.new-ai.example"]);
        Ok(())
    }

    #[rstest]
    #[case::valid("oauth.example.com", true)]
    #[case::rejects_scheme("https://oauth.example.com", false)]
    #[case::rejects_path("oauth.example.com/cb", false)]
    #[case::rejects_port("oauth.example.com:443", false)]
    #[case::rejects_ip("127.0.0.1", false)]
    #[case::rejects_single_label("localhost", false)]
    #[case::rejects_empty("", false)]
    fn extra_dcr_host_validation_cases(#[case] raw: &str, #[case] valid: bool) {
        assert_eq!(canonicalize_dcr_host(raw).is_ok(), valid, "raw={raw:?}");
    }

    #[test]
    fn sources_section_omitted_remains_backwards_compatible() -> anyhow::Result<()> {
        let cfg = Config::from_toml_and_secrets(&base_toml(""), minimal_secrets())?;
        assert!(!cfg.sources.enabled);
        assert_eq!(cfg.sources.poll_tick_secs, 30);
        assert_eq!(cfg.sources.default_poll_interval_secs, 300);
        assert_eq!(cfg.sources.max_message_bytes, 26_214_400);
        assert_eq!(cfg.sources.max_initial_messages, 50);
        assert_eq!(cfg.sources.max_sources_per_user, 20);
        assert_eq!(cfg.sources.session_ttl_secs, 3600);
        assert!(cfg.sources.allowed_private_hosts.is_empty());
        Ok(())
    }

    #[rstest]
    #[case::valid_lower_and_upper_bounds(
        "\n[sources]\nenabled = true\npoll_tick_secs = 10\ndefault_poll_interval_secs = 60\nmax_message_bytes = 65536\nmax_initial_messages = 500\nmax_sources_per_user = 100\nsession_ttl_secs = 60\n",
        true
    )]
    #[case::valid_max_poll_interval("[sources]\ndefault_poll_interval_secs = 86400\n", true)]
    #[case::rejects_poll_tick_too_low("[sources]\npoll_tick_secs = 9\n", false)]
    #[case::rejects_poll_interval_too_low("[sources]\ndefault_poll_interval_secs = 59\n", false)]
    #[case::rejects_poll_interval_too_high(
        "[sources]\ndefault_poll_interval_secs = 86401\n",
        false
    )]
    #[case::rejects_max_message_bytes_too_low("[sources]\nmax_message_bytes = 65535\n", false)]
    #[case::rejects_max_initial_messages_zero("[sources]\nmax_initial_messages = 0\n", false)]
    #[case::rejects_max_initial_messages_too_high("[sources]\nmax_initial_messages = 501\n", false)]
    #[case::rejects_max_sources_zero("[sources]\nmax_sources_per_user = 0\n", false)]
    #[case::rejects_max_sources_too_high("[sources]\nmax_sources_per_user = 101\n", false)]
    #[case::rejects_session_ttl_too_low("[sources]\nsession_ttl_secs = 59\n", false)]
    fn sources_config_bounds_cases(#[case] extra: &str, #[case] valid: bool) {
        let res = Config::from_toml_and_secrets(&base_toml(extra), minimal_secrets());
        assert_eq!(res.is_ok(), valid, "unexpected result for:\n{extra}");
    }

    #[cfg(unix)]
    #[test]
    fn verify_runtime_prereqs_enforces_sources_key_mode_even_when_disabled() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("lc-cfg-keymode-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir)?;
        let key_file = dir.join("sources_key");
        let hex_key = "0123456789abcdef".repeat(4);
        fs::write(&key_file, &hex_key)?;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644))?;

        let blob_dir = dir.join("blobs");
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"
allowed_origins = ["https://claude.ai"]

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]

[files]
blob_dir = "{}"
"#,
            blob_dir.display()
        );
        let mut secrets = minimal_secrets();
        secrets.sources_key = Some(SecretString::from(hex_key));
        secrets.sources_key_path = Some(key_file.clone());

        let cfg = Config::from_toml_and_secrets(&toml, secrets)?;
        assert!(!cfg.sources.enabled);
        let err = cfg
            .verify_runtime_prereqs()
            .err()
            .context("expected verify_runtime_prereqs to fail")?;
        assert!(
            err.to_string().contains("sources encryption key file"),
            "unexpected error: {err}"
        );

        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600))?;
        assert!(cfg.verify_runtime_prereqs().is_ok());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn deploy_config_examples_parse_and_validate() -> anyhow::Result<()> {
        let deploy_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy");

        let minimal_toml =
            fs::read_to_string(deploy_dir.join("config/config.minimal.toml.example"))?;
        let minimal = Config::from_toml_and_secrets(&minimal_toml, minimal_secrets())?;
        assert_eq!(minimal.server.public_base_url, "https://ctx.example.com");
        assert!(minimal.auth.dcr_enabled);

        let full_toml = fs::read_to_string(deploy_dir.join("config/config.full.toml.example"))?;
        let full = Config::from_toml_and_secrets(&full_toml, minimal_secrets())?;
        assert_eq!(full.server.public_base_url, "https://ctx.example.com");
        assert_eq!(full.auth.clients.len(), 2);
        assert!(
            full.auth
                .allowed_origins
                .contains(&"https://new-ai.example".to_string())
        );

        let multi_toml = fs::read_to_string(deploy_dir.join("config/multi-provider.toml.example"))?;
        let multi = Config::from_toml_and_secrets(&multi_toml, minimal_secrets())?;
        assert_eq!(multi.auth.oidc_providers().len(), 2);
        assert_eq!(multi.auth.oidc_providers()[0].id.as_str(), "google");
        assert!(multi.auth.oidc_providers()[0].auto_provision);
        assert_eq!(multi.auth.oidc_providers()[1].id.as_str(), "pocketid");
        assert!(!multi.auth.oidc_providers()[1].auto_provision);

        let rauthy_json = fs::read_to_string(deploy_dir.join("idp/rauthy-client.json.example"))?;
        let parsed: serde_json::Value = serde_json::from_str(&rauthy_json)?;
        assert_eq!(
            parsed["redirect_uris"][0],
            "https://ctx.example.com/oauth/callback"
        );
        Ok(())
    }

    #[test]
    fn oidc_section_parses_defaults_and_rejects_legacy_conflict() -> anyhow::Result<()> {
        let generic_toml = r#"
[server]
public_base_url = "https://ctx.example.com"
state_dir = "/tmp/lc-state"

[auth.oidc]
issuer = "https://sso.example.com/realms/family/"
internal_url = "http://keycloak:8080/"
client_id = "lifecontext"
scopes = "openid profile email groups"
display_name = "Keycloak"

[admin]
web_ui_enabled = false
"#;
        let cfg = Config::from_toml_and_secrets(generic_toml, minimal_secrets())?;
        assert_eq!(cfg.server.state_dir, PathBuf::from("/tmp/lc-state"));
        assert_eq!(
            cfg.auth.oidc.issuer_trimmed(),
            "https://sso.example.com/realms/family"
        );
        assert_eq!(
            cfg.auth.oidc.internal_url.as_deref(),
            Some("http://keycloak:8080")
        );
        assert_eq!(cfg.auth.oidc.client_id, "lifecontext");
        assert_eq!(cfg.auth.oidc.scopes_param(), "openid profile email groups");
        assert!(!cfg.auth.oidc.forward_public_host);
        assert_eq!(cfg.auth.oidc.display_name, "Keycloak");
        assert!(!cfg.admin.web_ui_enabled);

        // Array scopes form also works.
        let array_scopes_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.oidc]
issuer = "https://id.example.com"
scopes = ["openid", "email", "openid"]
"#;
        let cfg_arr = Config::from_toml_and_secrets(array_scopes_toml, minimal_secrets())?;
        assert_eq!(cfg_arr.auth.oidc.scopes, vec!["openid", "email"]);
        assert_eq!(cfg_arr.auth.oidc.display_name, "SSO");
        assert!(cfg_arr.auth.oidc.internal_url.is_none());

        // Missing `openid` scope is rejected.
        let missing_openid = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.oidc]
issuer = "https://id.example.com"
scopes = ["profile", "email"]
"#;
        assert!(Config::from_toml_and_secrets(missing_openid, minimal_secrets()).is_err());

        // Non-loopback HTTP issuer is rejected.
        let http_issuer = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.oidc]
issuer = "http://id.example.com"
"#;
        assert!(Config::from_toml_and_secrets(http_issuer, minimal_secrets()).is_err());

        // Simultaneous [auth.oidc] and deprecated [auth].rauthy_* fields are rejected.
        let conflicting = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"

[auth.oidc]
issuer = "https://id.example.com"
"#;
        let err = Config::from_toml_and_secrets(conflicting, minimal_secrets())
            .err()
            .context("expected conflict error")?;
        assert!(
            err.to_string().contains("conflicting OIDC configuration"),
            "unexpected error: {err}"
        );

        // Non-root path on auth.oidc.internal_url is rejected.
        let path_internal = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.oidc]
issuer = "https://id.example.com/realms/home"
internal_url = "http://keycloak:8080/realms/home"
"#;
        assert!(Config::from_toml_and_secrets(path_internal, minimal_secrets()).is_err());

        // Secrets in TOML are rejected by deny_unknown_fields.
        let secret_in_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.oidc]
issuer = "https://id.example.com"
client_secret = "never-in-toml"
"#;
        assert!(Config::from_toml_and_secrets(secret_in_toml, minimal_secrets()).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn auto_keygen_respects_serve_vs_doctor_and_permissions() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("lc-cfg-keygen-{}", uuid::Uuid::now_v7()));
        let state_dir = dir.join("state");

        // 1. doctor (allow_autogenerate = false) MUST fail cleanly without creating state_dir or key file.
        let err = resolve_or_generate_signing_key(&state_dir, false)
            .err()
            .context("expected doctor read-only failure")?;
        assert!(
            err.to_string().contains("not found"),
            "unexpected doctor error: {err}"
        );
        assert!(
            !state_dir.exists(),
            "doctor must never create state_dir on disk"
        );

        // 2. serve (allow_autogenerate = true) atomically creates 0700 state_dir + 0600 valid PKCS#8 Ed25519 key.
        let (pem1, key_path) = resolve_or_generate_signing_key(&state_dir, true)?;
        assert_eq!(key_path, state_dir.join("oauth_ed25519.pem"));
        assert!(key_path.is_file());
        let dir_mode = fs::metadata(&state_dir)?.permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let key_mode = fs::metadata(&key_path)?.permissions().mode() & 0o777;
        assert_eq!(key_mode, 0o600);
        let _parsed = ed25519_dalek::SigningKey::from_pkcs8_pem(&pem1)?;

        // 3. Subsequent calls in both serve and doctor modes return the exact same key.
        let (pem2, _) = resolve_or_generate_signing_key(&state_dir, true)?;
        let (pem3, _) = resolve_or_generate_signing_key(&state_dir, false)?;
        assert_eq!(pem1, pem2);
        assert_eq!(pem1, pem3);

        // 4. Read-only state_dir gives an actionable error mentioning state_dir & LIFECONTEXT_OAUTH_SIGNING_KEY_FILE.
        let ro_dir = dir.join("readonly_state");
        fs::create_dir_all(&ro_dir)?;
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500))?;
        let ro_err = resolve_or_generate_signing_key(&ro_dir, true)
            .err()
            .context("expected error on read-only state_dir")?;
        let ro_msg = ro_err.to_string();
        assert!(
            ro_msg.contains("LIFECONTEXT_OAUTH_SIGNING_KEY_FILE"),
            "expected actionable hint in error: {ro_msg}"
        );

        let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn normalize_database_url_rewrites_unix_socket_peer_dsns() -> Result<()> {
        assert_eq!(
            normalize_database_url("postgresql://context@/context?host=/run/postgresql"),
            "postgresql:///context?user=context&host=/run/postgresql"
        );
        assert_eq!(
            normalize_database_url(
                "postgres://lifecontext_mcp@/context?host=/run/postgresql&sslrootcert=system"
            ),
            "postgres:///context?user=lifecontext_mcp&host=/run/postgresql"
        );
        assert_eq!(
            normalize_database_url("postgresql://alice@/context?host=%2Frun%2Fpostgresql"),
            "postgresql:///context?user=alice&host=%2Frun%2Fpostgresql"
        );
        assert_eq!(
            normalize_database_url("postgresql://alice:pw@/context?host=/var/run/postgresql"),
            "postgresql:///context?user=alice&password=pw&host=/var/run/postgresql"
        );
        // Non-socket URLs and explicit TCP hosts stay untouched.
        assert_eq!(
            normalize_database_url("postgresql://context@localhost/context?host=/run/postgresql"),
            "postgresql://context@localhost/context?host=/run/postgresql"
        );
        assert_eq!(
            normalize_database_url("postgresql://context@/context"),
            "postgresql://context@/context"
        );
        // Verify rewritten URL parses cleanly in sqlx PgConnectOptions (no `empty host`).
        let rewritten =
            normalize_database_url("postgresql://context@/context?host=/run/postgresql");
        let opts: sqlx::postgres::PgConnectOptions = rewritten.parse()?;
        assert_eq!(opts.get_username(), "context");
        assert_eq!(opts.get_database(), Some("context"));
        Ok(())
    }

    #[test]
    fn single_and_multi_provider_oidc_config_validation_and_accessors() -> anyhow::Result<()> {
        // 1. Legacy [auth].rauthy_* resolves to id="default", auto_provision=false.
        let legacy_cfg = Config::from_toml_and_secrets(&base_toml(""), minimal_secrets())?;
        assert_eq!(legacy_cfg.auth.oidc_providers().len(), 1);
        assert_eq!(
            legacy_cfg.auth.default_oidc_provider().id_str(),
            DEFAULT_OIDC_PROVIDER_ID
        );
        assert!(!legacy_cfg.auth.default_oidc_provider().auto_provision);
        assert!(
            legacy_cfg
                .auth
                .default_oidc_provider()
                .require_email_verified
        );

        // 2. Single [auth.oidc] supports optional id and JIT provisioning fields.
        let single_jit_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.oidc]
id = "Google-Work"
issuer = "https://accounts.google.com/"
client_id = "google-client"
client_secret_env = "CUSTOM_GOOGLE_SECRET"
display_name = "Google"
auto_provision = true
auto_provision_vault = true
auto_provision_circles = ["Family", "family", "home-docs"]
allowed_emails = ["Alice@Example.com", "alice@example.com"]
allowed_email_domains = ["Corp.Example.COM"]
require_email_verified = true
"#;
        let single_cfg = Config::from_toml_and_secrets(single_jit_toml, minimal_secrets())?;
        let p = single_cfg.auth.default_oidc_provider();
        assert_eq!(p.id_str(), "google-work");
        assert_eq!(p.issuer_trimmed(), "https://accounts.google.com");
        assert_eq!(p.client_secret_env.as_deref(), Some("CUSTOM_GOOGLE_SECRET"));
        assert!(p.auto_provision);
        assert!(p.auto_provision_vault);
        assert_eq!(
            p.auto_provision_circles
                .iter()
                .map(CircleName::as_str)
                .collect::<Vec<_>>(),
            vec!["family", "home-docs"]
        );
        assert_eq!(
            p.allowed_emails
                .iter()
                .map(AllowedEmail::as_str)
                .collect::<Vec<_>>(),
            vec!["alice@example.com"]
        );
        assert_eq!(
            p.allowed_email_domains
                .iter()
                .map(EmailDomain::as_str)
                .collect::<Vec<_>>(),
            vec!["corp.example.com"]
        );
        assert!(p.allows_auto_provision_email(Some("ALICE@example.com"), Some(true)));
        assert!(p.allows_auto_provision_email(Some("bob@corp.example.com"), Some(true)));
        assert!(!p.allows_auto_provision_email(Some("bob@corp.example.com"), Some(false)));
        assert!(!p.allows_auto_provision_email(Some("bob@corp.example.com"), None));
        assert!(!p.allows_auto_provision_email(Some("stranger@other.com"), Some(true)));

        // 3. Multi-provider [[auth.oidc.providers]] with distinct policies & accessors.
        let multi_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[[auth.oidc.providers]]
id = "google"
issuer = "https://accounts.google.com"
client_id = "google-client"
display_name = "Google"
auto_provision = true
allowed_email_domains = ["example.com"]

[[auth.oidc.providers]]
id = "pocket-id"
issuer = "https://id.example.com/"
internal_url = "http://pocket-id:1411"
client_id = "pocket-client"
display_name = "Pocket ID"
auto_provision = false
"#;
        let multi_cfg = Config::from_toml_and_secrets(multi_toml, minimal_secrets())?;
        assert_eq!(multi_cfg.auth.oidc_providers().len(), 2);
        assert_eq!(multi_cfg.auth.default_oidc_provider().id_str(), "google");
        assert_eq!(
            multi_cfg
                .auth
                .oidc_provider("POCKET-ID")
                .map(OidcProviderConfig::issuer_trimmed),
            Some("https://id.example.com")
        );
        assert_eq!(
            multi_cfg
                .auth
                .oidc_provider_by_issuer("https://id.example.com/")
                .map(OidcProviderConfig::id_str),
            Some("pocket-id")
        );
        assert!(multi_cfg.auth.oidc_provider("unknown").is_none());

        // 4. Reject mixing top-level [auth.oidc] fields with [[auth.oidc.providers]].
        let mixed_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.oidc]
issuer = "https://id.example.com"

[[auth.oidc.providers]]
id = "google"
issuer = "https://accounts.google.com"
"#;
        let err = Config::from_toml_and_secrets(mixed_toml, minimal_secrets())
            .err()
            .context("expected mixed OIDC config to fail")?;
        assert!(
            err.to_string().contains("conflicting OIDC configuration"),
            "unexpected error: {err}"
        );

        // 5. Reject duplicate provider id (case-insensitive) and duplicate canonical issuer.
        let dup_id_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[[auth.oidc.providers]]
id = "google"
issuer = "https://accounts.google.com"

[[auth.oidc.providers]]
id = "GOOGLE"
issuer = "https://id.example.com"
"#;
        assert!(
            Config::from_toml_and_secrets(dup_id_toml, minimal_secrets())
                .err()
                .is_some_and(|e| e.to_string().contains("duplicate OIDC provider id"))
        );

        let dup_issuer_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[[auth.oidc.providers]]
id = "p1"
issuer = "https://id.example.com/"

[[auth.oidc.providers]]
id = "p2"
issuer = "https://id.example.com"
"#;
        assert!(
            Config::from_toml_and_secrets(dup_issuer_toml, minimal_secrets())
                .err()
                .is_some_and(|e| e.to_string().contains("duplicate OIDC provider issuer"))
        );

        // 6. Reject invalid provider fields & client_secret in TOML.
        for bad_toml in [
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.oidc]
issuer = "https://id.example.com"
auto_provision_circles = ["bad circle"]
"#,
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.oidc]
issuer = "https://id.example.com"
allowed_emails = ["not-an-email"]
"#,
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.oidc]
issuer = "https://id.example.com"
allowed_email_domains = ["@example.com"]
"#,
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.oidc]
issuer = "https://id.example.com"
client_secret_env = "bad-env-name=secret"
"#,
            r#"
[server]
public_base_url = "https://ctx.example.com"
[[auth.oidc.providers]]
id = "google"
issuer = "https://accounts.google.com"
client_secret = "never-in-toml"
"#,
        ] {
            assert!(
                Config::from_toml_and_secrets(bad_toml, minimal_secrets()).is_err(),
                "expected invalid config to fail:\n{bad_toml}"
            );
        }

        Ok(())
    }

    #[test]
    fn per_provider_client_secret_resolution_and_redaction() -> anyhow::Result<()> {
        let multi_toml = r#"
[server]
public_base_url = "https://ctx.example.com"

[[auth.oidc.providers]]
id = "google-work"
issuer = "https://accounts.google.com"
client_id = "google-client"

[[auth.oidc.providers]]
id = "custom"
issuer = "https://custom.example.com"
client_id = "custom-client"
client_secret_env = "MY_CUSTOM_OIDC_SECRET"

[[auth.oidc.providers]]
id = "pocketid"
issuer = "https://id.example.com"
client_id = "pocket-client"
"#;
        let cfg = Config::from_toml_and_secrets(multi_toml, minimal_secrets())?;
        let google = cfg.auth.oidc_provider("google-work").context("google")?;
        let custom = cfg.auth.oidc_provider("custom").context("custom")?;
        let pocket = cfg.auth.oidc_provider("pocketid").context("pocketid")?;

        let env_map: HashMap<&str, &str> = HashMap::from([
            ("LIFECONTEXT_OIDC_CLIENT_SECRET_GOOGLE_WORK", "google-sec"),
            ("MY_CUSTOM_OIDC_SECRET_FILE", "/secrets/custom"),
            ("LIFECONTEXT_OIDC_CLIENT_SECRET", "unscoped-sec"),
            ("LIFECONTEXT_RAUTHY_CLIENT_SECRET", "legacy-rauthy-sec"),
        ]);
        let files: HashMap<&str, &str> = HashMap::from([("/secrets/custom", "custom-file-sec\n")]);

        let lookup = |k: &str| env_map.get(k).map(|v| (*v).to_string());
        let read_f = |p: &str| {
            files
                .get(p)
                .map(|v| (*v).to_string())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not found"))
        };

        // Multi-provider mode: scoped env works, custom env_FILE works, unscoped fallback NEVER leaks to pocketid!
        let (g_sec, g_path) = resolve_provider_client_secret(google, false, lookup, read_f)?;
        assert_eq!(
            g_sec.as_ref().map(ExposeSecret::expose_secret),
            Some("google-sec")
        );
        assert!(g_path.is_none());

        let (c_sec, c_path) = resolve_provider_client_secret(custom, false, lookup, read_f)?;
        assert_eq!(
            c_sec.as_ref().map(ExposeSecret::expose_secret),
            Some("custom-file-sec")
        );
        assert_eq!(c_path, Some(PathBuf::from("/secrets/custom")));

        let (p_sec, p_path) = resolve_provider_client_secret(pocket, false, lookup, read_f)?;
        assert!(
            p_sec.is_none(),
            "unscoped secret must not leak in multi-provider mode"
        );
        assert!(p_path.is_none());

        // Single-provider mode: falls back to LIFECONTEXT_OIDC_CLIENT_SECRET, then LIFECONTEXT_RAUTHY_CLIENT_SECRET.
        let (p_single_sec, _) = resolve_provider_client_secret(pocket, true, lookup, read_f)?;
        assert_eq!(
            p_single_sec.as_ref().map(ExposeSecret::expose_secret),
            Some("unscoped-sec")
        );

        let legacy_only = |k: &str| {
            (k == "LIFECONTEXT_RAUTHY_CLIENT_SECRET").then(|| "legacy-rauthy-sec".to_string())
        };
        let (p_legacy_sec, _) = resolve_provider_client_secret(pocket, true, legacy_only, read_f)?;
        assert_eq!(
            p_legacy_sec.as_ref().map(ExposeSecret::expose_secret),
            Some("legacy-rauthy-sec")
        );

        // RuntimeSecrets::oidc_client_secret & Debug redaction.
        let mut secrets = minimal_secrets();
        secrets.oidc_client_secrets.insert(
            "google-work".to_string(),
            SecretString::from("super-secret-val".to_string()),
        );
        assert_eq!(
            secrets
                .oidc_client_secret("google-work")
                .map(ExposeSecret::expose_secret),
            Some("super-secret-val")
        );
        assert!(secrets.oidc_client_secret("pocketid").is_none());
        let dbg = format!("{secrets:?}");
        assert!(
            !dbg.contains("super-secret-val"),
            "secret leaked into Debug: {dbg}"
        );
        assert!(dbg.contains("google-work"));

        // Programmatic Config::from_toml_and_secrets with >1 providers clears unscoped legacy secret
        // so it can never leak across providers.
        let mut unscoped_secrets = minimal_secrets();
        unscoped_secrets.oidc_client_secret =
            Some(SecretString::from("should-be-cleared".to_string()));
        unscoped_secrets.oidc_client_secret_path = Some(PathBuf::from("/tmp/unscoped-secret"));
        let multi_cfg = Config::from_toml_and_secrets(multi_toml, unscoped_secrets)?;
        assert!(multi_cfg.secrets.oidc_client_secret.is_none());
        assert!(multi_cfg.secrets.oidc_client_secret_path.is_none());
        assert!(
            multi_cfg
                .secrets
                .oidc_client_secret("google-work")
                .is_none()
        );
        assert!(multi_cfg.secrets.oidc_client_secret("pocketid").is_none());
        Ok(())
    }

    #[test]
    fn config_path_resolution_precedence_and_legacy_fallback() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!("lc-cfg-path-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir)?;
        let primary = dir.join("config.toml");
        let legacy = dir.join("mcp.toml");
        let primary_str = primary.to_string_lossy().to_string();
        let legacy_str = legacy.to_string_lossy().to_string();

        // 1. LIFECONTEXT_CONFIG takes precedence over LIFECONTEXT_MCP_CONFIG with no deprecation warning.
        let (path, warn) = resolve_config_path_with(
            |k| match k {
                "LIFECONTEXT_CONFIG" => Some("  /custom/config.toml  ".to_string()),
                "LIFECONTEXT_MCP_CONFIG" => Some("/custom/legacy.toml".to_string()),
                _ => None,
            },
            |p| p.exists(),
            &primary_str,
            &legacy_str,
        );
        assert_eq!(path, "/custom/config.toml");
        assert!(warn.is_none());

        // 2. Empty/whitespace LIFECONTEXT_CONFIG falls back to LIFECONTEXT_MCP_CONFIG with deprecation warning.
        let (path, warn) = resolve_config_path_with(
            |k| match k {
                "LIFECONTEXT_CONFIG" => Some("   ".to_string()),
                "LIFECONTEXT_MCP_CONFIG" => Some("/custom/mcp.toml".to_string()),
                _ => None,
            },
            |p| p.exists(),
            &primary_str,
            &legacy_str,
        );
        assert_eq!(path, "/custom/mcp.toml");
        assert!(
            warn.as_deref()
                .is_some_and(|w| w.contains("LIFECONTEXT_MCP_CONFIG") && w.contains("deprecated"))
        );

        // 3. Neither env var set and neither default file exists -> primary default, no warning.
        let (path, warn) =
            resolve_config_path_with(|_| None, |p| p.exists(), &primary_str, &legacy_str);
        assert_eq!(path, primary_str);
        assert!(warn.is_none());

        // 4. Neither env var set; primary absent, legacy exists -> falls back to legacy with warning.
        fs::write(&legacy, "# legacy")?;
        let (path, warn) =
            resolve_config_path_with(|_| None, |p| p.exists(), &primary_str, &legacy_str);
        assert_eq!(path, legacy_str);
        assert!(
            warn.as_deref()
                .is_some_and(|w| w.contains(&legacy_str) && w.contains("deprecated"))
        );

        // 5. Neither env var set; both primary and legacy exist -> primary wins without warning.
        fs::write(&primary, "# primary")?;
        let (path, warn) =
            resolve_config_path_with(|_| None, |p| p.exists(), &primary_str, &legacy_str);
        assert_eq!(path, primary_str);
        assert!(warn.is_none());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
