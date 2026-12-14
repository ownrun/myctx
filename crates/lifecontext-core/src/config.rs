use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ed25519_dalek::pkcs8::DecodePrivateKey;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize};
use url::Url;
use zeroize::Zeroizing;

const FORBIDDEN_ROLES: &[&str] = &["postgres", "context", "lifecontext_mcp"];

/// Boot-validated PostgreSQL user role name (never `postgres`, `context`, `lifecontext_mcp`, or `space_*`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct DbRole(String);

impl DbRole {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 63 {
            bail!("invalid db_role {raw:?}: length must be 1..=63");
        }
        let mut chars = trimmed.chars();
        let Some(first) = chars.next() else {
            bail!("invalid db_role {raw:?}: empty");
        };
        if !first.is_ascii_lowercase() {
            bail!("invalid db_role {raw:?}: must start with lowercase ASCII letter");
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            bail!("invalid db_role {raw:?}: must match ^[a-z][a-z0-9_]*$");
        }
        if FORBIDDEN_ROLES.contains(&trimmed) || trimmed.starts_with("space_") {
            bail!("forbidden db_role {trimmed:?}: privileged or space role is not allowed");
        }
        Ok(Self(trimmed.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DbRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for DbRole {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for DbRole {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Secrets loaded strictly from environment variables or `*_FILE` paths (never from TOML).
#[derive(Clone)]
pub struct RuntimeSecrets {
    pub db_url: SecretString,
    pub oauth_signing_key_pem: SecretString,
    pub oauth_signing_key_path: Option<PathBuf>,
    pub sources_key: Option<SecretString>,
    pub sources_key_path: Option<PathBuf>,
}

impl fmt::Debug for RuntimeSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeSecrets")
            .field("db_url", &"[REDACTED]")
            .field("oauth_signing_key_pem", &"[REDACTED]")
            .field("oauth_signing_key_path", &self.oauth_signing_key_path)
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
        let raw_db_url = load_env_or_file("LIFECONTEXT_DB_URL", "LIFECONTEXT_DB_URL_FILE")
            .context("missing LIFECONTEXT_DB_URL or LIFECONTEXT_DB_URL_FILE")?;
        let normalized_db_url = normalize_database_url(&raw_db_url);

        let key_path = std::env::var("LIFECONTEXT_OAUTH_SIGNING_KEY_FILE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let key_pem = load_env_or_file(
            "LIFECONTEXT_OAUTH_SIGNING_KEY",
            "LIFECONTEXT_OAUTH_SIGNING_KEY_FILE",
        )
        .context("missing LIFECONTEXT_OAUTH_SIGNING_KEY_FILE or LIFECONTEXT_OAUTH_SIGNING_KEY")?;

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
            oauth_signing_key_path: key_path,
            sources_key,
            sources_key_path,
        })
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
    pub secrets: RuntimeSecrets,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    server: ServerConfig,
    auth: AuthConfig,
    #[serde(default)]
    files: FilesConfig,
    #[serde(default)]
    sources: SourcesConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: SocketAddr,
    pub public_base_url: String,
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
/// `auth.allowed_origins` is omitted from `mcp.toml`.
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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    pub rauthy_public_issuer: String,
    pub rauthy_internal_url: String,
    #[serde(default = "default_rauthy_client_id")]
    pub rauthy_client_id: String,
    #[serde(default = "default_access_token_ttl_secs")]
    pub access_token_ttl_secs: u64,
    #[serde(default = "default_refresh_token_ttl_secs")]
    pub refresh_token_ttl_secs: u64,
    #[serde(default = "default_true")]
    pub dcr_enabled: bool,
    #[serde(default)]
    pub dcr_allowed_redirect_uris: Vec<String>,
    #[serde(default = "default_allowed_origins")]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub extra_allowed_origins: Vec<String>,
    #[serde(default)]
    pub extra_dcr_hosts: Vec<String>,
    #[serde(default)]
    pub clients: Vec<OAuthClientConfig>,
}

impl AuthConfig {
    /// Canonical `rauthy_public_issuer` without trailing slash.
    pub fn rauthy_issuer_trimmed(&self) -> &str {
        self.rauthy_public_issuer.trim_end_matches('/')
    }

    /// Hostname from `rauthy_public_issuer` (e.g. `id.ts.example.com`) sent as `Host` header on loopback calls.
    pub fn rauthy_public_host(&self) -> Result<String> {
        let parsed = Url::parse(&self.rauthy_public_issuer).with_context(|| {
            format!(
                "invalid auth.rauthy_public_issuer: {}",
                self.rauthy_public_issuer
            )
        })?;
        let host = parsed
            .host_str()
            .context("auth.rauthy_public_issuer missing host")?;
        Ok(match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        })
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
    pub fn load_from_env() -> Result<Self> {
        let config_path = std::env::var("LIFECONTEXT_MCP_CONFIG")
            .unwrap_or_else(|_| "/etc/lifecontext/mcp.toml".to_string());
        let toml_str = fs::read_to_string(&config_path)
            .with_context(|| format!("failed to read config file {config_path}"))?;
        let secrets = RuntimeSecrets::load_from_env()?;
        Self::from_toml_and_secrets(&toml_str, secrets)
    }

    pub fn from_toml_and_secrets(toml_str: &str, secrets: RuntimeSecrets) -> Result<Self> {
        let raw: RawConfig = toml::from_str(toml_str).context("failed to parse mcp.toml")?;
        let mut cfg = Self {
            server: raw.server,
            auth: raw.auth,
            files: raw.files,
            sources: raw.sources,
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

        // Validate Rauthy URLs
        let _ = self.auth.rauthy_public_host()?;
        self.auth.rauthy_public_issuer = self
            .auth
            .rauthy_public_issuer
            .trim_end_matches('/')
            .to_string();
        let internal_url = Url::parse(&self.auth.rauthy_internal_url).with_context(|| {
            format!(
                "invalid auth.rauthy_internal_url: {}",
                self.auth.rauthy_internal_url
            )
        })?;
        if !matches!(internal_url.scheme(), "http" | "https") || internal_url.host_str().is_none() {
            bail!(
                "auth.rauthy_internal_url must be http(s) with a host: {}",
                self.auth.rauthy_internal_url
            );
        }
        self.auth.rauthy_internal_url = self
            .auth
            .rauthy_internal_url
            .trim_end_matches('/')
            .to_string();
        if self.auth.rauthy_client_id.trim().is_empty() {
            bail!("auth.rauthy_client_id must not be empty");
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

/// Strip `sslrootcert=system` (used by `libpq`) so the exact same DSN works in `sqlx` + `rustls-webpki`.
pub fn normalize_database_url(raw: &str) -> String {
    let Some((base, query)) = raw.split_once('?') else {
        return raw.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|kv| *kv != "sslrootcert=system" && !kv.is_empty())
        .collect();
    if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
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

/// Parse a 32-byte key from either 64 ASCII hex chars or standard/URL-safe base64.
pub fn parse_32_byte_key(raw: &str) -> Result<Zeroizing<[u8; 32]>> {
    use base64::Engine as _;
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

fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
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
fn default_rauthy_client_id() -> String {
    "lifecontext-mcp".to_string()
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
        assert_eq!(cfg.auth.rauthy_client_id, "lifecontext-mcp");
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

        let minimal_toml = fs::read_to_string(deploy_dir.join("config/mcp.minimal.toml.example"))?;
        let minimal = Config::from_toml_and_secrets(&minimal_toml, minimal_secrets())?;
        assert_eq!(minimal.server.public_base_url, "https://ctx.example.com");
        assert!(minimal.auth.dcr_enabled);

        let full_toml = fs::read_to_string(deploy_dir.join("config/mcp.full.toml.example"))?;
        let full = Config::from_toml_and_secrets(&full_toml, minimal_secrets())?;
        assert_eq!(full.server.public_base_url, "https://ctx.example.com");
        assert_eq!(full.auth.clients.len(), 2);
        assert!(
            full.auth
                .allowed_origins
                .contains(&"https://new-ai.example".to_string())
        );

        let rauthy_json = fs::read_to_string(deploy_dir.join("idp/rauthy-client.json.example"))?;
        let parsed: serde_json::Value = serde_json::from_str(&rauthy_json)?;
        assert_eq!(
            parsed["redirect_uris"][0],
            "https://ctx.example.com/oauth/callback"
        );
        Ok(())
    }
}
