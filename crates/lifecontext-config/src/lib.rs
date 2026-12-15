use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use lifecontext_types::blob::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, lcb2_ciphertext_len,
};
use lifecontext_types::validated::{
    AgeRecipient, AuthScope, BlobId, EffectiveScopes, GenerationCommitment, OidcIssuer,
    OidcProviderId, S3Bucket, S3Prefix, S3Region, StoreId, StoreName, is_loopback_url,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer};
use url::Url;
use zeroize::Zeroizing;

pub use lifecontext_types::validated::{DbRole, Username};

/// Primary default configuration file path when `LIFECONTEXT_CONFIG` is unset.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/lifecontext/config.toml";

/// Resolve the active configuration file path (`LIFECONTEXT_CONFIG`, falling back to
/// `/etc/lifecontext/config.toml`).
pub fn resolve_config_path() -> String {
    resolve_config_path_with(|var| std::env::var(var).ok(), DEFAULT_CONFIG_PATH)
}

fn resolve_config_path_with<F>(lookup_var: F, default_path: &str) -> String
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(val) = lookup_var("LIFECONTEXT_CONFIG") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    default_path.to_string()
}

/// Default OIDC provider identifier used for single-provider `[auth.provider]` configs.
pub const DEFAULT_OIDC_PROVIDER_ID: &str = "default";

/// Default store name synthesized when legacy `[files].blob_dir` is used without `[files.stores]`.
pub const DEFAULT_LOCAL_STORE_NAME: &str = "local";

/// Immutable JSON marker file written inside every initialized `LocalEncrypted` store root (RFC 0008 Section 3.3).
pub const LOCAL_STORE_MARKER_FILE: &str = ".lifecontext-store";

/// Maximum number of `age` public recipients permitted on a single encrypted store (RFC 0006 Section 2.1).
pub const MAX_STORE_RECIPIENTS: usize = 16;

/// Maximum byte size of an `age` identities file or inline identities payload (`64 KiB`, RFC 0006 Section 2.1).
pub const MAX_IDENTITIES_BYTES: usize = 64 * 1024;

/// Default single-shot S3 upload cutoff (`8 MiB`, RFC 0006 Section 6.2).
pub const DEFAULT_UPLOAD_CUTOFF_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum configurable single-shot S3 upload cutoff (`16 MiB`, RFC 0006 Section 4.1).
pub const MAX_UPLOAD_CUTOFF_BYTES: u64 = 16 * 1024 * 1024;

/// Minimum `LCB2` chunks per non-final multipart part (`5 * 1_048_616 B >= 5 MiB` S3 floor).
pub const MIN_MULTIPART_CHUNKS_PER_PART: u32 = 5;

/// Structural maximum `LCB2` chunks per multipart part (`5119`, matching AWS 5 GiB part cap
/// and `mcp.blob_uploads.chunks_per_part` CHECK constraint).
pub const MAX_MULTIPART_CHUNKS_PER_PART: u32 = 5119;

/// Default `LCB2` chunks per non-final multipart part (`16` -> `16_777_856 B` ciphertext/part).
pub const DEFAULT_MULTIPART_CHUNKS_PER_PART: u32 = 16;

/// Default ceiling on proxied `LCB2` chunks per part (`64` -> `67_111_584 B`, safe under Cloudflare 100 MiB cap).
pub const DEFAULT_MAX_PROXIED_CHUNKS_PER_PART: u32 = 64;

/// Minimum configurable resumable multipart session lifetime (`1m`, backwards-compatible with Phase 1).
pub const MIN_MULTIPART_SESSION_TTL_SECS: u64 = 60;

/// Maximum configurable resumable multipart session lifetime (`7d`).
pub const MAX_MULTIPART_SESSION_TTL_SECS: u64 = 604_800;

/// Default durable resumable multipart session lifetime (`24h`).
pub const DEFAULT_MULTIPART_SESSION_TTL_SECS: u64 = 86_400;

/// Default maximum open resumable multipart upload sessions per user.
pub const DEFAULT_MAX_OPEN_UPLOADS_PER_USER: usize = 8;

/// Default R2-safe maximum S3 part size (`5 GiB - 5 MiB` = `5_363_466_240 B`, `K_provider_max = 5114`).
pub const DEFAULT_S3_PROVIDER_MAX_PART_BYTES: u64 = 5_363_466_240;

/// Default R2-safe maximum S3 object size (`5 TiB - 5 GiB` = `5_492_189_429_760 B`).
pub const DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES: u64 = 5_492_189_429_760;

/// Default per-request S3 HTTP timeout (`120s`).
pub const DEFAULT_S3_REQUEST_TIMEOUT_SECS: u64 = 120;

/// Default S3 TCP/TLS connect timeout (`10s`).
pub const DEFAULT_S3_CONNECT_TIMEOUT_SECS: u64 = 10;

/// S3 credentials loaded strictly from environment variables or `*_FILE` paths for a single store.
#[derive(Clone)]
pub struct S3Credentials {
    pub access_key_id: SecretString,
    pub access_key_id_path: Option<PathBuf>,
    pub secret_access_key: SecretString,
    pub secret_access_key_path: Option<PathBuf>,
    pub session_token: Option<SecretString>,
    pub session_token_path: Option<PathBuf>,
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &"[REDACTED]")
            .field("access_key_id_path", &self.access_key_id_path)
            .field("secret_access_key", &"[REDACTED]")
            .field("secret_access_key_path", &self.secret_access_key_path)
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("session_token_path", &self.session_token_path)
            .finish()
    }
}

/// Per-store secret bundle (S3 credentials and `age` private identities, never persisted in TOML).
#[derive(Clone, Default)]
pub struct StoreSecrets {
    pub s3: Option<S3Credentials>,
    pub identities: Option<SecretString>,
    pub identities_path: Option<PathBuf>,
}

impl fmt::Debug for StoreSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreSecrets")
            .field("s3", &self.s3)
            .field(
                "identities",
                &self.identities.as_ref().map(|_| "[REDACTED]"),
            )
            .field("identities_path", &self.identities_path)
            .finish()
    }
}

/// Runtime secrets loaded strictly from environment variables or `*_FILE` paths (never in TOML).
#[derive(Clone)]
pub struct RuntimeSecrets {
    pub db_url: SecretString,
    /// Per-provider confidential OIDC client secrets keyed by `OidcProviderId` string.
    pub oidc_client_secrets: HashMap<String, SecretString>,
    /// File paths for per-provider OIDC client secrets loaded from `*_FILE` (checked for `0600` mode).
    pub oidc_client_secret_paths: HashMap<String, PathBuf>,
    /// Optional RFC 7662 token introspection client secret.
    pub introspection_client_secret: Option<SecretString>,
    pub introspection_client_secret_path: Option<PathBuf>,
    /// Optional 32-byte AES-256-GCM key for `ingest.sources` credentials.
    pub sources_key: Option<SecretString>,
    pub sources_key_path: Option<PathBuf>,
    /// Per-store S3 credentials and `age` private identities keyed by `StoreName`.
    pub store_secrets: HashMap<StoreName, StoreSecrets>,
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
        let mut store_entries: Vec<(&str, &StoreSecrets)> = self
            .store_secrets
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        store_entries.sort_unstable_by_key(|(k, _)| *k);
        f.debug_struct("RuntimeSecrets")
            .field("db_url", &"[REDACTED]")
            .field("oidc_client_secrets", &redacted_map)
            .field("oidc_client_secret_paths", &self.oidc_client_secret_paths)
            .field(
                "introspection_client_secret",
                &self
                    .introspection_client_secret
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field(
                "introspection_client_secret_path",
                &self.introspection_client_secret_path,
            )
            .field(
                "sources_key",
                &self.sources_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sources_key_path", &self.sources_key_path)
            .field("store_secrets", &store_entries)
            .finish()
    }
}

impl RuntimeSecrets {
    /// Construct minimal empty `RuntimeSecrets` carrying only a normalized `db_url`.
    pub fn empty_for_db_url(db_url: impl Into<String>) -> Self {
        Self {
            db_url: SecretString::from(normalize_database_url(&db_url.into())),
            oidc_client_secrets: HashMap::new(),
            oidc_client_secret_paths: HashMap::new(),
            introspection_client_secret: None,
            introspection_client_secret_path: None,
            sources_key: None,
            sources_key_path: None,
            store_secrets: HashMap::new(),
        }
    }

    /// Load secrets from environment variables / `*_FILE` paths according to `auth`.
    pub fn load_from_env_for_auth(auth: &AuthConfig) -> Result<Self> {
        Self::load_from_env_for_auth_and_stores(auth, &[], &[])
    }

    /// Load secrets from environment variables / `*_FILE` paths according to `auth`, S3 stores, and encrypted stores.
    pub fn load_from_env_for_auth_and_stores(
        auth: &AuthConfig,
        s3_stores: &[StoreName],
        encrypted_stores: &[StoreName],
    ) -> Result<Self> {
        Self::load_for_auth_and_stores_with(
            auth,
            s3_stores,
            encrypted_stores,
            |k| std::env::var(k).ok(),
            |p| fs::read_to_string(p),
        )
    }

    fn load_for_auth_and_stores_with<F, R>(
        auth: &AuthConfig,
        s3_stores: &[StoreName],
        encrypted_stores: &[StoreName],
        lookup_var: F,
        read_file: R,
    ) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let (raw_db_url, _) = load_optional_var_or_file_with(
            "LIFECONTEXT_DB_URL",
            "LIFECONTEXT_DB_URL_FILE",
            &lookup_var,
            &read_file,
        )?;
        let raw_db_url =
            raw_db_url.context("missing LIFECONTEXT_DB_URL or LIFECONTEXT_DB_URL_FILE")?;
        let normalized_db_url = normalize_database_url(raw_db_url.expose_secret());

        let mut oidc_client_secrets = HashMap::new();
        let mut oidc_client_secret_paths = HashMap::new();
        for provider in &auth.providers {
            if provider.client_auth == ClientAuthMethod::None {
                continue;
            }
            let Some(ref env_name) = provider.client_secret_env else {
                bail!(
                    "provider {:?} requires client_secret_env when client_auth != \"none\"",
                    provider.id
                );
            };
            let file_env_name = format!("{env_name}_FILE");
            let (secret, path) =
                load_optional_var_or_file_with(env_name, &file_env_name, &lookup_var, &read_file)?;
            let Some(secret) = secret else {
                bail!(
                    "provider {:?} uses client_auth = {:?} but neither {env_name} nor {file_env_name} is set",
                    provider.id,
                    provider.client_auth
                );
            };
            oidc_client_secrets.insert(provider.id.to_string(), secret);
            if let Some(p) = path {
                oidc_client_secret_paths.insert(provider.id.to_string(), p);
            }
        }

        let (introspection_client_secret, introspection_client_secret_path) = if auth
            .external_as
            .introspect
        {
            let Some(ref env_name) = auth.external_as.introspection_client_secret_env else {
                bail!(
                    "auth.external_as.introspection_client_secret_env is required when introspect = true"
                );
            };
            let file_env_name = format!("{env_name}_FILE");
            let (secret, path) =
                load_optional_var_or_file_with(env_name, &file_env_name, &lookup_var, &read_file)?;
            let Some(secret) = secret else {
                bail!(
                    "auth.external_as.introspect = true requires {env_name} or {file_env_name} to be set"
                );
            };
            (Some(secret), path)
        } else {
            (None, None)
        };

        let (sources_key, sources_key_path) = load_optional_var_or_file_with(
            "LIFECONTEXT_SOURCES_KEY",
            "LIFECONTEXT_SOURCES_KEY_FILE",
            &lookup_var,
            &read_file,
        )?;

        let store_secrets =
            resolve_all_store_secrets(s3_stores, encrypted_stores, &lookup_var, &read_file)?;

        Ok(Self {
            db_url: SecretString::from(normalized_db_url),
            oidc_client_secrets,
            oidc_client_secret_paths,
            introspection_client_secret,
            introspection_client_secret_path,
            sources_key,
            sources_key_path,
            store_secrets,
        })
    }

    pub fn s3_credentials(&self, store: &StoreName) -> Option<&S3Credentials> {
        self.store_secrets.get(store).and_then(|s| s.s3.as_ref())
    }

    /// Look up the `age` private identities payload for an encrypted store (`S3Encrypted` or `LocalEncrypted`).
    pub fn store_identities(&self, store: &StoreName) -> Option<&SecretString> {
        self.store_secrets
            .get(store)
            .and_then(|s| s.identities.as_ref())
    }

    pub fn store_identities_path(&self, store: &StoreName) -> Option<&PathBuf> {
        self.store_secrets
            .get(store)
            .and_then(|s| s.identities_path.as_ref())
    }

    pub fn drop_store_identities(&mut self) {
        for entry in self.store_secrets.values_mut() {
            entry.identities = None;
        }
    }

    pub fn oidc_client_secret(&self, provider_id: &str) -> Option<&SecretString> {
        self.oidc_client_secrets.get(provider_id)
    }

    pub fn oidc_client_secret_path(&self, provider_id: &str) -> Option<&PathBuf> {
        self.oidc_client_secret_paths.get(provider_id)
    }

    pub fn introspection_client_secret(&self) -> Option<&SecretString> {
        self.introspection_client_secret.as_ref()
    }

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
    server: RawServerConfig,
    auth: RawAuthConfig,
    #[serde(default)]
    files: RawFilesConfig,
    #[serde(default)]
    sources: SourcesConfig,
}

#[derive(Debug, Clone, Deserialize)]
struct RawFilesOnlyConfig {
    #[serde(default)]
    files: RawFilesConfig,
}

/// Built-in browser origins allowed for `/mcp` CORS and `rmcp` Origin validation when
/// `[server.origins].base = "bundled"` (the default).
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

/// Base browser origin list mode for `[server.origins]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginsBase {
    #[default]
    Bundled,
    None,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerOriginsConfig {
    #[serde(default)]
    pub base: OriginsBase,
    #[serde(default)]
    pub additional: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServerConfig {
    #[serde(default = "default_bind_addr")]
    bind_addr: SocketAddr,
    public_base_url: String,
    #[serde(default)]
    allow_secrets: bool,
    #[serde(default)]
    origins: ServerOriginsConfig,
    #[serde(default = "default_db_max_connections")]
    db_max_connections: u32,
    #[serde(default = "default_db_file_pool_connections")]
    db_file_pool_connections: u32,
    #[serde(default = "default_db_statement_timeout_ms")]
    db_statement_timeout_ms: u64,
    #[serde(default = "default_db_file_statement_timeout_ms")]
    db_file_statement_timeout_ms: u64,
    #[serde(default = "default_mcp_max_concurrent")]
    mcp_max_concurrent: usize,
    #[serde(default = "default_mcp_max_request_body_bytes")]
    mcp_max_request_body_bytes: usize,
    #[serde(default = "default_mcp_request_timeout_secs")]
    mcp_request_timeout_secs: u64,
    #[serde(default = "default_file_request_timeout_secs")]
    file_request_timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub public_base_url: String,
    /// Opt-in flag enabling `vault.secrets` (`get_secret` / `set_secret`); defaults to `false`.
    pub allow_secrets: bool,
    pub origins: ServerOriginsConfig,
    /// Normalized canonical browser origins (`base` + `additional`, deduplicated without `:443`).
    pub allowed_origins: Vec<String>,
    pub db_max_connections: u32,
    pub db_file_pool_connections: u32,
    pub db_statement_timeout_ms: u64,
    pub db_file_statement_timeout_ms: u64,
    pub mcp_max_concurrent: usize,
    pub mcp_max_request_body_bytes: usize,
    pub mcp_request_timeout_secs: u64,
    pub file_request_timeout_secs: u64,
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
}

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
    /// that carry no explicit canonical `lifecontext` scopes (for stock OIDC IdPs without custom scopes).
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
struct RawAuthConfig {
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

/// Legacy plaintext content-addressed local filesystem blob store (`type = "local"` without `[encryption]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalCasConfig {
    pub blob_dir: PathBuf,
}

/// Application-encrypted local filesystem blob store (`type = "local"` with `[encryption]`, RFC 0008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalEncryptedConfig {
    pub blob_dir: PathBuf,
    pub encryption: StoreEncryptionConfig,
}

/// Optional S3 server-side encryption header policy (`sse = "none"` or `"aes256"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum S3SseMode {
    #[default]
    None,
    Aes256,
}

/// Application encryption mode for an encrypted store (`"encrypted"` only; `"none"` remains reserved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EncryptionMode {
    Encrypted,
}

/// Recipient cryptography policy for an encrypted store (hybrid PQ required by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecipientPolicy {
    #[default]
    PqRequired,
    LegacyReadOnly,
}

/// Single pinned generation entry in `[files.stores.<name>.encryption].generations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationConfig {
    pub id: u32,
    pub commitment: GenerationCommitment,
}

/// Application-layer encryption settings for an encrypted blob store (`[files.stores.<name>.encryption]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreEncryptionConfig {
    pub mode: EncryptionMode,
    /// Immutable UUIDv7 cryptographic domain (`Some` in strict mode; optional in `keys init` bootstrap mode).
    pub store_id: Option<StoreId>,
    pub recipient_policy: RecipientPolicy,
    /// Pinned active write generation (`Some` in strict mode; optional in bootstrap mode).
    pub active_gen: Option<u32>,
    /// Durable monotonic lower bound for next allocated generation (`Some` in strict mode; optional in bootstrap mode).
    pub min_next_gen: Option<u32>,
    /// Explicit allowlist of accepted generations with trusted SHA-256 KEK commitments.
    pub generations: Vec<GenerationConfig>,
    /// Public `age` recipients (`1..=16` entries; never mixed classical + PQ).
    pub recipients: Vec<AgeRecipient>,
}

impl StoreEncryptionConfig {
    /// Return the configured `store_id` or fail if absent (strict mode guarantees `Some`).
    pub fn require_store_id(&self) -> Result<StoreId> {
        self.store_id
            .context("encrypted store encryption.store_id is not configured")
    }

    /// Return the configured `active_gen` or fail if absent (strict mode guarantees `Some`).
    pub fn require_active_gen(&self) -> Result<u32> {
        self.active_gen
            .context("encrypted store encryption.active_gen is not configured")
    }

    /// Return the configured `min_next_gen` or fail if absent (strict mode guarantees `Some`).
    pub fn require_min_next_gen(&self) -> Result<u32> {
        self.min_next_gen
            .context("encrypted store encryption.min_next_gen is not configured")
    }

    /// Look up a pinned generation entry by `id`.
    pub fn generation(&self, id: u32) -> Option<&GenerationConfig> {
        self.generations.iter().find(|g| g.id == id)
    }
}

/// Named S3-compatible remote blob store configuration (`[files.stores.<name>]` with `type = "s3"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3StoreConfig {
    /// Canonicalized endpoint URL (lowercase scheme/host, default port and trailing `/` stripped).
    pub endpoint: String,
    pub region: S3Region,
    pub bucket: S3Bucket,
    pub prefix: S3Prefix,
    pub path_style: bool,
    pub allow_insecure_http: bool,
    /// Optional per-store override for single-shot buffered `PutObject` cutoff (`1..=16 MiB`).
    pub upload_cutoff_bytes: Option<u64>,
    /// Optional per-store override for `LCB2` chunks per non-final multipart part (`>= 5`).
    pub chunks_per_part: Option<u32>,
    pub provider_max_part_bytes: u64,
    pub provider_max_object_bytes: u64,
    pub sse: S3SseMode,
    pub request_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub encryption: StoreEncryptionConfig,
}

impl S3StoreConfig {
    /// Canonicalized endpoint URL used for transport requests and namespace overlap checks.
    pub fn canonical_endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Maximum `LCB2` 1 MiB records fitting in a single S3 multipart part (including 160 B footer).
    pub fn provider_max_chunks_per_part(&self) -> u32 {
        let usable = self
            .provider_max_part_bytes
            .saturating_sub(LCB2_FOOTER_BYTES);
        let chunks = usable / LCB2_FULL_RECORD_BYTES;
        chunks.min(u32::MAX as u64) as u32
    }

    /// Effective single-shot upload cutoff in bytes (store override or global `files.upload_cutoff_bytes`).
    pub fn effective_upload_cutoff_bytes(&self, files: &FilesConfig) -> u64 {
        self.upload_cutoff_bytes
            .unwrap_or(files.upload_cutoff_bytes)
    }

    /// Effective `LCB2` chunks per non-final multipart part (store override or global `files.multipart_chunks_per_part`).
    pub fn effective_chunks_per_part(&self, files: &FilesConfig) -> u32 {
        self.chunks_per_part
            .unwrap_or(files.multipart_chunks_per_part)
    }

    /// S3 object key for a blob (`<prefix>/blobs/<hh>/<jj>/<uuidv7>`, sharded on random tail bytes `[14..16]`).
    pub fn blob_object_key(&self, blob_id: BlobId) -> String {
        let (hh, jj) = blob_id.shard_components();
        let rel = format!("blobs/{hh}/{jj}/{blob_id}");
        self.prefix.join_key(&rel)
    }

    /// S3 object key for generation KEK envelope `N` (`<prefix>/keys/gen-<N>.age`).
    pub fn gen_key_object_key(&self, gen_id: u32) -> String {
        self.prefix.join_key(&format!("keys/gen-{gen_id}.age"))
    }
}

/// Resolved named blob store backend (`LocalCas`, `LocalEncrypted`, or `S3Encrypted`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreConfig {
    LocalCas(LocalCasConfig),
    LocalEncrypted(Box<LocalEncryptedConfig>),
    S3Encrypted(Box<S3StoreConfig>),
}

impl StoreConfig {
    /// Return the store's encryption configuration if this store is encrypted (`LocalEncrypted` or `S3Encrypted`).
    pub fn encryption(&self) -> Option<&StoreEncryptionConfig> {
        match self {
            Self::LocalCas(_) => None,
            Self::LocalEncrypted(local) => Some(&local.encryption),
            Self::S3Encrypted(s3) => Some(&s3.encryption),
        }
    }

    /// Return the local filesystem root directory if this store is backed by local disk (`LocalCas` or `LocalEncrypted`).
    pub fn local_root(&self) -> Option<&Path> {
        match self {
            Self::LocalCas(local) => Some(local.blob_dir.as_path()),
            Self::LocalEncrypted(local) => Some(local.blob_dir.as_path()),
            Self::S3Encrypted(_) => None,
        }
    }

    /// Return `true` iff this store uses the legacy plaintext content-addressed `blob:sha256/*` format.
    pub fn uses_legacy_cas(&self) -> bool {
        matches!(self, Self::LocalCas(_))
    }

    /// Return `true` iff this store is application-encrypted (`LocalEncrypted` or `S3Encrypted`).
    pub fn is_encrypted(&self) -> bool {
        self.encryption().is_some()
    }

    /// Return `true` iff this store accepts new writes (`false` when `recipient_policy == LegacyReadOnly`).
    pub fn is_writable(&self) -> bool {
        !self
            .encryption()
            .is_some_and(|e| e.recipient_policy == RecipientPolicy::LegacyReadOnly)
    }

    /// Return `true` iff this store supports resumable multipart uploads (`S3Encrypted` and writable in Phases 0-2).
    pub fn supports_resumable_uploads(&self) -> bool {
        matches!(self, Self::S3Encrypted(_)) && self.is_writable()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGenerationConfig {
    id: u32,
    commitment: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStoreEncryptionConfig {
    mode: EncryptionMode,
    #[serde(default)]
    store_id: Option<String>,
    #[serde(default)]
    recipient_policy: RecipientPolicy,
    #[serde(default)]
    active_gen: Option<u32>,
    #[serde(default)]
    min_next_gen: Option<u32>,
    #[serde(default)]
    generations: Vec<RawGenerationConfig>,
    #[serde(default)]
    recipients: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawS3StoreConfig {
    endpoint: String,
    region: String,
    bucket: String,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default = "default_true")]
    path_style: bool,
    #[serde(default)]
    allow_insecure_http: bool,
    #[serde(default)]
    upload_cutoff_bytes: Option<u64>,
    #[serde(default)]
    chunks_per_part: Option<u32>,
    #[serde(default = "default_s3_provider_max_part_bytes")]
    provider_max_part_bytes: u64,
    #[serde(default = "default_s3_provider_max_object_bytes")]
    provider_max_object_bytes: u64,
    #[serde(default)]
    sse: S3SseMode,
    #[serde(default = "default_s3_request_timeout_secs")]
    request_timeout_secs: u64,
    #[serde(default = "default_s3_connect_timeout_secs")]
    connect_timeout_secs: u64,
    encryption: RawStoreEncryptionConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RawStoreConfig {
    Local {
        #[serde(default)]
        blob_dir: Option<PathBuf>,
        #[serde(default)]
        encryption: Option<RawStoreEncryptionConfig>,
    },
    S3(Box<RawS3StoreConfig>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFilesConfig {
    #[serde(default)]
    blob_dir: Option<PathBuf>,
    #[serde(default)]
    default_store: Option<String>,
    #[serde(default)]
    stores: Option<BTreeMap<String, RawStoreConfig>>,
    #[serde(default)]
    inline_threshold_bytes: u64,
    #[serde(default = "default_max_blob_bytes")]
    max_blob_bytes: u64,
    #[serde(default = "default_max_direct_upload_bytes")]
    max_direct_upload_bytes: usize,
    #[serde(default = "default_download_ttl_secs")]
    download_ttl_secs: u64,
    #[serde(default = "default_upload_ttl_secs")]
    upload_ttl_secs: u64,
    #[serde(default = "default_max_inline_image_bytes")]
    max_inline_image_bytes: usize,
    #[serde(default = "default_max_concurrent_transfers")]
    max_concurrent_transfers: usize,
    #[serde(default = "default_allow_inline_images")]
    allow_inline_images: bool,
    #[serde(default = "default_max_capabilities")]
    max_capabilities: usize,
    #[serde(default = "default_upload_cutoff_bytes")]
    upload_cutoff_bytes: u64,
    #[serde(default = "default_multipart_chunks_per_part")]
    multipart_chunks_per_part: u32,
    #[serde(default = "default_max_proxied_chunks_per_part")]
    max_proxied_chunks_per_part: u32,
    #[serde(default = "default_multipart_session_ttl_secs")]
    multipart_session_ttl_secs: u64,
    #[serde(default = "default_max_open_uploads_per_user")]
    max_open_uploads_per_user: usize,
    #[serde(default)]
    multipart_strict_mime_allowlist: bool,
}

impl Default for RawFilesConfig {
    fn default() -> Self {
        Self {
            blob_dir: None,
            default_store: None,
            stores: None,
            inline_threshold_bytes: 0,
            max_blob_bytes: default_max_blob_bytes(),
            max_direct_upload_bytes: default_max_direct_upload_bytes(),
            download_ttl_secs: default_download_ttl_secs(),
            upload_ttl_secs: default_upload_ttl_secs(),
            max_inline_image_bytes: default_max_inline_image_bytes(),
            max_concurrent_transfers: default_max_concurrent_transfers(),
            allow_inline_images: default_allow_inline_images(),
            max_capabilities: default_max_capabilities(),
            upload_cutoff_bytes: default_upload_cutoff_bytes(),
            multipart_chunks_per_part: default_multipart_chunks_per_part(),
            max_proxied_chunks_per_part: default_max_proxied_chunks_per_part(),
            multipart_session_ttl_secs: default_multipart_session_ttl_secs(),
            max_open_uploads_per_user: default_max_open_uploads_per_user(),
            multipart_strict_mime_allowlist: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FilesConfig {
    /// Local filesystem blob directory when a `type = "local"` store is configured (backwards-compatible field).
    pub blob_dir: PathBuf,
    /// Target store name for all new uploads (defaults to `"local"` when omitted).
    pub default_store: StoreName,
    /// All configured named stores (`1..=N`), ordered deterministically by `StoreName`.
    pub stores: BTreeMap<StoreName, StoreConfig>,
    pub inline_threshold_bytes: u64,
    pub max_blob_bytes: u64,
    pub max_direct_upload_bytes: usize,
    pub download_ttl_secs: u64,
    pub upload_ttl_secs: u64,
    pub max_inline_image_bytes: usize,
    pub max_concurrent_transfers: usize,
    pub allow_inline_images: bool,
    pub max_capabilities: usize,
    pub upload_cutoff_bytes: u64,
    pub multipart_chunks_per_part: u32,
    pub max_proxied_chunks_per_part: u32,
    pub multipart_session_ttl_secs: u64,
    pub max_open_uploads_per_user: usize,
    pub multipart_strict_mime_allowlist: bool,
}

impl FilesConfig {
    /// Return the single configured legacy plaintext `LocalCas` store, if any.
    pub fn legacy_cas_store(&self) -> Option<(&StoreName, &LocalCasConfig)> {
        self.stores.iter().find_map(|(name, cfg)| match cfg {
            StoreConfig::LocalCas(local) => Some((name, local)),
            StoreConfig::LocalEncrypted(_) | StoreConfig::S3Encrypted(_) => None,
        })
    }

    /// Iterate all local filesystem stores (`LocalCas` and `LocalEncrypted`) in deterministic order,
    /// yielding `(store_name, blob_dir, is_encrypted)`.
    pub fn local_stores(&self) -> impl Iterator<Item = (&StoreName, &Path, bool)> {
        self.stores.iter().filter_map(|(name, cfg)| match cfg {
            StoreConfig::LocalCas(local) => Some((name, local.blob_dir.as_path(), false)),
            StoreConfig::LocalEncrypted(local) => Some((name, local.blob_dir.as_path(), true)),
            StoreConfig::S3Encrypted(_) => None,
        })
    }

    /// Look up any configured store by `StoreName`.
    pub fn store(&self, name: &StoreName) -> Option<&StoreConfig> {
        self.stores.get(name)
    }

    /// Look up the encryption configuration for any encrypted store (`LocalEncrypted` or `S3Encrypted`).
    pub fn encrypted_store(&self, name: &StoreName) -> Option<&StoreEncryptionConfig> {
        self.stores.get(name).and_then(StoreConfig::encryption)
    }

    /// Return all configured encrypted store names (`LocalEncrypted` + `S3Encrypted`) in deterministic order.
    pub fn encrypted_store_names(&self) -> Vec<StoreName> {
        self.stores
            .iter()
            .filter(|(_, cfg)| cfg.is_encrypted())
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Look up a configured `LocalEncrypted` store by `StoreName`.
    pub fn local_encrypted_store(&self, name: &StoreName) -> Option<&LocalEncryptedConfig> {
        match self.stores.get(name) {
            Some(StoreConfig::LocalEncrypted(local)) => Some(local.as_ref()),
            _ => None,
        }
    }

    /// Return all configured `LocalEncrypted` store names in deterministic order.
    pub fn local_encrypted_store_names(&self) -> Vec<StoreName> {
        self.stores
            .iter()
            .filter(|(_, cfg)| matches!(cfg, StoreConfig::LocalEncrypted(_)))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Look up a configured `S3Encrypted` store by `StoreName`.
    pub fn s3_store(&self, name: &StoreName) -> Option<&S3StoreConfig> {
        match self.stores.get(name) {
            Some(StoreConfig::S3Encrypted(s3)) => Some(s3.as_ref()),
            _ => None,
        }
    }

    /// Return all configured `S3Encrypted` store names in deterministic order.
    /// Single-S3 `LIFECONTEXT_S3_*` credential fallback MUST depend solely on `s3_store_names().len() == 1`.
    pub fn s3_store_names(&self) -> Vec<StoreName> {
        self.stores
            .iter()
            .filter(|(_, cfg)| matches!(cfg, StoreConfig::S3Encrypted(_)))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Return the store configuration targeted by `default_store`.
    pub fn default_store_config(&self) -> Option<&StoreConfig> {
        self.stores.get(&self.default_store)
    }

    /// Validate that no configured stores share a `store_id` across `LocalEncrypted` + `S3Encrypted`,
    /// have overlapping S3 `(canonical_endpoint, bucket, prefix)` namespaces, or have equal/nested
    /// local `blob_dir` paths (Stage 1, RFC 0008 Section 3.4).
    pub fn validate_store_namespaces(&self) -> Result<()> {
        validate_store_namespaces(&self.stores)
    }

    /// Maximum plaintext byte length accepted in a single proxied multipart part request
    /// (`max_proxied_chunks_per_part * LCB2_CHUNK_BYTES`, default `64 MiB`).
    pub fn max_proxied_plaintext_part_bytes(&self) -> u64 {
        u64::from(self.max_proxied_chunks_per_part) * LCB2_CHUNK_BYTES
    }

    /// Maximum outbound S3 ciphertext byte length produced by a single proxied multipart part
    /// including the 160-byte authenticated EOF footer
    /// (`max_proxied_chunks_per_part * LCB2_FULL_RECORD_BYTES + LCB2_FOOTER_BYTES`).
    pub fn max_proxied_ciphertext_part_bytes(&self) -> u64 {
        u64::from(self.max_proxied_chunks_per_part) * LCB2_FULL_RECORD_BYTES + LCB2_FOOTER_BYTES
    }
}

impl Default for FilesConfig {
    fn default() -> Self {
        let Ok(local_name) = StoreName::try_new(DEFAULT_LOCAL_STORE_NAME) else {
            unreachable!("DEFAULT_LOCAL_STORE_NAME is always a valid StoreName");
        };
        let blob_dir = default_blob_dir();
        let mut stores = BTreeMap::new();
        stores.insert(
            local_name.clone(),
            StoreConfig::LocalCas(LocalCasConfig {
                blob_dir: blob_dir.clone(),
            }),
        );
        Self {
            blob_dir,
            default_store: local_name,
            stores,
            inline_threshold_bytes: 0,
            max_blob_bytes: default_max_blob_bytes(),
            max_direct_upload_bytes: default_max_direct_upload_bytes(),
            download_ttl_secs: default_download_ttl_secs(),
            upload_ttl_secs: default_upload_ttl_secs(),
            max_inline_image_bytes: default_max_inline_image_bytes(),
            max_concurrent_transfers: default_max_concurrent_transfers(),
            allow_inline_images: default_allow_inline_images(),
            max_capabilities: default_max_capabilities(),
            upload_cutoff_bytes: default_upload_cutoff_bytes(),
            multipart_chunks_per_part: default_multipart_chunks_per_part(),
            max_proxied_chunks_per_part: default_max_proxied_chunks_per_part(),
            multipart_session_ttl_secs: default_multipart_session_ttl_secs(),
            max_open_uploads_per_user: default_max_open_uploads_per_user(),
            multipart_strict_mime_allowlist: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilesValidationMode {
    /// Strict startup validation (`serve`, `doctor`, `keys rewrap`): requires `store_id`,
    /// `active_gen`, `min_next_gen`, non-empty `generations`, credentials, and identities.
    Strict,
    /// Bootstrap mode (`keys --store <name> init`): permits `store_id`, `active_gen`,
    /// `min_next_gen`, and `generations` to be omitted before generation 1 is initialized.
    Bootstrap,
}

/// Bootstrap bundle loaded for `lifecontext keys --store <name> init` on an S3 store without requiring DB/OAuth secrets.
#[derive(Debug, Clone)]
pub struct S3StoreBootstrapConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub store: S3StoreConfig,
    pub credentials: S3Credentials,
}

/// Strictly validated S3 store bundle loaded for S3-only CLI commands (`keys drain-uploads`, etc.)
/// without requiring DB or OAuth secrets.
#[derive(Debug, Clone)]
pub struct S3StoreCliConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub store: S3StoreConfig,
    pub credentials: S3Credentials,
    pub identities: Option<SecretString>,
    pub identities_path: Option<PathBuf>,
}

/// Backend-specific target for an encrypted-store CLI operation (`LocalEncrypted` or `S3Encrypted`).
#[derive(Debug, Clone)]
pub enum EncryptedStoreCliTarget {
    Local(Box<LocalEncryptedConfig>),
    S3 {
        store: Box<S3StoreConfig>,
        credentials: Box<S3Credentials>,
    },
}

impl EncryptedStoreCliTarget {
    /// Return the encryption configuration for this target store.
    pub fn encryption(&self) -> &StoreEncryptionConfig {
        match self {
            Self::Local(local) => &local.encryption,
            Self::S3 { store, .. } => &store.encryption,
        }
    }

    /// Extract the S3 store config and credentials, failing if the target is a local store.
    pub fn into_s3(self, store_name: &StoreName) -> Result<(S3StoreConfig, S3Credentials)> {
        match self {
            Self::S3 { store, credentials } => Ok((*store, *credentials)),
            Self::Local(_) => {
                bail!("store {store_name:?} is not configured as type = \"s3\" in [files.stores]")
            }
        }
    }
}

/// Bootstrap bundle for `lifecontext keys --store <name> init` / `inspect` on any encrypted store
/// (`LocalEncrypted` or `S3Encrypted`) without requiring DB, OAuth, or `age` identity secrets.
#[derive(Debug, Clone)]
pub struct EncryptedStoreBootstrapConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub target: EncryptedStoreCliTarget,
}

/// Strictly validated bundle for encrypted-store CLI commands (`keys rewrap`, `keys rotate-gen`,
/// `verify-blobs --store`, `recover-blob --store`) on either `LocalEncrypted` or `S3Encrypted`
/// without requiring DB or OAuth secrets.
#[derive(Debug, Clone)]
pub struct EncryptedStoreCliConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub target: EncryptedStoreCliTarget,
    pub identities: Option<SecretString>,
    pub identities_path: Option<PathBuf>,
}

/// Bootstrap bundle for `lifecontext local-qualify --store <name>` on any local store
/// (`LocalCas` or `LocalEncrypted`) without requiring DB, OAuth, S3, or `age` identity secrets.
#[derive(Debug, Clone)]
pub struct LocalStoreQualifyConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub blob_dir: PathBuf,
    pub is_encrypted: bool,
}

fn canonicalize_s3_endpoint(raw: &str, allow_insecure_http: bool, label: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{label}.endpoint must not be empty");
    }
    let parsed = Url::parse(trimmed)
        .with_context(|| format!("invalid {label}.endpoint URL: {trimmed:?}"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => {
            bail!(
                "{label}.endpoint uses insecure http:// ({trimmed}); set allow_insecure_http = true ONLY for private LAN/loopback deployments"
            );
        }
        other => {
            bail!(
                "{label}.endpoint must use https:// (or http:// with allow_insecure_http = true), got {other:?}"
            );
        }
    }
    let Some(host) = parsed.host_str() else {
        bail!("{label}.endpoint is missing host: {trimmed:?}");
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        bail!("{label}.endpoint must not contain userinfo, query, or fragment: {trimmed:?}");
    }
    let scheme = parsed.scheme();
    let path = parsed.path().trim_end_matches('/');
    let authority = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    if path.is_empty() {
        Ok(authority)
    } else {
        Ok(format!("{authority}{path}"))
    }
}

fn prefixes_overlap(a: &S3Prefix, b: &S3Prefix) -> bool {
    let a = a.as_str();
    let b = b.as_str();
    if a.is_empty() || b.is_empty() || a == b {
        return true;
    }
    (b.starts_with(a) && b.as_bytes().get(a.len()) == Some(&b'/'))
        || (a.starts_with(b) && a.as_bytes().get(b.len()) == Some(&b'/'))
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let mut has_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => {
                has_root = true;
                out.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                let last_is_normal =
                    matches!(out.components().next_back(), Some(Component::Normal(_)));
                if last_is_normal {
                    out.pop();
                } else if !has_root {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Resolve a local `blob_dir` for Stage 1 namespace overlap validation (RFC 0008 Section 3.4):
/// canonicalize directly if it exists; otherwise normalize lexical components (`.`, `..`, trailing
/// slashes), canonicalize the deepest existing ancestor, and re-append the remaining tail.
fn resolve_local_path_for_overlap(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return canonical;
    }
    let anchored = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let normalized = normalize_lexical_path(&anchored);
    let mut tail: Vec<OsString> = Vec::new();
    let mut cursor = normalized.as_path();
    loop {
        if let Ok(canonical_ancestor) = fs::canonicalize(cursor) {
            let mut resolved = canonical_ancestor;
            for seg in tail.into_iter().rev() {
                resolved.push(seg);
            }
            return resolved;
        }
        let Some(file_name) = cursor.file_name() else {
            return normalized;
        };
        tail.push(file_name.to_os_string());
        let Some(parent) = cursor.parent() else {
            return normalized;
        };
        cursor = parent;
    }
}

fn path_components_equal(a: Component<'_>, b: Component<'_>, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return a == b;
    }
    match (a, b) {
        (Component::Normal(sa), Component::Normal(sb)) => match (sa.to_str(), sb.to_str()) {
            (Some(ta), Some(tb)) => ta.to_lowercase() == tb.to_lowercase(),
            _ => sa == sb,
        },
        (Component::Prefix(pa), Component::Prefix(pb)) => {
            match (pa.as_os_str().to_str(), pb.as_os_str().to_str()) {
                (Some(ta), Some(tb)) => ta.to_lowercase() == tb.to_lowercase(),
                _ => pa == pb,
            }
        }
        _ => a == b,
    }
}

fn local_paths_overlap_with_case(a: &Path, b: &Path, case_insensitive: bool) -> bool {
    let a_comps: Vec<Component<'_>> = a.components().collect();
    let b_comps: Vec<Component<'_>> = b.components().collect();
    if a_comps.is_empty() || b_comps.is_empty() {
        return false;
    }
    let min_len = a_comps.len().min(b_comps.len());
    a_comps[..min_len]
        .iter()
        .zip(&b_comps[..min_len])
        .all(|(ca, cb)| path_components_equal(*ca, *cb, case_insensitive))
}

fn local_paths_overlap(a: &Path, b: &Path) -> bool {
    let case_insensitive = cfg!(any(target_os = "macos", target_os = "windows"));
    local_paths_overlap_with_case(a, b, case_insensitive)
}

fn validate_store_namespaces(stores: &BTreeMap<StoreName, StoreConfig>) -> Result<()> {
    // 1. Global store_id uniqueness across ALL encrypted stores (LocalEncrypted + S3Encrypted).
    let mut seen_store_ids: HashMap<StoreId, &StoreName> = HashMap::new();
    let mut s3_entries: Vec<(&StoreName, &S3StoreConfig, String)> = Vec::new();
    let mut local_entries: Vec<(&StoreName, &Path, PathBuf)> = Vec::new();

    for (name, cfg) in stores {
        if let Some(enc) = cfg.encryption()
            && let Some(store_id) = enc.store_id
            && let Some(prev) = seen_store_ids.insert(store_id, name)
        {
            bail!(
                "duplicate encryption.store_id ({store_id}) shared by stores {prev:?} and {name:?}"
            );
        }

        match cfg {
            StoreConfig::S3Encrypted(s3) => {
                let label = format!("files.stores.{name}");
                let canonical =
                    canonicalize_s3_endpoint(&s3.endpoint, s3.allow_insecure_http, &label)?;
                s3_entries.push((name, s3.as_ref(), canonical));
            }
            StoreConfig::LocalCas(local) => {
                let resolved = resolve_local_path_for_overlap(&local.blob_dir);
                local_entries.push((name, local.blob_dir.as_path(), resolved));
            }
            StoreConfig::LocalEncrypted(local) => {
                let resolved = resolve_local_path_for_overlap(&local.blob_dir);
                local_entries.push((name, local.blob_dir.as_path(), resolved));
            }
        }
    }

    // 2. S3 physical namespace overlap check on (canonical_endpoint, bucket, prefix).
    for (idx, (name_a, s3_a, endpoint_a)) in s3_entries.iter().enumerate() {
        for (name_b, s3_b, endpoint_b) in &s3_entries[idx + 1..] {
            if endpoint_a == endpoint_b
                && s3_a.bucket == s3_b.bucket
                && prefixes_overlap(&s3_a.prefix, &s3_b.prefix)
            {
                bail!(
                    "S3 stores {name_a:?} (prefix {:?}) and {name_b:?} (prefix {:?}) have overlapping physical namespaces on endpoint {} bucket {}",
                    s3_a.prefix.as_str(),
                    s3_b.prefix.as_str(),
                    endpoint_a,
                    s3_a.bucket
                );
            }
        }
    }

    // 3. Stage 1 local directory overlap check across all LocalCas and LocalEncrypted stores.
    for (idx, (name_a, raw_a, resolved_a)) in local_entries.iter().enumerate() {
        for (name_b, raw_b, resolved_b) in &local_entries[idx + 1..] {
            if local_paths_overlap(resolved_a, resolved_b) {
                bail!(
                    "local stores {name_a:?} ({}) and {name_b:?} ({}) have equal or nested blob_dir paths (resolved: {} and {})",
                    raw_a.display(),
                    raw_b.display(),
                    resolved_a.display(),
                    resolved_b.display(),
                );
            }
        }
    }

    Ok(())
}

fn validate_store_encryption(
    raw: RawStoreEncryptionConfig,
    label: &str,
    mode: FilesValidationMode,
) -> Result<StoreEncryptionConfig> {
    if raw.recipients.is_empty() {
        bail!(
            "{label}.encryption.recipients must configure 1..={MAX_STORE_RECIPIENTS} age public recipients"
        );
    }
    if raw.recipients.len() > MAX_STORE_RECIPIENTS {
        bail!(
            "{label}.encryption.recipients exceeds maximum of {MAX_STORE_RECIPIENTS} (got {})",
            raw.recipients.len()
        );
    }

    let mut recipients = Vec::with_capacity(raw.recipients.len());
    let mut seen_recipients = HashSet::with_capacity(raw.recipients.len());
    let mut has_pq = false;
    let mut has_classical = false;
    for raw_recipient in raw.recipients {
        let parsed = AgeRecipient::try_new(&raw_recipient)
            .with_context(|| format!("invalid {label}.encryption.recipients entry"))?;
        if !seen_recipients.insert(parsed.as_str().to_string()) {
            bail!("duplicate recipient in {label}.encryption.recipients");
        }
        if parsed.is_post_quantum() {
            has_pq = true;
        } else {
            has_classical = true;
        }
        recipients.push(parsed);
    }

    if has_pq && has_classical {
        bail!(
            "{label}.encryption.recipients must not mix post-quantum (age1pq1...) and classical (age1...) recipients"
        );
    }
    if raw.recipient_policy == RecipientPolicy::PqRequired && has_classical {
        bail!(
            "{label}.encryption.recipients contains a classical age1... recipient, which is forbidden under recipient_policy = \"pq-required\""
        );
    }

    let store_id =
        match raw.store_id {
            Some(raw_id) => {
                let trimmed = raw_id.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(StoreId::parse(trimmed).with_context(|| {
                        format!("invalid {label}.encryption.store_id: {trimmed:?}")
                    })?)
                }
            }
            None => None,
        };

    let mut generations = Vec::with_capacity(raw.generations.len());
    let mut seen_gen_ids = HashSet::with_capacity(raw.generations.len());
    let mut max_gen_id: Option<u32> = None;
    for g in raw.generations {
        if g.id == 0 {
            bail!("{label}.encryption.generations[].id must be >= 1");
        }
        if !seen_gen_ids.insert(g.id) {
            bail!(
                "duplicate generation id {} in {label}.encryption.generations",
                g.id
            );
        }
        let commitment = GenerationCommitment::try_new(&g.commitment).with_context(|| {
            format!(
                "invalid commitment for generation {} in {label}.encryption.generations",
                g.id
            )
        })?;
        max_gen_id = Some(max_gen_id.map_or(g.id, |m| m.max(g.id)));
        generations.push(GenerationConfig {
            id: g.id,
            commitment,
        });
    }

    if let Some(active_gen) = raw.active_gen {
        if active_gen == 0 {
            bail!("{label}.encryption.active_gen must be >= 1");
        }
        if !generations.is_empty() && !seen_gen_ids.contains(&active_gen) {
            bail!(
                "{label}.encryption.active_gen ({active_gen}) is not present in {label}.encryption.generations"
            );
        }
    }

    if let (Some(min_next), Some(max_id)) = (raw.min_next_gen, max_gen_id)
        && min_next <= max_id
    {
        bail!(
            "{label}.encryption.min_next_gen ({min_next}) must be strictly greater than max generation id ({max_id})"
        );
    }

    if mode == FilesValidationMode::Strict {
        if store_id.is_none() {
            bail!(
                "missing {label}.encryption.store_id (run `lifecontext keys --store <name> init` first)"
            );
        }
        if generations.is_empty() {
            bail!("{label}.encryption.generations must contain at least one pinned generation");
        }
        if raw.active_gen.is_none() {
            bail!("missing {label}.encryption.active_gen");
        }
        if raw.min_next_gen.is_none() {
            bail!("missing {label}.encryption.min_next_gen");
        }
    }

    Ok(StoreEncryptionConfig {
        mode: raw.mode,
        store_id,
        recipient_policy: raw.recipient_policy,
        active_gen: raw.active_gen,
        min_next_gen: raw.min_next_gen,
        generations,
        recipients,
    })
}

fn resolve_raw_files(raw: RawFilesConfig, mode: FilesValidationMode) -> Result<FilesConfig> {
    if raw.max_blob_bytes == 0 {
        bail!("files.max_blob_bytes must be > 0");
    }
    if raw.max_direct_upload_bytes == 0 {
        bail!("files.max_direct_upload_bytes must be > 0");
    }
    if (raw.max_direct_upload_bytes as u64) > raw.max_blob_bytes {
        bail!(
            "files.max_direct_upload_bytes ({}) must be <= files.max_blob_bytes ({})",
            raw.max_direct_upload_bytes,
            raw.max_blob_bytes
        );
    }
    if raw.max_concurrent_transfers == 0 {
        bail!("files.max_concurrent_transfers must be >= 1");
    }
    if raw.upload_cutoff_bytes == 0 || raw.upload_cutoff_bytes > MAX_UPLOAD_CUTOFF_BYTES {
        bail!(
            "files.upload_cutoff_bytes ({}) must be between 1 and {MAX_UPLOAD_CUTOFF_BYTES}",
            raw.upload_cutoff_bytes
        );
    }
    if !(MIN_MULTIPART_CHUNKS_PER_PART..=MAX_MULTIPART_CHUNKS_PER_PART)
        .contains(&raw.multipart_chunks_per_part)
    {
        bail!(
            "files.multipart_chunks_per_part ({}) must be between {MIN_MULTIPART_CHUNKS_PER_PART} and {MAX_MULTIPART_CHUNKS_PER_PART}",
            raw.multipart_chunks_per_part
        );
    }
    if !(MIN_MULTIPART_CHUNKS_PER_PART..=MAX_MULTIPART_CHUNKS_PER_PART)
        .contains(&raw.max_proxied_chunks_per_part)
    {
        bail!(
            "files.max_proxied_chunks_per_part ({}) must be between {MIN_MULTIPART_CHUNKS_PER_PART} and {MAX_MULTIPART_CHUNKS_PER_PART}",
            raw.max_proxied_chunks_per_part
        );
    }
    if raw.max_proxied_chunks_per_part < raw.multipart_chunks_per_part {
        bail!(
            "files.max_proxied_chunks_per_part ({}) must be >= files.multipart_chunks_per_part ({})",
            raw.max_proxied_chunks_per_part,
            raw.multipart_chunks_per_part
        );
    }
    if !(MIN_MULTIPART_SESSION_TTL_SECS..=MAX_MULTIPART_SESSION_TTL_SECS)
        .contains(&raw.multipart_session_ttl_secs)
    {
        bail!(
            "files.multipart_session_ttl_secs must be between {MIN_MULTIPART_SESSION_TTL_SECS} and {MAX_MULTIPART_SESSION_TTL_SECS}"
        );
    }
    if raw.max_open_uploads_per_user == 0 || raw.max_open_uploads_per_user > 100 {
        bail!("files.max_open_uploads_per_user must be between 1 and 100");
    }

    let mut stores: BTreeMap<StoreName, StoreConfig> = BTreeMap::new();
    let mut local_cas_blob_dir: Option<PathBuf> = None;

    match raw.stores {
        None => {
            let local_name = StoreName::try_new(DEFAULT_LOCAL_STORE_NAME)
                .context("internal error: invalid default local store name")?;
            let blob_dir = raw.blob_dir.unwrap_or_else(default_blob_dir);
            if blob_dir.as_os_str().is_empty() {
                bail!("files.blob_dir must not be empty");
            }
            local_cas_blob_dir = Some(blob_dir.clone());
            stores.insert(
                local_name,
                StoreConfig::LocalCas(LocalCasConfig { blob_dir }),
            );
        }
        Some(raw_stores) => {
            if raw.blob_dir.is_some() {
                bail!(
                    "conflicting files configuration: move [files].blob_dir into [files.stores.local] when [files.stores] is configured"
                );
            }
            if raw_stores.is_empty() {
                bail!("[files.stores] must configure at least one store");
            }
            let mut local_cas_count = 0usize;
            for (raw_name, raw_store) in raw_stores {
                let name = StoreName::try_new(&raw_name)
                    .with_context(|| format!("invalid store name in [files.stores.{raw_name}]"))?;
                if stores.contains_key(&name) {
                    bail!("duplicate store name after normalization: [files.stores.{name}]");
                }
                let label = format!("files.stores.{name}");
                match raw_store {
                    RawStoreConfig::Local {
                        blob_dir,
                        encryption: None,
                    } => {
                        local_cas_count += 1;
                        if local_cas_count > 1 {
                            bail!(
                                "at most one plaintext local store (type = \"local\" without [encryption]) may be configured in [files.stores]"
                            );
                        }
                        let blob_dir = blob_dir.unwrap_or_else(default_blob_dir);
                        if blob_dir.as_os_str().is_empty() {
                            bail!("{label}.blob_dir must not be empty");
                        }
                        local_cas_blob_dir = Some(blob_dir.clone());
                        stores.insert(name, StoreConfig::LocalCas(LocalCasConfig { blob_dir }));
                    }
                    RawStoreConfig::Local {
                        blob_dir,
                        encryption: Some(raw_encryption),
                    } => {
                        let Some(blob_dir) = blob_dir else {
                            bail!("{label}.blob_dir is required for encrypted local stores");
                        };
                        if blob_dir.as_os_str().is_empty() {
                            bail!("{label}.blob_dir must not be empty");
                        }
                        if !blob_dir.is_absolute() {
                            bail!(
                                "{label}.blob_dir ({}) must be an absolute path for encrypted local stores",
                                blob_dir.display()
                            );
                        }
                        let encryption = validate_store_encryption(raw_encryption, &label, mode)?;
                        if lcb2_ciphertext_len(raw.max_blob_bytes).is_none() {
                            bail!(
                                "files.max_blob_bytes ({}) exceeds LCB2 maximum representable plaintext size",
                                raw.max_blob_bytes
                            );
                        }
                        stores.insert(
                            name,
                            StoreConfig::LocalEncrypted(Box::new(LocalEncryptedConfig {
                                blob_dir,
                                encryption,
                            })),
                        );
                    }
                    RawStoreConfig::S3(raw_s3) => {
                        let RawS3StoreConfig {
                            endpoint,
                            region,
                            bucket,
                            prefix,
                            path_style,
                            allow_insecure_http,
                            upload_cutoff_bytes,
                            chunks_per_part,
                            provider_max_part_bytes,
                            provider_max_object_bytes,
                            sse,
                            request_timeout_secs,
                            connect_timeout_secs,
                            encryption,
                        } = *raw_s3;
                        let canonical_endpoint =
                            canonicalize_s3_endpoint(&endpoint, allow_insecure_http, &label)?;
                        let region = S3Region::try_new(&region)
                            .with_context(|| format!("invalid {label}.region: {region:?}"))?;
                        let bucket = S3Bucket::try_new(&bucket)
                            .with_context(|| format!("invalid {label}.bucket: {bucket:?}"))?;
                        let prefix = match prefix {
                            Some(p) => S3Prefix::try_new(&p)
                                .with_context(|| format!("invalid {label}.prefix: {p:?}"))?,
                            None => S3Prefix::default(),
                        };
                        if request_timeout_secs == 0 {
                            bail!("{label}.request_timeout_secs must be >= 1");
                        }
                        if connect_timeout_secs == 0 {
                            bail!("{label}.connect_timeout_secs must be >= 1");
                        }
                        if let Some(cutoff) = upload_cutoff_bytes
                            && (cutoff == 0 || cutoff > MAX_UPLOAD_CUTOFF_BYTES)
                        {
                            bail!(
                                "{label}.upload_cutoff_bytes ({cutoff}) must be between 1 and {MAX_UPLOAD_CUTOFF_BYTES}"
                            );
                        }

                        let encryption = validate_store_encryption(encryption, &label, mode)?;
                        let s3 = S3StoreConfig {
                            endpoint: canonical_endpoint,
                            region,
                            bucket,
                            prefix,
                            path_style,
                            allow_insecure_http,
                            upload_cutoff_bytes,
                            chunks_per_part,
                            provider_max_part_bytes,
                            provider_max_object_bytes,
                            sse,
                            request_timeout_secs,
                            connect_timeout_secs,
                            encryption,
                        };

                        let k_provider_max = s3.provider_max_chunks_per_part();
                        if k_provider_max < MIN_MULTIPART_CHUNKS_PER_PART {
                            bail!(
                                "{label}.provider_max_part_bytes ({provider_max_part_bytes}) is too small for minimum {MIN_MULTIPART_CHUNKS_PER_PART} LCB2 chunks per part"
                            );
                        }
                        if raw.max_proxied_chunks_per_part > k_provider_max {
                            bail!(
                                "files.max_proxied_chunks_per_part ({}) exceeds {label} provider ceiling ({k_provider_max})",
                                raw.max_proxied_chunks_per_part
                            );
                        }
                        if let Some(k) = chunks_per_part
                            && (k < MIN_MULTIPART_CHUNKS_PER_PART
                                || k > raw.max_proxied_chunks_per_part
                                || k > k_provider_max)
                        {
                            bail!(
                                "{label}.chunks_per_part ({k}) must be between {MIN_MULTIPART_CHUNKS_PER_PART} and {}",
                                raw.max_proxied_chunks_per_part.min(k_provider_max)
                            );
                        }

                        let Some(max_ct_len) = lcb2_ciphertext_len(raw.max_blob_bytes) else {
                            bail!(
                                "files.max_blob_bytes ({}) exceeds LCB2 maximum representable plaintext size",
                                raw.max_blob_bytes
                            );
                        };
                        if max_ct_len > s3.provider_max_object_bytes {
                            bail!(
                                "LCB2 ciphertext size for files.max_blob_bytes ({max_ct_len} B) exceeds {label}.provider_max_object_bytes ({} B)",
                                s3.provider_max_object_bytes
                            );
                        }

                        stores.insert(name, StoreConfig::S3Encrypted(Box::new(s3)));
                    }
                }
            }
        }
    }

    // Enforce global store_id uniqueness, non-overlapping S3 namespaces, and Stage 1 local path overlap.
    validate_store_namespaces(&stores)?;

    let default_store = match raw.default_store {
        Some(raw_default) => {
            let parsed = StoreName::try_new(&raw_default)
                .with_context(|| format!("invalid files.default_store: {raw_default:?}"))?;
            if !stores.contains_key(&parsed) {
                bail!("files.default_store {parsed:?} is not configured in [files.stores]");
            }
            parsed
        }
        None => {
            let local_name = StoreName::try_new(DEFAULT_LOCAL_STORE_NAME)
                .context("internal error: invalid default local store name")?;
            if stores.contains_key(&local_name) {
                local_name
            } else {
                bail!(
                    "files.default_store is required when [files.stores] does not configure a \"local\" store"
                );
            }
        }
    };

    if let Some(default_cfg) = stores.get(&default_store)
        && !default_cfg.is_writable()
    {
        bail!(
            "files.default_store {default_store:?} has recipient_policy = \"legacy-read-only\" and cannot act as an active write store"
        );
    }

    let compat_blob_dir = local_cas_blob_dir
        .or_else(|| {
            stores
                .get(&default_store)
                .and_then(StoreConfig::local_root)
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(default_blob_dir);

    Ok(FilesConfig {
        blob_dir: compat_blob_dir,
        default_store,
        stores,
        inline_threshold_bytes: raw.inline_threshold_bytes,
        max_blob_bytes: raw.max_blob_bytes,
        max_direct_upload_bytes: raw.max_direct_upload_bytes,
        download_ttl_secs: raw.download_ttl_secs,
        upload_ttl_secs: raw.upload_ttl_secs,
        max_inline_image_bytes: raw.max_inline_image_bytes,
        max_concurrent_transfers: raw.max_concurrent_transfers,
        allow_inline_images: raw.allow_inline_images,
        max_capabilities: raw.max_capabilities,
        upload_cutoff_bytes: raw.upload_cutoff_bytes,
        multipart_chunks_per_part: raw.multipart_chunks_per_part,
        max_proxied_chunks_per_part: raw.max_proxied_chunks_per_part,
        multipart_session_ttl_secs: raw.multipart_session_ttl_secs,
        max_open_uploads_per_user: raw.max_open_uploads_per_user,
        multipart_strict_mime_allowlist: raw.multipart_strict_mime_allowlist,
    })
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
            allowed_private_hosts: Vec::new(),
        }
    }
}

impl Config {
    fn read_config_toml() -> Result<(String, String)> {
        let config_path = resolve_config_path();
        let toml_str = fs::read_to_string(&config_path)
            .with_context(|| format!("failed to read config file {config_path}"))?;
        Ok((config_path, toml_str))
    }

    pub fn load_from_env() -> Result<Self> {
        let (config_path, toml_str) = Self::read_config_toml()?;
        let raw: RawConfig = toml::from_str(&toml_str)
            .with_context(|| format!("failed to parse config file {config_path}"))?;
        let server = resolve_raw_server(raw.server)?;
        let auth = resolve_raw_auth(raw.auth)?;
        let files = resolve_raw_files(raw.files, FilesValidationMode::Strict)?;
        let s3_stores = files.s3_store_names();
        let encrypted_stores = files.encrypted_store_names();
        let secrets = RuntimeSecrets::load_from_env_for_auth_and_stores(
            &auth,
            &s3_stores,
            &encrypted_stores,
        )?;
        Self::from_parts(
            server,
            auth,
            files,
            raw.sources,
            secrets,
            FilesValidationMode::Strict,
        )
    }

    pub fn from_toml_and_secrets(toml_str: &str, secrets: RuntimeSecrets) -> Result<Self> {
        let raw: RawConfig = toml::from_str(toml_str).context("failed to parse config.toml")?;
        Self::from_raw_and_secrets(raw, secrets, FilesValidationMode::Strict)
    }

    /// Parse and validate `config.toml` in bootstrap mode (permitting encrypted stores without `store_id` / `generations`).
    pub fn from_toml_and_secrets_bootstrap(
        toml_str: &str,
        secrets: RuntimeSecrets,
    ) -> Result<Self> {
        let raw: RawConfig = toml::from_str(toml_str).context("failed to parse config.toml")?;
        Self::from_raw_and_secrets(raw, secrets, FilesValidationMode::Bootstrap)
    }

    /// Load and strictly validate only the `[files]` section of `config.toml` without requiring
    /// DB URLs, OAuth signing keys, S3 credentials, or `age` private identities (e.g. `backup-manifest`).
    pub fn load_files_only() -> Result<FilesConfig> {
        let (_, toml_str) = Self::read_config_toml()?;
        Self::from_toml_files_only(&toml_str)
    }

    /// Pure/testable strict `[files]`-only loader (no DB, OAuth, S3, or identity secrets required).
    pub fn from_toml_files_only(toml_str: &str) -> Result<FilesConfig> {
        let raw: RawFilesOnlyConfig =
            toml::from_str(toml_str).context("failed to parse [files] in config.toml")?;
        resolve_raw_files(raw.files, FilesValidationMode::Strict)
    }

    /// Load a local store (`LocalCas` or `LocalEncrypted`) in bootstrap mode for `lifecontext local-qualify --store <name>`.
    /// Works pre-init and post-init without requiring DB URLs, OAuth signing keys, S3 credentials, or `age` identities.
    pub fn load_for_local_qualify(store_name: &StoreName) -> Result<LocalStoreQualifyConfig> {
        let (_, toml_str) = Self::read_config_toml()?;
        Self::from_toml_for_local_qualify(&toml_str, store_name)
    }

    /// Pure/testable loader for `local-qualify --store <name>`.
    pub fn from_toml_for_local_qualify(
        toml_str: &str,
        store_name: &StoreName,
    ) -> Result<LocalStoreQualifyConfig> {
        let raw: RawFilesOnlyConfig =
            toml::from_str(toml_str).context("failed to parse [files] in config.toml")?;
        let files = resolve_raw_files(raw.files, FilesValidationMode::Bootstrap)?;
        let (blob_dir, is_encrypted) = match files.store(store_name) {
            Some(StoreConfig::LocalCas(local)) => (local.blob_dir.clone(), false),
            Some(StoreConfig::LocalEncrypted(local)) => (local.blob_dir.clone(), true),
            Some(StoreConfig::S3Encrypted(_)) => {
                bail!(
                    "store {store_name:?} is configured as type = \"s3\"; use `lifecontext s3-qualify --store {store_name}` instead"
                );
            }
            None => {
                bail!("store {store_name:?} is not configured in [files.stores]");
            }
        };
        Ok(LocalStoreQualifyConfig {
            store_name: store_name.clone(),
            files,
            blob_dir,
            is_encrypted,
        })
    }

    fn load_encrypted_bootstrap(
        store_name: &StoreName,
        require_pq_writable: bool,
    ) -> Result<EncryptedStoreBootstrapConfig> {
        let (_, toml_str) = Self::read_config_toml()?;
        let bundle = Self::from_toml_for_encrypted_bootstrap_with_env(
            &toml_str,
            store_name,
            require_pq_writable,
            |k| std::env::var(k).ok(),
            |p| fs::read_to_string(p),
        )?;
        if let EncryptedStoreCliTarget::S3 {
            ref credentials, ..
        } = bundle.target
        {
            verify_s3_credentials_file_modes(store_name, credentials)?;
        }
        Ok(bundle)
    }

    /// Load an encrypted store (`LocalEncrypted` or `S3Encrypted`) in bootstrap mode for
    /// `lifecontext keys --store <name> init`. Does NOT require DB, OAuth, or `age` identities.
    pub fn load_encrypted_store_for_keys_init(
        store_name: &StoreName,
    ) -> Result<EncryptedStoreBootstrapConfig> {
        Self::load_encrypted_bootstrap(store_name, true)
    }

    /// Pure/testable bootstrap loader for `keys --store <name> init` on either `LocalEncrypted` or `S3Encrypted`.
    pub fn from_toml_for_encrypted_keys_init_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: F,
        read_file: R,
    ) -> Result<EncryptedStoreBootstrapConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        Self::from_toml_for_encrypted_bootstrap_with_env(
            toml_str, store_name, true, lookup_var, read_file,
        )
    }

    /// Load an encrypted store (`LocalEncrypted` or `S3Encrypted`, including `legacy-read-only`) in
    /// bootstrap mode for `lifecontext keys --store <name> inspect`. Does NOT require DB, OAuth, or `age` identities.
    pub fn load_encrypted_store_for_inspect(
        store_name: &StoreName,
    ) -> Result<EncryptedStoreBootstrapConfig> {
        Self::load_encrypted_bootstrap(store_name, false)
    }

    /// Pure/testable bootstrap loader for `keys --store <name> inspect` on either `LocalEncrypted` or `S3Encrypted`.
    pub fn from_toml_for_encrypted_inspect_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: F,
        read_file: R,
    ) -> Result<EncryptedStoreBootstrapConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        Self::from_toml_for_encrypted_bootstrap_with_env(
            toml_str, store_name, false, lookup_var, read_file,
        )
    }

    fn from_toml_for_encrypted_bootstrap_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        require_pq_writable: bool,
        lookup_var: F,
        read_file: R,
    ) -> Result<EncryptedStoreBootstrapConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let raw: RawFilesOnlyConfig =
            toml::from_str(toml_str).context("failed to parse [files] in config.toml")?;
        let files = resolve_raw_files(raw.files, FilesValidationMode::Bootstrap)?;
        let store_cfg = files
            .store(store_name)
            .cloned()
            .with_context(|| format!("store {store_name:?} is not configured in [files.stores]"))?;
        if require_pq_writable
            && store_cfg
                .encryption()
                .is_some_and(|e| e.recipient_policy != RecipientPolicy::PqRequired)
        {
            bail!(
                "store {store_name:?} has recipient_policy = \"legacy-read-only\" and cannot be initialized with `keys init`"
            );
        }
        let target = match store_cfg {
            StoreConfig::LocalEncrypted(local) => EncryptedStoreCliTarget::Local(local),
            StoreConfig::S3Encrypted(s3) => {
                let s3_stores = files.s3_store_names();
                let encrypted_stores = files.encrypted_store_names();
                let all_secrets = resolve_all_store_secrets_filtered(
                    &s3_stores,
                    &encrypted_stores,
                    Some(store_name),
                    false,
                    lookup_var,
                    read_file,
                )?;
                let credentials = all_secrets
                    .get(store_name)
                    .and_then(|s| s.s3.clone())
                    .with_context(|| missing_s3_creds_message(store_name, s3_stores.len() == 1))?;
                EncryptedStoreCliTarget::S3 {
                    store: s3,
                    credentials: Box::new(credentials),
                }
            }
            StoreConfig::LocalCas(_) => {
                bail!(
                    "store {store_name:?} is a plaintext local store without [encryption]; add [files.stores.{store_name}.encryption] or choose an encrypted store"
                );
            }
        };
        Ok(EncryptedStoreBootstrapConfig {
            store_name: store_name.clone(),
            files,
            target,
        })
    }

    /// Load a strictly validated encrypted store (`LocalEncrypted` or `S3Encrypted`) plus optional
    /// env identities (when `load_identities == true`) for CLI commands (`keys rewrap`,
    /// `keys rotate-gen`, `verify-blobs --store`, `recover-blob --store`) without requiring DB or
    /// OAuth secrets.
    pub fn load_encrypted_store_for_cli(
        store_name: &StoreName,
        load_identities: bool,
    ) -> Result<EncryptedStoreCliConfig> {
        let (_, toml_str) = Self::read_config_toml()?;
        let bundle = Self::from_toml_for_encrypted_cli_with_env(
            &toml_str,
            store_name,
            load_identities,
            |k| std::env::var(k).ok(),
            |p| fs::read_to_string(p),
        )?;
        if let EncryptedStoreCliTarget::S3 {
            ref credentials, ..
        } = bundle.target
        {
            verify_s3_credentials_file_modes(store_name, credentials)?;
        }
        if let Some(ref path) = bundle.identities_path {
            let label = format!("age identities file for store {store_name:?}");
            check_owner_only_file_mode(path, &label)?;
        }
        Ok(bundle)
    }

    /// Pure/testable strict CLI loader for either `LocalEncrypted` or `S3Encrypted` stores.
    pub fn from_toml_for_encrypted_cli_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        load_identities: bool,
        lookup_var: F,
        read_file: R,
    ) -> Result<EncryptedStoreCliConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let raw: RawFilesOnlyConfig =
            toml::from_str(toml_str).context("failed to parse [files] in config.toml")?;
        let files = resolve_raw_files(raw.files, FilesValidationMode::Strict)?;
        let store_cfg = files
            .store(store_name)
            .cloned()
            .with_context(|| format!("store {store_name:?} is not configured in [files.stores]"))?;
        let s3_stores = files.s3_store_names();
        let encrypted_stores = files.encrypted_store_names();
        let all_secrets = resolve_all_store_secrets_filtered(
            &s3_stores,
            &encrypted_stores,
            Some(store_name),
            load_identities,
            lookup_var,
            read_file,
        )?;
        let entry = all_secrets.get(store_name);
        let identities = entry.and_then(|s| s.identities.clone());
        let identities_path = entry.and_then(|s| s.identities_path.clone());
        let target = match store_cfg {
            StoreConfig::LocalEncrypted(local) => EncryptedStoreCliTarget::Local(local),
            StoreConfig::S3Encrypted(s3) => {
                let credentials = entry
                    .and_then(|s| s.s3.clone())
                    .with_context(|| missing_s3_creds_message(store_name, s3_stores.len() == 1))?;
                EncryptedStoreCliTarget::S3 {
                    store: s3,
                    credentials: Box::new(credentials),
                }
            }
            StoreConfig::LocalCas(_) => {
                bail!(
                    "store {store_name:?} is a plaintext local store without [encryption]; choose an encrypted store"
                );
            }
        };
        Ok(EncryptedStoreCliConfig {
            store_name: store_name.clone(),
            files,
            target,
            identities,
            identities_path,
        })
    }

    /// Pure/testable bootstrap loader for `keys --store <name> init` (S3 stores).
    pub fn from_toml_for_keys_init_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: F,
        read_file: R,
    ) -> Result<S3StoreBootstrapConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let bundle = Self::from_toml_for_encrypted_keys_init_with_env(
            toml_str, store_name, lookup_var, read_file,
        )?;
        let (store, credentials) = bundle.target.into_s3(store_name)?;
        Ok(S3StoreBootstrapConfig {
            store_name: bundle.store_name,
            files: bundle.files,
            store,
            credentials,
        })
    }

    /// Load a single S3 store configuration + credentials for `lifecontext s3-qualify --store <name>`.
    /// Works pre-init (bootstrap mode), post-init, and on `legacy-read-only` stores without
    /// requiring DB URLs, OAuth signing keys, or `age` private identities.
    pub fn load_for_s3_qualify(store_name: &StoreName) -> Result<S3StoreBootstrapConfig> {
        let bundle = Self::load_encrypted_bootstrap(store_name, false)?;
        let (store, credentials) = bundle.target.into_s3(store_name)?;
        Ok(S3StoreBootstrapConfig {
            store_name: bundle.store_name,
            files: bundle.files,
            store,
            credentials,
        })
    }

    /// Pure/testable loader for `s3-qualify --store <name>` (accepts pre-init, active, and
    /// `legacy-read-only` S3 stores; never reads `age` identity files).
    pub fn from_toml_for_s3_qualify_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: F,
        read_file: R,
    ) -> Result<S3StoreBootstrapConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let bundle = Self::from_toml_for_encrypted_inspect_with_env(
            toml_str, store_name, lookup_var, read_file,
        )?;
        let (store, credentials) = bundle.target.into_s3(store_name)?;
        Ok(S3StoreBootstrapConfig {
            store_name: bundle.store_name,
            files: bundle.files,
            store,
            credentials,
        })
    }

    /// Load a strictly validated S3 store configuration + credentials WITHOUT reading any `age`
    /// private identity files (for identity-free S3 maintenance commands like `keys drain-uploads`).
    pub fn load_s3_store_for_cli_no_identities(store_name: &StoreName) -> Result<S3StoreCliConfig> {
        let bundle = Self::load_encrypted_store_for_cli(store_name, false)?;
        let (store, credentials) = bundle.target.into_s3(store_name)?;
        Ok(S3StoreCliConfig {
            store_name: bundle.store_name,
            files: bundle.files,
            store,
            credentials,
            identities: bundle.identities,
            identities_path: bundle.identities_path,
        })
    }

    /// Load configuration + store secrets for offline blob administration CLIs (`gc-blobs`,
    /// `migrate-blobs`, `verify-blobs --all-stores`) without requiring OAuth signing keys or
    /// `LIFECONTEXT_DB_URL`.
    ///
    /// - When `require_identities == false` (`gc-blobs`), `age` private identities are NOT
    ///   required (preserving least-privilege identity-free orphan sweeping).
    /// - When `target_store` is `Some(name)`, credential/identity checks apply only to that store
    ///   (while full `[files.stores]` namespace validation still runs across all configured stores).
    pub fn load_for_blobs_cli(
        db_url: &str,
        require_identities: bool,
        target_store: Option<&StoreName>,
    ) -> Result<Self> {
        let (_, toml_str) = Self::read_config_toml()?;
        let cfg = Self::from_toml_for_blobs_cli_with_env(
            &toml_str,
            db_url,
            require_identities,
            target_store,
            |k| std::env::var(k).ok(),
            |p| fs::read_to_string(p),
        )?;
        for name in cfg.files.s3_store_names() {
            if let Some(filter) = target_store
                && &name != filter
            {
                continue;
            }
            if let Some(creds) = cfg.secrets.s3_credentials(&name) {
                verify_s3_credentials_file_modes(&name, creds)?;
            }
        }
        if require_identities {
            for name in cfg.files.encrypted_store_names() {
                if let Some(filter) = target_store
                    && &name != filter
                {
                    continue;
                }
                if let Some(path) = cfg.secrets.store_identities_path(&name) {
                    let label = format!("age identities file for store {name:?}");
                    check_owner_only_file_mode(path, &label)?;
                }
            }
        }
        Ok(cfg)
    }

    /// Pure/testable loader for offline blob administration CLIs (no OAuth signing key required).
    pub fn from_toml_for_blobs_cli_with_env<F, R>(
        toml_str: &str,
        db_url: &str,
        require_identities: bool,
        target_store: Option<&StoreName>,
        lookup_var: F,
        read_file: R,
    ) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let raw: RawConfig = toml::from_str(toml_str).context("failed to parse config.toml")?;
        let server = resolve_raw_server(raw.server)?;
        let auth = resolve_raw_auth(raw.auth)?;
        let files = resolve_raw_files(raw.files, FilesValidationMode::Strict)?;
        let s3_stores = files.s3_store_names();
        let encrypted_stores = files.encrypted_store_names();
        let store_secrets = resolve_all_store_secrets_filtered(
            &s3_stores,
            &encrypted_stores,
            target_store,
            require_identities,
            lookup_var,
            read_file,
        )?;
        let mut secrets = RuntimeSecrets::empty_for_db_url(db_url);
        secrets.store_secrets = store_secrets;
        let mut cfg = Self {
            server,
            auth,
            files,
            sources: raw.sources,
            secrets,
        };
        cfg.validate_and_normalize_with_store_policy(
            FilesValidationMode::Strict,
            require_identities,
            target_store,
        )?;
        Ok(cfg)
    }

    /// Pure/testable strict S3 CLI loader (no DB or OAuth secrets required).
    pub fn from_toml_for_cli_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: F,
        read_file: R,
    ) -> Result<S3StoreCliConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let bundle = Self::from_toml_for_encrypted_cli_with_env(
            toml_str, store_name, true, lookup_var, read_file,
        )?;
        let (store, credentials) = bundle.target.into_s3(store_name)?;
        Ok(S3StoreCliConfig {
            store_name: bundle.store_name,
            files: bundle.files,
            store,
            credentials,
            identities: bundle.identities,
            identities_path: bundle.identities_path,
        })
    }

    fn from_raw_and_secrets(
        raw: RawConfig,
        secrets: RuntimeSecrets,
        files_mode: FilesValidationMode,
    ) -> Result<Self> {
        let server = resolve_raw_server(raw.server)?;
        let auth = resolve_raw_auth(raw.auth)?;
        let files = resolve_raw_files(raw.files, files_mode)?;
        Self::from_parts(server, auth, files, raw.sources, secrets, files_mode)
    }

    fn from_parts(
        server: ServerConfig,
        auth: AuthConfig,
        files: FilesConfig,
        sources: SourcesConfig,
        secrets: RuntimeSecrets,
        files_mode: FilesValidationMode,
    ) -> Result<Self> {
        let mut cfg = Self {
            server,
            auth,
            files,
            sources,
            secrets,
        };
        cfg.validate_and_normalize(files_mode)?;
        Ok(cfg)
    }

    fn validate_and_normalize(&mut self, files_mode: FilesValidationMode) -> Result<()> {
        self.validate_and_normalize_with_store_policy(
            files_mode,
            files_mode == FilesValidationMode::Strict,
            None,
        )
    }

    fn validate_and_normalize_with_store_policy(
        &mut self,
        files_mode: FilesValidationMode,
        require_identities: bool,
        target_store: Option<&StoreName>,
    ) -> Result<()> {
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

        if self.files.max_direct_upload_bytes > self.server.mcp_max_request_body_bytes {
            bail!(
                "files.max_direct_upload_bytes ({}) must be <= server.mcp_max_request_body_bytes ({})",
                self.files.max_direct_upload_bytes,
                self.server.mcp_max_request_body_bytes
            );
        }

        // Enforce runtime S3 credentials (S3Encrypted only) & age identities (ALL encrypted stores) in strict mode.
        let s3_names = self.files.s3_store_names();
        let single_s3 = s3_names.len() == 1;
        for name in &s3_names {
            if let Some(filter) = target_store
                && name != filter
            {
                continue;
            }
            if self.secrets.s3_credentials(name).is_none() {
                bail!("{}", missing_s3_creds_message(name, single_s3));
            }
        }
        if files_mode == FilesValidationMode::Strict && require_identities {
            for name in self.files.encrypted_store_names() {
                if let Some(filter) = target_store
                    && &name != filter
                {
                    continue;
                }
                let Some(identities) = self.secrets.store_identities(&name) else {
                    let upper = name.env_suffix();
                    bail!(
                        "missing age private identities for encrypted store {name:?}: set LIFECONTEXT_STORE_{upper}_IDENTITIES_FILE (or LIFECONTEXT_BLOBS_IDENTITIES_FILE)"
                    );
                };
                if identities.expose_secret().len() > MAX_IDENTITIES_BYTES {
                    bail!(
                        "age identities for store {name:?} exceed maximum size of {MAX_IDENTITIES_BYTES} bytes"
                    );
                }
            }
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
        self.sources.allowed_private_hosts = self
            .sources
            .allowed_private_hosts
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();

        Ok(())
    }

    pub fn verify_runtime_prereqs(&self) -> Result<()> {
        for provider in &self.auth.providers {
            if provider.client_auth != ClientAuthMethod::None {
                let secret = self
                    .secrets
                    .oidc_client_secret(provider.id_str())
                    .filter(|s| !s.expose_secret().trim().is_empty());
                if secret.is_none() {
                    bail!(
                        "provider {:?} uses client_auth = {:?} but its client secret is missing or empty",
                        provider.id,
                        provider.client_auth
                    );
                }
            }
        }

        if self.auth.external_as.introspect {
            let secret = self
                .secrets
                .introspection_client_secret()
                .filter(|s| !s.expose_secret().trim().is_empty());
            if secret.is_none() {
                bail!(
                    "auth.external_as.introspect = true requires a non-empty introspection client secret"
                );
            }
        }

        #[cfg(unix)]
        for (provider_id, secret_path) in &self.secrets.oidc_client_secret_paths {
            let label = format!("OIDC client secret file for provider {provider_id:?}");
            check_private_key_file_mode(secret_path, &label)?;
        }

        #[cfg(unix)]
        if let Some(ref introspect_path) = self.secrets.introspection_client_secret_path {
            check_private_key_file_mode(introspect_path, "introspection client secret file")?;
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

        for (store_name, store_sec) in &self.secrets.store_secrets {
            if let Some(ref creds) = store_sec.s3 {
                verify_s3_credentials_file_modes(store_name, creds)?;
            }
            if let Some(ref id_path) = store_sec.identities_path {
                let label = format!("age identities file for store {store_name:?}");
                check_owner_only_file_mode(id_path, &label)?;
            }
        }

        // Pass 1 (pre-mutation): fail-closed format & downgrade checks across ALL local stores
        // BEFORE any create_dir_all, chmod, or probe write (RFC 0008 Section 3.3).
        for (store_name, cfg) in &self.files.stores {
            match cfg {
                StoreConfig::LocalCas(local) => {
                    check_local_cas_pre_mutation(store_name, &local.blob_dir)?;
                }
                StoreConfig::LocalEncrypted(local) => {
                    check_local_encrypted_pre_mutation(store_name, &local.blob_dir)?;
                }
                StoreConfig::S3Encrypted(_) => {}
            }
        }

        // Pass 2: initialize private directories ONLY for the legacy plaintext LocalCas store
        // (LocalEncrypted stores are never auto-created or mutated by serve).
        if let Some((_, local)) = self.files.legacy_cas_store() {
            ensure_private_dir(&local.blob_dir)?;
            ensure_private_dir(&local.blob_dir.join("sha256"))?;
            ensure_private_dir(&local.blob_dir.join(".tmp"))?;
        }

        Ok(())
    }
}

/// Returns `Ok(true)` if `path` exists (including as a dangling symlink), `Ok(false)` on `NotFound`,
/// and `Err` on other I/O errors so store format checks always fail closed.
fn path_exists_lstat(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed to inspect {} (lstat) during store format check",
                path.display()
            )
        }),
    }
}

/// Pre-mutation downgrade guard for `LocalCas` stores (RFC 0008 Section 3.3).
///
/// Uses `symlink_metadata` (`lstat`) BEFORE any `create_dir_all`, `chmod`, or `.tmp` sweep,
/// failing closed if `.lifecontext-store`, `keys`, or `blobs` exists (including dangling symlinks).
pub fn check_local_cas_no_encrypted_artifacts(root: &Path) -> Result<()> {
    for forbidden in [LOCAL_STORE_MARKER_FILE, "keys", "blobs"] {
        let sentinel = root.join(forbidden);
        if path_exists_lstat(&sentinel)? {
            bail!(
                "refusing to open plaintext local CAS store at {}: found encrypted-store entry {forbidden:?}; restore [encryption] config or use a separate directory",
                root.display()
            );
        }
    }
    Ok(())
}

/// Pre-mutation guard for `LocalEncrypted` openers and `keys init` (RFC 0008 Section 3.3).
///
/// Uses `symlink_metadata` (`lstat`) BEFORE any mutation, failing closed if `sha256` exists
/// (including as a dangling symlink).
pub fn check_local_encrypted_no_cas_artifacts(root: &Path) -> Result<()> {
    if path_exists_lstat(&root.join("sha256"))? {
        bail!(
            "refusing to open or initialize encrypted local store at {}: found plaintext CAS entry \"sha256\"; encrypted local stores must use a dedicated directory",
            root.display()
        );
    }
    Ok(())
}

fn check_local_cas_pre_mutation(store_name: &StoreName, blob_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(blob_dir) {
        Ok(_) => check_local_cas_no_encrypted_artifacts(blob_dir),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed to inspect local store {store_name:?} directory {} before initialization",
                blob_dir.display()
            )
        }),
    }
}

fn check_local_encrypted_pre_mutation(store_name: &StoreName, blob_dir: &Path) -> Result<()> {
    let root_meta = match fs::symlink_metadata(blob_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            bail!(
                "encrypted local store {store_name:?} directory {} does not exist (run `lifecontext keys --store {store_name} init` first or check volume mount)",
                blob_dir.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to inspect encrypted local store {store_name:?} directory {}",
                    blob_dir.display()
                )
            });
        }
    };
    if root_meta.file_type().is_symlink() {
        bail!(
            "encrypted local store {store_name:?} directory {} must not be a symlink",
            blob_dir.display()
        );
    }
    if !root_meta.is_dir() {
        bail!(
            "encrypted local store {store_name:?} path {} is not a directory",
            blob_dir.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = root_meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "encrypted local store {store_name:?} directory {} has overly permissive mode {:04o}; expected 0700",
                blob_dir.display(),
                mode
            );
        }
    }

    check_local_encrypted_no_cas_artifacts(blob_dir)?;

    let marker_path = blob_dir.join(LOCAL_STORE_MARKER_FILE);
    let marker_meta = match fs::symlink_metadata(&marker_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            bail!(
                "encrypted local store {store_name:?} at {} is missing {LOCAL_STORE_MARKER_FILE} marker (run `lifecontext keys --store {store_name} init` first or check volume mount)",
                blob_dir.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to inspect {LOCAL_STORE_MARKER_FILE} marker for store {store_name:?} at {}",
                    marker_path.display()
                )
            });
        }
    };
    if marker_meta.file_type().is_symlink() || !marker_meta.is_file() {
        bail!(
            "encrypted local store {store_name:?} marker {} must be a regular file (not a symlink or directory)",
            marker_path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = marker_meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "encrypted local store {store_name:?} marker {} has overly permissive mode {:04o}; expected 0600 or stricter",
                marker_path.display(),
                mode
            );
        }
    }

    Ok(())
}

/// Verify that a secret or key file has owner-only permissions (`mode & 0o077 == 0`) on Unix.
pub fn check_owner_only_file_mode(path: &Path, label: &str) -> Result<()> {
    #[cfg(unix)]
    {
        check_private_key_file_mode(path, label)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, label);
        Ok(())
    }
}

/// Verify that all file-backed S3 credential paths have owner-only permissions (`mode & 0o077 == 0`).
pub fn verify_s3_credentials_file_modes(
    store_name: &StoreName,
    creds: &S3Credentials,
) -> Result<()> {
    if let Some(ref p) = creds.access_key_id_path {
        let label = format!("S3 access_key_id file for store {store_name:?}");
        check_owner_only_file_mode(p, &label)?;
    }
    if let Some(ref p) = creds.secret_access_key_path {
        let label = format!("S3 secret_access_key file for store {store_name:?}");
        check_owner_only_file_mode(p, &label)?;
    }
    if let Some(ref p) = creds.session_token_path {
        let label = format!("S3 session_token file for store {store_name:?}");
        check_owner_only_file_mode(p, &label)?;
    }
    Ok(())
}

fn resolve_raw_server(raw: RawServerConfig) -> Result<ServerConfig> {
    let public_url = Url::parse(&raw.public_base_url)
        .with_context(|| format!("invalid server.public_base_url: {}", raw.public_base_url))?;
    if !matches!(public_url.scheme(), "https" | "http") || public_url.host_str().is_none() {
        bail!(
            "server.public_base_url must be http(s) with a host: {}",
            raw.public_base_url
        );
    }
    if public_url.scheme() == "http" && !is_loopback_url(&public_url) {
        bail!(
            "server.public_base_url must use https:// for non-loopback hosts: {}",
            raw.public_base_url
        );
    }
    let public_base_url = raw.public_base_url.trim_end_matches('/').to_string();

    let mut allowed_origins = Vec::new();
    let mut seen_origins = HashSet::new();
    if raw.origins.base == OriginsBase::Bundled {
        for origin in DEFAULT_ALLOWED_ORIGINS {
            let canonical = canonicalize_origin(origin)?;
            if seen_origins.insert(canonical.clone()) {
                allowed_origins.push(canonical);
            }
        }
    }
    for origin in &raw.origins.additional {
        let canonical = canonicalize_origin(origin)?;
        if seen_origins.insert(canonical.clone()) {
            allowed_origins.push(canonical);
        }
    }

    Ok(ServerConfig {
        bind_addr: raw.bind_addr,
        public_base_url,
        allow_secrets: raw.allow_secrets,
        origins: raw.origins,
        allowed_origins,
        db_max_connections: raw.db_max_connections,
        db_file_pool_connections: raw.db_file_pool_connections,
        db_statement_timeout_ms: raw.db_statement_timeout_ms,
        db_file_statement_timeout_ms: raw.db_file_statement_timeout_ms,
        mcp_max_concurrent: raw.mcp_max_concurrent,
        mcp_max_request_body_bytes: raw.mcp_max_request_body_bytes,
        mcp_request_timeout_secs: raw.mcp_request_timeout_secs,
        file_request_timeout_secs: raw.file_request_timeout_secs,
    })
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
        bail!(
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
        Some(raw_env) if !raw_env.trim().is_empty() => Some(validate_env_var_name(
            &raw_env,
            &format!("{label}.client_secret_env"),
        )?),
        _ => None,
    };

    match raw.client_auth {
        ClientAuthMethod::None => {
            if client_secret_env.is_some() {
                bail!("{label}.client_secret_env is forbidden when client_auth = \"none\"");
            }
        }
        ClientAuthMethod::ClientSecretBasic | ClientAuthMethod::ClientSecretPost => {
            if client_secret_env.is_none() {
                bail!("{label}.client_secret_env is required when client_auth != \"none\"");
            }
        }
    }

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
                bail!("invalid {label}.groups_claim: {raw_claim:?}");
            }
            trimmed.to_string()
        }
        None => default_oidc_groups_claim(),
    };

    let mut allowed_groups = Vec::with_capacity(raw.allowed_groups.len());
    let mut seen_groups = HashSet::new();
    for raw_group in &raw.allowed_groups {
        let trimmed = raw_group.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            bail!("invalid {label}.allowed_groups entry: {raw_group:?}");
        }
        if seen_groups.insert(trimmed.to_string()) {
            allowed_groups.push(trimmed.to_string());
        }
    }

    match raw.registration {
        ProviderRegistrationMode::Group => {
            if allowed_groups.is_empty() {
                bail!("{label}.allowed_groups must be non-empty when registration = \"group\"");
            }
        }
        ProviderRegistrationMode::Anyone => {
            if is_public_consumer_issuer(&issuer) {
                bail!(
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
        for blocked in ["/common", "/consumers", "/organizations"] {
            if path_lower == blocked || path_lower.starts_with(&format!("{blocked}/")) {
                return true;
            }
        }
    }
    false
}

fn validate_external_as_scope_list(raw_scopes: &[String], label: &str) -> Result<Vec<String>> {
    let mut normalized = Vec::with_capacity(raw_scopes.len());
    let mut seen = HashSet::new();
    for scope in raw_scopes {
        let trimmed = scope.trim();
        if trimmed == AuthScope::ConsoleFull.as_str() {
            bail!("{label} must never include internal-only scope \"console:full\"");
        }
        if AuthScope::parse_external(trimmed).is_none()
            && !AuthScope::is_oidc_protocol_scope(trimmed)
        {
            bail!(
                "invalid {label} entry {scope:?}: must be a canonical external scope (context:read, context:write, sharing:write, vault:read, vault:write, sources:read, sources:write) or OIDC protocol scope (openid, profile, email, groups, offline_access)"
            );
        }
        if seen.insert(trimmed.to_string()) {
            normalized.push(trimmed.to_string());
        }
    }
    if normalized.is_empty() {
        bail!("{label} must contain at least one scope");
    }
    Ok(normalized)
}

fn validate_external_as_default_scopes(raw_scopes: &[String]) -> Result<EffectiveScopes> {
    if raw_scopes.is_empty() {
        return Ok(EffectiveScopes::default());
    }
    let mut parsed = Vec::with_capacity(raw_scopes.len());
    for scope in raw_scopes {
        let trimmed = scope.trim();
        if trimmed == AuthScope::ConsoleFull.as_str() {
            bail!(
                "auth.external_as.default_scopes must never include internal-only scope \"console:full\""
            );
        }
        let Some(canonical) = AuthScope::parse_external(trimmed) else {
            bail!(
                "invalid auth.external_as.default_scopes entry {scope:?}: must be a canonical external capability scope (context:read, context:write, sharing:write, vault:read, vault:write, sources:read, sources:write)"
            );
        };
        parsed.push(canonical);
    }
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
                bail!(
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

    for req in &required_scopes {
        if !scopes_supported.iter().any(|s| s == req) {
            bail!(
                "auth.external_as.required_scopes entry {req:?} must also be listed in auth.external_as.scopes_supported"
            );
        }
    }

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
                bail!("auth.external_as.introspection_url must be http(s) with a host: {trimmed}");
            }
            if parsed.scheme() == "http" && !is_loopback_url(&parsed) {
                bail!(
                    "auth.external_as.introspection_url must use https:// for non-loopback hosts: {trimmed}"
                );
            }
            if !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                bail!(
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
            bail!("auth.external_as.introspection_client_id is required when introspect = true");
        }
        if introspection_client_secret_env.is_none() {
            bail!(
                "auth.external_as.introspection_client_secret_env is required when introspect = true"
            );
        }
    } else if introspection_url.is_some()
        || introspection_client_id.is_some()
        || introspection_client_secret_env.is_some()
    {
        bail!("auth.external_as.introspection_* fields require auth.external_as.introspect = true");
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
        bail!("auth.sessions.absolute_ttl_secs must be > 0");
    }
    if sessions.idle_ttl_secs == 0 || sessions.idle_ttl_secs > sessions.absolute_ttl_secs {
        bail!(
            "auth.sessions.idle_ttl_secs ({}) must be in 1..=absolute_ttl_secs ({})",
            sessions.idle_ttl_secs,
            sessions.absolute_ttl_secs
        );
    }
    if sessions.fresh_auth_ttl_secs == 0
        || sessions.fresh_auth_ttl_secs > sessions.absolute_ttl_secs
    {
        bail!(
            "auth.sessions.fresh_auth_ttl_secs ({}) must be in 1..=absolute_ttl_secs ({})",
            sessions.fresh_auth_ttl_secs,
            sessions.absolute_ttl_secs
        );
    }
    if sessions.eligibility_recheck_ttl_secs == 0
        || sessions.eligibility_recheck_ttl_secs > sessions.absolute_ttl_secs
    {
        bail!(
            "auth.sessions.eligibility_recheck_ttl_secs ({}) must be in 1..=absolute_ttl_secs ({})",
            sessions.eligibility_recheck_ttl_secs,
            sessions.absolute_ttl_secs
        );
    }
    Ok(sessions)
}

fn resolve_raw_auth(raw: RawAuthConfig) -> Result<AuthConfig> {
    let providers = match (raw.provider, raw.providers) {
        (Some(_), Some(_)) => {
            bail!(
                "conflicting OIDC configuration: [auth.provider] cannot be combined with [[auth.providers]]"
            );
        }
        (None, None) => {
            bail!(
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
                bail!("[[auth.providers]] must configure at least one OIDC provider");
            }
            let require_explicit_id = list.len() > 1;
            let mut resolved = Vec::with_capacity(list.len());
            for (idx, item) in list.into_iter().enumerate() {
                let label = format!("auth.providers[{idx}]");
                resolved.push(validate_and_build_oidc_provider(
                    item,
                    &label,
                    require_explicit_id,
                )?);
            }
            resolved
        }
    };

    let mut seen_ids = HashSet::with_capacity(providers.len());
    let mut seen_issuers = HashSet::with_capacity(providers.len());
    for provider in &providers {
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

    let external_as = validate_and_build_external_as(raw.external_as, &providers)?;
    let sessions = validate_sessions_config(raw.sessions)?;

    Ok(AuthConfig {
        providers,
        external_as,
        sessions,
    })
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

fn origin_with_explicit_port(raw: &str) -> Result<String> {
    let parsed = Url::parse(raw).with_context(|| format!("invalid origin {raw:?}"))?;
    let host = parsed.host_str().context("origin missing host")?;
    let scheme = parsed.scheme();
    let port = parsed
        .port_or_known_default()
        .context("origin missing port")?;
    Ok(format!("{scheme}://{host}:{port}"))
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

fn missing_s3_creds_message(store_name: &StoreName, single_s3_store: bool) -> String {
    let upper = store_name.env_suffix();
    if single_s3_store {
        format!(
            "missing S3 credentials for store {store_name:?}: set LIFECONTEXT_STORE_{upper}_ACCESS_KEY_ID(_FILE) and LIFECONTEXT_STORE_{upper}_SECRET_ACCESS_KEY(_FILE) (or LIFECONTEXT_S3_ACCESS_KEY_ID(_FILE) / LIFECONTEXT_S3_SECRET_ACCESS_KEY(_FILE))"
        )
    } else {
        format!(
            "missing S3 credentials for store {store_name:?}: set LIFECONTEXT_STORE_{upper}_ACCESS_KEY_ID(_FILE) and LIFECONTEXT_STORE_{upper}_SECRET_ACCESS_KEY(_FILE)"
        )
    }
}

fn resolve_store_secrets_with<F, R>(
    store_name: &StoreName,
    is_s3_store: bool,
    single_s3_store: bool,
    load_identities: bool,
    lookup_var: &F,
    read_file: &R,
) -> Result<StoreSecrets>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    let upper = store_name.env_suffix();
    let s3 = if is_s3_store {
        let per_ak_var = format!("LIFECONTEXT_STORE_{upper}_ACCESS_KEY_ID");
        let per_ak_file = format!("{per_ak_var}_FILE");
        let per_sk_var = format!("LIFECONTEXT_STORE_{upper}_SECRET_ACCESS_KEY");
        let per_sk_file = format!("{per_sk_var}_FILE");
        let per_st_var = format!("LIFECONTEXT_STORE_{upper}_SESSION_TOKEN");
        let per_st_file = format!("{per_st_var}_FILE");

        let (per_ak, per_ak_path) =
            load_optional_var_or_file_with(&per_ak_var, &per_ak_file, lookup_var, read_file)?;
        let (per_sk, per_sk_path) =
            load_optional_var_or_file_with(&per_sk_var, &per_sk_file, lookup_var, read_file)?;
        let (per_st, per_st_path) =
            load_optional_var_or_file_with(&per_st_var, &per_st_file, lookup_var, read_file)?;

        if per_ak.is_some() || per_sk.is_some() || per_st.is_some() {
            let Some(access_key_id) = per_ak else {
                bail!(
                    "incomplete per-store S3 credentials for store {store_name:?}: missing {per_ak_var}(_FILE)"
                );
            };
            let Some(secret_access_key) = per_sk else {
                bail!(
                    "incomplete per-store S3 credentials for store {store_name:?}: missing {per_sk_var}(_FILE)"
                );
            };
            Some(S3Credentials {
                access_key_id,
                access_key_id_path: per_ak_path,
                secret_access_key,
                secret_access_key_path: per_sk_path,
                session_token: per_st,
                session_token_path: per_st_path,
            })
        } else if single_s3_store {
            let (fb_ak, fb_ak_path) = load_optional_var_or_file_with(
                "LIFECONTEXT_S3_ACCESS_KEY_ID",
                "LIFECONTEXT_S3_ACCESS_KEY_ID_FILE",
                lookup_var,
                read_file,
            )?;
            let (fb_sk, fb_sk_path) = load_optional_var_or_file_with(
                "LIFECONTEXT_S3_SECRET_ACCESS_KEY",
                "LIFECONTEXT_S3_SECRET_ACCESS_KEY_FILE",
                lookup_var,
                read_file,
            )?;
            let (fb_st, fb_st_path) = load_optional_var_or_file_with(
                "LIFECONTEXT_S3_SESSION_TOKEN",
                "LIFECONTEXT_S3_SESSION_TOKEN_FILE",
                lookup_var,
                read_file,
            )?;
            if fb_ak.is_some() || fb_sk.is_some() || fb_st.is_some() {
                let Some(access_key_id) = fb_ak else {
                    bail!(
                        "incomplete S3 credentials for store {store_name:?}: missing LIFECONTEXT_S3_ACCESS_KEY_ID(_FILE)"
                    );
                };
                let Some(secret_access_key) = fb_sk else {
                    bail!(
                        "incomplete S3 credentials for store {store_name:?}: missing LIFECONTEXT_S3_SECRET_ACCESS_KEY(_FILE)"
                    );
                };
                Some(S3Credentials {
                    access_key_id,
                    access_key_id_path: fb_ak_path,
                    secret_access_key,
                    secret_access_key_path: fb_sk_path,
                    session_token: fb_st,
                    session_token_path: fb_st_path,
                })
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // Per-store identities strictly override shared LIFECONTEXT_BLOBS_IDENTITIES(_FILE) (no implicit union).
    // When `load_identities == false` (e.g. `gc-blobs`, `s3-qualify`, `drain-uploads`), skip reading
    // identity env/files completely so least-privilege maintenance users never need read access to private keys.
    let (identities, identities_path) = if load_identities {
        let per_id_var = format!("LIFECONTEXT_STORE_{upper}_IDENTITIES");
        let per_id_file = format!("{per_id_var}_FILE");
        let (per_id, per_id_path) =
            load_optional_var_or_file_with(&per_id_var, &per_id_file, lookup_var, read_file)?;
        if per_id.is_some() {
            (per_id, per_id_path)
        } else {
            load_optional_var_or_file_with(
                "LIFECONTEXT_BLOBS_IDENTITIES",
                "LIFECONTEXT_BLOBS_IDENTITIES_FILE",
                lookup_var,
                read_file,
            )?
        }
    } else {
        (None, None)
    };

    if let Some(ref id_secret) = identities
        && id_secret.expose_secret().len() > MAX_IDENTITIES_BYTES
    {
        bail!(
            "age identities for store {store_name:?} exceed maximum size of {MAX_IDENTITIES_BYTES} bytes"
        );
    }

    Ok(StoreSecrets {
        s3,
        identities,
        identities_path,
    })
}

fn resolve_all_store_secrets<F, R>(
    s3_stores: &[StoreName],
    encrypted_stores: &[StoreName],
    lookup_var: F,
    read_file: R,
) -> Result<HashMap<StoreName, StoreSecrets>>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    resolve_all_store_secrets_filtered(
        s3_stores,
        encrypted_stores,
        None,
        true,
        lookup_var,
        read_file,
    )
}

fn resolve_all_store_secrets_filtered<F, R>(
    s3_stores: &[StoreName],
    encrypted_stores: &[StoreName],
    target_store: Option<&StoreName>,
    load_identities: bool,
    lookup_var: F,
    read_file: R,
) -> Result<HashMap<StoreName, StoreSecrets>>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    let s3_set: HashSet<&StoreName> = s3_stores.iter().collect();
    let encrypted_set: HashSet<&StoreName> = encrypted_stores.iter().collect();
    let mut all_names: Vec<&StoreName> =
        Vec::with_capacity(encrypted_stores.len().max(s3_stores.len()));
    let mut seen: HashSet<&StoreName> = HashSet::new();
    for name in encrypted_stores.iter().chain(s3_stores.iter()) {
        if seen.insert(name) {
            all_names.push(name);
        }
    }

    let mut map = HashMap::with_capacity(all_names.len());
    if all_names.is_empty() {
        return Ok(map);
    }
    let single_s3_store = s3_stores.len() == 1;
    if s3_stores.len() > 1
        && [
            "LIFECONTEXT_S3_ACCESS_KEY_ID",
            "LIFECONTEXT_S3_ACCESS_KEY_ID_FILE",
            "LIFECONTEXT_S3_SECRET_ACCESS_KEY",
            "LIFECONTEXT_S3_SECRET_ACCESS_KEY_FILE",
            "LIFECONTEXT_S3_SESSION_TOKEN",
            "LIFECONTEXT_S3_SESSION_TOKEN_FILE",
        ]
        .iter()
        .any(|k| lookup_var(k).is_some_and(|v| !v.trim().is_empty()))
    {
        tracing::warn!(
            "unscoped LIFECONTEXT_S3_*(_FILE) is ignored when multiple S3 stores are configured; use LIFECONTEXT_STORE_<UPPER_NAME>_*(_FILE)"
        );
    }
    for name in all_names {
        if let Some(filter) = target_store
            && name != filter
        {
            continue;
        }
        let is_s3 = s3_set.contains(name);
        let wants_identities = load_identities && encrypted_set.contains(name);
        let entry = resolve_store_secrets_with(
            name,
            is_s3,
            single_s3_store,
            wants_identities,
            &lookup_var,
            &read_file,
        )?;
        map.insert(name.clone(), entry);
    }
    Ok(map)
}

fn default_true() -> bool {
    true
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
fn default_oidc_display_name() -> String {
    "SSO".to_string()
}
fn default_oidc_scopes() -> Vec<String> {
    vec![
        "openid".to_string(),
        "profile".to_string(),
        "email".to_string(),
    ]
}
fn default_oidc_groups_claim() -> String {
    "groups".to_string()
}
fn default_external_as_scopes_supported() -> Vec<String> {
    vec!["context:read".to_string(), "context:write".to_string()]
}
fn default_external_as_required_scopes() -> Vec<String> {
    vec!["context:read".to_string()]
}
fn default_session_idle_ttl_secs() -> u64 {
    604_800
}
fn default_session_absolute_ttl_secs() -> u64 {
    2_592_000
}
fn default_session_eligibility_recheck_ttl_secs() -> u64 {
    86_400
}
fn default_session_fresh_auth_ttl_secs() -> u64 {
    600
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
    262_144
}
fn default_max_concurrent_transfers() -> usize {
    16
}
fn default_allow_inline_images() -> bool {
    true
}
fn default_max_capabilities() -> usize {
    10_000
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
    10
}

fn default_upload_cutoff_bytes() -> u64 {
    DEFAULT_UPLOAD_CUTOFF_BYTES
}
fn default_multipart_chunks_per_part() -> u32 {
    DEFAULT_MULTIPART_CHUNKS_PER_PART
}
fn default_max_proxied_chunks_per_part() -> u32 {
    DEFAULT_MAX_PROXIED_CHUNKS_PER_PART
}
fn default_multipart_session_ttl_secs() -> u64 {
    DEFAULT_MULTIPART_SESSION_TTL_SECS
}
fn default_max_open_uploads_per_user() -> usize {
    DEFAULT_MAX_OPEN_UPLOADS_PER_USER
}
fn default_s3_provider_max_part_bytes() -> u64 {
    DEFAULT_S3_PROVIDER_MAX_PART_BYTES
}
fn default_s3_provider_max_object_bytes() -> u64 {
    DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES
}
fn default_s3_request_timeout_secs() -> u64 {
    DEFAULT_S3_REQUEST_TIMEOUT_SECS
}
fn default_s3_connect_timeout_secs() -> u64 {
    DEFAULT_S3_CONNECT_TIMEOUT_SECS
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    fn minimal_secrets() -> RuntimeSecrets {
        RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1:5432/context".to_string(),
            ),
            oidc_client_secrets: HashMap::new(),
            oidc_client_secret_paths: HashMap::new(),
            introspection_client_secret: None,
            introspection_client_secret_path: None,
            sources_key: None,
            sources_key_path: None,
            store_secrets: HashMap::new(),
        }
    }

    #[test]
    fn single_provider_shorthand_and_defaults_parse() -> Result<()> {
        let toml = r#"
[server]
public_base_url = "https://ctx.example.com/"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://auth.example.com/auth/v1/"
client_id = "lifecontext-console"
scopes = ["openid", "profile", "email", "groups"]
registration = "group"
allowed_groups = ["lifecontext"]
"#;
        let cfg = Config::from_toml_and_secrets(toml, minimal_secrets())?;
        assert_eq!(cfg.server.public_base_url, "https://ctx.example.com");
        assert!(!cfg.server.allow_secrets);
        assert_eq!(
            cfg.server.canonical_allowed_origins().len(),
            DEFAULT_ALLOWED_ORIGINS.len()
        );
        assert_eq!(cfg.auth.providers.len(), 1);
        assert_eq!(cfg.auth.providers[0].id_str(), "rauthy");
        assert_eq!(
            cfg.auth.providers[0].issuer_trimmed(),
            "https://auth.example.com/auth/v1"
        );
        assert_eq!(cfg.auth.providers[0].client_auth, ClientAuthMethod::None);
        assert_eq!(
            cfg.auth.providers[0].registration,
            ProviderRegistrationMode::Group
        );
        assert_eq!(cfg.auth.providers[0].groups_claim, "groups");
        assert_eq!(cfg.auth.external_as.provider_id.as_str(), "rauthy");
        assert_eq!(
            cfg.auth.external_as.issuer,
            "https://auth.example.com/auth/v1"
        );
        assert_eq!(
            cfg.auth.external_as.scopes_supported,
            vec!["context:read", "context:write"]
        );
        assert_eq!(cfg.auth.external_as.required_scopes, vec!["context:read"]);
        assert_eq!(cfg.auth.sessions.idle_ttl_secs, 604_800);
        assert_eq!(cfg.auth.sessions.absolute_ttl_secs, 2_592_000);
        assert_eq!(cfg.auth.sessions.eligibility_recheck_ttl_secs, 86_400);
        assert_eq!(cfg.auth.sessions.fresh_auth_ttl_secs, 600);
        Ok(())
    }

    #[test]
    fn server_origins_none_and_additional_work() -> Result<()> {
        let toml = r#"
[server]
public_base_url = "http://localhost:8090"
allow_secrets = true

[server.origins]
base = "none"
additional = ["https://app.example.com/", "https://app.example.com:443"]

[auth.provider]
issuer = "http://localhost:8085/auth/v1"
client_id = "lifecontext-console"
internal_url = "http://rauthy:8085"
forward_public_host = true
"#;
        let cfg = Config::from_toml_and_secrets(toml, minimal_secrets())?;
        assert!(cfg.server.allow_secrets);
        assert_eq!(
            cfg.server.canonical_allowed_origins(),
            &["https://app.example.com".to_string()]
        );
        assert_eq!(
            cfg.server.rmcp_allowed_origins()?,
            vec!["https://app.example.com:443".to_string()]
        );
        assert_eq!(cfg.auth.providers[0].id_str(), DEFAULT_OIDC_PROVIDER_ID);
        assert_eq!(
            cfg.auth.providers[0].internal_url.as_deref(),
            Some("http://rauthy:8085")
        );
        assert!(cfg.auth.providers[0].forward_public_host);
        Ok(())
    }

    #[test]
    fn rejects_all_removed_legacy_fields() {
        let legacy_cases = [
            // [admin] removed
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[admin]
web_ui_enabled = false
"#,
            // server.state_dir removed
            r#"
[server]
public_base_url = "https://ctx.example.com"
state_dir = "/tmp/lc"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
"#,
            // [auth.oidc] removed
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.oidc]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
"#,
            // rauthy_* removed
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth]
rauthy_public_issuer = "https://auth.example.com/auth/v1"
"#,
            // dcr_enabled removed
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth]
dcr_enabled = true
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
"#,
            // sources.session_ttl_secs removed
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[sources]
session_ttl_secs = 3600
"#,
            // auto_provision removed
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
auto_provision = true
"#,
            // both [auth.provider] and [[auth.providers]]
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[[auth.providers]]
id = "other"
issuer = "https://other.example.com"
client_id = "lc"
"#,
        ];

        for (idx, toml) in legacy_cases.iter().enumerate() {
            assert!(
                Config::from_toml_and_secrets(toml, minimal_secrets()).is_err(),
                "legacy case #{idx} should have been rejected"
            );
        }
    }

    #[test]
    fn client_auth_and_introspection_secret_rules_fail_closed() -> Result<()> {
        // client_auth = "none" with client_secret_env -> error
        let none_with_env = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
client_auth = "none"
client_secret_env = "LIFECONTEXT_RAUTHY_SECRET"
"#;
        assert!(Config::from_toml_and_secrets(none_with_env, minimal_secrets()).is_err());

        // client_auth = "client_secret_basic" without client_secret_env -> error
        let basic_no_env = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
client_auth = "client_secret_basic"
"#;
        assert!(Config::from_toml_and_secrets(basic_no_env, minimal_secrets()).is_err());

        // client_auth = "client_secret_basic" with client_secret_env loads secret or fails closed
        let basic_ok = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
client_auth = "client_secret_basic"
client_secret_env = "LIFECONTEXT_RAUTHY_SECRET"
"#;
        let cfg = Config::from_toml_and_secrets(basic_ok, minimal_secrets())?;
        // Missing secret must fail in load_for_auth_with AND verify_runtime_prereqs.
        assert!(
            RuntimeSecrets::load_for_auth_and_stores_with(
                &cfg.auth,
                &[],
                &[],
                |k| (k == "LIFECONTEXT_DB_URL")
                    .then(|| "postgres://lifecontext_mcp:pw@127.0.0.1/context".to_string()),
                |_| Err(io::Error::new(io::ErrorKind::NotFound, "missing")),
            )
            .is_err()
        );
        assert!(cfg.verify_runtime_prereqs().is_err());

        let loaded = RuntimeSecrets::load_for_auth_and_stores_with(
            &cfg.auth,
            &[],
            &[],
            |k| match k {
                "LIFECONTEXT_DB_URL" => {
                    Some("postgres://lifecontext_mcp:pw@127.0.0.1/context".to_string())
                }
                "LIFECONTEXT_RAUTHY_SECRET" => Some("super-secret".to_string()),
                _ => None,
            },
            |_| Err(io::Error::new(io::ErrorKind::NotFound, "missing")),
        )?;
        assert_eq!(
            loaded
                .oidc_client_secret("rauthy")
                .map(ExposeSecret::expose_secret),
            Some("super-secret")
        );

        // introspect = true requires client_id & client_secret_env
        let introspect_bad = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[auth.external_as]
provider = "rauthy"
introspect = true
"#;
        assert!(Config::from_toml_and_secrets(introspect_bad, minimal_secrets()).is_err());

        let introspect_ok = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc"
[auth.external_as]
provider = "rauthy"
introspect = true
introspection_url = "https://auth.example.com/auth/v1/oidc/introspect"
introspection_client_id = "lc-rs"
introspection_client_secret_env = "LIFECONTEXT_INTROSPECT_SECRET"
"#;
        let cfg_i = Config::from_toml_and_secrets(introspect_ok, minimal_secrets())?;
        assert!(cfg_i.auth.external_as.introspect);
        assert!(cfg_i.verify_runtime_prereqs().is_err());
        Ok(())
    }

    #[test]
    fn registration_external_as_scopes_and_sessions_fail_closed() -> Result<()> {
        let make = |issuer: &str, provider_extra: &str, extra: &str| -> String {
            format!(
                r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "idp"
issuer = "{issuer}"
client_id = "lc"
{provider_extra}

{extra}
"#
            )
        };

        // registration = "group" requires non-empty allowed_groups.
        assert!(
            Config::from_toml_and_secrets(
                &make(
                    "https://auth.example.com/auth/v1",
                    r#"registration = "group""#,
                    ""
                ),
                minimal_secrets()
            )
            .is_err()
        );

        // registration = "anyone" rejects all well-known public consumer issuers.
        for bad_issuer in [
            "https://accounts.google.com",
            "https://appleid.apple.com",
            "https://github.com",
            "https://login.microsoftonline.com/common",
            "https://login.microsoftonline.com/consumers/v2.0",
            "https://login.microsoftonline.com/organizations/v2.0",
        ] {
            assert!(
                Config::from_toml_and_secrets(
                    &make(bad_issuer, r#"registration = "anyone""#, ""),
                    minimal_secrets()
                )
                .is_err(),
                "expected {bad_issuer} to fail under registration = anyone"
            );
        }

        // console:full forbidden in scopes_supported and required_scopes.
        assert!(
            Config::from_toml_and_secrets(
                &make(
                    "https://auth.example.com/auth/v1",
                    "",
                    r#"
[auth.external_as]
scopes_supported = ["context:read", "console:full"]
required_scopes = ["context:read"]
"#
                ),
                minimal_secrets()
            )
            .is_err()
        );

        // Legacy/unknown scope name rejected in external_as.
        assert!(
            Config::from_toml_and_secrets(
                &make(
                    "https://auth.example.com/auth/v1",
                    "",
                    r#"
[auth.external_as]
scopes_supported = ["lifecontext"]
required_scopes = ["lifecontext"]
"#
                ),
                minimal_secrets()
            )
            .is_err()
        );

        // Bare write-only required_scopes rejected.
        assert!(
            Config::from_toml_and_secrets(
                &make(
                    "https://auth.example.com/auth/v1",
                    "",
                    r#"
[auth.external_as]
scopes_supported = ["context:read", "context:write"]
required_scopes = ["context:write"]
"#
                ),
                minimal_secrets()
            )
            .is_err()
        );

        // required_scopes must be subset of scopes_supported.
        assert!(
            Config::from_toml_and_secrets(
                &make(
                    "https://auth.example.com/auth/v1",
                    "",
                    r#"
[auth.external_as]
scopes_supported = ["context:read"]
required_scopes = ["context:read", "context:write"]
"#
                ),
                minimal_secrets()
            )
            .is_err()
        );

        // Session TTL invariants fail closed.
        for bad_sessions in [
            "[auth.sessions]\nidle_ttl_secs = 0",
            "[auth.sessions]\nidle_ttl_secs = 100\nabsolute_ttl_secs = 50",
            "[auth.sessions]\nfresh_auth_ttl_secs = 0",
            "[auth.sessions]\neligibility_recheck_ttl_secs = 9999999",
        ] {
            assert!(
                Config::from_toml_and_secrets(
                    &make("https://auth.example.com/auth/v1", "", bad_sessions),
                    minimal_secrets()
                )
                .is_err(),
                "expected {bad_sessions} to fail"
            );
        }

        // Valid multi-provider selecting provider #2 as external_as.
        let multi = r#"
[server]
public_base_url = "https://ctx.example.com"

[[auth.providers]]
id = "google"
issuer = "https://accounts.google.com"
client_id = "lc-google"
registration = "invite_only"

[[auth.providers]]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lc-rauthy"
registration = "group"
groups_claim = "realm_access.roles"
allowed_groups = ["lifecontext"]
backchannel_logout = true
rp_initiated_logout = true

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "profile", "email", "groups", "context:read", "context:write", "vault:read", "vault:write", "offline_access"]
required_scopes = ["context:read", "context:write"]
"#;
        let cfg = Config::from_toml_and_secrets(multi, minimal_secrets())?;
        assert_eq!(cfg.auth.providers.len(), 2);
        assert_eq!(cfg.auth.external_as_provider().id_str(), "rauthy");
        assert!(cfg.auth.external_as_provider().backchannel_logout);
        assert!(cfg.auth.external_as_provider().rp_initiated_logout);
        Ok(())
    }

    #[test]
    fn config_path_resolution_uses_only_lifecontext_config() {
        assert_eq!(
            resolve_config_path_with(
                |k| (k == "LIFECONTEXT_CONFIG").then(|| "  /custom/config.toml ".to_string()),
                DEFAULT_CONFIG_PATH
            ),
            "/custom/config.toml"
        );
        assert_eq!(
            resolve_config_path_with(
                |k| (k == "LIFECONTEXT_MCP_CONFIG").then(|| "/legacy/mcp.toml".to_string()),
                DEFAULT_CONFIG_PATH
            ),
            DEFAULT_CONFIG_PATH
        );
    }

    #[test]
    fn normalize_database_url_strips_sslrootcert_and_rewrites_unix_socket() {
        assert_eq!(
            normalize_database_url(
                "postgres://u:p@127.0.0.1/db?sslrootcert=system&sslmode=verify-full"
            ),
            "postgres://u:p@127.0.0.1/db?sslmode=verify-full"
        );
        assert_eq!(
            normalize_database_url("postgresql://context@/context?host=/var/run/postgresql"),
            "postgresql:///context?user=context&host=/var/run/postgresql"
        );
    }

    #[test]
    fn parse_32_byte_key_accepts_hex_and_base64() -> Result<()> {
        let hex = "01".repeat(32);
        let parsed_hex = parse_32_byte_key(&hex)?;
        assert_eq!(*parsed_hex, [1u8; 32]);

        let b64 = base64::engine::general_purpose::STANDARD.encode([2u8; 32]);
        let parsed_b64 = parse_32_byte_key(&b64)?;
        assert_eq!(*parsed_b64, [2u8; 32]);

        assert!(parse_32_byte_key("too-short").is_err());
        Ok(())
    }

    #[test]
    fn shipped_example_configs_and_rauthy_bootstrap_are_valid() -> Result<()> {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");

        // 1. Primary example config (`examples/config/config.toml`) must parse unconditionally.
        let main_example_path = repo_root.join("examples/config/config.toml");
        let main_toml = fs::read_to_string(&main_example_path)
            .with_context(|| format!("missing {}", main_example_path.display()))?;
        let main_cfg = Config::from_toml_and_secrets(&main_toml, minimal_secrets())?;
        assert!(!main_cfg.server.allow_secrets);
        assert_eq!(main_cfg.auth.external_as.provider_id.as_str(), "rauthy");
        assert_eq!(
            main_cfg.auth.external_as.required_scopes,
            vec!["context:read".to_string()]
        );
        assert_eq!(
            main_cfg.auth.external_as_provider().registration,
            ProviderRegistrationMode::Group
        );
        assert_eq!(
            main_cfg.auth.external_as_provider().allowed_groups,
            vec!["lifecontext".to_string()]
        );

        // 2. Rauthy external-AS integration config + bootstrap JSON files must parse and cross-check.
        let rauthy_dir = repo_root.join("examples/integrations/rauthy-external-as");
        let rauthy_toml_path = rauthy_dir.join("lifecontext.toml");
        let rauthy_toml = fs::read_to_string(&rauthy_toml_path)
            .with_context(|| format!("missing {}", rauthy_toml_path.display()))?;
        let rauthy_cfg = Config::from_toml_and_secrets(&rauthy_toml, minimal_secrets())?;
        assert!(!rauthy_cfg.server.allow_secrets);
        let provider = rauthy_cfg.auth.external_as_provider();
        assert_eq!(provider.id_str(), "rauthy");
        assert_eq!(provider.registration, ProviderRegistrationMode::Group);
        assert_eq!(provider.allowed_groups, vec!["lifecontext".to_string()]);
        assert!(provider.backchannel_logout);
        assert!(provider.rp_initiated_logout);

        let scopes_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(rauthy_dir.join("bootstrap/scopes.json"))
                .context("missing bootstrap/scopes.json")?,
        )?;
        let scope_names: Vec<&str> = scopes_json
            .as_array()
            .context("scopes.json must be an array")?
            .iter()
            .map(|item| item["name"].as_str().context("scope entry missing name"))
            .collect::<Result<_>>()?;
        for scope in &scope_names {
            assert!(
                AuthScope::parse_external(scope).is_some(),
                "bootstrap/scopes.json contains non-canonical scope {scope:?}"
            );
        }
        for supported in &rauthy_cfg.auth.external_as.scopes_supported {
            if AuthScope::parse_external(supported).is_some() {
                assert!(
                    scope_names.contains(&supported.as_str()),
                    "lifecontext.toml scope {supported:?} missing from bootstrap/scopes.json"
                );
            }
        }

        let clients_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(rauthy_dir.join("bootstrap/clients.json"))
                .context("missing bootstrap/clients.json")?,
        )?;
        let console_client = clients_json
            .as_array()
            .context("clients.json must be an array")?
            .iter()
            .find(|c| c["id"].as_str() == Some(provider.client_id.as_str()))
            .context("clients.json missing lifecontext-console client")?;
        let expected_cb = format!(
            "{}/oauth/callback",
            rauthy_cfg.server.public_base_url_trimmed()
        );
        let redirect_uris: Vec<&str> = console_client["redirect_uris"]
            .as_array()
            .context("redirect_uris array")?
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            redirect_uris.contains(&expected_cb.as_str()),
            "clients.json redirect_uris missing {expected_cb}"
        );
        let bcl_uri = console_client["backchannel_logout_uri"]
            .as_str()
            .context("clients.json missing backchannel_logout_uri")?;
        assert!(
            bcl_uri.ends_with("/oauth/backchannel-logout/rauthy"),
            "unexpected backchannel_logout_uri: {bcl_uri}"
        );

        let groups_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(rauthy_dir.join("bootstrap/groups.json"))
                .context("missing bootstrap/groups.json")?,
        )?;
        let group_names: Vec<&str> = groups_json
            .as_array()
            .context("groups.json must be an array")?
            .iter()
            .filter_map(|g| g["name"].as_str())
            .collect();
        for required_group in &provider.allowed_groups {
            assert!(
                group_names.contains(&required_group.as_str()),
                "bootstrap/groups.json missing allowed group {required_group:?}"
            );
        }

        let users_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(rauthy_dir.join("bootstrap/users.json"))
                .context("missing bootstrap/users.json")?,
        )?;
        let users = users_json
            .as_array()
            .context("users.json must be an array")?;
        assert!(
            users.iter().any(|u| {
                u["enabled"].as_bool() == Some(true)
                    && u["email_verified"].as_bool() == Some(true)
                    && u["groups"]
                        .as_array()
                        .is_some_and(|gs| gs.iter().any(|g| g.as_str() == Some("lifecontext")))
            }),
            "bootstrap/users.json must include an enabled verified member of group lifecontext"
        );
        assert!(
            users.iter().any(|u| {
                u["enabled"].as_bool() == Some(true)
                    && u["groups"]
                        .as_array()
                        .is_some_and(|gs| !gs.iter().any(|g| g.as_str() == Some("lifecontext")))
            }),
            "bootstrap/users.json must include an enabled outsider without group lifecontext"
        );
        Ok(())
    }

    fn base_toml(extra: &str) -> String {
        format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://auth.example.com/auth/v1"
client_id = "lifecontext-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]
{extra}
"#
        )
    }

    fn s3_test_secrets(stores: &[&str]) -> RuntimeSecrets {
        let mut secrets = minimal_secrets();
        for name in stores {
            let store_name = StoreName::try_new(*name).unwrap_or_else(|_| unreachable!());
            secrets.store_secrets.insert(
                store_name,
                StoreSecrets {
                    s3: Some(S3Credentials {
                        access_key_id: SecretString::from("AKIAEXAMPLE".to_string()),
                        access_key_id_path: None,
                        secret_access_key: SecretString::from("SECRETEXAMPLE".to_string()),
                        secret_access_key_path: None,
                        session_token: None,
                        session_token_path: None,
                    }),
                    identities: Some(SecretString::from("AGE-SECRET-KEY-PQ-1TEST".to_string())),
                    identities_path: None,
                },
            );
        }
        secrets
    }

    fn s3_store_block(
        name: &str,
        endpoint: &str,
        bucket: &str,
        prefix: &str,
        store_id: &str,
        recipient: &str,
    ) -> String {
        let commitment = "0123456789abcdef".repeat(4);
        format!(
            r#"
[files.stores.{name}]
type = "s3"
endpoint = "{endpoint}"
region = "us-west-004"
bucket = "{bucket}"
prefix = "{prefix}"
path_style = true

[files.stores.{name}.encryption]
mode = "encrypted"
store_id = "{store_id}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = [
  "{recipient}",
]
"#
        )
    }

    #[test]
    fn legacy_blob_dir_synthesizes_local_store_and_rejects_conflicts() -> anyhow::Result<()> {
        let cfg = Config::from_toml_and_secrets(
            &base_toml(
                r#"
[files]
blob_dir = "/tmp/lifecontext-cfg-test-blobs"
"#,
            ),
            minimal_secrets(),
        )?;
        assert_eq!(cfg.files.default_store.as_str(), "local");
        assert_eq!(cfg.files.stores.len(), 1);
        let (local_name, local_cfg) = cfg
            .files
            .legacy_cas_store()
            .context("synthesized local CAS store must exist")?;
        assert_eq!(local_name.as_str(), "local");
        assert_eq!(
            local_cfg.blob_dir,
            PathBuf::from("/tmp/lifecontext-cfg-test-blobs")
        );
        assert!(cfg.files.s3_store_names().is_empty());

        // Reject mixing legacy top-level blob_dir with [files.stores]
        let conflicting = base_toml(
            r#"
[files]
blob_dir = "/tmp/old"
[files.stores.local]
type = "local"
blob_dir = "/tmp/new"
"#,
        );
        assert!(
            Config::from_toml_and_secrets(&conflicting, minimal_secrets())
                .err()
                .is_some_and(|e| e.to_string().contains("conflicting files configuration"))
        );

        // Reject more than one `type = "local"` store
        let two_locals = base_toml(
            r#"
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "/tmp/a"
[files.stores.local2]
type = "local"
blob_dir = "/tmp/b"
"#,
        );
        assert!(
            Config::from_toml_and_secrets(&two_locals, minimal_secrets())
                .err()
                .is_some_and(|e| e.to_string().contains("at most one plaintext local store"))
        );
        Ok(())
    }

    #[test]
    fn multi_store_s3_config_parses_canonicalizes_and_computes_keys() -> anyhow::Result<()> {
        let pq1 = lifecontext_types::validated::test_pq_age_recipient(1);
        let pq2 = lifecontext_types::validated::test_pq_age_recipient(2);
        let id1 = StoreId::now_v7().to_string();
        let id2 = StoreId::now_v7().to_string();
        let toml = base_toml(&format!(
            r#"
[files]
default_store = "myb2"
max_blob_bytes = 5368709120
upload_cutoff_bytes = 8388608
multipart_chunks_per_part = 16
max_proxied_chunks_per_part = 64

[files.stores.local]
type = "local"
blob_dir = "/var/lib/lifecontext/blobs"
{}
{}
"#,
            s3_store_block(
                "myb2",
                "https://S3.US-West-004.BackblazeB2.com:443/",
                "lifecontext-blobs",
                "/prod/",
                &id1,
                &pq1,
            ),
            s3_store_block(
                "my_r2",
                "https://acct.r2.cloudflarestorage.com/",
                "lifecontext-blobs",
                "prod2",
                &id2,
                &pq2,
            ),
        ));

        let cfg = Config::from_toml_and_secrets(&toml, s3_test_secrets(&["myb2", "my_r2"]))?;
        assert_eq!(cfg.files.default_store.as_str(), "myb2");
        assert_eq!(cfg.files.stores.len(), 3);
        let myb2_name = StoreName::try_new("myb2")?;
        let myb2 = cfg.files.s3_store(&myb2_name).context("myb2 store")?;
        assert_eq!(
            myb2.canonical_endpoint(),
            "https://s3.us-west-004.backblazeb2.com"
        );
        assert_eq!(myb2.prefix.as_str(), "prod");
        assert_eq!(myb2.provider_max_chunks_per_part(), 5114);
        assert_eq!(myb2.effective_upload_cutoff_bytes(&cfg.files), 8_388_608);
        assert_eq!(myb2.effective_chunks_per_part(&cfg.files), 16);
        assert_eq!(myb2.gen_key_object_key(1), "prod/keys/gen-1.age");

        let bid = BlobId::parse("01950a1b-0000-7000-8000-00000000abef")?;
        assert_eq!(
            myb2.blob_object_key(bid),
            "prod/blobs/ab/ef/01950a1b-0000-7000-8000-00000000abef"
        );

        // AWS 5 GiB part cap -> 5119 chunks/part
        let mut aws = myb2.clone();
        aws.provider_max_part_bytes = 5 * 1024 * 1024 * 1024;
        assert_eq!(aws.provider_max_chunks_per_part(), 5119);
        Ok(())
    }

    #[test]
    fn s3_encryption_rejects_mixed_recipients_legacy_writer_and_bad_generations()
    -> anyhow::Result<()> {
        let pq = lifecontext_types::validated::test_pq_age_recipient(7);
        let classical = lifecontext_types::validated::test_classical_age_recipient(9);
        let sid = StoreId::now_v7().to_string();
        let commitment = "0123456789abcdef".repeat(4);

        let wrap = |files_body: &str| base_toml(files_body);

        // 1. Mixed classical + PQ recipients forbidden even under legacy-read-only
        let mixed = wrap(&format!(
            r#"
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "/tmp/local"
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "legacy-read-only"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{pq}", "{classical}"]
"#
        ));
        assert!(
            Config::from_toml_and_secrets(&mixed, s3_test_secrets(&["myb2"]))
                .err()
                .is_some_and(|e| e.to_string().contains("must not mix"))
        );

        // 2. Classical recipient forbidden under pq-required
        let classical_under_pq = wrap(&format!(
            r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{classical}"]
"#
        ));
        assert!(
            Config::from_toml_and_secrets(&classical_under_pq, s3_test_secrets(&["myb2"]))
                .err()
                .is_some_and(|e| e.to_string().contains("pq-required"))
        );

        // 3. legacy-read-only rejected as default_store, allowed as non-default read-only store
        let legacy_as_writer = wrap(&format!(
            r#"
[files]
default_store = "old_s3"
[files.stores.old_s3]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.old_s3.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "legacy-read-only"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{classical}"]
"#
        ));
        assert!(
            Config::from_toml_and_secrets(&legacy_as_writer, s3_test_secrets(&["old_s3"]))
                .err()
                .is_some_and(|e| e.to_string().contains("legacy-read-only"))
        );

        let legacy_as_reader = wrap(&format!(
            r#"
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "/tmp/local"
[files.stores.old_s3]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.old_s3.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "legacy-read-only"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{classical}"]
"#
        ));
        assert!(
            Config::from_toml_and_secrets(&legacy_as_reader, s3_test_secrets(&["old_s3"])).is_ok()
        );

        // 4. active_gen not in generations
        let missing_active = wrap(&format!(
            r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
active_gen = 2
min_next_gen = 3
generations = [{{ id = 1, commitment = "{commitment}" }}]
recipients = ["{pq}"]
"#
        ));
        assert!(
            Config::from_toml_and_secrets(&missing_active, s3_test_secrets(&["myb2"]))
                .err()
                .is_some_and(|e| e.to_string().contains("active_gen (2) is not present"))
        );

        // 5. min_next_gen <= max(generations.id)
        let bad_hwm = wrap(&format!(
            r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
active_gen = 2
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
  {{ id = 2, commitment = "{commitment}" }},
]
recipients = ["{pq}"]
"#
        ));
        assert!(
            Config::from_toml_and_secrets(&bad_hwm, s3_test_secrets(&["myb2"]))
                .err()
                .is_some_and(|e| e.to_string().contains("min_next_gen (2)"))
        );

        // 6. Insecure http:// endpoint rejected without allow_insecure_http = true
        let insecure = wrap(&format!(
            r#"
[files]
default_store = "myb2"
{}
"#,
            s3_store_block("myb2", "http://minio.local:9000", "bkt", "prod", &sid, &pq)
        ));
        assert!(
            Config::from_toml_and_secrets(&insecure, s3_test_secrets(&["myb2"]))
                .err()
                .is_some_and(|e| e.to_string().contains("allow_insecure_http"))
        );

        // 7. Duplicate generation IDs rejected
        let dup_gen = wrap(&format!(
            r#"
[files]
default_store = "myb2"
[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "us-east-1"
bucket = "my-bucket"
[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = ["{pq}"]
"#
        ));
        assert!(
            Config::from_toml_and_secrets(&dup_gen, s3_test_secrets(&["myb2"]))
                .err()
                .is_some_and(|e| e.to_string().contains("duplicate generation id"))
        );
        Ok(())
    }

    #[rstest]
    #[case::same_prefix_canonical_endpoint(
        "https://S3.Example.com:443/",
        "bkt",
        "prod",
        "https://s3.example.com",
        "bkt",
        "/prod/",
        false
    )]
    #[case::empty_prefix_overlaps_non_empty(
        "https://s3.example.com",
        "bkt",
        "",
        "https://s3.example.com",
        "bkt",
        "prod",
        false
    )]
    #[case::segment_ancestor_overlaps(
        "https://s3.example.com",
        "bkt",
        "prod",
        "https://s3.example.com",
        "bkt",
        "prod/v2",
        false
    )]
    #[case::sibling_prefix_allowed(
        "https://s3.example.com",
        "bkt",
        "prod",
        "https://s3.example.com",
        "bkt",
        "prod2",
        true
    )]
    #[case::different_bucket_allowed(
        "https://s3.example.com",
        "bkt-a",
        "prod",
        "https://s3.example.com",
        "bkt-b",
        "prod",
        true
    )]
    fn physical_namespace_overlap_cases(
        #[case] ep_a: &str,
        #[case] bkt_a: &str,
        #[case] pfx_a: &str,
        #[case] ep_b: &str,
        #[case] bkt_b: &str,
        #[case] pfx_b: &str,
        #[case] allowed: bool,
    ) {
        let pq = lifecontext_types::validated::test_pq_age_recipient(11);
        let id_a = StoreId::now_v7().to_string();
        let id_b = StoreId::now_v7().to_string();
        let toml = base_toml(&format!(
            r#"
[files]
default_store = "store_a"
{}
{}
"#,
            s3_store_block("store_a", ep_a, bkt_a, pfx_a, &id_a, &pq),
            s3_store_block("store_b", ep_b, bkt_b, pfx_b, &id_b, &pq),
        ));
        let res = Config::from_toml_and_secrets(&toml, s3_test_secrets(&["store_a", "store_b"]));
        assert_eq!(res.is_ok(), allowed, "unexpected result: {res:?}");
    }

    #[test]
    fn bootstrap_mode_loads_s3_store_before_keys_init_and_rejects_strict() -> anyhow::Result<()> {
        let pq = lifecontext_types::validated::test_pq_age_recipient(21);
        let pre_init_toml = base_toml(&format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "https://s3.us-west-004.backblazeb2.com"
region = "us-west-004"
bucket = "lifecontext-blobs"
prefix = "prod"

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pq}"]
"#
        ));

        let store_name = StoreName::try_new("myb2")?;

        // Strict mode MUST fail before store_id / generations exist
        assert!(Config::from_toml_and_secrets(&pre_init_toml, s3_test_secrets(&["myb2"])).is_err());

        // Bootstrap mode (`keys --store myb2 init`) succeeds without DB/OAuth/identities/store_id
        let env_map: HashMap<&str, &str> = HashMap::from([
            ("LIFECONTEXT_S3_ACCESS_KEY_ID", "AKIA-BOOT"),
            ("LIFECONTEXT_S3_SECRET_ACCESS_KEY_FILE", "/sec/s3_secret"),
            ("LIFECONTEXT_S3_SECRET_ACCESS_KEY", "inline-should-lose"),
        ]);
        let files_map: HashMap<&str, &str> =
            HashMap::from([("/sec/s3_secret", "file-secret-wins\n")]);
        let boot = Config::from_toml_for_keys_init_with_env(
            &pre_init_toml,
            &store_name,
            |k| env_map.get(k).map(|v| (*v).to_string()),
            |p| {
                files_map
                    .get(p)
                    .map(|v| (*v).to_string())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not found"))
            },
        )?;
        assert_eq!(boot.store_name, store_name);
        assert!(boot.store.encryption.store_id.is_none());
        assert!(boot.store.encryption.generations.is_empty());
        assert_eq!(boot.credentials.access_key_id.expose_secret(), "AKIA-BOOT");
        assert_eq!(
            boot.credentials.secret_access_key.expose_secret(),
            "file-secret-wins"
        );
        assert_eq!(
            boot.credentials.secret_access_key_path,
            Some(PathBuf::from("/sec/s3_secret"))
        );

        // Strict CLI loader rejects pre-init config
        assert!(
            Config::from_toml_for_cli_with_env(
                &pre_init_toml,
                &store_name,
                |k| env_map.get(k).map(|v| (*v).to_string()),
                |p| {
                    files_map
                        .get(p)
                        .map(|v| (*v).to_string())
                        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not found"))
                },
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn store_secret_precedence_scoping_and_debug_redaction() -> anyhow::Result<()> {
        let myb2 = StoreName::try_new("myb2")?;
        let my_r2 = StoreName::try_new("my_r2")?;

        let env_map: HashMap<&str, &str> = HashMap::from([
            // Per-store FILE beats per-store inline
            ("LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID_FILE", "/sec/b2_ak"),
            ("LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID", "b2-ak-inline"),
            ("LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY", "b2-sk-inline"),
            ("LIFECONTEXT_STORE_MYB2_SESSION_TOKEN", "b2-sts-token"),
            ("LIFECONTEXT_STORE_MYB2_IDENTITIES_FILE", "/sec/b2_id"),
            ("LIFECONTEXT_STORE_MYB2_IDENTITIES", "inline-id-loses"),
            // Unscoped S3 fallback (must NOT leak to my_r2 in multi-store mode)
            ("LIFECONTEXT_S3_ACCESS_KEY_ID", "unscoped-ak"),
            ("LIFECONTEXT_S3_SECRET_ACCESS_KEY", "unscoped-sk"),
            // Shared identities fallback (applies to my_r2 because per-store is unset)
            ("LIFECONTEXT_BLOBS_IDENTITIES_FILE", "/sec/shared_id"),
        ]);
        let files_map: HashMap<&str, &str> = HashMap::from([
            ("/sec/b2_ak", "b2-ak-from-file\n"),
            ("/sec/b2_id", "AGE-SECRET-KEY-PQ-1B2ONLY\n"),
            ("/sec/shared_id", "AGE-SECRET-KEY-PQ-1SHARED\n"),
        ]);
        let lookup = |k: &str| env_map.get(k).map(|v| (*v).to_string());
        let read_f = |p: &str| {
            files_map
                .get(p)
                .map(|v| (*v).to_string())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not found"))
        };

        // Multi-store mode
        let s3_both = [myb2.clone(), my_r2.clone()];
        let multi = resolve_all_store_secrets(&s3_both, &s3_both, lookup, read_f)?;
        let b2_sec = multi.get(&myb2).context("myb2 secrets")?;
        let b2_s3 = b2_sec.s3.as_ref().context("myb2 s3 creds")?;
        assert_eq!(b2_s3.access_key_id.expose_secret(), "b2-ak-from-file");
        assert_eq!(b2_s3.access_key_id_path, Some(PathBuf::from("/sec/b2_ak")));
        assert_eq!(b2_s3.secret_access_key.expose_secret(), "b2-sk-inline");
        assert_eq!(
            b2_s3
                .session_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("b2-sts-token")
        );
        assert_eq!(
            b2_sec.identities.as_ref().map(ExposeSecret::expose_secret),
            Some("AGE-SECRET-KEY-PQ-1B2ONLY")
        );

        let r2_sec = multi.get(&my_r2).context("my_r2 secrets")?;
        assert!(
            r2_sec.s3.is_none(),
            "unscoped LIFECONTEXT_S3_* must not leak in multi-S3 mode"
        );
        assert_eq!(
            r2_sec.identities.as_ref().map(ExposeSecret::expose_secret),
            Some("AGE-SECRET-KEY-PQ-1SHARED")
        );

        // Single-store mode falls back to LIFECONTEXT_S3_* for my_r2
        let single = resolve_all_store_secrets(
            std::slice::from_ref(&my_r2),
            std::slice::from_ref(&my_r2),
            lookup,
            read_f,
        )?;
        let r2_single = single
            .get(&my_r2)
            .and_then(|s| s.s3.as_ref())
            .context("single-store fallback")?;
        assert_eq!(r2_single.access_key_id.expose_secret(), "unscoped-ak");
        assert_eq!(r2_single.secret_access_key.expose_secret(), "unscoped-sk");

        // Debug redaction check across RuntimeSecrets
        let mut rt = minimal_secrets();
        rt.store_secrets = multi;
        let dbg = format!("{rt:?}");
        for secret in [
            "b2-ak-from-file",
            "b2-sk-inline",
            "b2-sts-token",
            "AGE-SECRET-KEY-PQ-1B2ONLY",
            "AGE-SECRET-KEY-PQ-1SHARED",
        ] {
            assert!(
                !dbg.contains(secret),
                "secret {secret:?} leaked in Debug: {dbg}"
            );
        }
        assert!(dbg.contains("myb2"));
        assert!(dbg.contains("[REDACTED]"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn remote_only_verify_runtime_prereqs_skips_local_blob_dir_and_checks_file_modes()
    -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("lc-cfg-s3prereq-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir)?;
        let ak_file = dir.join("ak");
        let id_file = dir.join("identities.key");
        fs::write(&ak_file, "AKIA-TEST")?;
        fs::write(&id_file, "AGE-SECRET-KEY-PQ-1TEST")?;
        fs::set_permissions(&ak_file, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o644))?; // too permissive!

        let pq = lifecontext_types::validated::test_pq_age_recipient(33);
        let sid = StoreId::now_v7().to_string();
        let toml = base_toml(&format!(
            r#"
[files]
default_store = "myb2"
{}
"#,
            s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &sid, &pq)
        ));

        let store_name = StoreName::try_new("myb2")?;
        let mut secrets = minimal_secrets();
        secrets.store_secrets.insert(
            store_name,
            StoreSecrets {
                s3: Some(S3Credentials {
                    access_key_id: SecretString::from("AKIA-TEST".to_string()),
                    access_key_id_path: Some(ak_file.clone()),
                    secret_access_key: SecretString::from("SK-TEST".to_string()),
                    secret_access_key_path: None,
                    session_token: None,
                    session_token_path: None,
                }),
                identities: Some(SecretString::from("AGE-SECRET-KEY-PQ-1TEST".to_string())),
                identities_path: Some(id_file.clone()),
            },
        );

        let mut cfg = Config::from_toml_and_secrets(&toml, secrets)?;
        // Point unused legacy blob_dir at an impossible path to prove remote-only skips local dir creation
        cfg.files.blob_dir = dir.join("never-created-local-blob-dir");
        assert!(cfg.files.legacy_cas_store().is_none());
        assert_eq!(cfg.files.local_stores().count(), 0);

        // Overly permissive identities file (0644) must fail
        let err = cfg
            .verify_runtime_prereqs()
            .err()
            .context("0644 identities file must fail")?;
        assert!(
            err.to_string().contains("age identities file"),
            "unexpected error: {err}"
        );

        // Tightening to 0400 passes, and local blob_dir is STILL never created
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o400))?;
        cfg.verify_runtime_prereqs()?;
        assert!(
            !cfg.files.blob_dir.exists(),
            "remote-only S3 deployment must not create local blob_dir"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn multipart_phase2_config_defaults_helpers_and_validation() -> anyhow::Result<()> {
        let base = |files_extra: &str| {
            base_toml(&format!(
                r#"
[files]
blob_dir = "/tmp/lc-blobs"
{files_extra}
"#
            ))
        };

        // Defaults and byte-limit helpers at K = 64
        let default_cfg = Config::from_toml_and_secrets(&base(""), minimal_secrets())?;
        assert_eq!(default_cfg.files.multipart_session_ttl_secs, 86_400);
        assert!(!default_cfg.files.multipart_strict_mime_allowlist);
        assert_eq!(default_cfg.files.max_proxied_chunks_per_part, 64);
        assert_eq!(
            default_cfg.files.max_proxied_plaintext_part_bytes(),
            67_108_864
        );
        assert_eq!(
            default_cfg.files.max_proxied_ciphertext_part_bytes(),
            67_111_584
        );

        // Explicit valid boundary overrides
        let custom_cfg = Config::from_toml_and_secrets(
            &base(
                "multipart_session_ttl_secs = 60\nmultipart_strict_mime_allowlist = true\nmultipart_chunks_per_part = 5\nmax_proxied_chunks_per_part = 5119\n",
            ),
            minimal_secrets(),
        )?;
        assert_eq!(custom_cfg.files.multipart_session_ttl_secs, 60);
        assert!(custom_cfg.files.multipart_strict_mime_allowlist);
        assert_eq!(custom_cfg.files.max_proxied_chunks_per_part, 5119);
        assert_eq!(
            custom_cfg.files.max_proxied_plaintext_part_bytes(),
            5119 * LCB2_CHUNK_BYTES
        );
        assert_eq!(
            custom_cfg.files.max_proxied_ciphertext_part_bytes(),
            5119 * LCB2_FULL_RECORD_BYTES + LCB2_FOOTER_BYTES
        );

        // Reject out-of-range TTL and chunk bounds
        for bad in [
            "multipart_session_ttl_secs = 59\n",
            "multipart_session_ttl_secs = 604801\n",
            "multipart_chunks_per_part = 5\nmax_proxied_chunks_per_part = 4\n",
            "max_proxied_chunks_per_part = 5120\n",
            "multipart_chunks_per_part = 32\nmax_proxied_chunks_per_part = 16\n",
        ] {
            assert!(
                Config::from_toml_and_secrets(&base(bad), minimal_secrets()).is_err(),
                "expected config error for: {bad:?}"
            );
        }

        // Reject max_proxied_chunks_per_part exceeding S3 store provider_max_chunks_per_part (R2 = 5114)
        let pq = lifecontext_types::validated::test_pq_age_recipient(42);
        let sid = StoreId::now_v7().to_string();
        let over_r2 = base_toml(&format!(
            r#"
[files]
default_store = "my_r2"
max_proxied_chunks_per_part = 5115
{}
"#,
            s3_store_block(
                "my_r2",
                "https://acct.r2.cloudflarestorage.com",
                "bkt",
                "prod",
                &sid,
                &pq
            )
        ));
        assert!(
            Config::from_toml_and_secrets(&over_r2, s3_test_secrets(&["my_r2"]))
                .err()
                .is_some_and(|e| e.to_string().contains("provider ceiling"))
        );

        Ok(())
    }

    fn local_enc_store_block(
        name: &str,
        blob_dir: &str,
        store_id: &str,
        recipient: &str,
        policy: &str,
    ) -> String {
        let commitment = "0123456789abcdef".repeat(4);
        format!(
            r#"
[files.stores.{name}]
type = "local"
blob_dir = "{blob_dir}"

[files.stores.{name}.encryption]
mode = "encrypted"
store_id = "{store_id}"
recipient_policy = "{policy}"
active_gen = 1
min_next_gen = 2
generations = [
  {{ id = 1, commitment = "{commitment}" }},
]
recipients = [
  "{recipient}",
]
"#
        )
    }

    fn local_enc_test_secrets(stores: &[&str]) -> RuntimeSecrets {
        let mut secrets = minimal_secrets();
        for name in stores {
            let store_name = StoreName::try_new(*name).unwrap_or_else(|_| unreachable!());
            secrets.store_secrets.insert(
                store_name,
                StoreSecrets {
                    s3: None,
                    identities: Some(SecretString::from("AGE-SECRET-KEY-PQ-1LOCAL".to_string())),
                    identities_path: None,
                },
            );
        }
        secrets
    }

    #[test]
    fn local_encrypted_store_parses_capabilities_and_multiplicity() -> anyhow::Result<()> {
        let pq1 = lifecontext_types::validated::test_pq_age_recipient(51);
        let pq2 = lifecontext_types::validated::test_pq_age_recipient(52);
        let classical = lifecontext_types::validated::test_classical_age_recipient(53);
        let id1 = StoreId::now_v7().to_string();
        let id2 = StoreId::now_v7().to_string();
        let id3 = StoreId::now_v7().to_string();
        let id4 = StoreId::now_v7().to_string();

        // 1. Fresh deployment naming its single LocalEncrypted store "local" with omitted default_store
        let fresh_local_enc = format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com"
client_id = "lc"
{}
"#,
            local_enc_store_block(
                "local",
                "/var/lib/lifecontext/blobs-enc",
                &id1,
                &pq1,
                "pq-required"
            )
        );
        let fresh_cfg =
            Config::from_toml_and_secrets(&fresh_local_enc, local_enc_test_secrets(&["local"]))?;
        assert_eq!(fresh_cfg.files.default_store.as_str(), "local");
        assert!(fresh_cfg.files.legacy_cas_store().is_none());
        let local_name = StoreName::try_new("local")?;
        let default_store_cfg = fresh_cfg
            .files
            .default_store_config()
            .context("default store")?;
        assert!(matches!(default_store_cfg, StoreConfig::LocalEncrypted(_)));
        assert!(default_store_cfg.encryption().is_some());
        assert_eq!(
            default_store_cfg.local_root(),
            Some(Path::new("/var/lib/lifecontext/blobs-enc"))
        );
        assert!(!default_store_cfg.uses_legacy_cas());
        assert!(default_store_cfg.is_encrypted());
        assert!(default_store_cfg.is_writable());
        assert!(!default_store_cfg.supports_resumable_uploads());
        assert!(fresh_cfg.files.local_encrypted_store(&local_name).is_some());
        assert!(fresh_cfg.files.s3_store(&local_name).is_none());
        assert!(fresh_cfg.files.s3_store_names().is_empty());
        assert_eq!(
            fresh_cfg.files.encrypted_store_names(),
            vec![local_name.clone()]
        );

        // 2. Mixed deployment: 1 LocalCas + 2 LocalEncrypted (1 writable + 1 legacy-read-only) + 1 S3Encrypted
        let mixed_toml = format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com"
client_id = "lc"

[files]
default_store = "enc_a"

[files.stores.local]
type = "local"
blob_dir = "/tmp/lc-mixed-cas"
{}
{}
{}
"#,
            local_enc_store_block("enc_a", "/tmp/lc-mixed-enc-a", &id1, &pq1, "pq-required"),
            local_enc_store_block(
                "enc_ro",
                "/tmp/lc-mixed-enc-ro",
                &id2,
                &classical,
                "legacy-read-only"
            ),
            s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id3, &pq2),
        );
        let mut secrets = s3_test_secrets(&["myb2"]);
        for name in ["enc_a", "enc_ro"] {
            secrets.store_secrets.insert(
                StoreName::try_new(name)?,
                StoreSecrets {
                    s3: None,
                    identities: Some(SecretString::from("AGE-SECRET-KEY-PQ-1TEST".to_string())),
                    identities_path: None,
                },
            );
        }
        let cfg = Config::from_toml_and_secrets(&mixed_toml, secrets)?;
        assert_eq!(cfg.files.stores.len(), 4);

        let local_cas = cfg
            .files
            .store(&StoreName::try_new("local")?)
            .context("local")?;
        assert!(local_cas.uses_legacy_cas());
        assert!(!local_cas.is_encrypted());
        assert!(local_cas.is_writable());
        assert!(!local_cas.supports_resumable_uploads());
        assert_eq!(local_cas.local_root(), Some(Path::new("/tmp/lc-mixed-cas")));
        assert!(local_cas.encryption().is_none());

        let enc_ro = cfg
            .files
            .store(&StoreName::try_new("enc_ro")?)
            .context("enc_ro")?;
        assert!(!enc_ro.uses_legacy_cas());
        assert!(enc_ro.is_encrypted());
        assert!(!enc_ro.is_writable());
        assert!(!enc_ro.supports_resumable_uploads());

        let s3 = cfg
            .files
            .store(&StoreName::try_new("myb2")?)
            .context("myb2")?;
        assert!(!s3.uses_legacy_cas());
        assert!(s3.is_encrypted());
        assert!(s3.is_writable());
        assert!(s3.supports_resumable_uploads());
        assert!(s3.local_root().is_none());

        let local_list: Vec<(&str, &Path, bool)> = cfg
            .files
            .local_stores()
            .map(|(n, p, enc)| (n.as_str(), p, enc))
            .collect();
        assert_eq!(
            local_list,
            vec![
                ("enc_a", Path::new("/tmp/lc-mixed-enc-a"), true),
                ("enc_ro", Path::new("/tmp/lc-mixed-enc-ro"), true),
                ("local", Path::new("/tmp/lc-mixed-cas"), false),
            ]
        );
        let enc_store_names = cfg.files.encrypted_store_names();
        let enc_names: Vec<&str> = enc_store_names.iter().map(StoreName::as_str).collect();
        assert_eq!(enc_names, vec!["enc_a", "enc_ro", "myb2"]);
        assert_eq!(cfg.files.s3_store_names().len(), 1);
        assert_eq!(cfg.files.local_encrypted_store_names().len(), 2);

        // 3. Reject legacy-read-only LocalEncrypted as default_store
        let ro_default = format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com"
client_id = "lc"
[files]
default_store = "enc_ro"
{}
"#,
            local_enc_store_block(
                "enc_ro",
                "/tmp/lc-ro-default",
                &id4,
                &classical,
                "legacy-read-only"
            )
        );
        assert!(
            Config::from_toml_and_secrets(&ro_default, local_enc_test_secrets(&["enc_ro"]))
                .err()
                .is_some_and(|e| e.to_string().contains("legacy-read-only"))
        );

        Ok(())
    }

    fn wrap_files_toml(files_body: &str) -> String {
        format!(
            "[server]\npublic_base_url = \"https://ctx.example.com\"\n\
             [auth.provider]\nid = \"rauthy\"\nissuer = \"https://id.example.com\"\nclient_id = \"lc\"\n{files_body}\n"
        )
    }

    fn local_enc_toml(
        store_name: &str,
        blob_dir: &str,
        sid: &str,
        recipient: &str,
        policy: &str,
    ) -> String {
        wrap_files_toml(&format!(
            "[files]\ndefault_store = \"{store_name}\"\n{}",
            local_enc_store_block(store_name, blob_dir, sid, recipient, policy)
        ))
    }

    #[test]
    fn local_encrypted_rejects_mode_none_relative_path_and_max_blob_overflow() -> anyhow::Result<()>
    {
        let pq = lifecontext_types::validated::test_pq_age_recipient(61);
        let sid = StoreId::now_v7().to_string();
        let commitment = "0123456789abcdef".repeat(4);

        let cases: [(&str, String, RuntimeSecrets, Option<&str>); 6] = [
            (
                "encryption.mode = none",
                wrap_files_toml(&format!(
                    "[files]\ndefault_store = \"local_enc\"\n\
                     [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-mode-none\"\n\
                     [files.stores.local_enc.encryption]\nmode = \"none\"\nrecipients = [\"{pq}\"]"
                )),
                local_enc_test_secrets(&["local_enc"]),
                None,
            ),
            (
                "missing encryption.mode",
                wrap_files_toml(&format!(
                    "[files]\ndefault_store = \"local_enc\"\n\
                     [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-no-mode\"\n\
                     [files.stores.local_enc.encryption]\nstore_id = \"{sid}\"\nactive_gen = 1\n\
                     min_next_gen = 2\ngenerations = [{{ id = 1, commitment = \"{commitment}\" }}]\n\
                     recipients = [\"{pq}\"]"
                )),
                local_enc_test_secrets(&["local_enc"]),
                None,
            ),
            (
                "relative blob_dir",
                local_enc_toml("local_enc", "relative/blobs-enc", &sid, &pq, "pq-required"),
                local_enc_test_secrets(&["local_enc"]),
                Some("absolute path"),
            ),
            (
                "missing blob_dir",
                wrap_files_toml(&format!(
                    "[files]\ndefault_store = \"local_enc\"\n\
                     [files.stores.local_enc]\ntype = \"local\"\n\
                     [files.stores.local_enc.encryption]\nmode = \"encrypted\"\nstore_id = \"{sid}\"\n\
                     active_gen = 1\nmin_next_gen = 2\n\
                     generations = [{{ id = 1, commitment = \"{commitment}\" }}]\n\
                     recipients = [\"{pq}\"]"
                )),
                local_enc_test_secrets(&["local_enc"]),
                Some("blob_dir is required"),
            ),
            (
                "max_blob_bytes LCB2 overflow",
                wrap_files_toml(&format!(
                    "[files]\ndefault_store = \"local_enc\"\nmax_blob_bytes = 9223372036854775807\n{}",
                    local_enc_store_block(
                        "local_enc",
                        "/tmp/lc-overflow",
                        &sid,
                        &pq,
                        "pq-required"
                    )
                )),
                local_enc_test_secrets(&["local_enc"]),
                Some("LCB2 maximum"),
            ),
            (
                "missing age identities in strict mode",
                local_enc_toml("local_enc", "/tmp/lc-missing-id", &sid, &pq, "pq-required"),
                minimal_secrets(),
                Some("missing age private identities"),
            ),
        ];

        for (label, toml, secrets, expected_substr) in cases {
            let err = Config::from_toml_and_secrets(&toml, secrets)
                .err()
                .with_context(|| format!("expected rejection for {label}"))?;
            if let Some(substr) = expected_substr {
                assert!(
                    err.to_string().contains(substr),
                    "case {label}: expected {substr:?} in {err}"
                );
            }
        }

        Ok(())
    }

    #[test]
    fn stage1_namespace_overlap_and_global_store_id_uniqueness() -> anyhow::Result<()> {
        let pq = lifecontext_types::validated::test_pq_age_recipient(71);
        let id_a = StoreId::now_v7().to_string();
        let id_b = StoreId::now_v7().to_string();

        let two_local_toml = |dir_a: &str, id1: &str, dir_b: &str, id2: &str| {
            wrap_files_toml(&format!(
                "[files]\ndefault_store = \"enc_a\"\n{}\n{}",
                local_enc_store_block("enc_a", dir_a, id1, &pq, "pq-required"),
                local_enc_store_block("enc_b", dir_b, id2, &pq, "pq-required"),
            ))
        };

        // 1. Duplicate store_id across LocalEncrypted + S3Encrypted rejected
        let dup_cross = wrap_files_toml(&format!(
            "[files]\ndefault_store = \"local_enc\"\n{}\n{}",
            local_enc_store_block("local_enc", "/tmp/lc-dup-local", &id_a, &pq, "pq-required"),
            s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id_a, &pq),
        ));
        let mut secrets = s3_test_secrets(&["myb2"]);
        secrets.store_secrets.insert(
            StoreName::try_new("local_enc")?,
            StoreSecrets {
                s3: None,
                identities: Some(SecretString::from("AGE-SECRET-KEY-PQ-1TEST".to_string())),
                identities_path: None,
            },
        );
        assert!(
            Config::from_toml_and_secrets(&dup_cross, secrets)
                .err()
                .is_some_and(|e| e.to_string().contains("duplicate encryption.store_id"))
        );

        // 2. Duplicate store_id across two LocalEncrypted stores rejected
        let dup_local = two_local_toml("/tmp/lc-dup-a", &id_a, "/tmp/lc-dup-b", &id_a);
        assert!(
            Config::from_toml_and_secrets(&dup_local, local_enc_test_secrets(&["enc_a", "enc_b"]))
                .err()
                .is_some_and(|e| e.to_string().contains("duplicate encryption.store_id"))
        );

        // 3. Lexical normalization: equal, trailing slash, .., and nested paths rejected; sibling allowed
        for (dir_a, dir_b, allowed) in [
            ("/tmp/lc-ov-same", "/tmp/lc-ov-same/", false),
            ("/tmp/lc-ov-dot/./x/../y", "/tmp/lc-ov-dot/y", false),
            ("/tmp/lc-ov-parent", "/tmp/lc-ov-parent/child", false),
            ("/tmp/lc-ov-parent/child", "/tmp/lc-ov-parent", false),
            ("/tmp/lc-ov-sib", "/tmp/lc-ov-sib2", true),
        ] {
            let toml = two_local_toml(dir_a, &id_a, dir_b, &id_b);
            let res =
                Config::from_toml_and_secrets(&toml, local_enc_test_secrets(&["enc_a", "enc_b"]));
            assert_eq!(
                res.is_ok(),
                allowed,
                "unexpected overlap result for ({dir_a}, {dir_b}): {res:?}"
            );
        }

        // 4. LocalCas + LocalEncrypted overlap rejected (equal & nested)
        let cas_overlap = wrap_files_toml(&format!(
            "[files]\ndefault_store = \"local_enc\"\n\
             [files.stores.local]\ntype = \"local\"\nblob_dir = \"/tmp/lc-cas-root\"\n{}",
            local_enc_store_block(
                "local_enc",
                "/tmp/lc-cas-root/encrypted",
                &id_a,
                &pq,
                "pq-required"
            ),
        ));
        assert!(
            Config::from_toml_and_secrets(&cas_overlap, local_enc_test_secrets(&["local_enc"]))
                .err()
                .is_some_and(|e| e.to_string().contains("equal or nested blob_dir"))
        );

        // 5. Deepest-existing-ancestor canonicalization through a symlinked parent detects overlap
        //    even when the leaf store directories do NOT exist yet (pre-`keys init`).
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let base = std::env::temp_dir().join(format!("lc-stage1-sym-{}", uuid::Uuid::now_v7()));
            let real_parent = base.join("real");
            let link_parent = base.join("link");
            fs::create_dir_all(&real_parent)?;
            symlink(&real_parent, &link_parent)?;

            let path_a = real_parent.join("not-created-yet");
            let path_b = link_parent.join("not-created-yet").join("nested");
            let toml = two_local_toml(
                &path_a.display().to_string(),
                &id_a,
                &path_b.display().to_string(),
                &id_b,
            );
            let res =
                Config::from_toml_and_secrets(&toml, local_enc_test_secrets(&["enc_a", "enc_b"]));
            let _ = fs::remove_dir_all(&base);
            assert!(
                res.err()
                    .is_some_and(|e| e.to_string().contains("equal or nested blob_dir")),
                "symlinked ancestor overlap must be caught pre-init"
            );
        }

        // 6. Case sensitivity helper check
        assert!(local_paths_overlap_with_case(
            Path::new("/Var/Lib/Blobs"),
            Path::new("/var/lib/blobs/sub"),
            true
        ));
        assert!(!local_paths_overlap_with_case(
            Path::new("/Var/Lib/Blobs"),
            Path::new("/var/lib/blobs/sub"),
            false
        ));

        Ok(())
    }

    #[test]
    fn secret_resolution_single_s3_fallback_preserved_with_local_encrypted_and_cli_loaders()
    -> anyhow::Result<()> {
        let local_enc = StoreName::try_new("local_enc")?;
        let myb2 = StoreName::try_new("myb2")?;
        let pq = lifecontext_types::validated::test_pq_age_recipient(81);
        let id_local = StoreId::now_v7().to_string();
        let id_s3 = StoreId::now_v7().to_string();

        let env_map: HashMap<&str, &str> = HashMap::from([
            // Single-S3 fallback MUST still apply to myb2 even when local_enc is also encrypted!
            ("LIFECONTEXT_S3_ACCESS_KEY_ID", "AKIA-SINGLE-S3"),
            ("LIFECONTEXT_S3_SECRET_ACCESS_KEY", "SK-SINGLE-S3"),
            // Per-store identity for local_enc overrides shared LIFECONTEXT_BLOBS_IDENTITIES
            (
                "LIFECONTEXT_STORE_LOCAL_ENC_IDENTITIES_FILE",
                "/sec/local_id",
            ),
            ("LIFECONTEXT_BLOBS_IDENTITIES_FILE", "/sec/shared_id"),
        ]);
        let files_map: HashMap<&str, &str> = HashMap::from([
            ("/sec/local_id", "AGE-SECRET-KEY-PQ-1LOCALONLY\n"),
            ("/sec/shared_id", "AGE-SECRET-KEY-PQ-1SHARED\n"),
        ]);
        let lookup = |k: &str| env_map.get(k).map(|v| (*v).to_string());
        let read_f = |p: &str| {
            files_map
                .get(p)
                .map(|v| (*v).to_string())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not found"))
        };

        let resolved = resolve_all_store_secrets(
            std::slice::from_ref(&myb2),
            &[local_enc.clone(), myb2.clone()],
            lookup,
            read_f,
        )?;
        let local_sec = resolved.get(&local_enc).context("local_enc secrets")?;
        assert!(
            local_sec.s3.is_none(),
            "LocalEncrypted must never receive S3 credentials"
        );
        assert_eq!(
            local_sec
                .identities
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("AGE-SECRET-KEY-PQ-1LOCALONLY")
        );
        assert_eq!(
            local_sec.identities_path,
            Some(PathBuf::from("/sec/local_id"))
        );

        let s3_sec = resolved.get(&myb2).context("myb2 secrets")?;
        let s3_creds = s3_sec
            .s3
            .as_ref()
            .context("single-S3 fallback must still work with LocalEncrypted present")?;
        assert_eq!(s3_creds.access_key_id.expose_secret(), "AKIA-SINGLE-S3");
        assert_eq!(
            s3_sec.identities.as_ref().map(ExposeSecret::expose_secret),
            Some("AGE-SECRET-KEY-PQ-1SHARED")
        );

        // Full TOML with 1 LocalEncrypted + 1 S3Encrypted
        let strict_toml = wrap_files_toml(&format!(
            "[files]\ndefault_store = \"local_enc\"\n{}\n{}",
            local_enc_store_block(
                "local_enc",
                "/tmp/lc-cli-enc",
                &id_local,
                &pq,
                "pq-required"
            ),
            s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id_s3, &pq),
        ));

        let deny_read = |_p: &str| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "must not read",
            ))
        };

        // blobs CLI with require_identities=false (gc-blobs) succeeds without reading any identity files
        let gc_cfg = Config::from_toml_for_blobs_cli_with_env(
            &strict_toml,
            "postgres://context@localhost/context",
            false,
            None,
            lookup,
            deny_read,
        )?;
        assert!(gc_cfg.secrets.store_identities(&local_enc).is_none());
        assert!(gc_cfg.secrets.store_identities(&myb2).is_none());
        assert!(gc_cfg.secrets.s3_credentials(&myb2).is_some());

        // blobs CLI with require_identities=true loads identities for BOTH local_enc and myb2
        let verify_cfg = Config::from_toml_for_blobs_cli_with_env(
            &strict_toml,
            "postgres://context@localhost/context",
            true,
            None,
            lookup,
            read_f,
        )?;
        assert_eq!(
            verify_cfg
                .secrets
                .store_identities(&local_enc)
                .map(ExposeSecret::expose_secret),
            Some("AGE-SECRET-KEY-PQ-1LOCALONLY")
        );
        assert_eq!(
            verify_cfg
                .secrets
                .store_identities(&myb2)
                .map(ExposeSecret::expose_secret),
            Some("AGE-SECRET-KEY-PQ-1SHARED")
        );

        // Unified strict CLI loader for LocalEncrypted (no S3 creds needed)
        let local_cli = Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &local_enc,
            true,
            lookup,
            read_f,
        )?;
        assert!(matches!(
            local_cli.target,
            EncryptedStoreCliTarget::Local(_)
        ));
        assert_eq!(
            local_cli
                .identities
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("AGE-SECRET-KEY-PQ-1LOCALONLY")
        );

        // Unified strict CLI loader with load_identities=false never touches identity files
        let local_cli_no_id = Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &local_enc,
            false,
            lookup,
            deny_read,
        )?;
        assert!(local_cli_no_id.identities.is_none());
        assert!(local_cli_no_id.identities_path.is_none());

        // Unified strict CLI loader for S3Encrypted (single-S3 fallback still works!)
        let s3_cli = Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &myb2,
            true,
            lookup,
            read_f,
        )?;
        assert!(matches!(s3_cli.target, EncryptedStoreCliTarget::S3 { .. }));

        // Pre-init LocalEncrypted bootstrap loader for `keys init` and `keys inspect` and `local-qualify`
        let pre_init_toml = format!(
            "[files]\ndefault_store = \"local_enc\"\n\
             [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-pre-init-enc\"\n\
             [files.stores.local_enc.encryption]\nmode = \"encrypted\"\n\
             recipient_policy = \"pq-required\"\nrecipients = [\"{pq}\"]\n"
        );
        let no_files = |_: &str| Err(io::Error::new(io::ErrorKind::NotFound, "no files"));
        let init_bundle = Config::from_toml_for_encrypted_keys_init_with_env(
            &pre_init_toml,
            &local_enc,
            |_| None,
            no_files,
        )?;
        assert!(matches!(
            init_bundle.target,
            EncryptedStoreCliTarget::Local(_)
        ));
        assert!(init_bundle.target.encryption().store_id.is_none());

        let inspect_bundle = Config::from_toml_for_encrypted_inspect_with_env(
            &pre_init_toml,
            &local_enc,
            |_| None,
            no_files,
        )?;
        assert!(matches!(
            inspect_bundle.target,
            EncryptedStoreCliTarget::Local(_)
        ));

        let qual = Config::from_toml_for_local_qualify(&pre_init_toml, &local_enc)?;
        assert!(qual.is_encrypted);
        assert_eq!(qual.blob_dir, PathBuf::from("/tmp/lc-pre-init-enc"));

        // local-qualify rejects S3 store
        assert!(Config::from_toml_for_local_qualify(&strict_toml, &myb2).is_err());

        // files-only strict loader works without any secrets
        let files_only = Config::from_toml_files_only(&strict_toml)?;
        assert_eq!(files_only.encrypted_store_names().len(), 2);

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn verify_runtime_prereqs_pre_mutation_downgrade_and_local_encrypted_checks()
    -> anyhow::Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let base = std::env::temp_dir().join(format!("lc-prereq-r007-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&base)?;

        let pq = lifecontext_types::validated::test_pq_age_recipient(91);
        let sid = StoreId::now_v7().to_string();

        // 1. LocalCas with real or dangling symlink `.lifecontext-store`, `keys`, or `blobs`
        //    MUST fail closed BEFORE any directory creation or chmod!
        for sentinel in [".lifecontext-store", "keys", "blobs"] {
            for dangling in [false, true] {
                let cas_dir = base.join(format!("cas-{sentinel}-{dangling}"));
                fs::create_dir_all(&cas_dir)?;
                // Intentionally set 0755 so we can verify verify_runtime_prereqs does NOT chmod it!
                fs::set_permissions(&cas_dir, fs::Permissions::from_mode(0o755))?;
                let entry = cas_dir.join(sentinel);
                if dangling {
                    symlink(base.join("does-not-exist-target"), &entry)?;
                } else if sentinel == ".lifecontext-store" {
                    fs::write(&entry, "{}")?;
                } else {
                    fs::create_dir_all(&entry)?;
                }

                let toml =
                    wrap_files_toml(&format!("[files]\nblob_dir = \"{}\"", cas_dir.display()));
                let cfg = Config::from_toml_and_secrets(&toml, minimal_secrets())?;
                let err = cfg
                    .verify_runtime_prereqs()
                    .err()
                    .context("LocalCas downgrade sentinel must fail closed")?;
                assert!(
                    err.to_string().contains("encrypted-store entry"),
                    "unexpected error for {sentinel} (dangling={dangling}): {err}"
                );
                // Verify ZERO mutations occurred: no sha256/, no .tmp/, mode still 0755!
                assert!(!cas_dir.join("sha256").exists());
                assert!(!cas_dir.join(".tmp").exists());
                assert_eq!(
                    fs::metadata(&cas_dir)?.permissions().mode() & 0o777,
                    0o755,
                    "pre-mutation check must fail BEFORE chmod"
                );
            }
        }

        // 2. LocalEncrypted pointing to nonexistent directory fails closed and never creates it
        let missing_enc = base.join("missing-enc-root");
        let cfg_missing = Config::from_toml_and_secrets(
            &local_enc_toml(
                "local_enc",
                &missing_enc.display().to_string(),
                &sid,
                &pq,
                "pq-required",
            ),
            local_enc_test_secrets(&["local_enc"]),
        )?;
        assert!(
            cfg_missing
                .verify_runtime_prereqs()
                .err()
                .is_some_and(|e| e.to_string().contains("does not exist"))
        );
        assert!(
            !missing_enc.exists(),
            "serve must never auto-create LocalEncrypted root"
        );

        // 3. LocalEncrypted missing `.lifecontext-store` fails closed without creating marker
        let uninit_enc = base.join("uninit-enc-root");
        fs::create_dir_all(&uninit_enc)?;
        fs::set_permissions(&uninit_enc, fs::Permissions::from_mode(0o700))?;
        let cfg_uninit = Config::from_toml_and_secrets(
            &local_enc_toml(
                "local_enc",
                &uninit_enc.display().to_string(),
                &sid,
                &pq,
                "pq-required",
            ),
            local_enc_test_secrets(&["local_enc"]),
        )?;
        assert!(
            cfg_uninit
                .verify_runtime_prereqs()
                .err()
                .is_some_and(|e| e.to_string().contains(".lifecontext-store"))
        );
        assert!(!uninit_enc.join(".lifecontext-store").exists());

        // 4. LocalEncrypted containing `sha256` (both real dir and dangling symlink) fails closed
        for dangling in [false, true] {
            let enc_with_sha = base.join(format!("enc-with-sha-{dangling}"));
            fs::create_dir_all(&enc_with_sha)?;
            fs::set_permissions(&enc_with_sha, fs::Permissions::from_mode(0o700))?;
            let marker = enc_with_sha.join(".lifecontext-store");
            fs::write(&marker, "{}")?;
            fs::set_permissions(&marker, fs::Permissions::from_mode(0o600))?;
            if dangling {
                symlink(base.join("missing-sha-target"), enc_with_sha.join("sha256"))?;
            } else {
                fs::create_dir_all(enc_with_sha.join("sha256"))?;
            }
            let cfg = Config::from_toml_and_secrets(
                &local_enc_toml(
                    "local_enc",
                    &enc_with_sha.display().to_string(),
                    &sid,
                    &pq,
                    "pq-required",
                ),
                local_enc_test_secrets(&["local_enc"]),
            )?;
            assert!(
                cfg.verify_runtime_prereqs()
                    .err()
                    .is_some_and(|e| e.to_string().contains("sha256")),
                "LocalEncrypted with sha256 (dangling={dangling}) must fail closed"
            );
        }

        // 5. Properly initialized LocalEncrypted (0700 root, 0600 marker, 0400 identity file) passes,
        //    and overly permissive identity file (0644) fails!
        let valid_enc = base.join("valid-enc-root");
        fs::create_dir_all(&valid_enc)?;
        fs::set_permissions(&valid_enc, fs::Permissions::from_mode(0o700))?;
        let marker = valid_enc.join(".lifecontext-store");
        fs::write(&marker, "{}")?;
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600))?;
        let id_file = base.join("local-identities.key");
        fs::write(&id_file, "AGE-SECRET-KEY-PQ-1TEST")?;
        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o644))?;

        let valid_toml = local_enc_toml(
            "local_enc",
            &valid_enc.display().to_string(),
            &sid,
            &pq,
            "pq-required",
        );
        let mut sec = minimal_secrets();
        sec.store_secrets.insert(
            StoreName::try_new("local_enc")?,
            StoreSecrets {
                s3: None,
                identities: Some(SecretString::from("AGE-SECRET-KEY-PQ-1TEST".to_string())),
                identities_path: Some(id_file.clone()),
            },
        );
        let cfg_valid = Config::from_toml_and_secrets(&valid_toml, sec)?;
        assert!(
            cfg_valid
                .verify_runtime_prereqs()
                .err()
                .is_some_and(|e| e.to_string().contains("age identities file"))
        );

        fs::set_permissions(&id_file, fs::Permissions::from_mode(0o400))?;
        cfg_valid.verify_runtime_prereqs()?;
        // Confirm verify_runtime_prereqs did NOT create sha256/ inside LocalEncrypted
        assert!(!valid_enc.join("sha256").exists());

        // 6. Symlinked LocalEncrypted root fails closed
        let sym_root = base.join("sym-enc-root");
        symlink(&valid_enc, &sym_root)?;
        let cfg_sym = Config::from_toml_and_secrets(
            &local_enc_toml(
                "local_enc",
                &sym_root.display().to_string(),
                &sid,
                &pq,
                "pq-required",
            ),
            local_enc_test_secrets(&["local_enc"]),
        )?;
        assert!(
            cfg_sym
                .verify_runtime_prereqs()
                .err()
                .is_some_and(|e| e.to_string().contains("must not be a symlink"))
        );

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn external_as_default_scopes_validation() -> Result<()> {
        // Stock OIDC IdP mode: OIDC-only scopes_supported/required_scopes + canonical default_scopes.
        let valid_toml = r#"
[server]
public_base_url = "https://ctx.example.com"
allow_secrets = true

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
client_id = "lifecontext-console"
registration = "group"
allowed_groups = ["family"]

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "email", "groups"]
required_scopes = ["openid", "email", "groups"]
default_scopes = [
  "context:read",
  "context:write",
  "vault:read",
  "vault:write",
  "sharing:write",
  "sources:read",
  "sources:write",
]
"#;
        let cfg = Config::from_toml_and_secrets(valid_toml, minimal_secrets())?;
        assert_eq!(
            cfg.auth.external_as.scopes_supported,
            vec!["openid", "email", "groups"]
        );
        assert_eq!(
            cfg.auth.external_as.required_scopes,
            vec!["openid", "email", "groups"]
        );
        assert!(
            cfg.auth
                .external_as
                .default_scopes
                .has(AuthScope::ContextRead)
        );
        assert!(
            cfg.auth
                .external_as
                .default_scopes
                .has(AuthScope::VaultWrite)
        );
        assert!(
            cfg.auth
                .external_as
                .default_scopes
                .has(AuthScope::SourcesWrite)
        );
        assert!(!cfg.auth.external_as.default_scopes.is_console_full());

        // Reject console:full, OIDC protocol scopes, unknown scopes, and write-without-read.
        for bad in [
            r#"default_scopes = ["console:full"]"#,
            r#"default_scopes = ["openid"]"#,
            r#"default_scopes = ["unknown:scope"]"#,
            r#"default_scopes = ["context:write"]"#,
            r#"default_scopes = ["vault:write"]"#,
            r#"default_scopes = ["sharing:write"]"#,
            r#"default_scopes = ["sources:write"]"#,
        ] {
            let toml = format!(
                r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
client_id = "lifecontext-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["openid", "email", "groups"]
required_scopes = ["openid"]
{bad}
"#
            );
            assert!(
                Config::from_toml_and_secrets(&toml, minimal_secrets()).is_err(),
                "expected config error for {bad}"
            );
        }

        Ok(())
    }
}
