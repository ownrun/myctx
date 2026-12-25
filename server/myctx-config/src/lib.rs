mod auth;
mod cli_loaders;
mod defaults;
mod duration;
mod embeddings;
mod files;
mod prereqs;
mod quotas;
mod secrets;
mod server;
#[cfg(test)]
mod tests;

use std::fs;
use std::time::Duration;

use anyhow::{Context, Result};
pub use auth::{
    AuthConfig, ClientAuthMethod, DEFAULT_OIDC_PROVIDER_ID, ExternalAsConfig, OidcProviderConfig,
    ProviderRegistrationMode, SessionsConfig,
};
pub use duration::parse_config_duration;
pub use embeddings::{BgeM3Host, EmbeddingBackend, EmbeddingMode, EmbeddingsConfig};
pub use files::{
    DEFAULT_LOCAL_STORE_NAME, DEFAULT_MAX_OPEN_UPLOADS_PER_USER,
    DEFAULT_MAX_PROXIED_CHUNKS_PER_PART, DEFAULT_MULTIPART_CHUNKS_PER_PART,
    DEFAULT_MULTIPART_SESSION_TTL, DEFAULT_S3_CONNECT_TIMEOUT,
    DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES, DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
    DEFAULT_S3_REQUEST_TIMEOUT, DEFAULT_UPLOAD_CUTOFF_BYTES, EncryptedStoreBootstrapConfig,
    EncryptedStoreCliConfig, EncryptedStoreCliTarget, EncryptionMode, FilesConfig,
    GenerationConfig, LOCAL_STORE_MARKER_FILE, LocalEncryptedConfig, LocalPlaintextConfig,
    LocalStoreQualifyConfig, MAX_IDENTITIES_BYTES, MAX_MULTIPART_CHUNKS_PER_PART,
    MAX_MULTIPART_SESSION_TTL, MAX_STORE_RECIPIENTS, MAX_UPLOAD_CUTOFF_BYTES,
    MIN_MULTIPART_CHUNKS_PER_PART, MIN_MULTIPART_SESSION_TTL, RecipientPolicy, S3SseMode,
    S3StoreBootstrapConfig, S3StoreCliConfig, S3StoreConfig, StoreConfig, StoreEncryptionConfig,
};
use myctx_types::validated::StoreName;
pub use myctx_types::validated::{DbRole, Username};
pub use prereqs::{
    check_local_encrypted_no_cas_artifacts, check_local_plaintext_no_encrypted_artifacts,
    check_owner_only_file_mode, verify_s3_credentials_file_modes,
};
pub use quotas::{QuotaLimits, QuotaPeriod, QuotasConfig};
use secrecy::ExposeSecret;
pub use secrets::{
    RuntimeSecrets, S3Credentials, StoreSecrets, load_secrets_key_from_env, normalize_database_url,
    parse_32_byte_key,
};
use serde::Deserialize;
pub use server::{
    DEFAULT_ALLOWED_ORIGINS, OriginsBase, ServerConfig, ServerOriginsConfig, sanitize_actor,
};

use crate::auth::{RawAuthConfig, resolve_raw_auth};
use crate::defaults::{
    default_sources_max_initial_messages, default_sources_max_message_bytes,
    default_sources_max_sources_per_user, default_sources_poll_interval, default_sources_poll_tick,
};
use crate::duration::deserialize_duration;
use crate::files::{FilesValidationMode, RawFilesConfig, resolve_raw_files};
use crate::secrets::missing_s3_creds_message;
use crate::server::{RawServerConfig, resolve_raw_server};

/// Primary default configuration file path when `MYCTX_CONFIG` is unset.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/myctx/config.toml";

/// Resolve the active configuration file path (`MYCTX_CONFIG`, falling back to
/// `/etc/myctx/config.toml`).
pub fn resolve_config_path() -> String {
    resolve_config_path_with(|var| std::env::var(var).ok(), DEFAULT_CONFIG_PATH)
}

fn resolve_config_path_with<F>(lookup_var: F, default_path: &str) -> String
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(val) = lookup_var("MYCTX_CONFIG") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    default_path.to_string()
}

#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub auth: AuthConfig,
    pub files: FilesConfig,
    pub sources: SourcesConfig,
    pub embeddings: EmbeddingsConfig,
    pub quotas: QuotasConfig,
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
    #[serde(default)]
    embeddings: EmbeddingsConfig,
    #[serde(default)]
    quotas: QuotasConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcesConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(
        default = "default_sources_poll_tick",
        deserialize_with = "deserialize_duration"
    )]
    pub poll_tick: Duration,
    #[serde(
        default = "default_sources_poll_interval",
        deserialize_with = "deserialize_duration"
    )]
    pub default_poll_interval: Duration,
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
            poll_tick: default_sources_poll_tick(),
            default_poll_interval: default_sources_poll_interval(),
            max_message_bytes: default_sources_max_message_bytes(),
            max_initial_messages: default_sources_max_initial_messages(),
            max_sources_per_user: default_sources_max_sources_per_user(),
            allowed_private_hosts: Vec::new(),
        }
    }
}

struct ConfigToml {
    source: String,
    contents: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigReadError {
    #[error("MYCTX_CONFIG_TOML is empty")]
    EmptyInline,
    #[error("MYCTX_CONFIG_TOML must be UTF-8")]
    NonUnicodeInline,
    #[error("failed to read config file {path}")]
    File {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

impl Config {
    fn read_config_toml() -> Result<ConfigToml, ConfigReadError> {
        Self::read_config_from(std::env::var("MYCTX_CONFIG_TOML"), resolve_config_path())
    }

    fn read_config_from(
        inline: Result<String, std::env::VarError>,
        config_path: String,
    ) -> Result<ConfigToml, ConfigReadError> {
        match inline {
            Ok(value) if value.trim().is_empty() => Err(ConfigReadError::EmptyInline),
            Ok(contents) => Ok(ConfigToml {
                source: "MYCTX_CONFIG_TOML".to_string(),
                contents,
            }),
            Err(std::env::VarError::NotUnicode(_)) => Err(ConfigReadError::NonUnicodeInline),
            Err(std::env::VarError::NotPresent) => match fs::read_to_string(&config_path) {
                Ok(contents) => Ok(ConfigToml {
                    source: config_path,
                    contents,
                }),
                Err(source) => Err(ConfigReadError::File {
                    path: config_path,
                    source,
                }),
            },
        }
    }

    fn read_raw() -> Result<RawConfig> {
        let ConfigToml { source, contents } = Self::read_config_toml()?;
        toml::from_str(&contents)
            .with_context(|| format!("failed to parse configuration from {source}"))
    }

    /// Resolve the health check address without loading runtime credentials.
    pub fn configured_bind_addr() -> Result<std::net::SocketAddr> {
        Ok(resolve_raw_server(Self::read_raw()?.server)?.bind_addr)
    }

    /// Read the server's protected-input policy without loading unrelated credentials.
    pub fn embedding_secrets_enabled() -> Result<bool> {
        Ok(resolve_raw_server(Self::read_raw()?.server)?.allow_secrets)
    }

    pub fn load_from_env() -> Result<Self> {
        let raw = Self::read_raw()?;
        Self::resolve(raw, FilesValidationMode::Strict, |auth, files| {
            RuntimeSecrets::load_from_env_for_auth_and_stores(
                auth,
                &files.s3_store_names(),
                &files.encrypted_store_names(),
            )
        })
    }

    pub fn from_toml_and_secrets(toml_str: &str, secrets: RuntimeSecrets) -> Result<Self> {
        let raw: RawConfig = toml::from_str(toml_str).context("failed to parse config.toml")?;
        Self::resolve(raw, FilesValidationMode::Strict, |_, _| Ok(secrets))
    }

    /// Parse and validate `config.toml` in bootstrap mode (permitting encrypted stores without `store_id` / `generations`).
    pub fn from_toml_and_secrets_bootstrap(
        toml_str: &str,
        secrets: RuntimeSecrets,
    ) -> Result<Self> {
        let raw: RawConfig = toml::from_str(toml_str).context("failed to parse config.toml")?;
        Self::resolve(raw, FilesValidationMode::Bootstrap, |_, _| Ok(secrets))
    }

    fn resolve(
        raw: RawConfig,
        files_mode: FilesValidationMode,
        load_secrets: impl FnOnce(&AuthConfig, &FilesConfig) -> Result<RuntimeSecrets>,
    ) -> Result<Self> {
        let server = resolve_raw_server(raw.server)?;
        let auth = resolve_raw_auth(raw.auth)?;
        let files = resolve_raw_files(raw.files, files_mode)?;
        let secrets = load_secrets(&auth, &files)?;
        let mut cfg = Self {
            server,
            auth,
            files,
            sources: raw.sources,
            embeddings: raw.embeddings,
            quotas: raw.quotas,
            secrets,
        };
        cfg.validate_and_normalize_with_store_policy(
            files_mode,
            files_mode == FilesValidationMode::Strict,
            None,
        )?;
        Ok(cfg)
    }

    fn validate_and_normalize_with_store_policy(
        &mut self,
        files_mode: FilesValidationMode,
        require_identities: bool,
        target_store: Option<&StoreName>,
    ) -> Result<()> {
        if self.server.db_max_connections == 0 || self.server.db_file_pool_connections == 0 {
            anyhow::bail!("database pool sizes must be >= 1");
        }
        if self.server.db_max_connections + self.server.db_file_pool_connections > 20 {
            anyhow::bail!(
                "db_max_connections ({}) + db_file_pool_connections ({}) exceeds proxy CONNECTION LIMIT 20",
                self.server.db_max_connections,
                self.server.db_file_pool_connections
            );
        }

        if self.files.max_direct_upload_bytes > self.server.mcp_max_request_body_bytes {
            anyhow::bail!(
                "files.max_direct_upload_bytes ({}) must be <= server.mcp_max_request_body_bytes ({})",
                self.files.max_direct_upload_bytes,
                self.server.mcp_max_request_body_bytes
            );
        }

        // Enforce runtime S3 credentials (S3Encrypted only) & age identities (ALL encrypted stores) in strict mode.
        let s3_names = self.files.s3_store_names();
        let single_s3 = s3_names.len() == 1;
        s3_names.iter().try_for_each(|name| {
            if let Some(filter) = target_store
                && name != filter
            {
                return anyhow::Ok(());
            }
            if self.secrets.s3_credentials(name).is_none() {
                anyhow::bail!("{}", missing_s3_creds_message(name, single_s3));
            }
            anyhow::Ok(())
        })?;
        if files_mode == FilesValidationMode::Strict && require_identities {
            self.files.encrypted_store_names().into_iter().try_for_each(|name| {
                if let Some(filter) = target_store
                    && &name != filter
                {
                    return anyhow::Ok(());
                }
                let Some(identities) = self.secrets.store_identities(&name) else {
                    let upper = name.env_suffix();
                    anyhow::bail!(
                        "missing age private identities for encrypted store {name:?}: set MYCTX_STORE_{upper}_IDENTITIES_FILE (or MYCTX_BLOBS_IDENTITIES_FILE)"
                    );
                };
                if identities.expose_secret().len() > MAX_IDENTITIES_BYTES {
                    anyhow::bail!(
                        "age identities for store {name:?} exceed maximum size of {MAX_IDENTITIES_BYTES} bytes"
                    );
                }
                anyhow::Ok(())
            })?;
        }

        if self.sources.poll_tick < Duration::from_secs(10) {
            anyhow::bail!("sources.poll_tick must be >= 10s");
        }
        if !(Duration::from_secs(60)..=Duration::from_secs(86_400))
            .contains(&self.sources.default_poll_interval)
        {
            anyhow::bail!("sources.default_poll_interval must be between 1m and 24h");
        }
        if self.sources.max_message_bytes < 64 * 1024 {
            anyhow::bail!("sources.max_message_bytes must be >= 65536");
        }
        if self.sources.max_initial_messages == 0 || self.sources.max_initial_messages > 500 {
            anyhow::bail!("sources.max_initial_messages must be between 1 and 500");
        }
        if self.sources.max_sources_per_user == 0 || self.sources.max_sources_per_user > 100 {
            anyhow::bail!("sources.max_sources_per_user must be between 1 and 100");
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
}
