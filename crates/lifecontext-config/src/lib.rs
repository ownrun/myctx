mod auth;
mod cli_loaders;
mod defaults;
mod embeddings;
mod files;
mod prereqs;
mod secrets;
mod server;
#[cfg(test)]
mod tests;

use std::fs;

use anyhow::{Context, Result, bail};
use lifecontext_types::validated::StoreName;
use secrecy::ExposeSecret;
use serde::Deserialize;

use crate::auth::{RawAuthConfig, resolve_raw_auth};
use crate::defaults::{
    default_sources_max_initial_messages, default_sources_max_message_bytes,
    default_sources_max_sources_per_user, default_sources_poll_interval_secs,
    default_sources_poll_tick_secs,
};
use crate::files::{FilesValidationMode, RawFilesConfig, resolve_raw_files};
use crate::secrets::missing_s3_creds_message;
use crate::server::{RawServerConfig, resolve_raw_server};

pub use lifecontext_types::validated::{DbRole, Username};

pub use auth::{
    AuthConfig, ClientAuthMethod, DEFAULT_OIDC_PROVIDER_ID, ExternalAsConfig, OidcProviderConfig,
    ProviderRegistrationMode, SessionsConfig,
};
pub use embeddings::{EmbeddingMode, EmbeddingsConfig};
pub use files::{
    DEFAULT_LOCAL_STORE_NAME, DEFAULT_MAX_OPEN_UPLOADS_PER_USER,
    DEFAULT_MAX_PROXIED_CHUNKS_PER_PART, DEFAULT_MULTIPART_CHUNKS_PER_PART,
    DEFAULT_MULTIPART_SESSION_TTL_SECS, DEFAULT_S3_CONNECT_TIMEOUT_SECS,
    DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES, DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
    DEFAULT_S3_REQUEST_TIMEOUT_SECS, DEFAULT_UPLOAD_CUTOFF_BYTES, EncryptedStoreBootstrapConfig,
    EncryptedStoreCliConfig, EncryptedStoreCliTarget, EncryptionMode, FilesConfig,
    GenerationConfig, LOCAL_STORE_MARKER_FILE, LocalCasConfig, LocalEncryptedConfig,
    LocalStoreQualifyConfig, MAX_IDENTITIES_BYTES, MAX_MULTIPART_CHUNKS_PER_PART,
    MAX_MULTIPART_SESSION_TTL_SECS, MAX_STORE_RECIPIENTS, MAX_UPLOAD_CUTOFF_BYTES,
    MIN_MULTIPART_CHUNKS_PER_PART, MIN_MULTIPART_SESSION_TTL_SECS, RecipientPolicy, S3SseMode,
    S3StoreBootstrapConfig, S3StoreCliConfig, S3StoreConfig, StoreConfig, StoreEncryptionConfig,
};
pub use prereqs::{
    check_local_cas_no_encrypted_artifacts, check_local_encrypted_no_cas_artifacts,
    check_owner_only_file_mode, verify_s3_credentials_file_modes,
};
pub use secrets::{
    RuntimeSecrets, S3Credentials, StoreSecrets, normalize_database_url, parse_32_byte_key,
};
pub use server::{
    DEFAULT_ALLOWED_ORIGINS, OriginsBase, ServerConfig, ServerOriginsConfig, sanitize_actor,
};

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

#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub auth: AuthConfig,
    pub files: FilesConfig,
    pub sources: SourcesConfig,
    pub embeddings: EmbeddingsConfig,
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
            raw.embeddings,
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

    fn from_raw_and_secrets(
        raw: RawConfig,
        secrets: RuntimeSecrets,
        files_mode: FilesValidationMode,
    ) -> Result<Self> {
        let server = resolve_raw_server(raw.server)?;
        let auth = resolve_raw_auth(raw.auth)?;
        let files = resolve_raw_files(raw.files, files_mode)?;
        Self::from_parts(
            server,
            auth,
            files,
            raw.sources,
            raw.embeddings,
            secrets,
            files_mode,
        )
    }

    fn from_parts(
        server: ServerConfig,
        auth: AuthConfig,
        files: FilesConfig,
        sources: SourcesConfig,
        embeddings: EmbeddingsConfig,
        secrets: RuntimeSecrets,
        files_mode: FilesValidationMode,
    ) -> Result<Self> {
        let mut cfg = Self {
            server,
            auth,
            files,
            sources,
            embeddings,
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
        self.embeddings.validate()?;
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
}
