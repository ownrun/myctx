//! What is set, is it valid, and which stores and models does it name?
//!
//! Never knows: Requests, the database and the rights of its owner.
//!
//! A program reads the settings and the secrets when it starts. A wrong value is an error. The program then gives every
//! other crate only its own options, so that no crate sees the secrets of another one.

mod auth;
mod cli_loaders;
mod defaults;
mod duration;
mod embeddings;
mod encrypted;
mod files;
mod limits;
mod old_variables;
mod prereqs;
mod quotas;
pub mod search;
mod secret_file;
mod secrets;
mod server;
pub mod stores;
#[cfg(test)]
mod tests;

use std::fs;
use std::io::Read as _;

use anyhow::{Context, Result};
pub use auth::{
    AuthConfig, ClientAuthMethod, DEFAULT_OIDC_PROVIDER_ID, ExternalAsConfig, OidcProviderConfig,
    ProviderRegistrationMode, SessionsConfig,
};
pub use duration::parse_config_duration;
pub use embeddings::EmbeddingsConfig;
pub use encrypted::{Delivered, KeyUser, KeyWait};
pub use files::{
    DEFAULT_LOCAL_STORE_NAME, DEFAULT_MAX_OPEN_UPLOADS_PER_USER,
    DEFAULT_MAX_PROXIED_CHUNKS_PER_PART, DEFAULT_MULTIPART_CHUNKS_PER_PART,
    DEFAULT_MULTIPART_SESSION_TTL, DEFAULT_S3_CONNECT_TIMEOUT,
    DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES, DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
    DEFAULT_S3_REQUEST_TIMEOUT, DEFAULT_UPLOAD_CUTOFF_BYTES, EncryptedStoreBootstrapConfig,
    EncryptedStoreCliConfig, EncryptedStoreCliTarget, EncryptionMode, FilesConfig,
    GenerationConfig, LocalEncryptedConfig, LocalPlaintextConfig, LocalStoreQualifyConfig,
    RecipientPolicy, S3SseMode, S3StoreBootstrapConfig, S3StoreCliConfig, S3StoreConfig,
    StoreConfig, StoreEncryptionConfig,
};
pub use limits::{FreshAuthTtl, InitialMessages, PollInterval, PoolConnections};
use myctx_age_keys::AgeIdentities;
use myctx_net_guard::Host;
use myctx_types::StoreName;
pub use myctx_types::{DbRole, Username};
pub use quotas::{QuotaLimits, QuotaPeriod, QuotasConfig};
pub use secret_file::read_secret_file;
pub use secrets::{
    RuntimeSecrets, load_main_key, load_store_identities, missing_main_key_file, refuse_old_name,
};
use serde::Deserialize;
use serde::de::{DeserializeOwned, IgnoredAny};
pub use server::{DEFAULT_ALLOWED_ORIGINS, OriginsBase, ServerConfig, ServerOriginsConfig};

use crate::auth::{RawAuthConfig, resolve_raw_auth};
use crate::defaults::{
    default_connectors_max_connected_accounts_per_user, default_connectors_max_initial_messages,
    default_connectors_max_message_bytes, default_connectors_poll_interval,
    default_worker_poll_interval,
};
use crate::embeddings::{RawEmbeddingsConfig, resolve_raw_embeddings};
use crate::encrypted::RawSecrets;
use crate::files::{FilesValidationMode, RawFilesConfig, resolve_raw_files};
use crate::limits::{ConnectedAccountsPerUser, MessageBytes, WorkerPollInterval};
use crate::old_variables::refuse_old_variables;
use crate::secrets::SecretSetting;
use crate::server::{RawServerConfig, resolve_raw_server};

/// Primary default configuration file path when `MYCTX_CONFIG` is unset.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/myctx/config.toml";

/// Resolve the active configuration file path (`MYCTX_CONFIG`, falling back to
/// `/etc/myctx/config.toml`).
pub fn resolve_config_path() -> String {
    or_default_path(chosen_config_path(|var| std::env::var(var).ok()))
}

/// Our image sets no path and depends on this one.
fn or_default_path(chosen: Option<String>) -> String {
    chosen.unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_owned())
}

/// The path in `MYCTX_CONFIG`. Compose sets a variable without a value to an empty one.
fn chosen_config_path(lookup_var: impl Fn(&str) -> Option<String>) -> Option<String> {
    lookup_var("MYCTX_CONFIG")
        .map(|path| path.trim().to_owned())
        .filter(|path| !path.is_empty())
}

#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub auth: AuthConfig,
    pub files: FilesConfig,
    pub connectors: ConnectorsConfig,
    pub worker: WorkerConfig,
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
    connectors: Option<ConnectorsConfig>,
    /// Older names of the same table. They still work.
    plugins: Option<ConnectorsConfig>,
    sources: Option<ConnectorsConfig>,
    #[serde(default)]
    worker: WorkerConfig,
    #[serde(default)]
    embeddings: RawEmbeddingsConfig,
    #[serde(default)]
    quotas: QuotasConfig,
    #[serde(default)]
    secrets: RawSecrets,
}

impl RawConfig {
    fn secrets(&mut self) -> Vec<&mut SecretSetting> {
        let mut secrets = self.server.secrets();
        secrets.extend(self.auth.secrets());
        secrets.extend(self.files.secrets());
        secrets.extend(self.embeddings.secrets());
        secrets
    }

    fn has_secret(&mut self) -> bool {
        any_readable(&self.secrets())
    }

    /// Without an encrypted part, no key is needed.
    fn open_names(&mut self, key: Option<&AgeIdentities>) -> Result<()> {
        let named = self.secrets.open(key)?;
        self.secrets()
            .into_iter()
            .for_each(|setting| setting.open(&named));
        Ok(())
    }
}

fn any_readable(secrets: &[&mut SecretSetting]) -> bool {
    secrets.iter().any(|secret| secret.is_readable())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorsConfig {
    /// Without a value, connected accounts are on as soon as the database has a key.
    pub enabled: Option<bool>,
    /// Older versions had it.
    poll_tick: Option<IgnoredAny>,
    #[serde(default = "default_connectors_poll_interval")]
    pub default_poll_interval: PollInterval,
    #[serde(default = "default_connectors_max_message_bytes")]
    pub max_message_bytes: MessageBytes,
    #[serde(default = "default_connectors_max_initial_messages")]
    pub max_initial_messages: InitialMessages,
    #[serde(
        default = "default_connectors_max_connected_accounts_per_user",
        alias = "max_plugins_per_user",
        alias = "max_sources_per_user"
    )]
    pub max_connected_accounts_per_user: ConnectedAccountsPerUser,
    #[serde(default)]
    pub allowed_private_hosts: Vec<Host>,
}

impl ConnectorsConfig {
    /// The database needs a key to keep their logins.
    pub fn are_on(&self, database_has_key: bool) -> bool {
        self.enabled.unwrap_or(database_has_key)
    }
}

impl Default for ConnectorsConfig {
    fn default() -> Self {
        Self {
            enabled: None,
            poll_tick: None,
            default_poll_interval: default_connectors_poll_interval(),
            max_message_bytes: default_connectors_max_message_bytes(),
            max_initial_messages: default_connectors_max_initial_messages(),
            max_connected_accounts_per_user: default_connectors_max_connected_accounts_per_user(),
            allowed_private_hosts: Vec::new(),
        }
    }
}

/// For the background jobs, in `myctx worker` and with `myctx serve --with-worker`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkerConfig {
    /// Between two looks into a queue when nothing is due.
    pub poll_interval: WorkerPollInterval,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            poll_interval: default_worker_poll_interval(),
        }
    }
}

/// The settings of connected accounts from the table with the new or an old name.
fn one_table(
    connectors: Option<ConnectorsConfig>,
    plugins: Option<ConnectorsConfig>,
    sources: Option<ConnectorsConfig>,
) -> Result<ConnectorsConfig> {
    let tables = [
        ("[connectors]", connectors),
        ("[plugins]", plugins),
        ("[sources]", sources),
    ];
    let mut found = tables
        .into_iter()
        .filter_map(|(name, table)| Some((name, table?)));
    let first = found.next();
    if let (Some((one, _)), Some((other, _))) = (&first, found.next()) {
        anyhow::bail!(
            "the configuration has both {one} and {other}. [plugins] and [sources] are old names of [connectors], so keep only one of them"
        );
    }
    let (name, connectors) = first.unwrap_or_else(|| ("[connectors]", ConnectorsConfig::default()));
    if connectors.poll_tick.is_some() {
        tracing::warn!(
            "poll_tick in {name} is ignored, so remove it. The worker has poll_interval in [worker]"
        );
    }
    Ok(connectors)
}

struct ConfigToml {
    source: String,
    contents: String,
    /// The rights of the file, if everybody on this machine can read it.
    open_mode: Option<u32>,
}

impl ConfigToml {
    fn read(path: &str) -> std::io::Result<Self> {
        let mut file = fs::File::open(path)?;
        #[cfg(unix)]
        let open_mode = {
            use std::os::unix::fs::PermissionsExt as _;
            Some(file.metadata()?.permissions().mode() & 0o777).filter(|mode| mode & 0o007 != 0)
        };
        #[cfg(not(unix))]
        let open_mode = None;
        let mut contents = String::new();
        file.read_to_string(&mut contents)?;
        Ok(Self {
            source: path.to_owned(),
            contents,
            open_mode,
        })
    }

    /// A group may read it, so that the server does not have to own its settings.
    fn refuse_open_secret(&self, has_secret: bool) -> Result<()> {
        if let Some(mode) = self.open_mode.filter(|_| has_secret) {
            anyhow::bail!(
                "{} has a secret, but everybody on this machine can use the file (mode {mode:04o}). Allow only the user or the group of myctx, for example with mode 0640",
                self.source
            );
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigReadError {
    #[error("MYCTX_CONFIG_TOML is empty")]
    EmptyInline,
    #[error("MYCTX_CONFIG_TOML must be UTF-8")]
    NonUnicodeInline,
    #[error(
        "MYCTX_CONFIG_TOML and MYCTX_CONFIG are both set. Remove MYCTX_CONFIG to use the settings in MYCTX_CONFIG_TOML, or remove MYCTX_CONFIG_TOML to use the file"
    )]
    TwoSources,
    #[error("failed to read config file {path}")]
    File {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// The error says where it is and leaves out the line, which can have a secret. `serde` can still repeat a single wrong
/// value, so a secret in the field of another setting is shown.
fn parse_toml<T: DeserializeOwned>(text: &str) -> Result<T> {
    toml::from_str(text).map_err(|mut err| {
        let place = err
            .span()
            .and_then(|span| text.get(..span.start))
            .map(|before| {
                let line = before.split('\n').count();
                let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
                format!("line {line}, column {column}")
            });
        err.set_input(None);
        let err = anyhow::Error::new(err);
        match place {
            Some(place) => err.context(place),
            None => err,
        }
    })
}

impl Config {
    fn read_config_toml() -> Result<ConfigToml, ConfigReadError> {
        Self::read_config_from(
            std::env::var("MYCTX_CONFIG_TOML"),
            chosen_config_path(|var| std::env::var(var).ok()),
        )
    }

    fn read_config_from(
        inline: Result<String, std::env::VarError>,
        chosen_path: Option<String>,
    ) -> Result<ConfigToml, ConfigReadError> {
        match inline {
            Ok(value) if value.trim().is_empty() => Err(ConfigReadError::EmptyInline),
            Ok(_) if chosen_path.is_some() => Err(ConfigReadError::TwoSources),
            Ok(contents) => Ok(ConfigToml {
                source: "MYCTX_CONFIG_TOML".to_string(),
                contents,
                open_mode: None,
            }),
            Err(std::env::VarError::NotUnicode(_)) => Err(ConfigReadError::NonUnicodeInline),
            Err(std::env::VarError::NotPresent) => {
                let path = or_default_path(chosen_path);
                ConfigToml::read(&path).map_err(|source| ConfigReadError::File { path, source })
            }
        }
    }

    /// With the names of secrets in the place of their values.
    fn read_closed() -> Result<RawConfig> {
        let config = Self::read_config_toml()?;
        let mut raw: RawConfig = parse_toml(&config.contents)
            .with_context(|| format!("failed to parse configuration from {}", config.source))?;
        config.refuse_open_secret(raw.has_secret())?;
        Ok(raw)
    }

    fn read_raw() -> Result<RawConfig> {
        let mut raw = Self::read_closed()?;
        raw.open_names(load_main_key()?.as_ref())?;
        Ok(raw)
    }

    /// Whether the server and the worker have to wait for the key before they can start.
    pub fn key_wait() -> Result<Option<KeyWait>> {
        refuse_old_variables()?;
        let raw = Self::read_closed()?;
        let wait = raw.secrets.key_wait(raw.server.bind_addr())?;
        anyhow::ensure!(
            wait.is_none() || load_main_key()?.is_none(),
            "[secrets] has wait_for_key_in, but MYCTX_MAIN_KEY or MYCTX_MAIN_KEY_FILE gives the key already. Remove one of them"
        );
        Ok(wait)
    }

    /// The settings with the key that somebody brought. It is the main key too.
    pub fn load_with_key(key: AgeIdentities) -> Result<Self> {
        let mut raw = Self::read_closed()?;
        raw.open_names(Some(&key))?;
        Self::resolve(raw, FilesValidationMode::Strict, |files| {
            let secrets = RuntimeSecrets::load_from_env_for_stores(&files.encrypted_stores())?;
            Ok(RuntimeSecrets {
                main_key: Some(key),
                ..secrets
            })
        })
    }

    /// Resolve the health check address without loading runtime credentials.
    pub fn configured_bind_addr() -> Result<std::net::SocketAddr> {
        Ok(Self::read_closed()?.server.bind_addr())
    }

    pub fn load_from_env() -> Result<Self> {
        refuse_old_variables()?;
        let raw = Self::read_raw()?;
        Self::resolve(raw, FilesValidationMode::Strict, |files| {
            RuntimeSecrets::load_from_env_for_stores(&files.encrypted_stores())
        })
    }

    pub fn from_toml_and_secrets(toml_str: &str, secrets: RuntimeSecrets) -> Result<Self> {
        let raw: RawConfig = parse_toml(toml_str).context("failed to parse config.toml")?;
        Self::resolve(raw, FilesValidationMode::Strict, |_| Ok(secrets))
    }

    /// Parse and validate `config.toml` in bootstrap mode (permitting encrypted stores without `store_id` / `generations`).
    pub fn from_toml_and_secrets_bootstrap(
        toml_str: &str,
        secrets: RuntimeSecrets,
    ) -> Result<Self> {
        let raw: RawConfig = parse_toml(toml_str).context("failed to parse config.toml")?;
        Self::resolve(raw, FilesValidationMode::Bootstrap, |_| Ok(secrets))
    }

    fn resolve(
        raw: RawConfig,
        files_mode: FilesValidationMode,
        load_secrets: impl FnOnce(&FilesConfig) -> Result<RuntimeSecrets>,
    ) -> Result<Self> {
        let server = resolve_raw_server(raw.server)?;
        let auth = resolve_raw_auth(raw.auth)?;
        let files = resolve_raw_files(raw.files, files_mode)?;
        let secrets = load_secrets(&files)?;
        let cfg = Self {
            server,
            auth,
            files,
            connectors: one_table(raw.connectors, raw.plugins, raw.sources)?,
            worker: raw.worker,
            embeddings: resolve_raw_embeddings(raw.embeddings)?,
            quotas: raw.quotas,
            secrets,
        };
        cfg.validate_with_store_policy(
            files_mode,
            files_mode == FilesValidationMode::Strict,
            None,
        )?;
        Ok(cfg)
    }

    fn validate_with_store_policy(
        &self,
        files_mode: FilesValidationMode,
        require_identities: bool,
        target_store: Option<&StoreName>,
    ) -> Result<()> {
        let connections = self.server.db_max_connections.into_inner();
        let file_connections = self.server.db_file_pool_connections.into_inner();
        if connections.saturating_add(file_connections) > 20 {
            anyhow::bail!(
                "db_max_connections ({connections}) + db_file_pool_connections ({file_connections}) exceeds proxy CONNECTION LIMIT 20"
            );
        }

        let max_direct_upload_bytes = self.files.max_direct_upload_bytes.into_inner();
        if max_direct_upload_bytes > self.server.mcp_max_request_body_bytes {
            anyhow::bail!(
                "files.max_direct_upload_bytes ({max_direct_upload_bytes}) must be <= server.mcp_max_request_body_bytes ({})",
                self.server.mcp_max_request_body_bytes
            );
        }

        if files_mode == FilesValidationMode::Strict && require_identities {
            self.files.encrypted_stores().into_keys().try_for_each(|name| {
                if let Some(filter) = target_store
                    && &name != filter
                {
                    return anyhow::Ok(());
                }
                if self.secrets.store_identities(&name).is_none() {
                    let upper = name.env_suffix();
                    anyhow::bail!(
                        "missing age private identities for encrypted store {name:?}: set MYCTX_STORE_{upper}_IDENTITIES_FILE (or MYCTX_BLOBS_IDENTITIES_FILE)"
                    );
                }
                anyhow::Ok(())
            })?;
        }

        Ok(())
    }
}
