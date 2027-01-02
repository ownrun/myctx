//! What is set, is it valid, and which stores and models does it name?
//!
//! Never knows: Requests, the database and the rights of its owner.
//!
//! A program reads the settings and the secrets when it starts. A wrong value is an error. The program then gives every
//! other crate only its own options, so that no crate sees the secrets of another one.
//!
//! It reads settings and key files. Opening the configured stores can access local folders and S3.
//! It logs an ignored setting when the program can still start.

mod auth;
mod cli_loaders;
mod duration;
mod embeddings;
mod encrypted;
mod entered;
mod files;
#[cfg(test)]
#[path = "../tests/config/fixtures.rs"]
mod fixtures;
pub mod gc;
mod limits;
mod old_variables;
mod prereqs;
mod quotas;
mod reading;
pub mod search;
mod secret_file;
mod secrets;
mod server;
pub mod stores;

use std::fs;
use std::io::Read as _;
use std::time::Duration;

use anyhow::{Context, Result};
pub use auth::{
    AuthConfig, ClientAuthMethod, DEFAULT_OIDC_PROVIDER_ID, ExternalAsConfig, ExternalScope,
    OidcProviderConfig,
};
pub use cli_loaders::{
    EncryptedStoreBootstrapConfig, EncryptedStoreCliConfig, EncryptedStoreCliTarget,
    LocalStoreQualifyConfig,
};
pub use encrypted::{KeySource, StartupSettings, UnlockError, with_key_file};
pub use files::{
    DEFAULT_S3_CONNECT_TIMEOUT, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
    DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT, FilesConfig,
    LocalPlaintextConfig, S3StoreConfig, StoreConfig, StoreEncryptionConfig,
};
pub use limits::{FreshAuthTtl, InitialMessages, PollInterval, RequestTimeout};
use myctx_net_guard::Host;
pub use quotas::QuotasConfig;
use reading::parse_toml;
pub use secret_file::{MAX_SECRET_FILE_BYTES, read_secret_file};
pub use secrets::{RuntimeSecrets, database_url_override};
use serde::Deserialize;
use serde::de::IgnoredAny;
pub use server::{DEFAULT_ALLOWED_ORIGINS, ServerConfig};

use crate::auth::{RawAuthConfig, resolve_raw_auth};
use crate::embeddings::{EmbeddingsConfig, RawEmbeddingsConfig, resolve_raw_embeddings};
use crate::files::{FilesValidationMode, RawFilesConfig, resolve_raw_files};
use crate::limits::{ConnectedAccountsPerUser, MessageBytes, WorkerPollInterval, unwrap_in_const};
use crate::server::{RawServerConfig, resolve_raw_server};

/// Primary default configuration file path when `MYCTX_CONFIG` is unset.
const DEFAULT_CONFIG_PATH: &str = "/etc/myctx/config.toml";

/// Resolve the active configuration file path (`MYCTX_CONFIG`, falling back to
/// `/etc/myctx/config.toml`).
pub fn resolve_config_path() -> Result<String, ConfigReadError> {
    or_default_path(chosen_config_path(|var| std::env::var(var).ok()))
}

/// Our image sets no path and depends on the default one.
fn or_default_path(chosen: Option<String>) -> Result<String, ConfigReadError> {
    let path = chosen.unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_owned());
    if path.contains('\n') {
        return Err(ConfigReadError::SettingsAsPath);
    }
    Ok(path)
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
    // Commands may need only the stores or one key. The services require both tables.
    server: Option<RawServerConfig>,
    auth: Option<RawAuthConfig>,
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
    secrets: encrypted::Envelope,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectorsConfig {
    /// Without a value, connected accounts are on as soon as the database has a key.
    pub enabled: Option<bool>,
    /// Older versions had it.
    poll_tick: Option<IgnoredAny>,
    pub default_poll_interval: PollInterval,
    pub max_message_bytes: MessageBytes,
    pub max_initial_messages: InitialMessages,
    #[serde(alias = "max_plugins_per_user", alias = "max_sources_per_user")]
    pub max_connected_accounts_per_user: ConnectedAccountsPerUser,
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
            default_poll_interval: const {
                unwrap_in_const(&PollInterval::try_new(Duration::from_secs(300)))
            },
            max_message_bytes: const { unwrap_in_const(&MessageBytes::try_new(26_214_400)) },
            max_initial_messages: const { unwrap_in_const(&InitialMessages::try_new(50)) },
            max_connected_accounts_per_user: const {
                unwrap_in_const(&ConnectedAccountsPerUser::try_new(10))
            },
            allowed_private_hosts: Vec::new(),
        }
    }
}

/// For the background jobs, in `myctx worker` and with `myctx serve --with-worker`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WorkerConfig {
    /// Run daily trash and file collection.
    pub clean_up: bool,
    /// Between two looks into a queue when nothing is due.
    pub poll_interval: WorkerPollInterval,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            poll_interval: const {
                unwrap_in_const(&WorkerPollInterval::try_new(Duration::from_secs(2)))
            },
            clean_up: true,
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
    inline: bool,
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
            inline: false,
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
    /// The value is not in the text, because it can be all settings, with the secrets in them.
    #[error(
        "MYCTX_CONFIG has a line break, so it is not the path of a file. If these are the settings, put them into MYCTX_CONFIG_TOML"
    )]
    SettingsAsPath,
    #[error("failed to read config file {path}")]
    File {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

impl RawConfig {
    fn check_limits(&self) -> Result<()> {
        let server = self.server.as_ref().context("missing [server]")?;
        let connections = server.db_max_connections.into_inner();
        let file_connections = server.db_file_pool_connections.into_inner();
        if connections.saturating_add(file_connections) > 20 {
            anyhow::bail!(
                "db_max_connections ({connections}) + db_file_pool_connections ({file_connections}) exceeds proxy CONNECTION LIMIT 20"
            );
        }

        let max_direct_upload_bytes = self.files.max_direct_upload_bytes.into_inner();
        if max_direct_upload_bytes > server.mcp_max_request_body_bytes {
            anyhow::bail!(
                "files.max_direct_upload_bytes ({max_direct_upload_bytes}) must be <= server.mcp_max_request_body_bytes ({})",
                server.mcp_max_request_body_bytes
            );
        }

        Ok(())
    }
}

impl Config {
    fn read_config_toml() -> Result<ConfigToml> {
        let config = Self::read_source()?;
        config.check_key_files()?;
        Ok(config)
    }

    fn read_source() -> Result<ConfigToml, ConfigReadError> {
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
                inline: true,
                source: "MYCTX_CONFIG_TOML".to_string(),
                contents,
                open_mode: None,
            }),
            Err(std::env::VarError::NotUnicode(_)) => Err(ConfigReadError::NonUnicodeInline),
            Err(std::env::VarError::NotPresent) => {
                let path = or_default_path(chosen_path)?;
                ConfigToml::read(&path).map_err(|source| ConfigReadError::File { path, source })
            }
        }
    }

    fn read_raw() -> Result<RawConfig> {
        if let Some(raw) = encrypted::command_settings(Clone::clone) {
            return Ok(raw);
        }
        StartupSettings::read()?.plain()
    }

    /// Resolve the health check address without loading runtime credentials.
    pub fn configured_bind_addr() -> Result<std::net::SocketAddr> {
        Ok(StartupSettings::read()?.bind_addr())
    }

    pub fn load_from_env() -> Result<Self> {
        Self::runtime(Self::read_raw()?)
    }

    fn runtime(raw: RawConfig) -> Result<Self> {
        Self::resolve(raw, true, RuntimeSecrets::default())
    }

    /// Resolve inline settings, as supplied by `MYCTX_CONFIG_TOML`. Disk readers must use `StartupSettings::read`.
    pub fn from_toml_and_secrets(toml_str: &str, secrets: RuntimeSecrets) -> Result<Self> {
        Self::resolve(
            StartupSettings::from_raw(
                parse_toml(toml_str).context("failed to parse config.toml")?,
            )?
            .plain()?,
            true,
            secrets,
        )
    }

    fn resolve(
        mut raw: RawConfig,
        require_identities: bool,
        mut secrets: RuntimeSecrets,
    ) -> Result<Self> {
        raw.check_limits()?;
        let server = resolve_raw_server(
            raw.server.context("missing [server]")?,
            raw.secrets.is_encrypted(),
        )?;
        let auth = resolve_raw_auth(raw.auth.context("missing [auth]")?)?;
        let keys = raw.files.take_store_keys();
        let files = resolve_raw_files(raw.files, FilesValidationMode::Strict)?;
        let secrets = if require_identities {
            keys.into_iter().try_for_each(|(name, key)| {
                let encryption = files
                    .encrypted_store(&name)
                    .context("missing encrypted store")?;
                let identities = encryption.read_key(&name, &key)?;
                secrets.store_identities.insert(name, identities);
                anyhow::Ok(())
            })?;
            secrets
        } else {
            // Garbage collection needs the stores but never opens private keys.
            RuntimeSecrets::default()
        };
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
        cfg.validate(require_identities)?;
        Ok(cfg)
    }

    fn validate(&self, require_identities: bool) -> Result<()> {
        if require_identities {
            self.files
                .encrypted_stores()
                .into_keys()
                .try_for_each(|name| {
                    if self.secrets.store_identities(&name).is_none() {
                        anyhow::bail!("missing files.stores.{name}.encryption.store_key");
                    }
                    anyhow::Ok(())
                })?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use rstest::rstest;

    use super::*;
    use crate::fixtures::{base_toml, secret_file, toml_with};

    #[test]
    fn settings_come_from_the_file_or_the_variable_but_never_from_both() -> Result<()> {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../self-hosting/config.toml"
        );
        let from_file =
            Config::read_config_from(Err(std::env::VarError::NotPresent), Some(file.into()))?;
        assert_eq!(from_file.source, file);
        assert_eq!(from_file.contents, fs::read_to_string(file)?);
        let inline = Config::read_config_from(Ok(from_file.contents.clone()), None)?;
        assert_eq!(inline.source, "MYCTX_CONFIG_TOML");
        assert_eq!(inline.contents, from_file.contents);
        assert!(matches!(
            Config::read_config_from(Ok(from_file.contents), Some(file.into())),
            Err(ConfigReadError::TwoSources)
        ));
        assert!(matches!(
            Config::read_config_from(Ok(" ".into()), None),
            Err(ConfigReadError::EmptyInline)
        ));
        assert!(matches!(
            Config::read_config_from(
                Err(std::env::VarError::NotUnicode("invalid".into())),
                Some(file.into())
            ),
            Err(ConfigReadError::NonUnicodeInline)
        ));
        Ok(())
    }

    #[test]
    fn missing_config_preserves_file_path_and_io_error() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let missing = tmp.path().join("absent.toml").display().to_string();
        assert!(matches!(
            Config::read_config_from(Err(std::env::VarError::NotPresent), Some(missing.clone())),
            Err(ConfigReadError::File { path, source })
                if path == missing && source.kind() == io::ErrorKind::NotFound
        ));
        Ok(())
    }

    #[test]
    fn settings_in_place_of_their_path_are_not_repeated() -> Result<()> {
        let settings = "[auth]\nclient_secret = \"horse\"".to_owned();
        let not_set = Err(std::env::VarError::NotPresent);
        let Err(err) = Config::read_config_from(not_set, Some(settings)) else {
            anyhow::bail!("settings are not a path");
        };
        let shown = format!("{err} {err:?}");
        assert!(shown.contains("MYCTX_CONFIG_TOML"), "{shown}");
        assert!(!shown.contains("horse"), "{shown}");
        Ok(())
    }

    #[test]
    fn config_path_resolution_uses_only_myctx_config() -> Result<()> {
        let chosen = |name: &str, value: &str| {
            chosen_config_path(|asked| (asked == name).then(|| value.to_owned()))
        };
        assert_eq!(
            chosen("MYCTX_CONFIG", "  /custom/config.toml ").as_deref(),
            Some("/custom/config.toml")
        );
        assert_eq!(chosen("MYCTX_CONFIG", " "), None);
        assert_eq!(chosen("MYCTX_MCP_CONFIG", "/legacy/mcp.toml"), None);
        assert_eq!(or_default_path(None)?, "/etc/myctx/config.toml");
        assert_eq!(
            or_default_path(Some("/custom/config.toml".into()))?,
            "/custom/config.toml"
        );
        Ok(())
    }

    #[test]
    fn the_old_names_of_the_connected_account_settings_mean_the_new_ones() -> anyhow::Result<()> {
        let load = |connectors: &str| {
            let toml = format!(
                "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n{connectors}"
            );
            Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())
        };
        let rest = "enabled = false\npoll_tick = \"45s\"\nallowed_private_hosts = [\"mail.example.com\"]\n";
        let new = load(&format!(
            "[connectors]\nmax_connected_accounts_per_user = 7\n{rest}"
        ))?;
        assert_eq!(
            new.connectors.max_connected_accounts_per_user.into_inner(),
            7
        );
        ["plugins", "sources"].into_iter().try_for_each(|name| {
            let old = load(&format!("[{name}]\nmax_{name}_per_user = 7\n{rest}"))?;
            assert_eq!(
                format!("{:?}", old.connectors),
                format!("{:?}", new.connectors)
            );
            let both = format!(
                "[connectors]\nmax_connected_accounts_per_user = 7\nmax_{name}_per_user = 7\n"
            );
            assert!(load(&both).is_err(), "{name}");
            anyhow::Ok(())
        })?;

        [
            ["connectors", "sources"],
            ["connectors", "plugins"],
            ["plugins", "sources"],
        ]
        .into_iter()
        .for_each(|[one, other]| {
            let both = load(&format!(
                "[{one}]\nenabled = true\n[{other}]\nenabled = true\n"
            ));
            let error = both.err().map(|err| err.to_string()).unwrap_or_default();
            assert!(
                error.contains(&format!("both [{one}] and [{other}]")),
                "{error}"
            );
        });
        Ok(())
    }

    #[test]
    fn an_allowed_private_host_that_is_none_is_refused_without_showing_it() -> anyhow::Result<()> {
        let load = |hosts: &str| {
            let toml = format!(
                "[server]\npublic_base_url = \"https://ctx.example.com\"\n[auth.provider]\nissuer = \"https://auth.example.com/auth/v1\"\nclient_id = \"myctx-console\"\n[connectors]\nallowed_private_hosts = {hosts}"
            );
            Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())
        };
        let good = load(r#"[" Mail.Example ", "10.0.0.7", "[fd00::1]", "fd00::2"]"#)?;
        assert_eq!(good.connectors.allowed_private_hosts.len(), 4);
        [
            "",
            "[mail.example]",
            "mail.example:993",
            "10.0.0.0/24",
            "https://alice:made-up-secret@paperless.example",
        ]
        .into_iter()
        .try_for_each(|host| {
            let refused = load(&format!("[\"10.0.0.7\", \"{host}\"]"))
                .err()
                .context("accepted an invalid private host")?;
            let error = format!("{refused:#}");
            assert!(
                error.contains("line 7, column 38: connectors.allowed_private_hosts, entry 2: a host must be a name"),
                "{error}"
            );
            assert!(!error.contains("made-up-secret"), "{error}");
            assert!(host.is_empty() || !error.contains(host), "{error}");
            anyhow::Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn connected_accounts_are_on_with_a_key_unless_the_settings_say_otherwise() {
        [
            (None, true, true),
            (None, false, false),
            (Some(false), true, false),
            (Some(true), false, true),
        ]
        .into_iter()
        .for_each(|(enabled, database_has_key, on)| {
            let connectors = ConnectorsConfig {
                enabled,
                ..Default::default()
            };
            assert_eq!(connectors.are_on(database_has_key), on, "{enabled:?}");
        });
    }

    /// The cases below add tables, and these two are always there.
    #[test]
    fn the_address_of_the_database_and_the_secret_of_the_first_provider_count() -> Result<()> {
        let with_address = base_toml("").replace("[server]", "[server]\ndb_url = \"DEMO-address\"");
        assert!(parse_toml::<RawConfig>(&with_address)?.has_secret());
        let has_secret =
            |client| anyhow::Ok(parse_toml::<RawConfig>(&toml_with(client, ""))?.has_secret());
        assert!(has_secret("client_secret = \"DEMO-secret\"")?);
        assert!(!has_secret("")?);
        Ok(())
    }

    const TOKEN: &str =
        "[embeddings.profiles.default]\nprovider='bge-m3'\nhost='novita'\ntoken='DEMO-token'";

    #[cfg(unix)]
    #[rstest]
    #[case::only_the_owner(0o600, TOKEN, true)]
    #[case::the_group(0o640, TOKEN, true)]
    #[case::everybody(0o644, TOKEN, false)]
    #[case::everybody_can_write(0o602, TOKEN, false)]
    #[case::s3(
        0o644,
        "[files.stores.myb2]\ntype='s3'\nendpoint='https://s3.example.com'\nregion='r'\nbucket='bkt'\nsecret_access_key='DEMO-secret'\n[files.stores.myb2.encryption]\nmode='encrypted'\nrecipients=[]",
        false
    )]
    #[case::introspection(0o644, "introspection_client_secret='DEMO-secret'", false)]
    #[case::sign_in(
        0o644,
        "[[auth.providers]]\nissuer='https://id.example.com'\nclient_id='two'\nclient_secret='DEMO-secret'",
        false
    )]
    #[case::no_secret(0o644, "", true)]
    fn a_config_with_a_secret_is_not_open_to_everybody(
        #[case] mode: u32,
        #[case] settings: &str,
        #[case] allowed: bool,
    ) -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let path = secret_file(&dir, "config.toml", &base_toml(settings))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        let config =
            Config::read_config_from(Err(std::env::VarError::NotPresent), Some(path.clone()))?;
        let mut raw: RawConfig = parse_toml(&config.contents)?;
        let checked = config.refuse_open_secret(raw.has_secret());
        assert_eq!(checked.is_ok(), allowed);
        if let Err(error) = checked {
            let shown = format!("{error:#}");
            assert!(shown.contains(&path) && !shown.contains("DEMO"), "{shown}");
        }
        Ok(())
    }
}
