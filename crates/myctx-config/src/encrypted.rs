//! Open a list of secrets once, before the first database connection. Neither the main
//! key nor an untyped replacement for the configuration goes to a service.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_secret::SecretText;
use serde::Deserialize;
use toml::de::{DeTable, DeValue};

use crate::old_variables::refuse_old_variables;
use crate::secret_file::read_secret_file;
use crate::secrets::SecretSetting;
use crate::{Config, RawConfig, parse_toml};

mod keys;

pub use keys::KeySource;
pub(crate) use keys::key_files;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Envelope {
    encrypted: Option<SecretText>,
    unlock_listen: Option<SocketAddr>,
    transport_key_file: Option<PathBuf>,
}

impl Envelope {
    pub(crate) fn is_encrypted(&self) -> bool {
        self.encrypted.is_some()
    }

    pub(crate) fn key_files(&self) -> Vec<PathBuf> {
        if self.encrypted.is_some()
            || self.transport_key_file.is_some()
            || self.unlock_listen.is_some()
        {
            vec![self.transport_key_file().to_owned()]
        } else {
            Vec::new()
        }
    }

    pub(crate) fn transport_key_file(&self) -> &Path {
        self.transport_key_file
            .as_deref()
            .unwrap_or(Path::new("/var/lib/myctx/transport.key"))
    }
}

impl RawConfig {
    fn visit_keys(&mut self, mut visit: impl FnMut(String, &mut KeySource)) {
        if let Some(key) = self
            .server
            .as_mut()
            .and_then(|server| server.database_key.as_mut())
        {
            visit("server.database_key".into(), key);
        }
        self.files.store_keys_mut().for_each(|(name, key)| {
            visit(format!("files.stores.{name}.encryption.store_key"), key);
        });
    }

    fn visit_secrets(&mut self, mut visit: impl FnMut(String, &mut SecretSetting)) {
        if let Some(url) = self
            .server
            .as_mut()
            .and_then(|server| server.db_url.as_mut())
        {
            visit("server.db_url".into(), url);
        }
        if let Some(auth) = &mut self.auth {
            auth.visit_secrets(&mut visit);
        }
        self.embeddings.visit_secrets(&mut visit);
        self.files.visit_secrets(&mut visit);
    }

    fn plain_names(&mut self) -> Vec<String> {
        let mut names = Vec::new();
        self.visit_secrets(|name, setting| {
            if setting.is_plain() {
                names.push(name);
            }
        });
        self.visit_keys(|name, source| {
            if matches!(source, KeySource::Text(_)) {
                names.push(name);
            }
        });
        names
    }

    #[cfg(test)]
    pub(super) fn has_secret(&mut self) -> bool {
        !self.plain_names().is_empty()
    }
}

/// Keep the same settings through all attempts to open them. A rejected key cannot
/// replace a subset of the marks or change the listening addresses.
pub struct StartupSettings(RawConfig);

/// Reasons that may be sent to the private listener. No value is part of them.
#[derive(Debug, Clone, Copy, thiserror::Error)]
pub enum UnlockError {
    #[error("the main key does not open the settings")]
    WrongKey,
    #[error("the opened list is not valid")]
    InvalidList,
    #[error("a marked setting is missing from the list")]
    MissingEntry,
    #[error("an entry has no matching mark")]
    ExtraEntry,
    #[error("the settings are not valid")]
    InvalidSettings,
}

impl StartupSettings {
    pub fn read() -> Result<Self> {
        refuse_old_variables()?;
        let config = Config::read_source()?;
        let mut raw: RawConfig = parse_toml(&config.contents)
            .with_context(|| format!("failed to parse configuration from {}", config.source))?;
        if !config.inline {
            raw.check_disk_keys()?;
        }
        let names = raw.plain_names();
        config.refuse_open_secret(!names.is_empty())?;
        Self::from_raw(raw)
    }

    pub fn read_for_service() -> Result<Self> {
        let mut settings = Self::read()?;
        settings
            .0
            .server
            .as_ref()
            .context("missing [server]")?
            .public_base_url
            .as_ref()
            .context("missing server.public_base_url")?;
        settings.0.auth.as_ref().context("missing [auth]")?;
        let names = settings.0.plain_names();
        if !names.is_empty() {
            tracing::warn!(settings = %names.join(", "), "these settings have secrets in plain text");
        }
        Ok(settings)
    }

    pub fn from_toml(text: &str) -> Result<Self> {
        let mut raw: RawConfig = parse_toml(text).context("failed to parse config.toml")?;
        raw.check_disk_keys()?;
        Self::from_raw(raw)
    }

    pub(super) fn from_raw(mut raw: RawConfig) -> Result<Self> {
        let mut mark = None;
        raw.visit_secrets(|name, setting| {
            if matches!(setting, SecretSetting::Encrypted) {
                mark = Some(name);
            }
        });
        raw.visit_keys(|name, source| {
            if matches!(source, KeySource::Encrypted) {
                mark = Some(name);
            }
        });
        let secrets = &raw.secrets;
        if let Some(message) = &secrets.encrypted {
            anyhow::ensure!(
                mark.is_some(),
                "secrets.encrypted has no matching marks in config.toml"
            );
            anyhow::ensure!(
                message
                    .expose()
                    .starts_with("-----BEGIN AGE ENCRYPTED FILE-----"),
                "secrets.encrypted must be an armored age message"
            );
        } else {
            if let Some(name) = mark {
                anyhow::bail!("{name} is marked encrypted but secrets.encrypted is missing");
            }
            anyhow::ensure!(
                secrets.unlock_listen.is_none() && secrets.transport_key_file.is_none(),
                "unlock_listen and transport_key_file need secrets.encrypted"
            );
        }
        anyhow::ensure!(
            secrets.transport_key_file().is_absolute(),
            "secrets.transport_key_file must be an absolute path"
        );
        Ok(Self(raw))
    }

    pub fn bind_addr(&self) -> SocketAddr {
        self.0
            .server
            .as_ref()
            .map_or_else(crate::server::default_bind_addr, |server| server.bind_addr)
    }

    pub fn unlock_listen(&self) -> Option<SocketAddr> {
        self.0.secrets.unlock_listen
    }

    pub fn transport_key_file(&self) -> &Path {
        self.0.secrets.transport_key_file()
    }

    pub(super) fn plain(self) -> Result<RawConfig> {
        anyhow::ensure!(
            self.0.secrets.encrypted.is_none(),
            "the config is encrypted, supply --key-file"
        );
        Ok(self.0)
    }

    /// Services select exactly one way to supply the main key.
    pub fn start(self, key_file: Option<&Path>) -> Result<Config> {
        let raw = match key_file {
            Some(path) => {
                anyhow::ensure!(
                    self.unlock_listen().is_none(),
                    "choose either --key-file or secrets.unlock_listen"
                );
                self.open_file(path)?
            }
            None => self.plain()?,
        };
        Config::runtime(raw)
    }

    pub fn check_before_wait(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.0.secrets.encrypted.is_some(),
            "--unlock-listen needs secrets.encrypted"
        );
        self.0.check_limits()?;
        let mut failure = Ok(());
        self.0.visit_secrets(|name, value| {
            if value.is_plain() && failure.is_ok() {
                failure = value
                    .clone()
                    .into_text()
                    .map(drop)
                    .with_context(|| format!("invalid {name}"));
            }
        });
        failure?;
        crate::one_table(
            self.0.connectors.clone(),
            self.0.plugins.clone(),
            self.0.sources.clone(),
        )?;
        Ok(())
    }

    pub fn open(&self, main_key: &SecretText) -> Result<Config, UnlockError> {
        self.open_raw(main_key)
            .and_then(Config::runtime)
            .and_then(|config| {
                config.verify_runtime_prereqs()?;
                Ok(config)
            })
            .map_err(|error| {
                error
                    .downcast_ref::<UnlockError>()
                    .copied()
                    .unwrap_or(UnlockError::InvalidSettings)
            })
    }

    fn open_file(&self, path: &Path) -> Result<RawConfig> {
        anyhow::ensure!(
            self.0.secrets.encrypted.is_some(),
            "--key-file needs secrets.encrypted in config.toml"
        );
        self.open_raw(&read_secret_file(path).context("reading --key-file")?)
    }

    fn open_raw(&self, main_key: &SecretText) -> Result<RawConfig> {
        let message = self
            .0
            .secrets
            .encrypted
            .as_ref()
            .context("missing secrets.encrypted")?;
        let mut entries = {
            let key = AgeIdentities::parse(main_key, ClassicalKeys::Refused)
                .context("invalid main key")
                .context(UnlockError::WrongKey)?;
            let opened = key
                .open_armored(message.expose(), message.expose().len())
                .context("opening secrets.encrypted")
                .context(UnlockError::WrongKey)?;
            opened
                .expose_to(read_list)
                .context(UnlockError::InvalidList)?
        };
        let mut raw = self.0.clone();
        let mut missing = None;
        raw.visit_secrets(|name, setting| {
            if matches!(setting, SecretSetting::Encrypted) {
                match entries.remove(&name) {
                    Some(text) => *setting = SecretSetting::Text(text),
                    None => missing = Some(name),
                }
            }
        });
        raw.visit_keys(|name, key| {
            if matches!(key, KeySource::Encrypted) {
                match entries.remove(&name) {
                    Some(text) => *key = KeySource::Opened(text),
                    None => missing = Some(name),
                }
            }
        });
        if let Some(name) = missing {
            return Err(anyhow::anyhow!("no entry for {name} in secrets.encrypted")
                .context(UnlockError::MissingEntry));
        }
        // An unexpected name in the opened list may itself be a misplaced secret.
        if !entries.is_empty() {
            anyhow::bail!(UnlockError::ExtraEntry);
        }
        Ok(raw)
    }
}

/// Only tables and text are meaningful. A quoted dot cannot impersonate two
/// segments. Never report names or values from the opened list.
fn read_list(text: &str) -> Result<BTreeMap<String, SecretText>> {
    fn collect(
        table: DeTable<'_>,
        prefix: &str,
        entries: &mut BTreeMap<String, SecretText>,
    ) -> Result<()> {
        anyhow::ensure!(!table.is_empty(), "empty table in secrets.encrypted");
        table.into_iter().try_for_each(|(key, value)| {
            let key = key.into_inner();
            anyhow::ensure!(
                !key.is_empty() && !key.contains('.'),
                "invalid name in secrets.encrypted"
            );
            let name = format!("{prefix}{key}");
            match value.into_inner() {
                DeValue::String(value) => {
                    entries.insert(name, value.into_owned().into());
                    Ok(())
                }
                DeValue::Table(inner) => collect(inner, &format!("{name}."), entries),
                _ => anyhow::bail!("each value in secrets.encrypted must be text in quotes"),
            }
        })
    }
    let table = DeTable::parse(text)
        .map_err(|_secret| anyhow::anyhow!("invalid TOML in secrets.encrypted"))?;
    let mut entries = BTreeMap::new();
    collect(table.into_inner(), "", &mut entries)?;
    Ok(entries)
}

tokio::task_local! {
    static COMMAND: (RawConfig, PathBuf);
}

/// Management commands can need different parts of one config. A pipe such as
/// /dev/stdin gives the main key only once. Keep the opened settings for exactly
/// this command, including when its future moves between threads.
pub async fn with_key_file<T>(path: &Path, command: impl Future<Output = Result<T>>) -> Result<T> {
    let opened = StartupSettings::read()?.open_file(path)?;
    COMMAND.scope((opened, path.to_owned()), command).await
}

pub(super) fn command_settings<T>(read: impl FnOnce(&RawConfig) -> T) -> Option<T> {
    COMMAND.try_with(|(raw, _)| read(raw)).ok()
}

impl Config {
    /// Backup pairing checks the main key path as well as the paths in the file.
    pub fn command_key_file() -> Option<PathBuf> {
        COMMAND.try_with(|(_, path)| path.clone()).ok()
    }
}

#[cfg(test)]
mod tests {
    use myctx_age_keys::{AgePrivateKey, new_identity};

    use super::*;
    use crate::fixtures::{base_toml, refused_without_the_secret, secret_file};

    fn settings(list: &str) -> Result<(AgePrivateKey, StartupSettings)> {
        let (key, recipient) = new_identity()?;
        let encrypted = age::encrypt_and_armor(&recipient.to_age()?, list.as_bytes())?;
        let text = base_toml(&format!("[secrets]\nencrypted = '''{encrypted}'''"))
            .replace("[server]", "[server]\ndb_url = { encrypted = true }");
        Ok((key, StartupSettings::from_toml(&text)?))
    }

    #[test]
    fn plain_key_warnings_name_the_setting_but_never_the_key_or_file() -> Result<()> {
        let mut raw: RawConfig = parse_toml("server.database_key = 'DEMO-private'")?;
        assert_eq!(raw.plain_names(), ["server.database_key"]);
        let mut file: RawConfig = parse_toml("server.database_key = { file = '/private/key' }")?;
        assert!(file.plain_names().is_empty());
        Ok(())
    }

    #[test]
    fn a_rejected_key_changes_nothing_and_the_address_is_public() -> Result<()> {
        let (key, settings) = settings("server.db_url = 'DEMO-address'")?;
        let (other, _) = new_identity()?;
        assert!(!settings.0.clone().has_secret());
        assert!(settings.open(other.as_ref()).is_err());
        let config = settings.open(key.as_ref())?;
        assert_eq!(settings.bind_addr(), config.server.bind_addr);
        assert!(!format!("{config:?}").contains("DEMO-address"));
        assert_eq!(
            config.server.db_url.context("no address")?.expose(),
            "DEMO-address"
        );
        assert!(settings.start(None).is_err());
        Ok(())
    }

    #[test]
    fn the_opened_list_must_match_the_marks_and_not_show_in_errors() -> Result<()> {
        [
            ("server.db_url='DEMO'\nserver.extra='DEMO'", "matching mark"),
            ("server.other='DEMO'", "server.db_url"),
            ("server.db_url=7341", "text in quotes"),
            ("'server.db_url'='DEMO'", "invalid name"),
            ("server.db_url='DEMO'\nserver.db_url='DEMO'", "invalid TOML"),
            ("server.db_url=' DEMO'", "white space"),
        ]
        .into_iter()
        .try_for_each(|(list, reason)| {
            let (key, settings) = settings(list)?;
            refused_without_the_secret(
                settings.open_raw(key.as_ref()).and_then(Config::runtime),
                reason,
            )
        })
    }

    #[test]
    fn an_encrypted_setting_needs_a_mark_and_a_list() -> Result<()> {
        let text = base_toml("");
        [
            "{ encrypted = true }",
            "{ encrypted = false }",
            "{ encrypted = true, value = 'DEMO' }",
        ]
        .into_iter()
        .for_each(|mark| {
            let text = text.replace("[server]", &format!("[server]\ndb_url = {mark}"));
            assert!(Config::from_toml_and_secrets(&text, Default::default()).is_err());
        });
        assert!(
            StartupSettings::from_toml(&text)?
                .start(Some(Path::new("/dev/null")))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn a_store_key_can_hold_two_identities_in_the_opened_list() -> Result<()> {
        let (main, recipient) = new_identity()?;
        let (first, _) = new_identity()?;
        let (second, _) = new_identity()?;
        let list = format!(
            "files.stores.vault.encryption.store_key = '''{}\n{}'''",
            first.as_ref().expose(),
            second.as_ref().expose()
        );
        let message = age::encrypt_and_armor(&recipient.to_age()?, list.as_bytes())?;
        let settings = StartupSettings::from_toml(&format!(
            "[files.stores.vault]\ntype = 'local'\nblob_dir = '/tmp/vault'\n\
             [files.stores.vault.encryption]\nmode = 'encrypted'\nstore_key = {{ encrypted = true }}\n\
             [secrets]\nencrypted = '''{message}'''"
        ))?;
        let dir = tempfile::tempdir()?;
        let file = secret_file(&dir, "main", main.as_ref().expose())?;
        let mut opened = settings.open_file(Path::new(&file))?;
        let keys = opened.files.take_store_keys();
        let key = keys.values().next().context("missing store key")?;
        assert!(key.was_encrypted());
        assert_eq!(
            AgeIdentities::parse(&key.read()?, ClassicalKeys::Refused)?.count(),
            2
        );
        Ok(())
    }

    #[tokio::test]
    async fn management_reads_one_copy_and_does_not_need_the_public_port() -> Result<()> {
        let (key, mut settings) = settings("server.db_url='DEMO-address'")?;
        settings.0.secrets.unlock_listen = Some("127.0.0.1:8091".parse()?);
        let dir = tempfile::tempdir()?;
        let file = secret_file(&dir, "main", key.as_ref().expose())?;
        let opened = settings.open_file(Path::new(&file))?;
        assert!(settings.start(Some(Path::new(&file))).is_err());
        COMMAND
            .scope((opened, PathBuf::from(&file)), async {
                assert_eq!(
                    Config::command_key_file().as_deref(),
                    Some(Path::new(&file))
                );
                tokio::task::yield_now().await;
                let first = Config::read_raw()?;
                let next = Config::read_raw()?;
                assert_eq!(
                    first
                        .server
                        .context("server")?
                        .db_url
                        .context("first")?
                        .into_text()?,
                    next.server
                        .context("server")?
                        .db_url
                        .context("second")?
                        .into_text()?
                );
                anyhow::Ok(())
            })
            .await?;
        assert!(command_settings(|_| ()).is_none());
        Ok(())
    }

    #[test]
    fn encrypted_names_follow_the_provider_id_profile_and_store() -> Result<()> {
        // Before service validation, so both spellings of the provider table can be checked together.
        let mut raw: RawConfig = parse_toml(
            r#"
[server]
db_url={encrypted=true}
[auth.external_as]
introspection_client_secret={encrypted=true}
[auth.provider]
issuer='https://id.example.com'
client_id='client'
client_secret={encrypted=true}
[[auth.providers]]
issuer='https://default.example.com'
client_id='default'
client_secret={encrypted=true}
[[auth.providers]]
id='login'
issuer='https://id.example.com'
client_id='client'
client_secret={encrypted=true}
[files.stores.remote]
type='s3'
access_key_id={encrypted=true}
secret_access_key={encrypted=true}
session_token={encrypted=true}
[embeddings.profiles.shared]
provider='cloudflare'
account_id={encrypted=true}
token={encrypted=true}
[embeddings.profiles.personal]
provider='bge-m3'
host='novita'
token='DEMO-token'
"#,
        )?;
        assert_eq!(raw.plain_names(), ["embeddings.profiles.personal.token"]);
        let mut names = Vec::new();
        raw.visit_secrets(|name, setting| {
            if matches!(setting, SecretSetting::Encrypted) {
                names.push(name);
            }
        });
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "auth.external_as.introspection_client_secret",
                "auth.provider.client_secret",
                "auth.providers.default.client_secret",
                "auth.providers.login.client_secret",
                "embeddings.profiles.shared.account_id",
                "embeddings.profiles.shared.token",
                "files.stores.remote.access_key_id",
                "files.stores.remote.secret_access_key",
                "files.stores.remote.session_token",
                "server.db_url",
            ]
        );
        Ok(())
    }
}
