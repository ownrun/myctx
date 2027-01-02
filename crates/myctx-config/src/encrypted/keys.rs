//! Inspect key sources even when a command reads only a different table. A
//! readable private key in a file would go into the same backup as the data.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_secret::SecretText;
use serde::{Deserialize, Deserializer};

use crate::encrypted::{Envelope, command_settings};
use crate::{Config, ConfigReadError, ConfigToml, RawConfig, parse_toml, read_secret_file};

/// Only filling a mark after opening the age message can produce `Opened`.
/// An inline plaintext key is a separate source for the recovery proof.
#[derive(Clone)]
pub enum KeySource {
    File { file: PathBuf },
    Encrypted,
    Text(SecretText),
    Opened(SecretText),
}

impl std::fmt::Debug for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeySource(REDACTED)")
    }
}

impl<'de> Deserialize<'de> for KeySource {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;

        #[derive(Deserialize)]
        #[serde(untagged, deny_unknown_fields)]
        enum Source {
            Text(SecretText),
            File { file: PathBuf },
            Mark { encrypted: bool },
        }
        match Source::deserialize(input) {
            Ok(Source::Text(value)) => Ok(Self::Text(value)),
            Ok(Source::File { file }) if file.is_absolute() && file.file_name().is_some() => {
                Ok(Self::File { file })
            }
            Ok(Source::Mark { encrypted: true }) => Ok(Self::Encrypted),
            _ => Err(D::Error::custom(
                "use { file = \"/absolute/path\" } or { encrypted = true }",
            )),
        }
    }
}

impl KeySource {
    pub fn file_path(&self) -> Option<&Path> {
        match self {
            Self::File { file } => Some(file),
            _ => None,
        }
    }

    pub fn was_encrypted(&self) -> bool {
        matches!(self, Self::Opened(_))
    }

    pub fn read(&self) -> Result<SecretText> {
        match self {
            Self::File { file } => Ok(read_secret_file(file)?),
            Self::Text(text) | Self::Opened(text) => Ok(text.clone()),
            Self::Encrypted => anyhow::bail!("encrypted key, supply --key-file"),
        }
    }

    fn refuse_plain_key(&self, name: &str) -> Result<()> {
        anyhow::ensure!(
            !matches!(self, Self::Text(_)),
            "{name} cannot be plain text in config.toml. Use a key file or an encrypted setting. Only MYCTX_CONFIG_TOML accepts the key itself"
        );
        Ok(())
    }

    fn check_disk(&self, name: &str, paths: &mut Vec<PathBuf>) -> Result<()> {
        self.refuse_plain_key(name)?;
        if let Some(file) = self.file_path() {
            paths.push(file.to_owned());
        }
        Ok(())
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Database {
    database_key: Option<KeySource>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Sources {
    server: Database,
    files: crate::files::RawFilesConfig,
    secrets: Envelope,
}

impl Sources {
    fn check_disk(&mut self) -> Result<Vec<PathBuf>> {
        let mut paths = self.secrets.key_files();
        if let Some(key) = &self.server.database_key {
            key.check_disk("server.database_key", &mut paths)?;
        }
        self.files.store_keys_mut().try_for_each(|(name, key)| {
            key.check_disk(
                &format!("files.stores.{name}.encryption.store_key"),
                &mut paths,
            )
        })?;
        Ok(paths)
    }
}

pub(crate) fn key_files(text: &str) -> Result<Vec<PathBuf>> {
    parse_toml::<Sources>(text)
        .context("failed to parse configuration")?
        .check_disk()
}

impl RawConfig {
    pub(super) fn check_disk_keys(&mut self) -> Result<()> {
        let mut result = Ok(());
        self.visit_keys(|name, key| {
            if result.is_ok() {
                result = key.refuse_plain_key(&name);
            }
        });
        result
    }
}

impl ConfigToml {
    pub(crate) fn check_key_files(&self) -> Result<()> {
        if !self.inline {
            key_files(&self.contents)?;
        }
        Ok(())
    }
}

impl Config {
    /// Owner commands can run without a server configuration. An explicit
    /// unreadable file is an error, as is a mark without its main key.
    pub fn database_key_source() -> Result<Option<(Option<KeySource>, bool)>> {
        if let Some(key) = command_settings(|raw| {
            raw.server
                .as_ref()
                .and_then(|server| server.database_key.clone())
        }) {
            return Ok(Some((key, true)));
        }
        let config = match Self::read_source() {
            Err(ConfigReadError::File { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound
                    && crate::chosen_config_path(|name| std::env::var(name).ok()).is_none() =>
            {
                return Ok(None);
            }
            read => read?,
        };
        let mut sources: Sources =
            parse_toml(&config.contents).context("reading the database key settings")?;
        if !config.inline {
            sources.check_disk()?;
        }
        let encrypted = sources.secrets.is_encrypted();
        if matches!(sources.server.database_key, Some(KeySource::Encrypted)) {
            anyhow::bail!("server.database_key is encrypted, supply --key-file");
        }
        Ok(Some((sources.server.database_key, encrypted)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn even_partial_readers_exclude_private_store_keys_from_backups() -> Result<()> {
        let tables = "[files.stores.vault]\ntype = 'local'\n[files.stores.vault.encryption]\nmode = 'encrypted'";
        let text = format!("{tables}\nstore_key = 'DEMO-private'");
        let error = key_files(&text).err().context("accepted a private key")?;
        assert!(
            error
                .to_string()
                .contains("files.stores.vault.encryption.store_key")
        );
        assert!(!format!("{error:#}").contains("DEMO-private"));
        assert!(Config::from_toml_files_only(&text).is_err());
        assert_eq!(
            key_files(&format!(
                "{tables}\nstore_key = {{ file = '/private/vault' }}"
            ))?,
            [PathBuf::from("/private/vault")]
        );
        Ok(())
    }

    #[test]
    fn a_config_file_never_holds_a_plain_database_key() -> Result<()> {
        let text = "server.database_key = 'DEMO-key'";
        let error = key_files(text)
            .err()
            .context("a plaintext key on disk was accepted")?;
        assert!(!format!("{error:#}").contains("DEMO-key"));
        assert!(Config::from_toml_files_only(text).is_err());
        assert!(
            Config::read_config_from(Ok(text.into()), None)?
                .check_key_files()
                .is_ok()
        );
        assert_eq!(
            key_files("server.database_key = { file = '/private/key' }")?,
            [PathBuf::from("/private/key")]
        );
        assert!(key_files("server.database_key = { encrypted = true }")?.is_empty());
        Ok(())
    }
}
