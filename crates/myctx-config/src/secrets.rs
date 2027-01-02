use std::collections::HashMap;

use anyhow::Result;
use myctx_age_keys::AgeIdentities;
use myctx_secret::SecretText;
use myctx_types::StoreName;
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

/// Read only for commands that connect to the application database. A file name can
/// itself be a misplaced password, so neither form may appear in a diagnostic.
pub fn database_url_override<T, E>(
    parse: impl FnOnce(SecretText) -> Result<T, E>,
) -> Result<Option<T>> {
    let direct = std::env::var_os("MYCTX_DATABASE_URL");
    let file = std::env::var_os("MYCTX_DATABASE_URL_FILE");
    let (name, value) = match (direct, file) {
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => {
            anyhow::bail!("set only one of MYCTX_DATABASE_URL and MYCTX_DATABASE_URL_FILE")
        }
        (Some(raw), None) => (
            "MYCTX_DATABASE_URL",
            raw.into_string()
                .map_err(|_secret| anyhow::anyhow!("invalid MYCTX_DATABASE_URL"))?,
        ),
        (None, Some(path)) => (
            "MYCTX_DATABASE_URL_FILE",
            std::fs::read_to_string(path)
                .map_err(|_secret| anyhow::anyhow!("cannot read MYCTX_DATABASE_URL_FILE"))?,
        ),
    };
    let value = Zeroizing::new(value);
    let raw = if name == "MYCTX_DATABASE_URL_FILE" {
        value.trim_end_matches(['\r', '\n'])
    } else {
        &value
    };
    anyhow::ensure!(!raw.trim().is_empty(), "{name} is empty");
    anyhow::ensure!(raw == raw.trim(), "invalid {name}");
    parse(raw.into())
        .map(Some)
        .map_err(|_secret| anyhow::anyhow!("invalid {name}"))
}

/// A secret in config.toml. One such as `7341` without quotes is a number. This takes any value and refuses it later.
#[derive(Debug, Clone)]
pub(crate) enum SecretSetting {
    Text(SecretText),
    Encrypted,
    /// Says why.
    Wrong(&'static str),
}

impl<'de> Deserialize<'de> for SecretSetting {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // `serde` also asks for a field that is not there, and only an `Option` can tell.
        #[derive(Deserialize)]
        #[serde(untagged, deny_unknown_fields)]
        enum Entry {
            Text(SecretText),
            Mark { encrypted: bool },
        }
        Ok(match Option::<Entry>::deserialize(deserializer) {
            Ok(Some(Entry::Text(text))) => Self::Text(text),
            Ok(Some(Entry::Mark { encrypted: true })) => Self::Encrypted,
            Ok(Some(Entry::Mark { encrypted: false })) => {
                Self::Wrong("the mark must say encrypted = true")
            }
            Ok(None) => Self::Wrong("it is missing"),
            Err(_) => Self::Wrong("must be a text in quotes or { encrypted = true }"),
        })
    }
}

impl SecretSetting {
    pub(crate) fn is_plain(&self) -> bool {
        !matches!(self, Self::Encrypted)
    }

    pub(crate) fn into_text(self) -> Result<SecretText> {
        let text = match self {
            Self::Text(text) => text,
            Self::Encrypted => anyhow::bail!("encrypted setting, supply --key-file"),
            Self::Wrong(reason) => anyhow::bail!(reason),
        };
        anyhow::ensure!(!text.expose().is_empty(), "it is empty");
        anyhow::ensure!(
            text.expose().trim() == text.expose(),
            "it has white space at the start or the end"
        );
        Ok(text)
    }
}

/// Private keys used to open the configured stores.
#[derive(Debug, Clone, Default)]
pub struct RuntimeSecrets {
    /// The private `age` keys of each encrypted store.
    pub store_identities: HashMap<StoreName, AgeIdentities>,
}

impl RuntimeSecrets {
    /// The private `age` keys of an encrypted store.
    pub fn store_identities(&self, store: &StoreName) -> Option<&AgeIdentities> {
        self.store_identities.get(store)
    }

    /// Forget the private keys that opened the other keys at the start.
    pub fn drop_private_keys(&mut self) {
        self.store_identities.clear();
    }
}
