use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_secret::SecretText;
use myctx_types::StoreName;
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use crate::encrypted::NamedSecrets;
use crate::secret_file::read_secret_file;

/// A secret in config.toml. One such as `7341` without quotes is a number. The error of `serde` would repeat it, so this
/// takes any value and refuses it later.
///
/// In a table with a tag, such as a store or a model, `serde` reads all values before this one is asked. Its error still
/// repeats a number that is too large for 64 bits.
#[derive(Debug, Clone)]
pub(crate) enum SecretSetting {
    Text(SecretText),
    /// `{ secret = "name" }`: the value is in `[secrets]`.
    Named(String),
    /// In `[secrets]`, and this command works without it.
    Closed,
    /// Says why.
    Wrong(&'static str),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Entered {
    Text(SecretText),
    Named(Name),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Name {
    secret: String,
}

impl<'de> Deserialize<'de> for SecretSetting {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // `serde` also asks for a field that is not there, and only an `Option` can tell.
        Ok(match Option::<Entered>::deserialize(deserializer) {
            Ok(Some(Entered::Text(text))) => Self::Text(text),
            Ok(Some(Entered::Named(name))) => Self::Named(name.secret),
            Ok(None) => Self::Wrong("it is missing"),
            Err(_) => Self::Wrong(r#"must be a text in quotes or { secret = "name" }"#),
        })
    }
}

impl SecretSetting {
    /// Whether whoever reads the file has the secret.
    pub(crate) fn is_readable(&self) -> bool {
        !matches!(self, Self::Named(_) | Self::Closed)
    }

    /// Put the value in the place of the name.
    pub(crate) fn open(&mut self, secrets: &NamedSecrets) {
        if let Self::Named(name) = self
            && let Some(secret) = secrets.get(name.as_str())
        {
            *self = secret.clone();
        }
    }

    /// For what needs the other settings and not this secret.
    pub(crate) fn leave_closed(&mut self) {
        if let Self::Named(_) = self {
            *self = Self::Closed;
        }
    }

    pub(crate) fn into_text(self) -> Result<SecretText> {
        let text = match self {
            Self::Text(text) => text,
            // Without the name, because somebody may have put the secret itself there.
            Self::Named(_) => anyhow::bail!("[secrets] has no secret with this name"),
            Self::Closed => anyhow::bail!("it is encrypted, and nobody has opened it"),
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

/// The private keys, which still come from variables or `*_FILE` paths. Decision 0024 says what happens to them.
#[derive(Debug, Clone, Default)]
pub struct RuntimeSecrets {
    /// The private `age` key that opens the key for sensitive texts and logins in the database.
    pub main_key: Option<AgeIdentities>,
    /// The private `age` keys of each encrypted store.
    pub store_identities: HashMap<StoreName, AgeIdentities>,
}

impl RuntimeSecrets {
    pub fn load_from_env_for_stores(
        encrypted_stores: &BTreeMap<StoreName, ClassicalKeys>,
    ) -> Result<Self> {
        load_runtime_secrets_with(encrypted_stores, |k| std::env::var(k).ok())
    }

    /// The private `age` keys of an encrypted store.
    pub fn store_identities(&self, store: &StoreName) -> Option<&AgeIdentities> {
        self.store_identities.get(store)
    }

    /// Forget the private keys that opened the other keys at the start.
    pub fn drop_private_keys(&mut self) {
        self.main_key = None;
        self.store_identities.clear();
    }
}

/// The key that `myctx db migrate` and the other commands of the database owner use.
pub fn load_main_key() -> Result<Option<AgeIdentities>> {
    find_main_key(&|name: &str| std::env::var(name).ok())
}

/// The file that the settings name for the main key, if it does not exist and nothing else gives the key.
pub fn missing_main_key_file() -> Result<Option<PathBuf>> {
    missing_main_key_file_with(&|name: &str| std::env::var(name).ok())
}

pub(crate) fn missing_main_key_file_with(
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Result<Option<PathBuf>> {
    let find = |name| lookup_var(name).filter(|value| !value.trim().is_empty());
    let missing = find("MYCTX_MAIN_KEY_FILE")
        .filter(|_| find("MYCTX_MAIN_KEY").is_none())
        .map(|file| PathBuf::from(file.trim()))
        // If nobody can say whether it exists, reading it gives the reason.
        .filter(|file| !file.try_exists().unwrap_or(true));
    // The caller shows the path or makes the file, and somebody may have put the key itself here.
    anyhow::ensure!(
        missing.as_deref().is_none_or(Path::is_absolute),
        "MYCTX_MAIN_KEY_FILE must be the absolute path of a file"
    );
    Ok(missing)
}

/// The container setups always name a file, in which the setup makes a key. So a key that a person sets counts first.
pub(crate) fn find_main_key(
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Result<Option<AgeIdentities>> {
    refuse_old_name(
        "MYCTX_SERVER_KEY",
        "MYCTX_MAIN_KEY",
        &["", "_FILE"],
        lookup_var,
    )?;
    let has_value = lookup_var("MYCTX_MAIN_KEY").is_some_and(|value| !value.trim().is_empty());
    load_identities("MYCTX_MAIN_KEY", ClassicalKeys::Refused, &|name: &str| {
        lookup_var(name).filter(|_| !(has_value && name == "MYCTX_MAIN_KEY_FILE"))
    })
}

/// v0.2.0 had other names for the settings of the two keys. If both names are set, the new one counts, so that a
/// person can go back to v0.2.0. A setting that can also name a file has the endings `""` and `"_FILE"`.
pub fn refuse_old_name(
    old: &str,
    new: &str,
    endings: &[&str],
    lookup_var: impl Fn(&str) -> Option<String>,
) -> Result<()> {
    let find = |name: &str| {
        endings
            .iter()
            .map(|ending| format!("{name}{ending}"))
            .find(|name| lookup_var(name).is_some_and(|value| !value.trim().is_empty()))
    };
    if find(new).is_none()
        && let Some(found) = find(old)
    {
        let now = found.replace(old, new);
        anyhow::bail!("{found} has a new name: {now}. Rename the setting and keep its value");
    }
    Ok(())
}

/// The private `age` keys for a new encrypted store, for a command that can do without them.
pub fn load_store_identities(store_name: &StoreName) -> Result<Option<AgeIdentities>> {
    find_store_identities(store_name, ClassicalKeys::Refused, &|name: &str| {
        std::env::var(name).ok()
    })
}

pub fn load_runtime_secrets_with(
    encrypted_stores: &BTreeMap<StoreName, ClassicalKeys>,
    lookup_var: impl Fn(&str) -> Option<String>,
) -> Result<RuntimeSecrets> {
    let main_key = find_main_key(&lookup_var)?;

    let store_identities = find_all_store_identities(encrypted_stores, &lookup_var)?;

    Ok(RuntimeSecrets {
        main_key,
        store_identities,
    })
}

/// A key, password or token from a variable, or from the file that the variable with `_FILE` after it names.
fn load_secret(
    var_name: &str,
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Result<Option<SecretText>> {
    let file_var_name = format!("{var_name}_FILE");
    if let Some(path) = lookup_var(&file_var_name)
        && !path.trim().is_empty()
    {
        let path = path.trim();
        // Without the value, because somebody may have put the secret itself here.
        let contents = read_secret_file(Path::new(path))
            .with_context(|| format!("failed to read the file that {file_var_name} names"))?;
        let trimmed = contents.expose().trim();
        if trimmed.is_empty() {
            anyhow::bail!("{file_var_name} at {path} is empty");
        }
        return Ok(Some(trimmed.into()));
    }
    Ok(lookup_var(var_name)
        .map(Zeroizing::new)
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.trim().into()))
}

/// The error names the variable, and the file if it names one.
fn load_identities(
    var: &str,
    classical_keys: ClassicalKeys,
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Result<Option<AgeIdentities>> {
    load_secret(var, lookup_var)?
        .map(|text| AgeIdentities::parse(&text, classical_keys))
        .transpose()
        .with_context(|| {
            let file_var = format!("{var}_FILE");
            lookup_var(&file_var)
                .filter(|path| !path.trim().is_empty())
                .map_or_else(
                    || format!("invalid {var}"),
                    |path| format!("invalid {file_var} at {}", path.trim()),
                )
        })
}

/// The keys of the store itself count, otherwise the ones for all stores. They are never put together.
pub(crate) fn find_store_identities(
    store_name: &StoreName,
    classical_keys: ClassicalKeys,
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Result<Option<AgeIdentities>> {
    let own = format!("MYCTX_STORE_{}_IDENTITIES", store_name.env_suffix());
    [own.as_str(), "MYCTX_BLOBS_IDENTITIES"]
        .into_iter()
        .find_map(|var| load_identities(var, classical_keys, lookup_var).transpose())
        .transpose()
}

pub(crate) fn find_all_store_identities(
    stores: &BTreeMap<StoreName, ClassicalKeys>,
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Result<HashMap<StoreName, AgeIdentities>> {
    stores
        .iter()
        .filter_map(|(name, classical_keys)| {
            let found = find_store_identities(name, *classical_keys, lookup_var).transpose()?;
            Some(found.map(|identities| (name.clone(), identities)))
        })
        .collect()
}
