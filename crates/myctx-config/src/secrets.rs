use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_secret::SecretText;
use myctx_types::StoreName;
use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use crate::secret_file::read_secret_file;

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

/// The private keys, which still come from variables or `*_FILE` paths. Decision 0024 says what happens to them.
#[derive(Debug, Clone, Default)]
pub struct RuntimeSecrets {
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
        self.store_identities.clear();
    }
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
    let store_identities = find_all_store_identities(encrypted_stores, &lookup_var)?;

    Ok(RuntimeSecrets { store_identities })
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

#[cfg(test)]
mod tests {
    use std::fs;

    use myctx_age_keys::new_identity;
    use myctx_types::StoreId;
    use rstest::rstest;

    use super::*;
    use crate::Config;
    use crate::fixtures::{
        encrypted_stores, local_enc_store_block, public_keys, secret_file, store_test_secrets,
        wrap_files_toml,
    };

    #[test]
    fn a_store_has_its_own_private_keys_before_the_shared_ones() -> anyhow::Result<()> {
        let myb2 = StoreName::try_new("myb2")?;
        let my_r2 = StoreName::try_new("my_r2")?;

        let dir = tempfile::tempdir()?;
        let (b2_private, b2_public) = new_identity()?;
        let (shared_private, shared_public) = new_identity()?;
        let b2_id = secret_file(&dir, "b2_id", b2_private.as_ref().expose())?;
        let shared_id = secret_file(&dir, "shared_id", shared_private.as_ref().expose())?;
        let env_map: HashMap<&str, &str> = HashMap::from([
            ("MYCTX_STORE_MYB2_IDENTITIES_FILE", b2_id.as_str()),
            ("MYCTX_STORE_MYB2_IDENTITIES", "inline-id-loses"),
            ("MYCTX_BLOBS_IDENTITIES_FILE", shared_id.as_str()),
        ]);
        let lookup = |k: &str| env_map.get(k).map(|v| (*v).to_string());

        let secrets = RuntimeSecrets {
            store_identities: find_all_store_identities(
                &encrypted_stores(&[&myb2, &my_r2]),
                &lookup,
            )?,
        };
        assert_eq!(public_keys(secrets.store_identities(&myb2))?, [b2_public]);
        assert_eq!(
            public_keys(secrets.store_identities(&my_r2))?,
            [shared_public]
        );

        let shown = format!("{secrets:?}");
        assert!(shown.contains("myb2"), "{shown}");
        [&b2_private, &shared_private]
            .into_iter()
            .for_each(|private| assert!(!shown.contains(private.as_ref().expose()), "{shown}"));
        Ok(())
    }

    #[cfg(unix)]
    #[rstest]
    #[case::store_keys("MYCTX_STORE_MYB2_IDENTITIES_FILE")]
    #[case::shared_store_keys("MYCTX_BLOBS_IDENTITIES_FILE")]
    fn a_secret_that_others_can_read_is_refused_at_the_start(#[case] variable: &str) -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir()?;
        let (private, _public) = new_identity()?;
        let secret = private.as_ref().expose();
        let path = secret_file(&dir, "secret", secret)?;
        let encrypted = encrypted_stores(&[&StoreName::try_new("myb2")?]);
        let load = || {
            load_runtime_secrets_with(&encrypted, |name| (name == variable).then(|| path.clone()))
        };
        load()?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
        let error = load()
            .err()
            .context("a file that others can read was used")?;
        let shown = format!("{error:#}");
        assert!(
            shown.contains(variable) && !shown.contains(&path),
            "{shown}"
        );
        assert!(shown.contains("0444") && shown.contains("0600"), "{shown}");
        assert!(!shown.contains(secret), "{shown}");
        Ok(())
    }

    /// `takes_old` is whether a classical key is enough. No key takes a text that is not a key.
    #[rstest]
    #[case::new_store("MYCTX_STORE_LOCAL_ENC_IDENTITIES", "pq-required", false)]
    #[case::all_stores("MYCTX_BLOBS_IDENTITIES", "pq-required", false)]
    #[case::old_store("MYCTX_STORE_LOCAL_ENC_IDENTITIES", "legacy-read-only", true)]
    fn a_wrong_private_key_is_refused_at_the_start(
        #[case] variable: &str,
        #[case] policy: &str,
        #[case] takes_old: bool,
    ) -> Result<()> {
        let public = myctx_test_basics::test_pq_age_recipient(81)?;
        let id = StoreId::now_v7().to_string();
        // An old store cannot be the default one.
        let toml = wrap_files_toml(&format!(
            "[files]\ndefault_store = \"local\"\n[files.stores.local]\ntype = \"local\"\nblob_dir = \"/tmp/lc-plain\"\n{}",
            local_enc_store_block("local_enc", "/tmp/lc-keys", &id, &public, policy),
        ));
        let config = Config::from_toml_and_secrets(&toml, store_test_secrets(&["local_enc"])?)?;
        let load = |name: &str, value: &str| {
            load_runtime_secrets_with(&config.files.encrypted_stores(), |asked| {
                (asked == name).then(|| value.to_owned())
            })
        };
        let dir = tempfile::tempdir()?;
        let file_variable = format!("{variable}_FILE");
        let refused = |key: &str| {
            let file = secret_file(&dir, "key", key)?;
            [(variable, key), (file_variable.as_str(), file.as_str())]
                .into_iter()
                .try_for_each(|(name, value)| {
                    let error = load(name, value).err().context("a wrong key was used")?;
                    let shown = format!("{error:#}");
                    assert!(shown.contains(name) && !shown.contains(key), "{shown}");
                    assert_eq!(shown.contains(&file), value == file, "{shown}");
                    anyhow::Ok(())
                })
        };
        refused("DEMO-not-a-key")?;
        let old =
            myctx_test_basics::test_encode_bech32("age-secret-key-", &[7; 32])?.to_uppercase();
        if takes_old {
            load(variable, &old)?;
            return Ok(());
        }
        refused(&old)
    }
}
