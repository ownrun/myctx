use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use base64::Engine as _;
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_blobs::options::{S3AccessKeyId, S3Credentials, S3SecretAccessKey, S3SessionToken};
use myctx_embeddings::EmbeddingProvider;
use myctx_secret::{SecretKey, SecretText};
use myctx_types::{EmbeddingProfile, StoreName};
use nutype::nutype;
use zeroize::Zeroizing;

use crate::auth::{AuthConfig, ClientAuthMethod};
use crate::embeddings::embedding_profiles;
use crate::secret_file::{SecretFileError, read_secret_file};

/// Per-store secret bundle (S3 credentials and `age` private identities, never persisted in TOML).
#[derive(Debug, Clone, Default)]
pub struct StoreSecrets {
    pub s3: Option<S3Credentials>,
    pub identities: Option<AgeIdentities>,
}

/// Runtime secrets loaded strictly from environment variables or `*_FILE` paths (never in TOML).
#[derive(Debug, Clone)]
pub struct RuntimeSecrets {
    pub embedding_profiles: BTreeMap<EmbeddingProfile, EmbeddingProvider>,
    /// As the administrator entered it. `DatabaseUrl` of `myctx-database` makes it fit for `sqlx`.
    pub db_url: SecretText,
    /// Per-provider confidential OIDC client secrets keyed by `OidcProviderId` string.
    pub oidc_client_secrets: HashMap<String, SecretText>,
    /// Optional RFC 7662 token introspection client secret.
    pub introspection_client_secret: Option<SecretText>,
    /// The private `age` key that opens the key for sensitive texts and logins in the database.
    pub main_key: Option<AgeIdentities>,
    /// Per-store S3 credentials and `age` private identities keyed by `StoreName`.
    pub store_secrets: HashMap<StoreName, StoreSecrets>,
}

impl RuntimeSecrets {
    /// Construct minimal empty `RuntimeSecrets` carrying only the `db_url`.
    pub fn empty_for_db_url(db_url: SecretText) -> Self {
        Self {
            db_url,
            oidc_client_secrets: HashMap::new(),
            introspection_client_secret: None,
            main_key: None,
            embedding_profiles: Default::default(),
            store_secrets: HashMap::new(),
        }
    }

    /// Load secrets from environment variables / `*_FILE` paths according to `auth`.
    pub fn load_from_env_for_auth(auth: &AuthConfig) -> Result<Self> {
        Self::load_from_env_for_auth_and_stores(auth, &[], &BTreeMap::new())
    }

    /// Load secrets from environment variables / `*_FILE` paths according to `auth`, S3 stores, and encrypted stores.
    pub fn load_from_env_for_auth_and_stores(
        auth: &AuthConfig,
        s3_stores: &[StoreName],
        encrypted_stores: &BTreeMap<StoreName, ClassicalKeys>,
    ) -> Result<Self> {
        load_runtime_secrets_with(auth, s3_stores, encrypted_stores, |k| std::env::var(k).ok())
    }

    pub fn s3_credentials(&self, store: &StoreName) -> Option<&S3Credentials> {
        self.store_secrets.get(store).and_then(|s| s.s3.as_ref())
    }

    /// The private `age` keys of an encrypted store.
    pub fn store_identities(&self, store: &StoreName) -> Option<&AgeIdentities> {
        self.store_secrets
            .get(store)
            .and_then(|s| s.identities.as_ref())
    }

    /// Forget the private keys that opened the other keys at the start.
    pub fn drop_private_keys(&mut self) {
        self.main_key = None;
        self.store_secrets.values_mut().for_each(|entry| {
            entry.identities = None;
        });
    }

    pub fn oidc_client_secret(&self, provider_id: &str) -> Option<&SecretText> {
        self.oidc_client_secrets.get(provider_id)
    }

    pub fn introspection_client_secret(&self) -> Option<&SecretText> {
        self.introspection_client_secret.as_ref()
    }
}

/// The key that `myctx db migrate` and the other commands of the database owner use.
pub fn load_main_key() -> Result<Option<AgeIdentities>> {
    find_main_key(&|name: &str| std::env::var(name).ok())
}

/// The file that the settings name for the main key, if it does not exist and nothing else gives the key.
pub fn missing_main_key_file() -> Option<PathBuf> {
    missing_main_key_file_with(&|name: &str| std::env::var(name).ok())
}

pub(crate) fn missing_main_key_file_with(
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    let find = |name| lookup_var(name).filter(|value| !value.trim().is_empty());
    let file = find("MYCTX_MAIN_KEY_FILE").filter(|_| find("MYCTX_MAIN_KEY").is_none())?;
    let file = PathBuf::from(file.trim());
    // If nobody can say whether it exists, reading it gives the reason.
    (!file.try_exists().unwrap_or(true)).then_some(file)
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

/// The key of former logins of connected services. Only `myctx db migrate` needs it, to encrypt them with the data key.
#[nutype(derive(Debug, AsRef))]
pub struct OldSourcesKey(SecretKey<32>);

/// The key of former secret fields. Only `myctx db migrate` needs it, to add the fields to their documents.
#[nutype(derive(Debug, AsRef))]
pub struct OldSecretsKey(SecretKey<32>);

/// A file named on the command line counts before the environment.
pub fn load_old_sources_key(file: Option<&str>) -> Result<Option<OldSourcesKey>> {
    let key = load_old_key("MYCTX_SOURCES_KEY", "--sources-key-file", file)?;
    Ok(key.map(OldSourcesKey::new))
}

/// A file named on the command line counts before the environment.
pub fn load_old_secrets_key(file: Option<&str>) -> Result<Option<OldSecretsKey>> {
    let key = load_old_key("MYCTX_SECRETS_KEY", "--secrets-key-file", file)?;
    Ok(key.map(OldSecretsKey::new))
}

fn load_old_key(var: &str, option: &str, file: Option<&str>) -> Result<Option<SecretKey<32>>> {
    if let Some(file) = file {
        return read_secret_file(Path::new(file))
            .map_err(anyhow::Error::from)
            .and_then(|key| parse_32_byte_key(&key))
            .with_context(|| format!("cannot use {option} {file}"))
            .map(Some);
    }
    load_secret(var, &|name: &str| std::env::var(name).ok())?
        .map(|key| parse_32_byte_key(&key))
        .transpose()
        .with_context(|| {
            format!("invalid {var} / {var}_FILE (expected 64 hex chars or base64-encoded 32 bytes)")
        })
}

pub fn load_runtime_secrets_with(
    auth: &AuthConfig,
    s3_stores: &[StoreName],
    encrypted_stores: &BTreeMap<StoreName, ClassicalKeys>,
    lookup_var: impl Fn(&str) -> Option<String>,
) -> Result<RuntimeSecrets> {
    // Others may read this file: `prepare.py` makes it so, because the user in the container is not its owner.
    let db_url = load_var_or_file("MYCTX_DB_URL", &lookup_var, |path| {
        Ok(fs::read_to_string(path)?.into())
    })?;
    let db_url = db_url.context("missing MYCTX_DB_URL or MYCTX_DB_URL_FILE")?;

    let mut oidc_client_secrets = HashMap::new();
    auth.providers.iter().try_for_each(|provider| {
        if provider.client_auth == ClientAuthMethod::None {
            return anyhow::Ok(());
        }
        let Some(ref env_name) = provider.client_secret_env else {
            anyhow::bail!(
                "provider {:?} requires client_secret_env when client_auth != \"none\"",
                provider.id
            );
        };
        let Some(secret) = load_secret(env_name, &lookup_var)? else {
            anyhow::bail!(
                "provider {:?} uses client_auth = {:?} but the variable that client_secret_env names is not set, nor the one with _FILE after it",
                provider.id,
                provider.client_auth
            );
        };
        oidc_client_secrets.insert(provider.id.to_string(), secret);
        anyhow::Ok(())
    })?;

    let introspection_client_secret = if auth.external_as.introspect {
        let Some(ref env_name) = auth.external_as.introspection_client_secret_env else {
            anyhow::bail!(
                "auth.external_as.introspection_client_secret_env is required when introspect = true"
            );
        };
        let Some(secret) = load_secret(env_name, &lookup_var)? else {
            anyhow::bail!(
                "auth.external_as.introspect = true requires the variable that introspection_client_secret_env names, or the one with _FILE after it"
            );
        };
        Some(secret)
    } else {
        None
    };

    let main_key = find_main_key(&lookup_var)?;

    let store_secrets = resolve_all_store_secrets(s3_stores, encrypted_stores, &lookup_var)?;

    Ok(RuntimeSecrets {
        embedding_profiles: embedding_profiles(&lookup_var)?,
        db_url,
        oidc_client_secrets,
        introspection_client_secret,
        main_key,
        store_secrets,
    })
}

/// A key, password or token from a variable, or from the file that the variable with `_FILE` after it names.
fn load_secret(
    var_name: &str,
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Result<Option<SecretText>> {
    load_var_or_file(var_name, lookup_var, read_secret_file)
}

fn load_var_or_file(
    var_name: &str,
    lookup_var: &impl Fn(&str) -> Option<String>,
    read_file: impl Fn(&Path) -> Result<SecretText, SecretFileError>,
) -> Result<Option<SecretText>> {
    let file_var_name = format!("{var_name}_FILE");
    if let Some(path) = lookup_var(&file_var_name)
        && !path.trim().is_empty()
    {
        let path = path.trim();
        let contents = read_file(Path::new(path))
            .with_context(|| format!("failed to read {file_var_name} at {path}"))?;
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

/// Parse a 32-byte key from either 64 ASCII hex chars or standard/URL-safe base64.
fn parse_32_byte_key(raw: &SecretText) -> Result<SecretKey<32>> {
    raw.expose_to(|raw| {
        let trimmed = raw.trim();
        // Wiped also if the text turns out not to be hex in the middle.
        let mut bytes = Zeroizing::new([0; 32]);
        if trimmed.len() == 64 && base16ct::mixed::decode(trimmed, &mut *bytes).is_ok() {
            return Ok(bytes.to_vec().try_into()?);
        }
        [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
        ]
        .into_iter()
        .find_map(|engine| engine.decode(trimmed).ok()?.try_into().ok())
        .context("key must be 64 hex characters or base64-encoded 32 bytes")
    })
}

pub fn missing_s3_creds_message(store_name: &StoreName, single_s3_store: bool) -> String {
    let upper = store_name.env_suffix();
    if single_s3_store {
        format!(
            "missing S3 credentials for store {store_name:?}: set MYCTX_STORE_{upper}_ACCESS_KEY_ID(_FILE) and MYCTX_STORE_{upper}_SECRET_ACCESS_KEY(_FILE) (or MYCTX_S3_ACCESS_KEY_ID(_FILE) / MYCTX_S3_SECRET_ACCESS_KEY(_FILE))"
        )
    } else {
        format!(
            "missing S3 credentials for store {store_name:?}: set MYCTX_STORE_{upper}_ACCESS_KEY_ID(_FILE) and MYCTX_STORE_{upper}_SECRET_ACCESS_KEY(_FILE)"
        )
    }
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
fn find_store_identities(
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

fn resolve_store_secrets_with(
    store_name: &StoreName,
    is_s3_store: bool,
    single_s3_store: bool,
    // Empty if the command does not need the private keys.
    identities: Option<ClassicalKeys>,
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Result<StoreSecrets> {
    let upper = store_name.env_suffix();
    let load = |var: &str| load_secret(var, lookup_var);
    let s3 = if is_s3_store {
        let per_ak_var = format!("MYCTX_STORE_{upper}_ACCESS_KEY_ID");
        let per_sk_var = format!("MYCTX_STORE_{upper}_SECRET_ACCESS_KEY");
        let per_st_var = format!("MYCTX_STORE_{upper}_SESSION_TOKEN");

        let per_ak = load(&per_ak_var)?;
        let per_sk = load(&per_sk_var)?;
        let per_st = load(&per_st_var)?;

        if per_ak.is_some() || per_sk.is_some() || per_st.is_some() {
            let Some(access_key_id) = per_ak else {
                anyhow::bail!(
                    "incomplete per-store S3 credentials for store {store_name:?}: missing {per_ak_var}(_FILE)"
                );
            };
            let Some(secret_access_key) = per_sk else {
                anyhow::bail!(
                    "incomplete per-store S3 credentials for store {store_name:?}: missing {per_sk_var}(_FILE)"
                );
            };
            Some(S3Credentials {
                access_key_id: S3AccessKeyId::new(access_key_id),
                secret_access_key: S3SecretAccessKey::new(secret_access_key),
                session_token: per_st.map(S3SessionToken::new),
            })
        } else if single_s3_store {
            let fb_ak = load("MYCTX_S3_ACCESS_KEY_ID")?;
            let fb_sk = load("MYCTX_S3_SECRET_ACCESS_KEY")?;
            let fb_st = load("MYCTX_S3_SESSION_TOKEN")?;
            if fb_ak.is_some() || fb_sk.is_some() || fb_st.is_some() {
                let Some(access_key_id) = fb_ak else {
                    anyhow::bail!(
                        "incomplete S3 credentials for store {store_name:?}: missing MYCTX_S3_ACCESS_KEY_ID(_FILE)"
                    );
                };
                let Some(secret_access_key) = fb_sk else {
                    anyhow::bail!(
                        "incomplete S3 credentials for store {store_name:?}: missing MYCTX_S3_SECRET_ACCESS_KEY(_FILE)"
                    );
                };
                Some(S3Credentials {
                    access_key_id: S3AccessKeyId::new(access_key_id),
                    secret_access_key: S3SecretAccessKey::new(secret_access_key),
                    session_token: fb_st.map(S3SessionToken::new),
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

    // Without `identities` (e.g. `gc-blobs`, `s3-qualify`, `drain-uploads`), skip reading
    // identity env/files completely so least-privilege maintenance users never need read access to private keys.
    let identities = identities
        .map(|classical_keys| find_store_identities(store_name, classical_keys, lookup_var))
        .transpose()?
        .flatten();

    Ok(StoreSecrets { s3, identities })
}

pub fn resolve_all_store_secrets(
    s3_stores: &[StoreName],
    encrypted_stores: &BTreeMap<StoreName, ClassicalKeys>,
    lookup_var: impl Fn(&str) -> Option<String>,
) -> Result<HashMap<StoreName, StoreSecrets>> {
    resolve_all_store_secrets_filtered(s3_stores, encrypted_stores, None, true, lookup_var)
}

pub fn resolve_all_store_secrets_filtered(
    s3_stores: &[StoreName],
    encrypted_stores: &BTreeMap<StoreName, ClassicalKeys>,
    target_store: Option<&StoreName>,
    load_identities: bool,
    lookup_var: impl Fn(&str) -> Option<String>,
) -> Result<HashMap<StoreName, StoreSecrets>> {
    let s3_set: HashSet<&StoreName> = s3_stores.iter().collect();
    let mut all_names: Vec<&StoreName> =
        Vec::with_capacity(encrypted_stores.len().max(s3_stores.len()));
    let mut seen: HashSet<&StoreName> = HashSet::new();
    encrypted_stores
        .keys()
        .chain(s3_stores.iter())
        .for_each(|name| {
            if seen.insert(name) {
                all_names.push(name);
            }
        });

    let mut map = HashMap::with_capacity(all_names.len());
    if all_names.is_empty() {
        return Ok(map);
    }
    let single_s3_store = s3_stores.len() == 1;
    if s3_stores.len() > 1
        && [
            "MYCTX_S3_ACCESS_KEY_ID",
            "MYCTX_S3_ACCESS_KEY_ID_FILE",
            "MYCTX_S3_SECRET_ACCESS_KEY",
            "MYCTX_S3_SECRET_ACCESS_KEY_FILE",
            "MYCTX_S3_SESSION_TOKEN",
            "MYCTX_S3_SESSION_TOKEN_FILE",
        ]
        .iter()
        .any(|k| lookup_var(k).is_some_and(|v| !v.trim().is_empty()))
    {
        tracing::warn!(
            "unscoped MYCTX_S3_*(_FILE) is ignored when multiple S3 stores are configured; use MYCTX_STORE_<UPPER_NAME>_*(_FILE)"
        );
    }
    all_names.into_iter().try_for_each(|name| {
        if let Some(filter) = target_store
            && name != filter
        {
            return anyhow::Ok(());
        }
        let is_s3 = s3_set.contains(name);
        let identities = encrypted_stores
            .get(name)
            .copied()
            .filter(|_| load_identities);
        let entry =
            resolve_store_secrets_with(name, is_s3, single_s3_store, identities, &lookup_var)?;
        map.insert(name.clone(), entry);
        anyhow::Ok(())
    })?;
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_hex_or_base64() -> Result<()> {
        let hex = parse_32_byte_key(&"01".repeat(32).into())?;
        assert_eq!(hex.expose(), &[1; 32]);

        let base64 = base64::engine::general_purpose::STANDARD.encode([2; 32]);
        assert_eq!(parse_32_byte_key(&base64.into())?.expose(), &[2; 32]);

        assert!(parse_32_byte_key(&"too-short".into()).is_err());
        Ok(())
    }
}
