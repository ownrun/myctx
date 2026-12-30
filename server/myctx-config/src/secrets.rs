use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use base64::Engine as _;
use myctx_age_keys::{ClassicalKeys, ParsedIdentities};
use myctx_types::{EmbeddingProfile, StoreName};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::auth::{AuthConfig, ClientAuthMethod};
use crate::embeddings::EmbeddingBackend;
use crate::secret_file::{SecretFileError, read_secret_file};

/// S3 credentials loaded strictly from environment variables or `*_FILE` paths for a single store.
#[derive(Clone)]
pub struct S3Credentials {
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    pub session_token: Option<SecretString>,
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Per-store secret bundle (S3 credentials and `age` private identities, never persisted in TOML).
#[derive(Clone, Default)]
pub struct StoreSecrets {
    pub s3: Option<S3Credentials>,
    pub identities: Option<ParsedIdentities>,
}

impl fmt::Debug for StoreSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreSecrets")
            .field("s3", &self.s3)
            .field(
                "identities",
                &self.identities.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Runtime secrets loaded strictly from environment variables or `*_FILE` paths (never in TOML).
#[derive(Clone)]
pub struct RuntimeSecrets {
    pub embedding_profiles: BTreeMap<EmbeddingProfile, EmbeddingBackend>,
    pub db_url: SecretString,
    /// Per-provider confidential OIDC client secrets keyed by `OidcProviderId` string.
    pub oidc_client_secrets: HashMap<String, SecretString>,
    /// Optional RFC 7662 token introspection client secret.
    pub introspection_client_secret: Option<SecretString>,
    /// The private `age` key that opens the key for sensitive texts and logins in the database.
    pub server_key: Option<ParsedIdentities>,
    /// Per-store S3 credentials and `age` private identities keyed by `StoreName`.
    pub store_secrets: HashMap<StoreName, StoreSecrets>,
}

impl fmt::Debug for RuntimeSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut secret_ids: Vec<&str> = self
            .oidc_client_secrets
            .keys()
            .map(String::as_str)
            .collect();
        secret_ids.sort_unstable();
        let redacted_map: Vec<(&str, &str)> = secret_ids
            .into_iter()
            .map(|id| (id, "[REDACTED]"))
            .collect();
        let mut store_entries: Vec<(&str, &StoreSecrets)> = self
            .store_secrets
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        store_entries.sort_unstable_by_key(|(k, _)| *k);
        f.debug_struct("RuntimeSecrets")
            .field("db_url", &"[REDACTED]")
            .field("oidc_client_secrets", &redacted_map)
            .field(
                "introspection_client_secret",
                &self
                    .introspection_client_secret
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field(
                "server_key",
                &self.server_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("store_secrets", &store_entries)
            .finish()
    }
}

impl RuntimeSecrets {
    /// Construct minimal empty `RuntimeSecrets` carrying only a normalized `db_url`.
    pub fn empty_for_db_url(db_url: impl Into<String>) -> Self {
        Self {
            db_url: SecretString::from(normalize_database_url(&db_url.into())),
            oidc_client_secrets: HashMap::new(),
            introspection_client_secret: None,
            server_key: None,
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
    pub fn store_identities(&self, store: &StoreName) -> Option<&ParsedIdentities> {
        self.store_secrets
            .get(store)
            .and_then(|s| s.identities.as_ref())
    }

    /// Forget the private keys that opened the other keys at the start.
    pub fn drop_private_keys(&mut self) {
        self.server_key = None;
        self.store_secrets.values_mut().for_each(|entry| {
            entry.identities = None;
        });
    }

    pub fn oidc_client_secret(&self, provider_id: &str) -> Option<&SecretString> {
        self.oidc_client_secrets.get(provider_id)
    }

    pub fn introspection_client_secret(&self) -> Option<&SecretString> {
        self.introspection_client_secret.as_ref()
    }
}

/// The key that `myctx db migrate` and the other commands of the database owner use.
pub fn load_server_key() -> Result<Option<ParsedIdentities>> {
    find_server_key(&|name: &str| std::env::var(name).ok())
}

fn find_server_key(
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Result<Option<ParsedIdentities>> {
    load_identities("MYCTX_SERVER_KEY", ClassicalKeys::Refused, lookup_var)
}

/// The private `age` keys for a new encrypted store, for a command that can do without them.
pub fn load_store_identities(store_name: &StoreName) -> Result<Option<ParsedIdentities>> {
    find_store_identities(store_name, ClassicalKeys::Refused, &|name: &str| {
        std::env::var(name).ok()
    })
}

/// The key of former logins of connected services. Only `myctx db migrate` needs it, to encrypt them with the database
/// key.
pub fn load_old_sources_key(file: Option<&str>) -> Result<Option<Zeroizing<[u8; 32]>>> {
    load_old_key("MYCTX_SOURCES_KEY", "--sources-key-file", file)
}

/// The key of former secret fields. Only `myctx db migrate` needs it, to add the fields to their documents.
/// A file named on the command line counts before the environment.
pub fn load_old_secrets_key(file: Option<&str>) -> Result<Option<Zeroizing<[u8; 32]>>> {
    load_old_key("MYCTX_SECRETS_KEY", "--secrets-key-file", file)
}

fn load_old_key(
    var: &str,
    option: &str,
    file: Option<&str>,
) -> Result<Option<Zeroizing<[u8; 32]>>> {
    if let Some(file) = file {
        return read_secret_file(Path::new(file))
            .map_err(anyhow::Error::from)
            .and_then(|key| parse_32_byte_key(key.expose_secret()))
            .with_context(|| format!("cannot use {option} {file}"))
            .map(Some);
    }
    load_secret(var, &|name: &str| std::env::var(name).ok())?
        .map(|key| parse_32_byte_key(key.expose_secret()))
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
    let raw_db_url = load_var_or_file("MYCTX_DB_URL", &lookup_var, |path| {
        Ok(fs::read_to_string(path)?.into())
    })?;
    let raw_db_url = raw_db_url.context("missing MYCTX_DB_URL or MYCTX_DB_URL_FILE")?;
    let normalized_db_url = normalize_database_url(raw_db_url.expose_secret());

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

    let server_key = find_server_key(&lookup_var)?;

    let store_secrets = resolve_all_store_secrets(s3_stores, encrypted_stores, &lookup_var)?;

    Ok(RuntimeSecrets {
        embedding_profiles: EmbeddingBackend::profiles(&lookup_var)?,
        db_url: SecretString::from(normalized_db_url),
        oidc_client_secrets,
        introspection_client_secret,
        server_key,
        store_secrets,
    })
}

/// Normalize a PostgreSQL DSN so the same connection string works in both `libpq`/`psql` and
/// `sqlx`:
/// 1. Strips `sslrootcert=system` (used by `libpq`, rejected by `sqlx` + `rustls-webpki`).
/// 2. Rewrites Unix-socket peer URLs of the form `postgres(ql)://<user>[:<pass>]@/<db>?...host=/...`
///    into `postgres(ql):///<db>?user=<user>&...` because `url::Url` rejects userinfo with an empty host.
pub fn normalize_database_url(raw: &str) -> String {
    let Some((base, query)) = raw.split_once('?') else {
        return raw.to_string();
    };

    let mut kept: Vec<String> = query
        .split('&')
        .filter(|kv| *kv != "sslrootcert=system" && !kv.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    let has_unix_socket_host = kept.iter().any(|kv| {
        kv.strip_prefix("host=")
            .is_some_and(|v| v.starts_with('/') || v.starts_with("%2F") || v.starts_with("%2f"))
    });

    let rewritten_base = if has_unix_socket_host {
        let scheme_split = base
            .strip_prefix("postgresql://")
            .map(|rest| ("postgresql://", rest))
            .or_else(|| {
                base.strip_prefix("postgres://")
                    .map(|rest| ("postgres://", rest))
            });
        if let Some((scheme, rest)) = scheme_split
            && let Some(slash_idx) = rest.find('/')
        {
            let authority = &rest[..slash_idx];
            let path = &rest[slash_idx..];
            if let Some(userinfo) = authority.strip_suffix('@')
                && !userinfo.is_empty()
            {
                let (user, pass) = match userinfo.split_once(':') {
                    Some((u, p)) => (u, Some(p)),
                    None => (userinfo, None),
                };
                let mut prefix = Vec::new();
                if !user.is_empty() && !kept.iter().any(|kv| kv.starts_with("user=")) {
                    prefix.push(format!("user={user}"));
                }
                if let Some(p) = pass
                    && !p.is_empty()
                    && !kept.iter().any(|kv| kv.starts_with("password="))
                {
                    prefix.push(format!("password={p}"));
                }
                if !prefix.is_empty() {
                    prefix.extend(kept);
                    kept = prefix;
                }
                Some(format!("{scheme}{path}"))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let final_base = rewritten_base.as_deref().unwrap_or(base);
    if kept.is_empty() {
        final_base.to_string()
    } else {
        format!("{final_base}?{}", kept.join("&"))
    }
}

/// A key, password or token from a variable, or from the file that the variable with `_FILE` after it names.
fn load_secret(
    var_name: &str,
    lookup_var: &impl Fn(&str) -> Option<String>,
) -> Result<Option<SecretString>> {
    load_var_or_file(var_name, lookup_var, read_secret_file)
}

fn load_var_or_file(
    var_name: &str,
    lookup_var: &impl Fn(&str) -> Option<String>,
    read_file: impl Fn(&Path) -> Result<SecretString, SecretFileError>,
) -> Result<Option<SecretString>> {
    let file_var_name = format!("{var_name}_FILE");
    if let Some(path) = lookup_var(&file_var_name)
        && !path.trim().is_empty()
    {
        let path = path.trim();
        let contents = read_file(Path::new(path))
            .with_context(|| format!("failed to read {file_var_name} at {path}"))?;
        let trimmed = contents.expose_secret().trim();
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
pub fn parse_32_byte_key(raw: &str) -> Result<Zeroizing<[u8; 32]>> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 {
        let mut out = Zeroizing::new([0u8; 32]);
        if base16ct::mixed::decode(trimmed, &mut *out).is_ok() {
            return Ok(out);
        }
    }
    [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
    ]
    .into_iter()
    .find_map(|engine| {
        let decoded = Zeroizing::new(engine.decode(trimmed).ok()?);
        (decoded.len() == 32).then(|| {
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(decoded.as_slice());
            out
        })
    })
    .context("key must be 64 hex characters or base64-encoded 32 bytes")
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
) -> Result<Option<ParsedIdentities>> {
    load_secret(var, lookup_var)?
        .map(|text| ParsedIdentities::parse(text.expose_secret(), classical_keys))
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
) -> Result<Option<ParsedIdentities>> {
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
    let s3 = if is_s3_store {
        let per_ak_var = format!("MYCTX_STORE_{upper}_ACCESS_KEY_ID");
        let per_sk_var = format!("MYCTX_STORE_{upper}_SECRET_ACCESS_KEY");
        let per_st_var = format!("MYCTX_STORE_{upper}_SESSION_TOKEN");

        let per_ak = load_secret(&per_ak_var, lookup_var)?;
        let per_sk = load_secret(&per_sk_var, lookup_var)?;
        let per_st = load_secret(&per_st_var, lookup_var)?;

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
                access_key_id,
                secret_access_key,
                session_token: per_st,
            })
        } else if single_s3_store {
            let fb_ak = load_secret("MYCTX_S3_ACCESS_KEY_ID", lookup_var)?;
            let fb_sk = load_secret("MYCTX_S3_SECRET_ACCESS_KEY", lookup_var)?;
            let fb_st = load_secret("MYCTX_S3_SESSION_TOKEN", lookup_var)?;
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
                    access_key_id,
                    secret_access_key,
                    session_token: fb_st,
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
