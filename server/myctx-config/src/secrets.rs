use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::PathBuf;

use anyhow::{Context, Result};
use base64::Engine as _;
use myctx_types::{EmbeddingProfile, StoreName};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::auth::{AuthConfig, ClientAuthMethod};
use crate::embeddings::EmbeddingBackend;
use crate::files::MAX_IDENTITIES_BYTES;

/// S3 credentials loaded strictly from environment variables or `*_FILE` paths for a single store.
#[derive(Clone)]
pub struct S3Credentials {
    pub access_key_id: SecretString,
    pub access_key_id_path: Option<PathBuf>,
    pub secret_access_key: SecretString,
    pub secret_access_key_path: Option<PathBuf>,
    pub session_token: Option<SecretString>,
    pub session_token_path: Option<PathBuf>,
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &"[REDACTED]")
            .field("access_key_id_path", &self.access_key_id_path)
            .field("secret_access_key", &"[REDACTED]")
            .field("secret_access_key_path", &self.secret_access_key_path)
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("session_token_path", &self.session_token_path)
            .finish()
    }
}

/// Per-store secret bundle (S3 credentials and `age` private identities, never persisted in TOML).
#[derive(Clone, Default)]
pub struct StoreSecrets {
    pub s3: Option<S3Credentials>,
    pub identities: Option<SecretString>,
    pub identities_path: Option<PathBuf>,
}

impl fmt::Debug for StoreSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreSecrets")
            .field("s3", &self.s3)
            .field(
                "identities",
                &self.identities.as_ref().map(|_| "[REDACTED]"),
            )
            .field("identities_path", &self.identities_path)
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
    /// File paths for per-provider OIDC client secrets loaded from `*_FILE` (checked for `0600` mode).
    pub oidc_client_secret_paths: HashMap<String, PathBuf>,
    /// Optional RFC 7662 token introspection client secret.
    pub introspection_client_secret: Option<SecretString>,
    pub introspection_client_secret_path: Option<PathBuf>,
    /// Optional 32-byte AES-256-GCM key for `ingest.sources` credentials.
    pub sources_key: Option<SecretString>,
    pub sources_key_path: Option<PathBuf>,
    /// 32-byte AES-256-GCM key for secret field values. Without it, secret fields are off.
    pub secrets_key: Option<SecretString>,
    pub secrets_key_path: Option<PathBuf>,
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
            .field("oidc_client_secret_paths", &self.oidc_client_secret_paths)
            .field(
                "introspection_client_secret",
                &self
                    .introspection_client_secret
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field(
                "introspection_client_secret_path",
                &self.introspection_client_secret_path,
            )
            .field(
                "sources_key",
                &self.sources_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sources_key_path", &self.sources_key_path)
            .field(
                "secrets_key",
                &self.secrets_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("secrets_key_path", &self.secrets_key_path)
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
            oidc_client_secret_paths: HashMap::new(),
            introspection_client_secret: None,
            introspection_client_secret_path: None,
            sources_key: None,
            sources_key_path: None,
            secrets_key: None,
            secrets_key_path: None,
            embedding_profiles: Default::default(),
            store_secrets: HashMap::new(),
        }
    }

    /// Load secrets from environment variables / `*_FILE` paths according to `auth`.
    pub fn load_from_env_for_auth(auth: &AuthConfig) -> Result<Self> {
        Self::load_from_env_for_auth_and_stores(auth, &[], &[])
    }

    /// Load secrets from environment variables / `*_FILE` paths according to `auth`, S3 stores, and encrypted stores.
    pub fn load_from_env_for_auth_and_stores(
        auth: &AuthConfig,
        s3_stores: &[StoreName],
        encrypted_stores: &[StoreName],
    ) -> Result<Self> {
        load_runtime_secrets_with(
            auth,
            s3_stores,
            encrypted_stores,
            |k| std::env::var(k).ok(),
            |p| fs::read_to_string(p),
        )
    }

    pub fn s3_credentials(&self, store: &StoreName) -> Option<&S3Credentials> {
        self.store_secrets.get(store).and_then(|s| s.s3.as_ref())
    }

    /// Look up the `age` private identities payload for an encrypted store (`S3Encrypted` or `LocalEncrypted`).
    pub fn store_identities(&self, store: &StoreName) -> Option<&SecretString> {
        self.store_secrets
            .get(store)
            .and_then(|s| s.identities.as_ref())
    }

    pub fn store_identities_path(&self, store: &StoreName) -> Option<&PathBuf> {
        self.store_secrets
            .get(store)
            .and_then(|s| s.identities_path.as_ref())
    }

    pub fn drop_store_identities(&mut self) {
        self.store_secrets.values_mut().for_each(|entry| {
            entry.identities = None;
        });
    }

    pub fn oidc_client_secret(&self, provider_id: &str) -> Option<&SecretString> {
        self.oidc_client_secrets.get(provider_id)
    }

    pub fn oidc_client_secret_path(&self, provider_id: &str) -> Option<&PathBuf> {
        self.oidc_client_secret_paths.get(provider_id)
    }

    pub fn introspection_client_secret(&self) -> Option<&SecretString> {
        self.introspection_client_secret.as_ref()
    }

    pub fn parse_sources_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let Some(ref secret) = self.sources_key else {
            return Ok(None);
        };
        let key = parse_32_byte_key(secret.expose_secret())
            .context("invalid MYCTX_SOURCES_KEY / MYCTX_SOURCES_KEY_FILE (expected 64 hex chars or base64-encoded 32 bytes)")?;
        Ok(Some(key))
    }

    pub fn parse_secrets_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        self.secrets_key.as_ref().map(parse_secrets_key).transpose()
    }
}

fn parse_secrets_key(secret: &SecretString) -> Result<Zeroizing<[u8; 32]>> {
    parse_32_byte_key(secret.expose_secret()).context(
        "invalid MYCTX_SECRETS_KEY / MYCTX_SECRETS_KEY_FILE (expected 64 hex chars or base64-encoded 32 bytes)",
    )
}

/// Load the key for secret field values without the rest of the configuration.
pub fn load_secrets_key_from_env() -> Result<Zeroizing<[u8; 32]>> {
    let (key, _) = load_optional_var_or_file_with(
        "MYCTX_SECRETS_KEY",
        "MYCTX_SECRETS_KEY_FILE",
        &|k: &str| std::env::var(k).ok(),
        &|p: &str| fs::read_to_string(p),
    )?;
    parse_secrets_key(&key.context("missing MYCTX_SECRETS_KEY_FILE or MYCTX_SECRETS_KEY")?)
}

pub fn load_runtime_secrets_with<F, R>(
    auth: &AuthConfig,
    s3_stores: &[StoreName],
    encrypted_stores: &[StoreName],
    lookup_var: F,
    read_file: R,
) -> Result<RuntimeSecrets>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    let (raw_db_url, _) = load_optional_var_or_file_with(
        "MYCTX_DB_URL",
        "MYCTX_DB_URL_FILE",
        &lookup_var,
        &read_file,
    )?;
    let raw_db_url = raw_db_url.context("missing MYCTX_DB_URL or MYCTX_DB_URL_FILE")?;
    let normalized_db_url = normalize_database_url(raw_db_url.expose_secret());

    let mut oidc_client_secrets = HashMap::new();
    let mut oidc_client_secret_paths = HashMap::new();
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
        let file_env_name = format!("{env_name}_FILE");
        let (secret, path) =
            load_optional_var_or_file_with(env_name, &file_env_name, &lookup_var, &read_file)?;
        let Some(secret) = secret else {
            anyhow::bail!(
                "provider {:?} uses client_auth = {:?} but neither {env_name} nor {file_env_name} is set",
                provider.id,
                provider.client_auth
            );
        };
        oidc_client_secrets.insert(provider.id.to_string(), secret);
        if let Some(p) = path {
            oidc_client_secret_paths.insert(provider.id.to_string(), p);
        }
        anyhow::Ok(())
    })?;

    let (introspection_client_secret, introspection_client_secret_path) = if auth
        .external_as
        .introspect
    {
        let Some(ref env_name) = auth.external_as.introspection_client_secret_env else {
            anyhow::bail!(
                "auth.external_as.introspection_client_secret_env is required when introspect = true"
            );
        };
        let file_env_name = format!("{env_name}_FILE");
        let (secret, path) =
            load_optional_var_or_file_with(env_name, &file_env_name, &lookup_var, &read_file)?;
        let Some(secret) = secret else {
            anyhow::bail!(
                "auth.external_as.introspect = true requires {env_name} or {file_env_name} to be set"
            );
        };
        (Some(secret), path)
    } else {
        (None, None)
    };

    let (sources_key, sources_key_path) = load_optional_var_or_file_with(
        "MYCTX_SOURCES_KEY",
        "MYCTX_SOURCES_KEY_FILE",
        &lookup_var,
        &read_file,
    )?;

    let (secrets_key, secrets_key_path) = load_optional_var_or_file_with(
        "MYCTX_SECRETS_KEY",
        "MYCTX_SECRETS_KEY_FILE",
        &lookup_var,
        &read_file,
    )?;

    let store_secrets =
        resolve_all_store_secrets(s3_stores, encrypted_stores, &lookup_var, &read_file)?;

    Ok(RuntimeSecrets {
        embedding_profiles: EmbeddingBackend::profiles(&lookup_var)?,
        db_url: SecretString::from(normalized_db_url),
        oidc_client_secrets,
        oidc_client_secret_paths,
        introspection_client_secret,
        introspection_client_secret_path,
        sources_key,
        sources_key_path,
        secrets_key,
        secrets_key_path,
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

fn load_optional_var_or_file_with<F, R>(
    var_name: &str,
    file_var_name: &str,
    lookup_var: &F,
    read_file: &R,
) -> Result<(Option<SecretString>, Option<PathBuf>)>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    if let Some(path) = lookup_var(file_var_name)
        && !path.trim().is_empty()
    {
        let path = path.trim();
        let contents =
            read_file(path).with_context(|| format!("failed to read {file_var_name} at {path}"))?;
        let trimmed = contents.trim().to_string();
        if trimmed.is_empty() {
            anyhow::bail!("{file_var_name} at {path} is empty");
        }
        return Ok((Some(SecretString::from(trimmed)), Some(PathBuf::from(path))));
    }
    if let Some(val) = lookup_var(var_name)
        && !val.trim().is_empty()
    {
        return Ok((Some(SecretString::from(val.trim().to_string())), None));
    }
    Ok((None, None))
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

fn resolve_store_secrets_with<F, R>(
    store_name: &StoreName,
    is_s3_store: bool,
    single_s3_store: bool,
    load_identities: bool,
    lookup_var: &F,
    read_file: &R,
) -> Result<StoreSecrets>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    let upper = store_name.env_suffix();
    let s3 = if is_s3_store {
        let per_ak_var = format!("MYCTX_STORE_{upper}_ACCESS_KEY_ID");
        let per_ak_file = format!("{per_ak_var}_FILE");
        let per_sk_var = format!("MYCTX_STORE_{upper}_SECRET_ACCESS_KEY");
        let per_sk_file = format!("{per_sk_var}_FILE");
        let per_st_var = format!("MYCTX_STORE_{upper}_SESSION_TOKEN");
        let per_st_file = format!("{per_st_var}_FILE");

        let (per_ak, per_ak_path) =
            load_optional_var_or_file_with(&per_ak_var, &per_ak_file, lookup_var, read_file)?;
        let (per_sk, per_sk_path) =
            load_optional_var_or_file_with(&per_sk_var, &per_sk_file, lookup_var, read_file)?;
        let (per_st, per_st_path) =
            load_optional_var_or_file_with(&per_st_var, &per_st_file, lookup_var, read_file)?;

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
                access_key_id_path: per_ak_path,
                secret_access_key,
                secret_access_key_path: per_sk_path,
                session_token: per_st,
                session_token_path: per_st_path,
            })
        } else if single_s3_store {
            let (fb_ak, fb_ak_path) = load_optional_var_or_file_with(
                "MYCTX_S3_ACCESS_KEY_ID",
                "MYCTX_S3_ACCESS_KEY_ID_FILE",
                lookup_var,
                read_file,
            )?;
            let (fb_sk, fb_sk_path) = load_optional_var_or_file_with(
                "MYCTX_S3_SECRET_ACCESS_KEY",
                "MYCTX_S3_SECRET_ACCESS_KEY_FILE",
                lookup_var,
                read_file,
            )?;
            let (fb_st, fb_st_path) = load_optional_var_or_file_with(
                "MYCTX_S3_SESSION_TOKEN",
                "MYCTX_S3_SESSION_TOKEN_FILE",
                lookup_var,
                read_file,
            )?;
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
                    access_key_id_path: fb_ak_path,
                    secret_access_key,
                    secret_access_key_path: fb_sk_path,
                    session_token: fb_st,
                    session_token_path: fb_st_path,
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

    // Per-store identities strictly override shared MYCTX_BLOBS_IDENTITIES(_FILE) (no implicit union).
    // When `load_identities == false` (e.g. `gc-blobs`, `s3-qualify`, `drain-uploads`), skip reading
    // identity env/files completely so least-privilege maintenance users never need read access to private keys.
    let (identities, identities_path) = if load_identities {
        let per_id_var = format!("MYCTX_STORE_{upper}_IDENTITIES");
        let per_id_file = format!("{per_id_var}_FILE");
        let (per_id, per_id_path) =
            load_optional_var_or_file_with(&per_id_var, &per_id_file, lookup_var, read_file)?;
        if per_id.is_some() {
            (per_id, per_id_path)
        } else {
            load_optional_var_or_file_with(
                "MYCTX_BLOBS_IDENTITIES",
                "MYCTX_BLOBS_IDENTITIES_FILE",
                lookup_var,
                read_file,
            )?
        }
    } else {
        (None, None)
    };

    if let Some(ref id_secret) = identities
        && id_secret.expose_secret().len() > MAX_IDENTITIES_BYTES
    {
        anyhow::bail!(
            "age identities for store {store_name:?} exceed maximum size of {MAX_IDENTITIES_BYTES} bytes"
        );
    }

    Ok(StoreSecrets {
        s3,
        identities,
        identities_path,
    })
}

pub fn resolve_all_store_secrets<F, R>(
    s3_stores: &[StoreName],
    encrypted_stores: &[StoreName],
    lookup_var: F,
    read_file: R,
) -> Result<HashMap<StoreName, StoreSecrets>>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    resolve_all_store_secrets_filtered(
        s3_stores,
        encrypted_stores,
        None,
        true,
        lookup_var,
        read_file,
    )
}

pub fn resolve_all_store_secrets_filtered<F, R>(
    s3_stores: &[StoreName],
    encrypted_stores: &[StoreName],
    target_store: Option<&StoreName>,
    load_identities: bool,
    lookup_var: F,
    read_file: R,
) -> Result<HashMap<StoreName, StoreSecrets>>
where
    F: Fn(&str) -> Option<String>,
    R: Fn(&str) -> io::Result<String>,
{
    let s3_set: HashSet<&StoreName> = s3_stores.iter().collect();
    let encrypted_set: HashSet<&StoreName> = encrypted_stores.iter().collect();
    let mut all_names: Vec<&StoreName> =
        Vec::with_capacity(encrypted_stores.len().max(s3_stores.len()));
    let mut seen: HashSet<&StoreName> = HashSet::new();
    encrypted_stores
        .iter()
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
        let wants_identities = load_identities && encrypted_set.contains(name);
        let entry = resolve_store_secrets_with(
            name,
            is_s3,
            single_s3_store,
            wants_identities,
            &lookup_var,
            &read_file,
        )?;
        map.insert(name.clone(), entry);
        anyhow::Ok(())
    })?;
    Ok(map)
}
