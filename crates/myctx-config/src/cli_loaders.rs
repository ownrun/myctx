use std::path::PathBuf;

use anyhow::{Context, Result};
use myctx_age_keys::AgeIdentities;
use myctx_blobs::options::RecipientPolicy;
use myctx_secret::SecretText;
use myctx_types::StoreName;
use serde::Deserialize;

use crate::embeddings::{EmbeddingsConfig, RawEmbeddingsConfig, resolve_raw_embeddings};
use crate::files::{
    FilesConfig, FilesValidationMode, LocalEncryptedConfig, RawFilesConfig, S3StoreConfig,
    StoreConfig, StoreEncryptionConfig, resolve_raw_files,
};
use crate::old_variables::refuse_old_variables;
use crate::secrets::{RuntimeSecrets, find_all_store_identities, find_store_identities};
use crate::{Config, RawConfig};

/// Backend-specific target for an encrypted-store CLI operation (`LocalEncrypted` or `S3Encrypted`).
#[derive(Debug, Clone)]
pub enum EncryptedStoreCliTarget {
    Local(Box<LocalEncryptedConfig>),
    S3(Box<S3StoreConfig>),
}

impl EncryptedStoreCliTarget {
    /// Return the encryption configuration for this target store.
    pub fn encryption(&self) -> &StoreEncryptionConfig {
        match self {
            Self::Local(local) => &local.encryption,
            Self::S3(store) => &store.encryption,
        }
    }

    /// Extract the S3 store config, failing if the target is a local store.
    pub fn into_s3(self, store_name: &StoreName) -> Result<S3StoreConfig> {
        match self {
            Self::S3(store) => Ok(*store),
            Self::Local(_) => {
                anyhow::bail!(
                    "store {store_name:?} is not configured as type = \"s3\" in [files.stores]"
                )
            }
        }
    }
}

/// Bootstrap bundle for `myctx keys --store <name> init` / `inspect` on any encrypted store
/// (`LocalEncrypted` or `S3Encrypted`) without requiring DB, OAuth, or `age` identity secrets.
#[derive(Debug, Clone)]
pub struct EncryptedStoreBootstrapConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub target: EncryptedStoreCliTarget,
}

/// Strictly validated bundle for encrypted-store CLI commands (`keys rewrap`, `keys rotate-gen`,
/// `verify-blobs --store`, `recover-blob --store`) on either `LocalEncrypted` or `S3Encrypted`
/// without requiring DB or OAuth secrets.
#[derive(Debug, Clone)]
pub struct EncryptedStoreCliConfig {
    pub store_name: StoreName,
    pub files: FilesConfig,
    pub target: EncryptedStoreCliTarget,
    pub identities: Option<AgeIdentities>,
}

/// Bootstrap bundle for `myctx local-qualify --store <name>` on any local store
/// (`LocalPlaintext` or `LocalEncrypted`) without requiring DB, OAuth, S3, or `age` identity secrets.
#[derive(Debug, Clone)]
pub struct LocalStoreQualifyConfig {
    pub store_name: StoreName,
    pub blob_dir: PathBuf,
    pub is_encrypted: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct RawFilesOnlyConfig {
    #[serde(default)]
    files: RawFilesConfig,
    #[serde(default)]
    secrets: crate::encrypted::Envelope,
}

#[derive(Debug, Clone, Deserialize)]
struct RawEmbeddingsOnlyConfig {
    #[serde(default)]
    embeddings: RawEmbeddingsConfig,
}

#[derive(Debug, Clone, Copy)]
struct EncryptedStoreLoadOpts {
    files_mode: FilesValidationMode,
    require_pq_writable: bool,
    load_identities: bool,
}

fn into_encrypted_bootstrap(bundle: EncryptedStoreCliConfig) -> EncryptedStoreBootstrapConfig {
    EncryptedStoreBootstrapConfig {
        store_name: bundle.store_name,
        files: bundle.files,
        target: bundle.target,
    }
}

/// For a command that needs no other table.
fn read_files_table() -> Result<RawFilesConfig> {
    refuse_old_variables()?;
    if let Some(files) = crate::encrypted::command_settings(|raw| raw.files.clone()) {
        return Ok(files);
    }
    let config = Config::read_config_toml()?;
    let mut raw: RawFilesOnlyConfig = crate::parse_toml(&config.contents)
        .with_context(|| format!("failed to parse [files] from {}", config.source))?;
    let mut plain = false;
    raw.files
        .visit_secrets(&mut |_, setting| plain |= setting.is_plain());
    config.refuse_open_secret(plain)?;
    Ok(raw.files)
}

impl Config {
    fn load_encrypted_store(
        store_name: &StoreName,
        opts: EncryptedStoreLoadOpts,
    ) -> Result<EncryptedStoreCliConfig> {
        Self::encrypted_store(read_files_table()?, store_name, opts, |k| {
            std::env::var(k).ok()
        })
    }

    fn from_toml_for_encrypted_store_with_env(
        toml_str: &str,
        store_name: &StoreName,
        opts: EncryptedStoreLoadOpts,
        lookup_var: impl Fn(&str) -> Option<String>,
    ) -> Result<EncryptedStoreCliConfig> {
        let raw: RawFilesOnlyConfig =
            crate::parse_toml(toml_str).context("failed to parse [files] in config.toml")?;
        Self::encrypted_store(raw.files, store_name, opts, lookup_var)
    }

    fn encrypted_store(
        raw: RawFilesConfig,
        store_name: &StoreName,
        opts: EncryptedStoreLoadOpts,
        lookup_var: impl Fn(&str) -> Option<String>,
    ) -> Result<EncryptedStoreCliConfig> {
        let files = resolve_raw_files(raw, opts.files_mode)?;
        let store_cfg = files
            .store(store_name)
            .cloned()
            .with_context(|| format!("store {store_name:?} is not configured in [files.stores]"))?;
        if opts.require_pq_writable
            && store_cfg
                .encryption()
                .is_some_and(|e| e.recipient_policy != RecipientPolicy::PqRequired)
        {
            anyhow::bail!(
                "store {store_name:?} has recipient_policy = \"legacy-read-only\" and cannot be initialized with `keys init`"
            );
        }
        let identities = store_cfg
            .encryption()
            .filter(|_| opts.load_identities)
            .map(|encryption| {
                let classical_keys = encryption.recipient_policy.classical_keys();
                find_store_identities(store_name, classical_keys, &lookup_var)
            })
            .transpose()?
            .flatten();
        let target = match store_cfg {
            StoreConfig::LocalEncrypted(local) => EncryptedStoreCliTarget::Local(local),
            StoreConfig::S3Encrypted(s3) => EncryptedStoreCliTarget::S3(s3),
            StoreConfig::LocalPlaintext(_) => {
                if opts.files_mode == FilesValidationMode::Bootstrap {
                    anyhow::bail!(
                        "store {store_name:?} is a plaintext local store without [encryption]; add [files.stores.{store_name}.encryption] or choose an encrypted store"
                    );
                }
                anyhow::bail!(
                    "store {store_name:?} is a plaintext local store without [encryption]; choose an encrypted store"
                );
            }
        };
        Ok(EncryptedStoreCliConfig {
            store_name: store_name.clone(),
            files,
            target,
            identities,
        })
    }

    /// Only `[embeddings]`, for the commands of the database owner. They need no other setting or secret.
    pub fn load_embeddings_only() -> Result<EmbeddingsConfig> {
        refuse_old_variables()?;
        if let Some(embeddings) = crate::encrypted::command_settings(|raw| raw.embeddings.clone()) {
            return resolve_raw_embeddings(embeddings);
        }
        let config = Self::read_config_toml().context(
            "this command needs [embeddings] from config.toml. If the database owner cannot read the file, mount it into the container or put its text into MYCTX_CONFIG_TOML and remove MYCTX_CONFIG",
        )?;
        let mut raw: RawEmbeddingsOnlyConfig = crate::parse_toml(&config.contents)
            .with_context(|| format!("failed to parse [embeddings] from {}", config.source))?;
        let mut plain = false;
        raw.embeddings
            .visit_secrets(&mut |_, setting| plain |= setting.is_plain());
        config.refuse_open_secret(plain)?;
        resolve_raw_embeddings(raw.embeddings)
    }

    /// Only `[files]`, for `backup-manifest`. It needs no secret from a variable.
    pub fn from_toml_files_only(toml_str: &str) -> Result<FilesConfig<()>> {
        Ok(Self::backup_settings(toml_str)?.0)
    }

    /// Read public store metadata and paths that must stay out of backups from the same document.
    pub fn backup_settings(toml_str: &str) -> Result<(FilesConfig<()>, Vec<PathBuf>)> {
        let raw: RawFilesOnlyConfig =
            crate::parse_toml(toml_str).context("failed to parse [files] in config.toml")?;
        Ok((raw.files.for_backup()?, raw.secrets.key_files()))
    }

    /// Load a local store (`LocalPlaintext` or `LocalEncrypted`) in bootstrap mode for `myctx local-qualify --store <name>`.
    /// Works pre-init and post-init without DB URLs, OAuth signing keys or `age` identities.
    pub fn load_for_local_qualify(store_name: &StoreName) -> Result<LocalStoreQualifyConfig> {
        Self::store_for_local_qualify(read_files_table()?, store_name)
    }

    /// Pure/testable loader for `local-qualify --store <name>`.
    pub fn from_toml_for_local_qualify(
        toml_str: &str,
        store_name: &StoreName,
    ) -> Result<LocalStoreQualifyConfig> {
        let raw: RawFilesOnlyConfig =
            crate::parse_toml(toml_str).context("failed to parse [files] in config.toml")?;
        Self::store_for_local_qualify(raw.files, store_name)
    }

    fn store_for_local_qualify(
        raw: RawFilesConfig,
        store_name: &StoreName,
    ) -> Result<LocalStoreQualifyConfig> {
        let files = resolve_raw_files(raw, FilesValidationMode::Bootstrap)?;
        let (blob_dir, is_encrypted) = match files.store(store_name) {
            Some(StoreConfig::LocalPlaintext(local)) => (local.blob_dir.clone(), false),
            Some(StoreConfig::LocalEncrypted(local)) => (local.blob_dir.clone(), true),
            Some(StoreConfig::S3Encrypted(_)) => {
                anyhow::bail!(
                    "store {store_name:?} is configured as type = \"s3\"; use `myctx s3-qualify --store {store_name}` instead"
                );
            }
            None => {
                anyhow::bail!("store {store_name:?} is not configured in [files.stores]");
            }
        };
        Ok(LocalStoreQualifyConfig {
            store_name: store_name.clone(),
            blob_dir,
            is_encrypted,
        })
    }

    /// Load an encrypted store (`LocalEncrypted` or `S3Encrypted`) in bootstrap mode for
    /// `myctx keys --store <name> init`. Does NOT require DB, OAuth, or `age` identities.
    pub fn load_encrypted_store_for_keys_init(
        store_name: &StoreName,
    ) -> Result<EncryptedStoreBootstrapConfig> {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Bootstrap,
            require_pq_writable: true,
            load_identities: false,
        };
        Self::load_encrypted_store(store_name, opts).map(into_encrypted_bootstrap)
    }

    /// Pure/testable bootstrap loader for `keys --store <name> init` on either `LocalEncrypted` or `S3Encrypted`.
    pub fn from_toml_for_encrypted_keys_init(
        toml_str: &str,
        store_name: &StoreName,
    ) -> Result<EncryptedStoreBootstrapConfig> {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Bootstrap,
            require_pq_writable: true,
            load_identities: false,
        };
        Self::from_toml_for_encrypted_store_with_env(toml_str, store_name, opts, |_| None)
            .map(into_encrypted_bootstrap)
    }

    /// Load an encrypted store (`LocalEncrypted` or `S3Encrypted`, including `legacy-read-only`) in
    /// bootstrap mode for `myctx keys --store <name> inspect`. Does NOT require DB, OAuth, or `age` identities.
    pub fn load_encrypted_store_for_inspect(
        store_name: &StoreName,
    ) -> Result<EncryptedStoreBootstrapConfig> {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Bootstrap,
            require_pq_writable: false,
            load_identities: false,
        };
        Self::load_encrypted_store(store_name, opts).map(into_encrypted_bootstrap)
    }

    /// Load a strictly validated encrypted store (`LocalEncrypted` or `S3Encrypted`) plus optional
    /// env identities (when `load_identities == true`) for CLI commands (`keys rewrap`,
    /// `keys rotate-gen`, `verify-blobs --store`, `recover-blob --store`) without requiring DB or
    /// OAuth secrets.
    pub fn load_encrypted_store_for_cli(
        store_name: &StoreName,
        load_identities: bool,
    ) -> Result<EncryptedStoreCliConfig> {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Strict,
            require_pq_writable: false,
            load_identities,
        };
        Self::load_encrypted_store(store_name, opts)
    }

    /// Load the store and the address paired with it from the same copy of the settings.
    pub fn load_encrypted_store_with_database(
        store_name: &StoreName,
        load_identities: bool,
    ) -> Result<(EncryptedStoreCliConfig, Option<SecretText>)> {
        refuse_old_variables()?;
        #[derive(Deserialize, Default)]
        struct Address {
            db_url: Option<crate::secrets::SecretSetting>,
        }
        #[derive(Deserialize)]
        struct Settings {
            #[serde(default)]
            server: Address,
            files: RawFilesConfig,
        }
        let raw = if let Some(opened) = crate::encrypted::command_settings(|raw| Settings {
            server: Address {
                db_url: raw.server.as_ref().and_then(|server| server.db_url.clone()),
            },
            files: raw.files.clone(),
        }) {
            opened
        } else {
            let config = Self::read_config_toml()?;
            let mut raw: Settings =
                crate::parse_toml(&config.contents).context("failed to parse store settings")?;
            let mut plain = raw
                .server
                .db_url
                .as_ref()
                .is_some_and(crate::secrets::SecretSetting::is_plain);
            raw.files
                .visit_secrets(&mut |_, setting| plain |= setting.is_plain());
            config.refuse_open_secret(plain)?;
            raw
        };
        let db_url = raw
            .server
            .db_url
            .map(crate::secrets::SecretSetting::into_text)
            .transpose()
            .context("invalid server.db_url")?;
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Strict,
            require_pq_writable: false,
            load_identities,
        };
        let store = Self::encrypted_store(raw.files, store_name, opts, |k| std::env::var(k).ok())?;
        Ok((store, db_url))
    }

    /// Pure/testable strict CLI loader for either `LocalEncrypted` or `S3Encrypted` stores.
    pub fn from_toml_for_encrypted_cli_with_env(
        toml_str: &str,
        store_name: &StoreName,
        load_identities: bool,
        lookup_var: impl Fn(&str) -> Option<String>,
    ) -> Result<EncryptedStoreCliConfig> {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Strict,
            require_pq_writable: false,
            load_identities,
        };
        Self::from_toml_for_encrypted_store_with_env(toml_str, store_name, opts, lookup_var)
    }

    /// Load a single S3 store configuration + credentials for `myctx s3-qualify --store <name>`.
    /// Works pre-init (bootstrap mode), post-init, and on `legacy-read-only` stores without
    /// requiring DB URLs, OAuth signing keys, or `age` private identities.
    pub fn load_for_s3_qualify(store_name: &StoreName) -> Result<S3StoreConfig> {
        let files = resolve_raw_files(read_files_table()?, FilesValidationMode::Bootstrap)?;
        match files.store(store_name) {
            Some(StoreConfig::S3Encrypted(s3)) => Ok((**s3).clone()),
            Some(StoreConfig::LocalPlaintext(_) | StoreConfig::LocalEncrypted(_)) => {
                anyhow::bail!(
                    "store {store_name:?} is configured as type = \"local\"; use `myctx local-qualify --store {store_name}` instead"
                );
            }
            None => {
                anyhow::bail!("store {store_name:?} is not configured in [files.stores]");
            }
        }
    }

    /// Load a strictly validated S3 store configuration + credentials WITHOUT reading any `age`
    /// private identity files (for identity-free S3 maintenance commands like `keys drain-uploads`).
    pub fn load_s3_store_for_cli_no_identities(store_name: &StoreName) -> Result<S3StoreConfig> {
        Self::load_encrypted_store_for_cli(store_name, false)?
            .target
            .into_s3(store_name)
    }

    /// Load the full settings for offline blob commands. Migration and verification need the
    /// identities of all encrypted stores. Garbage collection needs none, even for one store.
    pub fn load_for_blobs_cli(require_identities: bool) -> Result<Self> {
        refuse_old_variables()?;
        Self::for_blobs_cli(Self::read_raw()?, require_identities, |k| {
            std::env::var(k).ok()
        })
    }

    /// Read the same settings from text with a caller-provided environment.
    pub fn from_toml_for_blobs_cli_with_env(
        toml_str: &str,
        require_identities: bool,
        lookup_var: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let raw = crate::parse_toml(toml_str).context("failed to parse config.toml")?;
        Self::for_blobs_cli(raw, require_identities, lookup_var)
    }

    fn for_blobs_cli(
        raw: RawConfig,
        require_identities: bool,
        lookup_var: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        Self::resolve(raw, require_identities, |files| {
            Ok(RuntimeSecrets {
                store_identities: find_all_store_identities(
                    &files.encrypted_stores(),
                    &lookup_var,
                )?,
                ..Default::default()
            })
        })
    }
}
