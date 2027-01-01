use anyhow::{Context, Result};
use myctx_secret::SecretText;
use myctx_types::StoreName;
use serde::Deserialize;

use crate::auth::resolve_raw_auth;
use crate::embeddings::{EmbeddingsConfig, RawEmbeddingsConfig, resolve_raw_embeddings};
use crate::files::{
    EncryptedStoreBootstrapConfig, EncryptedStoreCliConfig, EncryptedStoreCliTarget, FilesConfig,
    FilesValidationMode, LocalStoreQualifyConfig, RawFilesConfig, RecipientPolicy,
    S3StoreBootstrapConfig, S3StoreCliConfig, StoreConfig, resolve_raw_files,
};
use crate::old_variables::refuse_old_variables;
use crate::secrets::{RuntimeSecrets, find_all_store_identities, find_store_identities};
use crate::server::resolve_raw_server;
use crate::{Config, RawConfig, one_table};

#[derive(Debug, Clone, Deserialize)]
struct RawFilesOnlyConfig {
    #[serde(default)]
    files: RawFilesConfig,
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

fn into_s3_bootstrap(bundle: EncryptedStoreCliConfig) -> Result<S3StoreBootstrapConfig> {
    let store = bundle.target.into_s3(&bundle.store_name)?;
    Ok(S3StoreBootstrapConfig {
        store_name: bundle.store_name,
        files: bundle.files,
        store,
    })
}

fn into_s3_cli(bundle: EncryptedStoreCliConfig) -> Result<S3StoreCliConfig> {
    let store = bundle.target.into_s3(&bundle.store_name)?;
    Ok(S3StoreCliConfig {
        store_name: bundle.store_name,
        files: bundle.files,
        store,
        identities: bundle.identities,
    })
}

fn into_encrypted_bootstrap(bundle: EncryptedStoreCliConfig) -> EncryptedStoreBootstrapConfig {
    EncryptedStoreBootstrapConfig {
        store_name: bundle.store_name,
        files: bundle.files,
        target: bundle.target,
    }
}

impl Config {
    fn load_encrypted_store(
        store_name: &StoreName,
        opts: EncryptedStoreLoadOpts,
    ) -> Result<EncryptedStoreCliConfig> {
        refuse_old_variables()?;
        let config = Self::read_config_toml()?;
        let raw: RawFilesOnlyConfig = crate::parse_toml(&config.contents)
            .with_context(|| format!("failed to parse [files] from {}", config.source))?;
        config.refuse_open_secret(raw.files.has_secret())?;
        Self::encrypted_store(raw.files, store_name, opts, |k| std::env::var(k).ok())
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

    /// Load and strictly validate only the `[files]` section of `config.toml` without requiring
    /// DB URLs, OAuth signing keys, S3 credentials, or `age` private identities (e.g. `backup-manifest`).
    pub fn load_files_only() -> Result<FilesConfig> {
        let toml_str = Self::read_config_toml()?.contents;
        Self::from_toml_files_only(&toml_str)
    }

    /// Only `[embeddings]`, for the commands of the database owner. They need no other setting or secret.
    pub fn load_embeddings_only() -> Result<EmbeddingsConfig> {
        refuse_old_variables()?;
        let config = Self::read_config_toml().context(
            "this command needs [embeddings] from config.toml. If the database owner cannot read the file, mount it into the container or put its text into MYCTX_CONFIG_TOML",
        )?;
        let raw: RawEmbeddingsOnlyConfig = crate::parse_toml(&config.contents)
            .with_context(|| format!("failed to parse [embeddings] from {}", config.source))?;
        config.refuse_open_secret(raw.embeddings.has_token())?;
        resolve_raw_embeddings(raw.embeddings)
    }

    /// Pure/testable strict `[files]`-only loader (no DB, OAuth, S3, or identity secrets required).
    pub fn from_toml_files_only(toml_str: &str) -> Result<FilesConfig> {
        let raw: RawFilesOnlyConfig =
            crate::parse_toml(toml_str).context("failed to parse [files] in config.toml")?;
        resolve_raw_files(raw.files, FilesValidationMode::Strict)
    }

    /// Load a local store (`LocalPlaintext` or `LocalEncrypted`) in bootstrap mode for `myctx local-qualify --store <name>`.
    /// Works pre-init and post-init without requiring DB URLs, OAuth signing keys, S3 credentials, or `age` identities.
    pub fn load_for_local_qualify(store_name: &StoreName) -> Result<LocalStoreQualifyConfig> {
        let toml_str = Self::read_config_toml()?.contents;
        Self::from_toml_for_local_qualify(&toml_str, store_name)
    }

    /// Pure/testable loader for `local-qualify --store <name>`.
    pub fn from_toml_for_local_qualify(
        toml_str: &str,
        store_name: &StoreName,
    ) -> Result<LocalStoreQualifyConfig> {
        let raw: RawFilesOnlyConfig =
            crate::parse_toml(toml_str).context("failed to parse [files] in config.toml")?;
        let files = resolve_raw_files(raw.files, FilesValidationMode::Bootstrap)?;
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
            files,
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

    /// Pure/testable bootstrap loader for `keys --store <name> inspect` on either `LocalEncrypted` or `S3Encrypted`.
    pub fn from_toml_for_encrypted_inspect(
        toml_str: &str,
        store_name: &StoreName,
    ) -> Result<EncryptedStoreBootstrapConfig> {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Bootstrap,
            require_pq_writable: false,
            load_identities: false,
        };
        Self::from_toml_for_encrypted_store_with_env(toml_str, store_name, opts, |_| None)
            .map(into_encrypted_bootstrap)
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

    /// Pure/testable bootstrap loader for `keys --store <name> init` (S3 stores).
    pub fn from_toml_for_keys_init(
        toml_str: &str,
        store_name: &StoreName,
    ) -> Result<S3StoreBootstrapConfig> {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Bootstrap,
            require_pq_writable: true,
            load_identities: false,
        };
        into_s3_bootstrap(Self::from_toml_for_encrypted_store_with_env(
            toml_str,
            store_name,
            opts,
            |_| None,
        )?)
    }

    /// Load a single S3 store configuration + credentials for `myctx s3-qualify --store <name>`.
    /// Works pre-init (bootstrap mode), post-init, and on `legacy-read-only` stores without
    /// requiring DB URLs, OAuth signing keys, or `age` private identities.
    pub fn load_for_s3_qualify(store_name: &StoreName) -> Result<S3StoreBootstrapConfig> {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Bootstrap,
            require_pq_writable: false,
            load_identities: false,
        };
        into_s3_bootstrap(Self::load_encrypted_store(store_name, opts)?)
    }

    /// Load a strictly validated S3 store configuration + credentials WITHOUT reading any `age`
    /// private identity files (for identity-free S3 maintenance commands like `keys drain-uploads`).
    pub fn load_s3_store_for_cli_no_identities(store_name: &StoreName) -> Result<S3StoreCliConfig> {
        into_s3_cli(Self::load_encrypted_store_for_cli(store_name, false)?)
    }

    /// Load configuration + store secrets for offline blob administration CLIs (`gc-blobs`,
    /// `migrate-blobs`, `verify-blobs --all-stores`) without requiring OAuth signing keys or
    /// `MYCTX_DB_URL`.
    ///
    /// - When `require_identities == false` (`gc-blobs`), `age` private identities are NOT
    ///   required (preserving least-privilege identity-free orphan sweeping).
    /// - When `target_store` is `Some(name)`, credential/identity checks apply only to that store
    ///   (while full `[files.stores]` namespace validation still runs across all configured stores).
    pub fn load_for_blobs_cli(
        db_url: SecretText,
        require_identities: bool,
        target_store: Option<&StoreName>,
    ) -> Result<Self> {
        refuse_old_variables()?;
        let config = Self::read_config_toml()?;
        let raw: RawConfig = crate::parse_toml(&config.contents)
            .with_context(|| format!("failed to parse {}", config.source))?;
        config.refuse_open_secret(raw.has_secret())?;
        Self::for_blobs_cli(raw, db_url, require_identities, target_store, |k| {
            std::env::var(k).ok()
        })
    }

    /// Pure/testable loader for offline blob administration CLIs (no OAuth signing key required).
    pub fn from_toml_for_blobs_cli_with_env(
        toml_str: &str,
        db_url: SecretText,
        require_identities: bool,
        target_store: Option<&StoreName>,
        lookup_var: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let raw = crate::parse_toml(toml_str).context("failed to parse config.toml")?;
        Self::for_blobs_cli(raw, db_url, require_identities, target_store, lookup_var)
    }

    fn for_blobs_cli(
        raw: RawConfig,
        db_url: SecretText,
        require_identities: bool,
        target_store: Option<&StoreName>,
        lookup_var: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let server = resolve_raw_server(raw.server)?;
        let auth = resolve_raw_auth(raw.auth)?;
        let files = resolve_raw_files(raw.files, FilesValidationMode::Strict)?;
        let mut secrets = RuntimeSecrets::empty_for_db_url(db_url);
        // `gc` runs without the private keys, so nobody has to give it the right to read them.
        if require_identities {
            let mut stores = files.encrypted_stores();
            stores.retain(|name, _| target_store.is_none_or(|target| name == target));
            secrets.store_identities = find_all_store_identities(&stores, &lookup_var)?;
        }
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
        cfg.validate_with_store_policy(
            FilesValidationMode::Strict,
            require_identities,
            target_store,
        )?;
        Ok(cfg)
    }

    /// Pure/testable strict S3 CLI loader (no DB or OAuth secrets required).
    pub fn from_toml_for_cli_with_env(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: impl Fn(&str) -> Option<String>,
    ) -> Result<S3StoreCliConfig> {
        into_s3_cli(Self::from_toml_for_encrypted_cli_with_env(
            toml_str, store_name, true, lookup_var,
        )?)
    }
}
