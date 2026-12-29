use std::fs;
use std::io;

use anyhow::{Context, Result};
use myctx_keyfiles::check_owner_only_file_mode;
use myctx_types::StoreName;
use serde::Deserialize;

use crate::auth::resolve_raw_auth;
use crate::files::{
    EncryptedStoreBootstrapConfig, EncryptedStoreCliConfig, EncryptedStoreCliTarget, FilesConfig,
    FilesValidationMode, LocalStoreQualifyConfig, RawFilesConfig, RecipientPolicy,
    S3StoreBootstrapConfig, S3StoreCliConfig, StoreConfig, resolve_raw_files,
};
use crate::prereqs::verify_s3_credentials_file_modes;
use crate::secrets::{
    RuntimeSecrets, missing_s3_creds_message, resolve_all_store_secrets_filtered,
};
use crate::server::resolve_raw_server;
use crate::{Config, RawConfig, one_table};

#[derive(Debug, Clone, Deserialize)]
struct RawFilesOnlyConfig {
    #[serde(default)]
    files: RawFilesConfig,
}

#[derive(Debug, Clone, Copy)]
struct EncryptedStoreLoadOpts {
    files_mode: FilesValidationMode,
    require_pq_writable: bool,
    load_identities: bool,
}

fn into_s3_bootstrap(bundle: EncryptedStoreCliConfig) -> Result<S3StoreBootstrapConfig> {
    let (store, credentials) = bundle.target.into_s3(&bundle.store_name)?;
    Ok(S3StoreBootstrapConfig {
        store_name: bundle.store_name,
        files: bundle.files,
        store,
        credentials,
    })
}

fn into_s3_cli(bundle: EncryptedStoreCliConfig) -> Result<S3StoreCliConfig> {
    let (store, credentials) = bundle.target.into_s3(&bundle.store_name)?;
    Ok(S3StoreCliConfig {
        store_name: bundle.store_name,
        files: bundle.files,
        store,
        credentials,
        identities: bundle.identities,
        identities_path: bundle.identities_path,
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
        let toml_str = Self::read_config_toml()?.contents;
        let bundle = Self::from_toml_for_encrypted_store_with_env(
            &toml_str,
            store_name,
            opts,
            |k| std::env::var(k).ok(),
            |p| fs::read_to_string(p),
        )?;
        if let EncryptedStoreCliTarget::S3 {
            ref credentials, ..
        } = bundle.target
        {
            verify_s3_credentials_file_modes(store_name, credentials)?;
        }
        if let Some(ref path) = bundle.identities_path {
            let label = format!("age identities file for store {store_name:?}");
            check_owner_only_file_mode(path, &label)?;
        }
        Ok(bundle)
    }

    fn from_toml_for_encrypted_store_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        opts: EncryptedStoreLoadOpts,
        lookup_var: F,
        read_file: R,
    ) -> Result<EncryptedStoreCliConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let raw: RawFilesOnlyConfig =
            toml::from_str(toml_str).context("failed to parse [files] in config.toml")?;
        let files = resolve_raw_files(raw.files, opts.files_mode)?;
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
        let s3_stores = files.s3_store_names();
        let needs_secrets = (opts.load_identities && store_cfg.encryption().is_some())
            || matches!(store_cfg, StoreConfig::S3Encrypted(_));
        let all_secrets = if needs_secrets {
            let encrypted_stores = files.encrypted_store_names();
            resolve_all_store_secrets_filtered(
                &s3_stores,
                &encrypted_stores,
                Some(store_name),
                opts.load_identities,
                lookup_var,
                read_file,
            )?
        } else {
            Default::default()
        };
        let entry = all_secrets.get(store_name);
        let identities = entry.and_then(|s| s.identities.clone());
        let identities_path = entry.and_then(|s| s.identities_path.clone());
        let target = match store_cfg {
            StoreConfig::LocalEncrypted(local) => EncryptedStoreCliTarget::Local(local),
            StoreConfig::S3Encrypted(s3) => {
                let credentials = entry
                    .and_then(|s| s.s3.clone())
                    .with_context(|| missing_s3_creds_message(store_name, s3_stores.len() == 1))?;
                EncryptedStoreCliTarget::S3 {
                    store: s3,
                    credentials: Box::new(credentials),
                }
            }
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
            identities_path,
        })
    }

    /// Load and strictly validate only the `[files]` section of `config.toml` without requiring
    /// DB URLs, OAuth signing keys, S3 credentials, or `age` private identities (e.g. `backup-manifest`).
    pub fn load_files_only() -> Result<FilesConfig> {
        let toml_str = Self::read_config_toml()?.contents;
        Self::from_toml_files_only(&toml_str)
    }

    /// Pure/testable strict `[files]`-only loader (no DB, OAuth, S3, or identity secrets required).
    pub fn from_toml_files_only(toml_str: &str) -> Result<FilesConfig> {
        let raw: RawFilesOnlyConfig =
            toml::from_str(toml_str).context("failed to parse [files] in config.toml")?;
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
            toml::from_str(toml_str).context("failed to parse [files] in config.toml")?;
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
    pub fn from_toml_for_encrypted_keys_init_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: F,
        read_file: R,
    ) -> Result<EncryptedStoreBootstrapConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Bootstrap,
            require_pq_writable: true,
            load_identities: false,
        };
        Self::from_toml_for_encrypted_store_with_env(
            toml_str, store_name, opts, lookup_var, read_file,
        )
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
    pub fn from_toml_for_encrypted_inspect_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: F,
        read_file: R,
    ) -> Result<EncryptedStoreBootstrapConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Bootstrap,
            require_pq_writable: false,
            load_identities: false,
        };
        Self::from_toml_for_encrypted_store_with_env(
            toml_str, store_name, opts, lookup_var, read_file,
        )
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
    pub fn from_toml_for_encrypted_cli_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        load_identities: bool,
        lookup_var: F,
        read_file: R,
    ) -> Result<EncryptedStoreCliConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Strict,
            require_pq_writable: false,
            load_identities,
        };
        Self::from_toml_for_encrypted_store_with_env(
            toml_str, store_name, opts, lookup_var, read_file,
        )
    }

    /// Pure/testable bootstrap loader for `keys --store <name> init` (S3 stores).
    pub fn from_toml_for_keys_init_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: F,
        read_file: R,
    ) -> Result<S3StoreBootstrapConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Bootstrap,
            require_pq_writable: true,
            load_identities: false,
        };
        into_s3_bootstrap(Self::from_toml_for_encrypted_store_with_env(
            toml_str, store_name, opts, lookup_var, read_file,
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

    /// Pure/testable loader for `s3-qualify --store <name>` (accepts pre-init, active, and
    /// `legacy-read-only` S3 stores; never reads `age` identity files).
    pub fn from_toml_for_s3_qualify_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: F,
        read_file: R,
    ) -> Result<S3StoreBootstrapConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let opts = EncryptedStoreLoadOpts {
            files_mode: FilesValidationMode::Bootstrap,
            require_pq_writable: false,
            load_identities: false,
        };
        into_s3_bootstrap(Self::from_toml_for_encrypted_store_with_env(
            toml_str, store_name, opts, lookup_var, read_file,
        )?)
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
        db_url: &str,
        require_identities: bool,
        target_store: Option<&StoreName>,
    ) -> Result<Self> {
        let toml_str = Self::read_config_toml()?.contents;
        let cfg = Self::from_toml_for_blobs_cli_with_env(
            &toml_str,
            db_url,
            require_identities,
            target_store,
            |k| std::env::var(k).ok(),
            |p| fs::read_to_string(p),
        )?;
        cfg.files
            .s3_store_names()
            .into_iter()
            .try_for_each(|name| {
                if let Some(filter) = target_store
                    && &name != filter
                {
                    return anyhow::Ok(());
                }
                if let Some(creds) = cfg.secrets.s3_credentials(&name) {
                    verify_s3_credentials_file_modes(&name, creds)?;
                }
                anyhow::Ok(())
            })?;
        if require_identities {
            cfg.files
                .encrypted_store_names()
                .into_iter()
                .try_for_each(|name| {
                    if let Some(filter) = target_store
                        && &name != filter
                    {
                        return anyhow::Ok(());
                    }
                    if let Some(path) = cfg.secrets.store_identities_path(&name) {
                        let label = format!("age identities file for store {name:?}");
                        check_owner_only_file_mode(path, &label)?;
                    }
                    anyhow::Ok(())
                })?;
        }
        Ok(cfg)
    }

    /// Pure/testable loader for offline blob administration CLIs (no OAuth signing key required).
    pub fn from_toml_for_blobs_cli_with_env<F, R>(
        toml_str: &str,
        db_url: &str,
        require_identities: bool,
        target_store: Option<&StoreName>,
        lookup_var: F,
        read_file: R,
    ) -> Result<Self>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        let raw: RawConfig = toml::from_str(toml_str).context("failed to parse config.toml")?;
        let server = resolve_raw_server(raw.server)?;
        let auth = resolve_raw_auth(raw.auth)?;
        let files = resolve_raw_files(raw.files, FilesValidationMode::Strict)?;
        let s3_stores = files.s3_store_names();
        let encrypted_stores = files.encrypted_store_names();
        let store_secrets = resolve_all_store_secrets_filtered(
            &s3_stores,
            &encrypted_stores,
            target_store,
            require_identities,
            lookup_var,
            read_file,
        )?;
        let mut secrets = RuntimeSecrets::empty_for_db_url(db_url);
        secrets.store_secrets = store_secrets;
        let mut cfg = Self {
            server,
            auth,
            files,
            plugins: one_table(raw.plugins, raw.sources)?,
            embeddings: raw.embeddings,
            quotas: raw.quotas,
            secrets,
        };
        cfg.validate_and_normalize_with_store_policy(
            FilesValidationMode::Strict,
            require_identities,
            target_store,
        )?;
        Ok(cfg)
    }

    /// Pure/testable strict S3 CLI loader (no DB or OAuth secrets required).
    pub fn from_toml_for_cli_with_env<F, R>(
        toml_str: &str,
        store_name: &StoreName,
        lookup_var: F,
        read_file: R,
    ) -> Result<S3StoreCliConfig>
    where
        F: Fn(&str) -> Option<String>,
        R: Fn(&str) -> io::Result<String>,
    {
        into_s3_cli(Self::from_toml_for_encrypted_cli_with_env(
            toml_str, store_name, true, lookup_var, read_file,
        )?)
    }
}
