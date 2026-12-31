//! Turns the settings of the stores into the options of `myctx-blobs`, which does not know the
//! settings. The values were checked when the settings were read.
//!
//! The server opens its stores with it, and so do the commands of the owner.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use myctx_age_keys::AgeIdentities;
use myctx_blobs::options::{
    EncryptedStoreOptions, EncryptionOptions, KeyLocation, KeySetupOptions, LocalEncryptedOptions,
    MaintenanceOptions, PinnedGeneration, RecipientPolicy, S3Connection, S3Credentials, S3Limits,
    S3Location, S3SseMode, S3StoreOptions, StoreOptions,
};
use myctx_blobs::{EncryptedStore, StoreRegistry};
use myctx_types::StoreName;

use crate::{
    Config, EncryptedStoreBootstrapConfig, EncryptedStoreCliConfig, EncryptedStoreCliTarget,
    FilesConfig, LocalEncryptedConfig, S3StoreConfig, StoreConfig, StoreEncryptionConfig,
};

/// Open all stores of the settings.
pub async fn open_registry(config: &Config) -> Result<StoreRegistry> {
    Ok(StoreRegistry::open(
        config.files.default_store.clone(),
        registry_options(config)?,
    )
    .await?)
}

/// The options of all stores for [`StoreRegistry`].
pub fn registry_options(config: &Config) -> Result<BTreeMap<StoreName, StoreOptions>> {
    config
        .files
        .validate_store_namespaces()
        .context("StoreRegistry refused to open due to overlapping store namespaces")?;
    all_stores(config)
}

/// Open the encrypted stores of the settings, and leave a plaintext store alone.
pub async fn open_encrypted_stores(config: &Config) -> Result<Vec<(StoreName, EncryptedStore)>> {
    config
        .files
        .validate_store_namespaces()
        .context("refused to open encrypted stores due to overlapping store namespaces")?;
    Ok(StoreRegistry::open_encrypted_stores(all_stores(config)?).await?)
}

/// Open the one store of a command.
pub async fn open_encrypted_store(
    bundle: &EncryptedStoreCliConfig,
    identities: &AgeIdentities,
) -> Result<EncryptedStore> {
    let options = encrypted_store(&bundle.target, &bundle.files)?;
    EncryptedStore::open(bundle.store_name.clone(), options, identities)
        .await
        .with_context(|| format!("failed opening store {:?}", bundle.store_name))
}

fn all_stores(config: &Config) -> Result<BTreeMap<StoreName, StoreOptions>> {
    config
        .files
        .stores
        .iter()
        .map(|(name, store)| Ok((name.clone(), store_options(config, name, store)?)))
        .collect()
}

/// The options of one store of the settings.
pub fn store_options(
    config: &Config,
    name: &StoreName,
    store: &StoreConfig,
) -> Result<StoreOptions> {
    let secrets = &config.secrets;
    Ok(match store {
        StoreConfig::LocalPlaintext(local) => StoreOptions::LocalPlaintext {
            blob_dir: local.blob_dir.clone(),
        },
        StoreConfig::LocalEncrypted(local) => StoreOptions::Encrypted {
            store: EncryptedStoreOptions::Local(Box::new(local_store(local, &config.files)?)),
            identities: secrets
                .store_identities(name)
                .with_context(|| {
                    format!(
                        "missing age private identities for configured local encrypted store {name:?}"
                    )
                })?
                .clone(),
        },
        StoreConfig::S3Encrypted(s3) => StoreOptions::Encrypted {
            store: EncryptedStoreOptions::S3 {
                credentials: secrets
                    .s3_credentials(name)
                    .with_context(|| {
                        format!("missing S3 credentials for configured store {name:?}")
                    })?
                    .clone(),
                store: Box::new(s3_store(s3, &config.files)?),
            },
            identities: secrets
                .store_identities(name)
                .with_context(|| {
                    format!("missing age private identities for configured store {name:?}")
                })?
                .clone(),
        },
    })
}

/// For the commands that re-wrap or rotate the keys of a store, or recover a file from it.
pub fn maintenance(bundle: &EncryptedStoreCliConfig) -> Result<MaintenanceOptions> {
    Ok(MaintenanceOptions {
        store_name: bundle.store_name.clone(),
        store: encrypted_store(&bundle.target, &bundle.files)?,
    })
}

/// For the commands that make or inspect the keys of a store, which may have none yet.
pub fn key_setup(bundle: &EncryptedStoreBootstrapConfig) -> KeySetupOptions {
    let encryption = bundle.target.encryption();
    KeySetupOptions {
        store_name: bundle.store_name.clone(),
        location: match &bundle.target {
            EncryptedStoreCliTarget::Local(local) => KeyLocation::Local {
                blob_dir: local.blob_dir.clone(),
            },
            EncryptedStoreCliTarget::S3 { store, credentials } => KeyLocation::S3 {
                location: Box::new(s3_location(store)),
                credentials: S3Credentials::clone(credentials),
            },
        },
        recipient_policy: recipient_policy(encryption.recipient_policy),
        recipients: encryption.recipients.clone(),
        has_pinned_keys: encryption.store_id.is_some() || !encryption.generations.is_empty(),
        local_roots: bundle
            .files
            .local_stores()
            .map(|(name, path, _)| (name.clone(), path.to_path_buf()))
            .collect(),
    }
}

fn encrypted_store(
    target: &EncryptedStoreCliTarget,
    files: &FilesConfig,
) -> Result<EncryptedStoreOptions> {
    Ok(match target {
        EncryptedStoreCliTarget::Local(local) => {
            EncryptedStoreOptions::Local(Box::new(local_store(local, files)?))
        }
        EncryptedStoreCliTarget::S3 { store, credentials } => EncryptedStoreOptions::S3 {
            store: Box::new(s3_store(store, files)?),
            credentials: S3Credentials::clone(credentials),
        },
    })
}

fn local_store(local: &LocalEncryptedConfig, files: &FilesConfig) -> Result<LocalEncryptedOptions> {
    Ok(LocalEncryptedOptions {
        blob_dir: local.blob_dir.clone(),
        encryption: encryption(&local.encryption)?,
        max_bytes_in_memory: files.upload_cutoff_bytes.into_inner(),
    })
}

/// A store without limits of its own for uploads takes those of `files`.
pub fn s3_store(store: &S3StoreConfig, files: &FilesConfig) -> Result<S3StoreOptions> {
    Ok(S3StoreOptions {
        location: s3_location(store),
        encryption: encryption(&store.encryption)?,
        upload_cutoff_bytes: store.effective_upload_cutoff_bytes(files),
        chunks_per_part: store.effective_chunks_per_part(files),
    })
}

pub fn s3_location(store: &S3StoreConfig) -> S3Location {
    S3Location {
        connection: S3Connection {
            endpoint: store.endpoint.clone(),
            region: store.region.clone(),
            bucket: store.bucket.clone(),
            path_style: store.path_style,
            sse: match store.sse {
                crate::S3SseMode::None => S3SseMode::None,
                crate::S3SseMode::Aes256 => S3SseMode::Aes256,
            },
            request_timeout: store.request_timeout.into_inner(),
            connect_timeout: store.connect_timeout.into_inner(),
            limits: S3Limits {
                max_part_bytes: store.provider_max_part_bytes.into_inner(),
                max_object_bytes: store.provider_max_object_bytes,
                ..S3Limits::DEFAULT
            },
        },
        prefix: store.prefix.clone(),
    }
}

/// Fails if the store has no keys yet.
pub fn encryption(encryption: &StoreEncryptionConfig) -> Result<EncryptionOptions> {
    Ok(EncryptionOptions {
        store_id: encryption.require_store_id()?,
        recipient_policy: recipient_policy(encryption.recipient_policy),
        active_gen: encryption.require_active_gen()?,
        min_next_gen: encryption.require_min_next_gen()?,
        generations: encryption
            .generations
            .iter()
            .map(|generation| PinnedGeneration {
                id: generation.id,
                commitment: generation.commitment.clone(),
            })
            .collect(),
        recipients: encryption.recipients.clone(),
    })
}

fn recipient_policy(policy: crate::RecipientPolicy) -> RecipientPolicy {
    match policy {
        crate::RecipientPolicy::PqRequired => RecipientPolicy::PqRequired,
        crate::RecipientPolicy::LegacyReadOnly => RecipientPolicy::LegacyReadOnly,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;
    use std::time::Duration;

    use myctx_age_keys::AgeRecipient;
    use myctx_blobs::options::{S3AccessKeyId, S3SecretAccessKey, S3SessionToken};
    use myctx_test_basics::test_pq_age_recipient;
    use myctx_types::{GenerationCommitment, GenerationId, StoreId};

    use super::*;
    use crate::{RuntimeSecrets, StoreSecrets};

    const LOCAL_ID: &str = "01950a1b-0000-7000-8000-000000000001";
    const S3_ID: &str = "01950a1b-0000-7000-8000-000000000002";

    fn config(files: &str, store_secrets: HashMap<StoreName, StoreSecrets>) -> Result<Config> {
        let mut secrets = RuntimeSecrets::empty_for_db_url(
            "postgres://myctx_mcp:pw@127.0.0.1:5432/context".into(),
        );
        secrets.store_secrets = store_secrets;
        crate::tests::test_config("", files, secrets)
    }

    /// The stores `local`, `local_enc` and `myb2` (S3), all with settings that are not the defaults.
    fn three_stores() -> Result<Config> {
        let recipient = test_pq_age_recipient(81)?;
        let s3 = S3Credentials {
            access_key_id: S3AccessKeyId::new("AKIA_TEST".into()),
            secret_access_key: S3SecretAccessKey::new("SECRET_TEST".into()),
            session_token: Some(S3SessionToken::new("SESSION_TEST".into())),
        };
        let secrets = |s3| {
            let identities = Some(crate::tests::test_identities()?);
            anyhow::Ok(StoreSecrets { s3, identities })
        };
        config(
            &format!(
                r#"
[files]
default_store = "myb2"
upload_cutoff_bytes = 2097152
multipart_chunks_per_part = 7

[files.stores.local]
type = "local"
blob_dir = "/tmp/stores-plain"

[files.stores.local_enc]
type = "local"
blob_dir = "/tmp/stores-enc"

[files.stores.local_enc.encryption]
mode = "encrypted"
store_id = "{LOCAL_ID}"
recipient_policy = "legacy-read-only"
active_gen = 2
min_next_gen = 4
generations = [{{ id = 1, commitment = "{a}" }}, {{ id = 2, commitment = "{b}" }}]
recipients = ["{recipient}"]

[files.stores.myb2]
type = "s3"
endpoint = "https://s3.example.com"
region = "eu-1"
bucket = "myctx-blobs"
prefix = "prod"
path_style = false
sse = "aes256"
upload_cutoff_bytes = 3145728
chunks_per_part = 9
provider_max_part_bytes = 104857600
provider_max_object_bytes = 1099511627776
request_timeout = "90s"
connect_timeout = "4s"

[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{S3_ID}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{a}" }}]
recipients = ["{recipient}"]
"#,
                a = "a".repeat(64),
                b = "b".repeat(64),
            ),
            HashMap::from([
                (StoreName::try_new("local_enc")?, secrets(None)?),
                (StoreName::try_new("myb2")?, secrets(Some(s3))?),
            ]),
        )
    }

    #[test]
    fn options_have_every_value_of_the_settings() -> Result<()> {
        let config = three_stores()?;
        let recipients = vec![AgeRecipient::try_new_pq(test_pq_age_recipient(81)?)?];
        let commitment = |letter: &str| GenerationCommitment::try_new(letter.repeat(64));
        let mut stores = registry_options(&config)?;
        let configured_keys = |name: &str| {
            let keys = config.secrets.store_identities(&StoreName::try_new(name)?);
            anyhow::Ok(keys.context("no private keys")?.recipients()?)
        };

        let plain = stores.remove(&StoreName::try_new("local")?);
        assert!(matches!(
            plain,
            Some(StoreOptions::LocalPlaintext { blob_dir }) if blob_dir == Path::new("/tmp/stores-plain")
        ));

        let Some(StoreOptions::Encrypted {
            store: EncryptedStoreOptions::Local(local),
            identities,
        }) = stores.remove(&StoreName::try_new("local_enc")?)
        else {
            anyhow::bail!("expected a local encrypted store");
        };
        assert_eq!(identities.recipients()?, configured_keys("local_enc")?);
        assert_eq!(
            *local,
            LocalEncryptedOptions {
                blob_dir: "/tmp/stores-enc".into(),
                encryption: EncryptionOptions {
                    store_id: StoreId::parse(LOCAL_ID)?,
                    recipient_policy: RecipientPolicy::LegacyReadOnly,
                    active_gen: GenerationId::try_from(2)?,
                    min_next_gen: 4,
                    generations: vec![
                        PinnedGeneration {
                            id: GenerationId::FIRST,
                            commitment: commitment("a")?,
                        },
                        PinnedGeneration {
                            id: GenerationId::try_from(2)?,
                            commitment: commitment("b")?,
                        },
                    ],
                    recipients: recipients.clone(),
                },
                max_bytes_in_memory: 2_097_152,
            }
        );

        let Some(StoreOptions::Encrypted {
            store: EncryptedStoreOptions::S3 { store, credentials },
            identities,
        }) = stores.remove(&StoreName::try_new("myb2")?)
        else {
            anyhow::bail!("expected an S3 store");
        };
        assert_eq!(identities.recipients()?, configured_keys("myb2")?);
        assert_eq!(credentials.access_key_id.as_ref().expose(), "AKIA_TEST");
        assert_eq!(
            credentials.secret_access_key.as_ref().expose(),
            "SECRET_TEST"
        );
        assert_eq!(
            credentials
                .session_token
                .as_ref()
                .map(|t| t.as_ref().expose()),
            Some("SESSION_TEST")
        );
        assert_eq!(
            *store,
            S3StoreOptions {
                location: S3Location {
                    connection: S3Connection {
                        endpoint: "https://s3.example.com".parse()?,
                        region: myctx_types::S3Region::try_new("eu-1")?,
                        bucket: myctx_types::S3Bucket::try_new("myctx-blobs")?,
                        path_style: false,
                        sse: S3SseMode::Aes256,
                        request_timeout: Duration::from_secs(90),
                        connect_timeout: Duration::from_secs(4),
                        limits: S3Limits {
                            max_part_bytes: 104_857_600,
                            max_object_bytes: 1_099_511_627_776,
                            ..S3Limits::DEFAULT
                        },
                    },
                    prefix: myctx_types::S3Prefix::try_new("prod")?,
                },
                encryption: EncryptionOptions {
                    store_id: StoreId::parse(S3_ID)?,
                    recipient_policy: RecipientPolicy::PqRequired,
                    active_gen: GenerationId::FIRST,
                    min_next_gen: 2,
                    generations: vec![PinnedGeneration {
                        id: GenerationId::FIRST,
                        commitment: commitment("a")?,
                    }],
                    recipients,
                },
                upload_cutoff_bytes: 3_145_728,
                chunks_per_part: 9,
            }
        );
        Ok(())
    }

    #[test]
    fn an_s3_store_without_limits_of_its_own_takes_the_common_ones() -> Result<()> {
        let config = three_stores()?;
        let mut settings = config
            .files
            .s3_store(&StoreName::try_new("myb2")?)
            .context("myb2")?
            .clone();
        settings.upload_cutoff_bytes = None;
        settings.chunks_per_part = None;
        let options = s3_store(&settings, &config.files)?;
        assert_eq!(options.upload_cutoff_bytes, 2_097_152);
        assert_eq!(options.chunks_per_part, 7);
        Ok(())
    }

    #[test]
    fn a_store_with_pinned_keys_is_not_new() -> Result<()> {
        let config = three_stores()?;
        let name = StoreName::try_new("local_enc")?;
        let mut settings = config
            .files
            .local_encrypted_store(&name)
            .context("local_enc")?
            .clone();
        let setup = |local: &LocalEncryptedConfig| {
            key_setup(&EncryptedStoreBootstrapConfig {
                store_name: name.clone(),
                files: config.files.clone(),
                target: EncryptedStoreCliTarget::Local(Box::new(local.clone())),
            })
        };

        let pinned = setup(&settings);
        assert!(pinned.has_pinned_keys);
        let roots: Vec<&str> = pinned
            .local_roots
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(roots, ["local", "local_enc"]);

        settings.encryption.store_id = None;
        assert!(setup(&settings).has_pinned_keys, "it has generations");
        settings.encryption.generations.clear();
        assert!(!setup(&settings).has_pinned_keys);
        Ok(())
    }
}
