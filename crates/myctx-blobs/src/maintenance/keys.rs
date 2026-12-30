use std::path::Path;

use anyhow::{Context, Result};
use myctx_age_keys::AgeIdentities;
use myctx_types::{GenerationCommitment, StoreId, StoreName};
use serde::Serialize;

use crate::crypto::KeyFileContents;
use crate::key_files::{KeyFiles, S3KeyFiles};
use crate::local_encrypted_store::{
    init_local_encrypted_store, inspect_local_encrypted_store, open_local_key_files,
    recover_existing_local_encrypted_store,
};
use crate::options::{
    EncryptedStoreOptions, KeyLocation, KeySetupOptions, MaintenanceOptions, RecipientPolicy,
    S3Connection, S3Credentials,
};
use crate::overlap::refuse_overlap_before_create;
use crate::s3::S3Client;

fn open_key_files(options: &MaintenanceOptions, store_id: StoreId) -> Result<Box<dyn KeyFiles>> {
    match &options.store {
        EncryptedStoreOptions::Local(local) => {
            let key_files = open_local_key_files(&local.blob_dir, &options.store_name, store_id)?;
            Ok(Box::new(key_files))
        }
        EncryptedStoreOptions::S3 { store, credentials } => {
            let key_files = open_s3_key_files(&options.store_name, &store.connection, credentials)?;
            Ok(Box::new(key_files))
        }
    }
}

fn open_s3_key_files(
    store_name: &StoreName,
    connection: &S3Connection,
    credentials: &S3Credentials,
) -> Result<S3KeyFiles> {
    let client = S3Client::new(connection, credentials)
        .with_context(|| format!("failed initializing S3 client for store {store_name:?}"))?;
    Ok(S3KeyFiles::new(client, connection.clone()))
}

/// Refuses to make a store inside another one, or around it.
fn refuse_overlap(options: &KeySetupOptions, target_root: &Path) -> Result<()> {
    refuse_overlap_before_create(&options.store_name, target_root, &options.local_roots)
        .with_context(|| {
            format!(
                "refusing to initialize local encrypted store {:?}",
                options.store_name
            )
        })
}

/// Public metadata for an initialized generation, including rotation.
#[derive(Debug, Clone)]
pub struct NewGeneration {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub min_next_gen: u32,
    pub commitment: GenerationCommitment,
    pub location: String,
    pub version: String,
    pub key_file_bytes: usize,
    pub recipient_count: usize,
    pub roundtrip_verified: bool,
}

/// Initialize generation 1 of any encrypted store (`LocalEncrypted` or `S3Encrypted`) in bootstrap mode:
/// - Refuses to run when `[files.stores.<name>.encryption]` already pins `store_id` or `generations`
///   unless `force == true`.
/// - For `LocalEncrypted`, NEVER overwrites an existing `.myctx-store` or `keys/gen-1.age`
///   (even with `force == true`) and fails closed if `sha256` exists.
/// - Mints a fresh immutable `StoreId` (UUIDv7) and random 32-byte `generation_key`.
/// - Encrypts `KeyFileContents` strictly to configured PQ recipients (`recipient_policy = "pq-required"`).
/// - If `verify_identities` is supplied, verifies round-trip decryption & commitment match BEFORE commit.
pub async fn init_keys(
    options: &KeySetupOptions,
    verify_identities: Option<&AgeIdentities>,
    force: bool,
) -> Result<NewGeneration> {
    if options.recipient_policy != RecipientPolicy::PqRequired {
        anyhow::bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot be initialized with `keys init`",
            options.store_name
        );
    }
    if !force && options.has_pinned_keys {
        anyhow::bail!(
            "store {:?} already configures `store_id` or `generations` in config.toml; refusing to mint a fresh store_id (pass --force only if intentionally re-initializing a clean S3 bucket/prefix)",
            options.store_name
        );
    }
    if options.recipients.is_empty() {
        anyhow::bail!(
            "store {:?} must configure at least one hybrid PQ age recipient (age1pq1...)",
            options.store_name
        );
    }

    let store_id = StoreId::now_v7();
    let gen_id = 1u32;
    let min_next_gen = 2u32;

    let (contents, generation_key, commitment) = KeyFileContents::generate(store_id, gen_id)?;
    let ciphertext = contents
        .seal(&options.recipients, options.recipient_policy)
        .context("failed encrypting the key file of generation 1")?;
    drop(contents);
    drop(generation_key);

    let roundtrip_verified = if let Some(identities) = verify_identities {
        let recovered =
            KeyFileContents::open_verified(&ciphertext, identities, store_id, gen_id, &commitment)
                .context(
                    "keys init round-trip decryption failed: configured identity cannot decrypt configured recipients",
                )?;
        drop(recovered);
        true
    } else {
        false
    };

    let key_file_bytes = ciphertext.len();
    let (location, version) = match &options.location {
        KeyLocation::Local { blob_dir } => {
            refuse_overlap(options, blob_dir)?;
            let (location, version) = init_local_encrypted_store(
                blob_dir,
                &options.store_name,
                store_id,
                &ciphertext,
                &options.local_roots,
            )
            .await?;
            (location, version.as_str().to_string())
        }
        KeyLocation::S3 {
            connection,
            credentials,
        } => {
            let key = connection.gen_key_object_key(gen_id);
            let key_files = open_s3_key_files(&options.store_name, connection, credentials)?;
            let ver = key_files
                .create(gen_id, &ciphertext)
                .await
                .with_context(|| {
                    format!(
                        "failed uploading initial generation key {key:?} exclusively (refusing to overwrite existing key)"
                    )
                })?;
            (key, ver.as_str().to_string())
        }
    };

    Ok(NewGeneration {
        store_name: options.store_name.clone(),
        store_id,
        gen_id,
        min_next_gen,
        commitment,
        location,
        version,
        key_file_bytes,
        recipient_count: options.recipients.len(),
        roundtrip_verified,
    })
}

/// Result of `myctx keys --store <name> init --recover-existing --identity <path>`.
#[derive(Debug, Clone)]
pub struct FinishedInit {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub min_next_gen: u32,
    pub commitment: GenerationCommitment,
    pub initial_store_name: StoreName,
    pub marker_created: bool,
}

/// Recover an interrupted local encrypted store initialization (`keys/gen-1.age` exists without
/// `.myctx-store`, or both exist and the operator lost the printed TOML snippet).
///
/// Reconstructed commitments are strictly trust-on-first-use operator output and never modify
/// `config.toml` automatically.
pub async fn finish_init(
    options: &KeySetupOptions,
    identities: &AgeIdentities,
) -> Result<FinishedInit> {
    let KeyLocation::Local { blob_dir } = &options.location else {
        anyhow::bail!(
            "`keys init --recover-existing` is only applicable to interrupted local encrypted store initialization; for S3 stores use `myctx keys --store {} inspect --gen 1 --identity <path>`",
            options.store_name
        );
    };

    refuse_overlap(options, blob_dir)?;
    let recovered = recover_existing_local_encrypted_store(
        blob_dir,
        &options.store_name,
        identities,
        &options.local_roots,
    )
    .await?;

    Ok(FinishedInit {
        store_name: options.store_name.clone(),
        store_id: recovered.contents.store_id,
        gen_id: recovered.contents.gen_id,
        min_next_gen: recovered.contents.gen_id.saturating_add(1),
        commitment: recovered.commitment,
        initial_store_name: recovered.marker.initial_store_name,
        marker_created: recovered.marker_created,
    })
}

/// Result of strictly read-only `myctx keys --store <name> inspect --gen <N> --identity <path>`.
#[derive(Debug, Clone)]
pub struct InspectedKey {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub min_next_gen: u32,
    pub commitment: GenerationCommitment,
    pub location: String,
    pub marker_initial_store_name: Option<StoreName>,
}

/// Strictly read-only inspection of `keys/gen-<gen_id>.age` on either a `LocalEncrypted` or
/// `S3Encrypted` store. Never mutates disk or S3 and never modifies
/// `config.toml`.
pub async fn inspect_key(
    options: &KeySetupOptions,
    gen_id: u32,
    identities: &AgeIdentities,
) -> Result<InspectedKey> {
    if gen_id == 0 {
        anyhow::bail!("--gen must be >= 1");
    }
    let outcome = match &options.location {
        KeyLocation::Local { blob_dir } => {
            let res = inspect_local_encrypted_store(blob_dir, gen_id, identities).await?;
            InspectedKey {
                store_name: options.store_name.clone(),
                store_id: res.contents.store_id,
                gen_id: res.contents.gen_id,
                min_next_gen: res.contents.gen_id.saturating_add(1),
                commitment: res.commitment,
                location: res.location,
                marker_initial_store_name: res.marker.map(|m| m.initial_store_name),
            }
        }
        KeyLocation::S3 {
            connection,
            credentials,
        } => {
            let key_files = open_s3_key_files(&options.store_name, connection, credentials)?;
            let versioned = key_files.read(gen_id).await?;
            let (contents, generation_key, commitment) =
                KeyFileContents::open_unverified(&versioned.bytes, identities, Some(gen_id))
                    .with_context(|| {
                        format!(
                            "failed decrypting the key file of generation {gen_id} at {}",
                            key_files.location(gen_id)
                        )
                    })?;
            drop(generation_key);
            InspectedKey {
                store_name: options.store_name.clone(),
                store_id: contents.store_id,
                gen_id: contents.gen_id,
                min_next_gen: contents.gen_id.saturating_add(1),
                commitment,
                location: key_files.location(gen_id),
                marker_initial_store_name: None,
            }
        }
    };
    Ok(outcome)
}

/// Summary of one generation re-wrapped by `myctx keys --store <name> rewrap`.
#[derive(Debug, Clone, Serialize)]
pub struct RewrappedKey {
    pub gen_id: u32,
    pub object_key: String,
    pub old_etag: String,
    pub new_etag: String,
    pub envelope_bytes: usize,
}

/// Outcome of `myctx keys --store <name> rewrap`.
#[derive(Debug, Clone, Serialize)]
pub struct RewrappedKeys {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub recipient_count: usize,
    pub rewrapped: Vec<RewrappedKey>,
}

/// Which private keys must open a new key file before it replaces the old one.
pub enum NewKeyCheck<'a> {
    /// Those given for opening the old one.
    SameIdentities,
    Only(&'a AgeIdentities),
    Skip,
}

/// Re-wrap one (`Some(gen_id)`) or all (`None`) configured generations in any encrypted store
/// (`LocalEncrypted` or `S3Encrypted`) to the store's current PQ `recipients`, using strict CAS
/// (`If-Match` on S3; a temp file that only one command can create + SHA-256 CAS + atomic `renameat` on local).
///
/// `decrypt_identities` open the present key files.
pub async fn rewrap_keys(
    options: &MaintenanceOptions,
    target_gen: Option<u32>,
    decrypt_identities: &AgeIdentities,
    check: NewKeyCheck<'_>,
) -> Result<RewrappedKeys> {
    if options.store.encryption().recipient_policy != RecipientPolicy::PqRequired {
        anyhow::bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot be rewrapped (migrate off legacy generations via rotate-gen)",
            options.store_name
        );
    }

    let enc = options.store.encryption();
    let store_id = enc.store_id;

    let targets: Vec<_> = match target_gen {
        Some(gen_id) => {
            let entry = enc.generation(gen_id).with_context(|| {
                format!(
                    "generation {gen_id} is not in [files.stores.{}.encryption].generations",
                    options.store_name
                )
            })?;
            vec![entry.clone()]
        }
        None => enc.generations.clone(),
    };
    if targets.is_empty() {
        anyhow::bail!(
            "no generations configured in [files.stores.{}.encryption].generations",
            options.store_name
        );
    }

    let key_files = open_key_files(options, store_id)?;

    let mut rewrapped = Vec::with_capacity(targets.len());
    for g in &targets {
        let loc = match &options.store {
            EncryptedStoreOptions::S3 { store, .. } => store.connection.gen_key_object_key(g.id),
            EncryptedStoreOptions::Local(_) => key_files.location(g.id),
        };
        let current = key_files
            .read(g.id)
            .await
            .with_context(|| format!("failed reading generation key {loc:?}"))?;
        let old_etag = current.version.as_str().to_string();

        let generation_key = KeyFileContents::open_verified(
            &current.bytes,
            decrypt_identities,
            store_id,
            g.id,
            &g.commitment,
        )
        .with_context(|| {
            format!(
                "failed decrypting/verifying generation {} ({loc:?}) against pinned commitment",
                g.id
            )
        })?;

        let new_contents = KeyFileContents::new(store_id, g.id, &generation_key)?;
        let new_ct = new_contents
            .seal(&enc.recipients, RecipientPolicy::PqRequired)
            .with_context(|| {
                format!(
                    "failed re-encrypting generation {} to current recipients",
                    g.id
                )
            })?;
        drop(new_contents);
        drop(generation_key);

        let must_open = match check {
            NewKeyCheck::SameIdentities => Some((
                decrypt_identities,
                format!(
                    "round-trip verification failed for rewrapped generation {}: loaded identities cannot decrypt the new recipients (pass --verify-identity <new_key>, include the new identity alongside the old one, or pass --skip-roundtrip-check)",
                    g.id
                ),
            )),
            NewKeyCheck::Only(identities) => Some((
                identities,
                format!(
                    "independent --verify-identity check failed for rewrapped generation {}: \
                     --verify-identity cannot decrypt the new key file on its own",
                    g.id
                ),
            )),
            NewKeyCheck::Skip => None,
        };
        if let Some((identities, failed)) = must_open {
            KeyFileContents::open_verified(&new_ct, identities, store_id, g.id, &g.commitment)
                .context(failed)?;
        }

        let envelope_bytes = new_ct.len();
        let new_version = key_files
            .replace_if_unchanged(g.id, &current.version, &new_ct)
            .await
            .with_context(|| {
                format!(
                    "failed CAS-replacing rewrapped generation {} ({loc:?})",
                    g.id
                )
            })?;

        rewrapped.push(RewrappedKey {
            gen_id: g.id,
            object_key: loc,
            old_etag,
            new_etag: new_version.as_str().to_string(),
            envelope_bytes,
        });
    }

    Ok(RewrappedKeys {
        store_name: options.store_name.clone(),
        store_id,
        recipient_count: enc.recipients.len(),
        rewrapped,
    })
}

/// Mint and publish the next generation key (`keys/gen-<Y>.age`) with strict exclusive CAS on any
/// encrypted store (`LocalEncrypted` or `S3Encrypted`, Playbook B Step 2).
///
/// Computes `next_id = max(config.min_next_gen, max_existing_gen + 1)` with checked `u32`
/// arithmetic so retired generation IDs are never reused and `u32::MAX` exhaustion fails closed.
pub async fn add_generation(
    options: &MaintenanceOptions,
    verify_identities: Option<&AgeIdentities>,
) -> Result<NewGeneration> {
    let enc = options.store.encryption();
    if enc.recipient_policy != RecipientPolicy::PqRequired {
        anyhow::bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot mint new generations with `rotate-gen --init-only`",
            options.store_name
        );
    }
    if enc.recipients.is_empty() {
        anyhow::bail!(
            "store {:?} must configure at least one hybrid PQ age recipient (age1pq1...)",
            options.store_name
        );
    }

    let store_id = enc.store_id;

    let key_files = open_key_files(options, store_id)?;
    let listed = key_files.list_generations().await?;
    if !listed.non_canonical.is_empty() {
        anyhow::bail!(
            "non-canonical generation key filename(s) {:?} in store {:?}; refusing to compute next generation ID",
            listed.non_canonical,
            options.store_name
        );
    }
    let max_existing_gen = listed.canonical.iter().copied().max();

    let next_in_store = match max_existing_gen {
        Some(m) => m
            .checked_add(1)
            .context("generation ID overflow: u32::MAX exhausted")?,
        None => 1u32,
    };
    let next_id = enc.min_next_gen.max(next_in_store);
    if enc.generation(next_id).is_some() {
        anyhow::bail!(
            "computed next generation ID {next_id} already exists in [files.stores.{}.encryption].generations; raise min_next_gen above max configured generation",
            options.store_name
        );
    }
    let new_min_next_gen = next_id
        .checked_add(1)
        .context("min_next_gen overflow: u32::MAX exhausted")?;

    let (contents, generation_key, commitment) = KeyFileContents::generate(store_id, next_id)?;
    let ciphertext = contents
        .seal(&enc.recipients, RecipientPolicy::PqRequired)
        .with_context(|| format!("failed encrypting the key file of generation {next_id}"))?;
    drop(contents);
    drop(generation_key);

    let roundtrip_verified = if let Some(identities) = verify_identities {
        let recovered =
            KeyFileContents::open_verified(&ciphertext, identities, store_id, next_id, &commitment)
                .context(
                    "rotate-gen --init-only round-trip decryption failed: loaded identity cannot decrypt configured recipients",
                )?;
        drop(recovered);
        true
    } else {
        false
    };

    let location = match &options.store {
        EncryptedStoreOptions::S3 { store, .. } => store.connection.gen_key_object_key(next_id),
        EncryptedStoreOptions::Local(_) => key_files.location(next_id),
    };
    let key_file_bytes = ciphertext.len();
    let version = key_files
        .create(next_id, &ciphertext)
        .await
        .with_context(|| {
            format!(
                "failed publishing new generation key {location:?} exclusively (refusing to overwrite existing key)"
            )
        })?;

    Ok(NewGeneration {
        store_name: options.store_name.clone(),
        store_id,
        gen_id: next_id,
        min_next_gen: new_min_next_gen,
        commitment,
        location,
        version: version.as_str().to_string(),
        key_file_bytes,
        recipient_count: enc.recipients.len(),
        roundtrip_verified,
    })
}
