use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use myctx_blobs::{
    EncryptedStore, GenKekEnvelope, KeyEnvelopeBackend, LocalEncryptedBlobStore, ParsedIdentities,
    S3Client, S3EncryptedBlobStore, S3KeyEnvelopeBackend, StoreLockGuard, decrypt_gen_kek_envelope,
    decrypt_gen_kek_envelope_bootstrap, encode_hex_lower, encrypt_gen_kek_envelope,
    init_local_encrypted_store, inspect_local_encrypted_store,
    open_local_key_envelope_backend_for_maintenance, recover_existing_local_encrypted_store,
    validate_pre_create_local_store_dirfd_overlaps,
};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::config::{
    EncryptedStoreBootstrapConfig, EncryptedStoreCliConfig, EncryptedStoreCliTarget, FilesConfig,
    RecipientPolicy,
};
use crate::validated::{AgeRecipient, GenerationCommitment, StoreId, StoreName};

/// Render the exact copy-paste TOML snippet for `[files.stores.<name>.encryption]`.
pub fn render_encryption_toml_snippet(
    store_name: &StoreName,
    store_id: StoreId,
    gen_id: u32,
    min_next_gen: u32,
    commitment: &GenerationCommitment,
    recipients: &[AgeRecipient],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("[files.stores.{store_name}.encryption]\n"));
    out.push_str("mode = \"encrypted\"\n");
    out.push_str(&format!("store_id = \"{store_id}\"\n"));
    out.push_str("recipient_policy = \"pq-required\"\n");
    out.push_str(&format!("active_gen = {gen_id}\n"));
    out.push_str(&format!("min_next_gen = {min_next_gen}\n"));
    out.push_str("generations = [\n");
    out.push_str(&format!(
        "  {{ id = {gen_id}, commitment = \"{commitment}\" }},\n"
    ));
    out.push_str("]\n");
    out.push_str("recipients = [\n");
    recipients.iter().for_each(|r| {
        out.push_str(&format!("  \"{}\",\n", r.as_str()));
    });
    out.push_str("]\n");
    out
}

async fn open_key_envelope_backend_for_maintenance(
    bundle: &EncryptedStoreCliConfig,
    store_id: StoreId,
) -> Result<(Box<dyn KeyEnvelopeBackend>, Option<StoreLockGuard>)> {
    match &bundle.target {
        EncryptedStoreCliTarget::Local(local) => {
            let (backend, lock) = open_local_key_envelope_backend_for_maintenance(
                &local.blob_dir,
                &bundle.store_name,
                store_id,
            )
            .await?;
            Ok((Box::new(backend), Some(lock)))
        }
        EncryptedStoreCliTarget::S3 { store, credentials } => {
            let client = S3Client::new(store, credentials).with_context(|| {
                format!(
                    "failed initializing S3 client for store {:?}",
                    bundle.store_name
                )
            })?;
            Ok((
                Box::new(S3KeyEnvelopeBackend::new(client, (**store).clone())),
                None,
            ))
        }
    }
}

fn pre_create_local_roots_and_siblings(
    files: &FilesConfig,
    store_name: &StoreName,
    target_root: &Path,
) -> Result<Vec<(StoreName, PathBuf)>> {
    let all_local_roots: Vec<(StoreName, PathBuf)> = files
        .local_stores()
        .map(|(name, path, _)| (name.clone(), path.to_path_buf()))
        .collect();
    #[cfg(unix)]
    validate_pre_create_local_store_dirfd_overlaps(store_name, target_root, &all_local_roots)?;
    #[cfg(not(unix))]
    let _ = target_root;
    Ok(all_local_roots
        .into_iter()
        .filter(|(name, _)| name != store_name)
        .collect())
}

/// Public metadata for an initialized generation, including rotation.
#[derive(Debug, Clone, Serialize)]
pub struct KeysInitOutcome {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub min_next_gen: u32,
    pub commitment: GenerationCommitment,
    pub object_key: String,
    pub etag: String,
    pub envelope_bytes: usize,
    pub recipient_count: usize,
    pub roundtrip_verified: bool,
}

impl KeysInitOutcome {
    /// Render the exact copy-paste TOML snippet for `[files.stores.<name>.encryption]`.
    pub fn render_toml_snippet(&self, recipients: &[AgeRecipient]) -> String {
        render_encryption_toml_snippet(
            &self.store_name,
            self.store_id,
            self.gen_id,
            self.min_next_gen,
            &self.commitment,
            recipients,
        )
    }

    /// Render the exact TOML update hint for `[files.stores.<name>.encryption]`.
    pub fn render_toml_update_hint(&self) -> String {
        format!(
            "# Update [files.stores.{}.encryption] in config.toml:\n\
             # 1. Keep existing generations during migration and add the new generation:\n\
             #      {{ id = {}, commitment = \"{}\" }},\n\
             # 2. Switch active writes and advance the monotonic floor:\n\
             active_gen = {}\n\
             min_next_gen = {}\n",
            self.store_name, self.gen_id, self.commitment, self.gen_id, self.min_next_gen
        )
    }
}

/// Initialize generation 1 of any encrypted store (`LocalEncrypted` or `S3Encrypted`) in bootstrap mode:
/// - Refuses to run when `[files.stores.<name>.encryption]` already pins `store_id` or `generations`
///   unless `force == true`.
/// - For `LocalEncrypted`, NEVER overwrites an existing `.myctx-store` or `keys/gen-1.age`
///   (even with `force == true`) and fails closed if `sha256` exists (RFC 0008 Section 5.5).
/// - Mints a fresh immutable `StoreId` (UUIDv7) and random 32-byte `gen_kek`.
/// - Encrypts `GenKekEnvelope` strictly to configured PQ recipients (`recipient_policy = "pq-required"`).
/// - If `verify_identities` is supplied, verifies round-trip decryption & commitment match BEFORE commit.
pub async fn run_keys_init_encrypted(
    bundle: &EncryptedStoreBootstrapConfig,
    verify_identities: Option<&ParsedIdentities>,
    force: bool,
) -> Result<KeysInitOutcome> {
    let enc = bundle.target.encryption();
    if enc.recipient_policy != RecipientPolicy::PqRequired {
        anyhow::bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot be initialized with `keys init`",
            bundle.store_name
        );
    }
    if !force && (enc.store_id.is_some() || !enc.generations.is_empty()) {
        anyhow::bail!(
            "store {:?} already configures `store_id` or `generations` in config.toml; refusing to mint a fresh store_id (pass --force only if intentionally re-initializing a clean S3 bucket/prefix)",
            bundle.store_name
        );
    }
    if enc.recipients.is_empty() {
        anyhow::bail!(
            "store {:?} must configure at least one hybrid PQ age recipient (age1pq1...)",
            bundle.store_name
        );
    }

    let store_id = StoreId::now_v7();
    let gen_id = 1u32;
    let min_next_gen = 2u32;

    let (envelope, kek, commitment) = GenKekEnvelope::generate(store_id, gen_id)?;
    let ciphertext = encrypt_gen_kek_envelope(&envelope, &enc.recipients, enc.recipient_policy)
        .context("failed encrypting generation 1 KEK envelope")?;
    drop(envelope);
    drop(kek);

    let roundtrip_verified = if let Some(identities) = verify_identities {
        let recovered =
            decrypt_gen_kek_envelope(&ciphertext, identities, store_id, gen_id, &commitment)
                .context(
                    "keys init round-trip decryption failed: configured identity cannot decrypt configured recipients",
                )?;
        drop(recovered);
        true
    } else {
        false
    };

    let envelope_bytes = ciphertext.len();
    let (object_key, etag) = match &bundle.target {
        EncryptedStoreCliTarget::Local(local) => {
            let sibling_roots = pre_create_local_roots_and_siblings(
                &bundle.files,
                &bundle.store_name,
                &local.blob_dir,
            )?;
            let _marker = init_local_encrypted_store(
                &local.blob_dir,
                &bundle.store_name,
                store_id,
                &ciphertext,
                &sibling_roots,
            )
            .await?;
            let location = local
                .blob_dir
                .join("keys")
                .join(format!("gen-{gen_id}.age"))
                .display()
                .to_string();
            let sha_hex = encode_hex_lower(&Sha256::digest(&ciphertext));
            (location, sha_hex)
        }
        EncryptedStoreCliTarget::S3 { store, credentials } => {
            let client = S3Client::new(store, credentials).with_context(|| {
                format!(
                    "failed initializing S3 client for store {:?}",
                    bundle.store_name
                )
            })?;
            let key = store.gen_key_object_key(gen_id);
            let backend = S3KeyEnvelopeBackend::new(client, (**store).clone());
            let ver = backend
                .create_envelope_exclusive(gen_id, &ciphertext)
                .await
                .with_context(|| {
                    format!(
                        "failed uploading initial generation key {key:?} exclusively (refusing to overwrite existing key)"
                    )
                })?;
            (key, ver.as_str().to_string())
        }
    };

    Ok(KeysInitOutcome {
        store_name: bundle.store_name.clone(),
        store_id,
        gen_id,
        min_next_gen,
        commitment,
        object_key,
        etag,
        envelope_bytes,
        recipient_count: enc.recipients.len(),
        roundtrip_verified,
    })
}

/// Result of `myctx keys --store <name> init --recover-existing --identity <path>`.
#[derive(Debug, Clone)]
pub struct KeysRecoverExistingOutcome {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub min_next_gen: u32,
    pub commitment: GenerationCommitment,
    pub initial_store_name: StoreName,
    pub marker_created: bool,
}

impl KeysRecoverExistingOutcome {
    /// Render the trust-on-first-use TOML snippet for `[files.stores.<name>.encryption]`.
    pub fn render_toml_snippet(&self, recipients: &[AgeRecipient]) -> String {
        render_encryption_toml_snippet(
            &self.store_name,
            self.store_id,
            self.gen_id,
            self.min_next_gen,
            &self.commitment,
            recipients,
        )
    }
}

/// Recover an interrupted local encrypted store initialization (`keys/gen-1.age` exists without
/// `.myctx-store`, or both exist and the operator lost the printed TOML snippet).
///
/// Reconstructed commitments are strictly trust-on-first-use operator output and never modify
/// `config.toml` automatically (RFC 0008 Section 5.5).
pub async fn run_keys_init_recover_existing(
    bundle: &EncryptedStoreBootstrapConfig,
    identity_path: &Path,
) -> Result<KeysRecoverExistingOutcome> {
    let EncryptedStoreCliTarget::Local(local) = &bundle.target else {
        anyhow::bail!(
            "`keys init --recover-existing` is only applicable to interrupted local encrypted store initialization; for S3 stores use `myctx keys --store {} inspect --gen 1 --identity <path>`",
            bundle.store_name
        );
    };

    let sibling_roots =
        pre_create_local_roots_and_siblings(&bundle.files, &bundle.store_name, &local.blob_dir)?;
    let identities = ParsedIdentities::from_file(identity_path, false).with_context(|| {
        format!(
            "failed reading --identity file {} for --recover-existing",
            identity_path.display()
        )
    })?;
    let recovered = recover_existing_local_encrypted_store(
        &local.blob_dir,
        &bundle.store_name,
        &identities,
        &sibling_roots,
    )
    .await?;
    drop(identities);

    Ok(KeysRecoverExistingOutcome {
        store_name: bundle.store_name.clone(),
        store_id: recovered.envelope.store_id,
        gen_id: recovered.envelope.gen_id,
        min_next_gen: recovered.envelope.gen_id.saturating_add(1),
        commitment: recovered.commitment,
        initial_store_name: recovered.marker.initial_store_name,
        marker_created: recovered.marker_created,
    })
}

/// Result of strictly read-only `myctx keys --store <name> inspect --gen <N> --identity <path>`.
#[derive(Debug, Clone)]
pub struct KeysInspectOutcome {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub min_next_gen: u32,
    pub commitment: GenerationCommitment,
    pub envelope_location: String,
    pub marker_present: bool,
    pub marker_initial_store_name: Option<StoreName>,
}

impl KeysInspectOutcome {
    /// Render the trust-on-first-use TOML snippet for `[files.stores.<name>.encryption]`.
    pub fn render_toml_snippet(&self, recipients: &[AgeRecipient]) -> String {
        format!(
            "# NOTE: Single-generation snippet for generation {} only.\n\
             # On an established multi-generation store, merge `{{ id = {}, commitment = \"{}\" }}`\n\
             # into your existing `generations = [...]` list and preserve your existing `active_gen`\n\
             # and `min_next_gen` instead of copying this block verbatim and dropping other generations.\n\
             {}",
            self.gen_id,
            self.gen_id,
            self.commitment,
            render_encryption_toml_snippet(
                &self.store_name,
                self.store_id,
                self.gen_id,
                self.min_next_gen,
                &self.commitment,
                recipients,
            )
        )
    }
}

/// Strictly read-only inspection of `keys/gen-<gen_id>.age` on either a `LocalEncrypted` or
/// `S3Encrypted` store (RFC 0008 Section 5.5). Never mutates disk or S3 and never modifies
/// `config.toml`.
pub async fn run_keys_inspect(
    bundle: &EncryptedStoreBootstrapConfig,
    gen_id: u32,
    identity_path: &Path,
) -> Result<KeysInspectOutcome> {
    if gen_id == 0 {
        anyhow::bail!("--gen must be >= 1");
    }
    let allow_legacy =
        bundle.target.encryption().recipient_policy == RecipientPolicy::LegacyReadOnly;
    let identities =
        ParsedIdentities::from_file(identity_path, allow_legacy).with_context(|| {
            format!(
                "failed reading --identity file {} for keys inspect",
                identity_path.display()
            )
        })?;

    let outcome = match &bundle.target {
        EncryptedStoreCliTarget::Local(local) => {
            let res = inspect_local_encrypted_store(&local.blob_dir, gen_id, &identities).await?;
            let location = local
                .blob_dir
                .join("keys")
                .join(format!("gen-{gen_id}.age"))
                .display()
                .to_string();
            KeysInspectOutcome {
                store_name: bundle.store_name.clone(),
                store_id: res.envelope.store_id,
                gen_id: res.envelope.gen_id,
                min_next_gen: res.envelope.gen_id.saturating_add(1),
                commitment: res.commitment,
                envelope_location: location,
                marker_present: res.marker.is_some(),
                marker_initial_store_name: res.marker.map(|m| m.initial_store_name),
            }
        }
        EncryptedStoreCliTarget::S3 { store, credentials } => {
            let client = S3Client::new(store, credentials).with_context(|| {
                format!(
                    "failed initializing S3 client for store {:?}",
                    bundle.store_name
                )
            })?;
            let backend = S3KeyEnvelopeBackend::new(client, (**store).clone());
            let versioned = backend.read_envelope(gen_id).await?;
            let (envelope, kek, commitment) =
                decrypt_gen_kek_envelope_bootstrap(&versioned.bytes, &identities, Some(gen_id))
                    .with_context(|| {
                        format!(
                            "failed decrypting generation {gen_id} envelope at {}",
                            backend.envelope_location(gen_id)
                        )
                    })?;
            drop(kek);
            KeysInspectOutcome {
                store_name: bundle.store_name.clone(),
                store_id: envelope.store_id,
                gen_id: envelope.gen_id,
                min_next_gen: envelope.gen_id.saturating_add(1),
                commitment,
                envelope_location: backend.envelope_location(gen_id),
                marker_present: false,
                marker_initial_store_name: None,
            }
        }
    };
    drop(identities);
    Ok(outcome)
}

/// Optional best-effort lookup of env/file identities for `keys init` round-trip self-check.
/// Bounds file reads to 64 KiB, enforces owner-only permissions (`mode & 0o077 == 0`), and
/// zeroizes raw file/env buffers immediately after parsing.
pub fn lookup_optional_identities_from_env(
    store_name: &StoreName,
) -> Result<Option<ParsedIdentities>> {
    let suffix = store_name.env_suffix();
    let per_store_file = format!("MYCTX_STORE_{suffix}_IDENTITIES_FILE");
    let per_store_inline = format!("MYCTX_STORE_{suffix}_IDENTITIES");

    if let Some(parsed) = read_optional_identities_pair(&per_store_file, &per_store_inline)? {
        return Ok(Some(parsed));
    }
    read_optional_identities_pair("MYCTX_BLOBS_IDENTITIES_FILE", "MYCTX_BLOBS_IDENTITIES")
}

fn read_optional_identities_pair(
    file_var: &str,
    inline_var: &str,
) -> Result<Option<ParsedIdentities>> {
    if let Ok(path_str) = std::env::var(file_var)
        && !path_str.trim().is_empty()
    {
        let path = PathBuf::from(path_str.trim());
        let parsed = ParsedIdentities::from_file(&path, false)
            .with_context(|| format!("failed reading {file_var} at {}", path.display()))?;
        return Ok(Some(parsed));
    }
    if let Ok(inline) = std::env::var(inline_var) {
        let raw = Zeroizing::new(inline);
        if !raw.trim().is_empty() {
            let parsed = ParsedIdentities::parse(raw.trim(), false)
                .with_context(|| format!("failed parsing {inline_var}"))?;
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

/// Summary of one generation re-wrapped by `myctx-mcp keys --store <name> rewrap`.
#[derive(Debug, Clone, Serialize)]
pub struct RewrappedGenSummary {
    pub gen_id: u32,
    pub object_key: String,
    pub old_etag: String,
    pub new_etag: String,
    pub envelope_bytes: usize,
}

/// Outcome of `myctx-mcp keys --store <name> rewrap`.
#[derive(Debug, Clone, Serialize)]
pub struct KeysRewrapOutcome {
    pub store_name: String,
    pub store_id: String,
    pub recipient_count: usize,
    pub rewrapped: Vec<RewrappedGenSummary>,
}

/// Re-wrap one (`Some(gen_id)`) or all (`None`) configured generations in any encrypted store
/// (`LocalEncrypted` or `S3Encrypted`) to the store's current PQ `recipients`, using strict CAS
/// (`If-Match` on S3; exclusive `.maintenance.lock` + SHA-256 CAS + atomic `renameat` on local).
///
/// - `identity_override_path` selects ONLY the decryption identity override (never implicitly
///   trusted as the new server identity when `verify_identity_path` is supplied).
/// - `verify_identity_path` (mutually exclusive with `skip_roundtrip_check`) verifies that the
///   newly re-encrypted envelope decrypts using ONLY `verify_identity_path` before committing!
pub async fn run_keys_rewrap_encrypted(
    bundle: &EncryptedStoreCliConfig,
    target_gen: Option<u32>,
    identity_override_path: Option<&Path>,
    verify_identity_path: Option<&Path>,
    skip_roundtrip_check: bool,
) -> Result<KeysRewrapOutcome> {
    if skip_roundtrip_check && verify_identity_path.is_some() {
        anyhow::bail!("--verify-identity cannot be combined with --skip-roundtrip-check");
    }
    if bundle.target.encryption().recipient_policy != RecipientPolicy::PqRequired {
        anyhow::bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot be rewrapped (migrate off legacy generations via rotate-gen)",
            bundle.store_name
        );
    }

    let decrypt_identities = if let Some(path) = identity_override_path {
        ParsedIdentities::from_file(path, false).with_context(|| {
            format!("failed loading override --identity file {}", path.display())
        })?
    } else {
        let raw = bundle.identities.as_ref().with_context(|| {
            format!(
                "missing age private identities for store {:?} (set MYCTX_STORE_{}_IDENTITIES_FILE, MYCTX_BLOBS_IDENTITIES_FILE, or pass --identity <path>)",
                bundle.store_name,
                bundle.store_name.env_suffix()
            )
        })?;
        ParsedIdentities::parse(raw.expose_secret(), false).with_context(|| {
            format!(
                "failed parsing age private identities for store {:?}",
                bundle.store_name
            )
        })?
    };

    let verify_identities =
        if let Some(path) = verify_identity_path {
            Some(ParsedIdentities::from_file(path, false).with_context(|| {
                format!("failed loading --verify-identity file {}", path.display())
            })?)
        } else {
            None
        };

    let outcome = run_keys_rewrap_encrypted_with_parsed_identities(
        bundle,
        target_gen,
        decrypt_identities,
        verify_identities.as_ref(),
        skip_roundtrip_check,
    )
    .await;
    drop(verify_identities);
    outcome
}

/// Testable unified rewrap helper accepting pre-parsed decryption and optional independent
/// verification identities.
pub async fn run_keys_rewrap_encrypted_with_parsed_identities(
    bundle: &EncryptedStoreCliConfig,
    target_gen: Option<u32>,
    decrypt_identities: ParsedIdentities,
    verify_identities: Option<&ParsedIdentities>,
    skip_roundtrip_check: bool,
) -> Result<KeysRewrapOutcome> {
    if skip_roundtrip_check && verify_identities.is_some() {
        anyhow::bail!("--verify-identity cannot be combined with --skip-roundtrip-check");
    }
    let enc = bundle.target.encryption();
    if enc.recipient_policy != RecipientPolicy::PqRequired {
        anyhow::bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot be rewrapped",
            bundle.store_name
        );
    }
    let store_id = enc.require_store_id()?;

    let targets: Vec<_> = match target_gen {
        Some(gen_id) => {
            let entry = enc.generation(gen_id).with_context(|| {
                format!(
                    "generation {gen_id} is not in [files.stores.{}.encryption].generations",
                    bundle.store_name
                )
            })?;
            vec![entry.clone()]
        }
        None => enc.generations.clone(),
    };
    if targets.is_empty() {
        anyhow::bail!(
            "no generations configured in [files.stores.{}.encryption].generations",
            bundle.store_name
        );
    }

    let (backend, _maintenance_lock) =
        open_key_envelope_backend_for_maintenance(bundle, store_id).await?;

    let mut rewrapped = Vec::with_capacity(targets.len());
    for g in &targets {
        let loc = match &bundle.target {
            EncryptedStoreCliTarget::S3 { store, .. } => store.gen_key_object_key(g.id),
            EncryptedStoreCliTarget::Local(_) => backend.envelope_location(g.id),
        };
        let current = backend
            .read_envelope(g.id)
            .await
            .with_context(|| format!("failed reading generation key {loc:?}"))?;
        let old_etag = current.version.as_str().to_string();

        let kek = decrypt_gen_kek_envelope(
            &current.bytes,
            &decrypt_identities,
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

        let new_env = GenKekEnvelope::new(store_id, g.id, &kek)?;
        let new_ct =
            encrypt_gen_kek_envelope(&new_env, &enc.recipients, RecipientPolicy::PqRequired)
                .with_context(|| {
                    format!(
                        "failed re-encrypting generation {} to current recipients",
                        g.id
                    )
                })?;
        drop(new_env);
        drop(kek);

        if !skip_roundtrip_check {
            if let Some(verify_only) = verify_identities {
                let verified_kek = decrypt_gen_kek_envelope(
                    &new_ct,
                    verify_only,
                    store_id,
                    g.id,
                    &g.commitment,
                )
                .with_context(|| {
                    format!(
                        "independent --verify-identity check failed for rewrapped generation {}: \
                         --verify-identity cannot decrypt the newly re-encrypted envelope on its own",
                        g.id
                    )
                })?;
                drop(verified_kek);
            } else {
                let verified_kek = decrypt_gen_kek_envelope(
                    &new_ct,
                    &decrypt_identities,
                    store_id,
                    g.id,
                    &g.commitment,
                )
                .with_context(|| {
                    format!(
                        "round-trip verification failed for rewrapped generation {}: loaded identities cannot decrypt the new recipients (pass --verify-identity <new_key>, include the new identity alongside the old one, or pass --skip-roundtrip-check)",
                        g.id
                    )
                })?;
                drop(verified_kek);
            }
        }

        let envelope_bytes = new_ct.len();
        let new_version = backend
            .replace_envelope_cas(g.id, &current.version, &new_ct)
            .await
            .with_context(|| {
                format!(
                    "failed CAS-replacing rewrapped generation {} ({loc:?})",
                    g.id
                )
            })?;

        rewrapped.push(RewrappedGenSummary {
            gen_id: g.id,
            object_key: loc,
            old_etag,
            new_etag: new_version.as_str().to_string(),
            envelope_bytes,
        });
    }

    drop(decrypt_identities);
    drop(_maintenance_lock);

    Ok(KeysRewrapOutcome {
        store_name: bundle.store_name.to_string(),
        store_id: store_id.to_string(),
        recipient_count: enc.recipients.len(),
        rewrapped,
    })
}

/// Mint and publish the next generation key (`keys/gen-<Y>.age`) with strict exclusive CAS on any
/// encrypted store (`LocalEncrypted` or `S3Encrypted`, Playbook B Step 2).
///
/// Computes `next_id = max(config.min_next_gen, max_existing_gen + 1)` with checked `u32`
/// arithmetic so retired generation IDs are never reused and `u32::MAX` exhaustion fails closed.
pub async fn run_keys_rotate_gen_init_encrypted(
    bundle: &EncryptedStoreCliConfig,
    verify_identities: Option<&ParsedIdentities>,
) -> Result<KeysInitOutcome> {
    let enc = bundle.target.encryption();
    if enc.recipient_policy != RecipientPolicy::PqRequired {
        anyhow::bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot mint new generations with `rotate-gen --init-only`",
            bundle.store_name
        );
    }
    if enc.recipients.is_empty() {
        anyhow::bail!(
            "store {:?} must configure at least one hybrid PQ age recipient (age1pq1...)",
            bundle.store_name
        );
    }

    let store_id = enc.require_store_id()?;
    let config_min_next_gen = enc.require_min_next_gen()?;

    let (backend, _maintenance_lock) =
        open_key_envelope_backend_for_maintenance(bundle, store_id).await?;
    let listed = backend.list_generations().await?;
    if !listed.non_canonical.is_empty() {
        anyhow::bail!(
            "non-canonical generation key filename(s) {:?} in store {:?}; refusing to compute next generation ID",
            listed.non_canonical,
            bundle.store_name
        );
    }
    let max_existing_gen = listed.canonical.iter().copied().max();

    let backend_next = match max_existing_gen {
        Some(m) => m
            .checked_add(1)
            .context("generation ID overflow: u32::MAX exhausted")?,
        None => 1u32,
    };
    let next_id = config_min_next_gen.max(backend_next);
    if next_id == 0 {
        anyhow::bail!("computed next generation ID must be >= 1");
    }
    if enc.generation(next_id).is_some() {
        anyhow::bail!(
            "computed next generation ID {next_id} already exists in [files.stores.{}.encryption].generations; raise min_next_gen above max configured generation",
            bundle.store_name
        );
    }
    let new_min_next_gen = next_id
        .checked_add(1)
        .context("min_next_gen overflow: u32::MAX exhausted")?;

    let (envelope, kek, commitment) = GenKekEnvelope::generate(store_id, next_id)?;
    let ciphertext =
        encrypt_gen_kek_envelope(&envelope, &enc.recipients, RecipientPolicy::PqRequired)
            .with_context(|| format!("failed encrypting generation {next_id} KEK envelope"))?;
    drop(envelope);
    drop(kek);

    let roundtrip_verified = if let Some(identities) = verify_identities {
        let recovered =
            decrypt_gen_kek_envelope(&ciphertext, identities, store_id, next_id, &commitment)
                .context(
                    "rotate-gen --init-only round-trip decryption failed: loaded identity cannot decrypt configured recipients",
                )?;
        drop(recovered);
        true
    } else {
        false
    };

    let object_key = match &bundle.target {
        EncryptedStoreCliTarget::S3 { store, .. } => store.gen_key_object_key(next_id),
        EncryptedStoreCliTarget::Local(_) => backend.envelope_location(next_id),
    };
    let envelope_bytes = ciphertext.len();
    let version = backend
        .create_envelope_exclusive(next_id, &ciphertext)
        .await
        .with_context(|| {
            format!(
                "failed publishing new generation key {object_key:?} exclusively (refusing to overwrite existing key)"
            )
        })?;
    drop(_maintenance_lock);

    Ok(KeysInitOutcome {
        store_name: bundle.store_name.clone(),
        store_id,
        gen_id: next_id,
        min_next_gen: new_min_next_gen,
        commitment,
        object_key,
        etag: version.as_str().to_string(),
        envelope_bytes,
        recipient_count: enc.recipients.len(),
        roundtrip_verified,
    })
}

/// Open an [`EncryptedStore`] (`LocalEncrypted` or `S3Encrypted`) from a CLI bundle.
pub async fn open_encrypted_store_from_cli_bundle(
    bundle: &EncryptedStoreCliConfig,
    identities: &SecretString,
) -> Result<EncryptedStore> {
    match &bundle.target {
        EncryptedStoreCliTarget::Local(local) => {
            let store = LocalEncryptedBlobStore::open(
                bundle.store_name.clone(),
                (**local).clone(),
                &bundle.files,
                identities,
            )
            .await?;
            Ok(EncryptedStore::Local(Arc::new(store)))
        }
        EncryptedStoreCliTarget::S3 { store, credentials } => {
            let s3 = S3EncryptedBlobStore::open(
                bundle.store_name.clone(),
                (**store).clone(),
                &bundle.files,
                credentials,
                identities,
            )
            .await?;
            Ok(EncryptedStore::S3(Arc::new(s3)))
        }
    }
}
