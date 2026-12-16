use std::collections::{BTreeSet, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use futures_util::stream::{self, StreamExt as _};
use lifecontext_blobs::{
    BlobStore as _, EncryptedStore, GenKekEnvelope, KeyEnvelopeBackend, LocalEncryptedBlobStore,
    MAX_GEN_ENVELOPE_BYTES, ParsedIdentities, RecoveredBlobInfo, S3BlobStore, S3Client,
    S3KeyEnvelopeBackend, SafeDir, StoreLockGuard, check_local_cas_no_encrypted_artifacts,
    check_local_encrypted_no_cas_artifacts, decrypt_gen_kek_envelope,
    decrypt_gen_kek_envelope_bootstrap, decrypt_gen_kek_envelope_unpinned,
    decrypt_lcb2_reader_to_writer, encode_hex_lower, encrypt_gen_kek_envelope,
    init_local_encrypted_store, inspect_local_encrypted_store,
    open_local_key_envelope_backend_for_maintenance, read_and_validate_marker,
    recover_existing_local_encrypted_store, validate_local_store_dirfd_overlaps,
    validate_pre_create_local_store_dirfd_overlaps,
};
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _};
use tokio::io::AsyncReadExt as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{
    Config, EncryptedStoreBootstrapConfig, EncryptedStoreCliConfig, EncryptedStoreCliTarget,
    FilesConfig, LOCAL_STORE_MARKER_FILE, RecipientPolicy, S3StoreCliConfig, StoreConfig,
};
use crate::files::assert_db_owner_context;
use crate::types::{BlobRef, is_valid_sha256_hex};
use crate::validated::{AgeRecipient, BlobId, GenerationCommitment, StoreId, StoreName};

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
    for r in recipients {
        out.push_str(&format!("  \"{}\",\n", r.as_str()));
    }
    out.push_str("]\n");
    out
}

/// RAII guard for atomic no-clobber `0600` file writes (`create_new(true)` sibling temp file,
/// `flush` + `sync_all`, atomic `hard_link`, automatic cleanup on any error or unwind).
struct AtomicNoClobberFile {
    output_path: PathBuf,
    tmp_path: PathBuf,
    file: Option<File>,
    committed: bool,
}

impl AtomicNoClobberFile {
    fn create(output_path: &Path) -> Result<Self> {
        if output_path.exists() {
            bail!(
                "output file {} already exists; refusing to overwrite (remove it or choose a new --output path)",
                output_path.display()
            );
        }
        let parent_dir = output_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let out_name = output_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("recovered");
        let tmp_path = parent_dir.join(format!(".{out_name}.partial-{}", Uuid::now_v7()));

        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            open_opts.mode(0o600);
        }
        let file = open_opts.open(&tmp_path).with_context(|| {
            format!(
                "failed creating 0600 temporary output file {}",
                tmp_path.display()
            )
        })?;
        Ok(Self {
            output_path: output_path.to_path_buf(),
            tmp_path,
            file: Some(file),
            committed: false,
        })
    }

    fn file_mut(&mut self) -> Result<&mut File> {
        self.file
            .as_mut()
            .context("internal error: temporary output file already closed")
    }

    fn tmp_path(&self) -> &Path {
        &self.tmp_path
    }

    fn commit(mut self) -> Result<()> {
        if let Some(mut file) = self.file.take() {
            file.flush()
                .and_then(|()| file.sync_all())
                .with_context(|| {
                    format!(
                        "failed flushing recovered output file {}",
                        self.tmp_path.display()
                    )
                })?;
        }
        // Atomic no-clobber link: fails with AlreadyExists if `--output` exists or appeared
        // concurrently, eliminating any check-then-rename TOCTOU overwrite window.
        fs::hard_link(&self.tmp_path, &self.output_path).with_context(|| {
            format!(
                "failed atomically linking {} -> {} (refusing to overwrite existing output)",
                self.tmp_path.display(),
                self.output_path.display()
            )
        })?;
        let _ = fs::remove_file(&self.tmp_path);
        self.committed = true;
        Ok(())
    }
}

impl Drop for AtomicNoClobberFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.file.take();
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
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

/// Result of `lifecontext-mcp keys --store <name> init`.
#[derive(Debug, Clone)]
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
}

/// Initialize generation 1 of any encrypted store (`LocalEncrypted` or `S3Encrypted`) in bootstrap mode:
/// - Refuses to run when `[files.stores.<name>.encryption]` already pins `store_id` or `generations`
///   unless `force == true`.
/// - For `LocalEncrypted`, NEVER overwrites an existing `.lifecontext-store` or `keys/gen-1.age`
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
        bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot be initialized with `keys init`",
            bundle.store_name
        );
    }
    if !force && (enc.store_id.is_some() || !enc.generations.is_empty()) {
        bail!(
            "store {:?} already configures `store_id` or `generations` in config.toml; refusing to mint a fresh store_id (pass --force only if intentionally re-initializing a clean S3 bucket/prefix)",
            bundle.store_name
        );
    }
    if enc.recipients.is_empty() {
        bail!(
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

/// Result of `lifecontext keys --store <name> init --recover-existing --identity <path>`.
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
/// `.lifecontext-store`, or both exist and the operator lost the printed TOML snippet).
///
/// Reconstructed commitments are strictly trust-on-first-use operator output and never modify
/// `config.toml` automatically (RFC 0008 Section 5.5).
pub async fn run_keys_init_recover_existing(
    bundle: &EncryptedStoreBootstrapConfig,
    identity_path: &Path,
) -> Result<KeysRecoverExistingOutcome> {
    let EncryptedStoreCliTarget::Local(local) = &bundle.target else {
        bail!(
            "`keys init --recover-existing` is only applicable to interrupted local encrypted store initialization; for S3 stores use `lifecontext keys --store {} inspect --gen 1 --identity <path>`",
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

/// Result of strictly read-only `lifecontext keys --store <name> inspect --gen <N> --identity <path>`.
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
        bail!("--gen must be >= 1");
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
    let per_store_file = format!("LIFECONTEXT_STORE_{suffix}_IDENTITIES_FILE");
    let per_store_inline = format!("LIFECONTEXT_STORE_{suffix}_IDENTITIES");

    if let Some(parsed) = read_optional_identities_pair(&per_store_file, &per_store_inline)? {
        return Ok(Some(parsed));
    }
    read_optional_identities_pair(
        "LIFECONTEXT_BLOBS_IDENTITIES_FILE",
        "LIFECONTEXT_BLOBS_IDENTITIES",
    )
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

/// Summary of one generation re-wrapped by `lifecontext-mcp keys --store <name> rewrap`.
#[derive(Debug, Clone, Serialize)]
pub struct RewrappedGenSummary {
    pub gen_id: u32,
    pub object_key: String,
    pub old_etag: String,
    pub new_etag: String,
    pub envelope_bytes: usize,
}

/// Outcome of `lifecontext-mcp keys --store <name> rewrap`.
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
        bail!("--verify-identity cannot be combined with --skip-roundtrip-check");
    }
    if bundle.target.encryption().recipient_policy != RecipientPolicy::PqRequired {
        bail!(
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
                "missing age private identities for store {:?} (set LIFECONTEXT_STORE_{}_IDENTITIES_FILE, LIFECONTEXT_BLOBS_IDENTITIES_FILE, or pass --identity <path>)",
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
        bail!("--verify-identity cannot be combined with --skip-roundtrip-check");
    }
    let enc = bundle.target.encryption();
    if enc.recipient_policy != RecipientPolicy::PqRequired {
        bail!(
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
        bail!(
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

/// Options for `lifecontext-mcp verify-blobs`.
#[derive(Debug, Clone, Default)]
pub struct VerifyBlobsOptions {
    pub sample: Option<u64>,
    pub headers_only: bool,
    pub forbid_gen: Option<u32>,
}

/// Per-blob failure diagnostic returned by `verify-blobs` (zero secret values).
#[derive(Debug, Clone, Serialize)]
pub struct VerifyBlobFailure {
    pub file_id: Uuid,
    pub external_uri: String,
    pub error: String,
}

/// Summary report returned by `lifecontext-mcp verify-blobs`.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyBlobsReport {
    pub store_name: String,
    pub headers_only: bool,
    pub checked: u64,
    pub verified: u64,
    pub failed: u64,
    pub failures: Vec<VerifyBlobFailure>,
}

/// Validate that every `store:*` reference in `vault.files` (active AND soft-archived) is a
/// well-formed `StoreV1` URI pointing to an encrypted store configured in `[files.stores]`.
///
/// Prevents `verify-blobs --all-stores` from returning success with unchecked rows after a store
/// rename or incomplete config restoration (mirrors `gc-blobs` referenced-store safety).
pub async fn validate_all_referenced_encrypted_stores(
    files: &FilesConfig,
    pool: &PgPool,
) -> Result<()> {
    assert_db_owner_context(pool)
        .await
        .context("verify-blobs --all-stores MUST connect as PostgreSQL owner role `context`")?;

    let all_store_uris: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT external_uri
         FROM vault.files
         WHERE external_uri IS NOT NULL
           AND starts_with(external_uri, 'store:')",
    )
    .fetch_all(pool)
    .await
    .context(
        "verify-blobs --all-stores failed querying store:* external_uri rows in vault.files",
    )?;

    validate_referenced_store_uris(files, &all_store_uris)
}

/// Pure validation helper checking that every `store:*` URI references a configured encrypted store.
pub fn validate_referenced_store_uris(files: &FilesConfig, uris: &[String]) -> Result<()> {
    let mut malformed: BTreeSet<String> = BTreeSet::new();
    let mut unconfigured: BTreeSet<String> = BTreeSet::new();

    for uri in uris {
        let Some(BlobRef::StoreV1 { store, .. }) = BlobRef::parse_uri(uri) else {
            malformed.insert(uri.clone());
            continue;
        };
        if files.encrypted_store(&store).is_none() {
            unconfigured.insert(store.to_string());
        }
    }

    if !malformed.is_empty() {
        let samples: Vec<&str> = malformed.iter().take(5).map(String::as_str).collect();
        bail!(
            "verify-blobs --all-stores refused: vault.files contains {} malformed store:* external_uri(s) (e.g. {:?})",
            malformed.len(),
            samples
        );
    }
    if !unconfigured.is_empty() {
        let names: Vec<&str> = unconfigured.iter().map(String::as_str).collect();
        bail!(
            "verify-blobs --all-stores refused: vault.files references encrypted store(s) not configured in [files.stores]: {} (restore or configure all referenced stores before verifying)",
            names.join(", ")
        );
    }
    Ok(())
}

/// Verify blobs referenced in `vault.files` (active + soft-archived) for any encrypted store
/// (`LocalEncrypted` or `S3Encrypted`).
///
/// Enforces `current_user == 'context'` so Row-Level Security can never hide files.
pub async fn run_verify_blobs_encrypted(
    store: &EncryptedStore,
    pool: &PgPool,
    opts: VerifyBlobsOptions,
) -> Result<VerifyBlobsReport> {
    if let Some(0) = opts.sample {
        bail!("--sample must be >= 1");
    }

    // Strict RLS guard: verify-blobs must run as table owner `context` so RLS never hides rows.
    assert_db_owner_context(pool)
        .await
        .context("verify-blobs MUST connect as PostgreSQL owner role `context`")?;

    let store_name = store.store_name().as_str();
    let uri_prefix = format!("store:{store_name}/v1/");

    let rows = if let Some(limit) = opts.sample {
        let limit_i64 = i64::try_from(limit).context("--sample exceeds i64::MAX")?;
        sqlx::query(
            "SELECT id, external_uri, external_size_bytes, checksum
             FROM vault.files
             WHERE external_uri IS NOT NULL
               AND starts_with(external_uri, $1)
             ORDER BY random()
             LIMIT $2",
        )
        .bind(&uri_prefix)
        .bind(limit_i64)
        .fetch_all(pool)
        .await
        .context("failed querying vault.files for verify-blobs sample")?
    } else {
        sqlx::query(
            "SELECT id, external_uri, external_size_bytes, checksum
             FROM vault.files
             WHERE external_uri IS NOT NULL
               AND starts_with(external_uri, $1)
             ORDER BY created_at ASC, id ASC",
        )
        .bind(&uri_prefix)
        .fetch_all(pool)
        .await
        .context("failed querying vault.files for verify-blobs")?
    };

    let mut checked = 0u64;
    let mut verified = 0u64;
    let mut failures = Vec::new();

    for row in rows {
        checked = checked.saturating_add(1);
        let file_id: Uuid = row.get("id");
        let external_uri: String = row.get("external_uri");
        let external_size_bytes: Option<i64> = row.get("external_size_bytes");
        let checksum: String = row.get("checksum");

        let blob_id = match BlobRef::parse(&external_uri) {
            Some(BlobRef::StoreV1 { store, blob_id }) if store.as_str() == store_name => blob_id,
            _ => {
                failures.push(VerifyBlobFailure {
                    file_id,
                    external_uri,
                    error: "invalid or mismatched StoreV1 URI".to_string(),
                });
                continue;
            }
        };

        let expected_size = match external_size_bytes {
            Some(v) => match u64::try_from(v) {
                Ok(sz) => Some(sz),
                Err(_) => {
                    failures.push(VerifyBlobFailure {
                        file_id,
                        external_uri,
                        error: format!("invalid negative external_size_bytes ({v})"),
                    });
                    continue;
                }
            },
            None => None,
        };
        let expected_sha = if checksum.trim().is_empty() {
            None
        } else {
            Some(checksum.as_str())
        };

        match store
            .verify_blob(blob_id, expected_size, expected_sha, opts.headers_only)
            .await
        {
            Ok(report) => {
                if let Some(forbidden) = opts.forbid_gen
                    && report.gen_id == forbidden
                {
                    failures.push(VerifyBlobFailure {
                        file_id,
                        external_uri,
                        error: format!(
                            "blob uses forbidden generation {} (forbid_gen={forbidden})",
                            report.gen_id
                        ),
                    });
                } else {
                    verified = verified.saturating_add(1);
                }
            }
            Err(err) => {
                failures.push(VerifyBlobFailure {
                    file_id,
                    external_uri,
                    error: err.to_string(),
                });
            }
        }
    }

    let failed = failures.len() as u64;
    Ok(VerifyBlobsReport {
        store_name: store_name.to_string(),
        headers_only: opts.headers_only,
        checked,
        verified,
        failed,
        failures,
    })
}

/// Options for 100% standalone offline `lifecontext-mcp recover-blob`.
#[derive(Debug, Clone)]
pub struct RecoverBlobOfflineOptions {
    pub key_file: PathBuf,
    pub identity_file: PathBuf,
    pub store_id: StoreId,
    pub blob_id: BlobId,
    pub input_path: PathBuf,
    pub output_path: PathBuf,
}

/// Standalone offline LCB2 decryptor (zero PostgreSQL, zero S3, zero `mcp.toml`).
///
/// Safety guarantees:
/// - Refuses to overwrite an existing `--output` file (preventing `--output == --input`
///   destruction or clobbering unrelated files).
/// - Decrypts into a sibling `0600` temp file (`create_new(true)`), runs `flush()` + `sync_all()`,
///   and atomically renames into `--output` only after full authentication succeeds.
/// - Removes the temp file on EVERY error path (including decrypt, flush, sync, or rename).
pub fn run_recover_blob_offline(opts: &RecoverBlobOfflineOptions) -> Result<RecoveredBlobInfo> {
    if opts.output_path.exists() {
        bail!(
            "output file {} already exists; refusing to overwrite (remove it or choose a new --output path)",
            opts.output_path.display()
        );
    }

    // Allow legacy classical identities during offline disaster recovery so archived stores stay recoverable.
    let identities = ParsedIdentities::from_file(&opts.identity_file, true).with_context(|| {
        format!(
            "failed loading offline recovery identity from {}",
            opts.identity_file.display()
        )
    })?;

    let key_meta = fs::metadata(&opts.key_file)
        .with_context(|| format!("failed to stat key file {}", opts.key_file.display()))?;
    if key_meta.len() as usize > MAX_GEN_ENVELOPE_BYTES {
        bail!(
            "key file {} exceeds maximum size of {MAX_GEN_ENVELOPE_BYTES} bytes",
            opts.key_file.display()
        );
    }
    let key_ct = fs::read(&opts.key_file)
        .with_context(|| format!("failed to read key file {}", opts.key_file.display()))?;

    let (env, kek, _commitment) =
        decrypt_gen_kek_envelope_unpinned(&key_ct, &identities, opts.store_id, None).with_context(
            || {
                format!(
                    "failed decrypting generation key file {} for store_id {}",
                    opts.key_file.display(),
                    opts.store_id
                )
            },
        )?;
    let key_gen_id = env.gen_id;
    drop(env);
    drop(identities);

    let mut input_file = File::open(&opts.input_path).with_context(|| {
        format!(
            "failed opening encrypted LCB2 input file {}",
            opts.input_path.display()
        )
    })?;

    let mut out_file = AtomicNoClobberFile::create(&opts.output_path)?;
    let info = decrypt_lcb2_reader_to_writer(
        &mut input_file,
        out_file.file_mut()?,
        opts.store_id,
        opts.blob_id,
        move |footer_gen_id| {
            if footer_gen_id != key_gen_id {
                bail!(
                    "blob requires generation {footer_gen_id}, but key file {} contains generation {key_gen_id}",
                    opts.key_file.display()
                );
            }
            Ok(kek)
        },
    )?;
    out_file.commit()?;
    Ok(info)
}

/// Default bounded concurrent row workers for `keys rotate-gen --from <X> --to <Y>`.
pub const DEFAULT_ROTATE_GEN_CONCURRENCY: usize = 4;

/// Maximum permitted concurrent row workers for `keys rotate-gen --from <X> --to <Y>`.
pub const MAX_ROTATE_GEN_CONCURRENCY: usize = 16;

/// Result of `lifecontext keys --store <name> rotate-gen --init-only`.
#[derive(Debug, Clone, Serialize)]
pub struct KeysRotateGenInitOutcome {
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

impl KeysRotateGenInitOutcome {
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

/// Mint and publish the next generation key (`keys/gen-<Y>.age`) with strict exclusive CAS on any
/// encrypted store (`LocalEncrypted` or `S3Encrypted`, Playbook B Step 2).
///
/// Computes `next_id = max(config.min_next_gen, max_existing_gen + 1)` with checked `u32`
/// arithmetic so retired generation IDs are never reused and `u32::MAX` exhaustion fails closed.
pub async fn run_keys_rotate_gen_init_encrypted(
    bundle: &EncryptedStoreCliConfig,
    verify_identities: Option<&ParsedIdentities>,
) -> Result<KeysRotateGenInitOutcome> {
    let enc = bundle.target.encryption();
    if enc.recipient_policy != RecipientPolicy::PqRequired {
        bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot mint new generations with `rotate-gen --init-only`",
            bundle.store_name
        );
    }
    if enc.recipients.is_empty() {
        bail!(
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
        bail!(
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
        bail!("computed next generation ID must be >= 1");
    }
    if enc.generation(next_id).is_some() {
        bail!(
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

    Ok(KeysRotateGenInitOutcome {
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

/// Summary report returned by `lifecontext keys --store <name> drain-uploads`.
#[derive(Debug, Clone, Serialize)]
pub struct DrainUploadsReport {
    pub store_name: String,
    pub store_id: String,
    pub gen_filter: Option<u32>,
    pub inspected: u64,
    pub reconciled_published: u64,
    pub aborted: u64,
    pub skipped_terminal: u64,
    pub s3_aborted_mpus: u64,
    pub s3_deleted_objects: u64,
    pub s3_cleanup_errors: u64,
    pub remaining_non_terminal: u64,
}

enum PostDrainS3Action {
    None,
    AbortMultipart {
        s3_key: String,
        s3_upload_id: String,
    },
    DeleteObject {
        s3_key: String,
    },
    AbortAndDeleteObject {
        s3_key: String,
        s3_upload_id: Option<String>,
    },
}

/// Drain and abort all non-terminal `mcp.blob_uploads` rows scoped by `store_id` (and optional
/// `gen_filter`), reconciling any `object_committed` sessions via `mcp.check_file_published` under
/// the exact Phase 2 per-`file_id` transaction advisory lock.
///
/// Automates both Playbook B Barrier Step 2 (`--gen <X>`) and Restore Runbook Step 5 (`--all-gens`).
pub async fn run_keys_drain_uploads(
    bundle: &S3StoreCliConfig,
    pool: &PgPool,
    gen_filter: Option<u32>,
) -> Result<DrainUploadsReport> {
    if let Some(0) = gen_filter {
        bail!("--gen must be >= 1");
    }

    assert_db_owner_context(pool)
        .await
        .context("keys drain-uploads MUST connect as PostgreSQL owner role `context`")?;

    let store_id = bundle.store.encryption.require_store_id()?;
    let client = S3Client::new(&bundle.store, &bundle.credentials).with_context(|| {
        format!(
            "failed initializing S3 client for store {:?}",
            bundle.store_name
        )
    })?;

    let rows = if let Some(gen_id) = gen_filter {
        sqlx::query(
            "SELECT id, file_id
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND gen_id = $2
               AND status NOT IN ('published', 'aborted')
             ORDER BY created_at ASC, id ASC",
        )
        .bind(store_id.as_uuid())
        .bind(i64::from(gen_id))
        .fetch_all(pool)
        .await
        .context("failed querying non-terminal mcp.blob_uploads rows for drain-uploads")?
    } else {
        sqlx::query(
            "SELECT id, file_id
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND status NOT IN ('published', 'aborted')
             ORDER BY created_at ASC, id ASC",
        )
        .bind(store_id.as_uuid())
        .fetch_all(pool)
        .await
        .context("failed querying non-terminal mcp.blob_uploads rows for drain-uploads")?
    };

    let mut inspected = 0u64;
    let mut reconciled_published = 0u64;
    let mut aborted = 0u64;
    let mut skipped_terminal = 0u64;
    let mut s3_aborted_mpus = 0u64;
    let mut s3_deleted_objects = 0u64;
    let mut s3_cleanup_errors = 0u64;

    for row in rows {
        inspected = inspected.saturating_add(1);
        let upload_id: Uuid = row.get("id");
        let file_id: Uuid = row.get("file_id");

        let mut tx = pool
            .begin()
            .await
            .context("failed starting drain-uploads transaction")?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(
               hashtextextended('lifecontext:blob_upload:' || $1::text, 0)
             )",
        )
        .bind(file_id.to_string())
        .execute(&mut *tx)
        .await
        .context("failed acquiring drain-uploads advisory lock")?;

        let locked = sqlx::query(
            "SELECT store_name, blob_id, s3_key, s3_upload_id, s3_etag,
                    next_part_number, total_parts, status
             FROM mcp.blob_uploads
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(upload_id)
        .fetch_optional(&mut *tx)
        .await
        .context("failed re-reading mcp.blob_uploads row under advisory lock")?;

        let Some(locked) = locked else {
            tx.commit().await?;
            skipped_terminal = skipped_terminal.saturating_add(1);
            continue;
        };

        let status: String = locked.get("status");
        let row_store_name: String = locked.get("store_name");
        let row_blob_id: Uuid = locked.get("blob_id");
        let s3_key: String = locked.get("s3_key");
        let s3_upload_id: Option<String> = locked.get("s3_upload_id");
        let s3_etag: Option<String> = locked.get("s3_etag");
        let next_part_number: i32 = locked.get("next_part_number");
        let total_parts: i32 = locked.get("total_parts");

        let s3_action = match status.as_str() {
            "published" | "aborted" => {
                skipped_terminal = skipped_terminal.saturating_add(1);
                PostDrainS3Action::None
            }
            "object_committed" | "completing" | "abort_requested" => {
                // Reconcile against `vault.files` under the advisory lock for ALL states that
                // could have completed S3 assembly or published a row (matching Phase 2 sweeper).
                let expected_uri = format!("store:{row_store_name}/v1/{row_blob_id}");
                let is_published: bool =
                    sqlx::query_scalar("SELECT mcp.check_file_published($1, $2)")
                        .bind(file_id)
                        .bind(&expected_uri)
                        .fetch_one(&mut *tx)
                        .await
                        .context("failed calling mcp.check_file_published during drain-uploads")?;
                if is_published {
                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'published',
                             encrypted_dek = NULL,
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1",
                    )
                    .bind(upload_id)
                    .execute(&mut *tx)
                    .await
                    .context("failed marking reconciled upload as published")?;
                    reconciled_published = reconciled_published.saturating_add(1);
                    PostDrainS3Action::None
                } else {
                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'aborted',
                             encrypted_dek = NULL,
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1",
                    )
                    .bind(upload_id)
                    .execute(&mut *tx)
                    .await
                    .context("failed marking unpublished upload as aborted")?;
                    aborted = aborted.saturating_add(1);
                    if status == "object_committed" {
                        PostDrainS3Action::DeleteObject { s3_key }
                    } else if s3_etag.is_some() || next_part_number > total_parts {
                        PostDrainS3Action::AbortAndDeleteObject {
                            s3_key,
                            s3_upload_id,
                        }
                    } else {
                        match s3_upload_id {
                            Some(uid) => PostDrainS3Action::AbortMultipart {
                                s3_key,
                                s3_upload_id: uid,
                            },
                            None => PostDrainS3Action::None,
                        }
                    }
                }
            }
            "initializing" | "open" => {
                sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'aborted',
                         encrypted_dek = NULL,
                         in_flight_part = NULL,
                         in_flight_attempt_id = NULL,
                         in_flight_until = NULL,
                         updated_at = now()
                     WHERE id = $1",
                )
                .bind(upload_id)
                .execute(&mut *tx)
                .await
                .context("failed aborting non-terminal upload row")?;
                aborted = aborted.saturating_add(1);
                match s3_upload_id {
                    Some(uid) => PostDrainS3Action::AbortMultipart {
                        s3_key,
                        s3_upload_id: uid,
                    },
                    None => PostDrainS3Action::None,
                }
            }
            other => {
                bail!("unexpected mcp.blob_uploads status {other:?} on row {upload_id}");
            }
        };

        tx.commit()
            .await
            .context("failed committing drain-uploads transaction")?;

        match s3_action {
            PostDrainS3Action::None => {}
            PostDrainS3Action::AbortMultipart {
                s3_key,
                s3_upload_id,
            } => match client.abort_multipart_upload(&s3_key, &s3_upload_id).await {
                Ok(()) => s3_aborted_mpus = s3_aborted_mpus.saturating_add(1),
                Err(err) => {
                    s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                    tracing::warn!(
                        upload_id = %upload_id,
                        key = %s3_key,
                        error = %err,
                        "best-effort AbortMultipartUpload failed during drain-uploads"
                    );
                }
            },
            PostDrainS3Action::DeleteObject { s3_key } => {
                match client.delete_object(&s3_key).await {
                    Ok(()) => s3_deleted_objects = s3_deleted_objects.saturating_add(1),
                    Err(err) => {
                        s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                        tracing::warn!(
                            upload_id = %upload_id,
                            key = %s3_key,
                            error = %err,
                            "best-effort DeleteObject failed during drain-uploads"
                        );
                    }
                }
            }
            PostDrainS3Action::AbortAndDeleteObject {
                s3_key,
                s3_upload_id,
            } => {
                if let Some(uid) = s3_upload_id {
                    match client.abort_multipart_upload(&s3_key, &uid).await {
                        Ok(()) => s3_aborted_mpus = s3_aborted_mpus.saturating_add(1),
                        Err(err) => {
                            s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                            tracing::warn!(
                                upload_id = %upload_id,
                                key = %s3_key,
                                error = %err,
                                "best-effort AbortMultipartUpload failed during drain-uploads"
                            );
                        }
                    }
                }
                match client.delete_object(&s3_key).await {
                    Ok(()) => s3_deleted_objects = s3_deleted_objects.saturating_add(1),
                    Err(err) => {
                        s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                        tracing::warn!(
                            upload_id = %upload_id,
                            key = %s3_key,
                            error = %err,
                            "best-effort DeleteObject failed during drain-uploads"
                        );
                    }
                }
            }
        }
    }

    let remaining_i64: i64 = if let Some(gen_id) = gen_filter {
        sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND gen_id = $2
               AND status NOT IN ('published', 'aborted')",
        )
        .bind(store_id.as_uuid())
        .bind(i64::from(gen_id))
        .fetch_one(pool)
        .await
        .context("failed re-counting remaining non-terminal uploads")?
    } else {
        sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND status NOT IN ('published', 'aborted')",
        )
        .bind(store_id.as_uuid())
        .fetch_one(pool)
        .await
        .context("failed re-counting remaining non-terminal uploads")?
    };

    Ok(DrainUploadsReport {
        store_name: bundle.store_name.to_string(),
        store_id: store_id.to_string(),
        gen_filter,
        inspected,
        reconciled_published,
        aborted,
        skipped_terminal,
        s3_aborted_mpus,
        s3_deleted_objects,
        s3_cleanup_errors,
        remaining_non_terminal: remaining_i64.max(0) as u64,
    })
}

/// Options for `lifecontext keys --store <name> rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone)]
pub struct RotateGenReencryptOptions {
    pub from_gen: u32,
    pub to_gen: u32,
    pub concurrency: usize,
    pub dry_run: bool,
}

/// Per-file failure captured during `keys rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone, Serialize)]
pub struct RotateGenFailure {
    pub file_id: Uuid,
    pub external_uri: String,
    pub error: String,
}

/// Summary report returned by `lifecontext keys --store <name> rotate-gen --from <X> --to <Y>`.
#[derive(Debug, Clone, Serialize)]
pub struct RotateGenReencryptReport {
    pub store_name: String,
    pub store_id: String,
    pub from_gen: u32,
    pub to_gen: u32,
    pub dry_run: bool,
    pub scanned: u64,
    pub matched_from_gen: u64,
    pub reencrypted: u64,
    pub skipped_other_gen: u64,
    pub skipped_concurrent_change: u64,
    pub failed: u64,
    pub bytes_reencrypted: u64,
    pub failures: Vec<RotateGenFailure>,
}

struct RotateGenCandidate {
    file_id: Uuid,
    external_uri: String,
    external_size_bytes: Option<i64>,
    checksum: String,
}

enum RotateGenRowOutcome {
    SkippedOtherGen,
    DryRunMatched,
    Reencrypted { bytes: u64 },
    SkippedConcurrentChange,
    Failed(RotateGenFailure),
}

/// Crash-resumable leak-response re-encryption on any [`EncryptedStore`] (`LocalEncrypted` or
/// `S3Encrypted`), acquiring the store's shared `.maintenance.lock` around each row's copy +
/// PostgreSQL commit on `LocalEncrypted` stores (RFC 0008 Section 5.5).
pub async fn run_keys_rotate_gen_reencrypt_encrypted(
    store: &EncryptedStore,
    pool: &PgPool,
    opts: RotateGenReencryptOptions,
) -> Result<RotateGenReencryptReport> {
    if opts.from_gen == 0 || opts.to_gen == 0 {
        bail!("--from and --to generation IDs must be >= 1");
    }
    if opts.from_gen == opts.to_gen {
        bail!(
            "--from ({}) and --to ({}) must specify distinct generation IDs",
            opts.from_gen,
            opts.to_gen
        );
    }
    if opts.concurrency == 0 || opts.concurrency > MAX_ROTATE_GEN_CONCURRENCY {
        bail!(
            "--concurrency ({}) must be between 1 and {MAX_ROTATE_GEN_CONCURRENCY}",
            opts.concurrency
        );
    }
    if store.encryption_config().recipient_policy != RecipientPolicy::PqRequired {
        bail!(
            "store {:?} has recipient_policy = \"legacy-read-only\" and cannot re-encrypt blobs",
            store.store_name()
        );
    }

    let runtime = store.key_runtime();
    if runtime.active_gen() == opts.from_gen {
        bail!(
            "Barrier Step 1 guard: refusing to re-encrypt off generation {} while active_gen still points to {}; switch active_gen to {} and restart the server first",
            opts.from_gen,
            opts.from_gen,
            opts.to_gen
        );
    }
    if runtime.active_gen() != opts.to_gen {
        bail!(
            "Barrier Step 1 guard: target generation --to {} must equal active_gen ({}) in store {:?} so blobs are never re-encrypted onto a non-active generation",
            opts.to_gen,
            runtime.active_gen(),
            store.store_name()
        );
    }
    if !runtime.contains_gen(opts.from_gen) {
        bail!(
            "source generation {} is not loaded in store {:?} (check [files.stores.{}.encryption].generations)",
            opts.from_gen,
            store.store_name(),
            store.store_name()
        );
    }
    if !runtime.contains_gen(opts.to_gen) {
        bail!(
            "target generation {} is not loaded in store {:?} (check [files.stores.{}.encryption].generations)",
            opts.to_gen,
            store.store_name(),
            store.store_name()
        );
    }

    assert_db_owner_context(pool)
        .await
        .context("keys rotate-gen MUST connect as PostgreSQL owner role `context`")?;

    let store_name = store.store_name().as_str();
    let store_id = runtime.store_id();

    // Barrier Step 2 guard: zero non-terminal uploads may remain pinned to `(store_id, from_gen)`.
    let non_terminal_uploads: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM mcp.blob_uploads
         WHERE store_id = $1
           AND gen_id = $2
           AND status NOT IN ('published', 'aborted')",
    )
    .bind(store_id.as_uuid())
    .bind(i64::from(opts.from_gen))
    .fetch_one(pool)
    .await
    .context("failed checking non-terminal mcp.blob_uploads for rotate-gen Barrier Step 2")?;
    if non_terminal_uploads > 0 {
        bail!(
            "Barrier Step 2 guard: {non_terminal_uploads} non-terminal upload session(s) remain pinned to store {store_name:?} generation {}; run `lifecontext keys --store {store_name} drain-uploads --gen {}` first",
            opts.from_gen,
            opts.from_gen
        );
    }

    let uri_prefix = format!("store:{store_name}/v1/");
    let raw_rows = sqlx::query(
        "SELECT id, external_uri, external_size_bytes, checksum
         FROM vault.files
         WHERE external_uri IS NOT NULL
           AND starts_with(external_uri, $1)
         ORDER BY created_at ASC, id ASC",
    )
    .bind(&uri_prefix)
    .fetch_all(pool)
    .await
    .context("failed querying vault.files for rotate-gen")?;

    let candidates: Vec<RotateGenCandidate> = raw_rows
        .into_iter()
        .map(|row| RotateGenCandidate {
            file_id: row.get("id"),
            external_uri: row.get("external_uri"),
            external_size_bytes: row.get("external_size_bytes"),
            checksum: row.get("checksum"),
        })
        .collect();

    let scanned = candidates.len() as u64;
    let from_gen = opts.from_gen;
    let to_gen = opts.to_gen;
    let dry_run = opts.dry_run;

    let outcomes: Vec<RotateGenRowOutcome> = stream::iter(candidates)
        .map(|cand| async move {
            rotate_gen_one_row(store, pool, cand, from_gen, to_gen, dry_run).await
        })
        .buffer_unordered(opts.concurrency)
        .collect()
        .await;

    let mut matched_from_gen = 0u64;
    let mut reencrypted = 0u64;
    let mut skipped_other_gen = 0u64;
    let mut skipped_concurrent_change = 0u64;
    let mut failed = 0u64;
    let mut bytes_reencrypted = 0u64;
    let mut failures = Vec::new();

    for outcome in outcomes {
        match outcome {
            RotateGenRowOutcome::SkippedOtherGen => {
                skipped_other_gen = skipped_other_gen.saturating_add(1);
            }
            RotateGenRowOutcome::DryRunMatched => {
                matched_from_gen = matched_from_gen.saturating_add(1);
            }
            RotateGenRowOutcome::Reencrypted { bytes } => {
                matched_from_gen = matched_from_gen.saturating_add(1);
                reencrypted = reencrypted.saturating_add(1);
                bytes_reencrypted = bytes_reencrypted.saturating_add(bytes);
            }
            RotateGenRowOutcome::SkippedConcurrentChange => {
                matched_from_gen = matched_from_gen.saturating_add(1);
                skipped_concurrent_change = skipped_concurrent_change.saturating_add(1);
            }
            RotateGenRowOutcome::Failed(f) => {
                failed = failed.saturating_add(1);
                failures.push(f);
            }
        }
    }
    failures.sort_by_key(|f| f.file_id);

    Ok(RotateGenReencryptReport {
        store_name: store_name.to_string(),
        store_id: store_id.to_string(),
        from_gen,
        to_gen,
        dry_run,
        scanned,
        matched_from_gen,
        reencrypted,
        skipped_other_gen,
        skipped_concurrent_change,
        failed,
        bytes_reencrypted,
        failures,
    })
}

async fn rotate_gen_one_row(
    store: &EncryptedStore,
    pool: &PgPool,
    cand: RotateGenCandidate,
    from_gen: u32,
    to_gen: u32,
    dry_run: bool,
) -> RotateGenRowOutcome {
    let file_id = cand.file_id;
    let external_uri = cand.external_uri.clone();
    match rotate_gen_one_row_inner(store, pool, &cand, from_gen, to_gen, dry_run).await {
        Ok(outcome) => outcome,
        Err(err) => RotateGenRowOutcome::Failed(RotateGenFailure {
            file_id,
            external_uri,
            error: format!("{err:#}"),
        }),
    }
}

async fn rotate_gen_one_row_inner(
    store: &EncryptedStore,
    pool: &PgPool,
    cand: &RotateGenCandidate,
    from_gen: u32,
    to_gen: u32,
    dry_run: bool,
) -> Result<RotateGenRowOutcome> {
    let store_name = store.store_name().as_str();
    let old_ref = BlobRef::parse_uri(&cand.external_uri).with_context(|| {
        format!(
            "invalid managed blob URI {:?} on vault.files row {}",
            cand.external_uri, cand.file_id
        )
    })?;
    let blob_id = match &old_ref {
        BlobRef::StoreV1 { store, blob_id } if store.as_str() == store_name => *blob_id,
        _ => bail!(
            "URI {:?} does not belong to encrypted store {store_name:?}",
            cand.external_uri
        ),
    };

    let expected_size = match cand.external_size_bytes {
        Some(v) => Some(
            u64::try_from(v)
                .with_context(|| format!("invalid negative external_size_bytes ({v})"))?,
        ),
        None => None,
    };
    let expected_sha = {
        let trimmed = cand.checksum.trim();
        if trimmed.is_empty() {
            None
        } else {
            let lower = trimmed.to_ascii_lowercase();
            if !is_valid_sha256_hex(&lower) {
                bail!("invalid non-hex vault.files.checksum {:?}", cand.checksum);
            }
            Some(lower)
        }
    };

    let footer = store
        .verify_blob(blob_id, expected_size, expected_sha.as_deref(), true)
        .await
        .with_context(|| format!("EOF footer inspection failed for {}", cand.external_uri))?;
    if footer.gen_id != from_gen {
        return Ok(RotateGenRowOutcome::SkippedOtherGen);
    }
    if dry_run {
        return Ok(RotateGenRowOutcome::DryRunMatched);
    }

    // Hold shared `.maintenance.lock` on `LocalEncrypted` stores around copy + PG commit
    // (RFC 0008 Section 5.5).
    let write_lock: Option<StoreLockGuard> = store
        .acquire_write_lock()
        .await
        .with_context(|| format!("failed acquiring write lock for store {store_name:?}"))?;

    let stream = store
        .open_range(&old_ref, 0, None, expected_size, expected_sha.as_deref())
        .await
        .with_context(|| format!("failed opening source blob {}", cand.external_uri))?;
    let max_bytes = stream.total_size;
    let put = store
        .put_with_gen(stream.reader, max_bytes, to_gen)
        .await
        .with_context(|| {
            format!("failed re-encrypting blob under generation {to_gen} for store {store_name:?}")
        })?;

    if put.size_bytes != max_bytes {
        bail!(
            "re-encrypted blob size {} != source plaintext length {max_bytes}",
            put.size_bytes
        );
    }
    if let Some(exp_size) = expected_size
        && put.size_bytes != exp_size
    {
        bail!(
            "re-encrypted blob size {} != vault.files.external_size_bytes {exp_size}",
            put.size_bytes
        );
    }
    if let Some(ref exp_sha) = expected_sha
        && put.sha256_hex != *exp_sha
    {
        bail!(
            "re-encrypted blob SHA-256 ({}) != vault.files.checksum ({exp_sha})",
            put.sha256_hex
        );
    }

    let new_uri = put.blob_ref.to_uri();
    let new_size_i64 = i64::try_from(put.size_bytes)
        .context("re-encrypted blob plaintext size exceeds PostgreSQL BIGINT max")?;

    let mut tx = pool
        .begin()
        .await
        .context("failed starting rotate-gen PostgreSQL transaction")?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true)")
        .execute(&mut *tx)
        .await
        .context("failed setting lifecontext.actor GUC")?;
    sqlx::query("SELECT pg_catalog.set_config('lifecontext.reason', 'keys-rotate-gen', true)")
        .execute(&mut *tx)
        .await
        .context("failed setting lifecontext.reason GUC")?;

    let res = sqlx::query(
        "UPDATE vault.files
         SET external_uri = $1, external_size_bytes = $2
         WHERE id = $3 AND external_uri = $4",
    )
    .bind(&new_uri)
    .bind(new_size_i64)
    .bind(cand.file_id)
    .bind(&cand.external_uri)
    .execute(&mut *tx)
    .await
    .context("failed updating vault.files.external_uri during rotate-gen")?;

    tx.commit()
        .await
        .context("failed committing rotate-gen PostgreSQL transaction")?;
    drop(write_lock);

    if res.rows_affected() == 0 {
        Ok(RotateGenRowOutcome::SkippedConcurrentChange)
    } else {
        Ok(RotateGenRowOutcome::Reencrypted {
            bytes: put.size_bytes,
        })
    }
}

/// Options for direct store streaming `lifecontext recover-blob --store <name> --blob-id <uuid>`
/// (supports both `LocalEncrypted` and `S3Encrypted`, zero PostgreSQL).
#[derive(Debug, Clone)]
pub struct RecoverBlobFromStoreOptions {
    pub blob_id: BlobId,
    pub output_path: PathBuf,
    pub identity_override: Option<PathBuf>,
}

/// Direct streaming LCB2 decryptor for any configured encrypted store (`LocalEncrypted` or
/// `S3Encrypted`; zero PostgreSQL dependency).
///
/// Safety guarantees:
/// - Refuses to overwrite an existing `--output` file before opening the blob.
/// - Decrypts into a sibling `0600` temp file (`create_new(true)`), authenticates every 1 MiB
///   record plus full-span plaintext SHA-256, runs `flush()` + `sync_all()`, and atomically
///   links into `--output` only after full verification succeeds.
/// - Removes the temp file on EVERY error path.
pub async fn run_recover_blob_from_store(
    bundle: &EncryptedStoreCliConfig,
    opts: &RecoverBlobFromStoreOptions,
) -> Result<RecoveredBlobInfo> {
    if opts.output_path.exists() {
        bail!(
            "output file {} already exists; refusing to overwrite (remove it or choose a new --output path)",
            opts.output_path.display()
        );
    }

    let allow_legacy =
        bundle.target.encryption().recipient_policy == RecipientPolicy::LegacyReadOnly;
    let identities_secret: SecretString = if let Some(ref path) = opts.identity_override {
        let secret = ParsedIdentities::read_secret_file(path).with_context(|| {
            format!("failed reading override --identity file {}", path.display())
        })?;
        let _parsed =
            ParsedIdentities::parse(secret.expose_secret(), allow_legacy).with_context(|| {
                format!("failed parsing override --identity file {}", path.display())
            })?;
        secret
    } else {
        bundle.identities.clone().with_context(|| {
            format!(
                "missing age private identities for store {:?} (set LIFECONTEXT_STORE_{}_IDENTITIES_FILE, LIFECONTEXT_BLOBS_IDENTITIES_FILE, or pass --identity <path>)",
                bundle.store_name,
                bundle.store_name.env_suffix()
            )
        })?
    };

    let store = open_encrypted_store_from_cli_bundle(bundle, &identities_secret).await?;
    drop(identities_secret);

    let footer = store
        .verify_blob(opts.blob_id, None, None, true)
        .await
        .with_context(|| {
            format!(
                "failed authenticating LCB2 EOF footer for blob {} in store {:?}",
                opts.blob_id, bundle.store_name
            )
        })?;

    let blob_ref = BlobRef::StoreV1 {
        store: bundle.store_name.clone(),
        blob_id: opts.blob_id,
    };
    let mut stream = store
        .open_range(
            &blob_ref,
            0,
            None,
            Some(footer.plaintext_len),
            Some(&footer.plaintext_sha256_hex),
        )
        .await
        .with_context(|| {
            format!(
                "failed opening encrypted blob {} in store {:?}",
                opts.blob_id, bundle.store_name
            )
        })?;

    let mut out_file = AtomicNoClobberFile::create(&opts.output_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        let n = stream
            .reader
            .read(&mut buf)
            .await
            .context("failed reading decrypted blob stream")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        let tmp_display = out_file.tmp_path().display().to_string();
        out_file
            .file_mut()?
            .write_all(&buf[..n])
            .with_context(|| format!("failed writing recovered plaintext to {tmp_display}"))?;
        written = written.saturating_add(n as u64);
    }
    if written != footer.plaintext_len {
        bail!(
            "recovered plaintext length mismatch: wrote {written} bytes, expected {}",
            footer.plaintext_len
        );
    }
    let digest_hex = encode_hex_lower(&hasher.finalize());
    if digest_hex != footer.plaintext_sha256_hex {
        bail!(
            "recovered plaintext SHA-256 mismatch: got {digest_hex}, expected {}",
            footer.plaintext_sha256_hex
        );
    }

    out_file.commit()?;
    Ok(RecoveredBlobInfo {
        store_id: footer.store_id,
        gen_id: footer.gen_id,
        blob_id: opts.blob_id,
        plaintext_len: footer.plaintext_len,
        plaintext_sha256_hex: footer.plaintext_sha256_hex,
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
            let s3 = S3BlobStore::open(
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

/// Single local store summary emitted by `lifecontext backup-manifest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupLocalStoreEntry {
    pub name: String,
    pub kind: String,
    pub root: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub store_id: Option<String>,
}

/// Read-only validated backup path manifest emitted by `lifecontext backup-manifest`
/// (RFC 0008 Section 6.5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupManifest {
    pub config_path: PathBuf,
    pub backup_paths: Vec<PathBuf>,
    pub restic_excludes: Vec<String>,
    pub local_stores: Vec<BackupLocalStoreEntry>,
}

impl BackupManifest {
    /// Write exact NUL-delimited (`\0`) validated backup paths for shell scripts (`restic/backup.sh`).
    pub fn write_null_delimited(&self, mut writer: impl std::io::Write) -> Result<()> {
        for path in &self.backup_paths {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt as _;
                writer.write_all(path.as_os_str().as_bytes())?;
            }
            #[cfg(not(unix))]
            {
                let s = path.to_str().with_context(|| {
                    format!(
                        "non-UTF-8 backup path cannot be serialized: {}",
                        path.display()
                    )
                })?;
                writer.write_all(s.as_bytes())?;
            }
            writer.write_all(b"\0")?;
        }
        writer.flush()?;
        Ok(())
    }

    /// Write exact NUL-delimited (`\0`) restic glob-escaped `--exclude` patterns.
    pub fn write_restic_excludes_null_delimited(
        &self,
        mut writer: impl std::io::Write,
    ) -> Result<()> {
        for pattern in &self.restic_excludes {
            writer.write_all(pattern.as_bytes())?;
            writer.write_all(b"\0")?;
        }
        writer.flush()?;
        Ok(())
    }
}

/// Escape restic `--exclude` glob metacharacters (`\`, `*`, `?`, `[`, `]`) so an absolute path is
/// matched strictly as an anchored literal path rather than a glob pattern.
pub fn escape_restic_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '*' | '?' | '[' | ']' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn is_identity_file_env_var(name: &str) -> bool {
    name == "LIFECONTEXT_BLOBS_IDENTITIES_FILE"
        || name
            .strip_prefix("LIFECONTEXT_STORE_")
            .and_then(|rest| rest.strip_suffix("_IDENTITIES_FILE"))
            .is_some()
}

fn collect_identity_env_vars_from_process() -> Result<Vec<(String, String)>> {
    let mut vars = Vec::new();
    for (key_os, val_os) in std::env::vars_os() {
        let Some(key) = key_os.to_str() else {
            continue;
        };
        if !is_identity_file_env_var(key) {
            continue;
        }
        let val = val_os.to_str().with_context(|| {
            format!("backup-manifest: private age identity path ({key}) is not valid UTF-8")
        })?;
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            vars.push((key.to_string(), trimmed.to_string()));
        }
    }
    vars.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(vars)
}

/// Normalize an absolute path (collapsing duplicate `/` and trailing `/`) while rejecting empty
/// strings, control characters/newlines, relative paths, `.` or `..` components, and root `/`.
fn normalize_abs_path_strict(raw: &str, label: &str) -> Result<PathBuf> {
    if raw.is_empty() {
        bail!("{label} must not be empty");
    }
    if raw.contains('\n') || raw.contains('\r') || raw.contains('\0') {
        bail!("{label} must not contain newlines or NUL bytes");
    }
    if !raw.starts_with('/') {
        bail!("{label} must be an absolute path: {raw}");
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            bail!("{label} must not contain '.' or '..' path components: {raw}");
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        bail!("{label} must not be root '/'");
    }
    Ok(PathBuf::from(format!("/{}", parts.join("/"))))
}

/// Resolve physical symlinks (both ancestor directories and final-file symlinks, including chained
/// or relative symlink targets and dangling targets) via `fs::canonicalize` with component-wise
/// POSIX fallback for not-yet-existing leaves. Fails closed on symlink loops (>40 hops) or errors.
fn resolve_physical_path(norm: &Path) -> Result<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 40;
    match fs::canonicalize(norm) {
        Ok(canon) => return Ok(canon),
        Err(err) if err.kind() != ErrorKind::NotFound => {
            return Err(err)
                .with_context(|| format!("failed resolving physical path for {}", norm.display()));
        }
        Err(_) => {}
    }

    let mut pending: VecDeque<OsString> = norm
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    let mut resolved = PathBuf::from("/");
    let mut hops = 0usize;
    let mut missing_tail = false;

    while let Some(comp) = pending.pop_front() {
        if comp == "." {
            continue;
        }
        if comp == ".." {
            resolved.pop();
            missing_tail = false;
            continue;
        }
        resolved.push(&comp);
        if missing_tail {
            continue;
        }
        match fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    bail!(
                        "too many levels of symbolic links resolving path: {}",
                        norm.display()
                    );
                }
                let target = fs::read_link(&resolved).with_context(|| {
                    format!(
                        "failed reading symbolic link target: {}",
                        resolved.display()
                    )
                })?;
                if target.as_os_str().is_empty() {
                    bail!("empty symbolic link target: {}", resolved.display());
                }
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                } else {
                    resolved.pop();
                }
                let target_comps: Vec<OsString> = target
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(s) => Some(s.to_os_string()),
                        Component::ParentDir => Some(OsString::from("..")),
                        Component::CurDir => Some(OsString::from(".")),
                        _ => None,
                    })
                    .collect();
                for tc in target_comps.into_iter().rev() {
                    pending.push_front(tc);
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                missing_tail = true;
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed inspecting {} while resolving {}",
                        resolved.display(),
                        norm.display()
                    )
                });
            }
        }
    }
    Ok(resolved)
}

/// Strictly read-only, fail-closed manifest generator for `lifecontext backup-manifest`
/// (zero PostgreSQL, OAuth, S3, or `age` identity decryption requirements; RFC 0008 Section 6.5).
///
/// Validates:
/// - `config_path` exists as a non-symlink regular file and parses cleanly under `[files]` rules.
/// - Every configured `LocalCas` store has an existing non-symlink root, `sha256/` directory,
///   and ZERO encrypted store artifacts (`.lifecontext-store`, `keys`, `blobs`).
/// - Every configured `LocalEncrypted` store has an existing non-symlink root, ZERO `sha256`
///   artifact, valid `.lifecontext-store` matching `store_id`, existing `keys/` and `blobs/`
///   directories, and EVERY pinned `keys/gen-<N>.age` regular file present and size-bounded.
/// - Every `LIFECONTEXT_BLOBS_IDENTITIES_FILE` and `LIFECONTEXT_STORE_*_IDENTITIES_FILE` env var
///   is an absolute path with no `.`/`..` components, resolves cleanly without symlink loops, and
///   neither it nor its physical target equals or resides inside any backup path.
/// - Emits restic glob-escaped (`\`, `*`, `?`, `[`, `]`) literal exclude patterns for `.tmp`,
///   `.maintenance.lock`, and all validated identity paths (both link and physical target).
pub fn build_backup_manifest(config_path: &Path) -> Result<BackupManifest> {
    let env_vars = collect_identity_env_vars_from_process()?;
    let borrowed: Vec<(&str, &str)> = env_vars
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    build_backup_manifest_with_env(config_path, &borrowed)
}

/// Pure/testable manifest generator accepting explicit `(env_var_name, value)` pairs for identity
/// file containment validation and restic exclude generation.
pub fn build_backup_manifest_with_env(
    config_path: &Path,
    env_vars: &[(&str, &str)],
) -> Result<BackupManifest> {
    let cfg_lmeta = fs::symlink_metadata(config_path).with_context(|| {
        format!(
            "backup-manifest: config file {} does not exist or is unreadable",
            config_path.display()
        )
    })?;
    if cfg_lmeta.file_type().is_symlink() {
        bail!(
            "backup-manifest: config path {} is a symlink; refusing to emit a symlink without its target (point --config or LIFECONTEXT_CONFIG at the underlying regular config file)",
            config_path.display()
        );
    }
    if !cfg_lmeta.is_file() {
        bail!(
            "backup-manifest: config path {} is not a regular file",
            config_path.display()
        );
    }
    let abs_config_path = if config_path.is_absolute() {
        let cfg_str = config_path.to_str().with_context(|| {
            format!(
                "backup-manifest: config path {} is not valid UTF-8",
                config_path.display()
            )
        })?;
        normalize_abs_path_strict(cfg_str, "backup-manifest config path")?
    } else {
        let cwd = std::env::current_dir()
            .context("backup-manifest: failed reading current working directory")?;
        let joined = cwd.join(config_path);
        let parent = joined.parent().unwrap_or_else(|| Path::new("/"));
        let file_name = joined
            .file_name()
            .context("backup-manifest: config path has no filename")?;
        fs::canonicalize(parent)
            .with_context(|| {
                format!(
                    "backup-manifest: failed resolving config parent directory {}",
                    parent.display()
                )
            })?
            .join(file_name)
    };
    let toml_str = fs::read_to_string(&abs_config_path).with_context(|| {
        format!(
            "backup-manifest: failed reading config file {}",
            abs_config_path.display()
        )
    })?;
    let files = Config::from_toml_files_only(&toml_str).with_context(|| {
        format!(
            "backup-manifest: failed validating [files] in {}",
            abs_config_path.display()
        )
    })?;

    let mut backup_paths: Vec<PathBuf> = vec![abs_config_path.clone()];
    let mut local_stores: Vec<BackupLocalStoreEntry> = Vec::new();
    let mut local_roots_for_overlap: Vec<(StoreName, PathBuf)> = Vec::new();

    for (name, store_cfg) in &files.stores {
        match store_cfg {
            StoreConfig::LocalCas(local) => {
                check_local_cas_no_encrypted_artifacts(&local.blob_dir).with_context(|| {
                    format!(
                        "backup-manifest: local CAS store {name:?} at {} failed downgrade guard",
                        local.blob_dir.display()
                    )
                })?;
                let root_dir = SafeDir::open_root(&local.blob_dir, false).with_context(|| {
                    format!(
                        "backup-manifest: local CAS store {name:?} root {} missing or invalid",
                        local.blob_dir.display()
                    )
                })?;
                let _sha_dir = root_dir.open_child_dir("sha256", false).with_context(|| {
                    format!(
                        "backup-manifest: local CAS store {name:?} missing sha256/ directory at {}",
                        local.blob_dir.join("sha256").display()
                    )
                })?;

                local_roots_for_overlap.push((name.clone(), local.blob_dir.clone()));
                backup_paths.push(local.blob_dir.join("sha256"));
                local_stores.push(BackupLocalStoreEntry {
                    name: name.to_string(),
                    kind: "local_cas".to_string(),
                    root: local.blob_dir.clone(),
                    store_id: None,
                });
            }
            StoreConfig::LocalEncrypted(enc) => {
                check_local_encrypted_no_cas_artifacts(&enc.blob_dir).with_context(|| {
                    format!(
                        "backup-manifest: local encrypted store {name:?} at {} contains plaintext sha256 artifact",
                        enc.blob_dir.display()
                    )
                })?;
                let expected_store_id = enc.encryption.require_store_id()?;
                let root_dir = SafeDir::open_root(&enc.blob_dir, false).with_context(|| {
                    format!(
                        "backup-manifest: local encrypted store {name:?} root {} missing or invalid",
                        enc.blob_dir.display()
                    )
                })?;
                let _marker = read_and_validate_marker(&root_dir, expected_store_id, name, false)
                    .with_context(|| {
                    format!(
                        "backup-manifest: local encrypted store {name:?} marker {} validation failed",
                        enc.blob_dir.join(LOCAL_STORE_MARKER_FILE).display()
                    )
                })?;
                let keys_dir = root_dir.open_child_dir("keys", false).with_context(|| {
                    format!(
                        "backup-manifest: local encrypted store {name:?} missing keys/ directory at {}",
                        enc.blob_dir.join("keys").display()
                    )
                })?;
                let _blobs_dir = root_dir.open_child_dir("blobs", false).with_context(|| {
                    format!(
                        "backup-manifest: local encrypted store {name:?} missing blobs/ directory at {}",
                        enc.blob_dir.join("blobs").display()
                    )
                })?;

                for g in &enc.encryption.generations {
                    let filename = format!("gen-{}.age", g.id);
                    let key_path = enc.blob_dir.join("keys").join(&filename);
                    let opened =
                        keys_dir
                            .open_regular_file_readonly(&filename)
                            .with_context(|| {
                                format!(
                                    "backup-manifest: local encrypted store {name:?} failed inspecting pinned key {}",
                                    key_path.display()
                                )
                            })?;
                    let Some((mut file, _st)) = opened else {
                        bail!(
                            "backup-manifest: local encrypted store {name:?} missing required pinned generation key {}",
                            key_path.display()
                        );
                    };
                    let mut buf = Vec::new();
                    let mut bounded = (&mut file).take((MAX_GEN_ENVELOPE_BYTES as u64) + 1);
                    bounded.read_to_end(&mut buf).with_context(|| {
                        format!(
                            "backup-manifest: local encrypted store {name:?} failed reading pinned generation key {}",
                            key_path.display()
                        )
                    })?;
                    if buf.is_empty() {
                        bail!(
                            "backup-manifest: local encrypted store {name:?} pinned generation key {} is empty (0 bytes; expected 1..={MAX_GEN_ENVELOPE_BYTES} bytes)",
                            key_path.display()
                        );
                    }
                    if buf.len() > MAX_GEN_ENVELOPE_BYTES {
                        bail!(
                            "backup-manifest: local encrypted store {name:?} pinned generation key {} exceeds maximum envelope size of {MAX_GEN_ENVELOPE_BYTES} bytes",
                            key_path.display()
                        );
                    }
                }

                local_roots_for_overlap.push((name.clone(), enc.blob_dir.clone()));
                backup_paths.push(enc.blob_dir.join(LOCAL_STORE_MARKER_FILE));
                backup_paths.push(enc.blob_dir.join("keys"));
                backup_paths.push(enc.blob_dir.join("blobs"));
                local_stores.push(BackupLocalStoreEntry {
                    name: name.to_string(),
                    kind: "local_encrypted".to_string(),
                    root: enc.blob_dir.clone(),
                    store_id: Some(expected_store_id.to_string()),
                });
            }
            StoreConfig::S3Encrypted(_) => {}
        }
    }

    #[cfg(unix)]
    validate_local_store_dirfd_overlaps(&local_roots_for_overlap)
        .context("backup-manifest: overlapping local store roots detected")?;

    // Validate all configured private age identity file env vars and check fail-closed containment
    // against every backup path (both lexical and physical/symlink-resolved).
    let mut identity_entries: Vec<(&str, PathBuf, PathBuf)> = Vec::new();
    for &(var_name, raw_val) in env_vars {
        if !is_identity_file_env_var(var_name) {
            continue;
        }
        let trimmed = raw_val.trim();
        if trimmed.is_empty() {
            continue;
        }
        let label = format!("private age identity path ({var_name})");
        let norm_id = normalize_abs_path_strict(trimmed, &label)?;
        let phys_id = resolve_physical_path(&norm_id)?;
        if phys_id == Path::new("/") {
            bail!("{label} must not resolve to root '/'");
        }
        identity_entries.push((var_name, norm_id, phys_id));
    }

    let mut normalized_backup_paths = Vec::with_capacity(backup_paths.len());
    for raw_bp in backup_paths {
        let bp_str = raw_bp.to_str().with_context(|| {
            format!(
                "backup-manifest: path {} is not valid UTF-8",
                raw_bp.display()
            )
        })?;
        let norm_bp = normalize_abs_path_strict(bp_str, "backup-manifest path")?;
        if let Some(base) = norm_bp.file_name().and_then(|n| n.to_str())
            && (base == ".tmp" || base == ".maintenance.lock")
        {
            bail!(
                "backup-manifest: refusing to back up excluded runtime path: {}",
                norm_bp.display()
            );
        }
        let phys_bp = resolve_physical_path(&norm_bp)?;
        if phys_bp == Path::new("/") {
            bail!(
                "backup-manifest: refusing to back up filesystem root '/': {}",
                norm_bp.display()
            );
        }
        for (var_name, norm_id, phys_id) in &identity_entries {
            if norm_id.starts_with(&norm_bp) || phys_id.starts_with(&phys_bp) {
                bail!(
                    "backup-manifest: refusing to back up path containing private age identity file ({var_name}={}): {}",
                    norm_id.display(),
                    norm_bp.display()
                );
            }
        }
        normalized_backup_paths.push(norm_bp);
    }

    // Build deduplicated restic glob-escaped exclude list (always includes runtime exclusions).
    let mut restic_excludes = vec![".tmp".to_string(), ".maintenance.lock".to_string()];
    let mut seen_excludes: HashSet<String> = restic_excludes.iter().cloned().collect();
    let mut push_literal_exclude = |path: &Path| -> Result<()> {
        let s = path.to_str().with_context(|| {
            format!(
                "backup-manifest: identity path {} is not valid UTF-8",
                path.display()
            )
        })?;
        let escaped = escape_restic_pattern(s);
        if seen_excludes.insert(escaped.clone()) {
            restic_excludes.push(escaped);
        }
        Ok(())
    };
    for (_, norm_id, phys_id) in &identity_entries {
        push_literal_exclude(norm_id)?;
        if phys_id != norm_id {
            push_literal_exclude(phys_id)?;
        }
    }

    Ok(BackupManifest {
        config_path: abs_config_path,
        backup_paths: normalized_backup_paths,
        restic_excludes,
        local_stores,
    })
}

#[cfg(test)]
mod tests {
    use lifecontext_blobs::test_helpers::TestTempDir;
    use lifecontext_blobs::{
        GenKekEnvelope, MockS3Server, ParsedIdentities, encrypt_gen_kek_envelope,
        encrypt_lcb2_bytes,
    };
    use lifecontext_core::config::Config;
    use lifecontext_core::validated::{AgeRecipient, StoreId, StoreName};

    use super::*;

    fn no_fs_read(_: &str) -> std::io::Result<String> {
        Err(std::io::Error::new(ErrorKind::NotFound, "unused"))
    }

    fn write_0600_key(dir: &Path, filename: &str, id: &age::pq::Identity) -> Result<PathBuf> {
        let path = dir.join(filename);
        fs::write(&path, id.to_string().expose_secret())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(path)
    }

    type PinnedEnc<'a> = (StoreId, u32, u32, &'a [(u32, &'a str)]);

    fn s3_toml(
        mock: &MockS3Server,
        store_name: &str,
        pinned: Option<PinnedEnc<'_>>,
        recipients: &[&str],
    ) -> String {
        let recs: Vec<String> = recipients.iter().map(|r| format!("\"{r}\"")).collect();
        let pin_lines = match pinned {
            Some((sid, active_gen, min_next_gen, gens)) => {
                let gens_list: Vec<String> = gens
                    .iter()
                    .map(|(id, c)| format!("{{ id = {id}, commitment = \"{c}\" }}"))
                    .collect();
                format!(
                    "store_id = \"{sid}\"\nactive_gen = {active_gen}\nmin_next_gen = {min_next_gen}\ngenerations = [{}]\n",
                    gens_list.join(", ")
                )
            }
            None => String::new(),
        };
        format!(
            "[files]\ndefault_store = \"{store_name}\"\n\n\
             [files.stores.{store_name}]\n\
             type = \"s3\"\n\
             endpoint = \"{ep}\"\n\
             region = \"us-east-1\"\n\
             bucket = \"{bkt}\"\n\
             prefix = \"prod\"\n\
             path_style = true\n\
             allow_insecure_http = true\n\n\
             [files.stores.{store_name}.encryption]\n\
             mode = \"encrypted\"\n\
             {pin_lines}\
             recipient_policy = \"pq-required\"\n\
             recipients = [{recs}]\n",
            ep = mock.endpoint(),
            bkt = mock.bucket(),
            recs = recs.join(", "),
        )
    }

    fn local_enc_toml(
        store_name: &str,
        blob_dir: &Path,
        pinned: Option<PinnedEnc<'_>>,
        recipients: &[&str],
        cas_dir: Option<&Path>,
        default_store: Option<&str>,
    ) -> String {
        let def = default_store.unwrap_or(store_name);
        let cas_block = match cas_dir {
            Some(c) => format!(
                "\n[files.stores.local]\ntype = \"local\"\nblob_dir = \"{}\"\n",
                c.display()
            ),
            None => String::new(),
        };
        let recs: Vec<String> = recipients.iter().map(|r| format!("\"{r}\"")).collect();
        let pin_lines = match pinned {
            Some((sid, active_gen, min_next_gen, gens)) => {
                let gens_list: Vec<String> = gens
                    .iter()
                    .map(|(id, c)| format!("{{ id = {id}, commitment = \"{c}\" }}"))
                    .collect();
                format!(
                    "store_id = \"{sid}\"\nactive_gen = {active_gen}\nmin_next_gen = {min_next_gen}\ngenerations = [{}]\n",
                    gens_list.join(", ")
                )
            }
            None => String::new(),
        };
        format!(
            "[files]\ndefault_store = \"{def}\"\n{cas_block}\n\
             [files.stores.{store_name}]\n\
             type = \"local\"\n\
             blob_dir = \"{root}\"\n\n\
             [files.stores.{store_name}.encryption]\n\
             mode = \"encrypted\"\n\
             {pin_lines}\
             recipient_policy = \"pq-required\"\n\
             recipients = [{recs}]\n",
            root = blob_dir.display(),
            recs = recs.join(", "),
        )
    }

    fn s3_env(id_str: Option<&str>) -> impl Fn(&str) -> Option<String> + '_ {
        move |v| match v {
            "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
            "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
            "LIFECONTEXT_STORE_MYB2_IDENTITIES" => id_str.map(ToOwned::to_owned),
            _ => None,
        }
    }

    #[cfg(unix)]
    struct TestLocalEncFixture {
        base: TestTempDir,
        enc_dir: PathBuf,
        store_name: StoreName,
        pub1: String,
        id1_file: PathBuf,
        init: KeysInitOutcome,
    }

    #[cfg(unix)]
    impl TestLocalEncFixture {
        async fn init_new(label: &str) -> Result<Self> {
            let base = TestTempDir::new(label)?;
            let enc_dir = base.join("enc");
            let id1 = age::pq::Identity::generate();
            let pub1 = id1.to_public().to_string();
            let id1_file = write_0600_key(base.path(), "id1.key", &id1)?;
            let parsed_id1 = ParsedIdentities::from_file(&id1_file, false)?;
            let store_name = StoreName::parse_strict("local_enc")?;
            let boot_toml = local_enc_toml("local_enc", &enc_dir, None, &[&pub1], None, None);
            let boot = Config::from_toml_for_encrypted_keys_init_with_env(
                &boot_toml,
                &store_name,
                |_| None,
                no_fs_read,
            )?;
            let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;
            Ok(Self {
                base,
                enc_dir,
                store_name,
                pub1,
                id1_file,
                init,
            })
        }

        fn boot_toml(&self) -> String {
            local_enc_toml("local_enc", &self.enc_dir, None, &[&self.pub1], None, None)
        }

        fn g1_toml(&self, recipients: &[&str]) -> String {
            local_enc_toml(
                "local_enc",
                &self.enc_dir,
                Some((
                    self.init.store_id,
                    1,
                    2,
                    &[(1, self.init.commitment.as_str())],
                )),
                recipients,
                None,
                None,
            )
        }
    }

    #[test]
    fn recover_blob_offline_refuses_existing_output_and_writes_0600_atomically() -> Result<()> {
        let dir = TestTempDir::new("lc-recover-unit")?;

        let id = age::pq::Identity::generate();
        let rec = AgeRecipient::try_new(id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let blob_id = BlobId::now_v7();
        let (env, kek, _commit) = GenKekEnvelope::generate(store_id, 1)?;
        let key_ct = encrypt_gen_kek_envelope(&env, &[rec], RecipientPolicy::PqRequired)?;

        let plaintext = b"offline disaster recovery test payload 0123456789";
        let (blob_ct, _sha) = encrypt_lcb2_bytes(plaintext, store_id, 1, &kek, blob_id)?;

        let key_file = dir.join("gen-1.age");
        let id_file = write_0600_key(dir.path(), "recovery.key", &id)?;
        let input_file = dir.join("blob.lcb2");
        let output_file = dir.join("recovered.bin");
        fs::write(&key_file, &key_ct)?;
        fs::write(&input_file, &blob_ct)?;

        // 1. `--output == --input` MUST fail and preserve `--input` untouched!
        let same_err = run_recover_blob_offline(&RecoverBlobOfflineOptions {
            key_file: key_file.clone(),
            identity_file: id_file.clone(),
            store_id,
            blob_id,
            input_path: input_file.clone(),
            output_path: input_file.clone(),
        });
        assert!(same_err.is_err());
        assert_eq!(fs::read(&input_file)?, blob_ct);

        // 2. Corrupted blob fails AND leaves zero partial/output files behind!
        let bad_input = dir.join("bad.lcb2");
        let mut bad_ct = blob_ct.clone();
        bad_ct[5] ^= 0xFF;
        fs::write(&bad_input, &bad_ct)?;
        let bad_res = run_recover_blob_offline(&RecoverBlobOfflineOptions {
            key_file: key_file.clone(),
            identity_file: id_file.clone(),
            store_id,
            blob_id,
            input_path: bad_input,
            output_path: output_file.clone(),
        });
        assert!(bad_res.is_err());
        assert!(!output_file.exists());
        let leftover_partials: Vec<_> = fs::read_dir(dir.path())?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".partial-"))
            .collect();
        assert!(leftover_partials.is_empty());

        // 3. Valid recovery writes exact plaintext with mode 0600 on Unix!
        let info = run_recover_blob_offline(&RecoverBlobOfflineOptions {
            key_file,
            identity_file: id_file,
            store_id,
            blob_id,
            input_path: input_file,
            output_path: output_file.clone(),
        })?;
        assert_eq!(info.plaintext_len, plaintext.len() as u64);
        assert_eq!(fs::read(&output_file)?, plaintext);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&output_file)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "recovered plaintext must have mode 0600");
        }
        Ok(())
    }

    #[tokio::test]
    async fn keys_rewrap_roundtrip_check_blocks_wrong_recipient_and_escape_hatch_allows()
    -> Result<()> {
        let mock = MockS3Server::start("rewrap-check-bucket").await?;
        let store_name = StoreName::parse_strict("myb2")?;

        let id1 = age::pq::Identity::generate();
        let id_unrelated = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let pub_unrelated = id_unrelated.to_public().to_string();
        let id1_str = id1.to_string().expose_secret().to_string();
        let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

        let bootstrap_toml = s3_toml(&mock, "myb2", None, &[&pub1]);
        let bootstrap = Config::from_toml_for_encrypted_keys_init_with_env(
            &bootstrap_toml,
            &store_name,
            s3_env(None),
            no_fs_read,
        )?;
        let init = run_keys_init_encrypted(&bootstrap, Some(&parsed_id1), false).await?;

        // `keys init` refuses when store_id/generations already pinned unless `--force`
        let already_pinned_toml = s3_toml(
            &mock,
            "myb2",
            Some((init.store_id, 1, 2, &[(1, init.commitment.as_str())])),
            &[&pub_unrelated],
        );
        let pinned_boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &already_pinned_toml,
            &store_name,
            s3_env(None),
            no_fs_read,
        )?;
        assert!(
            run_keys_init_encrypted(&pinned_boot, Some(&parsed_id1), false)
                .await
                .is_err(),
            "keys init without --force must refuse when store_id/generations already set"
        );

        // `keys rewrap` to `pub_unrelated` while holding ONLY `id1`:
        // - default (`skip_roundtrip_check = false`) MUST FAIL BEFORE PUT (preserving gen-1.age intact!)
        let cli_bundle = Config::from_toml_for_encrypted_cli_with_env(
            &already_pinned_toml,
            &store_name,
            true,
            s3_env(Some(&id1_str)),
            no_fs_read,
        )?;
        let before_bytes = mock
            .get_raw_object("prod/keys/gen-1.age")
            .context("missing gen-1.age")?;
        assert!(
            run_keys_rewrap_encrypted(&cli_bundle, None, None, None, false)
                .await
                .is_err(),
            "rewrap must fail closed when loaded identities cannot decrypt new recipients"
        );
        assert_eq!(
            mock.get_raw_object("prod/keys/gen-1.age").as_deref(),
            Some(before_bytes.as_slice()),
            "failed roundtrip check must not overwrite S3 gen-1.age"
        );

        // With `--skip-roundtrip-check` escape hatch, rewrap succeeds and `id_unrelated` can open it.
        let out = run_keys_rewrap_encrypted(&cli_bundle, None, None, None, true).await?;
        assert_eq!(out.rewrapped.len(), 1);
        let parsed_unrelated =
            ParsedIdentities::parse(id_unrelated.to_string().expose_secret(), false)?;
        let after_bytes = mock
            .get_raw_object("prod/keys/gen-1.age")
            .context("missing rewrapped gen-1.age")?;
        let recovered = decrypt_gen_kek_envelope(
            &after_bytes,
            &parsed_unrelated,
            init.store_id,
            1,
            &init.commitment,
        )?;
        drop(recovered);
        Ok(())
    }

    #[tokio::test]
    async fn keys_rotate_gen_init_honors_min_next_gen_and_rejects_noncanonical_key_names()
    -> Result<()> {
        let mock = MockS3Server::start("rotate-init-bucket").await?;
        let store_name = StoreName::parse_strict("myb2")?;

        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let parsed_id1 = ParsedIdentities::parse(id1.to_string().expose_secret(), false)?;

        let boot_toml = s3_toml(&mock, "myb2", None, &[&pub1]);
        let boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &boot_toml,
            &store_name,
            s3_env(None),
            no_fs_read,
        )?;
        let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;

        // Put a higher retired key `gen-4.age` in S3 AND set `min_next_gen = 3` in config ->
        // next_id MUST be max(3, 4 + 1) = 5, new min_next_gen = 6!
        mock.put_raw_object("prod/keys/gen-4.age", b"retired-placeholder".to_vec());
        let strict_toml = s3_toml(
            &mock,
            "myb2",
            Some((init.store_id, 1, 3, &[(1, init.commitment.as_str())])),
            &[&pub1],
        );
        let bundle = Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &store_name,
            false,
            s3_env(None),
            no_fs_read,
        )?;
        let out = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1)).await?;
        assert_eq!(out.gen_id, 5);
        assert_eq!(out.min_next_gen, 6);
        assert_eq!(out.object_key, "prod/keys/gen-5.age");
        assert!(out.roundtrip_verified);
        let hint = out.render_toml_update_hint();
        assert!(hint.contains("active_gen = 5"));
        assert!(hint.contains("min_next_gen = 6"));
        assert!(hint.contains(out.commitment.as_str()));

        // Non-canonical leading-zero key `gen-07.age` MUST fail closed!
        mock.put_raw_object("prod/keys/gen-07.age", b"ambiguous".to_vec());
        assert!(
            run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1))
                .await
                .is_err(),
            "non-canonical gen-07.age must fail closed"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_keys_rotate_gen_init_fails_closed_on_non_regular_canonical_key_entry()
    -> Result<()> {
        use std::os::unix::fs::symlink;

        let fx = TestLocalEncFixture::init_new("lc-rotate-local-nonreg").await?;
        let parsed_id1 = ParsedIdentities::from_file(&fx.id1_file, false)?;
        let strict_toml = fx.g1_toml(&[&fx.pub1]);
        let bundle = Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &fx.store_name,
            false,
            |_| None,
            no_fs_read,
        )?;

        // 1. Directory named `gen-9.age` inside `keys/` MUST fail rotation closed (never skipped).
        let dir_entry = fx.enc_dir.join("keys/gen-9.age");
        fs::create_dir(&dir_entry)?;
        let Err(dir_err) = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1)).await
        else {
            bail!("rotate-gen --init-only must fail closed when keys/gen-9.age is a directory");
        };
        assert!(
            format!("{dir_err:#}").contains("gen-9.age (non-regular)"),
            "unexpected error for directory gen-9.age: {dir_err:#}"
        );
        assert!(
            !fx.enc_dir.join("keys/gen-2.age").exists(),
            "failed rotation must not publish gen-2.age"
        );
        fs::remove_dir(&dir_entry)?;

        // 2. Symlink named `gen-9.age` (even dangling) inside `keys/` MUST also fail closed.
        let sym_entry = fx.enc_dir.join("keys/gen-9.age");
        symlink("/nonexistent/gen-9.age", &sym_entry)?;
        let Err(sym_err) = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1)).await
        else {
            bail!("rotate-gen --init-only must fail closed when keys/gen-9.age is a symlink");
        };
        assert!(
            format!("{sym_err:#}").contains("gen-9.age (non-regular)"),
            "unexpected error for symlink gen-9.age: {sym_err:#}"
        );
        assert!(
            !fx.enc_dir.join("keys/gen-2.age").exists(),
            "failed rotation must not publish gen-2.age"
        );
        fs::remove_file(&sym_entry)?;

        // 3. Removing the bogus entry allows normal rotation to mint `gen-2.age`.
        let out = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1)).await?;
        assert_eq!(out.gen_id, 2);
        assert_eq!(out.min_next_gen, 3);
        assert!(fx.enc_dir.join("keys/gen-2.age").is_file());
        Ok(())
    }

    #[tokio::test]
    async fn recover_blob_from_s3_streams_verifies_0600_and_refuses_clobber() -> Result<()> {
        let dir = TestTempDir::new("lc-recover-s3-unit")?;

        let mock = MockS3Server::start("recover-s3-unit").await?;
        let store_name = StoreName::parse_strict("myb2")?;
        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let id1_str = id1.to_string().expose_secret().to_string();
        let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

        let boot_toml = s3_toml(&mock, "myb2", None, &[&pub1]);
        let boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &boot_toml,
            &store_name,
            s3_env(None),
            no_fs_read,
        )?;
        let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;

        let strict_toml = s3_toml(
            &mock,
            "myb2",
            Some((init.store_id, 1, 2, &[(1, init.commitment.as_str())])),
            &[&pub1],
        );
        let bundle = Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &store_name,
            true,
            s3_env(Some(&id1_str)),
            no_fs_read,
        )?;

        let store =
            open_encrypted_store_from_cli_bundle(&bundle, &SecretString::from(id1_str)).await?;
        let payload = b"direct S3 streaming recovery unit payload 0123456789abcdef".to_vec();
        let put = store
            .put(Box::pin(std::io::Cursor::new(payload.clone())), 1024 * 1024)
            .await?;
        let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
            bail!("expected StoreV1");
        };

        let out_path = dir.join("recovered-s3.bin");
        let info = run_recover_blob_from_store(
            &bundle,
            &RecoverBlobFromStoreOptions {
                blob_id,
                output_path: out_path.clone(),
                identity_override: None,
            },
        )
        .await?;
        assert_eq!(info.store_id, init.store_id);
        assert_eq!(info.gen_id, 1);
        assert_eq!(info.blob_id, blob_id);
        assert_eq!(info.plaintext_len, payload.len() as u64);
        assert_eq!(info.plaintext_sha256_hex, put.sha256_hex);
        assert_eq!(fs::read(&out_path)?, payload);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&out_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Refuses to overwrite existing output path!
        assert!(
            run_recover_blob_from_store(
                &bundle,
                &RecoverBlobFromStoreOptions {
                    blob_id,
                    output_path: out_path,
                    identity_override: None,
                },
            )
            .await
            .is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_encrypted_keys_init_interrupted_recovery_and_inspect() -> Result<()> {
        let fx = TestLocalEncFixture::init_new("lc-local-init-rec").await?;
        let parsed_id1 = ParsedIdentities::from_file(&fx.id1_file, false)?;
        let boot_toml = fx.boot_toml();
        let boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &boot_toml,
            &fx.store_name,
            |_| None,
            no_fs_read,
        )?;

        // 1. Clean `keys init` on LocalEncrypted creates gen-1.age + .lifecontext-store
        assert_eq!(fx.init.gen_id, 1);
        assert_eq!(fx.init.min_next_gen, 2);
        assert!(fx.init.roundtrip_verified);
        assert!(fx.enc_dir.join(LOCAL_STORE_MARKER_FILE).is_file());
        assert!(fx.enc_dir.join("keys/gen-1.age").is_file());

        // 2. Re-running `keys init` MUST fail closed EVEN WITH `force == true`!
        let reinit_err = run_keys_init_encrypted(&boot, Some(&parsed_id1), true).await;
        assert!(
            reinit_err.is_err(),
            "local keys init must NEVER overwrite existing initialized root even with --force"
        );

        // 3. `keys inspect` is strictly read-only and matches `init` store_id & commitment
        let inspect_boot = Config::from_toml_for_encrypted_inspect_with_env(
            &boot_toml,
            &fx.store_name,
            |_| None,
            no_fs_read,
        )?;
        let inspected = run_keys_inspect(&inspect_boot, 1, &fx.id1_file).await?;
        assert_eq!(inspected.store_id, fx.init.store_id);
        assert_eq!(inspected.commitment, fx.init.commitment);
        assert!(inspected.marker_present);
        assert_eq!(
            inspected.marker_initial_store_name.as_ref(),
            Some(&fx.store_name)
        );

        // 4. Simulate interrupted init (crash between committing keys/gen-1.age and .lifecontext-store)
        fs::remove_file(fx.enc_dir.join(LOCAL_STORE_MARKER_FILE))?;
        assert!(
            run_keys_init_encrypted(&boot, Some(&parsed_id1), false)
                .await
                .is_err(),
            "normal keys init must refuse when keys/gen-1.age exists without marker"
        );

        // `keys init --recover-existing --identity` restores missing .lifecontext-store
        let recovered = run_keys_init_recover_existing(&inspect_boot, &fx.id1_file).await?;
        assert!(recovered.marker_created);
        assert_eq!(recovered.store_id, fx.init.store_id);
        assert_eq!(recovered.commitment, fx.init.commitment);
        assert!(fx.enc_dir.join(LOCAL_STORE_MARKER_FILE).is_file());

        // Re-running `--recover-existing` on already-complete root succeeds with marker_created=false
        let recovered_again = run_keys_init_recover_existing(&inspect_boot, &fx.id1_file).await?;
        assert!(!recovered_again.marker_created);
        assert_eq!(recovered_again.store_id, fx.init.store_id);
        assert_eq!(recovered_again.commitment, fx.init.commitment);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_encrypted_keys_rewrap_verify_identity_and_rotate_gen_init() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let fx = TestLocalEncFixture::init_new("lc-local-rewrap").await?;
        let id2 = age::pq::Identity::generate();
        let id_unrelated = age::pq::Identity::generate();
        let pub2 = id2.to_public().to_string();
        let id2_file = write_0600_key(fx.base.path(), "id2.key", &id2)?;
        let id_unrel_file = write_0600_key(fx.base.path(), "id_unrelated.key", &id_unrelated)?;
        let parsed_id1 = ParsedIdentities::from_file(&fx.id1_file, false)?;
        let parsed_id2 = ParsedIdentities::from_file(&id2_file, false)?;

        // Mint gen 2 via `rotate-gen --init-only`
        let g1_toml = fx.g1_toml(&[&fx.pub1]);
        let g1_bundle = Config::from_toml_for_encrypted_cli_with_env(
            &g1_toml,
            &fx.store_name,
            false,
            |_| None,
            no_fs_read,
        )?;
        let g2 = run_keys_rotate_gen_init_encrypted(&g1_bundle, Some(&parsed_id1)).await?;
        assert_eq!(g2.gen_id, 2);
        assert_eq!(g2.min_next_gen, 3);
        assert!(g2.roundtrip_verified);

        // Non-canonical `gen-07.age` in local `keys/` MUST fail closed on `rotate-gen --init-only`!
        let bad_key = fx.enc_dir.join("keys/gen-07.age");
        fs::write(&bad_key, b"ambiguous")?;
        fs::set_permissions(&bad_key, fs::Permissions::from_mode(0o600))?;
        assert!(
            run_keys_rotate_gen_init_encrypted(&g1_bundle, Some(&parsed_id1))
                .await
                .is_err(),
            "non-canonical gen-07.age in local keys/ must fail closed"
        );
        fs::remove_file(&bad_key)?;

        // Staged Step 1 rewrap: recipients = [pub1, pub2].
        let staged_toml = local_enc_toml(
            "local_enc",
            &fx.enc_dir,
            Some((
                fx.init.store_id,
                2,
                3,
                &[
                    (1, fx.init.commitment.as_str()),
                    (2, g2.commitment.as_str()),
                ],
            )),
            &[&fx.pub1, &pub2],
            None,
            None,
        );
        let staged_bundle = Config::from_toml_for_encrypted_cli_with_env(
            &staged_toml,
            &fx.store_name,
            false,
            |_| None,
            no_fs_read,
        )?;

        // Passing `--verify-identity` pointing to `id_unrelated` MUST FAIL before modifying disk,
        // even though `--identity` (`id1`) CAN decrypt `[pub1, pub2]`!
        let g1_before = fs::read(fx.enc_dir.join("keys/gen-1.age"))?;
        assert!(
            run_keys_rewrap_encrypted(
                &staged_bundle,
                None,
                Some(&fx.id1_file),
                Some(&id_unrel_file),
                false,
            )
            .await
            .is_err(),
            "--verify-identity must independently verify decryption using ONLY verify-identity"
        );
        assert_eq!(
            fs::read(fx.enc_dir.join("keys/gen-1.age"))?,
            g1_before,
            "failed --verify-identity must not mutate gen-1.age"
        );

        // Passing `--verify-identity id2` succeeds across BOTH generations
        let out_step1 = run_keys_rewrap_encrypted(
            &staged_bundle,
            None,
            Some(&fx.id1_file),
            Some(&id2_file),
            false,
        )
        .await?;
        assert_eq!(out_step1.rewrapped.len(), 2);

        // Staged Step 2 rewrap: drop `pub1`, keep ONLY `pub2`, decrypt with `id1`, verify with `id2`
        let step2_toml = staged_toml.replace(&format!("\"{}\", ", fx.pub1), "");
        let step2_bundle = Config::from_toml_for_encrypted_cli_with_env(
            &step2_toml,
            &fx.store_name,
            false,
            |_| None,
            no_fs_read,
        )?;
        let out_step2 = run_keys_rewrap_encrypted(
            &step2_bundle,
            None,
            Some(&fx.id1_file),
            Some(&id2_file),
            false,
        )
        .await?;
        assert_eq!(out_step2.rewrapped.len(), 2);

        // Verify `id2` alone decrypts both gen 1 and gen 2, while `id1` can no longer decrypt!
        for (gid, commit) in [(1u32, &fx.init.commitment), (2u32, &g2.commitment)] {
            let ct = fs::read(fx.enc_dir.join(format!("keys/gen-{gid}.age")))?;
            assert!(
                decrypt_gen_kek_envelope(&ct, &parsed_id2, fx.init.store_id, gid, commit).is_ok()
            );
            assert!(
                decrypt_gen_kek_envelope(&ct, &parsed_id1, fx.init.store_id, gid, commit).is_err()
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_encrypted_recover_blob_from_store_and_local_qualify() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        use lifecontext_blobs::run_local_filesystem_qualification;

        let base = TestTempDir::new("lc-local-rec-qual")?;
        let enc_dir = base.join("enc");
        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let id1_str = id1.to_string().expose_secret().to_string();
        let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;
        let store_name = StoreName::parse_strict("local_enc")?;
        let boot_toml = local_enc_toml("local_enc", &enc_dir, None, &[&pub1], None, None);

        // Pre-init `local-qualify` passes without DB, OAuth, or age identities
        let qual_cfg = Config::from_toml_for_local_qualify(&boot_toml, &store_name)?;
        assert!(qual_cfg.is_encrypted);
        let pre_report =
            run_local_filesystem_qualification(&qual_cfg.blob_dir, qual_cfg.is_encrypted)?;
        assert!(
            pre_report.passed,
            "pre-init local-qualify failed: {pre_report:?}"
        );

        let boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &boot_toml,
            &store_name,
            |_| None,
            no_fs_read,
        )?;
        let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;

        // Post-init `local-qualify` also passes (and probes both `blobs/` and `keys/`)
        let post_report =
            run_local_filesystem_qualification(&qual_cfg.blob_dir, qual_cfg.is_encrypted)?;
        assert!(
            post_report.passed,
            "post-init local-qualify failed: {post_report:?}"
        );

        let strict_toml = local_enc_toml(
            "local_enc",
            &enc_dir,
            Some((init.store_id, 1, 2, &[(1, init.commitment.as_str())])),
            &[&pub1],
            None,
            None,
        );
        let cli_bundle = Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &store_name,
            true,
            |v| match v {
                "LIFECONTEXT_STORE_LOCAL_ENC_IDENTITIES" => Some(id1_str.clone()),
                _ => None,
            },
            no_fs_read,
        )?;

        let store =
            open_encrypted_store_from_cli_bundle(&cli_bundle, &SecretString::from(id1_str)).await?;
        let payload = b"local encrypted direct recover-blob --store payload 0123456789".to_vec();
        let put = store
            .put(Box::pin(std::io::Cursor::new(payload.clone())), 1024 * 1024)
            .await?;
        let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
            bail!("expected StoreV1");
        };

        let out_path = base.join("recovered-local.bin");
        let info = run_recover_blob_from_store(
            &cli_bundle,
            &RecoverBlobFromStoreOptions {
                blob_id,
                output_path: out_path.clone(),
                identity_override: None,
            },
        )
        .await?;
        assert_eq!(info.store_id, init.store_id);
        assert_eq!(info.gen_id, 1);
        assert_eq!(info.blob_id, blob_id);
        assert_eq!(info.plaintext_len, payload.len() as u64);
        assert_eq!(info.plaintext_sha256_hex, put.sha256_hex);
        assert_eq!(fs::read(&out_path)?, payload);
        assert_eq!(fs::metadata(&out_path)?.permissions().mode() & 0o777, 0o600);

        // Refuses overwrite
        assert!(
            run_recover_blob_from_store(
                &cli_bundle,
                &RecoverBlobFromStoreOptions {
                    blob_id,
                    output_path: out_path,
                    identity_override: None,
                },
            )
            .await
            .is_err()
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn backup_manifest_json_null_and_fail_closed_cases() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let fx = TestLocalEncFixture::init_new("lc-backup-manifest").await?;
        let cas_dir = fx.base.join("cas");
        fs::create_dir_all(cas_dir.join("sha256"))?;
        fs::create_dir_all(cas_dir.join(".tmp"))?;
        for d in [&cas_dir, &cas_dir.join("sha256"), &cas_dir.join(".tmp")] {
            fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
        }

        let cfg_path = fx.base.join("config.toml");
        let full_toml = format!(
            "{}\n\
             [files.stores.myb2]\n\
             type = \"s3\"\n\
             endpoint = \"https://s3.us-west-004.backblazeb2.com\"\n\
             region = \"us-west-004\"\n\
             bucket = \"example-bucket\"\n\
             prefix = \"prod\"\n\n\
             [files.stores.myb2.encryption]\n\
             mode = \"encrypted\"\n\
             store_id = \"{s3_sid}\"\n\
             recipient_policy = \"pq-required\"\n\
             active_gen = 1\n\
             min_next_gen = 2\n\
             generations = [{{ id = 1, commitment = \"{commit}\" }}]\n\
             recipients = [\"{pub1}\"]\n",
            local_enc_toml(
                "local_enc",
                &fx.enc_dir,
                Some((fx.init.store_id, 1, 2, &[(1, fx.init.commitment.as_str())])),
                &[&fx.pub1],
                Some(&cas_dir),
                Some("local_enc"),
            ),
            s3_sid = StoreId::now_v7(),
            commit = fx.init.commitment,
            pub1 = fx.pub1,
        );
        fs::write(&cfg_path, &full_toml)?;

        // 1. Happy path: JSON + NUL-delimited output
        let manifest = build_backup_manifest_with_env(&cfg_path, &[])?;
        assert_eq!(manifest.config_path, cfg_path);
        assert_eq!(manifest.local_stores.len(), 2);
        assert_eq!(manifest.local_stores[0].name, "local");
        assert_eq!(manifest.local_stores[0].kind, "local_cas");
        assert_eq!(manifest.local_stores[0].store_id, None);
        assert_eq!(manifest.local_stores[1].name, "local_enc");
        assert_eq!(manifest.local_stores[1].kind, "local_encrypted");
        assert_eq!(
            manifest.local_stores[1].store_id.as_deref(),
            Some(fx.init.store_id.to_string().as_str())
        );
        assert_eq!(manifest.restic_excludes, vec![".tmp", ".maintenance.lock"]);

        let expected_paths = vec![
            cfg_path.clone(),
            cas_dir.join("sha256"),
            fx.enc_dir.join(LOCAL_STORE_MARKER_FILE),
            fx.enc_dir.join("keys"),
            fx.enc_dir.join("blobs"),
        ];
        assert_eq!(manifest.backup_paths, expected_paths);
        // Never includes `.tmp` or `.maintenance.lock`
        for p in &manifest.backup_paths {
            let s = p.to_string_lossy();
            assert!(!s.contains(".tmp"), "backup_paths must exclude .tmp: {s}");
            assert!(
                !s.contains(".maintenance.lock"),
                "backup_paths must exclude .maintenance.lock: {s}"
            );
        }

        // Verify JSON schema fields (`store_id` omitted on local_cas, present on local_encrypted)
        let json_val = serde_json::to_value(&manifest)?;
        assert!(json_val["local_stores"][0].get("store_id").is_none());
        assert_eq!(
            json_val["local_stores"][1]["store_id"],
            fx.init.store_id.to_string()
        );

        // Verify `--null` exact NUL-delimited byte stream
        let mut nul_buf = Vec::new();
        manifest.write_null_delimited(&mut nul_buf)?;
        assert_eq!(nul_buf.last(), Some(&0u8));
        let split: Vec<&[u8]> = nul_buf
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(split.len(), expected_paths.len());
        for (actual, expected) in split.iter().zip(expected_paths.iter()) {
            assert_eq!(std::str::from_utf8(actual)?, expected.to_string_lossy());
        }

        // 2. Fail-closed: missing pinned `keys/gen-1.age`
        let gen1_path = fx.enc_dir.join("keys/gen-1.age");
        let gen1_backup = fs::read(&gen1_path)?;
        fs::remove_file(&gen1_path)?;
        assert!(
            build_backup_manifest_with_env(&cfg_path, &[]).is_err(),
            "missing pinned keys/gen-1.age must fail closed"
        );
        fs::write(&gen1_path, &gen1_backup)?;
        fs::set_permissions(&gen1_path, fs::Permissions::from_mode(0o600))?;

        // 3. Fail-closed: missing `.lifecontext-store` marker
        let marker_path = fx.enc_dir.join(LOCAL_STORE_MARKER_FILE);
        let marker_backup = fs::read(&marker_path)?;
        fs::remove_file(&marker_path)?;
        assert!(
            build_backup_manifest_with_env(&cfg_path, &[]).is_err(),
            "missing .lifecontext-store must fail closed"
        );
        fs::write(&marker_path, &marker_backup)?;
        fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o600))?;

        // 4. Fail-closed: missing `sha256/` in LocalCas
        fs::remove_dir(cas_dir.join("sha256"))?;
        assert!(
            build_backup_manifest_with_env(&cfg_path, &[]).is_err(),
            "missing LocalCas sha256/ must fail closed"
        );
        fs::create_dir(cas_dir.join("sha256"))?;
        fs::set_permissions(cas_dir.join("sha256"), fs::Permissions::from_mode(0o700))?;

        // 5. Fail-closed: missing config file
        assert!(
            build_backup_manifest_with_env(&fx.base.join("nonexistent.toml"), &[]).is_err(),
            "missing config.toml must fail closed"
        );

        // 6. Fail-closed: 0-byte pinned `keys/gen-1.age`
        fs::write(&gen1_path, [])?;
        fs::set_permissions(&gen1_path, fs::Permissions::from_mode(0o600))?;
        let Err(empty_err) = build_backup_manifest_with_env(&cfg_path, &[]) else {
            bail!("0-byte pinned keys/gen-1.age must fail closed");
        };
        assert!(
            format!("{empty_err:#}").contains("empty"),
            "expected empty envelope diagnostic, got: {empty_err:#}"
        );

        // 7. Fail-closed: oversize pinned `keys/gen-1.age` (> MAX_GEN_ENVELOPE_BYTES)
        fs::write(&gen1_path, vec![b'x'; MAX_GEN_ENVELOPE_BYTES + 1])?;
        fs::set_permissions(&gen1_path, fs::Permissions::from_mode(0o600))?;
        let Err(oversize_err) = build_backup_manifest_with_env(&cfg_path, &[]) else {
            bail!("oversize pinned keys/gen-1.age must fail closed");
        };
        assert!(
            format!("{oversize_err:#}").contains("exceeds maximum envelope size"),
            "expected oversize envelope diagnostic, got: {oversize_err:#}"
        );
        fs::write(&gen1_path, &gen1_backup)?;
        fs::set_permissions(&gen1_path, fs::Permissions::from_mode(0o600))?;

        // 8. Fail-closed: symlinked `config.toml`
        let symlink_cfg = fx.base.join("config-link.toml");
        std::os::unix::fs::symlink(&cfg_path, &symlink_cfg)?;
        let Err(sym_err) = build_backup_manifest_with_env(&symlink_cfg, &[]) else {
            bail!("symlinked config.toml must fail closed");
        };
        assert!(
            format!("{sym_err:#}").contains("symlink"),
            "expected symlink diagnostic, got: {sym_err:#}"
        );

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn backup_manifest_validates_identities_and_escapes_restic_excludes() -> Result<()> {
        use std::os::unix::fs::symlink;

        let fx = TestLocalEncFixture::init_new("lc-manifest-id-check").await?;
        let cfg_path = fx.base.join("config.toml");
        fs::write(&cfg_path, fx.g1_toml(&[&fx.pub1]))?;

        let sibling_keys_dir = fx.base.join("enc-keys");
        let glob_keys_dir = fx.base.join("keys");
        fs::create_dir_all(&sibling_keys_dir)?;
        fs::create_dir_all(&glob_keys_dir)?;
        let sibling_id = sibling_keys_dir.join("id.key");
        fs::write(&sibling_id, b"dummy-id")?;
        let glob_id = glob_keys_dir.join(r"id[*]?\.key");
        fs::write(&glob_id, b"dummy-glob-id")?;

        // 1. Relative identity path is rejected fail-closed.
        let Err(rel_err) = build_backup_manifest_with_env(
            &cfg_path,
            &[("LIFECONTEXT_BLOBS_IDENTITIES_FILE", "secrets/id.key")],
        ) else {
            bail!("relative identity path must be rejected");
        };
        assert!(
            format!("{rel_err:#}").contains("must be an absolute path"),
            "unexpected error: {rel_err:#}"
        );

        // 2. Identity paths containing `.` or `..` components are rejected fail-closed.
        for bad_id in [
            format!("{}/blobs/../keys/id.key", fx.enc_dir.display()),
            format!("{}/./id.key", sibling_keys_dir.display()),
        ] {
            let Err(dot_err) = build_backup_manifest_with_env(
                &cfg_path,
                &[("LIFECONTEXT_BLOBS_IDENTITIES_FILE", &bad_id)],
            ) else {
                bail!("identity path with '.' or '..' must be rejected: {bad_id}");
            };
            assert!(
                format!("{dot_err:#}").contains("must not contain '.' or '..' path components"),
                "unexpected error for {bad_id}: {dot_err:#}"
            );
        }

        // 3. Identity path inside store via symlinked parent (even when leaf doesn't exist yet).
        let store_alias = fx.base.join("store_alias");
        symlink(&fx.enc_dir, &store_alias)?;
        let aliased_id = store_alias.join("keys/id.key").display().to_string();
        assert!(
            build_backup_manifest_with_env(
                &cfg_path,
                &[("LIFECONTEXT_BLOBS_IDENTITIES_FILE", &aliased_id)],
            )
            .is_err(),
            "identity path aliasing inside store via symlink must be rejected"
        );

        // 3b. Symlinked final identity file pointing into store (absolute, relative, and dangling).
        let secret_inside = fx.enc_dir.join("keys/leaked.key");
        fs::write(&secret_inside, b"secret-inside-store")?;
        let abs_sym = sibling_keys_dir.join("abs-to-store.key");
        symlink(&secret_inside, &abs_sym)?;
        let rel_sym = sibling_keys_dir.join("rel-to-store.key");
        symlink("../enc/keys/leaked.key", &rel_sym)?;
        let dangling_rel_sym = sibling_keys_dir.join("dangling-to-store.key");
        symlink("../enc/keys/future.key", &dangling_rel_sym)?;
        for sym_id in [&abs_sym, &rel_sym, &dangling_rel_sym] {
            let s = sym_id.display().to_string();
            let Err(err) = build_backup_manifest_with_env(
                &cfg_path,
                &[("LIFECONTEXT_BLOBS_IDENTITIES_FILE", &s)],
            ) else {
                bail!("symlinked identity file into store must fail: {s}");
            };
            assert!(
                format!("{err:#}").contains("refusing to back up path"),
                "unexpected error for {s}: {err:#}"
            );
        }

        // 3c. Symlink loop as identity file fails closed.
        let loop_a = sibling_keys_dir.join("loop-a.key");
        let loop_b = sibling_keys_dir.join("loop-b.key");
        symlink(&loop_b, &loop_a)?;
        symlink(&loop_a, &loop_b)?;
        let loop_s = loop_a.display().to_string();
        assert!(
            build_backup_manifest_with_env(
                &cfg_path,
                &[("LIFECONTEXT_BLOBS_IDENTITIES_FILE", &loop_s)],
            )
            .is_err(),
            "symlink loop identity file must fail closed"
        );

        // 4. Similarly prefixed sibling dir (`enc-keys`), glob metacharacters (`\`, `*`, `?`,
        //    `[`, `]`), and safe outside symlink emit exact anchored escaped excludes for both
        //    link and resolved physical target.
        let safe_link = glob_keys_dir.join("safe-link.key");
        symlink(&sibling_id, &safe_link)?;
        let safe_link_s = safe_link.display().to_string();
        let glob_id_s = glob_id.display().to_string();
        let manifest = build_backup_manifest_with_env(
            &cfg_path,
            &[
                ("LIFECONTEXT_BLOBS_IDENTITIES_FILE", &safe_link_s),
                ("LIFECONTEXT_STORE_LOCAL_ENC_IDENTITIES_FILE", &glob_id_s),
            ],
        )?;

        let canonical_sibling_id = sibling_id.canonicalize()?;
        let expected_escaped_glob = format!("{}/id\\[\\*\\]\\?\\\\.key", glob_keys_dir.display());
        assert!(manifest.restic_excludes.contains(&".tmp".to_string()));
        assert!(
            manifest
                .restic_excludes
                .contains(&".maintenance.lock".to_string())
        );
        assert!(manifest.restic_excludes.contains(&safe_link_s));
        assert!(
            manifest
                .restic_excludes
                .contains(&canonical_sibling_id.display().to_string())
        );
        assert!(manifest.restic_excludes.contains(&expected_escaped_glob));
        assert!(
            !manifest.restic_excludes.contains(&glob_id_s),
            "raw unescaped glob pattern must never be emitted: {:?}",
            manifest.restic_excludes
        );

        // Verify `--restic-excludes-null` NUL-delimited serialization matches `restic_excludes`.
        let mut ex_buf = Vec::new();
        manifest.write_restic_excludes_null_delimited(&mut ex_buf)?;
        assert_eq!(ex_buf.last(), Some(&0u8));
        let parsed_excludes: Vec<String> = ex_buf
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .collect();
        assert_eq!(parsed_excludes, manifest.restic_excludes);

        // 5. Env identity path whitespace handling matches `config.rs`: surrounding whitespace is
        //    trimmed, whitespace-only values are ignored, and interior spaces are preserved.
        let spaced_id = sibling_keys_dir.join("my secret id.key");
        fs::write(&spaced_id, b"dummy-spaced-id")?;
        let padded_spaced_id = format!("  \t{}  \n", spaced_id.display());
        let ws_manifest = build_backup_manifest_with_env(
            &cfg_path,
            &[
                ("LIFECONTEXT_BLOBS_IDENTITIES_FILE", "   \t  "),
                (
                    "LIFECONTEXT_STORE_LOCAL_ENC_IDENTITIES_FILE",
                    &padded_spaced_id,
                ),
            ],
        )?;
        assert!(
            ws_manifest
                .restic_excludes
                .contains(&spaced_id.display().to_string()),
            "trimmed path with interior spaces must be emitted in restic_excludes: {:?}",
            ws_manifest.restic_excludes
        );
        let padded_inside = format!("  {}  ", secret_inside.display());
        assert!(
            build_backup_manifest_with_env(
                &cfg_path,
                &[("LIFECONTEXT_BLOBS_IDENTITIES_FILE", &padded_inside)],
            )
            .is_err(),
            "whitespace-padded identity path inside store must still fail containment check"
        );

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn keys_rewrap_with_identity_override_ignores_missing_env_identity_file() -> Result<()> {
        let fx = TestLocalEncFixture::init_new("lc-rewrap-override").await?;
        let new_server_id = age::pq::Identity::generate();
        let new_server_pub = new_server_id.to_public().to_string();
        let new_server_path = write_0600_key(fx.base.path(), "new-server.key", &new_server_id)?;

        let rewrap_toml = fx.g1_toml(&[&fx.pub1, &new_server_pub]);
        let missing_path = fx.base.join("lost-server.key").display().to_string();
        let lookup = |k: &str| match k {
            "LIFECONTEXT_BLOBS_IDENTITIES_FILE" => Some(missing_path.clone()),
            _ => None,
        };

        // Without skipping env identities, missing LIFECONTEXT_BLOBS_IDENTITIES_FILE fails.
        assert!(
            Config::from_toml_for_encrypted_cli_with_env(
                &rewrap_toml,
                &fx.store_name,
                true,
                lookup,
                |p| fs::read_to_string(p),
            )
            .is_err(),
            "loading env identities must fail when LIFECONTEXT_BLOBS_IDENTITIES_FILE is missing"
        );

        // When `--identity` is passed, `load_identities = false` skips the broken env path
        // and lost-key recovery rewrap succeeds cleanly!
        let bundle = Config::from_toml_for_encrypted_cli_with_env(
            &rewrap_toml,
            &fx.store_name,
            false,
            lookup,
            |p| fs::read_to_string(p),
        )?;
        assert!(bundle.identities.is_none());
        let outcome = run_keys_rewrap_encrypted(
            &bundle,
            None,
            Some(&fx.id1_file),
            Some(&new_server_path),
            false,
        )
        .await?;
        assert_eq!(outcome.rewrapped.len(), 1);
        assert_eq!(outcome.rewrapped[0].gen_id, 1);
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn keys_init_and_recover_existing_reject_stage2_symlink_dirfd_overlaps() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let base = TestTempDir::new("lc-init-overlap")?;
        let cas_dir = base.join("cas");
        fs::create_dir_all(cas_dir.join("sha256"))?;
        fs::set_permissions(&cas_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(cas_dir.join("sha256"), fs::Permissions::from_mode(0o700))?;

        let symlink_to_cas = base.join("alias_to_cas");
        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let id1_path = write_0600_key(base.path(), "id1.key", &id1)?;
        let enc_name = StoreName::parse_strict("local_enc")?;

        // 1. `keys init` with a symlink root aliasing existing `local` store fails closed in
        //    Stage 2 even if the symlink appears after Stage 1 TOML validation.
        let alias_root_toml = local_enc_toml(
            "local_enc",
            &symlink_to_cas,
            None,
            &[&pub1],
            Some(&cas_dir),
            Some("local"),
        );
        let boot1 = Config::from_toml_for_encrypted_keys_init_with_env(
            &alias_root_toml,
            &enc_name,
            |_| None,
            no_fs_read,
        )?;
        // 2. Also parse the nested-under-alias config before creating the symlink so Stage 1 sees
        //    distinct lexical paths while Stage 2 inspects real `(st_dev, st_ino)`.
        let nested_under_alias = symlink_to_cas.join("nested_enc");
        let nested_toml = local_enc_toml(
            "local_enc",
            &nested_under_alias,
            None,
            &[&pub1],
            Some(&cas_dir),
            Some("local"),
        );
        let boot2 = Config::from_toml_for_encrypted_keys_init_with_env(
            &nested_toml,
            &enc_name,
            |_| None,
            no_fs_read,
        )?;

        std::os::unix::fs::symlink(&cas_dir, &symlink_to_cas)?;

        assert!(
            run_keys_init_encrypted(&boot1, None, false).await.is_err(),
            "keys init must reject symlink root aliasing another local store"
        );

        let Err(err2) = run_keys_init_encrypted(&boot2, None, false).await else {
            bail!("keys init must reject subdir under symlink into another local store");
        };
        assert!(
            format!("{err2:#}").contains("resolves inside configured local store"),
            "unexpected overlap diagnostic: {err2:#}"
        );
        assert!(
            !cas_dir.join("nested_enc").exists(),
            "failed overlap check must not create directories inside sibling store"
        );

        // 3. `keys init --recover-existing` rejects existing root overlapping another local store
        //    via symlinked parent (created after Stage 1 config load).
        let real_enc = base.join("real_enc");
        let parent_alias = base.join("parent_alias");
        let init_solo_toml = local_enc_toml("local_enc", &real_enc, None, &[&pub1], None, None);
        let solo_boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &init_solo_toml,
            &enc_name,
            |_| None,
            no_fs_read,
        )?;
        let _ = run_keys_init_encrypted(&solo_boot, None, false).await?;

        let recover_overlap_toml = local_enc_toml(
            "local_enc",
            &parent_alias.join("real_enc"),
            None,
            &[&pub1],
            Some(&real_enc),
            Some("local"),
        );
        let recover_boot = Config::from_toml_for_encrypted_inspect_with_env(
            &recover_overlap_toml,
            &enc_name,
            |_| None,
            no_fs_read,
        )?;
        std::os::unix::fs::symlink(base.path(), &parent_alias)?;
        assert!(
            run_keys_init_recover_existing(&recover_boot, &id1_path)
                .await
                .is_err(),
            "keys init --recover-existing must reject overlapping local store roots"
        );

        // 4. Disjoint newly-created target succeeds with sibling `local` store configured.
        let disjoint_new = base.join("disjoint_new");
        let disjoint_toml = local_enc_toml(
            "local_enc",
            &disjoint_new,
            None,
            &[&pub1],
            Some(&cas_dir),
            Some("local"),
        );
        let disjoint_boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &disjoint_toml,
            &enc_name,
            |_| None,
            no_fs_read,
        )?;
        let init_ok = run_keys_init_encrypted(&disjoint_boot, None, false).await?;
        assert!(disjoint_new.join(LOCAL_STORE_MARKER_FILE).exists());
        let recover_ok = run_keys_init_recover_existing(&disjoint_boot, &id1_path).await?;
        assert_eq!(recover_ok.store_id, init_ok.store_id);
        assert!(!recover_ok.marker_created);
        Ok(())
    }

    #[test]
    fn validate_referenced_store_uris_rejects_unconfigured_and_malformed_stores() -> Result<()> {
        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let store_id = StoreId::now_v7();
        let commit = GenerationCommitment::try_new("a".repeat(64))?;
        let toml = local_enc_toml(
            "local_enc",
            Path::new("/tmp/lc-val-uris-enc"),
            Some((store_id, 1, 2, &[(1, commit.as_str())])),
            &[&pub1],
            Some(Path::new("/tmp/lc-val-uris-cas")),
            Some("local_enc"),
        );
        let files = Config::from_toml_files_only(&toml)?;

        let blob1 = Uuid::now_v7();
        let blob2 = Uuid::now_v7();
        validate_referenced_store_uris(&files, &[format!("store:local_enc/v1/{blob1}")])?;

        // Unconfigured / renamed store AND plaintext store referenced via store:* both fail closed.
        let Err(unconf_err) = validate_referenced_store_uris(
            &files,
            &[
                format!("store:local_enc/v1/{blob1}"),
                format!("store:old_renamed/v1/{blob2}"),
                format!("store:local/v1/{blob2}"),
            ],
        ) else {
            bail!("unconfigured or non-encrypted store references must fail closed");
        };
        let msg = format!("{unconf_err:#}");
        assert!(msg.contains("old_renamed"), "expected old_renamed in {msg}");
        assert!(msg.contains("local"), "expected local in {msg}");

        // Malformed store:* URI fails closed.
        let Err(bad_err) =
            validate_referenced_store_uris(&files, &["store:broken/not-v1".to_string()])
        else {
            bail!("malformed store:* URI must fail closed");
        };
        assert!(
            format!("{bad_err:#}").contains("malformed"),
            "expected malformed diagnostic, got: {bad_err:#}"
        );
        Ok(())
    }

    #[test]
    fn keys_inspect_snippet_includes_multigen_merge_note_and_parses_as_toml() -> Result<()> {
        let id1 = age::pq::Identity::generate();
        let rec = AgeRecipient::try_new_pq(id1.to_public().to_string())?;
        let outcome = KeysInspectOutcome {
            store_name: StoreName::parse_strict("local_enc")?,
            store_id: StoreId::now_v7(),
            gen_id: 2,
            min_next_gen: 3,
            commitment: GenerationCommitment::try_new("b".repeat(64))?,
            envelope_location: "/srv/enc/keys/gen-2.age".to_string(),
            marker_present: true,
            marker_initial_store_name: Some(StoreName::parse_strict("local_enc")?),
        };
        let snippet = outcome.render_toml_snippet(&[rec]);
        assert!(
            snippet.contains("# NOTE:") && snippet.contains("generations = [...]"),
            "inspect snippet must include multi-gen merge warning: {snippet}"
        );
        let full_toml = format!(
            "[files]\ndefault_store = \"local_enc\"\n\n[files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-inspect-snippet-test\"\n\n{snippet}"
        );
        let files = Config::from_toml_files_only(&full_toml)?;
        let enc_name = StoreName::parse_strict("local_enc")?;
        let enc = files
            .encrypted_store(&enc_name)
            .context("expected local_enc in parsed snippet config")?;
        assert_eq!(enc.active_gen, Some(2));
        assert_eq!(enc.min_next_gen, Some(3));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn restic_backup_script_smoke_and_sanity_guards() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        use std::process::Command;

        let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/integrations/restic/backup.sh")
            .canonicalize()
            .context("failed locating examples/integrations/restic/backup.sh")?;

        let base = TestTempDir::new("lc-backup-sh")?;
        let bin_dir = base.join("bin");
        let staging_dir = base.join("staging");
        let store_dir = base.join("store");
        let restic_log = base.join("restic-args.log");
        let manifest_src = base.join("manifest.nul");
        let excludes_src = base.join("excludes.nul");
        let config_file = base.join("config.toml");

        fs::create_dir_all(&bin_dir)?;
        fs::create_dir_all(&staging_dir)?;
        fs::create_dir_all(store_dir.join("blobs"))?;
        fs::create_dir_all(store_dir.join("keys"))?;
        fs::write(&config_file, b"[files]\n")?;

        let write_stub = |name: &str, body: &str| -> Result<PathBuf> {
            let p = bin_dir.join(name);
            fs::write(&p, body)?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
            Ok(p)
        };
        let stub_lc = write_stub(
            "lifecontext",
            "#!/usr/bin/env bash\n\
             if [[ \"$1\" == \"backup-manifest\" ]]; then\n\
               for a in \"$@\"; do\n\
                 if [[ \"$a\" == \"--restic-excludes-null\" ]]; then cat \"${MOCK_EXCLUDES_FILE}\"; exit 0; fi\n\
               done\n\
               cat \"${MOCK_MANIFEST_FILE}\"; exit 0;\n\
             fi\n\
             exit 1\n",
        )?;
        write_stub(
            "pg_dump",
            "#!/usr/bin/env bash\nwhile (( $# > 0 )); do if [[ \"$1\" == \"-f\" ]]; then printf 'PGDMP' > \"$2\"; exit 0; fi; shift; done\nexit 1\n",
        )?;
        write_stub(
            "restic",
            "#!/usr/bin/env bash\nif [[ \"$1\" == \"backup\" ]]; then : > \"${MOCK_RESTIC_LOG}\"; for a in \"$@\"; do printf '%s\\0' \"$a\" >> \"${MOCK_RESTIC_LOG}\"; done; fi\nexit 0\n",
        )?;

        let write_nul = |path: &Path, items: &[&str]| -> Result<()> {
            let mut bytes = Vec::new();
            for item in items {
                bytes.extend_from_slice(item.as_bytes());
                bytes.push(0);
            }
            fs::write(path, bytes)?;
            Ok(())
        };

        let base_path_env = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let run_script = || -> Result<std::process::Output> {
            let _ = fs::remove_file(&restic_log);
            Ok(Command::new("/bin/bash")
                .arg(&script_path)
                .env("PATH", &base_path_env)
                .env("RESTIC_REPOSITORY", "local:/tmp/unused-repo")
                .env("BACKUP_STAGING_DIR", &staging_dir)
                .env("ALLOW_UNLOCKED_BACKUP", "1")
                .env("LIFECONTEXT_BIN", &stub_lc)
                .env("MOCK_MANIFEST_FILE", &manifest_src)
                .env("MOCK_EXCLUDES_FILE", &excludes_src)
                .env("MOCK_RESTIC_LOG", &restic_log)
                .env_remove("CONFIG_FILE")
                .env_remove("MCP_CONFIG_FILE")
                .output()?)
        };

        // 1. Happy path: script forwards manifest paths + restic excludes from backup-manifest.
        let cfg_s = config_file.display().to_string();
        let blobs_s = store_dir.join("blobs").display().to_string();
        let keys_s = store_dir.join("keys").display().to_string();
        write_nul(&manifest_src, &[&cfg_s, &blobs_s, &keys_s])?;
        write_nul(
            &excludes_src,
            &[".tmp", ".maintenance.lock", r"/etc/keys/id\[\*\].key"],
        )?;
        let out_ok = run_script()?;
        assert!(
            out_ok.status.success(),
            "backup.sh smoke test failed; stderr={}",
            String::from_utf8_lossy(&out_ok.stderr)
        );
        let args: Vec<String> = fs::read(&restic_log)?
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .collect();
        assert!(args.contains(&cfg_s));
        assert!(args.contains(&blobs_s));
        assert!(args.contains(&keys_s));
        let excludes: Vec<String> = args
            .windows(2)
            .filter(|w| w[0] == "--exclude")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(
            excludes,
            vec![".tmp", ".maintenance.lock", r"/etc/keys/id\[\*\].key"]
        );

        // 2. Bash 3.2 sanity guards reject relative paths, `.`/`..` components, `/` and `//` paths.
        let dot_path = store_dir.join("blobs/../keys").display().to_string();
        let double_slash_path = format!("{}//blobs", store_dir.display());
        for bad_entry in [
            "relative/store/blobs",
            dot_path.as_str(),
            "/",
            "//",
            "///",
            double_slash_path.as_str(),
        ] {
            write_nul(&manifest_src, &[bad_entry])?;
            let out_bad = run_script()?;
            assert!(
                !out_bad.status.success(),
                "bad manifest path must be rejected: {bad_entry}"
            );
            assert!(
                !restic_log.exists(),
                "restic must not run on bad manifest path: {bad_entry}"
            );
        }

        Ok(())
    }

    #[tokio::test]
    async fn auto_fallback_on_501_supports_b2_lifecycle_with_head_guards() -> Result<()> {
        let mock = lifecontext_blobs::mock_s3::MockS3Server::start("b2-cli-test").await?;
        mock.set_reject_conditional_put(true);
        let store_name = StoreName::try_new("myb2")?;

        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let id1_str = id1.to_string().expose_secret().to_string();
        let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

        let id2 = age::pq::Identity::generate();
        let pub2 = id2.to_public().to_string();
        let id2_str = id2.to_string().expose_secret().to_string();
        let both_ids = ParsedIdentities::parse(&format!("{id1_str}\n{id2_str}"), false)?;

        // 1. Zero-config: keys init automatically falls back on 501 and refuses duplicate overwrite.
        let boot_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-005"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub1}"]
"#,
            ep = mock.endpoint(),
            bkt = mock.bucket(),
        );
        let boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &boot_toml,
            &store_name,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;
        assert_eq!(init.gen_id, 1);

        let dup_err = run_keys_init_encrypted(&boot, Some(&parsed_id1), false)
            .await
            .err()
            .context("second keys init must refuse to overwrite existing gen-1.age")?;
        assert!(format!("{dup_err:#}").contains("already exists"));

        // 2. keys rewrap automatically falls back on 501 and rotates recipients cleanly.
        let strict_toml = format!(
            r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-005"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commit}" }}]
recipients = ["{pub2}"]
"#,
            ep = mock.endpoint(),
            bkt = mock.bucket(),
            sid = init.store_id,
            commit = init.commitment,
        );
        let bundle = Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &store_name,
            true,
            |v| match v {
                "LIFECONTEXT_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
                "LIFECONTEXT_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
                "LIFECONTEXT_STORE_MYB2_IDENTITIES" => Some(format!("{id1_str}\n{id2_str}")),
                _ => None,
            },
            |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
        )?;
        let rewrap =
            run_keys_rewrap_encrypted_with_parsed_identities(&bundle, None, both_ids, None, false)
                .await?;
        assert_eq!(rewrap.rewrapped.len(), 1);
        assert_ne!(rewrap.rewrapped[0].old_etag, rewrap.rewrapped[0].new_etag);

        // 3. rotate-gen --init-only automatically falls back on 501 and refuses duplicates.
        let parsed_id2 = ParsedIdentities::parse(&id2_str, false)?;
        let rot = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id2)).await?;
        assert_eq!(rot.gen_id, 2);
        assert_eq!(rot.min_next_gen, 3);

        let EncryptedStoreCliTarget::S3 { store, credentials } = &bundle.target else {
            anyhow::bail!("expected S3 store target");
        };
        let client = S3Client::new(store, credentials)?;
        let backend = S3KeyEnvelopeBackend::new(client, (**store).clone());
        assert!(
            backend
                .create_envelope_exclusive(rot.gen_id, b"overwrite")
                .await
                .is_err()
        );
        assert!(
            backend
                .replace_envelope_cas(
                    1,
                    &lifecontext_blobs::EnvelopeVersion::S3Etag(Some(
                        "\"stale-etag-mismatch\"".to_string()
                    )),
                    b"stale",
                )
                .await
                .is_err()
        );

        Ok(())
    }
}
