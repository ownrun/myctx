use std::collections::BTreeSet;
use std::io::{ErrorKind, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result, bail};
use chrono::{DateTime, Utc};
use lifecontext_config::{FilesConfig, LOCAL_STORE_MARKER_FILE, LocalEncryptedConfig};
use lifecontext_types::blob::{
    BlobDeleteBatchResult, BlobError, BlobListEntry, BlobListPage, BlobMeta, BlobPutResult,
    BlobRef, BoxFuture, LCB2_FOOTER_BYTES,
};
use lifecontext_types::validated::{BlobId, GenerationCommitment, StoreId, StoreName};
use rustix::fs::FileType;
use rustix::io::Errno;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncSeekExt as _};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::blob_store::{BlobRangeStream, BlobStore, BlobStoreAdmin, encode_hex_lower};
use crate::crypto::{
    AuthenticatedLcb2Footer, GenKekEnvelope, MAX_GEN_ENVELOPE_BYTES, ParsedIdentities,
    StoreKeyRuntime, decrypt_gen_kek_envelope_bootstrap, plan_lcb2_range,
};
use crate::encrypted_store::{
    EnvelopeVersion, KeyEnvelopeBackend, ListedGenerations, VersionedEnvelope,
    classify_gen_envelope_filename, extract_encrypted_blob_id, parse_gen_envelope_filename,
    resolve_write_gen_kek,
};
use crate::lcb2_codec::{
    VerifiedBlobReport, build_lcb2_decrypt_stream, decrypt_small_lcb2_to_range_stream,
    encrypt_lcb2_stream_to_writer, open_and_validate_lcb2_footer,
    open_runtime_from_envelope_backend, verify_lcb2_blob_with_footer,
};
use crate::safe_fs::{
    DEFAULT_LOCK_TIMEOUT, DirIdentity, MAINTENANCE_LOCK_FILE, PublishMethod, SafeDir,
    SafeEntryGuard, StoreLockGuard, StoreLockHandle, StoreLockMode, WeakStoreLock,
    acquire_store_lock, check_local_cas_no_encrypted_artifacts,
    check_local_encrypted_no_cas_artifacts, checked_stat_effective_timestamp,
    create_root_dir_0700_and_sync_parent, invalid_timestamp_sentinel,
    open_or_create_root_dir_and_sync_parent, sync_fd, try_acquire_shared_store_lock_sync,
    validate_opened_local_store_dirfd_overlaps,
};

/// Current schema version of `<blob_dir>/.lifecontext-store`.
pub const LOCAL_MARKER_VERSION: u32 = 1;

/// Current format identifier of `<blob_dir>/.lifecontext-store`.
pub const LOCAL_MARKER_FORMAT: &str = "local-lcb2-v1";

/// Maximum accepted byte size of `.lifecontext-store` JSON marker (`16 KiB`).
const MAX_MARKER_BYTES: usize = 16 * 1024;

/// Immutable operational identity marker written as the final commit step of
/// `lifecontext keys --store <name> init` (RFC 0008 Section 3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStoreMarker {
    pub marker_version: u32,
    pub format: String,
    pub store_id: StoreId,
    pub initial_store_name: StoreName,
    pub created_at: DateTime<Utc>,
}

/// Summary returned by [`LocalEncryptedAdminStore::sweep_tmp_orphans`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TmpSweepStats {
    pub scanned: u64,
    pub skipped_grace: u64,
    pub eligible: u64,
    pub would_delete: u64,
    pub would_free_bytes: u64,
    pub deleted: u64,
    pub freed_bytes: u64,
    pub failed: u64,
}

/// Result of [`recover_existing_local_encrypted_store`] (`keys init --recover-existing`).
#[derive(Debug, Clone)]
pub struct LocalRecoverResult {
    pub marker: LocalStoreMarker,
    pub envelope: GenKekEnvelope,
    pub commitment: GenerationCommitment,
    /// `true` when `.lifecontext-store` was missing (interrupted init) and newly committed;
    /// `false` when `.lifecontext-store` already existed and matched `envelope.store_id`.
    pub marker_created: bool,
}

/// Result of [`inspect_local_encrypted_store`] (`keys inspect`).
#[derive(Debug, Clone)]
pub struct LocalInspectResult {
    pub marker: Option<LocalStoreMarker>,
    pub envelope: GenKekEnvelope,
    pub commitment: GenerationCommitment,
}

/// Individual probe outcome returned by [`run_local_filesystem_qualification`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalQualifyCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

impl LocalQualifyCheck {
    fn from_result(name: &str, res: Result<String>) -> Self {
        match res {
            Ok(detail) => Self {
                name: name.to_string(),
                passed: true,
                detail,
            },
            Err(err) => Self {
                name: name.to_string(),
                passed: false,
                detail: format!("{err:#}"),
            },
        }
    }
}

/// Aggregate report returned by [`run_local_filesystem_qualification`] (`lifecontext local-qualify`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalQualifyReport {
    pub root: PathBuf,
    pub is_encrypted: bool,
    pub passed: bool,
    pub checks: Vec<LocalQualifyCheck>,
}

/// Read and parse `<root>/.lifecontext-store` without mutating disk (`Ok(None)` if absent).
pub fn read_marker_from_dir(root: &SafeDir) -> Result<Option<LocalStoreMarker>> {
    let Some(raw) = root
        .read_owner_only_regular_file_bounded(LOCAL_STORE_MARKER_FILE, MAX_MARKER_BYTES)
        .with_context(|| {
            format!(
                "failed reading marker file {}",
                root.path().join(LOCAL_STORE_MARKER_FILE).display()
            )
        })?
    else {
        return Ok(None);
    };
    let marker: LocalStoreMarker = serde_json::from_slice(&raw).with_context(|| {
        format!(
            "failed parsing JSON in {}",
            root.path().join(LOCAL_STORE_MARKER_FILE).display()
        )
    })?;
    if marker.marker_version != LOCAL_MARKER_VERSION {
        bail!(
            "unsupported marker_version {} in {} (expected {LOCAL_MARKER_VERSION})",
            marker.marker_version,
            root.path().join(LOCAL_STORE_MARKER_FILE).display()
        );
    }
    if marker.format != LOCAL_MARKER_FORMAT {
        bail!(
            "unsupported format {:?} in {} (expected {:?})",
            marker.format,
            root.path().join(LOCAL_STORE_MARKER_FILE).display(),
            LOCAL_MARKER_FORMAT
        );
    }
    Ok(Some(marker))
}

/// Read and validate `<root>/.lifecontext-store` against expected `store_id` and `store_name`.
///
/// When `strict_store_name` is `true` (destructive `gc-blobs` via [`LocalEncryptedAdminStore`]),
/// a mismatch between `marker.initial_store_name` and `expected_store_name` fails closed.
/// When `false` (`serve`, `verify-blobs`, `doctor`), emits a prominent warning while still
/// requiring exact `store_id` match.
pub fn read_and_validate_marker(
    root: &SafeDir,
    expected_store_id: StoreId,
    expected_store_name: &StoreName,
    strict_store_name: bool,
) -> Result<LocalStoreMarker> {
    let Some(marker) = read_marker_from_dir(root)? else {
        bail!(
            "encrypted local store {:?} at {} is missing {} (uninitialized root or missing mount; \
             run `lifecontext keys --store {} init` first)",
            expected_store_name,
            root.path().display(),
            LOCAL_STORE_MARKER_FILE,
            expected_store_name
        );
    };
    if marker.store_id != expected_store_id {
        bail!(
            "encrypted local store {:?} at {} marker store_id {} does not match configured store_id {}",
            expected_store_name,
            root.path().display(),
            marker.store_id,
            expected_store_id
        );
    }
    if &marker.initial_store_name != expected_store_name {
        if strict_store_name {
            bail!(
                "refusing destructive operation on store {:?} at {}: marker initial_store_name \
                 {:?} does not match configured store name {:?} (store rename + name reuse guard)",
                expected_store_name,
                root.path().display(),
                marker.initial_store_name,
                expected_store_name
            );
        }
        tracing::warn!(
            store = %expected_store_name,
            initial_store_name = %marker.initial_store_name,
            store_id = %marker.store_id,
            root = %root.path().display(),
            "encrypted local store marker initial_store_name differs from configured store name \
             (store_id matches; destructive gc-blobs will fail closed until names align)"
        );
    }
    Ok(marker)
}

/// Stage and atomically publish `<root>/.lifecontext-store` (`0600`) without replacing an existing
/// marker (fails closed on `EEXIST`). Stages strictly inside `<root>/` (same mount).
fn write_marker_exclusive(root: &SafeDir, marker: &LocalStoreMarker) -> Result<()> {
    let tmp_name = format!("{LOCAL_STORE_MARKER_FILE}.tmp-{}", Uuid::now_v7());
    let mut payload = serde_json::to_vec_pretty(marker)
        .context("failed serializing .lifecontext-store marker JSON")?;
    payload.push(b'\n');
    let _ = root.write_and_publish_no_replace_0600(&tmp_name, LOCAL_STORE_MARKER_FILE, &payload)?;
    Ok(())
}

/// [`KeyEnvelopeBackend`] implementation backed by `<blob_dir>/keys/` via [`SafeDir`].
///
/// Stages all temporary envelope files strictly inside `keys/` so separate `keys/` mounts never
/// fail with `EXDEV`.
#[derive(Clone, Debug)]
pub struct LocalKeyEnvelopeBackend {
    keys_dir: SafeDir,
    lock_ref: Option<WeakStoreLock>,
}

impl LocalKeyEnvelopeBackend {
    pub fn new(keys_dir: SafeDir) -> Self {
        Self {
            keys_dir,
            lock_ref: None,
        }
    }

    /// Construct a `LocalKeyEnvelopeBackend` bound to an active exclusive [`StoreLockGuard`].
    ///
    /// Does not keep the lock alive while idle (holds a weak reference), and upgrades to a strong
    /// [`StoreLockHandle`] inside every blocking mutation closure so async cancellation cannot
    /// release the flock before an in-flight filesystem mutation completes.
    pub fn with_lock(keys_dir: SafeDir, lock: &StoreLockGuard) -> Self {
        Self {
            keys_dir,
            lock_ref: Some(lock.downgrade()),
        }
    }

    pub fn keys_dir(&self) -> &SafeDir {
        &self.keys_dir
    }

    fn upgrade_lock_if_bound(&self) -> Result<Option<StoreLockHandle>> {
        let Some(ref weak) = self.lock_ref else {
            return Ok(None);
        };
        if weak.mode() != StoreLockMode::Exclusive {
            bail!(
                "key envelope mutation on store {:?} requires an exclusive maintenance lock",
                weak.store_name()
            );
        }
        let handle = weak.upgrade().ok_or_else(|| {
            anyhow::anyhow!(
                "exclusive maintenance lock for store {:?} was released before key envelope mutation",
                weak.store_name()
            )
        })?;
        Ok(Some(handle))
    }

    fn read_envelope_sync(&self, gen_id: u32) -> Result<VersionedEnvelope> {
        let filename = format!("gen-{gen_id}.age");
        let Some(bytes) = self
            .keys_dir
            .read_owner_only_regular_file_bounded(&filename, MAX_GEN_ENVELOPE_BYTES)
            .with_context(|| {
                format!(
                    "failed reading generation {gen_id} KEK envelope {}",
                    self.keys_dir.path().join(&filename).display()
                )
            })?
        else {
            bail!(
                "generation {gen_id} KEK envelope {} not found",
                self.keys_dir.path().join(&filename).display()
            );
        };
        let sha_hex = encode_hex_lower(&Sha256::digest(&bytes));
        Ok(VersionedEnvelope {
            gen_id,
            bytes,
            version: EnvelopeVersion::LocalSha256(sha_hex),
        })
    }
}

impl KeyEnvelopeBackend for LocalKeyEnvelopeBackend {
    fn list_generations(&self) -> BoxFuture<'_, Result<ListedGenerations>> {
        let keys_dir = self.keys_dir.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || -> Result<ListedGenerations> {
                let names = keys_dir.read_dir_names().with_context(|| {
                    format!("failed enumerating keys dir {}", keys_dir.path().display())
                })?;
                let mut canonical = Vec::new();
                let mut non_canonical = Vec::new();
                for name in names {
                    if let Some(gen_id) = parse_gen_envelope_filename(&name) {
                        let Some(st) = keys_dir.lstat_child(&name)? else {
                            continue;
                        };
                        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                            non_canonical.push(format!("{name} (non-regular)"));
                            continue;
                        }
                        canonical.push(gen_id);
                    } else {
                        classify_gen_envelope_filename(&name, &mut canonical, &mut non_canonical);
                    }
                }
                canonical.sort_unstable();
                canonical.dedup();
                non_canonical.sort();
                non_canonical.dedup();
                Ok(ListedGenerations {
                    canonical,
                    non_canonical,
                })
            })
            .await
            .map_err(|e| anyhow::anyhow!("list_generations task failed: {e}"))?
        })
    }

    fn read_envelope(&self, gen_id: u32) -> BoxFuture<'_, Result<VersionedEnvelope>> {
        let this = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || this.read_envelope_sync(gen_id))
                .await
                .map_err(|e| anyhow::anyhow!("read_envelope task failed: {e}"))?
        })
    }

    fn create_envelope_exclusive(
        &self,
        gen_id: u32,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<EnvelopeVersion>> {
        let this = self.clone();
        let payload = bytes.to_vec();
        Box::pin(async move {
            if payload.is_empty() || payload.len() > MAX_GEN_ENVELOPE_BYTES {
                bail!(
                    "generation {gen_id} envelope size {} out of valid range 1..={MAX_GEN_ENVELOPE_BYTES}",
                    payload.len()
                );
            }
            let lock_handle = this.upgrade_lock_if_bound()?;
            let keys_dir = this.keys_dir.clone();
            tokio::task::spawn_blocking(move || -> Result<EnvelopeVersion> {
                let _lock = lock_handle;
                let final_name = format!("gen-{gen_id}.age");
                let tmp_name = format!(".gen-{gen_id}.age.init-{}", Uuid::now_v7());
                let _ = keys_dir
                    .write_and_publish_no_replace_0600(&tmp_name, &final_name, &payload)
                    .with_context(|| {
                        format!(
                            "failed publishing generation {gen_id} envelope {}",
                            keys_dir.path().join(&final_name).display()
                        )
                    })?;
                let sha_hex = encode_hex_lower(&Sha256::digest(&payload));
                Ok(EnvelopeVersion::LocalSha256(sha_hex))
            })
            .await
            .map_err(|e| anyhow::anyhow!("create_envelope_exclusive task failed: {e}"))?
        })
    }

    fn replace_envelope_cas(
        &self,
        gen_id: u32,
        expected: &EnvelopeVersion,
        bytes: &[u8],
    ) -> BoxFuture<'_, Result<EnvelopeVersion>> {
        let this = self.clone();
        let expected = expected.clone();
        let payload = bytes.to_vec();
        Box::pin(async move {
            let EnvelopeVersion::LocalSha256(expected_sha) = expected else {
                bail!(
                    "LocalKeyEnvelopeBackend::replace_envelope_cas requires EnvelopeVersion::LocalSha256"
                );
            };
            if payload.is_empty() || payload.len() > MAX_GEN_ENVELOPE_BYTES {
                bail!(
                    "generation {gen_id} envelope size {} out of valid range 1..={MAX_GEN_ENVELOPE_BYTES}",
                    payload.len()
                );
            }
            let lock_handle = this.upgrade_lock_if_bound()?;
            tokio::task::spawn_blocking(move || -> Result<EnvelopeVersion> {
                let _lock = lock_handle;
                let current = this.read_envelope_sync(gen_id)?;
                if !bool::from(
                    current
                        .version
                        .as_str()
                        .as_bytes()
                        .ct_eq(expected_sha.as_bytes()),
                ) {
                    bail!(
                        "CAS mismatch replacing generation {gen_id} envelope {}: expected SHA-256 \
                         {}, observed {}",
                        this.keys_dir
                            .path()
                            .join(format!("gen-{gen_id}.age"))
                            .display(),
                        expected_sha,
                        current.version.as_str()
                    );
                }

                let final_name = format!("gen-{gen_id}.age");
                let tmp_name = format!(".gen-{gen_id}.age.rewrap-{}", Uuid::now_v7());
                this.keys_dir
                    .write_and_replace_atomic_0600(&tmp_name, &final_name, &payload)
                    .with_context(|| {
                        format!(
                            "failed replacing generation {gen_id} envelope {}",
                            this.keys_dir.path().join(&final_name).display()
                        )
                    })?;

                let new_sha = encode_hex_lower(&Sha256::digest(&payload));
                Ok(EnvelopeVersion::LocalSha256(new_sha))
            })
            .await
            .map_err(|e| anyhow::anyhow!("replace_envelope_cas task failed: {e}"))?
        })
    }

    fn envelope_location(&self, gen_id: u32) -> String {
        self.keys_dir
            .path()
            .join(format!("gen-{gen_id}.age"))
            .display()
            .to_string()
    }
}

/// Application-encrypted (`age 0.13` PQ + `LCB2`) local filesystem blob store (RFC 0008 Section 5).
#[derive(Clone)]
pub struct LocalEncryptedBlobStore {
    store_name: StoreName,
    store_config: LocalEncryptedConfig,
    root_dir: SafeDir,
    blobs_dir: SafeDir,
    tmp_dir: SafeDir,
    keys_dir: SafeDir,
    marker: LocalStoreMarker,
    runtime: Arc<StoreKeyRuntime>,
    upload_cutoff_bytes: u64,
    loaded_identity_count: usize,
}

#[cfg(test)]
#[derive(Default)]
struct PutPublishTestHooks {
    after_lock_before_publish: Option<Box<dyn FnOnce() + Send>>,
    after_publish_before_unlock: Option<Box<dyn FnOnce() + Send>>,
}

impl std::fmt::Debug for LocalEncryptedBlobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalEncryptedBlobStore")
            .field("store_name", &self.store_name)
            .field("root", &self.root_dir.path())
            .field("store_id", &self.marker.store_id)
            .field("runtime", &self.runtime)
            .field("loaded_identity_count", &self.loaded_identity_count)
            .finish()
    }
}

/// Open and verify a `LocalEncrypted` root directory (`lstat` downgrade check + `0700` `SafeDir` +
/// `.lifecontext-store` marker validation).
fn open_verified_local_root(
    root: &Path,
    store_name: &StoreName,
    expected_store_id: StoreId,
    strict_store_name: bool,
    open_context: &str,
) -> Result<(SafeDir, LocalStoreMarker)> {
    check_local_encrypted_no_cas_artifacts(root)?;
    let root_dir = SafeDir::open_root(root, true).with_context(|| open_context.to_string())?;
    let marker =
        read_and_validate_marker(&root_dir, expected_store_id, store_name, strict_store_name)?;
    Ok((root_dir, marker))
}

impl LocalEncryptedBlobStore {
    /// Open an already-initialized encrypted local store (NEVER auto-initializes or sweeps `.tmp/`).
    ///
    /// - Fails closed before any mutation if `sha256` exists, if `<blob_dir>` is missing/symlink/
    ///   permissive, or if `.lifecontext-store` is missing or has a mismatched `store_id`.
    /// - Eagerly decrypts and constant-time commitment-verifies every generation in
    ///   `store_config.encryption.generations`, then immediately drops & zeroizes private identities.
    pub async fn open(
        store_name: StoreName,
        store_config: LocalEncryptedConfig,
        files_config: &FilesConfig,
        identities_raw: &SecretString,
    ) -> Result<Self> {
        let expected_store_id = store_config.encryption.require_store_id()?;
        let (root_dir, marker) = open_verified_local_root(
            &store_config.blob_dir,
            &store_name,
            expected_store_id,
            false,
            &format!(
                "encrypted local store {:?} root {} is missing, symlinked, or not mode 0700 \
                 (serve never auto-initializes encrypted stores; run `lifecontext keys --store {} init`)",
                store_name,
                store_config.blob_dir.display(),
                store_name
            ),
        )?;
        let keys_dir = root_dir.open_child_dir("keys", true).with_context(|| {
            format!("encrypted local store {store_name:?} missing 0700 keys/ directory")
        })?;
        let blobs_dir = root_dir.open_child_dir("blobs", true).with_context(|| {
            format!("encrypted local store {store_name:?} missing 0700 blobs/ directory")
        })?;
        let tmp_dir = root_dir.open_child_dir(".tmp", true).with_context(|| {
            format!("encrypted local store {store_name:?} missing 0700 .tmp/ directory")
        })?;
        // Verify permanent `.maintenance.lock` exists as regular 0600/0400 file without mutating.
        let _lock_check = root_dir
            .open_existing_lock_file(MAINTENANCE_LOCK_FILE, false)
            .with_context(|| {
                format!(
                    "encrypted local store {store_name:?} missing or invalid {MAINTENANCE_LOCK_FILE} (recreate 0600 {MAINTENANCE_LOCK_FILE} while stopped)"
                )
            })?;

        let env_backend = LocalKeyEnvelopeBackend::new(keys_dir.clone());
        let (runtime, loaded_identity_count) = open_runtime_from_envelope_backend(
            &store_name,
            &store_config.encryption,
            &env_backend,
            identities_raw,
        )
        .await?;

        let upload_cutoff_bytes = files_config.upload_cutoff_bytes;

        Ok(Self {
            store_name,
            store_config,
            root_dir,
            blobs_dir,
            tmp_dir,
            keys_dir,
            marker,
            runtime,
            upload_cutoff_bytes,
            loaded_identity_count,
        })
    }

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn store_config(&self) -> &LocalEncryptedConfig {
        &self.store_config
    }

    pub fn root(&self) -> &Path {
        self.root_dir.path()
    }

    pub fn root_identity(&self) -> DirIdentity {
        self.root_dir.identity()
    }

    pub fn marker(&self) -> &LocalStoreMarker {
        &self.marker
    }

    pub fn key_runtime(&self) -> &Arc<StoreKeyRuntime> {
        &self.runtime
    }

    pub fn loaded_identity_count(&self) -> usize {
        self.loaded_identity_count
    }

    pub fn key_envelope_backend(&self) -> LocalKeyEnvelopeBackend {
        LocalKeyEnvelopeBackend::new(self.keys_dir.clone())
    }

    /// Acquire a shared write lock on `<blob_dir>/.maintenance.lock` (held across staging through
    /// PostgreSQL commit).
    pub async fn acquire_write_lock(&self) -> Result<StoreLockGuard, BlobError> {
        self.acquire_write_lock_with_timeout(DEFAULT_LOCK_TIMEOUT)
            .await
    }

    /// Acquire a shared write lock with an explicit bounded timeout.
    pub async fn acquire_write_lock_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<StoreLockGuard, BlobError> {
        acquire_store_lock(
            &self.root_dir,
            &self.store_name,
            StoreLockMode::Shared,
            timeout,
            false,
        )
        .await
    }

    /// Acquire an exclusive maintenance lock on `<blob_dir>/.maintenance.lock`.
    pub async fn acquire_exclusive_lock(&self) -> Result<StoreLockGuard, BlobError> {
        self.acquire_exclusive_lock_with_timeout(DEFAULT_LOCK_TIMEOUT)
            .await
    }

    /// Acquire an exclusive maintenance lock with an explicit bounded timeout.
    pub async fn acquire_exclusive_lock_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<StoreLockGuard, BlobError> {
        acquire_store_lock(
            &self.root_dir,
            &self.store_name,
            StoreLockMode::Exclusive,
            timeout,
            false,
        )
        .await
    }

    /// Mount-aware readiness check for `/readyz` (RFC 0008 Section 6.3): re-stats `<blob_dir>` to assert
    /// `(st_dev, st_ino)` matches the pinned boot descriptor and confirms `.lifecontext-store` is
    /// still readable with matching `store_id`.
    pub fn verify_health(&self) -> Result<()> {
        self.root_dir.verify_mount_identity()?;
        let _ = read_and_validate_marker(
            &self.root_dir,
            self.marker.store_id,
            &self.store_name,
            false,
        )?;
        Ok(())
    }

    /// Construct an identity-free [`LocalEncryptedAdminStore`] handle for this store.
    pub fn admin_store(&self) -> Result<LocalEncryptedAdminStore> {
        LocalEncryptedAdminStore::open(self.store_name.clone(), self.store_config.clone())
    }

    fn extract_blob_id(&self, blob_ref: &BlobRef) -> Result<BlobId, BlobError> {
        extract_encrypted_blob_id(&self.store_name, blob_ref)
    }

    /// Encrypt and publish a stream explicitly under `target_gen_id`, allocating a fresh UUIDv7
    /// `BlobId` and fresh 32-byte OS CSPRNG `per_blob_dek` (RFC 0008 Section 5.3).
    pub async fn put_with_gen(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
        target_gen_id: u32,
    ) -> Result<BlobPutResult, BlobError> {
        let (gen_id, gen_kek) = resolve_write_gen_kek(
            &self.store_name,
            self.store_config.encryption.recipient_policy,
            &self.runtime,
            Some(target_gen_id),
        )?;
        self.put_with_resolved_gen(reader, max_bytes, gen_id, gen_kek)
            .await
    }

    async fn put_with_resolved_gen(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
        gen_id: u32,
        gen_kek: Zeroizing<[u8; 32]>,
    ) -> Result<BlobPutResult, BlobError> {
        self.put_with_resolved_gen_inner(
            reader,
            max_bytes,
            gen_id,
            gen_kek,
            #[cfg(test)]
            PutPublishTestHooks::default(),
        )
        .await
    }

    async fn put_with_resolved_gen_inner(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
        gen_id: u32,
        gen_kek: Zeroizing<[u8; 32]>,
        #[cfg(test)] hooks: PutPublishTestHooks,
    ) -> Result<BlobPutResult, BlobError> {
        let store_id = self.runtime.store_id();
        let blob_id = BlobId::now_v7();
        let blob_name = blob_id.to_string();
        let part_name = format!("{blob_name}.part");

        let tmp_dir = self.tmp_dir.clone();
        let part_name_open = part_name.clone();
        let (std_part_file, mut tmp_guard) = tokio::task::spawn_blocking(move || {
            tmp_dir.create_exclusive_temp_file_0600(part_name_open)
        })
        .await
        .map_err(|e| BlobError::Internal(anyhow::anyhow!("create staging file task failed: {e}")))?
        .map_err(BlobError::Io)?;

        let mut async_file = tokio::fs::File::from_std(std_part_file);

        let summary = match encrypt_lcb2_stream_to_writer(
            reader,
            &mut async_file,
            store_id,
            gen_id,
            gen_kek,
            blob_id,
            max_bytes,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => {
                drop(async_file);
                return Err(err);
            }
        };

        // Sync staged ciphertext file durably via `sync_fd` (`fcntl_fullfsync` on macOS) and close.
        let std_part_file = async_file.into_std().await;
        tokio::task::spawn_blocking(move || {
            sync_fd(&std_part_file)?;
            drop(std_part_file);
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|e| BlobError::Internal(anyhow::anyhow!("sync staging file task failed: {e}")))?
        .map_err(BlobError::Io)?;

        // Ensure shard directories + concurrent shard durability barrier + atomic no-replace publish.
        // Keep `tmp_guard` owned on the outer async future (disarming ONLY after publish succeeds)
        // so cancellation before publish unlinks the `.part` file via `Drop`, AND acquire a
        // non-blocking shared flock on `.maintenance.lock` inside the blocking closure (failing
        // closed if an exclusive maintenance lock is held and keeping that fd held until publish +
        // sync + unlink finishes even if the outer future drops mid-publish).
        let (hh, jj) = blob_id.shard_components();
        let root_dir = self.root_dir.clone();
        let store_name = self.store_name.clone();
        let blobs_dir = self.blobs_dir.clone();
        let tmp_dir = self.tmp_dir.clone();
        let part_name_pub = part_name.clone();
        let blob_name_pub = blob_name.clone();

        tokio::task::spawn_blocking(move || -> Result<(), BlobError> {
            let _publish_lock = try_acquire_shared_store_lock_sync(&root_dir, &store_name)?;
            #[cfg(test)]
            if let Some(hook) = hooks.after_lock_before_publish {
                hook();
            }

            let hh_dir = blobs_dir
                .ensure_child_dir_0700(&hh)
                .map_err(BlobError::Internal)?;
            let jj_dir = hh_dir
                .ensure_child_dir_0700(&jj)
                .map_err(BlobError::Internal)?;

            let method = match SafeDir::publish_no_replace_and_sync(
                &tmp_dir,
                &part_name_pub,
                &jj_dir,
                &blob_name_pub,
                None,
            ) {
                Ok(m) => m,
                Err(err)
                    if err
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == ErrorKind::AlreadyExists) =>
                {
                    return Err(BlobError::Internal(anyhow::anyhow!(
                        "UUIDv7 collision publishing immutable encrypted blob {blob_name_pub}; refusing overwrite/dedup"
                    )));
                }
                Err(err) => return Err(BlobError::Internal(err)),
            };
            if method == PublishMethod::RenameNoReplace {
                tmp_dir.sync().map_err(BlobError::Io)?;
            }
            #[cfg(test)]
            if let Some(hook) = hooks.after_publish_before_unlock {
                hook();
            }
            Ok(())
        })
        .await
        .map_err(|e| BlobError::Internal(anyhow::anyhow!("publish blob task failed: {e}")))??;

        tmp_guard.disarm();

        Ok(BlobPutResult {
            blob_ref: BlobRef::StoreV1 {
                store: self.store_name.clone(),
                blob_id,
            },
            sha256_hex: summary.plaintext_sha256_hex,
            size_bytes: summary.plaintext_len,
            stored_size_bytes: Some(summary.ciphertext_len),
        })
    }

    /// Open a single pinned file descriptor for `blobs/<hh>/<jj>/<uuidv7>`, read and authenticate
    /// its 160-byte EOF footer, and return the STILL-OPEN file descriptor alongside the footer.
    async fn open_pinned_blob_and_footer(
        &self,
        blob_id: BlobId,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> Result<(std::fs::File, AuthenticatedLcb2Footer, u64, SystemTime), BlobError> {
        let blobs_dir = self.blobs_dir.clone();
        let runtime = self.runtime.clone();
        let store_name = self.store_name.clone();
        let expected_sha256 = expected_sha256.map(str::to_string);

        tokio::task::spawn_blocking(move || {
            let (hh, jj) = blob_id.shard_components();
            let Some(hh_dir) = blobs_dir
                .open_child_dir_optional(&hh, true)
                .map_err(BlobError::Internal)?
            else {
                return Err(BlobError::NotFound("Blob not found.".to_string()));
            };
            let Some(jj_dir) = hh_dir
                .open_child_dir_optional(&jj, true)
                .map_err(BlobError::Internal)?
            else {
                return Err(BlobError::NotFound("Blob not found.".to_string()));
            };

            let blob_name = blob_id.to_string();
            let (mut file, st) = match jj_dir.open_regular_file_readonly(&blob_name) {
                Ok(Some(v)) => v,
                Ok(None) => return Err(BlobError::NotFound("Blob not found.".to_string())),
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    return Err(BlobError::Forbidden(
                        "Invalid blob storage entry.".to_string(),
                    ));
                }
                Err(e) => return Err(BlobError::Io(e)),
            };

            let total_ct_len = u64::try_from(st.st_size).map_err(|_| {
                BlobError::Internal(anyhow::anyhow!(
                    "negative file size {} for blob {blob_id}",
                    st.st_size
                ))
            })?;
            if total_ct_len < LCB2_FOOTER_BYTES {
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "local encrypted blob {blob_id} truncated ({total_ct_len} < {LCB2_FOOTER_BYTES} bytes)"
                )));
            }

            file.seek(SeekFrom::Start(total_ct_len - LCB2_FOOTER_BYTES))
                .map_err(BlobError::Io)?;
            let mut footer_bytes = [0u8; LCB2_FOOTER_BYTES as usize];
            file.read_exact(&mut footer_bytes).map_err(BlobError::Io)?;

            let footer = open_and_validate_lcb2_footer(
                &footer_bytes,
                &runtime,
                &store_name,
                blob_id,
                total_ct_len,
                expected_external_size,
                expected_sha256.as_deref(),
            )?;

            let modified_at =
                checked_stat_effective_timestamp(&st).unwrap_or_else(invalid_timestamp_sentinel);

            Ok((file, footer, total_ct_len, modified_at))
        })
        .await
        .map_err(|e| BlobError::Internal(anyhow::anyhow!("open blob task failed: {e}")))?
    }

    /// Verify a single local encrypted `LCB2` blob's 160-byte EOF footer (and optionally every
    /// encrypted record + whole-object SHA-256) using a single pinned file descriptor.
    pub async fn verify_blob(
        &self,
        blob_id: BlobId,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
        headers_only: bool,
    ) -> Result<VerifiedBlobReport, BlobError> {
        let (std_file, footer, total_ct_len, _modified_at) = self
            .open_pinned_blob_and_footer(blob_id, expected_external_size, expected_sha256)
            .await?;

        verify_lcb2_blob_with_footer(
            blob_id,
            footer,
            total_ct_len,
            expected_sha256,
            headers_only,
            |plan| async move {
                let mut async_file = tokio::fs::File::from_std(std_file);
                async_file
                    .seek(SeekFrom::Start(plan.ct_start))
                    .await
                    .map_err(BlobError::Io)?;
                let reader: Pin<Box<dyn AsyncRead + Send>> =
                    Box::pin(async_file.take(plan.expected_payload_bytes()));
                Ok(reader)
            },
        )
        .await
    }
}

impl BlobStore for LocalEncryptedBlobStore {
    fn put(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, BlobError>> {
        Box::pin(async move {
            let (gen_id, gen_kek) = resolve_write_gen_kek(
                &self.store_name,
                self.store_config.encryption.recipient_policy,
                &self.runtime,
                None,
            )?;
            self.put_with_resolved_gen(reader, max_bytes, gen_id, gen_kek)
                .await
        })
    }

    fn open_range(
        &self,
        blob_ref: &BlobRef,
        start: u64,
        end_inclusive: Option<u64>,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>> {
        let blob_ref = blob_ref.clone();
        let expected_sha256 = expected_sha256.map(str::to_string);
        Box::pin(async move {
            let blob_id = self.extract_blob_id(&blob_ref)?;
            let (std_file, footer, total_ct_len, _modified_at) = self
                .open_pinned_blob_and_footer(
                    blob_id,
                    expected_external_size,
                    expected_sha256.as_deref(),
                )
                .await?;

            let plan = plan_lcb2_range(footer.header.plaintext_len, start, end_inclusive)
                .map_err(|e| BlobError::BadRequest(format!("Invalid byte range: {e}")))?;

            // Small full-span reads (<= upload_cutoff_bytes) authenticate in memory from the
            // exact same pinned file descriptor before returning the stream.
            if plan.start == 0
                && plan.content_length == footer.header.plaintext_len
                && footer.header.plaintext_len <= self.upload_cutoff_bytes
                && let Ok(ct_usize) = usize::try_from(total_ct_len)
            {
                let runtime = self.runtime.clone();
                let store_name = self.store_name.clone();
                let exp_pt = footer.header.plaintext_len;
                let exp_sha = expected_sha256.clone();
                return tokio::task::spawn_blocking(
                    move || -> Result<BlobRangeStream, BlobError> {
                        let mut file = std_file;
                        file.seek(SeekFrom::Start(0)).map_err(BlobError::Io)?;
                        let mut ct = vec![0u8; ct_usize];
                        file.read_exact(&mut ct).map_err(BlobError::Io)?;
                        let mut extra = [0u8; 1];
                        if file.read(&mut extra).map_err(BlobError::Io)? != 0 {
                            return Err(BlobError::Internal(anyhow::anyhow!(
                                "local encrypted blob {blob_id} grew unexpectedly during read"
                            )));
                        }
                        decrypt_small_lcb2_to_range_stream(
                            &ct,
                            &runtime,
                            &store_name,
                            blob_id,
                            Some(exp_pt),
                            exp_sha.as_deref(),
                        )
                    },
                )
                .await
                .map_err(|e| BlobError::Internal(anyhow::anyhow!("read blob task failed: {e}")))?;
            }

            let mut async_file = tokio::fs::File::from_std(std_file);
            async_file
                .seek(SeekFrom::Start(plan.ct_start))
                .await
                .map_err(BlobError::Io)?;
            let upstream: Pin<Box<dyn AsyncRead + Send>> =
                Box::pin(async_file.take(plan.expected_payload_bytes()));

            build_lcb2_decrypt_stream(upstream, blob_id, footer, plan, expected_sha256.as_deref())
                .await
        })
    }

    fn stat(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let blob_id = self.extract_blob_id(&blob_ref)?;
            match self.open_pinned_blob_and_footer(blob_id, None, None).await {
                Ok((_file, footer, _ct_len, modified_at)) => Ok(Some(BlobMeta {
                    size_bytes: footer.header.plaintext_len,
                    modified_at,
                })),
                Err(BlobError::NotFound(_)) => Ok(None),
                Err(err) => Err(err),
            }
        })
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let blob_id = self.extract_blob_id(&blob_ref)?;
            let blobs_dir = self.blobs_dir.clone();
            tokio::task::spawn_blocking(move || {
                delete_local_encrypted_blob_sync(&blobs_dir, blob_id)
            })
            .await
            .map_err(|e| BlobError::Internal(anyhow::anyhow!("delete blob task failed: {e}")))?
        })
    }
}

impl BlobStoreAdmin for LocalEncryptedBlobStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
        let blobs_dir = self.blobs_dir.clone();
        let store_name = self.store_name.clone();
        let cursor = cursor.map(str::to_string);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                list_local_encrypted_blobs_page_sync(
                    &blobs_dir,
                    &store_name,
                    cursor.as_deref(),
                    limit,
                )
            })
            .await
            .map_err(|e| BlobError::Internal(anyhow::anyhow!("list_page task failed: {e}")))?
        })
    }

    fn delete_batch(
        &self,
        blobs: &[BlobRef],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
        let blobs_dir = self.blobs_dir.clone();
        let store_name = self.store_name.clone();
        let blobs = blobs.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                delete_local_encrypted_blobs_batch_sync(&blobs_dir, &store_name, &blobs)
            })
            .await
            .map_err(|e| BlobError::Internal(anyhow::anyhow!("delete_batch task failed: {e}")))?
        })
    }
}

/// Least-privilege, identity-free administrative handle for `LocalEncrypted` stores (RFC 0008 Section 6.1).
///
/// Used by offline `gc-blobs`:
/// - Requires ZERO `age` private identities and structurally NEVER opens or enumerates `keys/`.
/// - Validates `.lifecontext-store` `store_id == config.encryption.store_id` AND fails closed if
///   `initial_store_name != configured store_name`.
/// - Provides sorted within-shard `BlobStoreAdmin::list_page` and exclusive-lock `.tmp/*.part`
///   orphan sweeps with strict timestamp safety.
#[derive(Clone, Debug)]
pub struct LocalEncryptedAdminStore {
    store_name: StoreName,
    store_config: LocalEncryptedConfig,
    root_dir: SafeDir,
    blobs_dir: SafeDir,
    tmp_dir: SafeDir,
    marker: LocalStoreMarker,
    active_exclusive_lock: Arc<Mutex<Option<WeakStoreLock>>>,
}

impl LocalEncryptedAdminStore {
    /// Open an identity-free administrative handle for a configured `LocalEncrypted` store.
    pub fn open(store_name: StoreName, store_config: LocalEncryptedConfig) -> Result<Self> {
        let expected_store_id = store_config.encryption.require_store_id()?;
        // Strict store_name check: destructive GC fails closed on rename/name-reuse mismatch!
        let (root_dir, marker) = open_verified_local_root(
            &store_config.blob_dir,
            &store_name,
            expected_store_id,
            true,
            &format!(
                "gc-blobs failed opening local encrypted store {:?} at {}",
                store_name,
                store_config.blob_dir.display()
            ),
        )?;
        let blobs_dir = root_dir.open_child_dir("blobs", true).with_context(|| {
            format!("gc-blobs failed opening blobs/ in local encrypted store {store_name:?}")
        })?;
        let tmp_dir = root_dir.open_child_dir(".tmp", true).with_context(|| {
            format!("gc-blobs failed opening .tmp/ in local encrypted store {store_name:?}")
        })?;
        let _lock_check = root_dir
            .open_existing_lock_file(MAINTENANCE_LOCK_FILE, true)
            .with_context(|| {
                format!(
                    "gc-blobs failed opening {MAINTENANCE_LOCK_FILE} in local encrypted store {store_name:?}"
                )
            })?;

        Ok(Self {
            store_name,
            store_config,
            root_dir,
            blobs_dir,
            tmp_dir,
            marker,
            active_exclusive_lock: Arc::new(Mutex::new(None)),
        })
    }

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn store_config(&self) -> &LocalEncryptedConfig {
        &self.store_config
    }

    pub fn root(&self) -> &Path {
        self.root_dir.path()
    }

    pub fn marker(&self) -> &LocalStoreMarker {
        &self.marker
    }

    /// Acquire the exclusive `.maintenance.lock` for this store.
    pub async fn acquire_exclusive_lock(&self) -> Result<StoreLockGuard, BlobError> {
        self.acquire_exclusive_lock_with_timeout(DEFAULT_LOCK_TIMEOUT)
            .await
    }

    /// Acquire the exclusive `.maintenance.lock` with an explicit timeout.
    pub async fn acquire_exclusive_lock_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<StoreLockGuard, BlobError> {
        let guard = acquire_store_lock(
            &self.root_dir,
            &self.store_name,
            StoreLockMode::Exclusive,
            timeout,
            false,
        )
        .await?;
        let mut slot = self
            .active_exclusive_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *slot = Some(guard.downgrade());
        Ok(guard)
    }

    fn upgrade_active_exclusive_lock(&self) -> Result<StoreLockHandle, BlobError> {
        let slot = self
            .active_exclusive_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match slot.as_ref() {
            Some(weak) => match weak.upgrade() {
                Some(handle) if handle.mode() == StoreLockMode::Exclusive => Ok(handle),
                _ => Err(BlobError::Internal(anyhow::anyhow!(
                    "exclusive maintenance lock for store {:?} was released before admin mutation",
                    self.store_name
                ))),
            },
            None => Err(BlobError::Internal(anyhow::anyhow!(
                "admin mutation on LocalEncryptedAdminStore {:?} requires an active exclusive maintenance lock",
                self.store_name
            ))),
        }
    }

    /// Sweep orphaned `.tmp/*.part` staging files under the caller's held exclusive
    /// `.maintenance.lock`, enforcing the exact same `grace_period`, `cutoff_now`, checked
    /// `max(mtime, ctime)` timestamps (skipping invalid/future even at zero grace), and `dry_run`.
    pub async fn sweep_tmp_orphans(
        &self,
        held_exclusive_lock: &StoreLockGuard,
        grace_period: Duration,
        cutoff_now: SystemTime,
        dry_run: bool,
    ) -> Result<TmpSweepStats, BlobError> {
        if held_exclusive_lock.store_name() != &self.store_name
            || held_exclusive_lock.mode() != StoreLockMode::Exclusive
        {
            return Err(BlobError::Internal(anyhow::anyhow!(
                "sweep_tmp_orphans requires an exclusive lock for store {:?}",
                self.store_name
            )));
        }

        let lock_handle = held_exclusive_lock.clone_handle();
        let tmp_dir = self.tmp_dir.clone();
        tokio::task::spawn_blocking(move || -> Result<TmpSweepStats, BlobError> {
            let _lock = lock_handle;
            let mut stats = TmpSweepStats::default();
            let mut names = tmp_dir.read_dir_names().map_err(BlobError::Io)?;
            names.sort();

            let mut deleted_any = false;
            for name in names {
                if !name.ends_with(".part") {
                    continue;
                }
                let Some(st) = tmp_dir.lstat_child(&name).map_err(BlobError::Io)? else {
                    continue;
                };
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                    continue;
                }
                stats.scanned += 1;

                let Some(effective_ts) = checked_stat_effective_timestamp(&st) else {
                    stats.skipped_grace += 1;
                    continue;
                };
                let Ok(age) = cutoff_now.duration_since(effective_ts) else {
                    // Future timestamp: skip even when grace_period == Duration::ZERO.
                    stats.skipped_grace += 1;
                    continue;
                };
                if age < grace_period {
                    stats.skipped_grace += 1;
                    continue;
                }

                let size_bytes = u64::try_from(st.st_size).unwrap_or(0);
                stats.eligible += 1;
                if dry_run {
                    stats.would_delete += 1;
                    stats.would_free_bytes = stats.would_free_bytes.saturating_add(size_bytes);
                } else {
                    match tmp_dir.unlink_child(&name) {
                        Ok(true) => {
                            deleted_any = true;
                            stats.deleted += 1;
                            stats.freed_bytes = stats.freed_bytes.saturating_add(size_bytes);
                        }
                        Ok(false) => {}
                        Err(err) => {
                            stats.failed += 1;
                            tracing::warn!(
                                file = %name,
                                error = %err,
                                "failed to unlink orphan .tmp/*.part file"
                            );
                        }
                    }
                }
            }

            if deleted_any {
                tmp_dir.sync().map_err(BlobError::Io)?;
            }

            Ok(stats)
        })
        .await
        .map_err(|e| BlobError::Internal(anyhow::anyhow!("sweep_tmp_orphans task failed: {e}")))?
    }
}

impl BlobStoreAdmin for LocalEncryptedAdminStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
        let blobs_dir = self.blobs_dir.clone();
        let store_name = self.store_name.clone();
        let cursor = cursor.map(str::to_string);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                list_local_encrypted_blobs_page_sync(
                    &blobs_dir,
                    &store_name,
                    cursor.as_deref(),
                    limit,
                )
            })
            .await
            .map_err(|e| BlobError::Internal(anyhow::anyhow!("list_page task failed: {e}")))?
        })
    }

    fn delete_batch(
        &self,
        blobs: &[BlobRef],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
        let blobs_dir = self.blobs_dir.clone();
        let store_name = self.store_name.clone();
        let blobs = blobs.to_vec();
        let lock_res = self.upgrade_active_exclusive_lock();
        Box::pin(async move {
            let lock_handle = lock_res?;
            tokio::task::spawn_blocking(move || {
                let _lock = lock_handle;
                delete_local_encrypted_blobs_batch_sync(&blobs_dir, &store_name, &blobs)
            })
            .await
            .map_err(|e| BlobError::Internal(anyhow::anyhow!("delete_batch task failed: {e}")))?
        })
    }
}

fn is_hex_shard(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Unlink a regular blob file in `blobs/<hh>/<jj>/<blob_id>` if present, returning
/// `Ok(Some((hh, jj, jj_dir)))` when an entry was unlinked and its shard directory needs syncing,
/// or `Ok(None)` when the shard or blob did not exist.
fn unlink_blob_in_shard(
    blobs_dir: &SafeDir,
    blob_id: BlobId,
) -> Result<Option<(String, String, SafeDir)>, BlobError> {
    let (hh, jj) = blob_id.shard_components();
    let Some(hh_dir) = blobs_dir
        .open_child_dir_optional(&hh, false)
        .map_err(BlobError::Internal)?
    else {
        return Ok(None);
    };
    let Some(jj_dir) = hh_dir
        .open_child_dir_optional(&jj, false)
        .map_err(BlobError::Internal)?
    else {
        return Ok(None);
    };
    let blob_name = blob_id.to_string();
    let Some(st) = jj_dir.lstat_child(&blob_name).map_err(BlobError::Io)? else {
        return Ok(None);
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(BlobError::Forbidden(
            "Refusing to delete non-regular blob entry.".to_string(),
        ));
    }
    if jj_dir.unlink_child(&blob_name).map_err(BlobError::Io)? {
        Ok(Some((hh, jj, jj_dir)))
    } else {
        Ok(None)
    }
}

fn delete_local_encrypted_blob_sync(
    blobs_dir: &SafeDir,
    blob_id: BlobId,
) -> Result<bool, BlobError> {
    if let Some((_hh, _jj, jj_dir)) = unlink_blob_in_shard(blobs_dir, blob_id)? {
        jj_dir.sync().map_err(BlobError::Io)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

fn delete_local_encrypted_blobs_batch_sync(
    blobs_dir: &SafeDir,
    store_name: &StoreName,
    blobs: &[BlobRef],
) -> Result<BlobDeleteBatchResult, BlobError> {
    let mut out = BlobDeleteBatchResult::default();
    let mut synced_shards: BTreeSet<(String, String)> = BTreeSet::new();

    for bref in blobs {
        let blob_id = match extract_encrypted_blob_id(store_name, bref) {
            Ok(id) => id,
            Err(err) => {
                out.failed.push((bref.clone(), err.to_string()));
                continue;
            }
        };
        match unlink_blob_in_shard(blobs_dir, blob_id) {
            Ok(Some((hh, jj, _))) => {
                synced_shards.insert((hh, jj));
                out.deleted.push(bref.clone());
            }
            Ok(None) => {
                out.deleted.push(bref.clone());
            }
            Err(err) => {
                out.failed.push((bref.clone(), err.to_string()));
            }
        }
    }

    for (hh, jj) in synced_shards {
        if let Ok(Some(hh_dir)) = blobs_dir.open_child_dir_optional(&hh, false)
            && let Ok(Some(jj_dir)) = hh_dir.open_child_dir_optional(&jj, false)
        {
            jj_dir.sync().map_err(BlobError::Io)?;
        }
    }

    Ok(out)
}

/// Sorted bounded incremental pagination over `blobs/<hh>/<jj>/<uuidv7>` (RFC 0008 Section 6.1).
///
/// Walks `<hh>` and `<jj>` shards in lexicographical order, sorts canonical UUIDv7 regular files
/// within each visited shard, filters keys strictly `> cursor` (`"<hh>/<jj>/<uuidv7>"`), and
/// returns at most `limit` entries with `next_cursor` set to the last returned key iff more
/// entries exist.
fn list_local_encrypted_blobs_page_sync(
    blobs_dir: &SafeDir,
    store_name: &StoreName,
    cursor: Option<&str>,
    limit: usize,
) -> Result<BlobListPage, BlobError> {
    let limit = limit.max(1);
    let cursor_prefix = cursor.and_then(|c| {
        let mut parts = c.split('/');
        let hh = parts.next()?;
        let jj = parts.next()?;
        Some((hh, jj))
    });

    let mut l1_names: Vec<String> = blobs_dir
        .read_dir_names()
        .map_err(BlobError::Io)?
        .into_iter()
        .filter(|n| is_hex_shard(n))
        .collect();
    l1_names.sort();

    let mut entries: Vec<BlobListEntry> = Vec::with_capacity(limit.min(1024));
    let mut has_more = false;

    'outer: for hh in l1_names {
        if let Some((c_hh, _)) = cursor_prefix
            && hh.as_str() < c_hh
        {
            continue;
        }
        let Some(l1_st) = blobs_dir.lstat_child(&hh).map_err(BlobError::Io)? else {
            continue;
        };
        if FileType::from_raw_mode(l1_st.st_mode) != FileType::Directory {
            continue;
        }
        let Some(hh_dir) = blobs_dir
            .open_child_dir_optional(&hh, false)
            .map_err(BlobError::Internal)?
        else {
            continue;
        };

        let mut l2_names: Vec<String> = hh_dir
            .read_dir_names()
            .map_err(BlobError::Io)?
            .into_iter()
            .filter(|n| is_hex_shard(n))
            .collect();
        l2_names.sort();

        for jj in l2_names {
            if let Some((c_hh, c_jj)) = cursor_prefix
                && (hh.as_str(), jj.as_str()) < (c_hh, c_jj)
            {
                continue;
            }
            let Some(l2_st) = hh_dir.lstat_child(&jj).map_err(BlobError::Io)? else {
                continue;
            };
            if FileType::from_raw_mode(l2_st.st_mode) != FileType::Directory {
                continue;
            }
            let Some(jj_dir) = hh_dir
                .open_child_dir_optional(&jj, false)
                .map_err(BlobError::Internal)?
            else {
                continue;
            };

            let mut item_names = jj_dir.read_dir_names().map_err(BlobError::Io)?;
            item_names.sort();

            for item_name in item_names {
                let Ok(blob_id) = BlobId::parse_canonical(&item_name) else {
                    continue;
                };
                let (exp_hh, exp_jj) = blob_id.shard_components();
                if exp_hh != hh || exp_jj != jj {
                    continue;
                }
                let key = format!("{hh}/{jj}/{item_name}");
                if let Some(after) = cursor
                    && key.as_str() <= after
                {
                    continue;
                }
                let Some(st) = jj_dir.lstat_child(&item_name).map_err(BlobError::Io)? else {
                    continue;
                };
                if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                    continue;
                }

                if entries.len() >= limit {
                    has_more = true;
                    break 'outer;
                }

                let size_bytes = u64::try_from(st.st_size).unwrap_or(0);
                let modified_at = checked_stat_effective_timestamp(&st)
                    .unwrap_or_else(invalid_timestamp_sentinel);
                entries.push(BlobListEntry {
                    blob_ref: BlobRef::StoreV1 {
                        store: store_name.clone(),
                        blob_id,
                    },
                    key,
                    size_bytes,
                    modified_at,
                });
            }
        }
    }

    let next_cursor = if has_more {
        entries.last().map(|e| e.key.clone())
    } else {
        None
    };

    Ok(BlobListPage {
        entries,
        next_cursor,
    })
}

/// Initialize a new `LocalEncrypted` store root with strict commit ordering (RFC 0008 Section 5.5):
/// 1. Pre-check BEFORE mutation: fail closed if `sha256` exists (including symlink).
/// 2. Open existing `<blob_dir>` (without modifying permissions) or create `<blob_dir>` (`0700`,
///    syncing parents), then validate the pinned [`SafeDir`] and its ancestor `(st_dev, st_ino)`
///    identities against `sibling_local_roots` BEFORE creating subdirectories or publishing artifacts.
/// 3. Enforce `0700` on the validated `SafeDir`, create `keys/`, `blobs/`, `.tmp/` (`0700`), and
///    `.maintenance.lock` (`0600`), then acquire exclusive `.maintenance.lock`.
/// 4. Under exclusive lock, recheck preconditions: fail closed if `sha256`, `.lifecontext-store`,
///    or `keys/gen-1.age` already exists (NEVER overwrites or regenerates, even with `--force`).
/// 5. Commit step A: publish `keys/gen-1.age` atomically (`EEXIST` fails closed).
/// 6. Commit step B: publish `.lifecontext-store` atomically LAST (commit point).
pub async fn init_local_encrypted_store(
    root: &Path,
    store_name: &StoreName,
    store_id: StoreId,
    gen1_envelope_bytes: &[u8],
    sibling_local_roots: &[(StoreName, PathBuf)],
) -> Result<LocalStoreMarker> {
    check_local_encrypted_no_cas_artifacts(root)?;

    let mut opened_root = open_or_create_root_dir_and_sync_parent(root)?;

    // Post-open Stage 2 overlap check on the pinned `root_dir` descriptor BEFORE chmod or
    // creating any store subdirectories, lock file, `keys/gen-1.age`, or `.lifecontext-store`.
    if let Err(err) = validate_opened_local_store_dirfd_overlaps(
        store_name,
        &opened_root.dir,
        sibling_local_roots,
    ) {
        if opened_root.leaf_created {
            let _ = opened_root.remove_created_leaf();
        }
        return Err(err).with_context(|| {
            format!(
                "refusing to initialize local encrypted store {:?} at {}: post-open overlap check failed",
                store_name,
                root.display()
            )
        });
    }

    let root_dir = opened_root.finalize_0700()?;

    let keys_dir = root_dir.ensure_child_dir_0700("keys")?;
    let _blobs_dir = root_dir.ensure_child_dir_0700("blobs")?;
    let _tmp_dir = root_dir.ensure_child_dir_0700(".tmp")?;

    let lock = acquire_store_lock(
        &root_dir,
        store_name,
        StoreLockMode::Exclusive,
        DEFAULT_LOCK_TIMEOUT,
        true,
    )
    .await
    .map_err(|e| anyhow::anyhow!("keys init failed acquiring exclusive lock: {e}"))?;
    root_dir.sync()?;

    // Recheck all preconditions under exclusive lock.
    if root_dir.child_exists_lstat("sha256")? {
        bail!(
            "refusing to initialize encrypted local store {:?} at {}: plaintext sha256 entry exists",
            store_name,
            root.display()
        );
    }
    if root_dir.child_exists_lstat(LOCAL_STORE_MARKER_FILE)? {
        bail!(
            "encrypted local store {:?} at {} is already initialized ({} exists); \
             never overwriting existing store (use `keys --store {} inspect` to view config snippet)",
            store_name,
            root.display(),
            LOCAL_STORE_MARKER_FILE,
            store_name
        );
    }
    if keys_dir.child_exists_lstat("gen-1.age")? {
        bail!(
            "encrypted local store {:?} at {} already contains keys/gen-1.age without {} \
             (interrupted init); refusing to regenerate or overwrite existing KEK envelope \
             -- run `lifecontext keys --store {} init --recover-existing --identity <path>`",
            store_name,
            root.display(),
            LOCAL_STORE_MARKER_FILE,
            store_name
        );
    }

    // Commit step A: `keys/gen-1.age` first.
    let backend = LocalKeyEnvelopeBackend::with_lock(keys_dir, &lock);
    let _ = backend
        .create_envelope_exclusive(1, gen1_envelope_bytes)
        .await
        .with_context(|| {
            format!(
                "failed committing keys/gen-1.age for store {:?} at {}",
                store_name,
                root.display()
            )
        })?;

    // Commit step B: `.lifecontext-store` last (initialization commit point).
    let marker = LocalStoreMarker {
        marker_version: LOCAL_MARKER_VERSION,
        format: LOCAL_MARKER_FORMAT.to_string(),
        store_id,
        initial_store_name: store_name.clone(),
        created_at: Utc::now(),
    };
    write_marker_exclusive(&root_dir, &marker)?;

    Ok(marker)
}

/// Recover an interrupted `keys init` (envelope-only root) or inspect an already-initialized root
/// under exclusive `.maintenance.lock` (RFC 0008 Section 5.5).
///
/// Validates the pinned target [`SafeDir`] against `sibling_local_roots` before touching
/// subdirectories, lock files, or `.lifecontext-store`, then uses
/// [`decrypt_gen_kek_envelope_bootstrap`] to recover `store_id` and recompute the generation 1
/// SHA-256 commitment from `keys/gen-1.age`:
/// - If `.lifecontext-store` is missing, atomically commits it with `envelope.store_id`.
/// - If `.lifecontext-store` already exists, asserts `marker.store_id == envelope.store_id`.
pub async fn recover_existing_local_encrypted_store(
    root: &Path,
    store_name: &StoreName,
    identities: &ParsedIdentities,
    sibling_local_roots: &[(StoreName, PathBuf)],
) -> Result<LocalRecoverResult> {
    check_local_encrypted_no_cas_artifacts(root)?;

    let root_dir = SafeDir::open_root(root, true).with_context(|| {
        format!(
            "cannot recover local encrypted store {:?} at {}: root missing or not 0700",
            store_name,
            root.display()
        )
    })?;
    // Post-open Stage 2 overlap check on the pinned `root_dir` descriptor BEFORE touching
    // subdirectories, `.maintenance.lock`, or `.lifecontext-store`.
    validate_opened_local_store_dirfd_overlaps(store_name, &root_dir, sibling_local_roots)
        .with_context(|| {
            format!(
                "refusing to recover local encrypted store {:?} at {}: post-open overlap check failed",
                store_name,
                root.display()
            )
        })?;

    let keys_dir = root_dir.open_child_dir("keys", true).with_context(|| {
        format!(
            "cannot recover local encrypted store {:?} at {}: keys/ missing or not 0700",
            store_name,
            root.display()
        )
    })?;
    let _blobs_dir = root_dir.ensure_child_dir_0700("blobs")?;
    let _tmp_dir = root_dir.ensure_child_dir_0700(".tmp")?;

    let _lock = acquire_store_lock(
        &root_dir,
        store_name,
        StoreLockMode::Exclusive,
        DEFAULT_LOCK_TIMEOUT,
        true,
    )
    .await
    .map_err(|e| anyhow::anyhow!("keys init --recover-existing failed acquiring lock: {e}"))?;

    if root_dir.child_exists_lstat("sha256")? {
        bail!(
            "refusing to recover encrypted local store {:?} at {}: plaintext sha256 entry exists",
            store_name,
            root.display()
        );
    }

    let backend = LocalKeyEnvelopeBackend::new(keys_dir);
    let versioned = backend.read_envelope(1).await.with_context(|| {
        format!(
            "cannot recover local encrypted store {:?} at {}: keys/gen-1.age missing or unreadable",
            store_name,
            root.display()
        )
    })?;
    let (envelope, _kek, commitment) =
        decrypt_gen_kek_envelope_bootstrap(&versioned.bytes, identities, Some(1))
            .context("failed decrypting keys/gen-1.age during --recover-existing")?;

    if let Some(existing_marker) = read_marker_from_dir(&root_dir)? {
        if existing_marker.store_id != envelope.store_id {
            bail!(
                "corrupted local store at {}: marker store_id {} does not match keys/gen-1.age store_id {}",
                root.display(),
                existing_marker.store_id,
                envelope.store_id
            );
        }
        return Ok(LocalRecoverResult {
            marker: existing_marker,
            envelope,
            commitment,
            marker_created: false,
        });
    }

    let marker = LocalStoreMarker {
        marker_version: LOCAL_MARKER_VERSION,
        format: LOCAL_MARKER_FORMAT.to_string(),
        store_id: envelope.store_id,
        initial_store_name: store_name.clone(),
        created_at: Utc::now(),
    };
    write_marker_exclusive(&root_dir, &marker)?;

    Ok(LocalRecoverResult {
        marker,
        envelope,
        commitment,
        marker_created: true,
    })
}

/// Strictly read-only inspection of a `LocalEncrypted` store's `keys/gen-<gen_id>.age` envelope
/// and optional `.lifecontext-store` marker (RFC 0008 Section 5.5).
///
/// Never mutates disk or creates lock files. If `.lifecontext-store` is present, asserts
/// `marker.store_id == envelope.store_id`.
pub async fn inspect_local_encrypted_store(
    root: &Path,
    gen_id: u32,
    identities: &ParsedIdentities,
) -> Result<LocalInspectResult> {
    check_local_encrypted_no_cas_artifacts(root)?;
    let root_dir = SafeDir::open_root(root, false).with_context(|| {
        format!(
            "failed opening local encrypted store root {} for inspect",
            root.display()
        )
    })?;
    let marker = read_marker_from_dir(&root_dir)?;
    let keys_dir = root_dir
        .open_child_dir("keys", false)
        .with_context(|| format!("failed opening keys/ in {} for inspect", root.display()))?;
    let backend = LocalKeyEnvelopeBackend::new(keys_dir);
    let versioned = backend.read_envelope(gen_id).await?;
    let (envelope, _kek, commitment) =
        decrypt_gen_kek_envelope_bootstrap(&versioned.bytes, identities, Some(gen_id))?;

    if let Some(ref m) = marker
        && m.store_id != envelope.store_id
    {
        bail!(
            "marker store_id {} in {} does not match keys/gen-{gen_id}.age store_id {}",
            m.store_id,
            root.display(),
            envelope.store_id
        );
    }

    Ok(LocalInspectResult {
        marker,
        envelope,
        commitment,
    })
}

/// Open a [`LocalKeyEnvelopeBackend`] for maintenance (`keys rewrap`, `keys rotate-gen --init-only`)
/// after validating `.lifecontext-store` and acquiring the exclusive `.maintenance.lock`.
pub async fn open_local_key_envelope_backend_for_maintenance(
    root: &Path,
    store_name: &StoreName,
    expected_store_id: StoreId,
) -> Result<(LocalKeyEnvelopeBackend, StoreLockGuard)> {
    let (root_dir, _marker) = open_verified_local_root(
        root,
        store_name,
        expected_store_id,
        false,
        &format!(
            "failed opening local encrypted store {:?} at {} for key maintenance",
            store_name,
            root.display()
        ),
    )?;
    let keys_dir = root_dir.open_child_dir("keys", true).with_context(|| {
        format!("failed opening 0700 keys/ in local encrypted store {store_name:?}")
    })?;
    let lock = acquire_store_lock(
        &root_dir,
        store_name,
        StoreLockMode::Exclusive,
        DEFAULT_LOCK_TIMEOUT,
        false,
    )
    .await
    .map_err(|e| anyhow::anyhow!("failed acquiring exclusive maintenance lock: {e}"))?;
    Ok((LocalKeyEnvelopeBackend::with_lock(keys_dir, &lock), lock))
}

fn probe_publish_between(src_dir: &SafeDir, dst_dir: &SafeDir, label: &str) -> LocalQualifyCheck {
    let probe_id = Uuid::now_v7();
    let res = (|| -> Result<String> {
        let s1 = format!(".qualify-src1-{probe_id}");
        let s2 = format!(".qualify-src2-{probe_id}");
        let dst = format!(".qualify-dst-{probe_id}");

        let (mut f1, mut g_s1) = src_dir.create_exclusive_temp_file_0600(s1.clone())?;
        f1.write_all(b"immutable-1")?;
        sync_fd(&f1)?;
        drop(f1);

        // Arm destination cleanup guard BEFORE publish so any post-publish dir-sync or
        // source-unlink failure inside `publish_no_replace_and_sync` still removes `dst`.
        let mut g_dst = SafeEntryGuard::file(dst_dir.clone(), dst.clone());
        let method = match SafeDir::publish_no_replace_and_sync(
            src_dir,
            &s1,
            dst_dir,
            &dst,
            Some(&mut g_s1),
        ) {
            Ok(m) => m,
            Err(err)
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.raw_os_error() == Some(Errno::XDEV.raw_os_error())) =>
            {
                g_dst.disarm();
                bail!(
                    "cross-device link (EXDEV) publishing from {} into {}: staging and \
                     destination directories must reside on the same filesystem mount",
                    src_dir.path().display(),
                    dst_dir.path().display()
                );
            }
            Err(err)
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == ErrorKind::AlreadyExists) =>
            {
                g_dst.disarm();
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        if method == PublishMethod::RenameNoReplace {
            src_dir.sync()?;
        }

        let (mut f2, mut g_s2) = src_dir.create_exclusive_temp_file_0600(s2.clone())?;
        f2.write_all(b"immutable-2")?;
        sync_fd(&f2)?;
        drop(f2);

        let collision = SafeDir::publish_no_replace(src_dir, &s2, dst_dir, &dst);
        if matches!(collision, Ok(PublishMethod::RenameNoReplace)) {
            g_s2.disarm();
        }

        src_dir.unlink_child(&s2).with_context(|| {
            format!(
                "failed cleaning up qualification collision staging file {}",
                src_dir.path().join(&s2).display()
            )
        })?;
        g_s2.disarm();
        dst_dir.unlink_child(&dst).with_context(|| {
            format!(
                "failed cleaning up qualification destination file {}",
                dst_dir.path().join(&dst).display()
            )
        })?;
        g_dst.disarm();
        src_dir.sync()?;
        dst_dir.sync()?;

        match collision {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(format!(
                "atomic no-replace ({method:?}), EEXIST guard, and sync_fd verified from {} into {}",
                src_dir.path().display(),
                dst_dir.path().display()
            )),
            other => bail!("expected AlreadyExists collision error, got {other:?}"),
        }
    })();

    LocalQualifyCheck::from_result(label, res)
}

fn probe_publish_into_temp_shard(
    src_dir: &SafeDir,
    blobs_parent: &SafeDir,
    label: &str,
) -> LocalQualifyCheck {
    let shard_name = format!(".qualify-shard-{}", Uuid::now_v7());
    let probe_shard = match blobs_parent.ensure_child_dir_0700(&shard_name) {
        Ok(dir) => dir,
        Err(err) => {
            return LocalQualifyCheck::from_result(
                label,
                Err(err).with_context(|| {
                    format!(
                        "failed creating temporary qualification shard under {}",
                        blobs_parent.path().display()
                    )
                }),
            );
        }
    };
    let mut shard_guard = SafeEntryGuard::dir(blobs_parent.clone(), shard_name.clone());
    let mut check = probe_publish_between(src_dir, &probe_shard, label);
    drop(probe_shard);

    if let Err(err) = blobs_parent
        .rmdir_child(&shard_name)
        .with_context(|| {
            format!(
                "failed removing temporary qualification shard {}",
                blobs_parent.path().join(&shard_name).display()
            )
        })
        .and_then(|_| {
            shard_guard.disarm();
            blobs_parent.sync().with_context(|| {
                format!(
                    "failed syncing {} after removing temporary qualification shard",
                    blobs_parent.path().display()
                )
            })
        })
    {
        check.passed = false;
        check.detail = format!("{}; cleanup error: {err:#}", check.detail);
    }

    check
}

/// Explicitly run POSIX filesystem qualification probes for `lifecontext local-qualify`
/// (RFC 0008 Section 6.3).
///
/// Works pre-init and post-init without requiring PostgreSQL, OAuth, or `age` identities,
/// while honoring pre-mutation downgrade guards and cleaning up all probe artifacts.
pub fn run_local_filesystem_qualification(
    root: &Path,
    is_encrypted: bool,
) -> Result<LocalQualifyReport> {
    if is_encrypted {
        check_local_encrypted_no_cas_artifacts(root)?;
    } else {
        check_local_cas_no_encrypted_artifacts(root)?;
    }

    let mut checks = Vec::new();
    let root_existed = std::fs::symlink_metadata(root).is_ok();
    let probe_id = Uuid::now_v7();

    // 1. Root 0700 dir creation/permissions
    let safe_root = match if root_existed {
        SafeDir::open_root(root, true)
    } else {
        create_root_dir_0700_and_sync_parent(root)
    } {
        Ok(dir) => {
            checks.push(LocalQualifyCheck::from_result(
                "root_dir_0700",
                Ok(format!(
                    "opened 0700 non-symlink root {}",
                    dir.path().display()
                )),
            ));
            dir
        }
        Err(err) => {
            checks.push(LocalQualifyCheck::from_result("root_dir_0700", Err(err)));
            return Ok(LocalQualifyReport {
                root: root.to_path_buf(),
                is_encrypted,
                passed: false,
                checks,
            });
        }
    };

    let probe_dir_name = format!(".qualify-probe-{probe_id}");
    let probe_dir = safe_root.ensure_child_dir_0700(&probe_dir_name)?;
    let mut probe_dir_guard = SafeEntryGuard::dir(safe_root.clone(), probe_dir_name.clone());

    // 2. openat(O_NOFOLLOW) symlink rejection
    let symlink_check = (|| -> Result<String> {
        let target_name = "target.bin";
        let link_name = "link.bin";
        let (mut f, mut g_target) =
            probe_dir.create_exclusive_temp_file_0600(target_name.to_string())?;
        f.write_all(b"qualify")?;
        sync_fd(&f)?;
        drop(f);
        std::os::unix::fs::symlink(
            probe_dir.path().join(target_name),
            probe_dir.path().join(link_name),
        )?;
        let mut g_link = SafeEntryGuard::file(probe_dir.clone(), link_name.to_string());
        let res = probe_dir.open_regular_file_readonly(link_name);
        probe_dir.unlink_child(link_name)?;
        g_link.disarm();
        probe_dir.unlink_child(target_name)?;
        g_target.disarm();
        match res {
            Err(_) => Ok("openat(O_NOFOLLOW) rejected symlink as required".to_string()),
            Ok(_) => bail!("openat(O_NOFOLLOW) unexpectedly followed symlink"),
        }
    })();
    checks.push(LocalQualifyCheck::from_result(
        "openat_nofollow_symlink",
        symlink_check,
    ));

    // 3. Advisory flock (try_lock / try_lock_shared) across independent fds
    let lock_check = (|| -> Result<String> {
        let lock_name = "probe.lock";
        let f1 = probe_dir.open_or_create_lock_file_0600(lock_name)?;
        let mut g_lock = SafeEntryGuard::file(probe_dir.clone(), lock_name.to_string());
        let f2 = probe_dir.open_existing_lock_file(lock_name, true)?;
        let f3 = probe_dir.open_existing_lock_file(lock_name, false)?;

        f1.try_lock_shared()
            .map_err(|e| anyhow::anyhow!("f1 try_lock_shared failed: {e:?}"))?;
        f3.try_lock_shared()
            .map_err(|e| anyhow::anyhow!("concurrent f3 try_lock_shared failed: {e:?}"))?;
        match f2.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => {}
            other => {
                bail!("expected WouldBlock for exclusive lock while shared held, got {other:?}")
            }
        }
        drop(f1);
        drop(f3);
        f2.try_lock()
            .map_err(|e| anyhow::anyhow!("f2 try_lock failed after shared release: {e:?}"))?;
        let f4 = probe_dir.open_existing_lock_file(lock_name, false)?;
        match f4.try_lock_shared() {
            Err(std::fs::TryLockError::WouldBlock) => {}
            other => {
                bail!("expected WouldBlock for shared lock while exclusive held, got {other:?}")
            }
        }
        drop(f2);
        drop(f4);
        probe_dir.unlink_child(lock_name)?;
        g_lock.disarm();
        Ok("File::try_lock / try_lock_shared enforce shared & exclusive exclusion across independent fds".to_string())
    })();
    checks.push(LocalQualifyCheck::from_result("advisory_flock", lock_check));

    // 4. Atomic no-replace publish (`linkat` + `EEXIST` rejection) + `sync_fd`
    if is_encrypted {
        // For initialized encrypted stores, probe staging-to-blobs publication from actual `.tmp/`
        // into a temporary probe shard beneath actual `blobs/` so cross-mount `EXDEV` is caught!
        let blobs_target = safe_root.open_child_dir_optional("blobs", false)?;
        let tmp_target = safe_root.open_child_dir_optional(".tmp", false)?;
        let (staging_src, blobs_parent) = match (&tmp_target, &blobs_target) {
            (Some(tmp_dir), Some(blobs_dir)) => (tmp_dir, blobs_dir),
            (None, Some(blobs_dir)) => (&probe_dir, blobs_dir),
            (Some(tmp_dir), None) => (tmp_dir, &probe_dir),
            (None, None) => (&probe_dir, &probe_dir),
        };
        checks.push(probe_publish_into_temp_shard(
            staging_src,
            blobs_parent,
            "atomic_publish_blobs_and_fsync",
        ));

        // Probe inside `keys/` separately (catches separate read-only or incompatible `keys/` mount).
        if let Some(keys_target) = safe_root.open_child_dir_optional("keys", false)? {
            checks.push(probe_publish_between(
                &keys_target,
                &keys_target,
                "atomic_publish_keys_and_fsync",
            ));
        } else {
            checks.push(probe_publish_between(
                &probe_dir,
                &probe_dir,
                "atomic_publish_keys_and_fsync",
            ));
        }
    } else {
        checks.push(probe_publish_between(
            &probe_dir,
            &probe_dir,
            "atomic_publish_and_fsync",
        ));
    }

    // Explicit scope cleanup of probe directory (and newly created empty root if pre-init).
    drop(probe_dir);
    let cleanup_res = safe_root
        .rmdir_child(&probe_dir_name)
        .with_context(|| {
            format!(
                "failed removing qualification probe directory {}",
                safe_root.path().join(&probe_dir_name).display()
            )
        })
        .and_then(|_| {
            probe_dir_guard.disarm();
            safe_root.sync().with_context(|| {
                format!(
                    "failed syncing root {} after removing qualification probe directory",
                    safe_root.path().display()
                )
            })
        });
    if let Err(err) = cleanup_res {
        checks.push(LocalQualifyCheck {
            name: "probe_cleanup".to_string(),
            passed: false,
            detail: format!("{err:#}"),
        });
    } else if !root_existed {
        let _ = std::fs::remove_dir(root);
    }

    let passed = checks.iter().all(|c| c.passed);
    Ok(LocalQualifyReport {
        root: root.to_path_buf(),
        is_encrypted,
        passed,
        checks,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use age::secrecy::ExposeSecret as _;
    use lifecontext_config::{FilesConfig, RecipientPolicy};
    use lifecontext_types::blob::{LCB2_CHUNK_BYTES, lcb2_ciphertext_len};
    use lifecontext_types::validated::AgeRecipient;

    use super::*;
    use crate::crypto::{GenKekEnvelope, decrypt_lcb2_reader_to_writer, encrypt_gen_kek_envelope};
    use crate::test_helpers::{TestLocalEncFixture, TestTempDir};

    #[tokio::test]
    async fn put_range_stat_verify_and_offline_recover_interop() -> Result<()> {
        let fx = TestLocalEncFixture::open_new(
            "local-enc-crud",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;
        let (root, store_name, store_id, pq_id, store) =
            (&fx.root, &fx.store_name, fx.store_id, &fx.pq_id, &fx.store);

        // Test 0-byte, small, and multi-chunk (> 2 MiB) blobs
        let chunk = LCB2_CHUNK_BYTES as usize;
        let payloads: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"%PDF-1.7 hello local encrypted store!".to_vec(),
            (0..(chunk * 2 + 321)).map(|i| (i % 251) as u8).collect(),
        ];

        for payload in payloads {
            let put = store
                .put(
                    Box::pin(Cursor::new(payload.clone())),
                    (payload.len() as u64).max(1024),
                )
                .await?;
            assert_eq!(put.size_bytes, payload.len() as u64);
            assert_eq!(
                put.stored_size_bytes,
                lcb2_ciphertext_len(payload.len() as u64)
            );
            let BlobRef::StoreV1 { store: s, blob_id } = &put.blob_ref else {
                bail!("expected StoreV1 BlobRef");
            };
            assert_eq!(s, store_name);

            // Stat matches plaintext length
            let meta = store
                .stat(&put.blob_ref)
                .await?
                .context("stat must return Some")?;
            assert_eq!(meta.size_bytes, payload.len() as u64);

            // Full read
            let mut full = store
                .open_range(
                    &put.blob_ref,
                    0,
                    None,
                    Some(put.size_bytes),
                    Some(&put.sha256_hex),
                )
                .await?;
            let mut got = Vec::new();
            full.reader.read_to_end(&mut got).await?;
            assert_eq!(got, payload);

            // Interior / cross-chunk range read when non-empty
            if payload.len() > 20 {
                let start = if payload.len() > chunk {
                    (chunk - 17) as u64
                } else {
                    5
                };
                let end = if payload.len() > chunk {
                    (chunk + 31) as u64
                } else {
                    14
                };
                let mut range = store
                    .open_range(
                        &put.blob_ref,
                        start,
                        Some(end),
                        Some(put.size_bytes),
                        Some(&put.sha256_hex),
                    )
                    .await?;
                assert_eq!(range.content_length, end - start + 1);
                let mut slice = Vec::new();
                range.reader.read_to_end(&mut slice).await?;
                assert_eq!(slice, payload[start as usize..=end as usize]);
            }

            // verify_blob headers-only and full
            let hdr = store
                .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), true)
                .await?;
            assert!(!hdr.full_payload_verified);
            assert_eq!(hdr.store_id, store_id);
            assert_eq!(hdr.gen_id, 1);

            let full_rep = store
                .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), false)
                .await?;
            assert!(full_rep.full_payload_verified);
            assert_eq!(full_rep.plaintext_sha256_hex, put.sha256_hex);

            // Offline recovery interop using raw ciphertext file + keys/gen-1.age
            let (hh, jj) = blob_id.shard_components();
            let ct_path = root
                .join("blobs")
                .join(&hh)
                .join(&jj)
                .join(blob_id.to_string());
            let ct_bytes = fs::read(&ct_path)?;
            let gen1_bytes = fs::read(root.join("keys/gen-1.age"))?;
            let parsed_ids = ParsedIdentities::parse(pq_id.to_string().expose_secret(), false)?;
            let (_env, gen_kek, _comm) =
                decrypt_gen_kek_envelope_bootstrap(&gen1_bytes, &parsed_ids, Some(1))?;
            let mut recovered = Vec::new();
            let info = decrypt_lcb2_reader_to_writer(
                &mut Cursor::new(ct_bytes),
                &mut recovered,
                store_id,
                *blob_id,
                |g| {
                    assert_eq!(g, 1);
                    Ok(gen_kek.clone())
                },
            )?;
            assert_eq!(recovered, payload);
            assert_eq!(info.plaintext_sha256_hex, put.sha256_hex);
        }

        // .tmp/ must have zero leaked .part files
        let leftovers: Vec<_> = fs::read_dir(root.join(".tmp"))?.collect();
        assert!(leftovers.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn interrupted_init_recovery_and_inspect_all_three_states() -> Result<()> {
        let store_name = StoreName::try_new("local_enc")?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let parsed_ids = ParsedIdentities::parse(pq_id.to_string().expose_secret(), false)?;
        let store_id = StoreId::now_v7();
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&recipient),
            RecipientPolicy::PqRequired,
        )?;

        // State 1: empty interrupted root (dirs/lock exist, neither gen-1.age nor marker exists)
        let root1 = TestTempDir::uncreated("local-enc-interrupted-empty");
        let safe1 = create_root_dir_0700_and_sync_parent(root1.path())?;
        let _ = safe1.ensure_child_dir_0700("keys")?;
        let _ = safe1.ensure_child_dir_0700("blobs")?;
        let _ = safe1.ensure_child_dir_0700(".tmp")?;
        let _ = safe1.open_or_create_lock_file_0600(MAINTENANCE_LOCK_FILE)?;
        let marker1 =
            init_local_encrypted_store(root1.path(), &store_name, store_id, &env_ct, &[]).await?;
        assert_eq!(marker1.store_id, store_id);

        // Re-running init on completed store MUST fail closed
        assert!(
            init_local_encrypted_store(root1.path(), &store_name, StoreId::now_v7(), &env_ct, &[])
                .await
                .is_err()
        );

        // State 2: envelope-only root (keys/gen-1.age exists, .lifecontext-store missing)
        let root2 = TestTempDir::uncreated("local-enc-interrupted-envelope-only");
        let safe2 = create_root_dir_0700_and_sync_parent(root2.path())?;
        let keys2 = safe2.ensure_child_dir_0700("keys")?;
        let _ = safe2.ensure_child_dir_0700("blobs")?;
        let _ = safe2.ensure_child_dir_0700(".tmp")?;
        let _ = safe2.open_or_create_lock_file_0600(MAINTENANCE_LOCK_FILE)?;
        let backend2 = LocalKeyEnvelopeBackend::new(keys2);
        let _ = backend2.create_envelope_exclusive(1, &env_ct).await?;

        // Plain init MUST fail closed without overwriting keys/gen-1.age
        assert!(
            init_local_encrypted_store(root2.path(), &store_name, StoreId::now_v7(), &env_ct, &[])
                .await
                .is_err()
        );

        // Recover-existing writes missing marker and returns original store_id + commitment
        let rec =
            recover_existing_local_encrypted_store(root2.path(), &store_name, &parsed_ids, &[])
                .await?;
        assert!(rec.marker_created);
        assert_eq!(rec.marker.store_id, store_id);
        assert_eq!(rec.commitment, commitment);

        // State 3: completed-but-unconfigured root -> inspect + idempotent recover-existing
        let insp = inspect_local_encrypted_store(root2.path(), 1, &parsed_ids).await?;
        assert_eq!(insp.envelope.store_id, store_id);
        assert_eq!(insp.commitment, commitment);
        assert_eq!(insp.marker.as_ref().map(|m| m.store_id), Some(store_id));
        let rec_again =
            recover_existing_local_encrypted_store(root2.path(), &store_name, &parsed_ids, &[])
                .await?;
        assert!(!rec_again.marker_created);
        assert_eq!(rec_again.marker.store_id, store_id);

        Ok(())
    }

    #[tokio::test]
    async fn rewrap_cas_enforces_version_and_local_qualify_passes() -> Result<()> {
        let fx = TestLocalEncFixture::open_new(
            "local-enc-rewrap",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;

        // Qualification passes on initialized store
        let qual = run_local_filesystem_qualification(&fx.root, true)?;
        assert!(qual.passed, "local-qualify failed: {qual:?}");

        // Rewrap CAS under maintenance lock
        let (backend, _lock) =
            open_local_key_envelope_backend_for_maintenance(&fx.root, &fx.store_name, fx.store_id)
                .await?;
        assert_eq!(
            backend.list_generations().await?,
            ListedGenerations {
                canonical: vec![1],
                non_canonical: vec![],
            }
        );
        let current = backend.read_envelope(1).await?;

        // Wrong expected SHA-256 must fail closed
        let wrong_ver = EnvelopeVersion::LocalSha256("0".repeat(64));
        assert!(
            backend
                .replace_envelope_cas(1, &wrong_ver, &current.bytes)
                .await
                .is_err()
        );

        // Re-encrypt to new identity + old identity and CAS-replace
        let pq_id2 = age::pq::Identity::generate();
        let rec2 = AgeRecipient::try_new(pq_id2.to_public().to_string())?;
        let parsed1 = ParsedIdentities::parse(fx.pq_id.to_string().expose_secret(), false)?;
        let (env, _kek, _comm) =
            decrypt_gen_kek_envelope_bootstrap(&current.bytes, &parsed1, Some(1))?;
        let rewrapped = encrypt_gen_kek_envelope(
            &env,
            &[fx.recipient.clone(), rec2],
            RecipientPolicy::PqRequired,
        )?;
        let new_ver = backend
            .replace_envelope_cas(1, &current.version, &rewrapped)
            .await?;
        assert_ne!(new_ver, current.version);

        // Verify new identity independently decrypts
        let parsed2 = ParsedIdentities::parse(pq_id2.to_string().expose_secret(), false)?;
        let reread = backend.read_envelope(1).await?;
        let (env2, _, _) = decrypt_gen_kek_envelope_bootstrap(&reread.bytes, &parsed2, Some(1))?;
        assert_eq!(env2.store_id, fx.store_id);

        Ok(())
    }

    #[tokio::test]
    async fn fail_closed_on_missing_marker_sha256_mismatched_store_id_and_admin_rename()
    -> Result<()> {
        let fx = TestLocalEncFixture::open_new(
            "local-enc-failclosed",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;
        let files_cfg = FilesConfig::default();

        // Missing root fails closed (serve NEVER auto-initializes)
        let missing_dir = TestTempDir::uncreated("local-enc-does-not-exist");
        let missing_cfg = LocalEncryptedConfig {
            blob_dir: missing_dir.path().to_path_buf(),
            encryption: fx.config.encryption.clone(),
        };
        assert!(
            LocalEncryptedBlobStore::open(
                StoreName::try_new("local_enc")?,
                missing_cfg,
                &files_cfg,
                &fx.identities_raw
            )
            .await
            .is_err()
        );

        // Mismatched store_id fails closed
        let mut bad_id_cfg = fx.config.clone();
        bad_id_cfg.encryption.store_id = Some(StoreId::now_v7());
        assert!(
            LocalEncryptedBlobStore::open(
                StoreName::try_new("local_enc")?,
                bad_id_cfg,
                &files_cfg,
                &fx.identities_raw
            )
            .await
            .is_err()
        );

        // Renamed store_name: AdminStore (GC) FAILS CLOSED, while runtime opener succeeds with warning
        let renamed = StoreName::try_new("renamed_store")?;
        assert!(LocalEncryptedAdminStore::open(renamed.clone(), fx.config.clone()).is_err());
        let opened_renamed = LocalEncryptedBlobStore::open(
            renamed,
            fx.config.clone(),
            &files_cfg,
            &fx.identities_raw,
        )
        .await?;
        assert_eq!(opened_renamed.marker().store_id, fx.store_id);

        // Presence of sha256 (even dangling symlink) fails closed before mutation
        let sha_root = TestTempDir::new("local-enc-has-sha256")?;
        fs::set_permissions(sha_root.path(), fs::Permissions::from_mode(0o700))?;
        symlink("/nonexistent/target", sha_root.join("sha256"))?;
        assert!(
            init_local_encrypted_store(
                sha_root.path(),
                &StoreName::try_new("local_enc")?,
                fx.store_id,
                b"dummy",
                &[],
            )
            .await
            .is_err()
        );
        assert!(!sha_root.join("keys").exists());
        assert!(!sha_root.join(".lifecontext-store").exists());

        Ok(())
    }

    #[tokio::test]
    async fn admin_store_sorted_pagination_and_tmp_orphan_sweep() -> Result<()> {
        let fx = TestLocalEncFixture::open_new(
            "local-enc-admin-page",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;

        let mut expected_refs = Vec::new();
        for i in 0..7u8 {
            let put = fx
                .store
                .put(Box::pin(Cursor::new(vec![i; 64])), 1024)
                .await?;
            expected_refs.push(put.blob_ref);
        }

        // Plant a symlink inside blobs/00/00 and verify pagination skips it
        let fake_id = BlobId::now_v7();
        let (fhh, fjj) = fake_id.shard_components();
        let shard = fx.root.join("blobs").join(&fhh).join(&fjj);
        fs::create_dir_all(&shard)?;
        fs::set_permissions(&shard, fs::Permissions::from_mode(0o700))?;
        symlink(
            fx.root.join(".lifecontext-store"),
            shard.join(fake_id.to_string()),
        )?;

        // Open identity-free AdminStore and paginate with page size 2
        let admin = LocalEncryptedAdminStore::open(fx.store_name.clone(), fx.config.clone())?;
        let mut cursor: Option<String> = None;
        let mut seen_keys = Vec::new();
        loop {
            let page = admin.list_page(cursor.as_deref(), 2).await?;
            for e in &page.entries {
                seen_keys.push(e.key.clone());
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(seen_keys.len(), 7);
        let mut sorted_keys = seen_keys.clone();
        sorted_keys.sort();
        assert_eq!(seen_keys, sorted_keys, "keys must be strictly sorted");

        // .tmp/*.part orphan sweep with dry_run, future cutoff, and zero grace
        let part_path = fx.root.join(".tmp").join("orphan.part");
        fs::write(&part_path, b"partial-ciphertext")?;
        let lock = admin.acquire_exclusive_lock().await?;

        // Cutoff in the past (file appears to have future timestamp) -> skipped even at zero grace!
        let past_cutoff = SystemTime::now() - Duration::from_secs(3600);
        let future_stats = admin
            .sweep_tmp_orphans(&lock, Duration::ZERO, past_cutoff, false)
            .await?;
        assert_eq!(future_stats.scanned, 1);
        assert_eq!(future_stats.skipped_grace, 1);
        assert_eq!(future_stats.deleted, 0);
        assert!(part_path.exists());

        // Dry run past grace -> reports would_delete without deleting
        let later_cutoff = SystemTime::now() + Duration::from_secs(7200);
        let dry_stats = admin
            .sweep_tmp_orphans(&lock, Duration::from_secs(3600), later_cutoff, true)
            .await?;
        assert_eq!(dry_stats.would_delete, 1);
        assert_eq!(dry_stats.deleted, 0);
        assert!(part_path.exists());

        // Real sweep past grace -> deletes .part file
        let real_stats = admin
            .sweep_tmp_orphans(&lock, Duration::from_secs(3600), later_cutoff, false)
            .await?;
        assert_eq!(real_stats.deleted, 1);
        assert_eq!(real_stats.freed_bytes, 18);
        assert!(!part_path.exists());

        drop(lock);
        Ok(())
    }

    #[tokio::test]
    async fn tamper_truncation_fifo_symlink_oversize_mount_replacement_and_readonly_rejected()
    -> Result<()> {
        let fx = TestLocalEncFixture::open_new(
            "local-enc-hardening",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;

        // 1. Oversize put fails with PayloadTooLarge and cleans .tmp/
        let err = fx
            .store
            .put(Box::pin(Cursor::new(vec![b'X'; 512])), 128)
            .await
            .err()
            .context("oversized put must fail")?;
        assert!(matches!(err, BlobError::PayloadTooLarge(_)));
        assert!(fs::read_dir(fx.root.join(".tmp"))?.next().is_none());

        // 2. Store a valid blob, then test tamper / truncation / extension / metadata mismatch
        let payload = b"sensitive local encrypted payload bytes 0123456789".to_vec();
        let put = fx
            .store
            .put(Box::pin(Cursor::new(payload.clone())), 4096)
            .await?;
        let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
            bail!("expected StoreV1");
        };
        let (hh, jj) = blob_id.shard_components();
        let blob_path = fx
            .root
            .join("blobs")
            .join(&hh)
            .join(&jj)
            .join(blob_id.to_string());
        let orig_ct = fs::read(&blob_path)?;

        // Mismatched expected_external_size and expected_sha256 fail closed
        assert!(
            fx.store
                .open_range(
                    &put.blob_ref,
                    0,
                    None,
                    Some(put.size_bytes + 1),
                    Some(&put.sha256_hex)
                )
                .await
                .is_err()
        );
        assert!(
            fx.store
                .open_range(
                    &put.blob_ref,
                    0,
                    None,
                    Some(put.size_bytes),
                    Some(&"0".repeat(64))
                )
                .await
                .is_err()
        );

        // Corrupted payload byte fails authentication
        let mut tampered_payload = orig_ct.clone();
        tampered_payload[0] ^= 0xFF;
        fs::write(&blob_path, &tampered_payload)?;
        assert!(
            fx.store
                .verify_blob(blob_id, Some(put.size_bytes), Some(&put.sha256_hex), false)
                .await
                .is_err()
        );

        // Corrupted footer byte fails authentication
        let mut tampered_footer = orig_ct.clone();
        let last = tampered_footer.len() - 1;
        tampered_footer[last] ^= 0xFF;
        fs::write(&blob_path, &tampered_footer)?;
        assert!(
            fx.store
                .verify_blob(blob_id, Some(put.size_bytes), Some(&put.sha256_hex), true)
                .await
                .is_err()
        );

        // Truncated file fails closed
        fs::write(&blob_path, &orig_ct[..orig_ct.len() - 10])?;
        assert!(fx.store.stat(&put.blob_ref).await.is_err());

        // Extended file fails closed
        let mut extended = orig_ct.clone();
        extended.push(0x42);
        fs::write(&blob_path, &extended)?;
        assert!(fx.store.stat(&put.blob_ref).await.is_err());

        // Restore valid ciphertext
        fs::write(&blob_path, &orig_ct)?;
        assert!(
            fx.store
                .verify_blob(blob_id, None, None, false)
                .await
                .is_ok()
        );

        // 3. Planted FIFO at blob path MUST be rejected immediately without hanging (O_NONBLOCK + fstat)
        let fifo_id = BlobId::now_v7();
        let (fhh, fjj) = fifo_id.shard_components();
        let fifo_hh = fx.root.join("blobs").join(&fhh);
        let fifo_shard = fifo_hh.join(&fjj);
        fs::create_dir_all(&fifo_shard)?;
        fs::set_permissions(&fifo_hh, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&fifo_shard, fs::Permissions::from_mode(0o700))?;
        let fifo_path = fifo_shard.join(fifo_id.to_string());
        let mkfifo_status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()?;
        if mkfifo_status.success() {
            let fifo_ref = BlobRef::StoreV1 {
                store: fx.store_name.clone(),
                blob_id: fifo_id,
            };
            let fifo_err = fx
                .store
                .open_range(&fifo_ref, 0, None, None, None)
                .await
                .err()
                .context("FIFO must be rejected")?;
            assert!(matches!(fifo_err, BlobError::Forbidden(_)));
        }

        // 4. LegacyReadOnly policy rejects puts
        let mut ro_cfg = fx.config.clone();
        ro_cfg.encryption.recipient_policy = RecipientPolicy::LegacyReadOnly;
        let ro_store = LocalEncryptedBlobStore::open(
            fx.store_name.clone(),
            ro_cfg,
            &FilesConfig::default(),
            &fx.identities_raw,
        )
        .await?;
        let ro_err = ro_store
            .put(Box::pin(Cursor::new(b"nope".to_vec())), 1024)
            .await
            .err()
            .context("LegacyReadOnly must reject writes")?;
        assert!(matches!(ro_err, BlobError::Forbidden(_)));

        // 5. Mount-aware verify_health detects replaced directory inode
        fx.store.verify_health()?;
        let moved = TestTempDir::uncreated("local-enc-hardening-moved");
        fs::rename(&fx.root, moved.path())?;
        fs::create_dir_all(&fx.root)?;
        fs::set_permissions(&fx.root, fs::Permissions::from_mode(0o700))?;
        fs::copy(
            moved.join(LOCAL_STORE_MARKER_FILE),
            fx.root.join(LOCAL_STORE_MARKER_FILE),
        )?;
        assert!(
            fx.store.verify_health().is_err(),
            "verify_health must fail when mount/inode changes even with identical marker"
        );

        // 6. Pre-init local-qualify on nonexistent root passes and leaves it clean
        let preinit = TestTempDir::uncreated("local-enc-preinit-qualify");
        let report = run_local_filesystem_qualification(preinit.path(), true)?;
        assert!(report.passed, "pre-init qualify failed: {report:?}");
        assert!(!preinit.path().exists());

        Ok(())
    }

    #[tokio::test]
    async fn local_qualify_probes_tmp_to_blobs_shard_and_cleans_up_artifacts() -> Result<()> {
        let fx = TestLocalEncFixture::open_new(
            "local-enc-qualify-cross",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;

        let report = run_local_filesystem_qualification(&fx.root, true)?;
        assert!(report.passed, "local-qualify failed: {report:?}");

        let blobs_check = report
            .checks
            .iter()
            .find(|c| c.name == "atomic_publish_blobs_and_fsync")
            .context("missing atomic_publish_blobs_and_fsync check")?;
        assert!(blobs_check.passed);
        assert!(
            blobs_check.detail.contains(".tmp")
                && blobs_check.detail.contains("blobs/.qualify-shard-"),
            "expected .tmp -> blobs/.qualify-shard- probe detail, got: {}",
            blobs_check.detail
        );

        let keys_check = report
            .checks
            .iter()
            .find(|c| c.name == "atomic_publish_keys_and_fsync")
            .context("missing atomic_publish_keys_and_fsync check")?;
        assert!(keys_check.passed);
        assert!(
            keys_check.detail.contains("keys"),
            "expected keys probe detail, got: {}",
            keys_check.detail
        );

        // Zero leftover qualification artifacts in root, .tmp/, blobs/, or keys/.
        for dir in [
            &fx.root,
            &fx.root.join(".tmp"),
            &fx.root.join("blobs"),
            &fx.root.join("keys"),
        ] {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                assert!(
                    !name.contains("qualify"),
                    "leftover qualification artifact {name:?} in {}",
                    dir.display()
                );
            }
        }

        // Non-root: read-only blobs/ fails atomic_publish_blobs_and_fsync while still cleaning up.
        {
            use std::os::unix::fs::MetadataExt as _;
            if fs::metadata(&fx.root)?.uid() != 0 {
                let blobs_dir = fx.root.join("blobs");
                fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o500))?;
                let ro_report = run_local_filesystem_qualification(&fx.root, true)?;
                fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700))?;
                assert!(!ro_report.passed);
                let failed_blobs = ro_report
                    .checks
                    .iter()
                    .find(|c| c.name == "atomic_publish_blobs_and_fsync")
                    .context("missing blobs check")?;
                assert!(!failed_blobs.passed);
                assert!(fs::read_dir(fx.root.join(".tmp"))?.next().is_none());
                for entry in fs::read_dir(&fx.root)? {
                    let name = entry?.file_name().to_string_lossy().to_string();
                    assert!(
                        !name.starts_with(".qualify-probe-"),
                        "leftover probe dir {name:?} after failed blobs check"
                    );
                }
            }
        }

        Ok(())
    }

    #[tokio::test]
    async fn maintenance_mutations_fail_closed_after_exclusive_lock_dropped() -> Result<()> {
        let fx = TestLocalEncFixture::open_new(
            "local-enc-lock-bound",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;
        let put = fx
            .store
            .put(Box::pin(Cursor::new(b"lock-bound-blob".to_vec())), 1024)
            .await?;

        // 1. LocalEncryptedAdminStore::delete_batch requires an active exclusive lock.
        let admin = LocalEncryptedAdminStore::open(fx.store_name.clone(), fx.config.clone())?;
        assert!(
            admin
                .delete_batch(std::slice::from_ref(&put.blob_ref))
                .await
                .is_err(),
            "delete_batch without acquiring exclusive lock must fail closed"
        );
        let admin_lock = admin.acquire_exclusive_lock().await?;
        drop(admin_lock);
        assert!(
            admin
                .delete_batch(std::slice::from_ref(&put.blob_ref))
                .await
                .is_err(),
            "delete_batch after dropping exclusive lock must fail closed"
        );

        // 2. LocalKeyEnvelopeBackend opened for maintenance releases lock immediately when idle
        //    and fails closed if mutated after the guard is dropped.
        let (backend, maint_lock) =
            open_local_key_envelope_backend_for_maintenance(&fx.root, &fx.store_name, fx.store_id)
                .await?;
        let current = backend.read_envelope(1).await?;
        drop(maint_lock);

        // Dropping maint_lock while backend is idle must release flock immediately.
        let reacquired = admin
            .acquire_exclusive_lock_with_timeout(Duration::from_secs(1))
            .await?;
        drop(reacquired);

        assert!(
            backend
                .replace_envelope_cas(1, &current.version, &current.bytes)
                .await
                .is_err(),
            "replace_envelope_cas after dropping maintenance lock must fail closed"
        );

        Ok(())
    }

    #[tokio::test]
    async fn init_and_recover_enforce_post_open_stage2_overlap_checks() -> Result<()> {
        let base = TestTempDir::new("local-enc-post-open-init-recover")?;
        let sibling_root = base.join("sibling_cas");
        fs::create_dir_all(&sibling_root)?;
        fs::set_permissions(&sibling_root, fs::Permissions::from_mode(0o755))?;

        let pq_id = age::pq::Identity::generate();
        let rec = AgeRecipient::try_new_pq(pq_id.to_public().to_string())?;
        let parsed_ids = ParsedIdentities::parse(pq_id.to_string().expose_secret(), false)?;
        let enc_name = StoreName::try_new("local_enc")?;
        let sib_name = StoreName::try_new("local")?;
        let store_id = StoreId::now_v7();
        let (env, _kek, _commit) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(&env, &[rec], RecipientPolicy::PqRequired)?;

        // 1. Newly created target nested inside a sibling store fails post-open validation
        //    without creating keys/, blobs/, .tmp/, .maintenance.lock, or .lifecontext-store.
        let nested_new = sibling_root.join("nested_new");
        let err_new = init_local_encrypted_store(
            &nested_new,
            &enc_name,
            store_id,
            &env_ct,
            &[(sib_name.clone(), sibling_root.clone())],
        )
        .await
        .err()
        .context("nested newly created target must fail post-open overlap check")?;
        assert!(
            format!("{err_new:#}").contains("post-open overlap check failed"),
            "unexpected error: {err_new:#}"
        );
        assert!(
            !nested_new.exists(),
            "failed post-open check must remove newly created empty leaf dir"
        );

        // 2. Existing non-0700 target aliasing a sibling store fails post-open validation
        //    BEFORE chmodding or creating store artifacts.
        let err_existing = init_local_encrypted_store(
            &sibling_root,
            &enc_name,
            store_id,
            &env_ct,
            &[(sib_name.clone(), sibling_root.clone())],
        )
        .await
        .err()
        .context("existing overlapping target must fail post-open overlap check")?;
        assert!(
            format!("{err_existing:#}").contains("post-open overlap check failed"),
            "unexpected error: {err_existing:#}"
        );
        assert_eq!(
            fs::metadata(&sibling_root)?.permissions().mode() & 0o777,
            0o755,
            "overlapping sibling directory permissions must not be mutated"
        );
        assert!(!sibling_root.join("keys").exists());
        assert!(!sibling_root.join(LOCAL_STORE_MARKER_FILE).exists());

        // 3. Disjoint newly created and existing targets succeed with sibling roots passed.
        let disjoint_new = base.join("disjoint_new");
        let m1 = init_local_encrypted_store(
            &disjoint_new,
            &enc_name,
            store_id,
            &env_ct,
            &[(sib_name.clone(), sibling_root.clone())],
        )
        .await?;
        assert_eq!(m1.store_id, store_id);

        let disjoint_existing = base.join("disjoint_existing");
        fs::create_dir_all(&disjoint_existing)?;
        fs::set_permissions(&disjoint_existing, fs::Permissions::from_mode(0o755))?;
        let m2 = init_local_encrypted_store(
            &disjoint_existing,
            &enc_name,
            store_id,
            &env_ct,
            &[(sib_name.clone(), sibling_root.clone())],
        )
        .await?;
        assert_eq!(m2.store_id, store_id);
        assert_eq!(
            fs::metadata(&disjoint_existing)?.permissions().mode() & 0o777,
            0o700
        );

        // 4. `recover_existing_local_encrypted_store` rejects an envelope-only
        //    root that overlaps a sibling (including via symlinked parent) BEFORE creating
        //    blobs/, .tmp/, .maintenance.lock, or .lifecontext-store.
        let env_only = base.join("env_only");
        fs::create_dir_all(env_only.join("keys"))?;
        fs::set_permissions(&env_only, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(env_only.join("keys"), fs::Permissions::from_mode(0o700))?;
        fs::write(env_only.join("keys/gen-1.age"), &env_ct)?;
        fs::set_permissions(
            env_only.join("keys/gen-1.age"),
            fs::Permissions::from_mode(0o600),
        )?;
        let parent_alias = base.join("parent_alias");
        symlink(base.path(), &parent_alias)?;

        let err_recover = recover_existing_local_encrypted_store(
            &parent_alias.join("env_only"),
            &enc_name,
            &parsed_ids,
            &[(sib_name.clone(), env_only.clone())],
        )
        .await
        .err()
        .context("overlapping recover target must fail post-open overlap check")?;
        assert!(
            format!("{err_recover:#}").contains("post-open overlap check failed"),
            "unexpected recover error: {err_recover:#}"
        );
        assert!(!env_only.join(LOCAL_STORE_MARKER_FILE).exists());
        assert!(!env_only.join("blobs").exists());
        assert!(!env_only.join(".tmp").exists());
        assert!(!env_only.join(MAINTENANCE_LOCK_FILE).exists());

        // 5. Recovery succeeds when sibling roots are disjoint.
        let rec_ok = recover_existing_local_encrypted_store(
            &env_only,
            &enc_name,
            &parsed_ids,
            &[(sib_name, sibling_root)],
        )
        .await?;
        assert!(rec_ok.marker_created);
        assert_eq!(rec_ok.envelope.store_id, store_id);
        assert!(env_only.join(LOCAL_STORE_MARKER_FILE).exists());

        Ok(())
    }

    #[tokio::test]
    async fn put_cancellation_unlinks_staging_and_holds_shared_lock_until_blocking_publish_exits()
    -> Result<()> {
        let fx = TestLocalEncFixture::open_new(
            "local-enc-put-cancel-lock",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;
        let (gen_id, gen_kek) = resolve_write_gen_kek(
            fx.store.store_name(),
            fx.store.store_config().encryption.recipient_policy,
            fx.store.key_runtime(),
            None,
        )?;
        let admin = fx.store.admin_store()?;

        // 1. Holding an exclusive maintenance lock MUST fail `put` closed before publishing.
        let excl = fx.store.acquire_exclusive_lock().await?;
        let put_err = fx
            .store
            .put(
                Box::pin(Cursor::new(b"blocked-by-exclusive".to_vec())),
                1024,
            )
            .await;
        assert!(
            put_err.is_err(),
            "put must fail closed while exclusive maintenance lock is held"
        );
        drop(excl);
        assert!(
            admin.list_page(None, 10).await?.entries.is_empty(),
            "failed put must not publish any blob"
        );
        assert!(
            fs::read_dir(fx.root.join(".tmp"))?.next().is_none(),
            "failed put must not leave .part staging files behind"
        );

        // 2. Cancelling the outer `put` future (and dropping caller's shared write lock) while
        //    the detached blocking publish holds its shared lock right BEFORE `publish_no_replace`:
        //    - exclusive maintenance CANNOT acquire `.maintenance.lock` while blocking task runs;
        //    - outer `tmp_guard` immediately unlinks `.part` on cancellation so the detached task
        //      cannot publish an orphaned blob;
        //    - once the detached task finishes, exclusive maintenance immediately succeeds.
        let caller_write_lock = fx.store.acquire_write_lock().await?;
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let store_for_task = fx.store.clone();
        let kek_for_task = gen_kek.clone();
        let task = tokio::spawn(async move {
            struct NotifyDone(Option<tokio::sync::oneshot::Sender<()>>);
            impl Drop for NotifyDone {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.send(());
                    }
                }
            }
            let done_guard = NotifyDone(Some(done_tx));
            let hooks = PutPublishTestHooks {
                after_lock_before_publish: Some(Box::new(move || {
                    let _done_guard = done_guard;
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                })),
                after_publish_before_unlock: None,
            };
            store_for_task
                .put_with_resolved_gen_inner(
                    Box::pin(Cursor::new(b"cancelled-before-publish".to_vec())),
                    1024,
                    gen_id,
                    kek_for_task,
                    hooks,
                )
                .await
        });

        entered_rx
            .await
            .context("blocking publish task did not reach pre-publish barrier")?;

        // Simulate request timeout/cancellation: abort outer future + drop caller's write lock.
        task.abort();
        let _ = task.await;
        drop(caller_write_lock);

        // Outer `tmp_guard` must have unlinked `.part` upon cancellation.
        assert!(
            fs::read_dir(fx.root.join(".tmp"))?.next().is_none(),
            "outer cancellation must unlink staged .part file immediately"
        );

        // Exclusive maintenance lock MUST STILL BE BLOCKED by the detached blocking publish fd!
        assert!(
            fx.store
                .acquire_exclusive_lock_with_timeout(Duration::from_millis(60))
                .await
                .is_err(),
            "exclusive maintenance lock must not overlap detached blocking publish"
        );

        // Release the blocking task and wait for its closure to finish and release `_publish_lock`.
        release_tx
            .send(())
            .map_err(|e| anyhow::anyhow!("failed releasing pre-publish barrier: {e}"))?;
        done_rx
            .await
            .context("pre-publish barrier cleanup did not complete")?;

        // Wait briefly for the blocking closure to unwind after dropping `done_guard` and verify
        // exclusive maintenance lock now succeeds cleanly, with ZERO blobs published.
        let excl_after = fx
            .store
            .acquire_exclusive_lock_with_timeout(Duration::from_secs(2))
            .await?;
        drop(excl_after);
        assert!(
            admin.list_page(None, 10).await?.entries.is_empty(),
            "cancelled put before publish must not publish any blob"
        );
        assert!(
            fs::read_dir(fx.root.join(".tmp"))?.next().is_none(),
            "cancelled put must leave .tmp/ empty"
        );

        // 3. Cancelling the outer `put` future (and dropping caller's shared write lock) mid-publish
        //    AFTER `publish_no_replace_and_sync` has run, before blocking closure returns:
        //    exclusive maintenance MUST STILL BE BLOCKED until the blocking closure exits!
        let caller_write_lock2 = fx.store.acquire_write_lock().await?;
        let (entered2_tx, entered2_rx) = tokio::sync::oneshot::channel::<()>();
        let (release2_tx, release2_rx) = std::sync::mpsc::channel::<()>();

        let store_for_task2 = fx.store.clone();
        let kek_for_task2 = gen_kek.clone();
        let task2 = tokio::spawn(async move {
            let hooks = PutPublishTestHooks {
                after_lock_before_publish: None,
                after_publish_before_unlock: Some(Box::new(move || {
                    let _ = entered2_tx.send(());
                    let _ = release2_rx.recv();
                })),
            };
            store_for_task2
                .put_with_resolved_gen_inner(
                    Box::pin(Cursor::new(b"cancelled-mid-publish".to_vec())),
                    1024,
                    gen_id,
                    kek_for_task2,
                    hooks,
                )
                .await
        });

        entered2_rx
            .await
            .context("blocking publish task did not reach post-publish barrier")?;

        task2.abort();
        let _ = task2.await;
        drop(caller_write_lock2);

        assert!(
            fx.store
                .acquire_exclusive_lock_with_timeout(Duration::from_millis(60))
                .await
                .is_err(),
            "exclusive maintenance lock must not overlap mid-publish blocking task"
        );

        release2_tx
            .send(())
            .map_err(|e| anyhow::anyhow!("failed releasing post-publish barrier: {e}"))?;

        let excl_after2 = fx
            .store
            .acquire_exclusive_lock_with_timeout(Duration::from_secs(2))
            .await?;
        drop(excl_after2);

        Ok(())
    }

    #[tokio::test]
    async fn local_list_generations_records_non_regular_canonical_names_in_non_canonical()
    -> Result<()> {
        let fx = TestLocalEncFixture::open_new(
            "local-enc-list-nonreg",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;

        // Create a directory and a symlink with canonical `gen-<N>.age` names inside `keys/`.
        fs::create_dir(fx.root.join("keys/gen-9.age"))?;
        symlink("/nonexistent/gen-12.age", fx.root.join("keys/gen-12.age"))?;

        let backend = fx.store.key_envelope_backend();
        let listed = backend.list_generations().await?;
        assert_eq!(listed.canonical, vec![1]);
        assert_eq!(
            listed.non_canonical,
            vec![
                "gen-12.age (non-regular)".to_string(),
                "gen-9.age (non-regular)".to_string(),
            ]
        );
        Ok(())
    }
}
