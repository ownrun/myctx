use std::io::{ErrorKind, Read as _, Seek as _, SeekFrom};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};
use myctx_config::{FilesConfig, LocalEncryptedConfig};
use myctx_types::blob::{
    BlobDeleteBatchResult, BlobError, BlobListEntry, BlobListPage, BlobMeta, BlobPutResult,
    BlobRef, BoxFuture, LCB2_FOOTER_BYTES,
};
use myctx_types::{BlobId, StoreId, StoreName};
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncSeekExt as _};
use zeroize::Zeroizing;

use super::envelopes::LocalKeyEnvelopeBackend;
use super::gc::{
    LocalEncryptedGcStore, delete_local_encrypted_blob_sync,
    delete_local_encrypted_blobs_batch_sync, list_local_encrypted_blobs_page_sync,
};
use super::marker::{LocalStoreMarker, read_and_validate_marker};
use crate::blob_store::{BlobRangeStream, BlobStore, BlobStoreGc};
use crate::crypto::{AuthenticatedLcb2Footer, StoreKeyRuntime, plan_lcb2_range};
use crate::encrypted_store::{extract_encrypted_blob_id, resolve_write_gen_kek};
use crate::layout::check_local_encrypted_no_cas_artifacts;
use crate::lcb2_codec::{
    VerifiedBlobReport, build_lcb2_decrypt_stream, decrypt_small_lcb2_to_range_stream,
    encrypt_lcb2_stream_to_writer, open_and_validate_lcb2_footer,
    open_runtime_from_envelope_backend, verify_lcb2_blob_with_footer,
};
use crate::safe_fs::{
    DEFAULT_LOCK_TIMEOUT, DirIdentity, MAINTENANCE_LOCK_FILE, PublishMethod, SafeDir,
    StoreLockGuard, StoreLockMode, acquire_store_lock, checked_stat_effective_timestamp,
    invalid_timestamp_sentinel, sync_fd, try_acquire_shared_store_lock_sync,
};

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
pub struct PutPublishTestHooks {
    pub after_lock_before_publish: Option<Box<dyn FnOnce() + Send>>,
    pub after_publish_before_unlock: Option<Box<dyn FnOnce() + Send>>,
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
/// `.myctx-store` marker validation).
pub fn open_verified_local_root(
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

/// The checked folders of an initialized encrypted local store. Opening them changes nothing.
pub struct LocalEncryptedDirs {
    pub root: SafeDir,
    pub marker: LocalStoreMarker,
    pub keys: SafeDir,
    pub blobs: SafeDir,
    pub tmp: SafeDir,
}

impl LocalEncryptedDirs {
    pub fn open(store_name: &StoreName, store_config: &LocalEncryptedConfig) -> Result<Self> {
        let (root, marker) = open_verified_local_root(
            &store_config.blob_dir,
            store_name,
            store_config.encryption.require_store_id()?,
            false,
            &format!(
                "encrypted local store {store_name:?} root {} is missing, symlinked, or not mode 0700 \
                 (serve never auto-initializes encrypted stores; run `myctx keys --store {store_name} init`)",
                store_config.blob_dir.display(),
            ),
        )?;
        let keys = root.open_child_dir("keys", true).with_context(|| {
            format!("encrypted local store {store_name:?} missing 0700 keys/ directory")
        })?;
        let blobs = root.open_child_dir("blobs", true).with_context(|| {
            format!("encrypted local store {store_name:?} missing 0700 blobs/ directory")
        })?;
        // A backup does not contain the last two.
        let tmp = root.open_child_dir(".tmp", true).with_context(|| {
            format!(
                "encrypted local store {store_name:?} missing 0700 .tmp/ directory (after a restore, \
                 recreate it empty while stopped, owned by the service account)"
            )
        })?;
        root.open_existing_lock_file(MAINTENANCE_LOCK_FILE, false)
            .with_context(|| {
                format!(
                    "encrypted local store {store_name:?} missing or invalid {MAINTENANCE_LOCK_FILE} (after a \
                     restore, recreate it empty with mode 0600 while stopped, owned by the service account)"
                )
            })?;
        Ok(Self {
            root,
            marker,
            keys,
            blobs,
            tmp,
        })
    }
}

impl LocalEncryptedBlobStore {
    /// Open an already-initialized encrypted local store (NEVER auto-initializes or sweeps `.tmp/`).
    ///
    /// - Fails closed before any mutation if `sha256` exists, if `<blob_dir>` is missing/symlink/
    ///   permissive, or if `.myctx-store` is missing or has a mismatched `store_id`.
    /// - Eagerly decrypts and constant-time commitment-verifies every generation in
    ///   `store_config.encryption.generations`, then immediately drops & zeroizes private identities.
    pub async fn open(
        store_name: StoreName,
        store_config: LocalEncryptedConfig,
        files_config: &FilesConfig,
        identities_raw: &SecretString,
    ) -> Result<Self> {
        let LocalEncryptedDirs {
            root: root_dir,
            marker,
            keys: keys_dir,
            blobs: blobs_dir,
            tmp: tmp_dir,
        } = LocalEncryptedDirs::open(&store_name, &store_config)?;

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
    /// `(st_dev, st_ino)` matches the pinned boot descriptor and confirms `.myctx-store` is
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

    /// Construct an identity-free [`LocalEncryptedGcStore`] handle for this store.
    pub fn gc_store(&self) -> Result<LocalEncryptedGcStore> {
        LocalEncryptedGcStore::open(self.store_name.clone(), self.store_config.clone())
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

            let total_ct_len = u64::try_from(st.st_size).map_err(|_out_of_range| {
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

impl BlobStoreGc for LocalEncryptedBlobStore {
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
        blobs: &[BlobListEntry],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
        let blobs_dir = self.blobs_dir.clone();
        let store_name = self.store_name.clone();
        let blobs: Vec<BlobRef> = blobs.iter().map(|b| b.blob_ref.clone()).collect();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                delete_local_encrypted_blobs_batch_sync(&blobs_dir, &store_name, &blobs)
            })
            .await
            .map_err(|e| BlobError::Internal(anyhow::anyhow!("delete_batch task failed: {e}")))?
        })
    }
}

#[cfg(test)]
pub async fn put_with_resolved_gen_for_test(
    store: &LocalEncryptedBlobStore,
    reader: Pin<Box<dyn AsyncRead + Send>>,
    max_bytes: u64,
    gen_id: u32,
    gen_kek: Zeroizing<[u8; 32]>,
    hooks: PutPublishTestHooks,
) -> Result<BlobPutResult, BlobError> {
    store
        .put_with_resolved_gen_inner(reader, max_bytes, gen_id, gen_kek, hooks)
        .await
}
