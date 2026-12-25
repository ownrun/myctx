use std::fs;
use std::io::{ErrorKind, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use myctx_types::blob::{
    BlobDeleteBatchResult, BlobEntry, BlobError, BlobListEntry, BlobListPage, BlobMeta,
    BlobPutResult, BlobRef, BoxFuture, is_valid_sha256_hex,
};
use myctx_types::validated::Sha256Hex;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;

use crate::safe_fs::{
    SafeDir, check_local_plaintext_no_encrypted_artifacts, checked_metadata_effective_timestamp,
    invalid_timestamp_sentinel,
};

/// Chunk size for streaming uploads to `.tmp/` (`64 KiB` keeps RAM O(1)).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Stale partial upload files in `.tmp/*.part` older than 1 hour are swept on startup.
const STALE_PART_MAX_AGE: Duration = Duration::from_secs(3600);

/// Platform `O_NOFOLLOW` flag so blob reads never traverse symlinks (no `libc` dependency needed).
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "ios"))]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(not(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "ios",
    target_os = "linux"
)))]
const O_NOFOLLOW: i32 = 0;

/// Opened byte range stream over a server-managed blob.
pub struct BlobRangeStream {
    pub reader: Pin<Box<dyn AsyncRead + Send>>,
    pub total_size: u64,
    pub start: u64,
    pub end_inclusive: u64,
    pub content_length: u64,
}

/// Server-owned blob storage interface supporting local `blob:sha256/*` and named `store:<name>/v1/*` backends.
pub trait BlobStore: Send + Sync {
    /// Stream plaintext bytes into the target store (for `StoreRegistry`, writes to `default_store`).
    fn put(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, BlobError>>;

    /// Open a managed blob for full or HTTP `Range` streaming.
    ///
    /// `expected_external_size` (plaintext `L_p` from `vault.files.external_size_bytes`) and
    /// `expected_sha256` (`vault.files.checksum`) allow encrypted S3 stores to target the exact
    /// 160-byte EOF footer offset and authenticate plaintext length and SHA-256 digest.
    fn open_range(
        &self,
        blob_ref: &BlobRef,
        start: u64,
        end_inclusive: Option<u64>,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>>;

    /// Open a full-span verified stream (`0..EOF`) authenticating the complete plaintext against
    /// `expected_external_size` and `expected_sha256`.
    fn open_verified_full(
        &self,
        blob_ref: &BlobRef,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>> {
        self.open_range(blob_ref, 0, None, expected_external_size, expected_sha256)
    }

    /// Stat a single blob without reading its payload (returns `None` if absent).
    fn stat(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, BlobError>>;

    /// Delete an unreferenced blob (used exclusively by offline CLI / GC, NEVER on active files).
    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>>;
}

/// Garbage-collection interface: paginated blob enumeration and batched cleanup (offline CLI only).
pub trait BlobStoreGc: Send + Sync {
    /// Enumerate one page of blobs (never buffers unbounded key lists in memory).
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, BlobError>>;

    /// Delete a batch of unreferenced blobs and report deleted vs failed references.
    fn delete_batch(
        &self,
        blobs: &[BlobRef],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>>;
}

/// Server-owned local filesystem content-addressed blob store (`<root>/sha256/<hh>/<jj>/<64-hex>`).
#[derive(Debug, Clone)]
pub struct LocalPlaintextBlobStore {
    root: PathBuf,
    #[cfg(unix)]
    root_dir: SafeDir,
    read_only: bool,
}

impl LocalPlaintextBlobStore {
    /// Open (creating if missing) `<root>/sha256` and `<root>/.tmp` with `0700` permissions,
    /// and sweep stale `.tmp/*.part` files older than 1 hour.
    ///
    /// Executes pre-mutation `lstat` downgrade checks BEFORE creating any directory, changing
    /// permissions, or sweeping `.tmp/`, failing closed if `.myctx-store`, `keys`, or
    /// `blobs` exists (including dangling symlinks).
    pub fn open(root: PathBuf) -> Result<Self> {
        check_local_plaintext_no_encrypted_artifacts(&root)?;
        ensure_dir_0700(&root)?;
        #[cfg(unix)]
        let root_dir = SafeDir::open_root(&root, true).with_context(|| {
            format!("failed pinning local CAS root directory {}", root.display())
        })?;
        ensure_dir_0700(&root.join("sha256"))?;
        let tmp_dir = root.join(".tmp");
        ensure_dir_0700(&tmp_dir)?;
        sweep_stale_tmp_parts(&tmp_dir, STALE_PART_MAX_AGE)?;
        Ok(Self {
            root,
            #[cfg(unix)]
            root_dir,
            read_only: false,
        })
    }

    /// Open an existing local CAS root strictly read-only WITHOUT creating directories, changing
    /// permissions, or sweeping `.tmp/*.part`.
    ///
    /// Enforces [`check_local_plaintext_no_encrypted_artifacts`] before opening and rejects all write
    /// or delete calls (`put`, `delete`, `delete_batch`).
    pub fn open_readonly(root: PathBuf) -> Result<Self> {
        Self::open_existing_inner(root, true)
    }

    /// Open an existing local CAS root for offline GC without creating directories,
    /// changing permissions, or sweeping `.tmp/*.part` prior to PostgreSQL validation.
    pub fn open_existing_for_gc(root: PathBuf) -> Result<Self> {
        Self::open_existing_inner(root, false)
    }

    fn open_existing_inner(root: PathBuf, read_only: bool) -> Result<Self> {
        check_local_plaintext_no_encrypted_artifacts(&root)?;
        #[cfg(unix)]
        let root_dir = SafeDir::open_root(&root, false).with_context(|| {
            format!(
                "failed opening existing local CAS root directory {}",
                root.display()
            )
        })?;
        #[cfg(not(unix))]
        {
            let meta = fs::symlink_metadata(&root).with_context(|| {
                format!(
                    "failed inspecting existing local CAS root directory {}",
                    root.display()
                )
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                anyhow::bail!(
                    "local CAS root {} is not a regular directory",
                    root.display()
                );
            }
        }
        Ok(Self {
            root,
            #[cfg(unix)]
            root_dir,
            read_only,
        })
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Mount-aware readiness check for `/readyz` (RFC 0008 Section 6.3): verifies `<root>` still maps
    /// to the pinned `(st_dev, st_ino)` opened at boot and contains no encrypted-store artifacts.
    pub fn verify_health(&self) -> Result<()> {
        #[cfg(unix)]
        self.root_dir.verify_mount_identity()?;
        check_local_plaintext_no_encrypted_artifacts(&self.root)?;
        Ok(())
    }

    fn sha256_dir(&self) -> PathBuf {
        self.root.join("sha256")
    }

    fn tmp_dir(&self) -> PathBuf {
        self.root.join(".tmp")
    }

    /// Construct `<root>/sha256/<hh>/<jj>/<hex>` strictly from a validated 64-char lowercase hex hash.
    fn blob_path(&self, sha256_hex: &str) -> Result<PathBuf, BlobError> {
        if !is_valid_sha256_hex(sha256_hex) {
            return Err(BlobError::BadRequest(
                "Invalid blob digest format.".to_string(),
            ));
        }
        Ok(self
            .sha256_dir()
            .join(&sha256_hex[0..2])
            .join(&sha256_hex[2..4])
            .join(sha256_hex))
    }

    fn extract_local_sha256(blob_ref: &BlobRef) -> Result<&str, BlobError> {
        match blob_ref {
            BlobRef::LocalSha256(sha) => Ok(sha.as_str()),
            BlobRef::StoreV1 { store, .. } => Err(BlobError::BadRequest(format!(
                "Remote store blob reference ({store}) cannot be served by LocalPlaintextBlobStore."
            ))),
        }
    }

    /// Enumerate all local blobs on disk (helper retained for local filesystem tooling/tests).
    pub async fn list_all_local(&self) -> Result<Vec<BlobEntry>, BlobError> {
        let sha_root = self.sha256_dir();
        let entries = tokio::task::spawn_blocking(move || scan_blobs_sync(&sha_root))
            .await
            .map_err(|e| BlobError::Internal(anyhow::anyhow!("blob scan task failed: {e}")))??;
        Ok(entries)
    }
}

/// RAII cleanup guard ensuring `.tmp/<uuid>.part` files are deleted even on client disconnect,
/// timeout cancellation, or panic.
struct TempPartGuard {
    path: Option<PathBuf>,
}

impl TempPartGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }

    async fn cleanup(&mut self) {
        // Keep the path armed until the asynchronous unlink finishes in case of cancellation.
        if let Some(path) = &self.path
            && let Err(err) = tokio::fs::remove_file(path).await
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %err, "failed to remove temporary blob");
        }
        self.disarm();
    }
}

impl Drop for TempPartGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take()
            && let Err(err) = std::fs::remove_file(path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %err, "failed to clean up temporary path");
        }
    }
}

impl BlobStore for LocalPlaintextBlobStore {
    fn put(
        &self,
        mut reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, BlobError>> {
        Box::pin(async move {
            if self.read_only {
                return Err(BlobError::Forbidden(
                    "LocalPlaintextBlobStore was opened read-only and cannot accept writes."
                        .to_string(),
                ));
            }
            let tmp_path = self.tmp_dir().join(format!("{}.part", Uuid::now_v7()));

            // Open exclusive temp file with 0600 permissions
            let mut opts = tokio::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o600);
            }
            let mut tmp_file = opts.open(&tmp_path).await.map_err(BlobError::Io)?;
            let mut tmp_guard = TempPartGuard::new(tmp_path.clone());

            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
            let mut total_bytes: u64 = 0;

            let write_res: Result<(), BlobError> = async {
                loop {
                    let n = reader.read(&mut buf).await.map_err(BlobError::Io)?;
                    if n == 0 {
                        break;
                    }
                    total_bytes = total_bytes.checked_add(n as u64).ok_or_else(|| {
                        BlobError::PayloadTooLarge("File exceeds maximum size.".into())
                    })?;
                    if total_bytes > max_bytes {
                        return Err(BlobError::PayloadTooLarge(format!(
                            "File exceeds maximum allowed size of {max_bytes} bytes."
                        )));
                    }
                    hasher.update(&buf[..n]);
                    tmp_file.write_all(&buf[..n]).await.map_err(BlobError::Io)?;
                }
                tmp_file.flush().await.map_err(BlobError::Io)?;
                tmp_file.sync_all().await.map_err(BlobError::Io)?;
                Ok(())
            }
            .await;

            drop(tmp_file);
            if let Err(err) = write_res {
                tmp_guard.cleanup().await;
                return Err(err);
            }

            let digest = hasher.finalize();
            let sha_validated = Sha256Hex::try_new(encode_hex_lower(&digest)).map_err(|e| {
                BlobError::Internal(anyhow::anyhow!("invalid computed sha256 hex: {e}"))
            })?;
            let blob_ref = BlobRef::LocalSha256(sha_validated.clone());
            let final_path = self.blob_path(sha_validated.as_str())?;

            let level1 = self.sha256_dir().join(&sha_validated.as_str()[0..2]);
            let level2 = level1.join(&sha_validated.as_str()[2..4]);
            if let Err(err) = ensure_shard_dirs_async(&level1, &level2).await {
                tmp_guard.cleanup().await;
                return Err(err);
            }

            // Atomically publish via hard_link (never overwrites existing immutable blob).
            // `AlreadyExists` means a CAS entry already exists at `final_path`; verify its actual
            // size and SHA-256 on disk before accepting deduplication so a damaged CAS file can
            // never be silently committed.
            let publish_res = match tokio::fs::hard_link(&tmp_path, &final_path).await {
                Ok(()) => {
                    sync_dir_async(level2).await?;
                    Ok(())
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    verify_existing_local_blob(&final_path, total_bytes, sha_validated.as_str())
                        .await
                }
                Err(e) if e.kind() == ErrorKind::Unsupported => {
                    // Fallback on filesystems without hard links
                    tokio::fs::rename(&tmp_path, &final_path)
                        .await
                        .map_err(BlobError::Io)?;
                    tmp_guard.disarm();
                    sync_dir_async(level2).await?;
                    return Ok(BlobPutResult {
                        blob_ref,
                        sha256_hex: sha_validated,
                        size_bytes: total_bytes,
                        stored_size_bytes: None,
                    });
                }
                Err(e) => Err(BlobError::Io(e)),
            };

            tmp_guard.cleanup().await;
            publish_res?;

            Ok(BlobPutResult {
                blob_ref,
                sha256_hex: sha_validated,
                size_bytes: total_bytes,
                stored_size_bytes: None,
            })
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
            let sha256_hex = Self::extract_local_sha256(&blob_ref)?;
            if let Some(ref exp_sha) = expected_sha256
                && (!is_valid_sha256_hex(exp_sha)
                    || !bool::from(sha256_hex.as_bytes().ct_eq(exp_sha.as_bytes())))
            {
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "local blob digest does not match expected checksum"
                )));
            }
            let path = self.blob_path(sha256_hex)?;

            // Reject symlinks before open (defense-in-depth alongside O_NOFOLLOW)
            let sym_meta = match tokio::fs::symlink_metadata(&path).await {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(BlobError::NotFound("Blob not found.".to_string()));
                }
                Err(e) => return Err(BlobError::Io(e)),
            };
            if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
                return Err(BlobError::Forbidden(
                    "Invalid blob storage entry.".to_string(),
                ));
            }

            let mut opts = tokio::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            if O_NOFOLLOW != 0 {
                opts.custom_flags(O_NOFOLLOW);
            }
            let mut file = match opts.open(&path).await {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(BlobError::NotFound("Blob not found.".to_string()));
                }
                Err(e) => return Err(BlobError::Io(e)),
            };

            let meta = file.metadata().await.map_err(BlobError::Io)?;
            if !meta.is_file() {
                return Err(BlobError::Forbidden(
                    "Invalid blob storage entry.".to_string(),
                ));
            }
            let total_size = meta.len();
            if let Some(exp_size) = expected_external_size
                && total_size != exp_size
            {
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "local blob size {total_size} does not match expected_external_size {exp_size}"
                )));
            }

            if total_size == 0 {
                if start != 0 || end_inclusive.is_some() {
                    return Err(BlobError::BadRequest("Invalid byte range.".to_string()));
                }
                return Ok(BlobRangeStream {
                    reader: Box::pin(file.take(0)),
                    total_size: 0,
                    start: 0,
                    end_inclusive: 0,
                    content_length: 0,
                });
            }

            if start >= total_size {
                return Err(BlobError::BadRequest("Invalid byte range.".to_string()));
            }
            let end = end_inclusive.unwrap_or(total_size - 1).min(total_size - 1);
            if end < start {
                return Err(BlobError::BadRequest("Invalid byte range.".to_string()));
            }
            let content_length = end - start + 1;

            if start > 0 {
                file.seek(SeekFrom::Start(start))
                    .await
                    .map_err(BlobError::Io)?;
            }

            Ok(BlobRangeStream {
                reader: Box::pin(file.take(content_length)),
                total_size,
                start,
                end_inclusive: end,
                content_length,
            })
        })
    }

    fn stat(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let sha256_hex = Self::extract_local_sha256(&blob_ref)?;
            let path = self.blob_path(sha256_hex)?;
            let meta = match tokio::fs::symlink_metadata(&path).await {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(BlobError::Io(e)),
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(BlobError::Forbidden(
                    "Invalid blob storage entry.".to_string(),
                ));
            }
            let modified_at = checked_metadata_effective_timestamp(&meta)
                .unwrap_or_else(invalid_timestamp_sentinel);
            Ok(Some(BlobMeta {
                size_bytes: meta.len(),
                modified_at,
            }))
        })
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            if self.read_only {
                return Err(BlobError::Forbidden(
                    "LocalPlaintextBlobStore was opened read-only and cannot delete blobs."
                        .to_string(),
                ));
            }
            let sha256_hex = Self::extract_local_sha256(&blob_ref)?;
            let path = self.blob_path(sha256_hex)?;
            match tokio::fs::remove_file(&path).await {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
                Err(e) => Err(BlobError::Io(e)),
            }
        })
    }
}

impl BlobStoreGc for LocalPlaintextBlobStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, BlobError>> {
        let sha_root = self.sha256_dir();
        let cursor = cursor.map(str::to_string);
        let limit = limit.max(1);
        Box::pin(async move {
            let mut all = tokio::task::spawn_blocking(move || scan_blobs_sync(&sha_root))
                .await
                .map_err(|e| {
                    BlobError::Internal(anyhow::anyhow!("blob scan task failed: {e}"))
                })??;
            all.sort_by(|a, b| a.sha256_hex.cmp(&b.sha256_hex));

            let filtered: Vec<BlobEntry> = match cursor {
                Some(ref after) => all
                    .into_iter()
                    .filter(|e| e.sha256_hex.as_str() > after.as_str())
                    .collect(),
                None => all,
            };

            let has_more = filtered.len() > limit;
            let page_items = filtered.into_iter().take(limit);
            let mut entries = Vec::new();
            let mut last_hex = None;
            page_items.into_iter().for_each(|item| {
                let hex = item.sha256_hex.as_str();
                let key = format!("sha256/{}/{}/{}", &hex[0..2], &hex[2..4], hex);
                last_hex = Some(hex.to_string());
                entries.push(BlobListEntry {
                    blob_ref: BlobRef::LocalSha256(item.sha256_hex),
                    key,
                    size_bytes: item.size_bytes,
                    modified_at: item.modified_at,
                });
            });

            Ok(BlobListPage {
                entries,
                next_cursor: if has_more { last_hex } else { None },
            })
        })
    }

    fn delete_batch(
        &self,
        blobs: &[BlobRef],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
        let blobs = blobs.to_vec();
        Box::pin(async move {
            let mut out = BlobDeleteBatchResult::default();
            for bref in blobs {
                match self.delete(&bref).await {
                    Ok(_) => out.deleted.push(bref),
                    Err(err) => out.failed.push((bref, err.to_string())),
                }
            }
            Ok(out)
        })
    }
}

fn ensure_dir_0700(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("failed to create blob directory {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)
            .with_context(|| format!("failed to stat directory {}", path.display()))?;
        if meta.permissions().mode() & 0o777 != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .with_context(|| format!("failed to set mode 0700 on {}", path.display()))?;
        }
    }
    Ok(())
}

async fn ensure_shard_dirs_async(level1: &Path, level2: &Path) -> Result<(), BlobError> {
    let l1 = level1.to_path_buf();
    let l2 = level2.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        [&l1, &l2].into_iter().try_for_each(|dir| {
            if !dir.exists() {
                fs::create_dir_all(dir)?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let meta = fs::symlink_metadata(dir)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(std::io::Error::new(
                        ErrorKind::PermissionDenied,
                        "blob shard path is not a regular directory",
                    ));
                }
                if meta.permissions().mode() & 0o777 != 0o700 {
                    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
                }
            }
            Ok(())
        })
    })
    .await
    .map_err(|e| BlobError::Internal(anyhow::anyhow!("shard dir task failed: {e}")))?
    .map_err(BlobError::Io)
}

async fn verify_existing_local_blob(
    path: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), BlobError> {
    let sym_meta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(BlobError::Io)?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return Err(BlobError::Internal(anyhow::anyhow!(
            "existing local CAS blob {} is not a regular file",
            path.display()
        )));
    }

    let mut opts = tokio::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    if O_NOFOLLOW != 0 {
        opts.custom_flags(O_NOFOLLOW);
    }
    let mut file = opts.open(path).await.map_err(BlobError::Io)?;
    let meta = file.metadata().await.map_err(BlobError::Io)?;
    if !meta.is_file() {
        return Err(BlobError::Internal(anyhow::anyhow!(
            "existing local CAS blob {} is not a regular file",
            path.display()
        )));
    }
    if meta.len() != expected_size {
        return Err(BlobError::Internal(anyhow::anyhow!(
            "existing local CAS blob {} size {} does not match expected {} bytes on deduplication",
            path.display(),
            meta.len(),
            expected_size
        )));
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut total_read = 0u64;
    loop {
        let n = file.read(&mut buf).await.map_err(BlobError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_read = total_read.saturating_add(n as u64);
    }
    if total_read != expected_size {
        return Err(BlobError::Internal(anyhow::anyhow!(
            "existing local CAS blob {} read {} bytes (expected {}) on deduplication",
            path.display(),
            total_read,
            expected_size
        )));
    }
    let actual_hex = encode_hex_lower(&hasher.finalize());
    if !bool::from(actual_hex.as_bytes().ct_eq(expected_sha256.as_bytes())) {
        return Err(BlobError::Internal(anyhow::anyhow!(
            "existing local CAS blob {} SHA-256 mismatch on deduplication: observed {actual_hex}, expected {expected_sha256}",
            path.display()
        )));
    }
    Ok(())
}

async fn sync_dir_async(dir: PathBuf) -> Result<(), BlobError> {
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let f = fs::File::open(&dir)?;
        f.sync_all()
    })
    .await
    .map_err(|e| BlobError::Internal(anyhow::anyhow!("dir fsync task failed: {e}")))?
    .map_err(BlobError::Io)
}

fn sweep_stale_tmp_parts(tmp_dir: &Path, max_age: Duration) -> Result<()> {
    let now = SystemTime::now();
    let entries = fs::read_dir(tmp_dir)
        .with_context(|| format!("failed to read tmp dir {}", tmp_dir.display()))?;
    entries.into_iter().for_each(|entry| {
        let Ok(entry) = entry else {
            return;
        };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("part") {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return;
        };
        if !meta.file_type().is_file() {
            return;
        }
        let age = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .unwrap_or_default();
        if age >= max_age
            && let Err(err) = fs::remove_file(&path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %err, "failed to clean up temporary path");
        }
    });
    Ok(())
}

fn scan_blobs_sync(sha_root: &Path) -> Result<Vec<BlobEntry>, BlobError> {
    let mut out = Vec::new();
    let l1_entries = match fs::read_dir(sha_root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(BlobError::Io(e)),
    };
    l1_entries.into_iter().try_for_each(|l1| {
        let l1 = l1.map_err(BlobError::Io)?;
        let l1_meta = fs::symlink_metadata(l1.path()).map_err(BlobError::Io)?;
        if !l1_meta.file_type().is_dir() {
            return Ok::<_, BlobError>(());
        }
        let Some(hh) = l1.file_name().to_str().map(str::to_string) else {
            return Ok::<_, BlobError>(());
        };
        if hh.len() != 2 || !hh.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Ok::<_, BlobError>(());
        }
        fs::read_dir(l1.path())
            .map_err(BlobError::Io)?
            .try_for_each(|l2| {
                let l2 = l2.map_err(BlobError::Io)?;
                let l2_meta = fs::symlink_metadata(l2.path()).map_err(BlobError::Io)?;
                if !l2_meta.file_type().is_dir() {
                    return Ok::<_, BlobError>(());
                }
                let Some(jj) = l2.file_name().to_str().map(str::to_string) else {
                    return Ok::<_, BlobError>(());
                };
                if jj.len() != 2 || !jj.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return Ok::<_, BlobError>(());
                }
                fs::read_dir(l2.path())
                    .map_err(BlobError::Io)?
                    .into_iter()
                    .try_for_each(|item| {
                        let item = item.map_err(BlobError::Io)?;
                        let meta = fs::symlink_metadata(item.path()).map_err(BlobError::Io)?;
                        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                            return Ok::<_, BlobError>(());
                        }
                        let file_name = item.file_name();
                        let Some(hex_raw) = file_name.to_str() else {
                            return Ok::<_, BlobError>(());
                        };
                        let Ok(sha256_hex) = Sha256Hex::try_new(hex_raw) else {
                            return Ok::<_, BlobError>(());
                        };
                        if !sha256_hex.as_str().starts_with(&format!("{hh}{jj}")) {
                            return Ok::<_, BlobError>(());
                        }
                        let modified_at = checked_metadata_effective_timestamp(&meta)
                            .unwrap_or_else(invalid_timestamp_sentinel);
                        out.push(BlobEntry {
                            sha256_hex,
                            size_bytes: meta.len(),
                            modified_at,
                        });
                        Ok::<_, BlobError>(())
                    })?;
                Ok::<_, BlobError>(())
            })?;
        Ok::<_, BlobError>(())
    })?;
    Ok(out)
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::test_helpers::TestTempDir;

    fn temp_root(label: &str) -> TestTempDir {
        TestTempDir::uncreated(&format!("blob-test-{label}"))
    }

    #[tokio::test]
    async fn put_dedup_stat_range_and_delete() -> anyhow::Result<()> {
        let root = temp_root("crud");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;

        let payload = b"%PDF-1.7 hello world content-addressed blob!";
        let res1 = store
            .put(Box::pin(Cursor::new(payload.to_vec())), 1024)
            .await?;
        assert_eq!(res1.size_bytes, payload.len() as u64);
        assert!(is_valid_sha256_hex(&res1.sha256_hex));

        // Duplicate put deduplicates cleanly
        let res2 = store
            .put(Box::pin(Cursor::new(payload.to_vec())), 1024)
            .await?;
        assert_eq!(res1.sha256_hex, res2.sha256_hex);

        // Stat matches size
        let meta = store
            .stat(&res1.blob_ref)
            .await?
            .context("stored blob must exist")?;
        assert_eq!(meta.size_bytes, payload.len() as u64);

        // Full read & byte range read
        let mut range = store
            .open_range(
                &res1.blob_ref,
                5,
                Some(14),
                Some(res1.size_bytes),
                Some(&res1.sha256_hex),
            )
            .await?;
        assert_eq!(range.total_size, payload.len() as u64);
        assert_eq!(range.content_length, 10);
        let mut slice = Vec::new();
        range.reader.read_to_end(&mut slice).await?;
        assert_eq!(&slice, &payload[5..=14]);

        // List page & delete
        let page = store.list_page(None, 10).await?;
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].blob_ref, res1.blob_ref);
        assert!(page.next_cursor.is_none());

        assert!(store.delete(&res1.blob_ref).await?);
        assert!(!store.delete(&res1.blob_ref).await?);
        assert!(store.stat(&res1.blob_ref).await?.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn put_enforces_max_bytes_and_cleans_part_file() -> anyhow::Result<()> {
        let root = temp_root("maxbytes");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;

        let big = vec![b'A'; 200];
        let err = store
            .put(Box::pin(Cursor::new(big)), 100)
            .await
            .err()
            .context("oversized put must fail")?;
        assert!(matches!(err, BlobError::PayloadTooLarge(_)));

        // .tmp directory must be empty (no leaked .part file)
        let leftover: Vec<_> = fs::read_dir(root.join(".tmp"))?.collect();
        assert!(leftover.is_empty());

        Ok(())
    }

    #[tokio::test]
    async fn open_range_and_stat_reject_path_traversal_and_symlinks() -> anyhow::Result<()> {
        let root = temp_root("security");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;

        // Path traversal / invalid hex rejected at BlobRef parse & blob_path boundary
        assert!(BlobRef::parse("blob:sha256/../../etc/passwd").is_none());
        assert!(BlobRef::parse(&format!("blob:sha256/{}", "A".repeat(64))).is_none());
        assert!(matches!(
            store.blob_path("../../etc/passwd"),
            Err(BlobError::BadRequest(_))
        ));

        // Symlink inside sha256 shard must be rejected
        #[cfg(unix)]
        {
            let target = root.join("outside.txt");
            fs::write(&target, b"secret")?;
            let fake_hex = "a".repeat(64);
            let fake_ref = BlobRef::LocalSha256(Sha256Hex::try_new(&fake_hex)?);
            let shard = root.join("sha256").join("aa").join("aa");
            fs::create_dir_all(&shard)?;
            std::os::unix::fs::symlink(&target, shard.join(&fake_hex))?;

            assert!(matches!(
                store.stat(&fake_ref).await,
                Err(BlobError::Forbidden(_))
            ));
            assert!(matches!(
                store.open_range(&fake_ref, 0, None, None, None).await,
                Err(BlobError::Forbidden(_))
            ));
            // list_page skips symlinks
            assert!(store.list_page(None, 100).await?.entries.is_empty());
        }

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn open_fails_closed_before_mutation_when_encrypted_artifacts_or_dangling_symlinks_exist()
    -> anyhow::Result<()> {
        use std::os::unix::fs::symlink;

        [".myctx-store", "keys", "blobs"]
            .into_iter()
            .try_for_each(|artifact| {
                // Regular file/dir case
                let root = temp_root(&format!("downgrade-real-{artifact}"));
                fs::create_dir_all(root.path())?;
                if artifact == ".myctx-store" {
                    fs::write(root.join(artifact), b"{}")?;
                } else {
                    fs::create_dir_all(root.join(artifact))?;
                }
                assert!(
                    LocalPlaintextBlobStore::open(root.path().to_path_buf()).is_err(),
                    "LocalPlaintextBlobStore::open must fail closed when {artifact} exists"
                );
                assert!(
                    !root.join("sha256").exists(),
                    "must NOT create sha256/ before failing closed on {artifact}"
                );
                assert!(
                    !root.join(".tmp").exists(),
                    "must NOT create .tmp/ before failing closed on {artifact}"
                );

                // Dangling symlink case
                let sym_root = temp_root(&format!("downgrade-dangling-{artifact}"));
                fs::create_dir_all(sym_root.path())?;
                symlink("/nonexistent/dangling-target", sym_root.join(artifact))?;
                assert!(
                    LocalPlaintextBlobStore::open(sym_root.path().to_path_buf()).is_err(),
                    "LocalPlaintextBlobStore::open must fail closed on dangling symlink {artifact}"
                );
                assert!(!sym_root.join("sha256").exists());
                assert!(!sym_root.join(".tmp").exists());
                anyhow::Ok(())
            })?;

        // Mount/inode replacement detection via verify_health()
        let mount_root = temp_root("health-mount");
        let moved_root = temp_root("health-mount-moved");
        let store = LocalPlaintextBlobStore::open(mount_root.path().to_path_buf())?;
        store.verify_health()?;
        fs::rename(mount_root.path(), moved_root.path())?;
        fs::create_dir_all(mount_root.path())?;
        assert!(
            store.verify_health().is_err(),
            "verify_health must detect replaced directory inode"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_readonly_never_mutates_0500_dir_and_rejects_writes_and_deletes()
    -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let root = temp_root("readonly-0500");
        let writable = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let payload = b"immutable plaintext cas blob for readonly check";
        let put = writable
            .put(Box::pin(Cursor::new(payload.to_vec())), 1024)
            .await?;

        // Plant a stale `.tmp/stale.part` file older than STALE_PART_MAX_AGE.
        let stale_part = root.join(".tmp/stale.part");
        fs::write(&stale_part, b"stale-part-bytes")?;
        let old_time = SystemTime::now() - Duration::from_secs(3 * 3600);
        fs::File::options()
            .write(true)
            .open(&stale_part)?
            .set_modified(old_time)?;

        // Lock down root, .tmp, and sha256 to 0500 (read+execute only).
        let tmp_dir = root.join(".tmp");
        let sha_dir = root.join("sha256");
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o500))?;
        fs::set_permissions(&sha_dir, fs::Permissions::from_mode(0o500))?;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o500))?;

        let ro = LocalPlaintextBlobStore::open_readonly(root.path().to_path_buf())?;
        assert!(ro.is_read_only());

        // Permissions and stale .tmp file MUST remain completely untouched.
        assert_eq!(
            fs::symlink_metadata(root.path())?.permissions().mode() & 0o777,
            0o500
        );
        assert_eq!(
            fs::symlink_metadata(&tmp_dir)?.permissions().mode() & 0o777,
            0o500
        );
        assert!(
            stale_part.exists(),
            "open_readonly must never sweep .tmp/*.part"
        );

        // Read-only operations succeed cleanly.
        assert!(ro.stat(&put.blob_ref).await?.is_some());
        let page = ro.list_page(None, 10).await?;
        assert_eq!(page.entries.len(), 1);
        let mut range = ro
            .open_range(
                &put.blob_ref,
                0,
                None,
                Some(put.size_bytes),
                Some(&put.sha256_hex),
            )
            .await?;
        let mut read_back = Vec::new();
        range.reader.read_to_end(&mut read_back).await?;
        assert_eq!(read_back, payload);

        // Mutating operations fail closed with Forbidden.
        let put_err = ro
            .put(Box::pin(Cursor::new(b"nope".to_vec())), 1024)
            .await
            .err()
            .context("open_readonly put must fail")?;
        assert!(matches!(put_err, BlobError::Forbidden(_)));

        let del_err = ro
            .delete(&put.blob_ref)
            .await
            .err()
            .context("open_readonly delete must fail")?;
        assert!(matches!(del_err, BlobError::Forbidden(_)));

        // Restore write permissions for cleanup.
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&sha_dir, fs::Permissions::from_mode(0o700))?;

        // Pre-mutation downgrade guard still rejects encrypted artifacts on open_readonly.
        fs::write(root.join(".myctx-store"), b"{}")?;
        assert!(LocalPlaintextBlobStore::open_readonly(root.path().to_path_buf()).is_err());

        Ok(())
    }

    #[tokio::test]
    async fn put_dedup_fails_closed_when_existing_cas_file_is_damaged() -> anyhow::Result<()> {
        let root = temp_root("dedup-corrupt");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let payload = b"original healthy cas blob content 0123456789";
        let put = store
            .put(Box::pin(Cursor::new(payload.to_vec())), 1024)
            .await?;

        let blob_path = store.blob_path(&put.sha256_hex)?;

        // 1. Same-length byte flip corruption
        let mut corrupted = payload.to_vec();
        corrupted[0] ^= 0xFF;
        fs::write(&blob_path, &corrupted)?;
        let err_flip = store
            .put(Box::pin(Cursor::new(payload.to_vec())), 1024)
            .await
            .err()
            .context("dedup against byte-flipped CAS blob must fail closed")?;
        assert!(matches!(err_flip, BlobError::Internal(_)));
        assert!(fs::read_dir(root.join(".tmp"))?.next().is_none());

        // 2. Truncated existing CAS file
        fs::write(&blob_path, &payload[..10])?;
        let err_trunc = store
            .put(Box::pin(Cursor::new(payload.to_vec())), 1024)
            .await
            .err()
            .context("dedup against truncated CAS blob must fail closed")?;
        assert!(matches!(err_trunc, BlobError::Internal(_)));
        assert!(fs::read_dir(root.join(".tmp"))?.next().is_none());

        Ok(())
    }
}
