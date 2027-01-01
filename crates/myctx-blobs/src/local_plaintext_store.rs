//! Files in a folder as they are, each under its SHA-256.

use std::fs;
use std::io::{ErrorKind, SeekFrom};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, SystemTime};

use anyhow::Context as _;
use myctx_pinned_dir::{DirError, OtherModes, PinnedDir};
use myctx_types::Sha256Hex;
use myctx_types::blob::{BlobError, BlobPutResult, BlobRef, BoxFuture};
use rustix::fs::OFlags;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use crate::blob_store::{
    BlobDeleteBatchResult, BlobListEntry, BlobListPage, BlobRangeStream, BlobStore, BlobStoreGc,
};
use crate::local_folder::last_changed::metadata_last_changed;
use crate::local_folder::layout::{LocalStoreError, is_shard_name, refuse_encrypted_store};

/// Chunk size for streaming uploads to `.tmp/` (`64 KiB` keeps RAM O(1)).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Stale partial upload files in `.tmp/*.part` older than 1 hour are swept on startup.
const STALE_PART_MAX_AGE: Duration = Duration::from_secs(3600);

/// Server-owned local filesystem content-addressed blob store (`<root>/sha256/<hh>/<jj>/<64-hex>`).
#[derive(Debug, Clone)]
pub struct LocalPlaintextBlobStore {
    root: PathBuf,
    root_dir: PinnedDir,
    read_only: bool,
}

impl LocalPlaintextBlobStore {
    /// Open (creating if missing) `<root>/sha256` and `<root>/.tmp` with `0700` permissions,
    /// and sweep stale `.tmp/*.part` files older than 1 hour.
    ///
    /// Executes pre-mutation `lstat` downgrade checks BEFORE creating any directory, changing
    /// permissions, or sweeping `.tmp/`, failing closed if `.myctx-store`, `keys`, or
    /// `blobs` exists (including dangling symlinks).
    pub fn open(root: PathBuf) -> Result<Self, LocalStoreError> {
        refuse_encrypted_store(&root)?;
        if fs::symlink_metadata(&root).is_ok_and(|found| found.is_symlink()) {
            // Refuses the link. `ensure_dir_0700` would follow it and change its target.
            PinnedDir::open(&root, OtherModes::Refused)?;
        }
        let missing = root
            .ancestors()
            .take_while(|dir| !dir.as_os_str().is_empty() && !dir.exists())
            .count();
        ensure_dir_0700(&root)?;
        root.ancestors()
            .take(missing)
            .for_each(|dir| log_unsynced(dir, sync_parent(dir)));
        let root_dir = PinnedDir::open(&root, OtherModes::Refused)?;
        ensure_dir_0700(&root.join("sha256"))?;
        let tmp_dir = root.join(".tmp");
        ensure_dir_0700(&tmp_dir)?;
        // Also if the folders were there: an earlier start may have ended before this.
        log_unsynced(&root, sync_dir(&root));
        sweep_stale_tmp_parts(&tmp_dir, STALE_PART_MAX_AGE)?;
        Ok(Self {
            root,
            root_dir,
            read_only: false,
        })
    }

    /// Open an existing store only for reading, without creating directories, changing
    /// permissions, or sweeping `.tmp/*.part`.
    ///
    /// Enforces `refuse_encrypted_store` before opening and rejects all write
    /// or delete calls (`put`, `delete`, `delete_batch`).
    pub fn open_readonly(root: PathBuf) -> Result<Self, LocalStoreError> {
        Self::open_existing_inner(root, true)
    }

    /// Open an existing store for cleaning up, without creating directories,
    /// changing permissions, or sweeping `.tmp/*.part` prior to PostgreSQL validation.
    pub fn open_existing_for_gc(root: PathBuf) -> Result<Self, LocalStoreError> {
        Self::open_existing_inner(root, false)
    }

    fn open_existing_inner(root: PathBuf, read_only: bool) -> Result<Self, LocalStoreError> {
        refuse_encrypted_store(&root)?;
        let root_dir = PinnedDir::open(&root, OtherModes::Allowed)?;
        Ok(Self {
            root,
            root_dir,
            read_only,
        })
    }

    /// Check the folders of an existing store without changing them.
    pub fn check_dirs(root: &Path) -> Result<(), LocalStoreError> {
        refuse_encrypted_store(root)?;
        let root = PinnedDir::open(root, OtherModes::Refused)?;
        root.open_child_dir("sha256", OtherModes::Refused)?;
        root.open_child_dir(".tmp", OtherModes::Refused)?;
        Ok(())
    }

    pub(crate) fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Mount-aware readiness check for `/readyz`: verifies `<root>` still maps
    /// to the pinned `(st_dev, st_ino)` opened at boot and contains no encrypted-store artifacts.
    pub(crate) fn verify_health(&self) -> Result<(), LocalStoreError> {
        self.root_dir.refuse_replaced()?;
        refuse_encrypted_store(&self.root)?;
        Ok(())
    }

    /// Delete a blob unless [`BlobStore::put`] has replaced it since it was listed. Moving it away
    /// before looking leaves no moment in which a new copy can be deleted.
    async fn delete_unchanged(&self, blob: &BlobListEntry) -> Result<bool, BlobError> {
        if self.read_only {
            return Err(BlobError::Forbidden(
                "LocalPlaintextBlobStore was opened read-only and cannot delete blobs.".to_string(),
            ));
        }
        let Some(listed_at) = blob.modified_at else {
            return Ok(false);
        };
        let path = self.blob_path(Self::extract_local_sha256(&blob.blob_ref)?);
        // Leave a new copy where it is. If the process ends after the move, a file in `.tmp` is lost.
        if let Ok(meta) = tokio::fs::symlink_metadata(&path).await
            && meta.modified().map_err(BlobError::Io)? > listed_at
        {
            return Ok(false);
        }
        let moved = self.tmp_dir().join(format!("{}.part", Uuid::now_v7()));
        match tokio::fs::rename(&path, &moved).await {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // The folder for the move can be missing too.
                return match tokio::fs::try_exists(&path).await {
                    Ok(false) => Ok(true),
                    _ => Err(BlobError::Io(e)),
                };
            }
            Err(e) => return Err(BlobError::Io(e)),
        }
        let written = tokio::fs::symlink_metadata(&moved)
            .await
            .and_then(|meta| meta.modified())
            .map_err(BlobError::Io)?;
        if written <= listed_at {
            tokio::fs::remove_file(&moved)
                .await
                .map_err(BlobError::Io)?;
            return Ok(true);
        }
        tokio::fs::rename(&moved, &path)
            .await
            .map_err(BlobError::Io)?;
        // After a power cut it could be in `.tmp` again, where it is lost.
        if let Some(dir) = path.parent() {
            sync_dir_async(dir.to_path_buf()).await?;
        }
        Ok(false)
    }

    fn sha256_dir(&self) -> PathBuf {
        self.root.join("sha256")
    }

    fn tmp_dir(&self) -> PathBuf {
        self.root.join(".tmp")
    }

    /// `<root>/sha256/<hh>/<jj>/<hex>`
    fn blob_path(&self, sha256_hex: &Sha256Hex) -> PathBuf {
        self.sha256_dir()
            .join(&sha256_hex[0..2])
            .join(&sha256_hex[2..4])
            .join(sha256_hex.as_str())
    }

    fn extract_local_sha256(blob_ref: &BlobRef) -> Result<&Sha256Hex, BlobError> {
        match blob_ref {
            BlobRef::LocalSha256(sha) => Ok(sha),
            BlobRef::StoreV1 { store, .. } => Err(BlobError::BadRequest(format!(
                "The file belongs to store {store}, not to the unencrypted local store."
            ))),
        }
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
            tracing::warn!(path = %path.display(), error = %err, "failed to remove temporary blob");
        }
        self.disarm();
    }
}

impl Drop for TempPartGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take()
            && let Err(err) = std::fs::remove_file(&path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %path.display(), error = %err, "failed to clean up temporary path");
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
            opts.write(true).create_new(true).mode(0o600);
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
            let sha_validated =
                Sha256Hex::try_new(hex::encode(digest)).context("invalid computed sha256 hex")?;
            let blob_ref = BlobRef::LocalSha256(sha_validated.clone());
            let final_path = self.blob_path(&sha_validated);

            let level1 = self.sha256_dir().join(&sha_validated.as_str()[0..2]);
            let level2 = level1.join(&sha_validated.as_str()[2..4]);
            if let Err(err) = ensure_shard_dirs_async(&level1, &level2).await {
                tmp_guard.cleanup().await;
                return Err(err);
            }

            // Also replaces an existing copy. The contents are the same, and the new date keeps
            // cleanup from deleting them before the caller has recorded that they are in use.
            let publish_res = match tokio::fs::rename(&tmp_path, &final_path).await {
                Ok(()) => {
                    tmp_guard.disarm();
                    sync_dir_async(level2).await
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
        expected_size: Option<u64>,
        expected_sha256: &Sha256Hex,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>> {
        let blob_ref = blob_ref.clone();
        let expected_sha256 = expected_sha256.clone();
        Box::pin(async move {
            let sha256_hex = Self::extract_local_sha256(&blob_ref)?;
            let expected = sha256_hex.clone();
            if !bool::from(sha256_hex.as_bytes().ct_eq(expected_sha256.as_bytes())) {
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "local blob digest does not match expected checksum"
                )));
            }
            let path = self.blob_path(sha256_hex);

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
            opts.custom_flags(OFlags::NOFOLLOW.bits().cast_signed());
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
            if let Some(exp_size) = expected_size
                && total_size != exp_size
            {
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "local blob size {total_size} does not match expected_size {exp_size}"
                )));
            }

            if total_size == 0 {
                if start != 0 || end_inclusive.is_some() {
                    return Err(BlobError::BadRequest("Invalid byte range.".to_string()));
                }
                // Nobody has to read an empty stream, so check it now.
                if hex::encode(Sha256::digest([])) != expected.as_str() {
                    return Err(BlobError::Io(damaged_blob(&expected)));
                }
                return Ok(BlobRangeStream {
                    reader: Box::pin(file.take(0)),
                    total_size: 0,
                });
            }

            if start >= total_size {
                return Err(BlobError::BadRequest("Invalid byte range.".to_string()));
            }
            let last = total_size - 1;
            let end = end_inclusive.map_or(last, |end| end.min(last));
            if end < start {
                return Err(BlobError::BadRequest("Invalid byte range.".to_string()));
            }
            let content_length = end - start + 1;

            if start > 0 {
                file.seek(SeekFrom::Start(start))
                    .await
                    .map_err(BlobError::Io)?;
            }

            let contents = Box::pin(file.take(content_length));
            Ok(BlobRangeStream {
                reader: if content_length == total_size {
                    Box::pin(HashCheckedReader {
                        inner: contents,
                        hasher: Sha256::new(),
                        remaining: total_size,
                        expected,
                    })
                } else {
                    contents
                },
                total_size,
            })
        })
    }

    fn size(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<u64>, BlobError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let sha256_hex = Self::extract_local_sha256(&blob_ref)?;
            let path = self.blob_path(sha256_hex);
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
            Ok(Some(meta.len()))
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
            let path = self.blob_path(sha256_hex);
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
            let mut blobs = tokio::task::spawn_blocking(move || {
                scan_blobs_sync(&sha_root, cursor.as_deref(), limit.saturating_add(1))
            })
            .await
            .context("blob scan task failed")??;
            let has_more = blobs.len() > limit;
            blobs.truncate(limit);
            let next_cursor = match blobs.last() {
                Some(last) if has_more => {
                    Some(Self::extract_local_sha256(&last.blob_ref)?.to_string())
                }
                _ => None,
            };

            Ok(BlobListPage {
                entries: blobs,
                next_cursor,
            })
        })
    }

    fn delete_batch(
        &self,
        blobs: &[BlobListEntry],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>> {
        let blobs = blobs.to_vec();
        Box::pin(async move {
            let mut out = BlobDeleteBatchResult::default();
            for blob in blobs {
                match self.delete_unchanged(&blob).await {
                    Ok(true) => out.deleted.push(blob.blob_ref),
                    Ok(false) => {}
                    Err(err) => out
                        .failed
                        .push((blob.blob_ref, format!("{:#}", anyhow::Error::from(err)))),
                }
            }
            Ok(out)
        })
    }
}

fn ensure_dir_0700(path: &Path) -> Result<(), DirError> {
    fs::create_dir_all(path).map_err(|err| DirError::io("creating directory", path, err))?;
    let meta = fs::metadata(path)
        .map_err(|err| DirError::io("reading the mode of directory", path, err))?;
    if meta.permissions().mode() & 0o777 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|err| DirError::io("setting mode 0700 on directory", path, err))?;
    }
    let probe = path.join(format!(".probe-{}", Uuid::now_v7()));
    fs::write(&probe, b"")
        .map_err(|err| DirError::io("writing a test file in directory", path, err))?;
    if let Err(error) = fs::remove_file(&probe) {
        tracing::warn!(path = %probe.display(), %error, "failed to remove write probe");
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
            // Also if the folder was there: another upload may have created it and not synced it yet.
            sync_parent(dir)
        })
    })
    .await
    .context("shard dir task failed")?
    .map_err(BlobError::Io)
}

async fn sync_dir_async(dir: PathBuf) -> Result<(), BlobError> {
    tokio::task::spawn_blocking(move || sync_dir(&dir))
        .await
        .context("dir fsync task failed")?
        .map_err(BlobError::Io)
}

/// Without this, a power cut can lose what was created in `dir` or moved there.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// Only for opening the store: it can still read. An upload syncs its folders itself and fails.
fn log_unsynced(dir: &Path, synced: std::io::Result<()>) {
    if let Err(error) = synced {
        tracing::warn!(path = %dir.display(), %error, "cannot sync a folder of the store, so a power cut may lose what was created in it");
    }
}

/// A folder itself is an entry of its parent.
fn sync_parent(dir: &Path) -> std::io::Result<()> {
    match dir.parent() {
        Some(parent) if parent.as_os_str().is_empty() => sync_dir(Path::new(".")),
        Some(parent) => sync_dir(parent),
        None => Ok(()),
    }
}

fn sweep_stale_tmp_parts(tmp_dir: &Path, max_age: Duration) -> Result<(), DirError> {
    let now = SystemTime::now();
    let entries =
        fs::read_dir(tmp_dir).map_err(|err| DirError::io("reading directory", tmp_dir, err))?;
    entries.into_iter().for_each(|entry| {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                tracing::warn!(path = %tmp_dir.display(), %error, "failed to read an entry of the folder for unfinished uploads");
                return;
            }
        };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("part") {
            return;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) => {
                if error.kind() != ErrorKind::NotFound {
                    tracing::warn!(path = %path.display(), %error, "failed to look at an unfinished upload");
                }
                return;
            }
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
            tracing::warn!(path = %path.display(), error = %err, "failed to clean up temporary path");
        }
    });
    Ok(())
}

/// Up to `limit` blobs in the order of their hash, starting after the hash `after`. Reads only the
/// shard folders that it needs.
fn scan_blobs_sync(
    sha_root: &Path,
    after: Option<&str>,
    limit: usize,
) -> Result<Vec<BlobListEntry>, BlobError> {
    let after = after.unwrap_or_default();
    let first_hh = after.get(..2).unwrap_or_default();
    let first_jj = after.get(2..4).unwrap_or_default();
    let mut out = Vec::new();
    shard_dirs(sha_root, first_hh)?
        .into_iter()
        .try_for_each(|(hh, dir)| {
            if out.len() >= limit {
                return Ok(());
            }
            let first_jj = if hh == first_hh { first_jj } else { "" };
            shard_dirs(&dir, first_jj)?
                .into_iter()
                .try_for_each(|(jj, dir)| {
                    if out.len() < limit {
                        out.extend(shard_blobs(&dir, &format!("{hh}{jj}"), after)?);
                    }
                    Ok::<_, BlobError>(())
                })
        })?;
    out.truncate(limit);
    Ok(out)
}

/// The two-digit folders in `parent` from `first` on, sorted by name.
fn shard_dirs(parent: &Path, first: &str) -> Result<Vec<(String, PathBuf)>, BlobError> {
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(BlobError::Io(e)),
    };
    let mut dirs = entries
        .map(|entry| {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .ok()
                .filter(|n| is_shard_name(n) && n.as_str() >= first);
            Ok(match name {
                Some(name) if entry.file_type()?.is_dir() => Some((name, entry.path())),
                _ => None,
            })
        })
        .filter_map(std::io::Result::transpose)
        .collect::<std::io::Result<Vec<_>>>()?;
    dirs.sort();
    Ok(dirs)
}

/// The blobs in one shard folder after the hash `after`, sorted by hash.
fn shard_blobs(dir: &Path, prefix: &str, after: &str) -> Result<Vec<BlobListEntry>, BlobError> {
    let mut blobs = fs::read_dir(dir)?
        .map(|entry| {
            let entry = entry?;
            let hash = entry.file_name().to_str().and_then(|name| {
                Sha256Hex::try_new(name)
                    .ok()
                    .filter(|_| name.starts_with(prefix) && name > after)
            });
            let Some(sha256_hex) = hash else {
                return Ok(None);
            };
            let meta = entry.metadata()?;
            let hex = sha256_hex.as_str();
            Ok(meta.is_file().then(|| BlobListEntry {
                key: format!("sha256/{}/{}/{hex}", &hex[..2], &hex[2..4]),
                blob_ref: BlobRef::LocalSha256(sha256_hex.clone()),
                size_bytes: meta.len(),
                modified_at: metadata_last_changed(&meta),
            }))
        })
        .filter_map(std::io::Result::transpose)
        .collect::<std::io::Result<Vec<_>>>()?;
    blobs.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(blobs)
}

/// Hashes contents while they are read. If the hash is wrong, the last bytes are an error, so a
/// reader never gets damaged contents in full.
struct HashCheckedReader {
    inner: Pin<Box<dyn AsyncRead + Send>>,
    hasher: Sha256,
    remaining: u64,
    expected: Sha256Hex,
}

impl AsyncRead for HashCheckedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        std::task::ready!(this.inner.as_mut().poll_read(cx, buf))?;
        let read = &buf.filled()[before..];
        if read.is_empty() {
            if this.remaining > 0 && buf.remaining() > 0 {
                return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
            }
            return Poll::Ready(Ok(()));
        }
        this.hasher.update(read);
        this.remaining = this.remaining.saturating_sub(read.len() as u64);
        if this.remaining == 0
            && hex::encode(std::mem::take(&mut this.hasher).finalize()) != this.expected.as_str()
        {
            buf.set_filled(before);
            return Poll::Ready(Err(damaged_blob(&this.expected)));
        }
        Poll::Ready(Ok(()))
    }
}

fn damaged_blob(expected: &Sha256Hex) -> std::io::Error {
    std::io::Error::new(
        ErrorKind::InvalidData,
        format!("local blob {expected} does not match its SHA-256"),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use myctx_test_basics::TestTempDir;
    use rstest::rstest;

    use super::*;

    fn temp_root(label: &str) -> TestTempDir {
        TestTempDir::uncreated(&format!("blob-test-{label}"))
    }

    /// The program can end at any moment, and a copy in `.tmp` would then be lost. So a new one is never moved.
    #[tokio::test]
    async fn a_new_copy_stays_in_its_place() -> anyhow::Result<()> {
        let root = temp_root("new-copy");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let put = async || {
            store
                .put(Box::pin(Cursor::new(b"scan".to_vec())), 1024)
                .await
        };
        let blob_ref = put().await?.blob_ref;
        let listed = store.list_page(None, 10).await?.entries;
        let file = store.blob_path(LocalPlaintextBlobStore::extract_local_sha256(&blob_ref)?);
        fs::File::options()
            .write(true)
            .open(&file)?
            .set_modified(SystemTime::now() + Duration::from_secs(60))?;
        // Without this folder every move fails.
        fs::remove_dir_all(root.join(".tmp"))?;
        let done = store.delete_batch(&listed).await?;
        assert!(
            done.deleted.is_empty() && done.failed.is_empty(),
            "{done:?}"
        );
        assert!(file.exists());
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_delete_says_why() -> anyhow::Result<()> {
        let root = temp_root("failed-delete");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        store
            .put(Box::pin(Cursor::new(b"scan".to_vec())), 1024)
            .await?;
        let listed = store.list_page(None, 10).await?.entries;
        // Without this folder every move fails.
        fs::remove_dir_all(root.join(".tmp"))?;
        let done = store.delete_batch(&listed).await?;
        let missing = std::io::Error::from(rustix::io::Errno::NOENT).to_string();
        assert!(
            matches!(&done.failed[..], [(_, reason)] if reason.contains(&missing)),
            "{done:?}"
        );
        Ok(())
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

        // Duplicate put deduplicates cleanly
        let res2 = store
            .put(Box::pin(Cursor::new(payload.to_vec())), 1024)
            .await?;
        assert_eq!(res1.sha256_hex, res2.sha256_hex);

        assert_eq!(
            store.size(&res1.blob_ref).await?,
            Some(payload.len() as u64)
        );

        // Full read & byte range read
        let mut range = store
            .open_range(
                &res1.blob_ref,
                5,
                Some(14),
                Some(res1.size_bytes),
                &res1.sha256_hex,
            )
            .await?;
        assert_eq!(range.total_size, payload.len() as u64);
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
        assert!(store.size(&res1.blob_ref).await?.is_none());

        Ok(())
    }

    #[tokio::test]
    async fn a_missing_file_is_told_from_an_error_of_the_disk() -> anyhow::Result<()> {
        let root = temp_root("missing");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let blob = store
            .put(Box::pin(Cursor::new(b"scan".to_vec())), 1024)
            .await?;
        let sha256 = &blob.sha256_hex;
        let read = || store.open_range(&blob.blob_ref, 0, None, None, sha256);
        let listed = store.list_page(None, 10).await?.entries;
        let shard = root.join("sha256").join(&sha256[..2]);

        // First the file is missing, then its folders too.
        fs::remove_file(store.blob_path(sha256))?;
        for missing in [shard.join(&sha256[2..4]), shard.clone()] {
            assert!(matches!(read().await, Err(BlobError::NotFound(_))));
            assert_eq!(store.size(&blob.blob_ref).await?, None);
            assert!(!store.delete(&blob.blob_ref).await?);
            let done = store.delete_batch(&listed).await?;
            assert_eq!((done.deleted.len(), done.failed.len()), (1, 0), "{done:?}");
            fs::remove_dir(missing)?;
        }
        assert!(matches!(read().await, Err(BlobError::NotFound(_))));

        fs::write(&shard, b"not a folder")?;
        assert!(matches!(read().await, Err(BlobError::Io(_))));
        assert!(matches!(
            store.size(&blob.blob_ref).await,
            Err(BlobError::Io(_))
        ));
        assert!(matches!(
            store.delete(&blob.blob_ref).await,
            Err(BlobError::Io(_))
        ));
        let done = store.delete_batch(&listed).await?;
        assert_eq!((done.deleted.len(), done.failed.len()), (0, 1), "{done:?}");
        // Cleaning up skips what is not a folder.
        assert!(store.list_page(None, 10).await?.entries.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn an_upload_that_stops_leaves_nothing() -> anyhow::Result<()> {
        let root = temp_root("stopped");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let unfinished = || anyhow::Ok(fs::read_dir(root.join(".tmp"))?.count());

        let too_large = store.put(Box::pin(Cursor::new(vec![0; 9])), 8).await;
        assert!(matches!(too_large, Err(BlobError::PayloadTooLarge(_))));
        assert_eq!(unfinished()?, 0);

        // One byte more than the pipe holds, so this ends only after the upload began to read.
        let (mut other_side, reader) = tokio::io::duplex(8);
        let mut upload = store.put(Box::pin(reader), 16);
        tokio::select! {
            _ = &mut upload => anyhow::bail!("the upload ended too early"),
            sent = other_side.write_all(&[0; 9]) => sent?,
        }
        assert_eq!(unfinished()?, 1);
        drop(upload);
        assert_eq!(unfinished()?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn only_the_server_can_open_the_folders() -> anyhow::Result<()> {
        let root = temp_root("folders");
        let open = || LocalPlaintextBlobStore::open(root.path().to_path_buf());
        let check = || LocalPlaintextBlobStore::check_dirs(root.path());
        let set_mode =
            |dir: &Path, mode| fs::set_permissions(dir, fs::Permissions::from_mode(mode));
        assert!(check().is_err());
        let store = open()?;
        check()?;
        let put = async || {
            store
                .put(Box::pin(Cursor::new(b"scan".to_vec())), 1024)
                .await
        };
        let sha256 = put().await?.sha256_hex;
        let shard = root.join("sha256").join(&sha256[..2]);

        [root.path(), &root.join("sha256"), &root.join(".tmp")]
            .into_iter()
            .try_for_each(|dir| {
                set_mode(dir, 0o750)?;
                assert!(check().is_err(), "{}", dir.display());
                open()?;
                check()?;
                anyhow::Ok(())
            })?;
        set_mode(&shard, 0o750)?;
        put().await?;
        assert_eq!(fs::metadata(&shard)?.permissions().mode() & 0o777, 0o700);

        // A link could lead the next file out of the store.
        let elsewhere = root.join("elsewhere");
        fs::rename(&shard, &elsewhere)?;
        std::os::unix::fs::symlink(&elsewhere, &shard)?;
        assert!(put().await.is_err());
        fs::remove_dir_all(root.join(".tmp"))?;
        assert!(check().is_err());
        Ok(())
    }

    #[rstest]
    #[case(0, Some(0), Some("s"))]
    #[case(3, Some(3), Some("n"))]
    #[case(3, None, Some("n"))]
    #[case(1, Some(99), Some("can"))]
    #[case(4, None, None)]
    #[case(2, Some(1), None)]
    #[tokio::test]
    async fn a_range_ends_with_the_file(
        #[case] start: u64,
        #[case] end: Option<u64>,
        #[case] expected: Option<&str>,
    ) -> anyhow::Result<()> {
        let root = temp_root("range");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let blob = store
            .put(Box::pin(Cursor::new(b"scan".to_vec())), 1024)
            .await?;
        let opened = store
            .open_range(&blob.blob_ref, start, end, Some(4), &blob.sha256_hex)
            .await;
        let Some(expected) = expected else {
            assert!(matches!(opened, Err(BlobError::BadRequest(_))));
            return Ok(());
        };
        let mut read = String::new();
        opened?.reader.read_to_string(&mut read).await?;
        assert_eq!(read, expected);
        Ok(())
    }

    #[tokio::test]
    async fn a_whole_read_never_returns_damaged_contents_in_full() -> anyhow::Result<()> {
        let root = temp_root("damaged");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let read = async |blob: &BlobPutResult, start, end| -> anyhow::Result<(Vec<u8>, bool)> {
            let mut stream = store
                .open_range(&blob.blob_ref, start, end, None, &blob.sha256_hex)
                .await?;
            let mut out = Vec::new();
            let ok = stream.reader.read_to_end(&mut out).await.is_ok();
            Ok((out, ok))
        };

        let contents = vec![7u8; 200_000];
        let blob = store
            .put(Box::pin(Cursor::new(contents.clone())), 1 << 20)
            .await?;
        for end in [None, Some(199_999)] {
            assert!(read(&blob, 0, end).await? == (contents.clone(), true));
        }
        let mut damaged = contents.clone();
        damaged[10] ^= 1;
        fs::write(store.blob_path(&blob.sha256_hex), &damaged)?;
        for end in [None, Some(199_999)] {
            let (out, ok) = read(&blob, 0, end).await?;
            assert!(!ok && out.len() < contents.len());
        }
        // A part has no checksum of its own.
        assert!(read(&blob, 0, Some(199_998)).await? == (damaged[..199_999].to_vec(), true));
        assert!(read(&blob, 1, None).await? == (damaged[1..].to_vec(), true));

        let empty = store.put(Box::pin(Cursor::new(Vec::new())), 1024).await?;
        assert_eq!(read(&empty, 0, None).await?, (Vec::new(), true));
        fs::write(store.blob_path(&blob.sha256_hex), b"")?;
        assert!(read(&blob, 0, None).await.is_err());
        Ok(())
    }

    #[rstest]
    #[case::starts_after_the_file(10, None, None)]
    #[case::ends_before_it_starts(5, Some(4), None)]
    #[case::last_byte(9, None, Some("9"))]
    #[case::ends_after_the_file(0, Some(99), Some("0123456789"))]
    #[tokio::test]
    async fn a_range_must_start_in_the_file_and_may_end_after_it(
        #[case] start: u64,
        #[case] end: Option<u64>,
        #[case] expected: Option<&str>,
    ) -> anyhow::Result<()> {
        let root = temp_root("range");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let put = store.put(Box::pin(&b"0123456789"[..]), 1024).await?;
        let opened = store
            .open_range(&put.blob_ref, start, end, None, &put.sha256_hex)
            .await;
        let Some(expected) = expected else {
            assert!(matches!(opened, Err(BlobError::BadRequest(_))));
            return Ok(());
        };
        let mut range = opened?;
        let mut contents = String::new();
        range.reader.read_to_string(&mut contents).await?;
        assert_eq!(contents, expected);
        Ok(())
    }

    #[tokio::test]
    async fn a_file_from_before_1970_is_listed_without_a_date_and_never_deleted()
    -> anyhow::Result<()> {
        let root = temp_root("no-date");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let put = store.put(Box::pin(&b"scan"[..]), 1024).await?;
        fs::File::open(store.blob_path(&put.sha256_hex))?
            .set_modified(SystemTime::UNIX_EPOCH - Duration::from_secs(86_400))?;
        let listed = store.list_page(None, 10).await?.entries;
        assert!(
            matches!(&listed[..], [file] if file.modified_at.is_none()),
            "{listed:?}"
        );
        assert!(store.delete_batch(&listed).await?.deleted.is_empty());
        assert_eq!(store.size(&put.blob_ref).await?, Some(4));
        Ok(())
    }

    #[tokio::test]
    async fn a_file_with_another_size_than_recorded_is_not_opened() -> anyhow::Result<()> {
        let root = temp_root("other-size");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let put = store.put(Box::pin(&b"0123456789"[..]), 1024).await?;
        let opened = store
            .open_range(&put.blob_ref, 0, None, Some(11), &put.sha256_hex)
            .await;
        assert!(matches!(
            opened,
            Err(BlobError::Internal(error)) if error.to_string().contains("expected_size 11")
        ));
        Ok(())
    }

    #[tokio::test]
    async fn pages_list_every_blob_once_and_read_only_the_folders_they_need() -> anyhow::Result<()>
    {
        let root = temp_root("pages");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let hashes = ["00aa", "00ab", "00ab", "07ff", "a000", "ff00"]
            .into_iter()
            .enumerate()
            .map(|(i, prefix)| format!("{prefix}{i:060}"))
            .collect::<Vec<_>>();
        hashes.iter().try_for_each(|hash| {
            let path = store.blob_path(&Sha256Hex::try_new(hash)?);
            fs::create_dir_all(path.parent().context("shard folder")?)?;
            fs::write(path, b"x")?;
            anyhow::Ok(())
        })?;
        // A page that touches this folder fails.
        let set_mode =
            |mode| fs::set_permissions(root.join("sha256/ff"), fs::Permissions::from_mode(mode));
        set_mode(0o000)?;
        let mut seen = Vec::new();
        let mut cursor = None;
        while seen.len() < 4 {
            let page = store.list_page(cursor.as_deref(), 2).await?;
            seen.extend(page.entries.into_iter().map(|e| e.blob_ref.to_uri()));
            cursor = page.next_cursor;
        }
        set_mode(0o700)?;
        let last = store.list_page(cursor.as_deref(), 2).await?;
        assert!(last.next_cursor.is_none());
        seen.extend(last.entries.into_iter().map(|e| e.blob_ref.to_uri()));
        let expected = hashes.iter().map(|h| format!("blob:sha256/{h}"));
        assert_eq!(seen, expected.collect::<Vec<_>>());
        Ok(())
    }

    #[tokio::test]
    async fn put_enforces_max_bytes_and_cleans_part_file() -> anyhow::Result<()> {
        let root = temp_root("maxbytes");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;

        let largest = store
            .put(Box::pin(Cursor::new(vec![b'A'; 100])), 100)
            .await?;
        assert_eq!(largest.size_bytes, 100);
        let err = store
            .put(Box::pin(Cursor::new(vec![b'A'; 101])), 100)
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

        // A path is made only from a SHA-256.
        assert!(BlobRef::parse("blob:sha256/../../etc/passwd").is_none());
        assert!(BlobRef::parse(&format!("blob:sha256/{}", "A".repeat(64))).is_none());

        // Symlink inside sha256 shard must be rejected
        let target = root.join("outside.txt");
        fs::write(&target, b"secret")?;
        let fake_hex = "a".repeat(64);
        let sha256 = Sha256Hex::try_new(&fake_hex)?;
        let fake_ref = BlobRef::LocalSha256(sha256.clone());
        let shard = root.join("sha256").join("aa").join("aa");
        fs::create_dir_all(&shard)?;
        std::os::unix::fs::symlink(&target, shard.join(&fake_hex))?;

        assert!(matches!(
            store.size(&fake_ref).await,
            Err(BlobError::Forbidden(_))
        ));
        assert!(matches!(
            store.open_range(&fake_ref, 0, None, None, &sha256).await,
            Err(BlobError::Forbidden(_))
        ));
        // list_page skips symlinks
        assert!(store.list_page(None, 100).await?.entries.is_empty());

        Ok(())
    }

    #[test]
    fn opening_removes_only_old_unfinished_files() -> anyhow::Result<()> {
        let root = temp_root("unfinished");
        let tmp = root.join(".tmp");
        fs::create_dir_all(&tmp)?;
        let now = SystemTime::now();
        [
            ("old.part", STALE_PART_MAX_AGE),
            ("old.txt", STALE_PART_MAX_AGE),
            ("new.part", STALE_PART_MAX_AGE * 9 / 10),
        ]
        .into_iter()
        .try_for_each(|(name, age)| fs::File::create(tmp.join(name))?.set_modified(now - age))?;
        LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let mut left = fs::read_dir(&tmp)?
            .map(|entry| Ok(entry?.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        left.sort();
        assert_eq!(left, ["new.part", "old.txt"]);
        Ok(())
    }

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
                assert!(matches!(
                    LocalPlaintextBlobStore::open(root.path().to_path_buf()),
                    Err(LocalStoreError::EncryptedEntry { entry, .. }) if entry == artifact
                ));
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
                assert!(matches!(
                    LocalPlaintextBlobStore::open(sym_root.path().to_path_buf()),
                    Err(LocalStoreError::EncryptedEntry { entry, .. }) if entry == artifact
                ));
                assert!(!sym_root.join("sha256").exists());
                assert!(!sym_root.join(".tmp").exists());
                anyhow::Ok(())
            })?;

        // The folder is a link: its target must not change
        [0o755, 0o700].into_iter().try_for_each(|mode| {
            let target = temp_root("link-target");
            fs::create_dir_all(target.path())?;
            fs::set_permissions(target.path(), fs::Permissions::from_mode(mode))?;
            // A new file in it would change the time.
            let long_ago = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
            fs::File::open(target.path())?.set_modified(long_ago)?;
            let link = temp_root("link");
            symlink(target.path(), link.path())?;
            assert!(LocalPlaintextBlobStore::open(link.path().to_path_buf()).is_err());
            let after = fs::metadata(target.path())?;
            assert_eq!(after.permissions().mode() & 0o777, mode);
            assert_eq!(after.modified()?, long_ago);
            fs::remove_file(link.path())?;
            anyhow::Ok(())
        })?;

        // A folder that its owner cannot read is repaired
        let unreadable = temp_root("unreadable");
        fs::create_dir_all(unreadable.path())?;
        fs::set_permissions(unreadable.path(), fs::Permissions::from_mode(0o300))?;
        LocalPlaintextBlobStore::open(unreadable.path().to_path_buf())?;

        // Mount/inode replacement detection via verify_health()
        let mount_root = temp_root("health-mount");
        let moved_root = temp_root("health-mount-moved");
        let store = LocalPlaintextBlobStore::open(mount_root.path().to_path_buf())?;
        store.verify_health()?;
        fs::rename(mount_root.path(), moved_root.path())?;
        fs::create_dir_all(mount_root.path())?;
        assert!(matches!(
            store.verify_health(),
            Err(LocalStoreError::Dir(DirError::Replaced { .. }))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn open_readonly_never_mutates_0500_dir_and_rejects_writes_and_deletes()
    -> anyhow::Result<()> {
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
        assert!(ro.size(&put.blob_ref).await?.is_some());
        let page = ro.list_page(None, 10).await?;
        assert_eq!(page.entries.len(), 1);
        let mut range = ro
            .open_range(
                &put.blob_ref,
                0,
                None,
                Some(put.size_bytes),
                &put.sha256_hex,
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
    async fn storing_again_replaces_the_copy_and_stops_its_deletion() -> anyhow::Result<()> {
        let root = temp_root("again");
        let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
        let payload = b"contents that no file uses any more";
        let put = || store.put(Box::pin(&payload[..]), 1024);
        let blob_path = store.blob_path(&put().await?.sha256_hex);

        // Stored again after cleanup has listed the old copy, which is damaged on disk
        fs::write(&blob_path, b"damaged")?;
        let listed = store.list_page(None, 10).await?.entries;
        tokio::time::sleep(Duration::from_millis(50)).await;
        put().await?;
        assert_eq!(fs::read(&blob_path)?, payload);
        let kept = store.delete_batch(&listed).await?;
        assert!(kept.deleted.is_empty() && kept.failed.is_empty());
        assert_eq!(fs::read(&blob_path)?, payload);

        // Not stored again since it was listed
        let again = store.list_page(None, 10).await?.entries;
        assert!(again[0].modified_at > listed[0].modified_at);
        assert_eq!(store.delete_batch(&again).await?.deleted.len(), 1);
        assert!(!blob_path.exists());
        assert!(fs::read_dir(root.join(".tmp"))?.next().is_none());
        Ok(())
    }
}
