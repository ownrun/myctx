use std::fs;
use std::io::{ErrorKind, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use lifecontext_core::error::AppError;
use lifecontext_core::types::{
    BlobDeleteBatchResult, BlobEntry, BlobListEntry, BlobListPage, BlobMeta, BlobPutResult,
    BlobRangeStream, BlobRef, BlobStore, BlobStoreAdmin, BoxFuture, is_valid_sha256_hex,
};
use lifecontext_core::validated::Sha256Hex;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;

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

/// Server-owned local filesystem content-addressed blob store (`<root>/sha256/<hh>/<jj>/<64-hex>`).
#[derive(Debug, Clone)]
pub struct LocalFsBlobStore {
    root: PathBuf,
}

impl LocalFsBlobStore {
    /// Open (creating if missing) `<root>/sha256` and `<root>/.tmp` with `0700` permissions,
    /// and sweep stale `.tmp/*.part` files older than 1 hour.
    pub fn open(root: PathBuf) -> Result<Self> {
        ensure_dir_0700(&root)?;
        ensure_dir_0700(&root.join("sha256"))?;
        let tmp_dir = root.join(".tmp");
        ensure_dir_0700(&tmp_dir)?;
        sweep_stale_tmp_parts(&tmp_dir, STALE_PART_MAX_AGE)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn sha256_dir(&self) -> PathBuf {
        self.root.join("sha256")
    }

    fn tmp_dir(&self) -> PathBuf {
        self.root.join(".tmp")
    }

    /// Construct `<root>/sha256/<hh>/<jj>/<hex>` strictly from a validated 64-char lowercase hex hash.
    fn blob_path(&self, sha256_hex: &str) -> Result<PathBuf, AppError> {
        if !is_valid_sha256_hex(sha256_hex) {
            return Err(AppError::BadRequest(
                "Invalid blob digest format.".to_string(),
            ));
        }
        Ok(self
            .sha256_dir()
            .join(&sha256_hex[0..2])
            .join(&sha256_hex[2..4])
            .join(sha256_hex))
    }

    fn extract_local_sha256(blob_ref: &BlobRef) -> Result<&str, AppError> {
        match blob_ref {
            BlobRef::LocalSha256(sha) => Ok(sha.as_str()),
            BlobRef::StoreV1 { store, .. } => Err(AppError::BadRequest(format!(
                "Remote store blob reference ({store}) cannot be served by LocalFsBlobStore."
            ))),
        }
    }

    /// Enumerate all local blobs on disk (helper retained for local filesystem tooling/tests).
    pub async fn list_all_local(&self) -> Result<Vec<BlobEntry>, AppError> {
        let sha_root = self.sha256_dir();
        let entries = tokio::task::spawn_blocking(move || scan_blobs_sync(&sha_root))
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("blob scan task failed: {e}")))??;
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
}

impl Drop for TempPartGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl BlobStore for LocalFsBlobStore {
    fn put(
        &self,
        mut reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, AppError>> {
        Box::pin(async move {
            let tmp_path = self.tmp_dir().join(format!("{}.part", Uuid::now_v7()));

            // Open exclusive temp file with 0600 permissions
            let mut opts = tokio::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                opts.mode(0o600);
            }
            let mut tmp_file = opts.open(&tmp_path).await.map_err(AppError::Io)?;
            let mut tmp_guard = TempPartGuard::new(tmp_path.clone());

            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
            let mut total_bytes: u64 = 0;

            let write_res: Result<(), AppError> = async {
                loop {
                    let n = reader.read(&mut buf).await.map_err(AppError::Io)?;
                    if n == 0 {
                        break;
                    }
                    total_bytes = total_bytes.checked_add(n as u64).ok_or_else(|| {
                        AppError::PayloadTooLarge("File exceeds maximum size.".into())
                    })?;
                    if total_bytes > max_bytes {
                        return Err(AppError::PayloadTooLarge(format!(
                            "File exceeds maximum allowed size of {max_bytes} bytes."
                        )));
                    }
                    hasher.update(&buf[..n]);
                    tmp_file.write_all(&buf[..n]).await.map_err(AppError::Io)?;
                }
                tmp_file.flush().await.map_err(AppError::Io)?;
                tmp_file.sync_all().await.map_err(AppError::Io)?;
                Ok(())
            }
            .await;

            drop(tmp_file);
            if let Err(err) = write_res {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                tmp_guard.disarm();
                return Err(err);
            }

            let digest = hasher.finalize();
            let sha256_hex = encode_hex_lower(&digest);
            let sha_validated = Sha256Hex::try_new(&sha256_hex).map_err(|e| {
                AppError::Internal(anyhow::anyhow!("invalid computed sha256 hex: {e}"))
            })?;
            let blob_ref = BlobRef::LocalSha256(sha_validated);
            let final_path = self.blob_path(&sha256_hex)?;

            let level1 = self.sha256_dir().join(&sha256_hex[0..2]);
            let level2 = level1.join(&sha256_hex[2..4]);
            if let Err(err) = ensure_shard_dirs_async(&level1, &level2).await {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                tmp_guard.disarm();
                return Err(err);
            }

            // Atomically publish via hard_link (never overwrites existing immutable blob).
            // `AlreadyExists` means identical content is already stored -> deduplicated cleanly.
            let publish_res = match tokio::fs::hard_link(&tmp_path, &final_path).await {
                Ok(()) => {
                    sync_dir_async(level2).await?;
                    Ok(())
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
                Err(e) if e.kind() == ErrorKind::Unsupported => {
                    // Fallback on filesystems without hard links
                    tokio::fs::rename(&tmp_path, &final_path)
                        .await
                        .map_err(AppError::Io)?;
                    tmp_guard.disarm();
                    sync_dir_async(level2).await?;
                    return Ok(BlobPutResult {
                        blob_ref,
                        sha256_hex,
                        size_bytes: total_bytes,
                        stored_size_bytes: None,
                    });
                }
                Err(e) => Err(AppError::Io(e)),
            };

            let _ = tokio::fs::remove_file(&tmp_path).await;
            tmp_guard.disarm();
            publish_res?;

            Ok(BlobPutResult {
                blob_ref,
                sha256_hex,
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
    ) -> BoxFuture<'_, Result<BlobRangeStream, AppError>> {
        let blob_ref = blob_ref.clone();
        let expected_sha256 = expected_sha256.map(str::to_string);
        Box::pin(async move {
            let sha256_hex = Self::extract_local_sha256(&blob_ref)?;
            if let Some(ref exp_sha) = expected_sha256
                && (!is_valid_sha256_hex(exp_sha)
                    || !bool::from(sha256_hex.as_bytes().ct_eq(exp_sha.as_bytes())))
            {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "local blob digest does not match expected checksum"
                )));
            }
            let path = self.blob_path(sha256_hex)?;

            // Reject symlinks before open (defense-in-depth alongside O_NOFOLLOW)
            let sym_meta = match tokio::fs::symlink_metadata(&path).await {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(AppError::NotFound("Blob not found.".to_string()));
                }
                Err(e) => return Err(AppError::Io(e)),
            };
            if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
                return Err(AppError::Forbidden(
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
                    return Err(AppError::NotFound("Blob not found.".to_string()));
                }
                Err(e) => return Err(AppError::Io(e)),
            };

            let meta = file.metadata().await.map_err(AppError::Io)?;
            if !meta.is_file() {
                return Err(AppError::Forbidden(
                    "Invalid blob storage entry.".to_string(),
                ));
            }
            let total_size = meta.len();
            if let Some(exp_size) = expected_external_size
                && total_size != exp_size
            {
                return Err(AppError::Internal(anyhow::anyhow!(
                    "local blob size {total_size} does not match expected_external_size {exp_size}"
                )));
            }

            if total_size == 0 {
                if start != 0 || end_inclusive.is_some() {
                    return Err(AppError::BadRequest("Invalid byte range.".to_string()));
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
                return Err(AppError::BadRequest("Invalid byte range.".to_string()));
            }
            let end = end_inclusive.unwrap_or(total_size - 1).min(total_size - 1);
            if end < start {
                return Err(AppError::BadRequest("Invalid byte range.".to_string()));
            }
            let content_length = end - start + 1;

            if start > 0 {
                file.seek(SeekFrom::Start(start))
                    .await
                    .map_err(AppError::Io)?;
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

    fn stat(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, AppError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let sha256_hex = Self::extract_local_sha256(&blob_ref)?;
            let path = self.blob_path(sha256_hex)?;
            let meta = match tokio::fs::symlink_metadata(&path).await {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(AppError::Io(e)),
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(AppError::Forbidden(
                    "Invalid blob storage entry.".to_string(),
                ));
            }
            let modified_at = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            Ok(Some(BlobMeta {
                size_bytes: meta.len(),
                modified_at,
            }))
        })
    }

    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, AppError>> {
        let blob_ref = blob_ref.clone();
        Box::pin(async move {
            let sha256_hex = Self::extract_local_sha256(&blob_ref)?;
            let path = self.blob_path(sha256_hex)?;
            match tokio::fs::remove_file(&path).await {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
                Err(e) => Err(AppError::Io(e)),
            }
        })
    }
}

impl BlobStoreAdmin for LocalFsBlobStore {
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, AppError>> {
        let sha_root = self.sha256_dir();
        let cursor = cursor.map(str::to_string);
        let limit = limit.max(1);
        Box::pin(async move {
            let mut all = tokio::task::spawn_blocking(move || scan_blobs_sync(&sha_root))
                .await
                .map_err(|e| AppError::Internal(anyhow::anyhow!("blob scan task failed: {e}")))??;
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
            for item in page_items {
                let Ok(sha) = Sha256Hex::try_new(&item.sha256_hex) else {
                    continue;
                };
                let key = format!(
                    "sha256/{}/{}/{}",
                    &item.sha256_hex[0..2],
                    &item.sha256_hex[2..4],
                    item.sha256_hex
                );
                last_hex = Some(item.sha256_hex);
                entries.push(BlobListEntry {
                    blob_ref: BlobRef::LocalSha256(sha),
                    key,
                    size_bytes: item.size_bytes,
                    modified_at: item.modified_at,
                });
            }

            Ok(BlobListPage {
                entries,
                next_cursor: if has_more { last_hex } else { None },
            })
        })
    }

    fn delete_batch(
        &self,
        blobs: &[BlobRef],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, AppError>> {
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

async fn ensure_shard_dirs_async(level1: &Path, level2: &Path) -> Result<(), AppError> {
    let l1 = level1.to_path_buf();
    let l2 = level2.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        for dir in [&l1, &l2] {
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
        }
        Ok(())
    })
    .await
    .map_err(|e| AppError::Internal(anyhow::anyhow!("shard dir task failed: {e}")))?
    .map_err(AppError::Io)
}

async fn sync_dir_async(dir: PathBuf) -> Result<(), AppError> {
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let f = fs::File::open(&dir)?;
        f.sync_all()
    })
    .await
    .map_err(|e| AppError::Internal(anyhow::anyhow!("dir fsync task failed: {e}")))?
    .map_err(AppError::Io)
}

fn sweep_stale_tmp_parts(tmp_dir: &Path, max_age: Duration) -> Result<()> {
    let now = SystemTime::now();
    let entries = fs::read_dir(tmp_dir)
        .with_context(|| format!("failed to read tmp dir {}", tmp_dir.display()))?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("part") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let age = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .unwrap_or_default();
        if age >= max_age {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

fn scan_blobs_sync(sha_root: &Path) -> Result<Vec<BlobEntry>, AppError> {
    let mut out = Vec::new();
    let l1_entries = match fs::read_dir(sha_root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(AppError::Io(e)),
    };
    for l1 in l1_entries {
        let l1 = l1.map_err(AppError::Io)?;
        let l1_meta = fs::symlink_metadata(l1.path()).map_err(AppError::Io)?;
        if !l1_meta.file_type().is_dir() {
            continue;
        }
        let Some(hh) = l1.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if hh.len() != 2 || !hh.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            continue;
        }
        for l2 in fs::read_dir(l1.path()).map_err(AppError::Io)? {
            let l2 = l2.map_err(AppError::Io)?;
            let l2_meta = fs::symlink_metadata(l2.path()).map_err(AppError::Io)?;
            if !l2_meta.file_type().is_dir() {
                continue;
            }
            let Some(jj) = l2.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if jj.len() != 2 || !jj.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                continue;
            }
            for item in fs::read_dir(l2.path()).map_err(AppError::Io)? {
                let item = item.map_err(AppError::Io)?;
                let meta = fs::symlink_metadata(item.path()).map_err(AppError::Io)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    continue;
                }
                let Some(hex) = item.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if !is_valid_sha256_hex(&hex) || !hex.starts_with(&format!("{hh}{jj}")) {
                    continue;
                }
                let modified_at = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                out.push(BlobEntry {
                    sha256_hex: hex,
                    size_bytes: meta.len(),
                    modified_at,
                });
            }
        }
    }
    Ok(out)
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn temp_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("lifecontext-blob-test-{label}-{}", Uuid::now_v7()))
    }

    #[tokio::test]
    async fn put_dedup_stat_range_and_delete() -> anyhow::Result<()> {
        let root = temp_root("crud");
        let store = LocalFsBlobStore::open(root.clone())?;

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

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn put_enforces_max_bytes_and_cleans_part_file() -> anyhow::Result<()> {
        let root = temp_root("maxbytes");
        let store = LocalFsBlobStore::open(root.clone())?;

        let big = vec![b'A'; 200];
        let err = store
            .put(Box::pin(Cursor::new(big)), 100)
            .await
            .err()
            .context("oversized put must fail")?;
        assert!(matches!(err, AppError::PayloadTooLarge(_)));

        // .tmp directory must be empty (no leaked .part file)
        let leftover: Vec<_> = fs::read_dir(root.join(".tmp"))?.collect();
        assert!(leftover.is_empty());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn open_range_and_stat_reject_path_traversal_and_symlinks() -> anyhow::Result<()> {
        let root = temp_root("security");
        let store = LocalFsBlobStore::open(root.clone())?;

        // Path traversal / invalid hex rejected at BlobRef parse & blob_path boundary
        assert!(BlobRef::parse("blob:sha256/../../etc/passwd").is_none());
        assert!(BlobRef::parse(&format!("blob:sha256/{}", "A".repeat(64))).is_none());
        assert!(matches!(
            store.blob_path("../../etc/passwd"),
            Err(AppError::BadRequest(_))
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
                Err(AppError::Forbidden(_))
            ));
            assert!(matches!(
                store.open_range(&fake_ref, 0, None, None, None).await,
                Err(AppError::Forbidden(_))
            ));
            // list_page skips symlinks
            assert!(store.list_page(None, 100).await?.entries.is_empty());
        }

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
