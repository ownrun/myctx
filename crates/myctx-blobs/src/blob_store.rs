//! What every store can do.

use std::pin::Pin;
use std::time::SystemTime;

use myctx_types::Sha256Hex;
use myctx_types::blob::{BlobError, BlobPutResult, BlobRef, BoxFuture};
use tokio::io::AsyncRead;

/// How much of a file is read at once.
pub(crate) const READ_BUFFER_BYTES: usize = 64 * 1024;

/// The size of a file with `more` bytes, or an error if it may not be that large.
pub(crate) fn add_within_limit(size: u64, more: usize, max_bytes: u64) -> Result<u64, BlobError> {
    let size = size.saturating_add(more as u64);
    if size > max_bytes {
        return Err(BlobError::PayloadTooLarge(format!(
            "File exceeds maximum allowed size of {max_bytes} bytes."
        )));
    }
    Ok(size)
}

/// Opened byte range stream over a server-managed blob.
pub struct BlobRangeStream {
    pub reader: Pin<Box<dyn AsyncRead + Send>>,
    pub total_size: u64,
}

/// Single entry returned by paginated `BlobStoreGc::list_page` enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobListEntry {
    pub blob_ref: BlobRef,
    /// Backend-specific object key (e.g. `<prefix>/blobs/hh/jj/<uuidv7>` or `sha256/hh/jj/<hex>`).
    pub key: String,
    pub size_bytes: u64,
    /// When it was stored. `None` if the disk has no usable date. Then nobody knows its age, so it is never deleted.
    pub modified_at: Option<SystemTime>,
}

/// Single page returned by `BlobStoreGc::list_page`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobListPage {
    pub entries: Vec<BlobListEntry>,
    /// Opaque continuation token for the next `list_page` call, or `None` when complete.
    pub next_cursor: Option<String>,
}

/// Batch deletion report returned by `BlobStoreGc::delete_batch`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlobDeleteBatchResult {
    pub deleted: Vec<BlobRef>,
    pub failed: Vec<(BlobRef, String)>,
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
    /// The caller passes the SHA-256 that it recorded, and the size if it has it. A file with others is refused.
    /// With the size, a store in S3 can read a small file with one request.
    ///
    /// In the stores of this crate, reading the whole file checks it against its SHA-256: damaged contents end with
    /// an error before the last bytes.
    fn open_range(
        &self,
        blob_ref: &BlobRef,
        start: u64,
        end_inclusive: Option<u64>,
        expected_size: Option<u64>,
        expected_sha256: &Sha256Hex,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>>;

    /// The size of the file in bytes, without reading its contents. `None` if the store does not have it.
    fn size(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<u64>, BlobError>>;

    /// Delete a blob that no file uses. The server does so when an upload fails. Garbage collection uses
    /// [`BlobStoreGc::delete_batch`]. Returns `false` if the store did not have it.
    fn delete(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>>;
}

/// Lists the files of a store and deletes those that nobody uses.
pub trait BlobStoreGc: Send + Sync {
    /// Enumerate one page of blobs (never buffers unbounded key lists in memory).
    fn list_page(
        &self,
        cursor: Option<&str>,
        limit: usize,
    ) -> BoxFuture<'_, Result<BlobListPage, BlobError>>;

    /// Delete a batch of listed, unreferenced blobs and report deleted vs failed references. A blob
    /// that was stored again since it was listed stays, and is in neither list.
    fn delete_batch(
        &self,
        blobs: &[BlobListEntry],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>>;
}
