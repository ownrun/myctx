use std::pin::Pin;

use myctx_types::blob::{
    BlobDeleteBatchResult, BlobError, BlobListEntry, BlobListPage, BlobPutResult, BlobRef,
    BoxFuture,
};
use tokio::io::AsyncRead;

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
    /// `expected_external_size` (plaintext `L_p` that the caller recorded) and
    /// `expected_sha256` (its recorded checksum) allow encrypted S3 stores to target the exact
    /// 160-byte EOF footer offset and authenticate plaintext length and SHA-256 digest.
    ///
    /// In the stores of this crate, reading the whole file checks it against its SHA-256: damaged contents end with
    /// an error before the last bytes.
    fn open_range(
        &self,
        blob_ref: &BlobRef,
        start: u64,
        end_inclusive: Option<u64>,
        expected_external_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>>;

    /// The size of the file in bytes, without reading its contents. `None` if the store does not have it.
    fn size(&self, blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<u64>, BlobError>>;

    /// Delete a blob that no file uses. The server does so when an upload fails. Garbage collection uses
    /// [`BlobStoreGc::delete_batch`].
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

    /// Delete a batch of listed, unreferenced blobs and report deleted vs failed references. A blob
    /// that was stored again since it was listed stays, and is in neither list.
    fn delete_batch(
        &self,
        blobs: &[BlobListEntry],
    ) -> BoxFuture<'_, Result<BlobDeleteBatchResult, BlobError>>;
}
