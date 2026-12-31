//! How do the bytes of a file get in and out?
//!
//! Never knows: How bytes are encrypted and stored, or where a file may go.
//!
//! Bytes come and go through the console, an assistant or a link. A link is a secret: until it expires, whoever has it
//! acts for the person who made it, but only for that one file or upload. Every read of a file asks PostgreSQL first.

pub mod capability;
pub mod download;
pub mod error;
pub mod multipart;
pub mod options;
pub mod security;
mod state;
mod store;
#[cfg(test)]
mod test_support;
pub mod upload;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

pub use capability::{
    DownloadCap, DownloadToken, FileLinks, MintUploadRequest, UploadCap, UploadState, UploadToken,
};
pub use error::{UploadError, UploadErrorCode, UploadErrorKind};
pub use multipart::{
    MultipartCaller, MultipartInitInput, MultipartInitResponse, MultipartPartResponse,
    MultipartStatusResponse, MultipartSweepStats, UploadCompletion,
};
use myctx_blobs::StoreRegistry;
use myctx_caller::{Caller, ServiceError};
use myctx_records::Records;
use myctx_records::signals::Signals;
use myctx_transactions::Keys;
use myctx_transactions::db::DbPools;
use myctx_types::blob::BlobError;
use myctx_types::{UploadUuid, VersionUuid};
use options::FileOptions;
pub use security::{
    INLINE_PREVIEW_MIMES, SniffedMime, enforce_upload_mime_policy, extract_and_validate_filename,
    format_bytes, is_inline_preview_allowed, resolve_and_enforce_upload_policy,
    resolve_upload_mime, sniff_mime,
};
pub use state::{FilesState, LinkMultipartInput, ReservedUpload};
pub use store::{FileStore, Staged};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
pub use upload::{
    DirectUploadRequest, commit_direct_upload, commit_multipart_upload, store_direct_upload,
};

use crate::download::StoredFile;

/// Holds capacity until the transfer finishes or is cancelled.
#[must_use = "keep the slot for the duration of the transfer"]
pub struct TransferSlot {
    _permit: OwnedSemaphorePermit,
}

/// Shared transfer budget, store registry and resumable upload locks for the
/// file gateway, web console and background sweeper.
///
/// Routes and tools hold it and cannot reach the database or the stores in it. So they can only call its methods and
/// the functions that take it.
pub struct FileTransfers {
    options: Arc<FileOptions>,
    pools: DbPools,
    keys: Keys,
    signals: Signals,
    records: Records,
    store: FileStore,
    registry: Option<Arc<StoreRegistry>>,
    transfer_semaphore: Arc<Semaphore>,
    in_process_locks: Mutex<HashMap<UploadUuid, Weak<tokio::sync::Mutex<()>>>>,
}

impl std::fmt::Debug for FileTransfers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileTransfers")
            .field(
                "default_store",
                &self
                    .registry
                    .as_ref()
                    .map(|stores| stores.default_store_name()),
            )
            .finish()
    }
}

impl FileTransfers {
    /// Without uploads in parts and without the check of the stores on this machine.
    pub fn new(
        options: Arc<FileOptions>,
        pools: DbPools,
        keys: Keys,
        signals: Signals,
        store: FileStore,
    ) -> Self {
        Self::with(options, pools, keys, signals, store, None)
    }

    pub fn with_registry(
        options: Arc<FileOptions>,
        pools: DbPools,
        keys: Keys,
        signals: Signals,
        registry: Arc<StoreRegistry>,
    ) -> Self {
        let store = FileStore::new(registry.clone());
        Self::with(options, pools, keys, signals, store, Some(registry))
    }

    fn with(
        options: Arc<FileOptions>,
        pools: DbPools,
        keys: Keys,
        signals: Signals,
        store: FileStore,
        registry: Option<Arc<StoreRegistry>>,
    ) -> Self {
        let transfer_semaphore = Arc::new(Semaphore::new(options.max_concurrent_transfers.max(1)));
        Self {
            options,
            records: Records::new(pools.clone(), keys.clone(), signals.clone()),
            pools,
            keys,
            signals,
            store,
            registry,
            transfer_semaphore,
            in_process_locks: Mutex::new(HashMap::new()),
        }
    }

    pub fn options(&self) -> &Arc<FileOptions> {
        &self.options
    }

    pub fn links(&self) -> FileLinks<'_> {
        FileLinks::new(&self.pools, &self.keys, &self.options)
    }

    /// For the place and the limits of an upload.
    pub fn records(&self) -> &Records {
        &self.records
    }

    /// To save new contents or throw them away. Only [`download::find_contents`] reads from it.
    pub fn store(&self) -> &FileStore {
        &self.store
    }

    /// [`download::find_contents`] for routes and tools.
    pub async fn find_contents(
        &self,
        caller: &Caller,
        file_id: VersionUuid,
    ) -> Result<Option<StoredFile>, ServiceError> {
        download::find_contents(&self.pools, &self.store, caller, file_id).await
    }

    /// Whether the stores on this machine work. Nobody gets the stores themselves, because they hold their keys.
    pub fn check_local_stores(&self) -> Result<(), BlobError> {
        self.registry
            .as_ref()
            .ok_or_else(|| BlobError::Internal(anyhow::anyhow!("no stores are open")))?
            .verify_local_stores_health()
    }

    /// Acquire a bounded transfer concurrency semaphore permit, mapping shutdown and timeout
    /// deterministically to `503 Service Unavailable`.
    pub async fn acquire(&self) -> Result<TransferSlot, ServiceError> {
        match tokio::time::timeout(
            Duration::from_secs(5),
            self.transfer_semaphore.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(TransferSlot { _permit: permit }),
            Ok(Err(_)) => Err(ServiceError::Unavailable(
                "Server is shutting down.".to_string(),
            )),
            Err(_) => Err(ServiceError::Unavailable(
                "Too many concurrent file transfers; please retry shortly.".to_string(),
            )),
        }
    }
}
