//! How do the bytes of a file get in and out?
//!
//! Never knows: The web addresses and tools of the server.

pub mod capability;
pub mod download;
pub mod error;
pub mod multipart;
pub mod options;
pub mod security;
mod state;
#[cfg(any(test, feature = "test-util"))]
pub mod test_support;
pub mod text;
pub mod upload;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

pub use capability::{DownloadCap, FileLinks, MintUploadRequest, UploadCap, UploadState};
pub use error::{UploadError, UploadErrorCode, UploadErrorKind};
pub use multipart::{
    MultipartCaller, MultipartInitInput, MultipartInitResponse, MultipartPartResponse,
    MultipartStatusResponse, MultipartSweepStats, UploadCompletion,
};
use myctx_blobs::StoreRegistry;
use myctx_caller::ServiceError;
use myctx_core::db::DbPools;
use myctx_types::UploadUuid;
use options::FileOptions;
pub use security::{
    INLINE_PREVIEW_MIMES, SniffedMime, enforce_upload_mime_policy, extract_and_validate_filename,
    format_bytes, is_inline_preview_allowed, resolve_and_enforce_upload_policy,
    resolve_upload_mime, sniff_mime,
};
pub use state::{FilesState, LinkMultipartInput, ReservedUpload};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
pub use upload::{
    CommitUploadParams, DirectUploadRequest, PlaceRequest, UploadPlace, UploadReaders,
    UploadedFileResult, commit_direct_upload, commit_multipart_upload, store_direct_upload,
};

/// Holds capacity until the transfer finishes or is cancelled.
#[must_use = "keep the slot for the duration of the transfer"]
pub struct TransferSlot {
    _permit: OwnedSemaphorePermit,
}

/// Shared transfer budget, store registry and resumable upload locks for the
/// file gateway, web console and background sweeper.
pub struct FileTransfers {
    options: Arc<FileOptions>,
    pools: DbPools,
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
    pub fn new(
        options: Arc<FileOptions>,
        pools: DbPools,
        registry: Option<Arc<StoreRegistry>>,
    ) -> Self {
        let transfer_semaphore = Arc::new(Semaphore::new(options.max_concurrent_transfers.max(1)));
        Self {
            options,
            pools,
            registry,
            transfer_semaphore,
            in_process_locks: Mutex::new(HashMap::new()),
        }
    }

    pub fn options(&self) -> &Arc<FileOptions> {
        &self.options
    }

    /// Optional [`StoreRegistry`] backing this multipart service.
    pub fn registry(&self) -> Option<&Arc<StoreRegistry>> {
        self.registry.as_ref()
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
            Ok(Err(_)) => Err(ServiceError::ServiceUnavailable(
                "Server is shutting down.".to_string(),
            )),
            Err(_) => Err(ServiceError::ServiceUnavailable(
                "Too many concurrent file transfers; please retry shortly.".to_string(),
            )),
        }
    }
}
