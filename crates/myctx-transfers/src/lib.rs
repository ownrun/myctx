//! How do the bytes of a file get in and out?
//!
//! Never knows: How bytes are encrypted, or where a file may go.
//!
//! Bytes come and go through the console, an assistant or a link. A link is a secret: until it expires, whoever has it
//! acts for the person who made it, but only for that one file or upload. Every read of a file asks PostgreSQL first.
//!
//! Only an S3 store takes uploads in parts. This crate saves the upload ID in the database so that the upload can
//! continue after a restart. An upload in parts that began through a link has its own time limit, so it can still
//! be completed after the link has expired.
//!
//! It also reads the text of files, for a person or assistant who opens one and for the search.
//!
//! The caller schedules three jobs. [`FileTransfers::run_background_sweeper`] finishes or cancels uploads in parts that nobody
//! completed. [`text::Extractor::run`] saves text for search. [`gc::clean`] removes overdue trash and unused files.
//!
//! All transfers of one [`FileTransfers`] share a limit, so a server needs only one. The worker that reads texts does not
//! count.
//!
//! It uses the database through `myctx-database`, and the stores through `myctx-blobs`. It logs what no caller hears: the
//! background jobs, a clean-up that failed after another error, and the cause of an error whose answer does not name it. No log
//! line has the text of a file.

pub mod download;
mod error;
mod file_type;
pub mod gc;
mod link_uploads;
mod links;
mod multipart;
pub mod options;
mod receive;
mod store;
#[cfg(test)]
mod test_support;
pub mod text;
mod upload;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

pub use error::{TransferError, UploadError, UploadErrorCode, UploadErrorKind};
pub use file_type::{known_upload_format_names, known_upload_types};
pub use link_uploads::{LinkMultipartInput, NoUpload, ReservedUpload, UploadOffer};
pub use links::{
    DownloadLink, DownloadToken, FileLinks, NewUploadLink, UploadLink, UploadState, UploadToken,
};
pub use multipart::{
    MultipartCaller, MultipartInitInput, MultipartInitResponse, MultipartPartResponse,
    MultipartStatusResponse, MultipartSweepStats, UploadCompletion, parse_expected_sha256,
};
use myctx_blobs::StoreRegistry;
use myctx_database::db::DbPools;
use myctx_database::{Caller, Database, ServiceError};
use myctx_sealing::Keys;
use myctx_types::blob::BlobError;
use myctx_types::{UploadUuid, VersionUuid};
pub use receive::{AllowedTypes, IncomingFile, ReceivedFile, UploadName};
pub use store::{FileStore, Staged};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
pub use upload::{DirectUploadRequest, store_direct_upload};

use crate::download::StoredFile;
use crate::options::FileOptions;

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
    database: Database,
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
        database: Database,
        pools: DbPools,
        keys: Keys,
        store: FileStore,
    ) -> Self {
        Self::with(options, database, pools, keys, store, None)
    }

    pub fn with_registry(
        options: Arc<FileOptions>,
        database: Database,
        pools: DbPools,
        keys: Keys,
        registry: Arc<StoreRegistry>,
    ) -> Self {
        let store = FileStore::new(registry.clone());
        Self::with(options, database, pools, keys, store, Some(registry))
    }

    fn with(
        options: Arc<FileOptions>,
        database: Database,
        pools: DbPools,
        keys: Keys,
        store: FileStore,
        registry: Option<Arc<StoreRegistry>>,
    ) -> Self {
        let transfer_semaphore = Arc::new(Semaphore::new(options.max_concurrent_transfers.max(1)));
        Self {
            options,
            database,
            pools,
            keys,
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

    /// Find the contents of a version the caller may read. If the read needs approval, check it and log the read.
    /// `None` means that the file is not visible or only links to another system.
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

    /// Waits up to 5 seconds until another file may be sent or received. Fails with `Unavailable` after that, and if the
    /// server stops.
    pub async fn acquire(&self) -> Result<TransferSlot, TransferError> {
        match tokio::time::timeout(
            Duration::from_secs(5),
            self.transfer_semaphore.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(TransferSlot { _permit: permit }),
            Ok(Err(_)) => Err(TransferError::Unavailable(
                "Server is shutting down.".to_string(),
            )),
            Err(_) => Err(TransferError::Unavailable(
                "Too many concurrent file transfers; please retry shortly.".to_string(),
            )),
        }
    }
}
