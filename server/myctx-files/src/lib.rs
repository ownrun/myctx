pub mod capability;
pub mod download;
pub mod gc;
pub mod migrate;
pub mod multipart;
pub mod routes;
pub mod security;
#[cfg(test)]
mod test_support;
pub mod upload;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use myctx_blobs::StoreRegistry;
use myctx_core::config::Config;
use myctx_core::db::DbPools;
use myctx_core::error::AppError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

pub use capability::{InMemoryCapabilityStore, generate_nonce_128, generate_token_256};
pub use gc::{
    GC_GRACE_PERIOD, GcBlobsOptions, GcBlobsReport, GcStats, StoreGcReport,
    assert_db_owner_context, min_safe_gc_grace_period, run_gc_blobs, run_gc_blobs_with_options,
    sweep_unreferenced_blobs, sweep_unreferenced_blobs_with_options,
};
pub use migrate::{
    DEFAULT_MIGRATE_CONCURRENCY, LocalPreflightConflict, MAX_MIGRATE_CONCURRENCY,
    MigrateBlobFailure, MigrateBlobsOptions, MigrateBlobsReport, MigrateCandidateRow,
    check_local_destination_preflight, copy_and_verify_single_blob,
    format_local_preflight_conflicts, open_registry_for_migrate_blobs, run_migrate_blobs,
};
pub use multipart::{
    MultipartCaller, MultipartFraming, MultipartInitInput, MultipartInitResponse,
    MultipartPartResponse, MultipartStatusResponse, MultipartSweepStats, compute_multipart_framing,
    hash_capability_token, multipart_error_response,
};
pub use routes::{FilesState, router};
pub use security::{
    INLINE_PREVIEW_MIMES, ParsedRange, SniffedMime, build_content_disposition,
    decode_header_filename, enforce_upload_mime_policy, escape_html, extract_and_validate_filename,
    extract_cookie, format_bytes, is_inline_preview_allowed, normalize_and_validate_mime_type,
    parse_byte_range, resolve_and_enforce_upload_policy, resolve_upload_mime, sanitize_filename,
    sniff_mime, verify_same_origin,
};
pub use upload::{
    CommitUploadParams, DirectUploadRequest, MAX_DESCRIPTION_BYTES, MAX_INLINE_BYTEA_BYTES,
    ReplaceMissingBehavior, StagedUpload, UploadDestination, UploadedFileResult,
    commit_staged_upload, commit_staged_upload_with_file_id, map_multipart_error,
    map_multipart_rejection, read_bounded_multipart_text_field, read_multipart_file_prefix,
    resolve_file_size, stage_multipart_file_field, store_direct_upload,
    store_direct_upload_with_registry,
};

/// Holds capacity until the transfer finishes or is cancelled.
#[must_use = "keep the slot for the duration of the transfer"]
pub struct TransferSlot(OwnedSemaphorePermit);

/// Shared transfer budget, store registry and resumable upload locks for the
/// file gateway, web console and background sweeper.
pub struct FileTransfers {
    config: Arc<Config>,
    pools: DbPools,
    registry: Option<Arc<StoreRegistry>>,
    transfer_semaphore: Arc<Semaphore>,
    in_process_locks: Mutex<HashMap<Uuid, Weak<tokio::sync::Mutex<()>>>>,
}

impl std::fmt::Debug for FileTransfers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileTransfers")
            .field("default_store", &self.config.files.default_store)
            .field("has_registry", &self.registry.is_some())
            .finish()
    }
}

impl FileTransfers {
    pub fn new(config: Arc<Config>, pools: DbPools, registry: Option<Arc<StoreRegistry>>) -> Self {
        let transfer_semaphore =
            Arc::new(Semaphore::new(config.files.max_concurrent_transfers.max(1)));
        Self {
            config,
            pools,
            registry,
            transfer_semaphore,
            in_process_locks: Mutex::new(HashMap::new()),
        }
    }

    /// Optional [`StoreRegistry`] backing this multipart service.
    pub fn registry(&self) -> Option<&Arc<StoreRegistry>> {
        self.registry.as_ref()
    }

    /// Acquire a bounded transfer concurrency semaphore permit, mapping shutdown and timeout
    /// deterministically to `503 Service Unavailable`.
    pub async fn acquire(&self) -> Result<TransferSlot, AppError> {
        match tokio::time::timeout(
            Duration::from_secs(5),
            self.transfer_semaphore.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(TransferSlot(permit)),
            Ok(Err(_)) => Err(AppError::ServiceUnavailable(
                "Server is shutting down.".to_string(),
            )),
            Err(_) => Err(AppError::ServiceUnavailable(
                "Too many concurrent file transfers; please retry shortly.".to_string(),
            )),
        }
    }
}
