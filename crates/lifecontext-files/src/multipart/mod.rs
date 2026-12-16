macro_rules! session_select_sql {
    ($suffix:literal) => {
        concat!(
            "SELECT
               id,
               file_id,
               user_id,
               actor,
               item_id,
               replace_file_id,
               capability_token_hash,
               store_name,
               store_id,
               blob_id,
               s3_key,
               s3_upload_id,
               s3_etag,
               chunks_per_part,
               gen_id,
               gen_commitment,
               encrypted_dek,
               filename,
               description,
               declared_mime_type,
               resolved_mime_type,
               reason,
               total_size_bytes,
               part_size_bytes,
               total_parts,
               next_part_number,
               in_flight_part,
               sha256_checkpoint,
               computed_sha256,
               expected_sha256,
               status,
               created_at,
               updated_at,
               expires_at,
               (expires_at <= now()) AS is_expired,
               (in_flight_until IS NOT NULL AND in_flight_until > now()) AS lease_active,
               (updated_at < now() - interval '15 minutes') AS is_stale_15m
             FROM mcp.blob_uploads ",
            $suffix
        )
    };
}

mod session;
mod sweeper;
#[cfg(test)]
mod tests;
mod types;
mod upload;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use lifecontext_blobs::crypto::verify_gen_kek_commitment;
use lifecontext_blobs::registry::StoreRegistry;
use lifecontext_blobs::s3_store::S3BlobStore;
use lifecontext_core::config::{Config, RecipientPolicy};
use lifecontext_core::db::DbPools;
use lifecontext_core::error::AppError;
use lifecontext_core::validated::{GenerationCommitment, StoreName};
use tokio::sync::{OwnedMutexGuard, Semaphore};
use uuid::Uuid;
use zeroize::Zeroizing;

use self::types::{UploadSessionRow, VerifiedSessionStore, release_fenced_lease_on_pool};

pub use self::types::{
    MultipartCaller, MultipartFraming, MultipartInitInput, MultipartInitResponse,
    MultipartPartResponse, MultipartStatusResponse, MultipartSweepStats, compute_multipart_framing,
    hash_capability_token, multipart_error_response,
};

/// Durable resumable S3 multipart upload engine & background sweeper (RFC 0006 Phase 2).
///
/// Designed to be shared across `/u/{tok}/multipart/*` (`lifecontext-files`),
/// `/api/content/items/{id}/files/multipart/*` (`lifecontext-console`), and the background
/// sweeper task (`crates/lifecontext/src/server.rs`).
pub struct MultipartUploadService {
    config: Arc<Config>,
    pools: DbPools,
    registry: Option<Arc<StoreRegistry>>,
    transfer_semaphore: Arc<Semaphore>,
    in_process_locks: Mutex<HashMap<Uuid, Weak<tokio::sync::Mutex<()>>>>,
}

impl std::fmt::Debug for MultipartUploadService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultipartUploadService")
            .field("default_store", &self.config.files.default_store)
            .field("has_registry", &self.registry.is_some())
            .finish()
    }
}

impl MultipartUploadService {
    /// Construct a new durable multipart upload service.
    ///
    /// Pass `registry = Some(Arc<StoreRegistry>)` in production / S3 setups so S3 multipart
    /// uploads are enabled; when `registry` is `None` or `default_store` is local, `init_upload`
    /// cleanly rejects requests with `400 MULTIPART_UNSUPPORTED_STORE`.
    pub fn new(
        config: Arc<Config>,
        pools: DbPools,
        registry: Option<Arc<StoreRegistry>>,
        transfer_semaphore: Arc<Semaphore>,
    ) -> Self {
        Self {
            config,
            pools,
            registry,
            transfer_semaphore,
            in_process_locks: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` when the active `default_store` is a writable S3 store capable of
    /// resumable multipart uploads.
    pub fn is_s3_default_store(&self) -> bool {
        self.default_s3_store().is_some()
    }

    /// Effective single-shot upload cutoff in bytes for the current `default_store`.
    pub fn default_upload_cutoff_bytes(&self) -> u64 {
        match self.default_s3_store() {
            Some(s3) => s3
                .store_config()
                .effective_upload_cutoff_bytes(&self.config.files),
            None => self.config.files.upload_cutoff_bytes,
        }
    }

    /// Shared transfer concurrency semaphore.
    pub fn transfer_semaphore(&self) -> &Arc<Semaphore> {
        &self.transfer_semaphore
    }

    /// Optional [`StoreRegistry`] backing this multipart service.
    pub fn registry(&self) -> Option<&Arc<StoreRegistry>> {
        self.registry.as_ref()
    }

    fn default_s3_store(&self) -> Option<Arc<S3BlobStore>> {
        let registry = self.registry.as_ref()?;
        let s3 = registry.s3_store(registry.default_store_name())?;
        if s3.store_config().encryption.recipient_policy == RecipientPolicy::LegacyReadOnly {
            return None;
        }
        Some(s3)
    }

    fn resolve_verified_session_store(
        &self,
        session: &UploadSessionRow,
        require_writable_policy: bool,
    ) -> Result<VerifiedSessionStore, AppError> {
        let Some(ref registry) = self.registry else {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "S3 store registry is not available for this upload session.",
            ));
        };
        let store_name = StoreName::try_new(&session.store_name).map_err(|_| {
            AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload store name is invalid or no longer configured.",
            )
        })?;
        let Some(s3_store) = registry.s3_store(&store_name) else {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload store is no longer configured on this server.",
            ));
        };
        if require_writable_policy
            && s3_store.store_config().encryption.recipient_policy
                == RecipientPolicy::LegacyReadOnly
        {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload store is read-only and cannot accept multipart writes.",
            ));
        }

        let runtime = s3_store.key_runtime();
        let store_id = runtime.store_id();
        if store_id.as_uuid() != session.store_id {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload store_id no longer matches live store configuration.",
            ));
        }
        let gen_id = u32::try_from(session.gen_id).map_err(|_| {
            AppError::conflict_code("GENERATION_REVOKED", "Upload generation id is invalid.")
        })?;
        let Some(gen_kek) = runtime.gen_kek(gen_id) else {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload encryption generation has been revoked.",
            ));
        };
        let expected_commitment =
            GenerationCommitment::try_new(&session.gen_commitment).map_err(|_| {
                AppError::conflict_code(
                    "GENERATION_REVOKED",
                    "Upload generation commitment is invalid.",
                )
            })?;
        if !verify_gen_kek_commitment(store_id, gen_id, gen_kek, &expected_commitment) {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload encryption generation commitment no longer matches live runtime.",
            ));
        }

        let gen_kek_copy = Zeroizing::new(*gen_kek);
        Ok(VerifiedSessionStore {
            s3_store,
            store_id,
            gen_id,
            gen_kek: gen_kek_copy,
        })
    }

    fn try_acquire_in_process_lock(&self, upload_id: Uuid) -> Option<OwnedMutexGuard<()>> {
        let lock_arc = {
            let mut map = match self.in_process_locks.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if map.len() > 256 {
                map.retain(|_, weak| weak.strong_count() > 0);
            }
            if let Some(existing) = map.get(&upload_id).and_then(Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(tokio::sync::Mutex::new(()));
                map.insert(upload_id, Arc::downgrade(&fresh));
                fresh
            }
        };
        lock_arc.try_lock_owned().ok()
    }

    async fn release_fenced_lease(&self, upload_id: Uuid, attempt_id: Uuid, lease_epoch: i64) {
        release_fenced_lease_on_pool(self.pools.main_pool(), upload_id, attempt_id, lease_epoch)
            .await;
    }
}
