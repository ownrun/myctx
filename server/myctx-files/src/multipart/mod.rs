#![expect(clippy::disallowed_methods, reason = "upload sessions live in mcp.*")]

macro_rules! session_select_sql {
    ($suffix:literal) => {
        concat!(
            "SELECT
               id,
               file_id,
               user_id,
               actor,
               document_id,
               replace_file_id,
               space,
               prefix,
               sensitive,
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
               sealed_description AS sealed,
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

mod drain;
mod session;
mod sweeper;
#[cfg(test)]
mod tests;
mod types;
mod upload;

use std::sync::{Arc, Weak};

use myctx_blobs::crypto::verify_gen_kek_commitment;
use myctx_blobs::s3_store::S3EncryptedBlobStore;
use myctx_config::RecipientPolicy;
use myctx_types::{GenerationCommitment, UploadUuid};
use tokio::sync::OwnedMutexGuard;
use zeroize::Zeroizing;

pub use self::drain::{DrainUploadsReport, run_keys_drain_uploads};
pub(crate) use self::types::acquire_upload_advisory_lock;
pub use self::types::{
    MultipartCaller, MultipartFraming, MultipartInitInput, MultipartInitResponse,
    MultipartPartResponse, MultipartStatusResponse, MultipartSweepStats, compute_multipart_framing,
};
use self::types::{UploadSessionRow, VerifiedSessionStore, release_fenced_lease_on_pool};
use crate::FileTransfers;
use crate::error::{UploadError, UploadErrorCode};

impl FileTransfers {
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

    fn default_s3_store(&self) -> Option<Arc<S3EncryptedBlobStore>> {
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
    ) -> Result<VerifiedSessionStore, UploadError> {
        let Some(ref registry) = self.registry else {
            return Err(UploadError::coded(
                UploadErrorCode::GenerationRevoked,
                "S3 store registry is not available for this upload session.",
            ));
        };
        let Some(s3_store) = registry.s3_store(&session.store_name) else {
            return Err(UploadError::coded(
                UploadErrorCode::GenerationRevoked,
                "Upload store is no longer configured on this server.",
            ));
        };
        if require_writable_policy
            && s3_store.store_config().encryption.recipient_policy
                == RecipientPolicy::LegacyReadOnly
        {
            return Err(UploadError::coded(
                UploadErrorCode::GenerationRevoked,
                "Upload store is read-only and cannot accept multipart writes.",
            ));
        }

        let runtime = s3_store.key_runtime();
        let store_id = runtime.store_id();
        if store_id != session.store_id {
            return Err(UploadError::coded(
                UploadErrorCode::GenerationRevoked,
                "Upload store_id no longer matches live store configuration.",
            ));
        }
        let gen_id = u32::try_from(session.gen_id).map_err(|_out_of_range| {
            UploadError::coded(
                UploadErrorCode::GenerationRevoked,
                "Upload generation id is invalid.",
            )
        })?;
        let Some(gen_kek) = runtime.gen_kek(gen_id) else {
            return Err(UploadError::coded(
                UploadErrorCode::GenerationRevoked,
                "Upload encryption generation has been revoked.",
            ));
        };
        let expected_commitment =
            GenerationCommitment::try_new(&session.gen_commitment).map_err(|_invalid| {
                UploadError::coded(
                    UploadErrorCode::GenerationRevoked,
                    "Upload generation commitment is invalid.",
                )
            })?;
        if !verify_gen_kek_commitment(store_id, gen_id, gen_kek, &expected_commitment)
            .map_err(anyhow::Error::from)?
        {
            return Err(UploadError::coded(
                UploadErrorCode::GenerationRevoked,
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

    fn try_acquire_in_process_lock(&self, upload_id: UploadUuid) -> Option<OwnedMutexGuard<()>> {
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

    async fn release_fenced_lease(
        &self,
        upload_id: UploadUuid,
        attempt_id: uuid::Uuid,
        lease_epoch: i64,
    ) {
        release_fenced_lease_on_pool(self.pools.main_pool(), upload_id, attempt_id, lease_epoch)
            .await;
    }
}

/// Whether completion published this file or found an earlier successful commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadCompletion {
    Created,
    AlreadyPublished,
}
