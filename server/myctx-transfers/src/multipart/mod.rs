#![expect(clippy::disallowed_methods, reason = "upload sessions live in mcp.*")]

macro_rules! session_select_sql {
    ($suffix:literal) => {
        concat!(
            "SELECT
               id,
               file_id,
               coalesce(published_version_id, file_id) AS version_id,
               user_id,
               actor,
               document_id,
               replace_file_id,
               space,
               prefix,
               details,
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

mod session;
mod sweeper;
#[cfg(test)]
mod tests;
mod types;
mod upload;

use std::sync::{Arc, Weak};

use myctx_blobs::S3EncryptedBlobStore;
use myctx_blobs::uploads::{PartUpload, ResumeUploadError};
use myctx_types::UploadUuid;
use tokio::sync::OwnedMutexGuard;

pub(crate) use self::types::acquire_upload_advisory_lock;
pub use self::types::{
    MultipartCaller, MultipartInitInput, MultipartInitResponse, MultipartPartResponse,
    MultipartStatusResponse, MultipartSweepStats,
};
use self::types::{UploadSessionRow, release_fenced_lease_on_pool};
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
            Some(s3) => s3.options().upload_cutoff_bytes,
            None => self.options.upload_cutoff_bytes,
        }
    }

    fn default_s3_store(&self) -> Option<Arc<S3EncryptedBlobStore>> {
        let registry = self.registry.as_ref()?;
        let s3 = registry.s3_store(registry.default_store_name())?;
        s3.accepts_uploads().then_some(s3)
    }

    fn resume_session_upload(
        &self,
        session: &UploadSessionRow,
        require_writable_policy: bool,
    ) -> Result<PartUpload, UploadError> {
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
        if require_writable_policy && !s3_store.accepts_uploads() {
            return Err(UploadError::coded(
                UploadErrorCode::GenerationRevoked,
                "Upload store is read-only and cannot accept multipart writes.",
            ));
        }
        s3_store
            .resume_upload(&session.upload)
            .map_err(|err| match err {
                ResumeUploadError::Internal(err) => err.into(),
                ResumeUploadError::OtherStore
                | ResumeUploadError::InvalidGeneration
                | ResumeUploadError::GenerationNotLoaded
                | ResumeUploadError::InvalidCommitment
                | ResumeUploadError::OtherKey => {
                    UploadError::coded(UploadErrorCode::GenerationRevoked, err.to_string())
                }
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
