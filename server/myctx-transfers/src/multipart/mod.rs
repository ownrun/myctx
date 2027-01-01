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

mod lease;
mod part;
mod session;
mod sweeper;
#[cfg(test)]
mod tests;
mod types;

use std::sync::{Arc, Weak};

use myctx_blobs::multipart_uploads::{
    CompletedPart, FinishUploadOutcome, MultipartUploadStore, ResumeUploadError, ResumedUpload,
};
use myctx_types::{MultipartUploadStatus, UploadUuid};
use tokio::sync::OwnedMutexGuard;

use crate::FileTransfers;
use crate::error::{UploadError, UploadErrorCode};
use crate::multipart::types::UploadSessionRow;
pub use crate::multipart::types::{
    MultipartCaller, MultipartInitInput, MultipartInitResponse, MultipartPartResponse,
    MultipartStatusResponse, MultipartSweepStats, upload_lock,
};

impl FileTransfers {
    /// Returns `true` when the active `default_store` is a writable S3 store capable of
    /// resumable multipart uploads.
    pub fn is_s3_default_store(&self) -> bool {
        self.default_multipart_upload_store().is_some()
    }

    /// Effective single-shot upload cutoff in bytes for the current `default_store`.
    pub fn default_upload_cutoff_bytes(&self) -> u64 {
        match self.default_multipart_upload_store() {
            Some(upload_store) => upload_store.cutoff_bytes(),
            None => self.options.upload_cutoff_bytes,
        }
    }

    fn default_multipart_upload_store(&self) -> Option<MultipartUploadStore> {
        let registry = self.registry.as_ref()?;
        let upload_store = registry.multipart_upload_store(registry.default_store_name())?;
        upload_store.accepts_uploads().then_some(upload_store)
    }

    /// The person only gets to know that the settings changed. The log says what the administrator can put back.
    fn resume_session_upload(
        &self,
        session: &UploadSessionRow,
        require_writable_policy: bool,
    ) -> Result<ResumedUpload, UploadError> {
        let settings_changed = |cause: &str| {
            tracing::warn!(
                upload_id = %session.id,
                store = %session.store_name,
                gen_id = %session.upload.gen_id,
                cause,
                "an upload cannot go on with the settings of its store"
            );
            UploadError::coded(
                UploadErrorCode::GenerationRevoked,
                "The storage settings of the server changed, so this upload cannot go on. Start it again, or ask your administrator.",
            )
        };
        let Some(upload_store) = self
            .registry
            .as_ref()
            .and_then(|registry| registry.multipart_upload_store(&session.store_name))
        else {
            return Err(settings_changed("the settings have no such store in S3"));
        };
        if require_writable_policy && !upload_store.accepts_uploads() {
            return Err(settings_changed("the store is read-only now"));
        }
        upload_store
            .resume_upload(&session.upload)
            .map_err(|err| match err {
                ResumeUploadError::Internal(err) => err.into(),
                ResumeUploadError::OtherStore
                | ResumeUploadError::OtherPrefix
                | ResumeUploadError::GenerationNotLoaded
                | ResumeUploadError::OtherKey => settings_changed(&err.to_string()),
            })
    }

    /// Lets S3 join the parts of a `completing` upload, and saves what its answer means if it is final.
    ///
    /// The number of changed rows is 0 for any other answer, and if another attempt was faster.
    async fn finish_in_s3(
        &self,
        session: &UploadSessionRow,
        upload: &ResumedUpload,
        parts: &[CompletedPart],
    ) -> (FinishUploadOutcome, Result<u64, sqlx::Error>) {
        let outcome = upload.finish(parts).await;
        let (status, etag) = match &outcome {
            FinishUploadOutcome::Stored { etag } => (
                MultipartUploadStatus::ObjectCommitted,
                etag.as_ref().map(AsRef::as_ref),
            ),
            FinishUploadOutcome::Absent | FinishUploadOutcome::Rejected(_) => {
                (MultipartUploadStatus::AbortRequested, None)
            }
            FinishUploadOutcome::Damaged(reason) => {
                tracing::error!(
                    upload_id = %session.id,
                    blob_id = %session.upload.blob_id,
                    s3_key = %session.upload.s3_key,
                    reason = %format!("{reason:#}"),
                    "CRITICAL: the check of a completed S3 object failed; copy the object to inspect it, because gc-blobs deletes it after the grace period"
                );
                (MultipartUploadStatus::Aborted, None)
            }
            FinishUploadOutcome::NotStarted
            | FinishUploadOutcome::Unchecked(_)
            | FinishUploadOutcome::NotFinished(_)
            | FinishUploadOutcome::Uncertain(_) => return (outcome, Ok(0)),
        };
        let saved = sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = $2,
                 s3_etag = COALESCE($3, s3_etag),
                 encrypted_dek = CASE WHEN $2 = 'aborted' THEN NULL ELSE encrypted_dek END,
                 updated_at = now()
             WHERE id = $1 AND status = 'completing'",
        )
        .bind(session.id.as_uuid())
        .bind(status.as_str())
        .bind(etag)
        .execute(self.pools.system())
        .await
        .map(|done| done.rows_affected());
        (outcome, saved)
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
}

/// Whether completion published this file or found an earlier successful commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadCompletion {
    Created,
    AlreadyPublished,
}
