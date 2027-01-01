//! Cancel an upload in parts.

use myctx_database::transfers::multipart::complete::cancel_session;
use myctx_database::transfers::multipart::note_session_aborted;
use myctx_types::{MultipartUploadStatus, UploadUuid};

use crate::FileTransfers;
use crate::error::{UploadError, UploadErrorCode};
use crate::multipart::caller::MultipartCaller;
use crate::multipart::no_such_upload;

impl FileTransfers {
    /// Cancels an upload that is not being completed. Does nothing if it was canceled before.
    ///
    /// Fails with `CompletionInProgress` while the parts are joined, and with `AlreadyCommitted` after that.
    pub async fn abort_upload(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<(), UploadError> {
        // The place does not matter here. It can be gone, and the upload still counts as open.
        self.load_session_access(caller, upload_id).await?;

        let session = cancel_session(&self.pools, upload_id, |session| {
            caller.check_owns(
                session.user_id,
                session.capability_token_hash,
                session.is_expired,
            )?;
            match session.status {
                MultipartUploadStatus::Initializing
                | MultipartUploadStatus::Open
                | MultipartUploadStatus::AbortRequested
                | MultipartUploadStatus::Aborted => Ok(()),
                MultipartUploadStatus::Completing => Err(UploadError::coded(
                    UploadErrorCode::CompletionInProgress,
                    "Upload completion is currently in progress and cannot be aborted.",
                )),
                MultipartUploadStatus::ObjectCommitted | MultipartUploadStatus::Published => {
                    Err(UploadError::coded(
                        UploadErrorCode::AlreadyCommitted,
                        "Upload has already been committed and cannot be aborted.",
                    ))
                }
            }
        })
        .await?
        .ok_or_else(no_such_upload)?;
        if matches!(
            session.status,
            MultipartUploadStatus::AbortRequested | MultipartUploadStatus::Aborted
        ) {
            return Ok(());
        }

        // Best-effort immediate S3 AbortMultipartUpload; on failure, `abort_requested` stays
        // durable for the background sweeper to finish cleanup. So it does with all parts uploaded: S3 may
        // have joined them before it answered with an error, and only the sweeper deletes the object.
        let s3_cleaned = match session.upload.s3_upload_id {
            None => true,
            Some(ref uid) => {
                if let Some(ref registry) = self.registry
                    && let Some(upload_store) = registry.multipart_upload_store(&session.store_name)
                {
                    match upload_store.abort_upload(&session.upload.s3_key, uid).await {
                        Ok(()) => true,
                        Err(err) => {
                            tracing::warn!(%upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "S3 did not cancel the upload; the sweeper tries again");
                            false
                        }
                    }
                } else {
                    false
                }
            }
        };
        if s3_cleaned
            && !session.all_parts_sent()
            && let Err(err) = note_session_aborted(&self.pools, upload_id).await
        {
            tracing::warn!(upload_id = %upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "failed to record upload state; sweeper will reconcile");
        }

        Ok(())
    }
}
