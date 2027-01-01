//! Complete an upload in parts: S3 joins the parts, and the database gets the new version.

use std::sync::Arc;

use anyhow::Context as _;
use myctx_blobs::multipart_uploads::{CompletedPart, FinishUploadOutcome, ResumedUpload};
use myctx_caller::{ErrorCode, ServiceError};
use myctx_database::records::files::contents::{NewContents, UploadedFileResult};
use myctx_database::transfers::multipart::complete::{
    Completion, CompletionStep, Settled, Unpublished, claim_completion, load_published_file,
    reopen_session, settle_session,
};
use myctx_database::transfers::multipart::{UploadSession, find_session};
use myctx_database::transfers::publish::publish_multipart_upload;
use myctx_types::{BlobPutResult, BlobRef, MultipartUploadStatus, UploadUuid};
use subtle::ConstantTimeEq as _;
use tracing::Instrument as _;

use crate::FileTransfers;
use crate::error::{UploadError, UploadErrorCode};
use crate::multipart::caller::MultipartCaller;
use crate::multipart::{UPLOAD_LOST, completed_parts};

/// Whether completion published this file or found an earlier successful commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadCompletion {
    Created,
    AlreadyPublished,
}

/// The answer to the person does not depend on it, and the sweeper looks at the upload again.
fn log_unsaved(upload_id: UploadUuid, saved: Result<bool, ServiceError>) {
    if let Err(err) = saved {
        tracing::warn!(%upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "failed to record upload state; sweeper will reconcile");
    }
}

/// Classify whether an error while publishing is a definite business rejection
/// (safe to transition `object_committed -> abort_requested` under advisory lock after verifying
/// `mcp.check_file_published == false`) vs an uncertain/transient DB error (MUST preserve
/// `object_committed` and NEVER delete the S3 object!). An approval that ended is not definite: the person can give
/// another one before the session expires.
fn is_definite_business_rejection(err: &UploadError) -> bool {
    match err {
        UploadError::Coded { .. } => true,
        UploadError::App(app_err) => match app_err {
            ServiceError::Validation(_)
            | ServiceError::Invalid(_)
            | ServiceError::NotAllowed(_)
            | ServiceError::NotFound(_)
            | ServiceError::Ended(_)
            | ServiceError::Conflict(_)
            | ServiceError::TooLarge(_)
            | ServiceError::WrongFileType(_)
            | ServiceError::Unusable(_) => true,
            ServiceError::Tool { code, .. } => is_final(*code),
            ServiceError::LimitReached(_)
            | ServiceError::Unavailable(_)
            | ServiceError::Database(_)
            | ServiceError::Io(_)
            | ServiceError::Internal(_) => false,
        },
    }
}

/// Whether trying again cannot help. The stored contents of the upload are deleted then, so a new code needs a decision
/// here.
fn is_final(code: ErrorCode) -> bool {
    match code {
        ErrorCode::NotFound
        | ErrorCode::SpaceAccessDenied
        | ErrorCode::VaultAccessDenied
        | ErrorCode::WriteAccessDenied
        | ErrorCode::OwnerAccessRequired
        | ErrorCode::CannotModifyCoOwner
        | ErrorCode::LastOwnerProtected
        | ErrorCode::UserDisabled
        | ErrorCode::InsufficientScope
        | ErrorCode::InviteInvalidOrExpired
        | ErrorCode::InviteIssuerMismatch
        | ErrorCode::InviteEmailMismatch
        | ErrorCode::QuotaExceeded
        | ErrorCode::IdentityAlreadyLinked
        | ErrorCode::VerifiedEmailExists
        | ErrorCode::LastIdentityProtected
        | ErrorCode::VersionConflict
        | ErrorCode::RecordArchived
        | ErrorCode::ExternalKeyConflict
        | ErrorCode::Conflict
        | ErrorCode::AccountNotAllowed
        | ErrorCode::RequestDenied
        | ErrorCode::TooManyRequests
        | ErrorCode::InvalidInput => true,
        ErrorCode::QueryTimeout
        | ErrorCode::LockTimeout
        | ErrorCode::Unavailable
        | ErrorCode::ConnectedAccountFailed
        | ErrorCode::InternalError
        | ErrorCode::ApprovalRequired
        | ErrorCode::PersonRequired => false,
    }
}

impl FileTransfers {
    /// 4. `POST .../multipart/{upload_id}/complete`: durable completion state machine
    ///    (`open -> completing -> object_committed -> published`), returning `201 Created` on
    ///    publication or idempotent `200 OK` if already `published`.
    ///
    ///    After the first check of who asks, it goes on also if the caller drops the future, for example because the
    ///    user closed the page.
    pub async fn complete_upload(
        self: &Arc<Self>,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<(UploadCompletion, UploadedFileResult), UploadError> {
        let access = self.load_session_access(caller, upload_id).await?;
        if !access.is_published {
            access
                .place
                .preflight(&self.database, &caller.caller)
                .await?;
        }

        // Dropping this future must not separate the claim from the work, or the upload would be
        // `completing` for 15 minutes with nobody working on it. A task runs to its end.
        let (answer, finished) = tokio::sync::oneshot::channel();
        let (transfers, caller) = (Arc::clone(self), caller.clone());
        tokio::spawn(
            async move {
                let result = transfers.finish_upload(&caller, upload_id).await;
                if let Err(Err(err)) = answer.send(result) {
                    tracing::warn!(
                        upload_id = %upload_id,
                        error = %format!("{:#}", anyhow::Error::from(err)),
                        "failed to finish an upload whose request had ended"
                    );
                }
            }
            .in_current_span(),
        );
        finished
            .await
            .context("the task that finishes the upload stopped")
            .map_err(ServiceError::Internal)?
    }

    async fn finish_upload(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<(UploadCompletion, UploadedFileResult), UploadError> {
        let completion = claim_completion(&self.pools, upload_id, |session| {
            self.next_completion_step(caller, session)
        })
        .await?
        .ok_or_else(|| ServiceError::NotFound("Upload session not found.".to_string()))?;
        let session = match completion {
            Completion::Skipped(session) if session.status == MultipartUploadStatus::Published => {
                return Ok((
                    UploadCompletion::AlreadyPublished,
                    self.load_published_file(caller, &session).await?,
                ));
            }
            Completion::Skipped(session) => session,
            Completion::Claimed {
                session,
                parts,
                checked: upload,
            } => {
                let parts = match completed_parts(parts) {
                    Ok(parts) => parts,
                    Err(err) => {
                        self.reopen_completing_session(&session).await;
                        return Err(err.into());
                    }
                };
                self.advance_completing_to_object_committed(&session, &upload, &parts)
                    .await?;
                session
            }
        };
        // Phase B: Authoritative publication (`object_committed -> published`).
        self.publish_object_committed_session(caller, &session)
            .await
    }

    /// Whether the caller may complete the upload, and what is left to do.
    fn next_completion_step(
        &self,
        caller: &MultipartCaller,
        session: &UploadSession,
    ) -> Result<CompletionStep<ResumedUpload, UploadError>, UploadError> {
        caller.check_owns(
            session.user_id,
            session.capability_token_hash,
            session.is_expired,
        )?;

        match session.status {
            MultipartUploadStatus::Published | MultipartUploadStatus::ObjectCommitted => {
                Ok(CompletionStep::Skip)
            }
            MultipartUploadStatus::Initializing => Err(UploadError::coded(
                UploadErrorCode::UploadInitializing,
                "Upload session is still initializing.",
            )),
            MultipartUploadStatus::AbortRequested | MultipartUploadStatus::Aborted => {
                Err(UploadError::coded(
                    UploadErrorCode::UploadAborted,
                    "Upload session has been aborted.",
                ))
            }
            MultipartUploadStatus::Completing => {
                if !session.is_stale_15m {
                    return Err(UploadError::coded(
                        UploadErrorCode::CompletionInProgress,
                        "Upload completion is already in progress.",
                    ));
                }
                self.resume_session_upload(session, false)
                    .map(CompletionStep::Claim)
            }
            MultipartUploadStatus::Open => {
                if session.is_expired {
                    return Err(
                        ServiceError::Ended("Upload session has expired.".to_string()).into(),
                    );
                }
                if session.in_flight_part.is_some() && session.lease_active {
                    return Err(UploadError::coded(
                        UploadErrorCode::PartInFlight,
                        "A part upload is currently in flight; wait for it to finish before completing.",
                    ));
                }
                let total_parts = session.upload.total_parts;
                let next_part = session.next_part_number;
                if next_part != total_parts + 1 {
                    return Err(UploadError::coded_with_details(
                        UploadErrorCode::IncompleteUpload,
                        format!(
                            "Upload is incomplete: expected part {next_part} of {total_parts}."
                        ),
                        serde_json::json!({
                            "next_part_number": next_part,
                            "total_parts": total_parts,
                        }),
                    ));
                }

                let upload = self.resume_session_upload(session, true)?;

                let Some(ref computed_sha) = session.upload.computed_sha256 else {
                    return Err(ServiceError::Internal(anyhow::anyhow!(
                        "complete upload missing computed_sha256"
                    ))
                    .into());
                };
                if let Some(ref expected_sha) = session.expected_sha256
                    && !bool::from(computed_sha.as_bytes().ct_eq(expected_sha.as_bytes()))
                {
                    return Ok(CompletionStep::Refuse(UploadError::coded(
                        UploadErrorCode::ChecksumMismatch,
                        "Uploaded content SHA-256 does not match expected_sha256.",
                    )));
                }
                Ok(CompletionStep::Claim(upload))
            }
        }
    }

    async fn advance_completing_to_object_committed(
        &self,
        session: &UploadSession,
        upload: &ResumedUpload,
        parts: &[CompletedPart],
    ) -> Result<(), UploadError> {
        let (outcome, saved) = self.finish_in_s3(session, upload, parts).await;
        match outcome {
            FinishUploadOutcome::Stored { .. } => {
                if !saved? {
                    return self.verify_concurrent_complete_transition(session.id).await;
                }
                Ok(())
            }
            FinishUploadOutcome::Absent => {
                saved?;
                Err(UploadError::coded(
                    UploadErrorCode::UploadAborted,
                    UPLOAD_LOST,
                ))
            }
            FinishUploadOutcome::Damaged(_) => {
                log_unsaved(session.id, saved);
                Err(ServiceError::Internal(anyhow::anyhow!(
                    "authenticated LCB2 EOF footer verification failed during completion reconciliation"
                ))
                .into())
            }
            FinishUploadOutcome::Unchecked(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "transient S3 failure during completing footer check"
                );
                self.reopen_completing_session(session).await;
                Err(ServiceError::Unavailable(
                    "Object storage temporarily unavailable during completion verification; please retry."
                        .to_string(),
                )
                .into())
            }
            FinishUploadOutcome::NotFinished(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "S3 did not complete the upload"
                );
                self.reopen_completing_session(session).await;
                Err(ServiceError::Unavailable(
                    "Object storage could not complete the upload; please retry.".to_string(),
                )
                .into())
            }
            FinishUploadOutcome::Rejected(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "S3 can never join these parts, so the upload ends"
                );
                log_unsaved(session.id, saved);
                Err(UploadError::coded(
                    UploadErrorCode::UploadConflict,
                    UPLOAD_LOST,
                ))
            }
            FinishUploadOutcome::Uncertain(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "ambiguous/transient S3 error on CompleteMultipartUpload; preserving completing status"
                );
                Err(ServiceError::Unavailable(
                    "Object storage completion status is uncertain; please retry.".to_string(),
                )
                .into())
            }
        }
    }

    /// So that the user can try again or cancel at once. If it fails, the upload stays `completing`, and is free again
    /// 15 minutes after the last attempt.
    async fn reopen_completing_session(&self, session: &UploadSession) {
        if let Err(err) = reopen_session(&self.pools, session).await {
            tracing::warn!(upload_id = %session.id, error = %format!("{:#}", anyhow::Error::from(err)), "failed to open the upload again");
        }
    }

    async fn verify_concurrent_complete_transition(
        &self,
        upload_id: UploadUuid,
    ) -> Result<(), UploadError> {
        let cur = find_session(&self.pools, upload_id)
            .await?
            .map(|session| session.status);
        match cur {
            Some(MultipartUploadStatus::ObjectCommitted | MultipartUploadStatus::Published) => {
                Ok(())
            }
            Some(MultipartUploadStatus::AbortRequested | MultipartUploadStatus::Aborted) => {
                Err(UploadError::coded(
                    UploadErrorCode::UploadAborted,
                    "Upload session was aborted during completion.",
                ))
            }
            _ => Err(ServiceError::Unavailable(
                "Upload completion state changed concurrently; please retry.".to_string(),
            )
            .into()),
        }
    }

    async fn publish_object_committed_session(
        &self,
        caller: &MultipartCaller,
        session: &UploadSession,
    ) -> Result<(UploadCompletion, UploadedFileResult), UploadError> {
        // Check under advisory lock whether a prior attempt already committed `context.record_versions`.
        match settle_session(&self.pools, session, Unpublished::Keep).await? {
            Some(Settled {
                before,
                now: MultipartUploadStatus::Published,
            }) => {
                let completion = if before == MultipartUploadStatus::ObjectCommitted {
                    UploadCompletion::Created
                } else {
                    UploadCompletion::AlreadyPublished
                };
                return Ok((completion, self.load_published_file(caller, session).await?));
            }
            Some(Settled {
                now: MultipartUploadStatus::ObjectCommitted,
                ..
            }) => {}
            _ => {
                return Err(UploadError::coded(
                    UploadErrorCode::UploadAborted,
                    "Upload session is no longer publishable.",
                ));
            }
        }

        // The settings can have changed since S3 finished the object, and then nobody could open the file.
        self.resume_session_upload(session, false)?;

        let store_name = session.store_name.clone();
        let blob_id = session.upload.blob_id;
        let total_size_bytes = session.upload.total_size_bytes;
        let Some(ref computed_sha) = session.upload.computed_sha256 else {
            return Err(ServiceError::Internal(anyhow::anyhow!(
                "object_committed session missing computed_sha256"
            ))
            .into());
        };
        let Some(ref resolved_mime) = session.resolved_mime_type else {
            return Err(ServiceError::Internal(anyhow::anyhow!(
                "object_committed session missing resolved_mime_type"
            ))
            .into());
        };

        let reason = if session.reason.trim().is_empty() {
            "Multipart file upload".to_string()
        } else {
            session.reason.clone()
        };
        // The history names the app that started the upload.
        #[expect(
            clippy::disallowed_methods,
            reason = "the upload session holds the app"
        )]
        let publisher = caller
            .caller
            .with_actor(session.actor.clone())
            .with_reason(reason);

        let description = session
            .description
            .open(|sealed| self.keys.open_upload(session.file_id, sealed))?;
        let published = publish_multipart_upload(
            &self.pools,
            &self.keys,
            &publisher,
            NewContents {
                place: session.place.clone(),
                filename: session.filename.clone(),
                description,
                mime_type: resolved_mime.clone(),
            },
            BlobPutResult {
                blob_ref: BlobRef::StoreV1 {
                    store: store_name,
                    blob_id,
                },
                sha256_hex: computed_sha.clone(),
                size_bytes: total_size_bytes,
            },
            session.file_id,
        )
        .await;
        let published = match published {
            Ok(Some(uploaded)) => Ok(uploaded),
            Ok(None) => Err(UploadError::coded(
                UploadErrorCode::UploadAborted,
                "Upload session is no longer publishable.",
            )),
            Err(err) => Err(UploadError::App(err)),
        };

        match published {
            Ok(uploaded) => {
                if let Err(err) = settle_session(&self.pools, session, Unpublished::Keep).await {
                    // `context.record_versions` is already committed; sweeper / next retry will reconcile via
                    // `mcp.check_file_published == true` and never delete the blob.
                    tracing::warn!(
                        upload_id = %session.id,
                        file_id = %session.file_id,
                        error = %format!("{:#}", anyhow::Error::from(err)),
                        "failed marking published after context.record_versions commit; sweeper will reconcile"
                    );
                }
                tracing::info!(
                    upload_id = %session.id,
                    file_id = %uploaded.file_id,
                    document_id = ?uploaded.document_id,
                    store = %session.store_name,
                    size_bytes = uploaded.size_bytes,
                    "published durable S3 multipart upload"
                );
                Ok((UploadCompletion::Created, uploaded))
            }
            Err(pub_err) => {
                if is_definite_business_rejection(&pub_err) {
                    // Definite business rejection (e.g. document archived, write access revoked,
                    // replace target missing, duplicate file). Under advisory lock, verify
                    // `mcp.check_file_published == false` before durably committing
                    // `abort_requested` (leaving actual S3 deletion to sweeper / cleanup).
                    match settle_session(&self.pools, session, Unpublished::RequestAbort).await {
                        Ok(Some(Settled {
                            now: MultipartUploadStatus::Published,
                            ..
                        })) => match self.load_published_file(caller, session).await {
                            Ok(file) => return Ok((UploadCompletion::Created, file)),
                            Err(err) => {
                                tracing::warn!(upload_id = %session.id, error = %format!("{:#}", anyhow::Error::from(err)),
                                    "failed to load already published file");
                            }
                        },
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(upload_id = %session.id, error = %format!("{:#}", anyhow::Error::from(err)),
                                "failed to record multipart outcome; sweeper will reconcile");
                        }
                    }
                }
                // Uncertain DB error preserves `object_committed` so retry / sweeper reconciles.
                Err(pub_err)
            }
        }
    }

    async fn load_published_file(
        &self,
        caller: &MultipartCaller,
        session: &UploadSession,
    ) -> Result<UploadedFileResult, ServiceError> {
        load_published_file(&self.pools, &self.keys, &caller.caller, session).await
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::{RecordLevel, RecordUuid, UsernameError};

    use super::*;

    /// The stored contents are deleted after a final answer, so they must wait after every other one.
    #[test]
    fn stored_contents_are_only_deleted_after_a_final_answer() {
        let text = || "test".to_owned();
        let cause = || anyhow::anyhow!("test");
        let waits = [
            ServiceError::LimitReached(text()),
            ServiceError::Unavailable(text()),
            ServiceError::Database("test".into()),
            ServiceError::Io(std::io::Error::other("test")),
            ServiceError::Internal(cause()),
            // The person can give another approval while the contents wait.
            ServiceError::approval_required(&[RecordUuid::now_v7()], RecordLevel::Edit),
            ServiceError::person_required(),
        ];
        let ends = [
            ServiceError::from(UsernameError::InvalidCharacters),
            ServiceError::Invalid(text()),
            ServiceError::NotAllowed(text()),
            ServiceError::NotFound(text()),
            ServiceError::Ended(text()),
            ServiceError::Conflict(text()),
            ServiceError::TooLarge(text()),
            ServiceError::WrongFileType(text()),
            ServiceError::Unusable(text()),
        ];
        let is_final = |err| is_definite_business_rejection(&UploadError::App(err));
        waits.into_iter().for_each(|err| assert!(!is_final(err)));
        ends.into_iter().for_each(|err| assert!(is_final(err)));
        assert!(is_definite_business_rejection(&UploadError::coded(
            UploadErrorCode::UploadAborted,
            "test"
        )));

        let waiting: Vec<_> = ErrorCode::VARIANTS
            .iter()
            .filter(|code| !is_final(ServiceError::tool(**code, "test")))
            .map(|code| code.slug())
            .collect();
        assert_eq!(
            waiting,
            [
                "approval_required",
                "person_required",
                "query_timeout",
                "lock_timeout",
                "unavailable",
                "connected_account_failed",
                "internal_error"
            ]
        );
    }
}
