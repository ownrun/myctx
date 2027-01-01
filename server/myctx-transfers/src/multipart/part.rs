//! Take one part of an upload.

use std::sync::{Arc, Weak};

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use myctx_blobs::multipart_uploads::{
    PartSizes, ResumedUpload, RunningHash, S3Error, StorePartError, StoredPart, UploadPart,
};
use myctx_database::transfers::multipart::UploadSession;
use myctx_database::transfers::multipart::part::{ClaimedPart, NewPart, PartClaim, claim_part};
use myctx_types::{MultipartUploadStatus, UploadFilename, UploadUuid};
use tokio::sync::OwnedMutexGuard;

use crate::FileTransfers;
use crate::error::{TransferError, UploadError, UploadErrorCode};
use crate::file_type::enforce_upload_mime_policy;
use crate::multipart::caller::MultipartCaller;
use crate::multipart::{UPLOAD_LOST, no_such_upload};

/// How much of a part may arrive before its lease is extended again.
const LEASE_HEARTBEAT_INTERVAL_BYTES: u64 = 4 * 1024 * 1024;

/// Progress after one part was saved.
#[derive(Debug, Clone)]
pub struct MultipartPartResponse {
    pub upload_id: UploadUuid,
    pub part_number: u32,
    pub next_part_number: u32,
    pub total_parts: u32,
    pub uploaded_bytes: u64,
    pub total_size_bytes: u64,
    pub complete_ready: bool,
    pub resolved_mime_type: Option<String>,
}

struct ClaimedPartUpload {
    session: UploadSession,
    upload: ResumedUpload,
}

struct Part1HeadResult {
    prefix: Vec<u8>,
    hit_eof: bool,
    new_resolved_mime: Option<String>,
    new_filename: Option<UploadFilename>,
}

/// Why a part was not stored.
enum PartError {
    /// Sending the part again would not help, so the upload ends.
    Refused(UploadError),
    /// The client can send the part again.
    Failed(UploadError),
}

impl PartError {
    /// Give the claim back, and end the upload too if it can never be completed.
    async fn end_claim(self, claim: PartClaim, upload_id: UploadUuid) -> UploadError {
        match self {
            Self::Refused(err) => {
                // If this cannot be saved, it gives the claim back, and the upload stays open.
                if let Err(err) = claim.refuse_upload().await {
                    tracing::warn!(%upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "failed to record upload state; sweeper will reconcile");
                }
                err
            }
            Self::Failed(err) => {
                claim.release().await;
                err
            }
        }
    }
}

struct UploadedPart {
    stored: StoredPart,
    new_resolved_mime: Option<String>,
    new_filename: Option<UploadFilename>,
}

impl FileTransfers {
    /// Stream a single part and enforce its expected size before publication.
    pub async fn upload_part_stream<S>(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
        part_number: u32,
        mut body_stream: S,
    ) -> Result<MultipartPartResponse, UploadError>
    where
        S: Stream<Item = Result<Bytes, TransferError>> + Send + Unpin,
    {
        // Step 1a: Live ownership + live authz BEFORE reading request body or claiming lease.
        let access = self.load_session_access(caller, upload_id).await?;
        access
            .place
            .preflight(&self.database, &caller.caller)
            .await?;

        // Step 1b: Fast-path in-process per-upload_id try_lock.
        let Some(_in_proc_guard) = self.try_acquire_in_process_lock(upload_id) else {
            return Err(UploadError::coded(
                UploadErrorCode::PartInFlight,
                "Another part upload for this session is already in progress.",
            ));
        };

        // Step 1c: Brief FOR UPDATE transaction to validate cursor/bounds and claim fenced lease.
        let (claimed, claim) = self.claim_next_part(caller, upload_id, part_number).await?;

        // Each step says what happens to the claim when it fails.
        let part = match claimed.upload.part(part_number) {
            Ok(part) => part,
            Err(err) => {
                claim.release().await;
                return Err(err.into());
            }
        };

        let sizes = part.sizes();

        // Step 2: Part 1 head read & MIME sniffing + strict allowlist enforcement.
        let head = if part_number == 1 {
            match self
                .read_and_enforce_part1_head(
                    &claimed,
                    part_number,
                    sizes.expected_pt_len,
                    &mut body_stream,
                )
                .await
            {
                Ok(head) => head,
                Err(err) => return Err(err.end_claim(claim, upload_id).await),
            }
        } else {
            Part1HeadResult {
                prefix: Vec::new(),
                hit_eof: false,
                new_resolved_mime: None,
                new_filename: None,
            }
        };

        // Step 3: Acquire transfer semaphore, then let the store encrypt and save the part.
        let uploaded = match self
            .stream_part_to_store(&claimed, &part, head, body_stream, &claim)
            .await
        {
            Ok(uploaded) => uploaded,
            Err(err) => return Err(err.end_claim(claim, upload_id).await),
        };

        // Step 4: Fenced atomic progress commit (strict lease expiry + supersession guard).
        self.commit_uploaded_part(&claimed, &sizes, uploaded, claim)
            .await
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

    async fn claim_next_part(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
        part_number: u32,
    ) -> Result<(ClaimedPartUpload, PartClaim), UploadError> {
        let ClaimedPart {
            session,
            claim,
            checked: upload,
        } = claim_part(&self.pools, upload_id, part_number, |session| {
            self.check_next_part(caller, session, part_number)
        })
        .await?
        .ok_or_else(no_such_upload)?;
        Ok((ClaimedPartUpload { session, upload }, claim))
    }

    /// Whether the caller may send this part now, and the upload in the store to send it to.
    fn check_next_part(
        &self,
        caller: &MultipartCaller,
        session: &UploadSession,
        part_number: u32,
    ) -> Result<ResumedUpload, UploadError> {
        caller.check_owns(
            session.user_id,
            session.capability_token_hash,
            session.is_expired,
        )?;

        match session.status {
            MultipartUploadStatus::Open => {}
            MultipartUploadStatus::Initializing => {
                return Err(UploadError::coded(
                    UploadErrorCode::UploadInitializing,
                    "Upload session is still initializing.",
                ));
            }
            MultipartUploadStatus::Completing => {
                return Err(UploadError::coded(
                    UploadErrorCode::CompletionInProgress,
                    "Upload completion is already in progress.",
                ));
            }
            MultipartUploadStatus::ObjectCommitted | MultipartUploadStatus::Published => {
                return Err(UploadError::coded(
                    UploadErrorCode::AlreadyCommitted,
                    "Upload has already been committed.",
                ));
            }
            MultipartUploadStatus::AbortRequested | MultipartUploadStatus::Aborted => {
                return Err(UploadError::coded(
                    UploadErrorCode::UploadAborted,
                    "Upload session has been aborted.",
                ));
            }
        }
        if session.is_expired {
            return Err(TransferError::Ended("Upload session has expired.".to_string()).into());
        }

        let total_parts = session.upload.total_parts;
        let next_part = session.next_part_number;
        if part_number < 1 || part_number > total_parts {
            return Err(UploadError::coded(
                UploadErrorCode::InvalidPartNumber,
                format!("Part number {part_number} is out of range (1..={total_parts})."),
            ));
        }
        if part_number < next_part {
            return Err(UploadError::coded_with_details(
                UploadErrorCode::PartAlreadyUploaded,
                format!("Part {part_number} has already been uploaded."),
                serde_json::json!({ "next_part_number": next_part }),
            ));
        }
        if part_number > next_part {
            return Err(UploadError::coded_with_details(
                UploadErrorCode::OutOfOrderPart,
                format!("Expected part {next_part}, got {part_number}."),
                serde_json::json!({ "next_part_number": next_part }),
            ));
        }
        if session.in_flight_part.is_some() && session.lease_active {
            return Err(UploadError::coded(
                UploadErrorCode::PartInFlight,
                "This part is currently being uploaded by another request.",
            ));
        }

        // Validate store_id, gen_id, and gen_commitment against the keys of the store.
        self.resume_session_upload(session, true)
    }

    async fn read_and_enforce_part1_head<S>(
        &self,
        claimed: &ClaimedPartUpload,
        part_number: u32,
        expected_pt_len: u64,
        body_stream: &mut S,
    ) -> Result<Part1HeadResult, PartError>
    where
        S: Stream<Item = Result<Bytes, TransferError>> + Send + Unpin,
    {
        let mut prefix = Vec::new();
        let mut hit_eof = false;
        let need_head = 12usize.min(usize::try_from(expected_pt_len).unwrap_or(12));

        while prefix.len() < need_head {
            match body_stream.next().await {
                Some(Ok(chunk)) => {
                    let next_len = (prefix.len() as u64).saturating_add(chunk.len() as u64);
                    if next_len > expected_pt_len {
                        return Err(PartError::Failed(UploadError::coded(
                            UploadErrorCode::InvalidPartLength,
                            format!("Part {part_number} exceeds expected {expected_pt_len} bytes."),
                        )));
                    }
                    prefix.extend_from_slice(&chunk);
                }
                Some(Err(err)) => return Err(PartError::Failed(err.into())),
                None => {
                    hit_eof = true;
                    break;
                }
            }
        }

        if hit_eof && (prefix.len() as u64) != expected_pt_len {
            return Err(PartError::Failed(UploadError::coded(
                UploadErrorCode::InvalidPartLength,
                format!(
                    "Part {part_number} truncated: received {} bytes, expected {expected_pt_len} bytes.",
                    prefix.len()
                ),
            )));
        }

        let strict = self.options.multipart_strict_mime_allowlist;
        let (adjusted_filename, resolved) = enforce_upload_mime_policy(
            &claimed.session.filename,
            claimed.session.declared_mime_type.as_deref(),
            &prefix,
            strict,
        )
        .map_err(|err| {
            if strict && matches!(err, TransferError::WrongFileType(_)) {
                PartError::Refused(err.into())
            } else {
                PartError::Failed(err.into())
            }
        })?;

        Ok(Part1HeadResult {
            prefix,
            hit_eof,
            new_resolved_mime: Some(resolved),
            new_filename: Some(adjusted_filename),
        })
    }

    async fn stream_part_to_store<S>(
        &self,
        claimed: &ClaimedPartUpload,
        part: &UploadPart<'_>,
        head: Part1HeadResult,
        body_stream: S,
        claim: &PartClaim,
    ) -> Result<UploadedPart, PartError>
    where
        S: Stream<Item = Result<Bytes, TransferError>> + Send + Unpin,
    {
        let upload_id = claimed.session.id;
        let part_number = part.number();

        let _permit = self
            .acquire()
            .await
            .map_err(|err| PartError::Failed(err.into()))?;

        let mut emitted_since_heartbeat = 0u64;
        let extend_lease = |plaintext_bytes: u64| {
            emitted_since_heartbeat += plaintext_bytes;
            let due = emitted_since_heartbeat >= LEASE_HEARTBEAT_INTERVAL_BYTES;
            if due {
                emitted_since_heartbeat = 0;
            }
            async move {
                if !due {
                    return Ok(());
                }
                match claim.extend().await {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(UploadError::coded(
                        UploadErrorCode::LeaseExpired,
                        "Part upload lease expired or was superseded during streaming; check upload status and retry.",
                    )),
                    Err(db_err) => {
                        tracing::warn!(
                            upload_id = %upload_id,
                            error = %format!("{:#}", anyhow::Error::from(db_err)),
                            "transient DB error extending multipart lease heartbeat"
                        );
                        Ok(())
                    }
                }
            }
        };

        let Part1HeadResult {
            prefix,
            hit_eof,
            new_resolved_mime,
            new_filename,
        } = head;
        let rest = (!hit_eof).then(|| body_stream.map(|chunk| chunk.map_err(UploadError::from)));
        let log = |err: S3Error| {
            tracing::warn!(
                upload_id = %upload_id,
                part_number,
                error = %format!("{:#}", anyhow::Error::from(err)),
                "S3 UploadPart failed"
            );
        };
        let stored = part
            .store(prefix, rest, extend_lease)
            .await
            .map_err(|err| {
                PartError::Failed(match err {
                    StorePartError::Caller(err) => err,
                    StorePartError::TooLong { .. } | StorePartError::TooShort { .. } => {
                        UploadError::coded(UploadErrorCode::InvalidPartLength, err.to_string())
                    }
                    StorePartError::Internal(err) => TransferError::Internal(err.context(format!(
                        "failed storing part {part_number} of upload {upload_id}"
                    )))
                    .into(),
                    StorePartError::StorageStopped => TransferError::Unavailable(
                        "Object storage closed connection during part upload; please retry."
                            .to_string(),
                    )
                    .into(),
                    StorePartError::UploadGone(err) => {
                        log(err);
                        return PartError::Refused(UploadError::coded(
                            UploadErrorCode::UploadAborted,
                            UPLOAD_LOST,
                        ));
                    }
                    StorePartError::Storage(err) => {
                        log(err);
                        TransferError::Unavailable(
                            "Object storage error while uploading part; please retry this part."
                                .to_string(),
                        )
                        .into()
                    }
                })
            })?;

        Ok(UploadedPart {
            stored,
            new_resolved_mime,
            new_filename,
        })
    }

    async fn commit_uploaded_part(
        &self,
        claimed: &ClaimedPartUpload,
        spec: &PartSizes,
        uploaded: UploadedPart,
        claim: PartClaim,
    ) -> Result<MultipartPartResponse, UploadError> {
        let upload_id = claimed.session.id;
        let part_number = uploaded.stored.completed.part_number;
        let (checkpoint_bytes, computed_sha256) = match uploaded.stored.hash {
            RunningHash::Checkpoint(cp) => (Some(cp.to_vec()), None),
            RunningHash::Final(hex) => (None, Some(hex)),
        };

        let next_part_after = part_number + 1;
        let part = NewPart {
            etag: uploaded.stored.completed.etag.as_ref(),
            plaintext_bytes: spec.expected_pt_len,
            ciphertext_bytes: spec.expected_ct_len,
            sha256_checkpoint: checkpoint_bytes.as_deref(),
            computed_sha256: computed_sha256.as_ref(),
            resolved_mime_type: uploaded.new_resolved_mime.as_deref(),
            filename: uploaded.new_filename.as_ref(),
        };
        if !claim.save(part).await? {
            return Err(UploadError::coded(
                UploadErrorCode::LeaseExpired,
                "Part upload lease expired or was superseded before commit; check upload status and retry.",
            ));
        }

        let uploaded_bytes = if spec.is_final_part {
            spec.total_size_bytes
        } else {
            u64::from(part_number).saturating_mul(spec.part_size_bytes)
        };

        Ok(MultipartPartResponse {
            upload_id,
            part_number,
            next_part_number: next_part_after,
            total_parts: spec.total_parts,
            uploaded_bytes,
            total_size_bytes: spec.total_size_bytes,
            complete_ready: next_part_after > spec.total_parts,
            resolved_mime_type: uploaded
                .new_resolved_mime
                .or_else(|| claimed.session.resolved_mime_type.clone()),
        })
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};

    #[tokio::test]
    async fn in_process_lock_prevents_concurrent_same_upload_and_releases_cleanly() -> Result<()> {
        let fixture = crate::test_support::local_files()?;
        let svc = &fixture.transfers;

        let upload_a = myctx_types::UploadUuid::now_v7();
        let upload_b = myctx_types::UploadUuid::now_v7();
        let g1 = svc
            .try_acquire_in_process_lock(upload_a)
            .context("first lock must succeed")?;
        assert!(
            svc.try_acquire_in_process_lock(upload_a).is_none(),
            "second concurrent lock for same upload_id must fail"
        );
        let g_other = svc
            .try_acquire_in_process_lock(upload_b)
            .context("distinct upload_id must lock independently")?;
        drop(g1);
        assert!(
            svc.try_acquire_in_process_lock(upload_a).is_some(),
            "lock must be re-acquirable after drop"
        );
        drop(g_other);
        Ok(())
    }
}
