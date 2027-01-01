use std::sync::Arc;

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use myctx_blobs::multipart_uploads::{
    PartSizes, ResumedUpload, RunningHash, StorePartError, StoredPart, UploadPart,
};
use myctx_caller::ServiceError;
use myctx_database::transfers::multipart::UploadSession;
use myctx_database::transfers::multipart::part::{
    NewPart, claim_part, refuse_claimed_upload, save_part,
};
use myctx_types::{MultipartUploadStatus, UploadFilename, UploadUuid};
use tracing::Instrument as _;

use crate::FileTransfers;
use crate::error::{UploadError, UploadErrorCode};
use crate::multipart::lease::PartLease;
use crate::multipart::types::{MultipartCaller, MultipartPartResponse, storage_part_error};
use crate::security::enforce_upload_mime_policy;

/// How much of a part may arrive before its lease is extended again.
const LEASE_HEARTBEAT_INTERVAL_BYTES: u64 = 4 * 1024 * 1024;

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

enum HeadError {
    /// The server never takes a file of this type.
    Refused(ServiceError),
    /// The client can send the part again.
    Failed(UploadError),
}

struct UploadedPart {
    stored: StoredPart,
    new_resolved_mime: Option<String>,
    new_filename: Option<UploadFilename>,
}

impl FileTransfers {
    /// Stream a single part and enforce its expected size before publication.
    pub async fn upload_part_stream<S>(
        self: &Arc<Self>,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
        part_number: u32,
        mut body_stream: S,
    ) -> Result<MultipartPartResponse, UploadError>
    where
        S: Stream<Item = Result<Bytes, ServiceError>> + Send + Unpin,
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
        let (claimed, lease) = self
            .claim_part_upload_lease(caller, upload_id, part_number)
            .await?;

        // Each step says what happens to the lease when it fails.
        let part = match claimed.upload.part(part_number) {
            Ok(part) => part,
            Err(err) => {
                lease.release().await;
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
                Err(HeadError::Refused(err)) => {
                    self.refuse_upload(upload_id, lease).await;
                    return Err(err.into());
                }
                Err(HeadError::Failed(err)) => {
                    lease.release().await;
                    return Err(err);
                }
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
            .stream_part_to_store(&claimed, &part, head, body_stream, &lease)
            .await
        {
            Ok(uploaded) => uploaded,
            Err(err) => {
                lease.release().await;
                return Err(err);
            }
        };

        // Step 4: Fenced atomic progress commit (strict lease expiry + supersession guard).
        self.commit_uploaded_part(&claimed, &sizes, uploaded, lease)
            .await
    }

    async fn claim_part_upload_lease(
        self: &Arc<Self>,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
        part_number: u32,
    ) -> Result<(ClaimedPartUpload, PartLease), UploadError> {
        // Dropping this handler must not separate the claim from the lease, or nobody would
        // release it. A task runs to its end and then drops it itself.
        let (files, caller) = (Arc::clone(self), caller.clone());
        let claiming = async move {
            let claimed = claim_part(&files.pools, upload_id, part_number, |session| {
                files.check_next_part(&caller, session, part_number)
            })
            .await?
            .ok_or_else(|| ServiceError::NotFound("Upload session not found.".to_string()))?;
            let lease = PartLease::new(files.pools.clone(), upload_id, claimed.claim);
            let (session, upload) = (claimed.session, claimed.checked);
            Ok((ClaimedPartUpload { session, upload }, lease))
        };
        tokio::spawn(claiming.in_current_span())
            .await
            .map_err(|err| ServiceError::Internal(err.into()))?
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
            return Err(ServiceError::Ended("Upload session has expired.".to_string()).into());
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
    ) -> Result<Part1HeadResult, HeadError>
    where
        S: Stream<Item = Result<Bytes, ServiceError>> + Send + Unpin,
    {
        let mut prefix = Vec::new();
        let mut hit_eof = false;
        let need_head = 12usize.min(usize::try_from(expected_pt_len).unwrap_or(12));

        while prefix.len() < need_head {
            match body_stream.next().await {
                Some(Ok(chunk)) => {
                    let next_len = (prefix.len() as u64).saturating_add(chunk.len() as u64);
                    if next_len > expected_pt_len {
                        return Err(HeadError::Failed(UploadError::coded(
                            UploadErrorCode::InvalidPartLength,
                            format!("Part {part_number} exceeds expected {expected_pt_len} bytes."),
                        )));
                    }
                    prefix.extend_from_slice(&chunk);
                }
                Some(Err(err)) => return Err(HeadError::Failed(err.into())),
                None => {
                    hit_eof = true;
                    break;
                }
            }
        }

        if hit_eof && (prefix.len() as u64) != expected_pt_len {
            return Err(HeadError::Failed(UploadError::coded(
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
            if strict && matches!(err, ServiceError::WrongFileType(_)) {
                HeadError::Refused(err)
            } else {
                HeadError::Failed(err.into())
            }
        })?;

        Ok(Part1HeadResult {
            prefix,
            hit_eof,
            new_resolved_mime: Some(resolved),
            new_filename: Some(adjusted_filename),
        })
    }

    /// Ends the upload, because sending the part again would not help. This also ends its lease. If it cannot be saved,
    /// the client can send the part again at once.
    async fn refuse_upload(&self, upload_id: UploadUuid, lease: PartLease) {
        if let Err(err) = refuse_claimed_upload(&self.pools, lease.claim).await {
            tracing::warn!(%upload_id, error = %err, "failed to record upload state; sweeper will reconcile");
            lease.release().await;
            return;
        }
        lease.forget();
    }

    async fn stream_part_to_store<S>(
        &self,
        claimed: &ClaimedPartUpload,
        part: &UploadPart<'_>,
        head: Part1HeadResult,
        body_stream: S,
        lease: &PartLease,
    ) -> Result<UploadedPart, UploadError>
    where
        S: Stream<Item = Result<Bytes, ServiceError>> + Send + Unpin,
    {
        let upload_id = claimed.session.id;
        let part_number = part.number();

        let _permit = self.acquire().await?;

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
                match lease.extend().await {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(UploadError::coded(
                        UploadErrorCode::LeaseExpired,
                        "Part upload lease expired or was superseded during streaming; check upload status and retry.",
                    )),
                    Err(db_err) => {
                        tracing::warn!(
                            upload_id = %upload_id,
                            error = %db_err,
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
        let stored = part
            .store(prefix, rest, extend_lease)
            .await
            .map_err(|err| match err {
                StorePartError::Caller(err) => err,
                StorePartError::TooLong { .. } | StorePartError::TooShort { .. } => {
                    UploadError::coded(UploadErrorCode::InvalidPartLength, err.to_string())
                }
                StorePartError::CorruptCheckpoint(err) => ServiceError::Internal(
                    anyhow::Error::from(err)
                        .context(format!("corrupt sha256_checkpoint on upload {upload_id}")),
                )
                .into(),
                StorePartError::Internal(err) => ServiceError::Internal(err).into(),
                StorePartError::StorageStopped(None) => ServiceError::Unavailable(
                    "Object storage closed connection during part upload; please retry."
                        .to_string(),
                )
                .into(),
                StorePartError::StorageStopped(Some(s3_err)) | StorePartError::Storage(s3_err) => {
                    let upload_is_gone = s3_err.is_no_such_upload();
                    tracing::warn!(
                        upload_id = %upload_id,
                        part_number,
                        error = %format!("{:#}", anyhow::Error::from(s3_err)),
                        "S3 UploadPart failed; client must retry"
                    );
                    storage_part_error(upload_is_gone)
                }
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
        lease: PartLease,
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
            filename: uploaded.new_filename.as_ref().map(UploadFilename::as_str),
        };
        if !save_part(&self.pools, lease.claim, part).await? {
            lease.forget();
            return Err(UploadError::coded(
                UploadErrorCode::LeaseExpired,
                "Part upload lease expired or was superseded before commit; check upload status and retry.",
            ));
        }
        lease.forget();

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
            plaintext_bytes: spec.expected_pt_len,
            ciphertext_bytes: spec.expected_ct_len,
            uploaded_bytes,
            total_size_bytes: spec.total_size_bytes,
            complete_ready: next_part_after > spec.total_parts,
            resolved_mime_type: uploaded
                .new_resolved_mime
                .or_else(|| claimed.session.resolved_mime_type.clone()),
        })
    }
}
