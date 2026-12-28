#![expect(clippy::disallowed_methods, reason = "upload sessions live in mcp.*")]

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use myctx_blobs::uploads::{
    PartHash, PartSizes, PartUpload, StorePartError, StoredPart, UploadPart,
};
use myctx_core::error::AppError;
use myctx_types::{MultipartUploadStatus, UploadFilename, UploadUuid};
use sqlx::Row as _;
use uuid::Uuid;

use super::FileTransfers;
use super::session::{load_session_access, verify_live_write_authz};
use super::types::{
    LEASE_HEARTBEAT_INTERVAL_BYTES, LeaseGuard, MultipartCaller, MultipartPartResponse,
    UploadSessionRow, extend_fenced_lease_on_pool, parse_session_row, storage_part_error,
};
use crate::error::{UploadError, UploadErrorCode};
use crate::security::enforce_upload_mime_policy;

struct ClaimedPartUpload {
    session: UploadSessionRow,
    upload: PartUpload,
    attempt_id: Uuid,
    lease_epoch: i64,
}

struct Part1HeadResult {
    prefix: Vec<u8>,
    hit_eof: bool,
    new_resolved_mime: Option<String>,
    new_filename: Option<UploadFilename>,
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
        S: Stream<Item = Result<Bytes, AppError>> + Send + Unpin,
    {
        // Step 1a: Live ownership + live authz BEFORE reading request body or claiming lease.
        let access = load_session_access(self, caller, upload_id).await?;
        verify_live_write_authz(self, caller, &access.place).await?;

        // Step 1b: Fast-path in-process per-upload_id try_lock.
        let Some(_in_proc_guard) = self.try_acquire_in_process_lock(upload_id) else {
            return Err(UploadError::coded(
                UploadErrorCode::PartInFlight,
                "Another part upload for this session is already in progress.",
            ));
        };

        // Step 1c: Brief FOR UPDATE transaction to validate cursor/bounds and claim fenced lease.
        // RAII guard ensures the fenced lease is released even if this handler future is dropped
        // mid-stream (client disconnect or route timeout). Disarmed after commit or explicit release.
        let (claimed, mut lease_guard) = self
            .claim_part_upload_lease(caller, upload_id, part_number)
            .await?;

        let part = match claimed.upload.part(part_number) {
            Ok(part) => part,
            Err(err) => {
                self.release_fenced_lease(upload_id, claimed.attempt_id, claimed.lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(err.into());
            }
        };

        let sizes = part.sizes();

        // Step 2: Part 1 head read & MIME sniffing + strict allowlist enforcement.
        let head = if part_number == 1 {
            self.read_and_enforce_part1_head(
                &claimed,
                part_number,
                sizes.expected_pt_len,
                &mut body_stream,
                &mut lease_guard,
            )
            .await?
        } else {
            Part1HeadResult {
                prefix: Vec::new(),
                hit_eof: false,
                new_resolved_mime: None,
                new_filename: None,
            }
        };

        // Step 3: Acquire transfer semaphore, then let the store encrypt and save the part.
        let uploaded = self
            .stream_part_to_store(&claimed, &part, head, body_stream, &mut lease_guard)
            .await?;

        // Step 4: Fenced atomic progress commit (strict lease expiry + supersession guard).
        self.commit_uploaded_part(&claimed, &sizes, uploaded, &mut lease_guard)
            .await
    }

    async fn claim_part_upload_lease(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
        part_number: u32,
    ) -> Result<(ClaimedPartUpload, LeaseGuard), UploadError> {
        let mut tx = self
            .pools
            .main_pool()
            .begin()
            .await
            .map_err(AppError::from_sqlx)?;
        let row = sqlx::query(session_select_sql!("WHERE id = $1 FOR UPDATE"))
            .bind(upload_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(AppError::from_sqlx)?;
        let Some(row) = row else {
            return Err(AppError::NotFound("Upload session not found.".to_string()).into());
        };
        let session = parse_session_row(&row)?;
        if session.user_id != caller.user_id {
            return Err(AppError::NotFound("Upload session not found.".to_string()).into());
        }
        if let Some(caller_hash) = caller.capability_token_hash
            && session.capability_token_hash != Some(caller_hash)
        {
            return Err(AppError::NotFound("Upload session not found.".to_string()).into());
        }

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
            return Err(AppError::Gone("Upload session has expired.".to_string()).into());
        }

        let total_parts = session.upload.total_parts_u32()?;
        let next_part = session.next_part_u32()?;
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

        // Validate store_id, gen_id, and gen_commitment against live StoreKeyRuntime.
        let upload = self.resume_session_upload(&session, true)?;

        let attempt_id = Uuid::now_v7();
        let lease_epoch: i64 = sqlx::query_scalar(
            "UPDATE mcp.blob_uploads
             SET in_flight_part = $2,
                 in_flight_attempt_id = $3,
                 in_flight_lease_epoch = in_flight_lease_epoch + 1,
                 in_flight_until = now() + interval '5 minutes',
                 updated_at = now()
             WHERE id = $1
             RETURNING in_flight_lease_epoch",
        )
        .bind(upload_id.as_uuid())
        .bind(part_number as i32)
        .bind(attempt_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

        // Dropping this handler must not separate the commit from its guard, or nobody would
        // release the lease. A task runs to its end and then drops the guard itself.
        let pool = self.pools.main_pool().clone();
        let lease_guard = tokio::spawn(async move {
            tx.commit().await.map_err(AppError::from_sqlx)?;
            Ok::<_, AppError>(LeaseGuard::new(pool, upload_id, attempt_id, lease_epoch))
        })
        .await
        .map_err(|err| AppError::Internal(err.into()))??;
        let claimed = ClaimedPartUpload {
            session,
            upload,
            attempt_id,
            lease_epoch,
        };
        Ok((claimed, lease_guard))
    }

    async fn read_and_enforce_part1_head<S>(
        &self,
        claimed: &ClaimedPartUpload,
        part_number: u32,
        expected_pt_len: u64,
        body_stream: &mut S,
        lease_guard: &mut LeaseGuard,
    ) -> Result<Part1HeadResult, UploadError>
    where
        S: Stream<Item = Result<Bytes, AppError>> + Send + Unpin,
    {
        let upload_id = claimed.session.id;
        let mut prefix = Vec::new();
        let mut hit_eof = false;
        let need_head = 12usize.min(usize::try_from(expected_pt_len).unwrap_or(12));

        while prefix.len() < need_head {
            match body_stream.next().await {
                Some(Ok(chunk)) => {
                    let next_len = (prefix.len() as u64).saturating_add(chunk.len() as u64);
                    if next_len > expected_pt_len {
                        self.release_fenced_lease(
                            upload_id,
                            claimed.attempt_id,
                            claimed.lease_epoch,
                        )
                        .await;
                        lease_guard.disarm();
                        return Err(UploadError::coded(
                            UploadErrorCode::InvalidPartLength,
                            format!("Part {part_number} exceeds expected {expected_pt_len} bytes."),
                        ));
                    }
                    prefix.extend_from_slice(&chunk);
                }
                Some(Err(err)) => {
                    self.release_fenced_lease(upload_id, claimed.attempt_id, claimed.lease_epoch)
                        .await;
                    lease_guard.disarm();
                    return Err(err.into());
                }
                None => {
                    hit_eof = true;
                    break;
                }
            }
        }

        if hit_eof && (prefix.len() as u64) != expected_pt_len {
            self.release_fenced_lease(upload_id, claimed.attempt_id, claimed.lease_epoch)
                .await;
            lease_guard.disarm();
            return Err(UploadError::coded(
                UploadErrorCode::InvalidPartLength,
                format!(
                    "Part {part_number} truncated: received {} bytes, expected {expected_pt_len} bytes.",
                    prefix.len()
                ),
            ));
        }

        let (adjusted_filename, resolved) = match enforce_upload_mime_policy(
            &claimed.session.filename,
            claimed.session.declared_mime_type.as_deref(),
            &prefix,
            self.config.files.multipart_strict_mime_allowlist,
        ) {
            Ok(v) => v,
            Err(err) => {
                if self.config.files.multipart_strict_mime_allowlist
                    && matches!(err, AppError::UnsupportedMediaType(_))
                {
                    // Fenced transition: open -> abort_requested (clearing nullable lease columns).
                    if let Err(err) = sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'abort_requested',
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1
                           AND status = 'open'
                           AND in_flight_attempt_id = $2
                           AND in_flight_lease_epoch = $3",
                    )
                    .bind(upload_id.as_uuid())
                    .bind(claimed.attempt_id)
                    .bind(claimed.lease_epoch)
                    .execute(self.pools.main_pool())
                    .await
                    {
                        tracing::warn!(upload_id = %upload_id, error = %err, "failed to record upload state; sweeper will reconcile");
                    }
                } else {
                    self.release_fenced_lease(upload_id, claimed.attempt_id, claimed.lease_epoch)
                        .await;
                }
                lease_guard.disarm();
                return Err(err.into());
            }
        };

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
        lease_guard: &mut LeaseGuard,
    ) -> Result<UploadedPart, UploadError>
    where
        S: Stream<Item = Result<Bytes, AppError>> + Send + Unpin,
    {
        let upload_id = claimed.session.id;
        let attempt_id = claimed.attempt_id;
        let lease_epoch = claimed.lease_epoch;
        let part_number = part.number();

        let _permit = match self.acquire().await {
            Ok(permit) => permit,
            Err(err) => {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(err.into());
            }
        };

        let pool = self.pools.main_pool();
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
                match extend_fenced_lease_on_pool(pool, upload_id, attempt_id, lease_epoch).await {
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
        let stored = match part.store(prefix, rest, extend_lease).await {
            Ok(stored) => stored,
            Err(err) => {
                if let StorePartError::Storage(s3_err) = &err {
                    tracing::warn!(
                        upload_id = %upload_id,
                        part_number,
                        error = %s3_err,
                        "S3 UploadPart failed; releasing fenced lease for client retry"
                    );
                }
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(match err {
                    StorePartError::Caller(err) => err,
                    StorePartError::TooLong { .. } | StorePartError::TooShort { .. } => {
                        UploadError::coded(UploadErrorCode::InvalidPartLength, err.to_string())
                    }
                    StorePartError::CorruptCheckpoint(err) => AppError::Internal(anyhow::anyhow!(
                        "corrupt sha256_checkpoint on upload {upload_id}: {err}"
                    ))
                    .into(),
                    StorePartError::Internal(err) => AppError::Internal(err).into(),
                    StorePartError::StorageStopped(Some(s3_err)) => {
                        tracing::warn!(
                            upload_id = %upload_id,
                            part_number,
                            http_status = s3_err.http_status(),
                            retryable = s3_err.is_retryable(),
                            "S3 UploadPart failed mid-stream; client must retry"
                        );
                        storage_part_error(s3_err.is_no_such_upload())
                    }
                    StorePartError::StorageStopped(None) => AppError::ServiceUnavailable(
                        "Object storage closed connection during part upload; please retry."
                            .to_string(),
                    )
                    .into(),
                    StorePartError::Storage(s3_err) => {
                        storage_part_error(s3_err.is_no_such_upload())
                    }
                });
            }
        };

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
        lease_guard: &mut LeaseGuard,
    ) -> Result<MultipartPartResponse, UploadError> {
        let upload_id = claimed.session.id;
        let part_number = uploaded.stored.completed.part_number;
        let (checkpoint_bytes, computed_sha256) = match uploaded.stored.hash {
            PartHash::Checkpoint(cp) => (Some(cp.to_vec()), None),
            PartHash::Final(hex) => (None, Some(hex)),
        };

        let next_part_after = part_number + 1;
        let mut commit_tx = self
            .pools
            .main_pool()
            .begin()
            .await
            .map_err(AppError::from_sqlx)?;

        let committed_row = sqlx::query(
            "UPDATE mcp.blob_uploads
             SET next_part_number = $2,
                 resolved_mime_type = COALESCE($3, resolved_mime_type),
                 filename = COALESCE($4, filename),
                 sha256_checkpoint = $5,
                 computed_sha256 = $6,
                 in_flight_part = NULL,
                 in_flight_attempt_id = NULL,
                 in_flight_until = NULL,
                 updated_at = now()
             WHERE id = $1
               AND status = 'open'
               AND next_part_number = $7
               AND in_flight_part = $7
               AND in_flight_attempt_id = $8
               AND in_flight_lease_epoch = $9
               AND in_flight_until > now()
             RETURNING id, resolved_mime_type",
        )
        .bind(upload_id.as_uuid())
        .bind(next_part_after as i32)
        .bind(uploaded.new_resolved_mime.as_deref())
        .bind(uploaded.new_filename.as_ref().map(UploadFilename::as_str))
        .bind(checkpoint_bytes.as_deref())
        .bind(computed_sha256.as_deref())
        .bind(part_number as i32)
        .bind(claimed.attempt_id)
        .bind(claimed.lease_epoch)
        .fetch_optional(&mut *commit_tx)
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(committed_row) = committed_row else {
            lease_guard.disarm();
            return Err(UploadError::coded(
                UploadErrorCode::LeaseExpired,
                "Part upload lease expired or was superseded before commit; check upload status and retry.",
            ));
        };

        let expected_pt_i64 = i64::try_from(spec.expected_pt_len).map_err(|_out_of_range| {
            AppError::Internal(anyhow::anyhow!("plaintext_bytes BIGINT overflow"))
        })?;
        let expected_ct_i64 = i64::try_from(spec.expected_ct_len).map_err(|_out_of_range| {
            AppError::Internal(anyhow::anyhow!("ciphertext_bytes BIGINT overflow"))
        })?;

        sqlx::query(
            "INSERT INTO mcp.blob_upload_parts (
               upload_id, part_number, etag, plaintext_bytes, ciphertext_bytes
             ) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (upload_id, part_number) DO UPDATE
               SET etag = EXCLUDED.etag,
                   plaintext_bytes = EXCLUDED.plaintext_bytes,
                   ciphertext_bytes = EXCLUDED.ciphertext_bytes,
                   created_at = now()",
        )
        .bind(upload_id.as_uuid())
        .bind(part_number as i32)
        .bind(&uploaded.stored.completed.etag)
        .bind(expected_pt_i64)
        .bind(expected_ct_i64)
        .execute(&mut *commit_tx)
        .await
        .map_err(AppError::from_sqlx)?;

        commit_tx.commit().await.map_err(AppError::from_sqlx)?;
        lease_guard.disarm();

        let uploaded_bytes = if spec.is_final_part {
            spec.total_size_bytes
        } else {
            u64::from(part_number).saturating_mul(spec.part_size_bytes)
        };
        let resolved_mime_type: Option<String> = committed_row.get("resolved_mime_type");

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
            resolved_mime_type,
        })
    }
}
