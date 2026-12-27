#![expect(clippy::disallowed_methods, reason = "upload sessions live in mcp.*")]

use std::sync::Arc;

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use myctx_blobs::blob_store::encode_hex_lower;
use myctx_blobs::crypto::{
    build_record_aad, derive_lcb2_stream_key, deserialize_sha256_checkpoint, encrypt_lcb2_record,
    seal_lcb2_footer, serialize_sha256_checkpoint, unwrap_session_dek,
};
use myctx_blobs::s3::{CompletedPart, S3Error};
use myctx_blobs::s3_store::S3EncryptedBlobStore;
use myctx_core::error::AppError;
use myctx_types::{
    BlobId, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES,
    LCB2_RECORD_OVERHEAD_BYTES, MultipartUploadStatus, StoreId, UploadFilename, UploadUuid,
};
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::FileTransfers;
use super::session::{load_session_access, verify_live_write_authz};
use super::types::{
    LEASE_HEARTBEAT_INTERVAL_BYTES, LeaseGuard, MultipartCaller, MultipartPartResponse,
    PartHashOutcome, ProducerError, UploadSessionRow, VerifiedSessionStore,
    extend_fenced_lease_on_pool, map_s3_upload_part_error, parse_session_row,
};
use crate::error::{UploadError, UploadErrorCode};
use crate::security::enforce_upload_mime_policy;

struct ClaimedPartUpload {
    session: UploadSessionRow,
    s3_store: Arc<S3EncryptedBlobStore>,
    store_id: StoreId,
    gen_id: u32,
    gen_kek: Zeroizing<[u8; 32]>,
    attempt_id: Uuid,
    lease_epoch: i64,
}

struct PartFramingSpec {
    total_size_bytes: u64,
    part_size_bytes: u64,
    total_parts: u32,
    is_final_part: bool,
    expected_pt_len: u64,
    expected_ct_len: u64,
    start_chunk_idx: u32,
    blob_id: BlobId,
    s3_upload_id: String,
}

struct Part1HeadResult {
    prefix: Vec<u8>,
    hit_eof: bool,
    new_resolved_mime: Option<String>,
    new_filename: Option<UploadFilename>,
}

struct UploadedPart {
    completed: CompletedPart,
    hash: PartHashOutcome,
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

        let spec = match compute_part_framing_spec(&claimed.session, part_number) {
            Ok(spec) => spec,
            Err(err) => {
                self.release_fenced_lease(upload_id, claimed.attempt_id, claimed.lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(err.into());
            }
        };

        // Step 2: Part 1 head read & MIME sniffing + strict allowlist enforcement.
        let head = if part_number == 1 {
            self.read_and_enforce_part1_head(
                &claimed,
                part_number,
                spec.expected_pt_len,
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

        // Step 3: Acquire transfer semaphore, unwrap DEK, restore Sha256, stream-encrypt into S3.
        let uploaded = self
            .stream_and_encrypt_part_to_s3(
                &claimed,
                &spec,
                part_number,
                head,
                body_stream,
                &mut lease_guard,
            )
            .await?;

        // Step 4: Fenced atomic progress commit (strict lease expiry + supersession guard).
        self.commit_uploaded_part(&claimed, &spec, uploaded, &mut lease_guard)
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

        let total_parts = session.total_parts_u32()?;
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
        let VerifiedSessionStore {
            s3_store,
            store_id,
            gen_id,
            gen_kek,
        } = self.resolve_verified_session_store(&session, true)?;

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
            s3_store,
            store_id,
            gen_id,
            gen_kek,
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

    async fn stream_and_encrypt_part_to_s3<S>(
        &self,
        claimed: &ClaimedPartUpload,
        spec: &PartFramingSpec,
        part_number: u32,
        head: Part1HeadResult,
        mut body_stream: S,
        lease_guard: &mut LeaseGuard,
    ) -> Result<UploadedPart, UploadError>
    where
        S: Stream<Item = Result<Bytes, AppError>> + Send + Unpin,
    {
        let upload_id = claimed.session.id;
        let attempt_id = claimed.attempt_id;
        let lease_epoch = claimed.lease_epoch;
        let store_id = claimed.store_id;
        let gen_id = claimed.gen_id;
        let blob_id = spec.blob_id;
        let total_size_bytes = spec.total_size_bytes;
        let expected_pt_len = spec.expected_pt_len;
        let expected_ct_len = spec.expected_ct_len;
        let is_final_part = spec.is_final_part;
        let start_chunk_idx = spec.start_chunk_idx;

        let _permit = match self.acquire().await {
            Ok(permit) => permit,
            Err(err) => {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(err.into());
            }
        };

        let Some(ref encrypted_dek) = claimed.session.encrypted_dek else {
            self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                .await;
            lease_guard.disarm();
            return Err(AppError::Internal(anyhow::anyhow!(
                "open multipart upload missing encrypted_dek"
            ))
            .into());
        };
        let (per_blob_dek, stream_key) = match unwrap_session_dek(
            &claimed.gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            encrypted_dek,
        )
        .and_then(|dek| {
            let key = derive_lcb2_stream_key(&dek, blob_id)?;
            Ok((dek, key))
        }) {
            Ok(keys) => keys,
            Err(err) => {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(AppError::Internal(
                    err.context("failed preparing multipart session keys"),
                )
                .into());
            }
        };

        let initial_hasher = if part_number == 1 {
            Sha256::new()
        } else {
            let Some(ref cp) = claimed.session.sha256_checkpoint else {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(AppError::Internal(anyhow::anyhow!(
                    "missing sha256_checkpoint on multipart part {part_number}"
                ))
                .into());
            };
            match deserialize_sha256_checkpoint(cp) {
                Ok(h) => h,
                Err(err) => {
                    self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                        .await;
                    lease_guard.disarm();
                    return Err(AppError::Internal(anyhow::anyhow!(
                        "corrupt sha256_checkpoint on upload {upload_id}: {err}"
                    ))
                    .into());
                }
            }
        };

        // Bounded 2-record channel keeps peak per-part RAM around ~2-3 MiB with backpressure.
        let (tx_ct, rx_ct) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
        let outbound_stream = futures_util::stream::unfold(rx_ct, |mut rx| async move {
            rx.recv().await.map(|chunk| (chunk, rx))
        });
        let s3_body = reqwest::Body::wrap_stream(outbound_stream);

        let s3_upload_fut = claimed.s3_store.s3_client().upload_part_stream(
            &claimed.session.s3_key,
            &spec.s3_upload_id,
            part_number,
            expected_ct_len,
            s3_body,
        );

        let heartbeat_pool = self.pools.main_pool().clone();
        let gen_kek = &claimed.gen_kek;
        let Part1HeadResult {
            prefix,
            hit_eof,
            new_resolved_mime,
            new_filename,
        } = head;
        let producer_fut = async move {
            let mut hasher = initial_hasher;
            let mut chunk_idx = start_chunk_idx;
            let mut total_read = 0u64;
            let mut total_emitted_pt = 0u64;
            let mut emitted_since_heartbeat = 0u64;
            let mut pending = Vec::with_capacity(
                (LCB2_CHUNK_BYTES as usize).min(usize::try_from(expected_pt_len).unwrap_or(0)),
            );

            // Helper closure to feed incoming plaintext slices and flush full non-last chunks.
            let mut process_slice = |mut slice: &[u8]| -> Result<Vec<Bytes>, UploadError> {
                std::iter::from_fn(|| {
                    if slice.is_empty() {
                        return None;
                    }
                    let mut next_record = || -> Result<Option<Bytes>, UploadError> {
                        let next_total = total_read.saturating_add(slice.len() as u64);
                        if next_total > expected_pt_len {
                            return Err(UploadError::coded(
                                UploadErrorCode::InvalidPartLength,
                                format!(
                                    "Part {part_number} exceeds expected {expected_pt_len} bytes."
                                ),
                            ));
                        }
                        let room = (LCB2_CHUNK_BYTES as usize).saturating_sub(pending.len());
                        let take = slice.len().min(room);
                        pending.extend_from_slice(&slice[..take]);
                        total_read += take as u64;
                        slice = &slice[take..];

                        // Flush immediately only when strictly more plaintext bytes remain in this part.
                        // The final record of the part stays in `pending` until EOF is confirmed!
                        if pending.len() == LCB2_CHUNK_BYTES as usize
                            && total_emitted_pt + LCB2_CHUNK_BYTES < expected_pt_len
                        {
                            hasher.update(&pending);
                            let aad = build_record_aad(store_id, gen_id, blob_id, chunk_idx, false);
                            let rec = encrypt_lcb2_record(&stream_key, &aad, &pending)
                                .map_err(AppError::Internal)?;
                            chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| {
                                AppError::Internal(anyhow::anyhow!("LCB2 chunk_idx overflow"))
                            })?;
                            total_emitted_pt += LCB2_CHUNK_BYTES;
                            pending.clear();
                            return Ok(Some(Bytes::from(rec)));
                        }
                        Ok(None)
                    };
                    Some(next_record())
                })
                .filter_map(Result::transpose)
                .collect()
            };

            if !prefix.is_empty() {
                let ready = match process_slice(&prefix) {
                    Ok(r) => r,
                    Err(e) => {
                        send_stream_error(
                            &tx_ct,
                            std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()),
                        )
                        .await;
                        return Err(ProducerError::Client(e));
                    }
                };
                for rec in ready {
                    if tx_ct.send(Ok(rec)).await.is_err() {
                        return Err(ProducerError::ChannelClosed);
                    }
                }
            }

            if !hit_eof {
                while let Some(part) = body_stream.next().await {
                    let chunk = match part {
                        Ok(c) => c,
                        Err(e) => {
                            send_stream_error(
                                &tx_ct,
                                std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()),
                            )
                            .await;
                            return Err(ProducerError::Client(e.into()));
                        }
                    };
                    if chunk.is_empty() {
                        continue;
                    }
                    let ready = match process_slice(&chunk) {
                        Ok(r) => r,
                        Err(e) => {
                            send_stream_error(
                                &tx_ct,
                                std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    e.to_string(),
                                ),
                            )
                            .await;
                            return Err(ProducerError::Client(e));
                        }
                    };
                    for rec in ready {
                        if tx_ct.send(Ok(rec)).await.is_err() {
                            return Err(ProducerError::ChannelClosed);
                        }
                        emitted_since_heartbeat += LCB2_CHUNK_BYTES;
                        if emitted_since_heartbeat >= LEASE_HEARTBEAT_INTERVAL_BYTES {
                            emitted_since_heartbeat = 0;
                            match extend_fenced_lease_on_pool(
                                &heartbeat_pool,
                                upload_id,
                                attempt_id,
                                lease_epoch,
                            )
                            .await
                            {
                                Ok(true) => {}
                                Ok(false) => {
                                    let err = UploadError::coded(
                                        UploadErrorCode::LeaseExpired,
                                        "Part upload lease expired or was superseded during streaming; check upload status and retry.",
                                    );
                                    send_stream_error(
                                        &tx_ct,
                                        std::io::Error::new(
                                            std::io::ErrorKind::Interrupted,
                                            err.to_string(),
                                        ),
                                    )
                                    .await;
                                    return Err(ProducerError::Client(err));
                                }
                                Err(db_err) => {
                                    tracing::warn!(
                                        upload_id = %upload_id,
                                        error = %db_err,
                                        "transient DB error extending multipart lease heartbeat"
                                    );
                                }
                            }
                        }
                    }
                }
            }

            // EOF reached: verify exact byte length before emitting the final record of this part.
            if total_read != expected_pt_len {
                let err = UploadError::coded(
                    UploadErrorCode::InvalidPartLength,
                    format!(
                        "Part {part_number} truncated: received {total_read} bytes, expected {expected_pt_len} bytes."
                    ),
                );
                send_stream_error(
                    &tx_ct,
                    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, err.to_string()),
                )
                .await;
                return Err(ProducerError::Client(err));
            }
            if pending.is_empty() || total_emitted_pt + (pending.len() as u64) != expected_pt_len {
                let err = UploadError::App(AppError::Internal(anyhow::anyhow!(
                    "internal LCB2 part framing invariant violation"
                )));
                send_stream_error(&tx_ct, std::io::Error::other(err.to_string())).await;
                return Err(ProducerError::Client(err));
            }

            hasher.update(&pending);
            let aad = build_record_aad(store_id, gen_id, blob_id, chunk_idx, is_final_part);
            let final_rec = match encrypt_lcb2_record(&stream_key, &aad, &pending) {
                Ok(r) => r,
                Err(e) => {
                    send_stream_error(&tx_ct, std::io::Error::other(e.to_string())).await;
                    return Err(ProducerError::Client(UploadError::App(AppError::Internal(
                        e,
                    ))));
                }
            };
            if tx_ct.send(Ok(Bytes::from(final_rec))).await.is_err() {
                return Err(ProducerError::ChannelClosed);
            }

            let outcome = if is_final_part {
                let digest: [u8; 32] = hasher.finalize().into();
                let footer = match seal_lcb2_footer(
                    gen_kek,
                    store_id,
                    gen_id,
                    blob_id,
                    total_size_bytes,
                    &per_blob_dek,
                    &digest,
                ) {
                    Ok(f) => f,
                    Err(e) => {
                        send_stream_error(&tx_ct, std::io::Error::other(e.to_string())).await;
                        return Err(ProducerError::Client(UploadError::App(AppError::Internal(
                            e,
                        ))));
                    }
                };
                if tx_ct
                    .send(Ok(Bytes::copy_from_slice(&footer)))
                    .await
                    .is_err()
                {
                    return Err(ProducerError::ChannelClosed);
                }
                PartHashOutcome::Final(encode_hex_lower(&digest))
            } else {
                let cp = serialize_sha256_checkpoint(&hasher);
                PartHashOutcome::Checkpoint(cp)
            };

            drop(tx_ct);
            Ok(outcome)
        };

        let (prod_res, s3_res) = tokio::join!(producer_fut, s3_upload_fut);

        let hash_outcome = match prod_res {
            Ok(outcome) => outcome,
            Err(ProducerError::Client(client_err)) => {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(client_err);
            }
            Err(ProducerError::ChannelClosed) => {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return match s3_res {
                    Err(s3_err) => {
                        let http_status = match &s3_err {
                            S3Error::HttpStatus { status, .. } => Some(*status),
                            _ => None,
                        };
                        tracing::warn!(
                            upload_id = %upload_id,
                            part_number,
                            http_status,
                            retryable = s3_err.is_retryable(),
                            "S3 UploadPart failed mid-stream; client must retry"
                        );
                        Err(map_s3_upload_part_error(s3_err))
                    }
                    Ok(_) => Err(AppError::ServiceUnavailable(
                        "Object storage closed connection during part upload; please retry."
                            .to_string(),
                    )
                    .into()),
                };
            }
        };

        let completed_part = match s3_res {
            Ok(cp) => cp,
            Err(s3_err) => {
                tracing::warn!(
                    upload_id = %upload_id,
                    part_number,
                    error = %s3_err,
                    "S3 UploadPart failed; releasing fenced lease for client retry"
                );
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(map_s3_upload_part_error(s3_err));
            }
        };

        Ok(UploadedPart {
            completed: completed_part,
            hash: hash_outcome,
            new_resolved_mime,
            new_filename,
        })
    }

    async fn commit_uploaded_part(
        &self,
        claimed: &ClaimedPartUpload,
        spec: &PartFramingSpec,
        uploaded: UploadedPart,
        lease_guard: &mut LeaseGuard,
    ) -> Result<MultipartPartResponse, UploadError> {
        let upload_id = claimed.session.id;
        let part_number = uploaded.completed.part_number;
        let (checkpoint_bytes, computed_sha256) = match uploaded.hash {
            PartHashOutcome::Checkpoint(cp) => (Some(cp.to_vec()), None),
            PartHashOutcome::Final(hex) => (None, Some(hex)),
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
        .bind(&uploaded.completed.etag)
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

fn compute_part_framing_spec(
    session: &UploadSessionRow,
    part_number: u32,
) -> Result<PartFramingSpec, AppError> {
    let total_size_bytes = session.total_size_u64()?;
    let part_size_bytes = session.part_size_u64()?;
    let total_parts = session.total_parts_u32()?;
    let chunks_per_part = session.chunks_per_part_u32()?;
    let blob_id = session.blob_id;
    let Some(ref s3_upload_id) = session.s3_upload_id else {
        return Err(AppError::Internal(anyhow::anyhow!(
            "open multipart upload missing s3_upload_id"
        )));
    };

    let is_final_part = part_number == total_parts;
    let expected_pt_len = if is_final_part {
        total_size_bytes - u64::from(total_parts - 1) * part_size_bytes
    } else {
        part_size_bytes
    };
    let part_chunks = ((expected_pt_len - 1) / LCB2_CHUNK_BYTES) + 1;
    let expected_ct_len = if is_final_part {
        expected_pt_len + part_chunks * LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES
    } else {
        u64::from(chunks_per_part) * LCB2_FULL_RECORD_BYTES
    };
    let start_chunk_idx = (part_number - 1)
        .checked_mul(chunks_per_part)
        .ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!("LCB2 chunk_idx overflow in upload_part"))
        })?;

    Ok(PartFramingSpec {
        total_size_bytes,
        part_size_bytes,
        total_parts,
        is_final_part,
        expected_pt_len,
        expected_ct_len,
        start_chunk_idx,
        blob_id,
        s3_upload_id: s3_upload_id.clone(),
    })
}

async fn send_stream_error(
    tx: &tokio::sync::mpsc::Sender<std::io::Result<Bytes>>,
    err: std::io::Error,
) {
    if tx.send(Err(err)).await.is_err() {
        tracing::debug!("stream receiver closed before error delivery");
    }
}
