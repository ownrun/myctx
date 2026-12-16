use std::sync::Arc;

use axum::body::{Body, HttpBody as _};
use axum::http::StatusCode;
use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use lifecontext_blobs::blob_store::encode_hex_lower;
use lifecontext_blobs::crypto::{
    build_record_aad, derive_lcb2_stream_key, deserialize_sha256_checkpoint, encrypt_lcb2_record,
    seal_lcb2_footer, serialize_sha256_checkpoint, unwrap_session_dek,
};
use lifecontext_blobs::s3::CompletedPart;
use lifecontext_blobs::s3_store::S3BlobStore;
use lifecontext_core::error::AppError;
use lifecontext_core::types::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, LCB2_RECORD_OVERHEAD_BYTES,
};
use lifecontext_core::validated::{BlobId, StoreId};
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::MultipartUploadService;
use super::session::{load_session_access, verify_live_write_authz};
use super::types::{
    LEASE_HEARTBEAT_INTERVAL_BYTES, LeaseGuard, MultipartCaller, MultipartPartResponse,
    PART_BODY_LIMIT_SLACK_BYTES, PartHashOutcome, ProducerError, UploadSessionRow,
    VerifiedSessionStore, extend_fenced_lease_on_pool, map_part_body_error,
    map_s3_upload_part_error, parse_session_row,
};
use crate::routes::{TRANSFER_SEMAPHORE_WAIT, acquire_transfer_permit};
use crate::security::enforce_upload_mime_policy;

struct ClaimedPartUpload {
    session: UploadSessionRow,
    s3_store: Arc<S3BlobStore>,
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
    new_filename: Option<String>,
}

impl MultipartUploadService {
    /// 2. `PUT .../multipart/{upload_id}/parts/{part_number}` accepting an Axum `Body`.
    ///
    /// Enforces a hard raw-body cap of `max_proxied_plaintext_part_bytes() + 64 KiB` on the
    /// incoming stream (since Axum 0.8 `DefaultBodyLimit` does not wrap raw `Body` extractors).
    pub async fn upload_part(
        &self,
        caller: &MultipartCaller,
        upload_id: Uuid,
        part_number: u32,
        body: Body,
    ) -> Result<MultipartPartResponse, AppError> {
        let max_part_bytes = self
            .config
            .files
            .max_proxied_plaintext_part_bytes()
            .saturating_add(PART_BODY_LIMIT_SLACK_BYTES);
        if let Some(exact) = body.size_hint().exact()
            && exact > max_part_bytes
        {
            return Err(AppError::PayloadTooLarge(format!(
                "Part payload exceeds maximum allowed size of {max_part_bytes} bytes."
            )));
        }
        let body_stream = body
            .into_data_stream()
            .map(move |res| res.map_err(|err| map_part_body_error(err, max_part_bytes)));
        self.upload_part_stream(caller, upload_id, part_number, body_stream)
            .await
    }

    /// 2b. Streaming implementation of `upload_part` accepting any `Bytes` stream (reusable by
    ///     both Axum handlers and unit tests).
    pub async fn upload_part_stream<S>(
        &self,
        caller: &MultipartCaller,
        upload_id: Uuid,
        part_number: u32,
        mut body_stream: S,
    ) -> Result<MultipartPartResponse, AppError>
    where
        S: Stream<Item = Result<Bytes, AppError>> + Send + Unpin,
    {
        // Step 1a: Live ownership + live authz BEFORE reading request body or claiming lease.
        let access = load_session_access(self, caller, upload_id).await?;
        verify_live_write_authz(self, caller, access.item_id, None).await?;

        // Step 1b: Fast-path in-process per-upload_id try_lock.
        let Some(_in_proc_guard) = self.try_acquire_in_process_lock(upload_id) else {
            return Err(AppError::conflict_code(
                "PART_IN_FLIGHT",
                "Another part upload for this session is already in progress.",
            ));
        };

        // Step 1c: Brief FOR UPDATE transaction to validate cursor/bounds and claim fenced lease.
        let claimed = self
            .claim_part_upload_lease(caller, upload_id, part_number)
            .await?;

        // RAII guard ensures the fenced lease is released even if this handler future is dropped
        // mid-stream (client disconnect or route timeout). Disarmed after commit or explicit release.
        let mut lease_guard = LeaseGuard::new(
            self.pools.main_pool().clone(),
            upload_id,
            claimed.attempt_id,
            claimed.lease_epoch,
        );

        let spec = match compute_part_framing_spec(&claimed.session, part_number) {
            Ok(spec) => spec,
            Err(err) => {
                self.release_fenced_lease(upload_id, claimed.attempt_id, claimed.lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(err);
            }
        };

        // Step 2: Part 1 head read & MIME sniffing + strict allowlist enforcement.
        let head = if part_number == 1 {
            match self
                .read_and_enforce_part1_head(
                    &claimed,
                    part_number,
                    spec.expected_pt_len,
                    &mut body_stream,
                    &mut lease_guard,
                )
                .await
            {
                Ok(h) => h,
                Err(err) => return Err(err),
            }
        } else {
            Part1HeadResult {
                prefix: Vec::new(),
                hit_eof: false,
                new_resolved_mime: None,
                new_filename: None,
            }
        };

        // Step 3: Acquire transfer semaphore, unwrap DEK, restore Sha256, stream-encrypt into S3.
        let (completed_part, hash_outcome) = match self
            .stream_and_encrypt_part_to_s3(
                &claimed,
                &spec,
                part_number,
                head.prefix,
                head.hit_eof,
                body_stream,
                &mut lease_guard,
            )
            .await
        {
            Ok(v) => v,
            Err(err) => return Err(err),
        };

        // Step 4: Fenced atomic progress commit (strict lease expiry + supersession guard).
        self.commit_uploaded_part(
            upload_id,
            part_number,
            claimed.attempt_id,
            claimed.lease_epoch,
            &spec,
            &completed_part,
            hash_outcome,
            head.new_resolved_mime.as_deref(),
            head.new_filename.as_deref(),
            &mut lease_guard,
        )
        .await
    }

    async fn claim_part_upload_lease(
        &self,
        caller: &MultipartCaller,
        upload_id: Uuid,
        part_number: u32,
    ) -> Result<ClaimedPartUpload, AppError> {
        let mut tx = self
            .pools
            .main_pool()
            .begin()
            .await
            .map_err(AppError::from_sqlx)?;
        let row = sqlx::query(session_select_sql!("WHERE id = $1 FOR UPDATE"))
            .bind(upload_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AppError::from_sqlx)?;
        let Some(row) = row else {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        };
        let session = parse_session_row(&row);
        if session.user_id != caller.user_id.as_uuid() {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        }
        if let Some(ref caller_hash) = caller.capability_token_hash {
            let ok = session
                .capability_token_hash
                .as_deref()
                .is_some_and(|h| h.len() == 32 && bool::from(h.ct_eq(caller_hash)));
            if !ok {
                return Err(AppError::NotFound("Upload session not found.".to_string()));
            }
        }

        match session.status.as_str() {
            "open" => {}
            "initializing" => {
                return Err(AppError::conflict_code(
                    "UPLOAD_INITIALIZING",
                    "Upload session is still initializing.",
                ));
            }
            "completing" => {
                return Err(AppError::conflict_code(
                    "COMPLETION_IN_PROGRESS",
                    "Upload completion is already in progress.",
                ));
            }
            "object_committed" | "published" => {
                return Err(AppError::conflict_code(
                    "ALREADY_COMMITTED",
                    "Upload has already been committed.",
                ));
            }
            _ => {
                return Err(AppError::conflict_code(
                    "UPLOAD_ABORTED",
                    "Upload session has been aborted.",
                ));
            }
        }
        if session.is_expired {
            return Err(AppError::Gone("Upload session has expired.".to_string()));
        }

        let total_parts = session.total_parts_u32()?;
        let next_part = session.next_part_u32()?;
        if part_number < 1 || part_number > total_parts {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "INVALID_PART_NUMBER",
                format!("Part number {part_number} is out of range (1..={total_parts})."),
            ));
        }
        if part_number < next_part {
            return Err(AppError::conflict_code_with_details(
                "PART_ALREADY_UPLOADED",
                format!("Part {part_number} has already been uploaded."),
                serde_json::json!({ "next_part_number": next_part }),
            ));
        }
        if part_number > next_part {
            return Err(AppError::conflict_code_with_details(
                "OUT_OF_ORDER_PART",
                format!("Expected part {next_part}, got {part_number}."),
                serde_json::json!({ "next_part_number": next_part }),
            ));
        }
        if session.in_flight_part.is_some() && session.lease_active {
            return Err(AppError::conflict_code(
                "PART_IN_FLIGHT",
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
        .bind(upload_id)
        .bind(part_number as i32)
        .bind(attempt_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

        tx.commit().await.map_err(AppError::from_sqlx)?;
        Ok(ClaimedPartUpload {
            session,
            s3_store,
            store_id,
            gen_id,
            gen_kek,
            attempt_id,
            lease_epoch,
        })
    }

    async fn read_and_enforce_part1_head<S>(
        &self,
        claimed: &ClaimedPartUpload,
        part_number: u32,
        expected_pt_len: u64,
        body_stream: &mut S,
        lease_guard: &mut LeaseGuard,
    ) -> Result<Part1HeadResult, AppError>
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
                        return Err(AppError::coded(
                            StatusCode::BAD_REQUEST,
                            "INVALID_PART_LENGTH",
                            format!("Part {part_number} exceeds expected {expected_pt_len} bytes."),
                        ));
                    }
                    prefix.extend_from_slice(&chunk);
                }
                Some(Err(err)) => {
                    self.release_fenced_lease(upload_id, claimed.attempt_id, claimed.lease_epoch)
                        .await;
                    lease_guard.disarm();
                    return Err(err);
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
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "INVALID_PART_LENGTH",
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
                    let _ = sqlx::query(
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
                    .bind(upload_id)
                    .bind(claimed.attempt_id)
                    .bind(claimed.lease_epoch)
                    .execute(self.pools.main_pool())
                    .await;
                } else {
                    self.release_fenced_lease(upload_id, claimed.attempt_id, claimed.lease_epoch)
                        .await;
                }
                lease_guard.disarm();
                return Err(err);
            }
        };

        Ok(Part1HeadResult {
            prefix,
            hit_eof,
            new_resolved_mime: Some(resolved),
            new_filename: Some(adjusted_filename),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn stream_and_encrypt_part_to_s3<S>(
        &self,
        claimed: &ClaimedPartUpload,
        spec: &PartFramingSpec,
        part_number: u32,
        prefix: Vec<u8>,
        hit_eof: bool,
        mut body_stream: S,
        lease_guard: &mut LeaseGuard,
    ) -> Result<(CompletedPart, PartHashOutcome), AppError>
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

        let _permit = match acquire_transfer_permit(
            &self.transfer_semaphore,
            TRANSFER_SEMAPHORE_WAIT,
        )
        .await
        {
            Ok(permit) => permit,
            Err(err) => {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(err);
            }
        };

        let Some(ref encrypted_dek) = claimed.session.encrypted_dek else {
            self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                .await;
            lease_guard.disarm();
            return Err(AppError::Internal(anyhow::anyhow!(
                "open multipart upload missing encrypted_dek"
            )));
        };
        let per_blob_dek = match unwrap_session_dek(
            &claimed.gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            encrypted_dek,
        ) {
            Ok(dek) => dek,
            Err(err) => {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(AppError::Internal(anyhow::anyhow!(
                    "failed unwrapping multipart session DEK: {err}"
                )));
            }
        };
        let stream_key = derive_lcb2_stream_key(&per_blob_dek, blob_id);

        let initial_hasher = if part_number == 1 {
            Sha256::new()
        } else {
            let Some(ref cp) = claimed.session.sha256_checkpoint else {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(AppError::Internal(anyhow::anyhow!(
                    "missing sha256_checkpoint on multipart part {part_number}"
                )));
            };
            match deserialize_sha256_checkpoint(cp) {
                Ok(h) => h,
                Err(err) => {
                    self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                        .await;
                    lease_guard.disarm();
                    return Err(AppError::Internal(anyhow::anyhow!(
                        "corrupt sha256_checkpoint on upload {upload_id}: {err}"
                    )));
                }
            }
        };

        // Bounded 2-record channel keeps peak per-part RAM around ~2-3 MiB with backpressure.
        let (tx_ct, rx_ct) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
        let outbound_stream = futures_util::stream::unfold(rx_ct, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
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
            let mut process_slice = |mut slice: &[u8]| -> Result<Vec<Bytes>, AppError> {
                let mut ready = Vec::new();
                while !slice.is_empty() {
                    let next_total = total_read.saturating_add(slice.len() as u64);
                    if next_total > expected_pt_len {
                        return Err(AppError::coded(
                            StatusCode::BAD_REQUEST,
                            "INVALID_PART_LENGTH",
                            format!("Part {part_number} exceeds expected {expected_pt_len} bytes."),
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
                        ready.push(Bytes::from(rec));
                        chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| {
                            AppError::Internal(anyhow::anyhow!("LCB2 chunk_idx overflow"))
                        })?;
                        total_emitted_pt += LCB2_CHUNK_BYTES;
                        pending.clear();
                    }
                }
                Ok(ready)
            };

            if !prefix.is_empty() {
                let ready = match process_slice(&prefix) {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = tx_ct
                            .send(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                e.to_string(),
                            )))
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
                while let Some(item) = body_stream.next().await {
                    let chunk = match item {
                        Ok(c) => c,
                        Err(e) => {
                            let _ = tx_ct
                                .send(Err(std::io::Error::new(
                                    std::io::ErrorKind::BrokenPipe,
                                    e.to_string(),
                                )))
                                .await;
                            return Err(ProducerError::Client(e));
                        }
                    };
                    if chunk.is_empty() {
                        continue;
                    }
                    let ready = match process_slice(&chunk) {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = tx_ct
                                .send(Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    e.to_string(),
                                )))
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
                                    let err = AppError::conflict_code(
                                        "LEASE_EXPIRED",
                                        "Part upload lease expired or was superseded during streaming; check upload status and retry.",
                                    );
                                    let _ = tx_ct
                                        .send(Err(std::io::Error::new(
                                            std::io::ErrorKind::Interrupted,
                                            err.to_string(),
                                        )))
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
                let err = AppError::coded(
                    StatusCode::BAD_REQUEST,
                    "INVALID_PART_LENGTH",
                    format!(
                        "Part {part_number} truncated: received {total_read} bytes, expected {expected_pt_len} bytes."
                    ),
                );
                let _ = tx_ct
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        err.to_string(),
                    )))
                    .await;
                return Err(ProducerError::Client(err));
            }
            if pending.is_empty() || total_emitted_pt + (pending.len() as u64) != expected_pt_len {
                let err = AppError::Internal(anyhow::anyhow!(
                    "internal LCB2 part framing invariant violation"
                ));
                let _ = tx_ct
                    .send(Err(std::io::Error::other(err.to_string())))
                    .await;
                return Err(ProducerError::Client(err));
            }

            hasher.update(&pending);
            let aad = build_record_aad(store_id, gen_id, blob_id, chunk_idx, is_final_part);
            let final_rec = match encrypt_lcb2_record(&stream_key, &aad, &pending) {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx_ct.send(Err(std::io::Error::other(e.to_string()))).await;
                    return Err(ProducerError::Client(AppError::Internal(e)));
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
                        let _ = tx_ct.send(Err(std::io::Error::other(e.to_string()))).await;
                        return Err(ProducerError::Client(AppError::Internal(e)));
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
                    Err(s3_err) => Err(map_s3_upload_part_error(s3_err)),
                    Ok(_) => Err(AppError::ServiceUnavailable(
                        "Object storage closed connection during part upload; please retry."
                            .to_string(),
                    )),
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

        Ok((completed_part, hash_outcome))
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_uploaded_part(
        &self,
        upload_id: Uuid,
        part_number: u32,
        attempt_id: Uuid,
        lease_epoch: i64,
        spec: &PartFramingSpec,
        completed_part: &CompletedPart,
        hash_outcome: PartHashOutcome,
        new_resolved_mime: Option<&str>,
        new_filename: Option<&str>,
        lease_guard: &mut LeaseGuard,
    ) -> Result<MultipartPartResponse, AppError> {
        let (checkpoint_bytes, computed_sha256) = match hash_outcome {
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
        .bind(upload_id)
        .bind(next_part_after as i32)
        .bind(new_resolved_mime)
        .bind(new_filename)
        .bind(checkpoint_bytes.as_deref())
        .bind(computed_sha256.as_deref())
        .bind(part_number as i32)
        .bind(attempt_id)
        .bind(lease_epoch)
        .fetch_optional(&mut *commit_tx)
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(committed_row) = committed_row else {
            lease_guard.disarm();
            return Err(AppError::conflict_code(
                "LEASE_EXPIRED",
                "Part upload lease expired or was superseded before commit; check upload status and retry.",
            ));
        };

        let expected_pt_i64 = i64::try_from(spec.expected_pt_len)
            .map_err(|_| AppError::Internal(anyhow::anyhow!("plaintext_bytes BIGINT overflow")))?;
        let expected_ct_i64 = i64::try_from(spec.expected_ct_len)
            .map_err(|_| AppError::Internal(anyhow::anyhow!("ciphertext_bytes BIGINT overflow")))?;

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
        .bind(upload_id)
        .bind(part_number as i32)
        .bind(&completed_part.etag)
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
    let blob_id = session.blob_id_validated()?;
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
