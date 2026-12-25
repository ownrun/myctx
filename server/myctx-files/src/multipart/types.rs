use std::sync::Arc;

use jiff::Timestamp;
use myctx_blobs::s3::{CompletedPart, S3Error};
use myctx_blobs::s3_store::S3EncryptedBlobStore;
use myctx_core::config::{FilesConfig, S3StoreConfig};
use myctx_core::error::{AppError, McpErrorCode, UploadErrorCode};
use myctx_core::types::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, LCB2_MAX_PLAINTEXT_BYTES,
    LCB2_RECORD_OVERHEAD_BYTES, lcb2_ciphertext_len,
};
use myctx_core::validated::{
    BlobId, DocumentUuid, EffectiveScopes, FileUuid, Sha256Hex, StoreId, StoreName, UploadUuid,
    UserId, Username,
};
use myctx_core::{RowEntityUuid, RowTimestamp};
use myctx_types::MultipartUploadStatus;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::security::format_bytes;

/// Maximum number of candidate rows processed per sweeper category in a single pass.
pub const SWEEPER_BATCH_LIMIT: i64 = 100;

/// Minimum `LCB2` chunks per non-final multipart part (`5 * 1_048_616 B = 5_243_080 B >= 5 MiB`).
pub const MIN_CHUNKS_PER_PART: u64 = 5;

/// S3 / Cloudflare R2 maximum number of multipart upload parts (`10_000`).
pub const MAX_S3_MULTIPART_PARTS: u64 = 10_000;

/// Plaintext byte interval between fenced lease heartbeat extensions during streaming part uploads.
pub const LEASE_HEARTBEAT_INTERVAL_BYTES: u64 = 4 * 1024 * 1024;

/// Returns `true` ONLY for definite S3 `CompleteMultipartUpload` rejections (`400..=499`,
/// excluding `404`/`NoSuchUpload` which triggers footer reconciliation and `429` which is transient).
///
/// Every other error (`Transport` body/reset after HTTP 200, `Protocol`, `Signing`, `5xx`, `429`)
/// is uncertain/transient and MUST preserve `status = 'completing'` so retries or the sweeper
/// reconcile cleanly via `NoSuchUpload` + authenticated 160B EOF footer verification.
pub fn is_definite_complete_rejection(err: &S3Error) -> bool {
    matches!(
        err,
        S3Error::HttpStatus { status, .. }
            if (400..=499).contains(status) && *status != 404 && *status != 429
    )
}

/// RAII guard ensuring an active fenced part lease is released even if the HTTP handler future
/// is cancelled or dropped mid-stream (e.g. client disconnect or timeout).
pub struct LeaseGuard {
    pool: sqlx::PgPool,
    upload_id: UploadUuid,
    attempt_id: Uuid,
    lease_epoch: i64,
    active: bool,
}

impl LeaseGuard {
    pub fn new(
        pool: sqlx::PgPool,
        upload_id: UploadUuid,
        attempt_id: Uuid,
        lease_epoch: i64,
    ) -> Self {
        Self {
            pool,
            upload_id,
            attempt_id,
            lease_epoch,
            active: true,
        }
    }

    pub fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let pool = self.pool.clone();
        let upload_id = self.upload_id;
        let attempt_id = self.attempt_id;
        let lease_epoch = self.lease_epoch;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                release_fenced_lease_on_pool(&pool, upload_id, attempt_id, lease_epoch).await;
            });
        }
    }
}

pub async fn release_fenced_lease_on_pool(
    pool: &sqlx::PgPool,
    upload_id: UploadUuid,
    attempt_id: Uuid,
    lease_epoch: i64,
) {
    if let Err(err) = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET in_flight_part = NULL,
             in_flight_attempt_id = NULL,
             in_flight_until = NULL,
             updated_at = now()
         WHERE id = $1
           AND status = 'open'
           AND in_flight_attempt_id = $2
           AND in_flight_lease_epoch = $3",
    )
    .bind(upload_id.as_uuid())
    .bind(attempt_id)
    .bind(lease_epoch)
    .execute(pool)
    .await
    {
        tracing::warn!(
            upload_id = %upload_id,
            error = %err,
            "failed releasing fenced multipart upload lease"
        );
    }
}

pub async fn extend_fenced_lease_on_pool(
    pool: &sqlx::PgPool,
    upload_id: UploadUuid,
    attempt_id: Uuid,
    lease_epoch: i64,
) -> Result<bool, sqlx::Error> {
    let res = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET in_flight_until = now() + interval '5 minutes',
             updated_at = now()
         WHERE id = $1
           AND status = 'open'
           AND in_flight_attempt_id = $2
           AND in_flight_lease_epoch = $3
           AND in_flight_until > now()",
    )
    .bind(upload_id.as_uuid())
    .bind(attempt_id)
    .bind(lease_epoch)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Authenticated caller identity for resumable multipart upload operations.
///
/// Reused by both `/u/{tok}/multipart/*` (`myctx-files`) and
/// `/api/content/documents/{id}/files/multipart/*` (`myctx-http`).
#[derive(Debug, Clone)]
pub struct MultipartCaller {
    pub user_id: UserId,
    pub username: Username,
    pub actor: String,
    pub scopes: EffectiveScopes,
    pub capability_token_hash: Option<[u8; 32]>,
}

impl MultipartCaller {
    /// Returns `true` when this request is authenticated via a `/u/{tok}` capability link.
    pub fn is_capability_link(&self) -> bool {
        self.capability_token_hash.is_some()
    }
}

/// Input parameters for initiating a resumable S3 multipart upload session (`POST .../multipart/init`).
#[derive(Debug, Clone)]
pub struct MultipartInitInput {
    pub document_id: DocumentUuid,
    pub filename: String,
    pub description: String,
    pub declared_mime_type: Option<String>,
    pub total_size_bytes: u64,
    pub expected_sha256: Option<Sha256Hex>,
    pub is_secret: bool,
    pub replace_file_id: Option<FileUuid>,
    pub reason: String,
}

/// `201 Created` response body returned by `POST .../multipart/init`.
#[derive(Debug, Clone, Serialize)]
pub struct MultipartInitResponse {
    pub upload_id: UploadUuid,
    pub file_id: FileUuid,
    pub document_id: DocumentUuid,
    pub store_name: StoreName,
    pub filename: String,
    pub total_size_bytes: u64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub chunks_per_part: u32,
    pub next_part_number: u32,
    pub expires_at: Timestamp,
}

/// `200 OK` response body returned by `PUT .../multipart/{upload_id}/parts/{part_number}`.
#[derive(Debug, Clone, Serialize)]
pub struct MultipartPartResponse {
    pub upload_id: UploadUuid,
    pub part_number: u32,
    pub next_part_number: u32,
    pub total_parts: u32,
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub uploaded_bytes: u64,
    pub total_size_bytes: u64,
    pub complete_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_mime_type: Option<String>,
}

/// `200 OK` response body returned by `GET .../multipart/{upload_id}/status`.
#[derive(Debug, Clone, Serialize)]
pub struct MultipartStatusResponse {
    pub upload_id: UploadUuid,
    pub file_id: FileUuid,
    pub document_id: DocumentUuid,
    pub store_name: StoreName,
    pub filename: String,
    pub status: MultipartUploadStatus,
    pub total_size_bytes: u64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub next_part_number: u32,
    pub uploaded_bytes: u64,
    pub in_flight_part: Option<u32>,
    pub complete_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub computed_sha256: Option<Sha256Hex>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
}

/// R2-compliant framing plan computed for a resumable `LCB2` multipart upload (RFC 0006 Section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartFraming {
    pub chunks_per_part: u32,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub final_plaintext_bytes: u64,
    pub final_chunks: u32,
    pub total_ciphertext_bytes: u64,
}

impl MultipartFraming {
    /// Expected plaintext byte count for 1-based `part_number` (`None` if out of range).
    pub fn expected_part_plaintext_bytes(&self, part_number: u32) -> Option<u64> {
        if part_number == 0 || part_number > self.total_parts {
            return None;
        }
        if part_number < self.total_parts {
            Some(self.part_size_bytes)
        } else {
            Some(self.final_plaintext_bytes)
        }
    }

    /// Expected outbound S3 ciphertext byte count for 1-based `part_number` (`None` if out of range).
    pub fn expected_part_ciphertext_bytes(&self, part_number: u32) -> Option<u64> {
        if part_number == 0 || part_number > self.total_parts {
            return None;
        }
        if part_number < self.total_parts {
            Some(u64::from(self.chunks_per_part) * LCB2_FULL_RECORD_BYTES)
        } else {
            Some(
                self.final_plaintext_bytes
                    + u64::from(self.final_chunks) * LCB2_RECORD_OVERHEAD_BYTES
                    + LCB2_FOOTER_BYTES,
            )
        }
    }
}

/// Counters reported by a single execution of [`crate::FileTransfers::run_sweeper_once`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartSweepStats {
    pub initializing_aborted: u64,
    pub open_expired: u64,
    pub completing_reconciled_committed: u64,
    pub completing_aborted: u64,
    pub completing_quarantined: u64,
    pub object_committed_published: u64,
    pub object_committed_expired_to_abort: u64,
    pub abort_requested_finalized: u64,
    pub abort_requested_deferred: u64,
    pub terminal_pruned: u64,
}

/// Compute exact SHA-256 digest of a `/u/{tok}` capability token for `mcp.blob_uploads.capability_token_hash`.
pub fn hash_capability_token(tok: &str) -> [u8; 32] {
    Sha256::digest(tok.as_bytes()).into()
}

/// Compute and validate the R2-compliant `LCB2` multipart framing plan (RFC 0006 Section 4.1).
///
/// Guarantees every non-final S3 part carries identical `K * 1_048_616` ciphertext bytes,
/// total parts fit in `1..=10_000`, `K <= max_proxied_chunks_per_part`, `K <= K_provider_max`,
/// and `lcb2_ciphertext_len(total_size_bytes) <= provider_max_object_bytes`.
pub fn compute_multipart_framing(
    total_size_bytes: u64,
    files_config: &FilesConfig,
    s3_config: &S3StoreConfig,
) -> Result<MultipartFraming, AppError> {
    if total_size_bytes == 0 {
        return Err(AppError::BadRequest("Uploaded file is empty.".to_string()));
    }
    if total_size_bytes > files_config.max_blob_bytes {
        return Err(AppError::PayloadTooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(files_config.max_blob_bytes)
        )));
    }
    if total_size_bytes > LCB2_MAX_PLAINTEXT_BYTES {
        return Err(AppError::PayloadTooLarge(
            "File exceeds LCB2 maximum plaintext size.".to_string(),
        ));
    }
    let total_ciphertext_bytes = lcb2_ciphertext_len(total_size_bytes).ok_or_else(|| {
        AppError::PayloadTooLarge("File exceeds LCB2 maximum plaintext size.".to_string())
    })?;
    if total_ciphertext_bytes > s3_config.provider_max_object_bytes {
        return Err(AppError::PayloadTooLarge(
            "Encrypted file exceeds S3 provider maximum object size.".to_string(),
        ));
    }

    let expected_chunks = ((total_size_bytes - 1) / LCB2_CHUNK_BYTES) + 1;
    let min_k_for_10k = expected_chunks.div_ceil(MAX_S3_MULTIPART_PARTS);
    let configured_k = u64::from(s3_config.effective_chunks_per_part(files_config));
    let k_provider_max = u64::from(s3_config.provider_max_chunks_per_part());
    let max_proxied_k = u64::from(files_config.max_proxied_chunks_per_part);

    let k = configured_k.max(min_k_for_10k).max(MIN_CHUNKS_PER_PART);
    if k > max_proxied_k {
        return Err(AppError::PayloadTooLarge(format!(
            "File requires {k} chunks per part, exceeding max_proxied_chunks_per_part ({max_proxied_k})."
        )));
    }
    if k > k_provider_max {
        return Err(AppError::PayloadTooLarge(format!(
            "File requires {k} chunks per part, exceeding S3 provider ceiling ({k_provider_max})."
        )));
    }

    let chunks_per_part = u32::try_from(k).map_err(|_out_of_range| {
        AppError::PayloadTooLarge("Computed chunks_per_part exceeds u32 maximum.".to_string())
    })?;
    let part_size_bytes = k.checked_mul(LCB2_CHUNK_BYTES).ok_or_else(|| {
        AppError::PayloadTooLarge("Computed part_size_bytes overflow.".to_string())
    })?;
    let total_parts_u64 = ((total_size_bytes - 1) / part_size_bytes) + 1;
    if total_parts_u64 == 0 || total_parts_u64 > MAX_S3_MULTIPART_PARTS {
        return Err(AppError::PayloadTooLarge(format!(
            "Upload requires {total_parts_u64} parts, exceeding S3 limit of {MAX_S3_MULTIPART_PARTS}."
        )));
    }
    let total_parts = u32::try_from(total_parts_u64).map_err(|_out_of_range| {
        AppError::PayloadTooLarge("Computed total_parts exceeds u32 maximum.".to_string())
    })?;
    let final_plaintext_bytes = total_size_bytes - (total_parts_u64 - 1) * part_size_bytes;
    let final_chunks_u64 = ((final_plaintext_bytes - 1) / LCB2_CHUNK_BYTES) + 1;
    let final_chunks = u32::try_from(final_chunks_u64).map_err(|_out_of_range| {
        AppError::PayloadTooLarge("Computed final_chunks exceeds u32 maximum.".to_string())
    })?;

    Ok(MultipartFraming {
        chunks_per_part,
        part_size_bytes,
        total_parts,
        final_plaintext_bytes,
        final_chunks,
        total_ciphertext_bytes,
    })
}

/// Lightweight ownership & routing projection loaded before taking row locks.
pub struct SessionAccessRow {
    pub user_id: Uuid,
    pub document_id: DocumentUuid,
    pub capability_token_hash: Option<Vec<u8>>,
    pub status: MultipartUploadStatus,
    pub is_expired: bool,
}

/// Verified S3 store runtime tuple returned by `resolve_verified_session_store`.
pub struct VerifiedSessionStore {
    pub s3_store: Arc<S3EncryptedBlobStore>,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub gen_kek: Zeroizing<[u8; 32]>,
}

/// Full `mcp.blob_uploads` row loaded for state transitions & part processing.
pub struct UploadSessionRow {
    pub id: UploadUuid,
    pub file_id: FileUuid,
    pub user_id: Uuid,
    pub actor: String,
    pub document_id: DocumentUuid,
    pub is_secret: bool,
    pub replace_file_id: Option<FileUuid>,
    pub capability_token_hash: Option<Vec<u8>>,
    pub store_name: StoreName,
    pub store_id: Uuid,
    pub blob_id: Uuid,
    pub s3_key: String,
    pub s3_upload_id: Option<String>,
    pub s3_etag: Option<String>,
    pub chunks_per_part: i32,
    pub gen_id: i64,
    pub gen_commitment: String,
    pub encrypted_dek: Option<Vec<u8>>,
    pub filename: String,
    pub description: String,
    pub declared_mime_type: Option<String>,
    pub resolved_mime_type: Option<String>,
    pub reason: String,
    pub total_size_bytes: i64,
    pub part_size_bytes: i64,
    pub total_parts: i32,
    pub next_part_number: i32,
    pub in_flight_part: Option<i32>,
    pub sha256_checkpoint: Option<Vec<u8>>,
    pub computed_sha256: Option<Sha256Hex>,
    pub expected_sha256: Option<Sha256Hex>,
    pub status: MultipartUploadStatus,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
    pub is_expired: bool,
    pub lease_active: bool,
    pub is_stale_15m: bool,
}

impl UploadSessionRow {
    pub fn external_uri(&self) -> String {
        format!("store:{}/v1/{}", self.store_name, self.blob_id)
    }

    pub fn blob_id_validated(&self) -> Result<BlobId, AppError> {
        BlobId::from_uuid(self.blob_id)
            .map_err(|e| AppError::Internal(anyhow::anyhow!("invalid blob_id in DB row: {e}")))
    }

    pub fn store_name_validated(&self) -> Result<StoreName, AppError> {
        Ok(self.store_name.clone())
    }

    pub fn total_size_u64(&self) -> Result<u64, AppError> {
        u64::try_from(self.total_size_bytes).map_err(|_out_of_range| {
            AppError::Internal(anyhow::anyhow!("negative total_size_bytes in DB row"))
        })
    }

    pub fn part_size_u64(&self) -> Result<u64, AppError> {
        u64::try_from(self.part_size_bytes).map_err(|_out_of_range| {
            AppError::Internal(anyhow::anyhow!("negative part_size_bytes in DB row"))
        })
    }

    pub fn total_parts_u32(&self) -> Result<u32, AppError> {
        u32::try_from(self.total_parts).map_err(|_out_of_range| {
            AppError::Internal(anyhow::anyhow!("invalid total_parts in DB row"))
        })
    }

    pub fn next_part_u32(&self) -> Result<u32, AppError> {
        u32::try_from(self.next_part_number).map_err(|_out_of_range| {
            AppError::Internal(anyhow::anyhow!("invalid next_part_number in DB row"))
        })
    }

    pub fn chunks_per_part_u32(&self) -> Result<u32, AppError> {
        u32::try_from(self.chunks_per_part).map_err(|_out_of_range| {
            AppError::Internal(anyhow::anyhow!("invalid chunks_per_part in DB row"))
        })
    }

    pub fn uploaded_bytes(&self) -> u64 {
        let total_size = self.total_size_bytes.max(0) as u64;
        let part_size = self.part_size_bytes.max(0) as u64;
        let total_parts = self.total_parts.max(1) as u64;
        let next_part = self.next_part_number.max(1) as u64;
        if next_part > total_parts {
            total_size
        } else {
            (next_part - 1).saturating_mul(part_size).min(total_size)
        }
    }
}

pub enum PartHashOutcome {
    Checkpoint([u8; myctx_blobs::crypto::SHA256_CHECKPOINT_BYTES]),
    Final(String),
}

#[derive(Debug, thiserror::Error)]
pub enum ProducerError {
    #[error("{0}")]
    Client(#[source] AppError),
    #[error("Upload channel closed")]
    ChannelClosed,
}

pub enum CompletePhaseAction {
    AlreadyPublished {
        file_id: FileUuid,
        replace_file_id: Option<FileUuid>,
    },
    RunS3Complete {
        session: Box<UploadSessionRow>,
        s3_store: Arc<S3EncryptedBlobStore>,
        store_id: StoreId,
        gen_id: u32,
        parts: Vec<CompletedPart>,
    },
    RunPublish {
        session: Box<UploadSessionRow>,
    },
}

pub enum FooterReconcileOutcome {
    Matched { etag: Option<String> },
    ConfirmedAbsent,
    Quarantine(String),
    Transient(String),
}

pub fn parse_upload_status(raw: &str) -> Result<MultipartUploadStatus, AppError> {
    raw.trim().parse::<MultipartUploadStatus>().map_err(|err| {
        AppError::Internal(anyhow::anyhow!(
            "unexpected multipart upload status in mcp.blob_uploads: {err}"
        ))
    })
}

pub fn parse_session_row(row: &sqlx::postgres::PgRow) -> Result<UploadSessionRow, AppError> {
    let raw_status: String = row.get("status");
    let status = parse_upload_status(&raw_status)?;
    let raw_store_name: String = row.get("store_name");
    let store_name = StoreName::try_new(&raw_store_name).map_err(|err| {
        AppError::Internal(anyhow::anyhow!(
            "invalid store_name in mcp.blob_uploads: {err}"
        ))
    })?;
    let computed_sha256 = row
        .get::<Option<String>, _>("computed_sha256")
        .map(Sha256Hex::try_new)
        .transpose()
        .map_err(|err| {
            AppError::Internal(anyhow::anyhow!(
                "invalid computed_sha256 in mcp.blob_uploads: {err}"
            ))
        })?;
    let expected_sha256 = row
        .get::<Option<String>, _>("expected_sha256")
        .map(Sha256Hex::try_new)
        .transpose()
        .map_err(|err| {
            AppError::Internal(anyhow::anyhow!(
                "invalid expected_sha256 in mcp.blob_uploads: {err}"
            ))
        })?;
    Ok(UploadSessionRow {
        id: row.entity_uuid("id")?,
        file_id: row.entity_uuid("file_id")?,
        user_id: row.get("user_id"),
        actor: row.get("actor"),
        document_id: row.entity_uuid("document_id")?,
        is_secret: row.get("is_secret"),
        replace_file_id: row.opt_entity_uuid("replace_file_id")?,
        capability_token_hash: row.get("capability_token_hash"),
        store_name,
        store_id: row.get("store_id"),
        blob_id: row.get("blob_id"),
        s3_key: row.get("s3_key"),
        s3_upload_id: row.get("s3_upload_id"),
        s3_etag: row.get("s3_etag"),
        chunks_per_part: row.get("chunks_per_part"),
        gen_id: row.get("gen_id"),
        gen_commitment: row.get("gen_commitment"),
        encrypted_dek: row.get("encrypted_dek"),
        filename: row.get("filename"),
        description: row.get("description"),
        declared_mime_type: row.get("declared_mime_type"),
        resolved_mime_type: row.get("resolved_mime_type"),
        reason: row.get("reason"),
        total_size_bytes: row.get("total_size_bytes"),
        part_size_bytes: row.get("part_size_bytes"),
        total_parts: row.get("total_parts"),
        next_part_number: row.get("next_part_number"),
        in_flight_part: row.get("in_flight_part"),
        sha256_checkpoint: row.get("sha256_checkpoint"),
        computed_sha256,
        expected_sha256,
        status,
        created_at: row.timestamp("created_at"),
        updated_at: row.timestamp("updated_at"),
        expires_at: row.timestamp("expires_at"),
        is_expired: row.get("is_expired"),
        lease_active: row.get("lease_active"),
        is_stale_15m: row.get("is_stale_15m"),
    })
}

pub async fn acquire_upload_advisory_lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    file_id: FileUuid,
) -> Result<(), AppError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(
           hashtextextended('myctx:blob_upload:' || $1::text, 0)
         )",
    )
    .bind(file_id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(())
}

pub async fn load_completed_parts<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    upload_id: UploadUuid,
) -> Result<Vec<CompletedPart>, AppError> {
    let rows = sqlx::query(
        "SELECT part_number, etag
         FROM mcp.blob_upload_parts
         WHERE upload_id = $1
         ORDER BY part_number ASC",
    )
    .bind(upload_id.as_uuid())
    .fetch_all(executor)
    .await
    .map_err(AppError::from_sqlx)?;
    parse_completed_parts(&rows)
}

pub fn parse_completed_parts(
    rows: &[sqlx::postgres::PgRow],
) -> Result<Vec<CompletedPart>, AppError> {
    rows.iter()
        .map(|row| {
            let part_num_i32: i32 = row.get("part_number");
            let part_number = u32::try_from(part_num_i32).map_err(|_out_of_range| {
                AppError::Internal(anyhow::anyhow!(
                    "invalid part_number {part_num_i32} in mcp.blob_upload_parts"
                ))
            })?;
            Ok(CompletedPart {
                part_number,
                etag: row.get("etag"),
            })
        })
        .collect()
}

pub fn map_s3_upload_part_error(err: S3Error) -> AppError {
    if err.is_no_such_upload() {
        AppError::upload(
            UploadErrorCode::UploadAborted,
            "Underlying S3 multipart upload no longer exists.",
        )
    } else {
        AppError::ServiceUnavailable(
            "Object storage error while uploading part; please retry this part.".to_string(),
        )
    }
}

/// Classify whether a `commit_staged_upload_with_file_id` error is a definite business rejection
/// (safe to transition `object_committed -> abort_requested` under advisory lock after verifying
/// `mcp.check_file_published == false`) vs an uncertain/transient DB error (MUST preserve
/// `object_committed` and NEVER delete the S3 object!).
pub fn is_definite_business_rejection(err: &AppError) -> bool {
    match err {
        AppError::Validation(_)
        | AppError::BadRequest(_)
        | AppError::Unauthorized(_)
        | AppError::Forbidden(_)
        | AppError::NotFound(_)
        | AppError::Gone(_)
        | AppError::Conflict(_)
        | AppError::PayloadTooLarge(_)
        | AppError::UnsupportedMediaType(_)
        | AppError::UnprocessableEntity(_)
        | AppError::Upload { .. } => true,
        AppError::Tool { code, .. } => !matches!(
            code,
            McpErrorCode::QueryTimeout | McpErrorCode::LockTimeout | McpErrorCode::InternalError
        ),
        AppError::TooManyRequests(_)
        | AppError::BadGateway(_)
        | AppError::ServiceUnavailable(_)
        | AppError::Database(_)
        | AppError::Io(_)
        | AppError::Internal(_) => false,
    }
}
