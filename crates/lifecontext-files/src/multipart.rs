use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use axum::body::{Body, HttpBody as _};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::{Stream, StreamExt as _};
use lifecontext_core::config::{Config, FilesConfig, RecipientPolicy, S3StoreConfig};
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::{
    BlobRef, FileStorageKind, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES,
    LCB2_MAX_PLAINTEXT_BYTES, LCB2_RECORD_OVERHEAD_BYTES, is_valid_sha256_hex, lcb2_ciphertext_len,
};
use lifecontext_core::validated::{
    BlobId, GenerationCommitment, StoreId, StoreName, UserId, Username,
};
use rand::Rng as _;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sqlx::Row as _;
use subtle::ConstantTimeEq as _;
use tokio::sync::{OwnedMutexGuard, Semaphore};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::blob_store::encode_hex_lower;
use crate::crypto::{
    build_record_aad, compute_gen_kek_commitment, derive_lcb2_stream_key,
    deserialize_sha256_checkpoint, encrypt_lcb2_record, open_lcb2_footer, seal_lcb2_footer,
    serialize_sha256_checkpoint, unwrap_session_dek, verify_gen_kek_commitment, wrap_session_dek,
};
use crate::registry::StoreRegistry;
use crate::s3::{CompletedPart, S3Error};
use crate::s3_store::S3BlobStore;
use crate::security::{
    enforce_mime_extension, extract_and_validate_filename, format_bytes, is_inline_preview_allowed,
    normalize_and_validate_mime_type, resolve_upload_mime, sniff_mime,
};
use crate::upload::{
    CommitUploadParams, MAX_DESCRIPTION_CHARS, ReplaceMissingBehavior, StagedUpload,
    UploadedFileResult, commit_staged_upload_with_file_id, verify_upload_preflight,
};

/// Maximum wait time when acquiring a slot from the shared transfer concurrency semaphore.
const TRANSFER_SEMAPHORE_WAIT: Duration = Duration::from_secs(5);

/// Maximum number of candidate rows processed per sweeper category in a single pass.
const SWEEPER_BATCH_LIMIT: i64 = 100;

/// Minimum `LCB2` chunks per non-final multipart part (`5 * 1_048_616 B = 5_243_080 B >= 5 MiB`).
const MIN_CHUNKS_PER_PART: u64 = 5;

/// S3 / Cloudflare R2 maximum number of multipart upload parts (`10_000`).
const MAX_S3_MULTIPART_PARTS: u64 = 10_000;

/// Plaintext byte interval between fenced lease heartbeat extensions during streaming part uploads.
const LEASE_HEARTBEAT_INTERVAL_BYTES: u64 = 4 * 1024 * 1024;

/// Additional framing slack above `max_proxied_plaintext_part_bytes` for the hard raw-body cap.
const PART_BODY_LIMIT_SLACK_BYTES: u64 = 64 * 1024;

/// Returns `true` ONLY for definite S3 `CompleteMultipartUpload` rejections (`400..=499`,
/// excluding `404`/`NoSuchUpload` which triggers footer reconciliation and `429` which is transient).
///
/// Every other error (`Transport` body/reset after HTTP 200, `Protocol`, `Signing`, `5xx`, `429`)
/// is uncertain/transient and MUST preserve `status = 'completing'` so retries or the sweeper
/// reconcile cleanly via `NoSuchUpload` + authenticated 160B EOF footer verification.
fn is_definite_complete_rejection(err: &S3Error) -> bool {
    matches!(
        err,
        S3Error::HttpStatus { status, .. }
            if (400..=499).contains(status) && *status != 404 && *status != 429
    )
}

/// RAII guard ensuring an active fenced part lease is released even if the HTTP handler future
/// is cancelled or dropped mid-stream (e.g. client disconnect or timeout).
struct LeaseGuard {
    pool: sqlx::PgPool,
    upload_id: Uuid,
    attempt_id: Uuid,
    lease_epoch: i64,
    active: bool,
}

impl LeaseGuard {
    fn new(pool: sqlx::PgPool, upload_id: Uuid, attempt_id: Uuid, lease_epoch: i64) -> Self {
        Self {
            pool,
            upload_id,
            attempt_id,
            lease_epoch,
            active: true,
        }
    }

    fn disarm(&mut self) {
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

async fn release_fenced_lease_on_pool(
    pool: &sqlx::PgPool,
    upload_id: Uuid,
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
    .bind(upload_id)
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

async fn extend_fenced_lease_on_pool(
    pool: &sqlx::PgPool,
    upload_id: Uuid,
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
    .bind(upload_id)
    .bind(attempt_id)
    .bind(lease_epoch)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Authenticated caller identity for resumable multipart upload operations.
///
/// Reused by both `/u/{tok}/multipart/*` (`lifecontext-files`) and
/// `/api/content/items/{id}/files/multipart/*` (`lifecontext-console`).
#[derive(Debug, Clone)]
pub struct MultipartCaller {
    pub user_id: UserId,
    pub username: Username,
    pub actor: String,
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
    pub item_id: Uuid,
    pub filename: String,
    pub description: String,
    pub declared_mime_type: Option<String>,
    pub total_size_bytes: u64,
    pub expected_sha256: Option<String>,
    pub replace_file_id: Option<Uuid>,
    pub reason: String,
}

/// `201 Created` response body returned by `POST .../multipart/init`.
#[derive(Debug, Clone, Serialize)]
pub struct MultipartInitResponse {
    pub upload_id: Uuid,
    pub file_id: Uuid,
    pub item_id: Uuid,
    pub store_name: String,
    pub filename: String,
    pub total_size_bytes: u64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub chunks_per_part: u32,
    pub next_part_number: u32,
    pub expires_at: DateTime<Utc>,
}

/// `200 OK` response body returned by `PUT .../multipart/{upload_id}/parts/{part_number}`.
#[derive(Debug, Clone, Serialize)]
pub struct MultipartPartResponse {
    pub upload_id: Uuid,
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
    pub upload_id: Uuid,
    pub file_id: Uuid,
    pub item_id: Uuid,
    pub store_name: String,
    pub filename: String,
    pub status: String,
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
    pub computed_sha256: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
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

/// Counters reported by a single execution of [`MultipartUploadService::run_sweeper_once`].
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

/// Convert an `AppError` into an HTTP `Response` for multipart endpoints, appending
/// `Retry-After: 5` on `503 Service Unavailable` responses so clients back off cleanly.
pub fn multipart_error_response(err: AppError) -> Response {
    let mut resp = err.into_response();
    if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    }
    resp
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

    let chunks_per_part = u32::try_from(k).map_err(|_| {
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
    let total_parts = u32::try_from(total_parts_u64).map_err(|_| {
        AppError::PayloadTooLarge("Computed total_parts exceeds u32 maximum.".to_string())
    })?;
    let final_plaintext_bytes = total_size_bytes - (total_parts_u64 - 1) * part_size_bytes;
    let final_chunks_u64 = ((final_plaintext_bytes - 1) / LCB2_CHUNK_BYTES) + 1;
    let final_chunks = u32::try_from(final_chunks_u64).map_err(|_| {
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

/// Durable resumable S3 multipart upload engine & background sweeper (RFC 0006 Phase 2).
///
/// Designed to be shared across `/u/{tok}/multipart/*` (`lifecontext-files`),
/// `/api/content/items/{id}/files/multipart/*` (`lifecontext-console`), and the background
/// sweeper task (`crates/lifecontext/src/server.rs`).
pub struct MultipartUploadService {
    config: Arc<Config>,
    pools: DbPools,
    registry: Option<Arc<StoreRegistry>>,
    transfer_semaphore: Arc<Semaphore>,
    in_process_locks: Mutex<HashMap<Uuid, Weak<tokio::sync::Mutex<()>>>>,
}

impl std::fmt::Debug for MultipartUploadService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MultipartUploadService")
            .field("default_store", &self.config.files.default_store)
            .field("has_registry", &self.registry.is_some())
            .finish()
    }
}

/// Lightweight ownership & routing projection loaded before taking row locks.
struct SessionAccessRow {
    user_id: Uuid,
    item_id: Uuid,
    capability_token_hash: Option<Vec<u8>>,
    status: String,
    is_expired: bool,
}

/// Verified S3 store runtime tuple returned by `resolve_verified_session_store`.
struct VerifiedSessionStore {
    s3_store: Arc<S3BlobStore>,
    store_id: StoreId,
    gen_id: u32,
    gen_kek: Zeroizing<[u8; 32]>,
}

/// Full `mcp.blob_uploads` row loaded for state transitions & part processing.
struct UploadSessionRow {
    id: Uuid,
    file_id: Uuid,
    user_id: Uuid,
    actor: String,
    item_id: Uuid,
    replace_file_id: Option<Uuid>,
    capability_token_hash: Option<Vec<u8>>,
    store_name: String,
    store_id: Uuid,
    blob_id: Uuid,
    s3_key: String,
    s3_upload_id: Option<String>,
    s3_etag: Option<String>,
    chunks_per_part: i32,
    gen_id: i64,
    gen_commitment: String,
    encrypted_dek: Option<Vec<u8>>,
    filename: String,
    description: String,
    declared_mime_type: Option<String>,
    resolved_mime_type: Option<String>,
    reason: String,
    total_size_bytes: i64,
    part_size_bytes: i64,
    total_parts: i32,
    next_part_number: i32,
    in_flight_part: Option<i32>,
    sha256_checkpoint: Option<Vec<u8>>,
    computed_sha256: Option<String>,
    expected_sha256: Option<String>,
    status: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    is_expired: bool,
    lease_active: bool,
    is_stale_15m: bool,
}

impl UploadSessionRow {
    fn external_uri(&self) -> String {
        format!("store:{}/v1/{}", self.store_name, self.blob_id)
    }

    fn blob_id_validated(&self) -> Result<BlobId, AppError> {
        BlobId::from_uuid(self.blob_id)
            .map_err(|e| AppError::Internal(anyhow::anyhow!("invalid blob_id in DB row: {e}")))
    }

    fn store_name_validated(&self) -> Result<StoreName, AppError> {
        StoreName::try_new(&self.store_name)
            .map_err(|e| AppError::Internal(anyhow::anyhow!("invalid store_name in DB row: {e}")))
    }

    fn total_size_u64(&self) -> Result<u64, AppError> {
        u64::try_from(self.total_size_bytes)
            .map_err(|_| AppError::Internal(anyhow::anyhow!("negative total_size_bytes in DB row")))
    }

    fn part_size_u64(&self) -> Result<u64, AppError> {
        u64::try_from(self.part_size_bytes)
            .map_err(|_| AppError::Internal(anyhow::anyhow!("negative part_size_bytes in DB row")))
    }

    fn total_parts_u32(&self) -> Result<u32, AppError> {
        u32::try_from(self.total_parts)
            .map_err(|_| AppError::Internal(anyhow::anyhow!("invalid total_parts in DB row")))
    }

    fn next_part_u32(&self) -> Result<u32, AppError> {
        u32::try_from(self.next_part_number)
            .map_err(|_| AppError::Internal(anyhow::anyhow!("invalid next_part_number in DB row")))
    }

    fn chunks_per_part_u32(&self) -> Result<u32, AppError> {
        u32::try_from(self.chunks_per_part)
            .map_err(|_| AppError::Internal(anyhow::anyhow!("invalid chunks_per_part in DB row")))
    }

    fn uploaded_bytes(&self) -> u64 {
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

enum PartHashOutcome {
    Checkpoint([u8; crate::crypto::SHA256_CHECKPOINT_BYTES]),
    Final(String),
}

enum ProducerError {
    Client(AppError),
    ChannelClosed,
}

enum CompletePhaseAction {
    AlreadyPublished {
        file_id: Uuid,
        replace_file_id: Option<Uuid>,
    },
    RunS3Complete {
        session: Box<UploadSessionRow>,
        s3_store: Arc<S3BlobStore>,
        store_id: StoreId,
        gen_id: u32,
        parts: Vec<CompletedPart>,
    },
    RunPublish {
        session: Box<UploadSessionRow>,
    },
}

enum FooterReconcileOutcome {
    Matched { etag: Option<String> },
    ConfirmedAbsent,
    Quarantine(String),
    Transient(String),
}

macro_rules! session_select_sql {
    ($suffix:literal) => {
        concat!(
            "SELECT
               id,
               file_id,
               user_id,
               actor,
               item_id,
               replace_file_id,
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

fn parse_session_row(row: &sqlx::postgres::PgRow) -> UploadSessionRow {
    UploadSessionRow {
        id: row.get("id"),
        file_id: row.get("file_id"),
        user_id: row.get("user_id"),
        actor: row.get("actor"),
        item_id: row.get("item_id"),
        replace_file_id: row.get("replace_file_id"),
        capability_token_hash: row.get("capability_token_hash"),
        store_name: row.get("store_name"),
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
        computed_sha256: row.get("computed_sha256"),
        expected_sha256: row.get("expected_sha256"),
        status: row.get("status"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        expires_at: row.get("expires_at"),
        is_expired: row.get("is_expired"),
        lease_active: row.get("lease_active"),
        is_stale_15m: row.get("is_stale_15m"),
    }
}

impl MultipartUploadService {
    /// Construct a new durable multipart upload service.
    ///
    /// Pass `registry = Some(Arc<StoreRegistry>)` in production / S3 setups so S3 multipart
    /// uploads are enabled; when `registry` is `None` or `default_store` is local, `init_upload`
    /// cleanly rejects requests with `400 MULTIPART_UNSUPPORTED_STORE`.
    pub fn new(
        config: Arc<Config>,
        pools: DbPools,
        registry: Option<Arc<StoreRegistry>>,
        transfer_semaphore: Arc<Semaphore>,
    ) -> Self {
        Self {
            config,
            pools,
            registry,
            transfer_semaphore,
            in_process_locks: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` when the active `default_store` is a writable S3 store capable of
    /// resumable multipart uploads.
    pub fn is_s3_default_store(&self) -> bool {
        self.default_s3_store().is_some()
    }

    /// Effective single-shot upload cutoff in bytes for the current `default_store`.
    pub fn default_upload_cutoff_bytes(&self) -> u64 {
        match self.default_s3_store() {
            Some(s3) => s3
                .store_config()
                .effective_upload_cutoff_bytes(&self.config.files),
            None => self.config.files.upload_cutoff_bytes,
        }
    }

    /// Shared transfer concurrency semaphore.
    pub fn transfer_semaphore(&self) -> &Arc<Semaphore> {
        &self.transfer_semaphore
    }

    fn default_s3_store(&self) -> Option<Arc<S3BlobStore>> {
        let registry = self.registry.as_ref()?;
        let s3 = registry.s3_store(registry.default_store_name())?;
        if s3.store_config().encryption.recipient_policy == RecipientPolicy::LegacyReadOnly {
            return None;
        }
        Some(s3)
    }

    fn resolve_verified_session_store(
        &self,
        session: &UploadSessionRow,
        require_writable_policy: bool,
    ) -> Result<VerifiedSessionStore, AppError> {
        let Some(ref registry) = self.registry else {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "S3 store registry is not available for this upload session.",
            ));
        };
        let store_name = StoreName::try_new(&session.store_name).map_err(|_| {
            AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload store name is invalid or no longer configured.",
            )
        })?;
        let Some(s3_store) = registry.s3_store(&store_name) else {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload store is no longer configured on this server.",
            ));
        };
        if require_writable_policy
            && s3_store.store_config().encryption.recipient_policy
                == RecipientPolicy::LegacyReadOnly
        {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload store is read-only and cannot accept multipart writes.",
            ));
        }

        let runtime = s3_store.key_runtime();
        let store_id = runtime.store_id();
        if store_id.as_uuid() != session.store_id {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload store_id no longer matches live store configuration.",
            ));
        }
        let gen_id = u32::try_from(session.gen_id).map_err(|_| {
            AppError::conflict_code("GENERATION_REVOKED", "Upload generation id is invalid.")
        })?;
        let Some(gen_kek) = runtime.gen_kek(gen_id) else {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload encryption generation has been revoked.",
            ));
        };
        let expected_commitment =
            GenerationCommitment::try_new(&session.gen_commitment).map_err(|_| {
                AppError::conflict_code(
                    "GENERATION_REVOKED",
                    "Upload generation commitment is invalid.",
                )
            })?;
        if !verify_gen_kek_commitment(store_id, gen_id, gen_kek, &expected_commitment) {
            return Err(AppError::conflict_code(
                "GENERATION_REVOKED",
                "Upload encryption generation commitment no longer matches live runtime.",
            ));
        }

        let gen_kek_copy = Zeroizing::new(*gen_kek);
        Ok(VerifiedSessionStore {
            s3_store,
            store_id,
            gen_id,
            gen_kek: gen_kek_copy,
        })
    }

    fn try_acquire_in_process_lock(&self, upload_id: Uuid) -> Option<OwnedMutexGuard<()>> {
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

    /// Authenticate a `/u/{tok}/multipart/{upload_id}/*` request after `init`:
    /// hashes `tok` with SHA-256, compares constant-time against `capability_token_hash`,
    /// enforces `expires_at > now()`, and verifies the user is still enabled in `mcp.users_ro`.
    pub async fn authenticate_capability_session(
        &self,
        tok: &str,
        upload_id: Uuid,
    ) -> Result<MultipartCaller, AppError> {
        let provided_hash = hash_capability_token(tok);
        let row = sqlx::query(
            "SELECT
               user_id,
               actor,
               capability_token_hash,
               (expires_at <= now()) AS is_expired
             FROM mcp.blob_uploads
             WHERE id = $1",
        )
        .bind(upload_id)
        .fetch_optional(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(row) = row else {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        };
        let stored_hash: Option<Vec<u8>> = row.get("capability_token_hash");
        let Some(stored_hash) = stored_hash else {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        };
        if stored_hash.len() != 32 || !bool::from(stored_hash.as_slice().ct_eq(&provided_hash)) {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        }
        let is_expired: bool = row.get("is_expired");
        if is_expired {
            return Err(AppError::Gone("Upload session has expired.".to_string()));
        }

        let raw_user_id: Uuid = row.get("user_id");
        let user_id = UserId::from_non_nil(raw_user_id).map_err(|e| {
            AppError::Internal(anyhow::anyhow!("invalid user_id in mcp.blob_uploads: {e}"))
        })?;
        let Some(db_user) = self.pools.lookup_user_by_id(user_id).await? else {
            return Err(AppError::Forbidden("User account is disabled.".to_string()));
        };

        Ok(MultipartCaller {
            user_id: db_user.user_id,
            username: db_user.username,
            actor: row.get("actor"),
            capability_token_hash: Some(provided_hash),
        })
    }

    /// Verify that `upload_id` exists, belongs to `caller`, and targets `expected_item_id`
    /// (for Console `/api/content/items/{id}/files/multipart/{upload_id}/*` route scoping).
    pub async fn assert_upload_belongs_to_item(
        &self,
        caller: &MultipartCaller,
        upload_id: Uuid,
        expected_item_id: Uuid,
    ) -> Result<(), AppError> {
        let access = self.load_session_access(caller, upload_id).await?;
        if access.item_id != expected_item_id {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        }
        Ok(())
    }

    async fn load_session_access(
        &self,
        caller: &MultipartCaller,
        upload_id: Uuid,
    ) -> Result<SessionAccessRow, AppError> {
        let row = sqlx::query(
            "SELECT
               user_id,
               item_id,
               capability_token_hash,
               status,
               (expires_at <= now()) AS is_expired
             FROM mcp.blob_uploads
             WHERE id = $1",
        )
        .bind(upload_id)
        .fetch_optional(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(row) = row else {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        };
        let access = SessionAccessRow {
            user_id: row.get("user_id"),
            item_id: row.get("item_id"),
            capability_token_hash: row.get("capability_token_hash"),
            status: row.get("status"),
            is_expired: row.get("is_expired"),
        };

        if access.user_id != caller.user_id.as_uuid() {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        }
        if let Some(ref caller_hash) = caller.capability_token_hash {
            let matches_cap = access
                .capability_token_hash
                .as_deref()
                .is_some_and(|h| h.len() == 32 && bool::from(h.ct_eq(caller_hash)));
            if !matches_cap {
                return Err(AppError::NotFound("Upload session not found.".to_string()));
            }
            if access.is_expired {
                return Err(AppError::Gone("Upload session has expired.".to_string()));
            }
        }
        Ok(access)
    }

    async fn verify_live_write_authz(
        &self,
        caller: &MultipartCaller,
        item_id: Uuid,
        replace_file_id: Option<Uuid>,
    ) -> Result<(), AppError> {
        let tx_ctx = TxContext::read_only(
            caller.user_id,
            caller.actor.clone(),
            self.pools.default_statement_timeout_ms(),
        );
        self.pools
            .with_user_tx(&tx_ctx, move |tx| {
                Box::pin(async move {
                    let _ = verify_upload_preflight(
                        tx,
                        item_id,
                        replace_file_id,
                        ReplaceMissingBehavior::Conflict,
                    )
                    .await?;
                    Ok(())
                })
            })
            .await
    }

    async fn verify_live_read_authz(
        &self,
        caller: &MultipartCaller,
        item_id: Uuid,
    ) -> Result<(), AppError> {
        let tx_ctx = TxContext::read_only(
            caller.user_id,
            caller.actor.clone(),
            self.pools.default_statement_timeout_ms(),
        );
        self.pools
            .with_user_tx(&tx_ctx, move |tx| {
                Box::pin(async move {
                    let row = sqlx::query("SELECT 1 FROM context.items WHERE id = $1")
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                    if row.is_none() {
                        return Err(AppError::NotFound(
                            "Target item not accessible.".to_string(),
                        ));
                    }
                    Ok(())
                })
            })
            .await
    }

    /// 1. `POST .../multipart/init`: validate framing, preflight RLS, enforce open-upload quota,
    ///    persist `initializing` row with 72B wrapped DEK, initiate S3 MPU, and open the session.
    pub async fn init_upload(
        &self,
        caller: &MultipartCaller,
        input: MultipartInitInput,
    ) -> Result<MultipartInitResponse, AppError> {
        let Some(s3_store) = self.default_s3_store() else {
            return Err(AppError::coded(
                StatusCode::BAD_REQUEST,
                "MULTIPART_UNSUPPORTED_STORE",
                "Resumable multipart upload requires an encrypted S3 default_store.",
            ));
        };

        let filename = extract_and_validate_filename(&input.filename)?;
        let description: String = input
            .description
            .trim()
            .chars()
            .take(MAX_DESCRIPTION_CHARS)
            .collect();
        let declared_mime_type = match input.declared_mime_type.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let norm = normalize_and_validate_mime_type(raw).ok_or_else(|| {
                    AppError::BadRequest(
                        "Invalid mime_type format (expected lowercase type/subtype such as application/pdf)."
                            .to_string(),
                    )
                })?;
                Some(norm)
            }
            _ => None,
        };
        let expected_sha256 = match input.expected_sha256.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let norm = raw.trim().to_ascii_lowercase();
                if !is_valid_sha256_hex(&norm) {
                    return Err(AppError::BadRequest(
                        "Invalid expected_sha256 (expected 64 lowercase hexadecimal characters)."
                            .to_string(),
                    ));
                }
                Some(norm)
            }
            _ => None,
        };
        let actor = if caller.actor.trim().is_empty() {
            "lifecontext-upload".to_string()
        } else {
            caller.actor.trim().to_string()
        };
        let reason = input.reason.trim().to_string();

        let framing = compute_multipart_framing(
            input.total_size_bytes,
            &self.config.files,
            s3_store.store_config(),
        )?;

        // Live preflight RLS, write permission, vault USAGE, and optional replace_file_id check.
        self.verify_live_write_authz(caller, input.item_id, input.replace_file_id)
            .await?;

        let runtime = s3_store.key_runtime();
        let store_id = runtime.store_id();
        let (gen_id, gen_kek) = runtime.active_gen_kek().map_err(AppError::Internal)?;
        let gen_commitment = compute_gen_kek_commitment(store_id, gen_id, gen_kek);

        let upload_id = Uuid::now_v7();
        let file_id = Uuid::now_v7();
        let blob_id = BlobId::now_v7();
        let s3_key = s3_store.store_config().blob_object_key(blob_id);

        let mut per_blob_dek = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *per_blob_dek);
        let wrapped_dek = wrap_session_dek(
            gen_kek,
            store_id,
            gen_id,
            blob_id,
            input.total_size_bytes,
            &per_blob_dek,
        )
        .map_err(AppError::Internal)?;
        drop(per_blob_dek);

        let ttl_secs =
            i64::try_from(self.config.files.multipart_session_ttl_secs).unwrap_or(86_400);
        let expires_at = Utc::now() + chrono::Duration::seconds(ttl_secs);
        let total_size_i64 = i64::try_from(input.total_size_bytes).map_err(|_| {
            AppError::PayloadTooLarge("File size exceeds BIGINT maximum.".to_string())
        })?;
        let part_size_i64 = i64::try_from(framing.part_size_bytes).map_err(|_| {
            AppError::PayloadTooLarge("Part size exceeds BIGINT maximum.".to_string())
        })?;
        let chunks_per_part_i32 = i32::try_from(framing.chunks_per_part).map_err(|_| {
            AppError::PayloadTooLarge("chunks_per_part exceeds INTEGER maximum.".to_string())
        })?;
        let total_parts_i32 = i32::try_from(framing.total_parts).map_err(|_| {
            AppError::PayloadTooLarge("total_parts exceeds INTEGER maximum.".to_string())
        })?;
        let max_open = self.config.files.max_open_uploads_per_user as i64;

        // Serialize per-user quota check + `initializing` row insert BEFORE calling S3.
        let mut init_tx = self
            .pools
            .main_pool()
            .begin()
            .await
            .map_err(AppError::from_sqlx)?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(
               hashtextextended('lifecontext:blob_uploads_quota:' || $1::text, 0)
             )",
        )
        .bind(caller.user_id.as_uuid().to_string())
        .execute(&mut *init_tx)
        .await
        .map_err(AppError::from_sqlx)?;

        // Reclaim any stale `initializing` row (> 60s) holding this capability token hash so a
        // dropped/crashed `init` never deadlocks `/u/{tok}` with 23505 until the hourly sweeper.
        let cap_hash_slice = caller.capability_token_hash.as_ref().map(|h| h.as_slice());
        if let Some(cap_hash) = cap_hash_slice {
            sqlx::query(
                "UPDATE mcp.blob_uploads
                 SET status = 'aborted',
                     encrypted_dek = NULL,
                     updated_at = now()
                 WHERE capability_token_hash = $1
                   AND status = 'initializing'
                   AND updated_at < now() - interval '60 seconds'",
            )
            .bind(cap_hash)
            .execute(&mut *init_tx)
            .await
            .map_err(AppError::from_sqlx)?;
        }

        let active_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM mcp.blob_uploads
             WHERE user_id = $1
               AND status IN ('initializing', 'open', 'completing', 'object_committed')
               AND (status <> 'open' OR expires_at > now())",
        )
        .bind(caller.user_id.as_uuid())
        .fetch_one(&mut *init_tx)
        .await
        .map_err(AppError::from_sqlx)?;

        if active_count >= max_open {
            return Err(AppError::coded(
                StatusCode::TOO_MANY_REQUESTS,
                "TOO_MANY_OPEN_UPLOADS",
                format!(
                    "Maximum open multipart uploads ({max_open}) reached; complete or cancel an existing upload first."
                ),
            ));
        }

        sqlx::query(
            "INSERT INTO mcp.blob_uploads (
               id, file_id, user_id, actor, item_id, replace_file_id, capability_token_hash,
               store_name, store_id, blob_id, s3_key, s3_upload_id,
               upload_mode, encryption_mode, format_version, chunk_size_bytes, chunks_per_part,
               gen_id, gen_commitment, encrypted_dek,
               filename, description, declared_mime_type, reason,
               total_size_bytes, part_size_bytes, total_parts,
               next_part_number, expected_sha256, status, expires_at
             ) VALUES (
               $1, $2, $3, $4, $5, $6, $7,
               $8, $9, $10, $11, NULL,
               'proxied', 'encrypted', 2, $12, $13,
               $14, $15, $16,
               $17, $18, $19, $20,
               $21, $22, $23,
               1, $24, 'initializing', $25
             )",
        )
        .bind(upload_id)
        .bind(file_id)
        .bind(caller.user_id.as_uuid())
        .bind(&actor)
        .bind(input.item_id)
        .bind(input.replace_file_id)
        .bind(cap_hash_slice)
        .bind(s3_store.store_name().as_str())
        .bind(store_id.as_uuid())
        .bind(blob_id.as_uuid())
        .bind(&s3_key)
        .bind(LCB2_CHUNK_BYTES as i32)
        .bind(chunks_per_part_i32)
        .bind(i64::from(gen_id))
        .bind(gen_commitment.as_hex())
        .bind(&wrapped_dek[..])
        .bind(&filename)
        .bind(&description)
        .bind(declared_mime_type.as_deref())
        .bind(&reason)
        .bind(total_size_i64)
        .bind(part_size_i64)
        .bind(total_parts_i32)
        .bind(expected_sha256.as_deref())
        .bind(expires_at)
        .execute(&mut *init_tx)
        .await
        .map_err(AppError::from_sqlx)?;

        init_tx.commit().await.map_err(AppError::from_sqlx)?;

        // Call S3 CreateMultipartUpload outside any DB transaction.
        let s3_upload_id = match s3_store
            .s3_client()
            .create_multipart_upload(&s3_key, Some("application/octet-stream"))
            .await
        {
            Ok(uid) => uid,
            Err(s3_err) => {
                tracing::error!(
                    upload_id = %upload_id,
                    store = %s3_store.store_name(),
                    error = %s3_err,
                    "S3 CreateMultipartUpload failed during multipart init"
                );
                if let Err(db_err) = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'aborted',
                         encrypted_dek = NULL,
                         updated_at = now()
                     WHERE id = $1 AND status = 'initializing'",
                )
                .bind(upload_id)
                .execute(self.pools.main_pool())
                .await
                {
                    tracing::warn!(
                        upload_id = %upload_id,
                        error = %db_err,
                        "failed marking initializing upload aborted after S3 CreateMultipartUpload failure"
                    );
                }
                return Err(AppError::ServiceUnavailable(
                    "Object storage failed to initiate multipart upload; please retry.".to_string(),
                ));
            }
        };

        let opened: Option<Uuid> = match sqlx::query_scalar(
            "UPDATE mcp.blob_uploads
             SET s3_upload_id = $2,
                 status = 'open',
                 updated_at = now()
             WHERE id = $1 AND status = 'initializing'
             RETURNING id",
        )
        .bind(upload_id)
        .bind(&s3_upload_id)
        .fetch_optional(self.pools.main_pool())
        .await
        {
            Ok(v) => v,
            Err(db_err) => {
                let _ = s3_store
                    .s3_client()
                    .abort_multipart_upload(&s3_key, &s3_upload_id)
                    .await;
                if let Err(db_err) = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'aborted',
                         encrypted_dek = NULL,
                         updated_at = now()
                     WHERE id = $1 AND status = 'initializing'",
                )
                .bind(upload_id)
                .execute(self.pools.main_pool())
                .await
                {
                    tracing::warn!(
                        upload_id = %upload_id,
                        error = %db_err,
                        "failed marking initializing upload aborted after S3 CreateMultipartUpload failure"
                    );
                }
                return Err(AppError::from_sqlx(db_err));
            }
        };

        if opened.is_none() {
            let _ = s3_store
                .s3_client()
                .abort_multipart_upload(&s3_key, &s3_upload_id)
                .await;
            return Err(AppError::conflict_code(
                "UPLOAD_ABORTED",
                "Upload session was aborted during initialization.",
            ));
        }

        tracing::info!(
            upload_id = %upload_id,
            file_id = %file_id,
            item_id = %input.item_id,
            store = %s3_store.store_name(),
            total_size_bytes = input.total_size_bytes,
            part_size_bytes = framing.part_size_bytes,
            total_parts = framing.total_parts,
            "initialized durable S3 multipart upload"
        );

        Ok(MultipartInitResponse {
            upload_id,
            file_id,
            item_id: input.item_id,
            store_name: s3_store.store_name().as_str().to_string(),
            filename,
            total_size_bytes: input.total_size_bytes,
            part_size_bytes: framing.part_size_bytes,
            total_parts: framing.total_parts,
            chunks_per_part: framing.chunks_per_part,
            next_part_number: 1,
            expires_at,
        })
    }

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
        let max_part = self.config.files.max_proxied_plaintext_part_bytes();
        let hard_limit = max_part.saturating_add(PART_BODY_LIMIT_SLACK_BYTES);
        if body.size_hint().lower() > hard_limit {
            return Err(AppError::PayloadTooLarge(format!(
                "Part body exceeds maximum allowed proxied part size of {}.",
                format_bytes(max_part)
            )));
        }
        let mut seen_bytes = 0u64;
        let mapped = body.into_data_stream().map(move |item| match item {
            Ok(bytes) => {
                seen_bytes = seen_bytes.saturating_add(bytes.len() as u64);
                if seen_bytes > hard_limit {
                    Err(AppError::PayloadTooLarge(format!(
                        "Part body exceeds maximum allowed proxied part size of {}.",
                        format_bytes(max_part)
                    )))
                } else {
                    Ok(bytes)
                }
            }
            Err(e) => Err(map_part_body_error(e, max_part)),
        });
        self.upload_part_stream(caller, upload_id, part_number, mapped)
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
        let access = self.load_session_access(caller, upload_id).await?;
        self.verify_live_write_authz(caller, access.item_id, None)
            .await?;

        // Step 1b: Fast-path in-process per-upload_id try_lock.
        let Some(_in_proc_guard) = self.try_acquire_in_process_lock(upload_id) else {
            return Err(AppError::conflict_code(
                "PART_IN_FLIGHT",
                "Another part upload for this session is already in progress.",
            ));
        };

        // Step 1c: Brief FOR UPDATE transaction to validate cursor/bounds and claim fenced lease.
        let (session, s3_store, store_id, gen_id, gen_kek, attempt_id, lease_epoch) = {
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
            (
                session,
                s3_store,
                store_id,
                gen_id,
                gen_kek,
                attempt_id,
                lease_epoch,
            )
        };

        // RAII guard ensures the fenced lease is released even if this handler future is dropped
        // mid-stream (client disconnect or route timeout). Disarmed after commit or explicit release.
        let mut lease_guard = LeaseGuard::new(
            self.pools.main_pool().clone(),
            upload_id,
            attempt_id,
            lease_epoch,
        );

        let total_size_bytes = session.total_size_u64()?;
        let part_size_bytes = session.part_size_u64()?;
        let total_parts = session.total_parts_u32()?;
        let chunks_per_part = session.chunks_per_part_u32()?;
        let blob_id = session.blob_id_validated()?;
        let Some(ref s3_upload_id) = session.s3_upload_id else {
            self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                .await;
            lease_guard.disarm();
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

        // Step 2: Part 1 head read & MIME sniffing + strict allowlist enforcement.
        let mut prefix = Vec::new();
        let mut hit_eof = false;
        let mut new_resolved_mime: Option<String> = None;
        let mut new_filename: Option<String> = None;

        if part_number == 1 {
            let need_head = 12usize.min(usize::try_from(expected_pt_len).unwrap_or(12));
            while prefix.len() < need_head {
                match body_stream.next().await {
                    Some(Ok(chunk)) => {
                        let next_len = (prefix.len() as u64).saturating_add(chunk.len() as u64);
                        if next_len > expected_pt_len {
                            self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                                .await;
                            lease_guard.disarm();
                            return Err(AppError::coded(
                                StatusCode::BAD_REQUEST,
                                "INVALID_PART_LENGTH",
                                format!(
                                    "Part {part_number} exceeds expected {expected_pt_len} bytes."
                                ),
                            ));
                        }
                        prefix.extend_from_slice(&chunk);
                    }
                    Some(Err(err)) => {
                        self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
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
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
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

            let resolved =
                match resolve_upload_mime(session.declared_mime_type.as_deref(), &prefix, false) {
                    Ok(m) => m,
                    Err(err) => {
                        self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                            .await;
                        lease_guard.disarm();
                        return Err(err);
                    }
                };

            if self.config.files.multipart_strict_mime_allowlist {
                let sniff_ok = sniff_mime(&prefix).is_some_and(|s| s.mime == resolved)
                    && is_inline_preview_allowed(&resolved);
                if !sniff_ok {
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
                    .bind(attempt_id)
                    .bind(lease_epoch)
                    .execute(self.pools.main_pool())
                    .await;
                    lease_guard.disarm();
                    return Err(AppError::UnsupportedMediaType(
                        "Unsupported file type. Allowed formats: PDF, JPEG, PNG, GIF, WebP, HEIC."
                            .to_string(),
                    ));
                }
            }

            let adjusted_filename = enforce_mime_extension(&session.filename, &resolved);
            new_resolved_mime = Some(resolved);
            new_filename = Some(adjusted_filename);
        }

        // Step 3: Acquire transfer semaphore, unwrap DEK, restore Sha256, stream-encrypt into S3.
        let _permit = match tokio::time::timeout(
            TRANSFER_SEMAPHORE_WAIT,
            self.transfer_semaphore.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(AppError::ServiceUnavailable(
                    "Server is shutting down.".to_string(),
                ));
            }
            Err(_) => {
                self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                    .await;
                lease_guard.disarm();
                return Err(AppError::ServiceUnavailable(
                    "Too many concurrent file transfers; please retry shortly.".to_string(),
                ));
            }
        };

        let Some(ref encrypted_dek) = session.encrypted_dek else {
            self.release_fenced_lease(upload_id, attempt_id, lease_epoch)
                .await;
            lease_guard.disarm();
            return Err(AppError::Internal(anyhow::anyhow!(
                "open multipart upload missing encrypted_dek"
            )));
        };
        let per_blob_dek = match unwrap_session_dek(
            &gen_kek,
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
            let Some(ref cp) = session.sha256_checkpoint else {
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

        let s3_upload_fut = s3_store.s3_client().upload_part_stream(
            &session.s3_key,
            s3_upload_id,
            part_number,
            expected_ct_len,
            s3_body,
        );

        let heartbeat_pool = self.pools.main_pool().clone();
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
                    &gen_kek,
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

        // Step 4: Fenced atomic progress commit (strict lease expiry + supersession guard).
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
        .bind(new_resolved_mime.as_deref())
        .bind(new_filename.as_deref())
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

        let expected_pt_i64 = i64::try_from(expected_pt_len)
            .map_err(|_| AppError::Internal(anyhow::anyhow!("plaintext_bytes BIGINT overflow")))?;
        let expected_ct_i64 = i64::try_from(expected_ct_len)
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

        let uploaded_bytes = if is_final_part {
            total_size_bytes
        } else {
            u64::from(part_number).saturating_mul(part_size_bytes)
        };
        let resolved_mime_type: Option<String> = committed_row.get("resolved_mime_type");

        Ok(MultipartPartResponse {
            upload_id,
            part_number,
            next_part_number: next_part_after,
            total_parts,
            plaintext_bytes: expected_pt_len,
            ciphertext_bytes: expected_ct_len,
            uploaded_bytes,
            total_size_bytes,
            complete_ready: next_part_after > total_parts,
            resolved_mime_type,
        })
    }

    async fn release_fenced_lease(&self, upload_id: Uuid, attempt_id: Uuid, lease_epoch: i64) {
        release_fenced_lease_on_pool(self.pools.main_pool(), upload_id, attempt_id, lease_epoch)
            .await;
    }

    /// 3. `GET .../multipart/{upload_id}/status`: live authz + current session state and cursor.
    pub async fn get_status(
        &self,
        caller: &MultipartCaller,
        upload_id: Uuid,
    ) -> Result<MultipartStatusResponse, AppError> {
        let access = self.load_session_access(caller, upload_id).await?;
        if matches!(access.status.as_str(), "published" | "aborted") {
            self.verify_live_read_authz(caller, access.item_id).await?;
        } else {
            self.verify_live_write_authz(caller, access.item_id, None)
                .await?;
        }

        let row = sqlx::query(session_select_sql!("WHERE id = $1"))
            .bind(upload_id)
            .fetch_optional(self.pools.main_pool())
            .await
            .map_err(AppError::from_sqlx)?;
        let Some(row) = row else {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        };
        let session = parse_session_row(&row);
        if session.user_id != caller.user_id.as_uuid() {
            return Err(AppError::NotFound("Upload session not found.".to_string()));
        }
        if caller.is_capability_link() && session.is_expired {
            return Err(AppError::Gone("Upload session has expired.".to_string()));
        }

        let total_size_bytes = session.total_size_u64()?;
        let part_size_bytes = session.part_size_u64()?;
        let total_parts = session.total_parts_u32()?;
        let next_part_number = session.next_part_u32()?;
        let uploaded_bytes = session.uploaded_bytes();
        let active_in_flight = if session.lease_active {
            session.in_flight_part.and_then(|p| u32::try_from(p).ok())
        } else {
            None
        };

        Ok(MultipartStatusResponse {
            upload_id: session.id,
            file_id: session.file_id,
            item_id: session.item_id,
            store_name: session.store_name,
            filename: session.filename,
            status: session.status.clone(),
            total_size_bytes,
            part_size_bytes,
            total_parts,
            next_part_number,
            uploaded_bytes,
            in_flight_part: active_in_flight,
            complete_ready: session.status == "open"
                && next_part_number > total_parts
                && active_in_flight.is_none(),
            resolved_mime_type: session.resolved_mime_type,
            computed_sha256: session.computed_sha256,
            created_at: session.created_at,
            updated_at: session.updated_at,
            expires_at: session.expires_at,
        })
    }

    /// 4. `POST .../multipart/{upload_id}/complete`: durable completion state machine
    ///    (`open -> completing -> object_committed -> published`), returning `201 Created` on
    ///    publication or idempotent `200 OK` if already `published`.
    pub async fn complete_upload(
        &self,
        caller: &MultipartCaller,
        upload_id: Uuid,
    ) -> Result<(StatusCode, UploadedFileResult), AppError> {
        let access = self.load_session_access(caller, upload_id).await?;
        if access.status == "published" {
            self.verify_live_read_authz(caller, access.item_id).await?;
        } else {
            self.verify_live_write_authz(caller, access.item_id, None)
                .await?;
        }

        // Brief FOR UPDATE transition step.
        let action = {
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
                if session.is_expired {
                    return Err(AppError::Gone("Upload session has expired.".to_string()));
                }
            }

            match session.status.as_str() {
                "published" => CompletePhaseAction::AlreadyPublished {
                    file_id: session.file_id,
                    replace_file_id: session.replace_file_id,
                },
                "initializing" => {
                    return Err(AppError::conflict_code(
                        "UPLOAD_INITIALIZING",
                        "Upload session is still initializing.",
                    ));
                }
                "abort_requested" | "aborted" => {
                    return Err(AppError::conflict_code(
                        "UPLOAD_ABORTED",
                        "Upload session has been aborted.",
                    ));
                }
                "object_committed" => CompletePhaseAction::RunPublish {
                    session: Box::new(session),
                },
                "completing" => {
                    if !session.is_stale_15m {
                        return Err(AppError::conflict_code(
                            "COMPLETION_IN_PROGRESS",
                            "Upload completion is already in progress.",
                        ));
                    }
                    let VerifiedSessionStore {
                        s3_store,
                        store_id,
                        gen_id,
                        ..
                    } = self.resolve_verified_session_store(&session, false)?;
                    sqlx::query("UPDATE mcp.blob_uploads SET updated_at = now() WHERE id = $1")
                        .bind(upload_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                    let parts = load_completed_parts_tx(&mut tx, upload_id).await?;
                    tx.commit().await.map_err(AppError::from_sqlx)?;
                    CompletePhaseAction::RunS3Complete {
                        session: Box::new(session),
                        s3_store,
                        store_id,
                        gen_id,
                        parts,
                    }
                }
                "open" => {
                    if session.is_expired {
                        return Err(AppError::Gone("Upload session has expired.".to_string()));
                    }
                    if session.in_flight_part.is_some() && session.lease_active {
                        return Err(AppError::conflict_code(
                            "PART_IN_FLIGHT",
                            "A part upload is currently in flight; wait for it to finish before completing.",
                        ));
                    }
                    let total_parts = session.total_parts_u32()?;
                    let next_part = session.next_part_u32()?;
                    if next_part != total_parts + 1 {
                        return Err(AppError::coded_with_details(
                            StatusCode::BAD_REQUEST,
                            "INCOMPLETE_UPLOAD",
                            format!(
                                "Upload is incomplete: expected part {next_part} of {total_parts}."
                            ),
                            serde_json::json!({
                                "next_part_number": next_part,
                                "total_parts": total_parts,
                            }),
                        ));
                    }

                    let VerifiedSessionStore {
                        s3_store,
                        store_id,
                        gen_id,
                        ..
                    } = self.resolve_verified_session_store(&session, true)?;

                    let Some(ref computed_sha) = session.computed_sha256 else {
                        return Err(AppError::Internal(anyhow::anyhow!(
                            "complete upload missing computed_sha256"
                        )));
                    };
                    if let Some(ref expected_sha) = session.expected_sha256
                        && !bool::from(computed_sha.as_bytes().ct_eq(expected_sha.as_bytes()))
                    {
                        sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'abort_requested',
                                 in_flight_part = NULL,
                                 in_flight_attempt_id = NULL,
                                 in_flight_until = NULL,
                                 updated_at = now()
                             WHERE id = $1 AND status = 'open'",
                        )
                        .bind(upload_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        tx.commit().await.map_err(AppError::from_sqlx)?;
                        return Err(AppError::coded(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            "CHECKSUM_MISMATCH",
                            "Uploaded content SHA-256 does not match expected_sha256.",
                        ));
                    }

                    let parts = load_completed_parts_tx(&mut tx, upload_id).await?;
                    if parts.len() != total_parts as usize {
                        return Err(AppError::Internal(anyhow::anyhow!(
                            "part table count {} does not match total_parts {total_parts}",
                            parts.len()
                        )));
                    }

                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'completing',
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1 AND status = 'open'",
                    )
                    .bind(upload_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    tx.commit().await.map_err(AppError::from_sqlx)?;

                    CompletePhaseAction::RunS3Complete {
                        session: Box::new(session),
                        s3_store,
                        store_id,
                        gen_id,
                        parts,
                    }
                }
                other => {
                    return Err(AppError::Internal(anyhow::anyhow!(
                        "unexpected upload status {other:?}"
                    )));
                }
            }
        };

        let session = match action {
            CompletePhaseAction::AlreadyPublished {
                file_id,
                replace_file_id,
            } => {
                let res = self
                    .fetch_published_file_result(caller, file_id, replace_file_id)
                    .await?;
                return Ok((StatusCode::OK, res));
            }
            CompletePhaseAction::RunPublish { session } => session,
            CompletePhaseAction::RunS3Complete {
                session,
                s3_store,
                store_id,
                gen_id,
                parts,
            } => {
                self.advance_completing_to_object_committed(
                    &session, &s3_store, store_id, gen_id, &parts,
                )
                .await?;
                session
            }
        };

        // Phase B: Authoritative publication (`object_committed -> published`).
        self.publish_object_committed_session(caller, &session)
            .await
    }

    async fn advance_completing_to_object_committed(
        &self,
        session: &UploadSessionRow,
        s3_store: &S3BlobStore,
        store_id: StoreId,
        gen_id: u32,
        parts: &[CompletedPart],
    ) -> Result<(), AppError> {
        let Some(ref s3_upload_id) = session.s3_upload_id else {
            return Err(AppError::Internal(anyhow::anyhow!(
                "completing session missing s3_upload_id"
            )));
        };

        match s3_store
            .s3_client()
            .complete_multipart_upload(&session.s3_key, s3_upload_id, parts)
            .await
        {
            Ok(out) => {
                let res = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'object_committed',
                         s3_etag = $2,
                         updated_at = now()
                     WHERE id = $1 AND status = 'completing'",
                )
                .bind(session.id)
                .bind(&out.etag)
                .execute(self.pools.main_pool())
                .await
                .map_err(AppError::from_sqlx)?;
                if res.rows_affected() == 0 {
                    return self.verify_concurrent_complete_transition(session.id).await;
                }
                Ok(())
            }
            Err(s3_err) if s3_err.is_no_such_upload() => {
                // Confirmed NoSuchUpload: reconcile strictly via authenticated 160B EOF footer!
                match self
                    .reconcile_completing_via_footer(session, s3_store, store_id, gen_id)
                    .await
                {
                    FooterReconcileOutcome::Matched { etag } => {
                        let res = sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'object_committed',
                                 s3_etag = COALESCE($2, s3_etag),
                                 updated_at = now()
                             WHERE id = $1 AND status = 'completing'",
                        )
                        .bind(session.id)
                        .bind(etag.as_deref())
                        .execute(self.pools.main_pool())
                        .await
                        .map_err(AppError::from_sqlx)?;
                        if res.rows_affected() == 0 {
                            return self.verify_concurrent_complete_transition(session.id).await;
                        }
                        Ok(())
                    }
                    FooterReconcileOutcome::ConfirmedAbsent => {
                        sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'abort_requested',
                                 updated_at = now()
                             WHERE id = $1 AND status = 'completing'",
                        )
                        .bind(session.id)
                        .execute(self.pools.main_pool())
                        .await
                        .map_err(AppError::from_sqlx)?;
                        Err(AppError::conflict_code(
                            "UPLOAD_ABORTED",
                            "Multipart upload no longer exists in object storage.",
                        ))
                    }
                    FooterReconcileOutcome::Quarantine(reason) => {
                        tracing::error!(
                            upload_id = %session.id,
                            blob_id = %session.blob_id,
                            s3_key = %session.s3_key,
                            reason = %reason,
                            "CRITICAL: quarantined completing upload after authenticated EOF footer mismatch; leaving S3 object intact for forensic inspection"
                        );
                        let _ = sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'aborted',
                                 encrypted_dek = NULL,
                                 updated_at = now()
                             WHERE id = $1 AND status = 'completing'",
                        )
                        .bind(session.id)
                        .execute(self.pools.main_pool())
                        .await;
                        Err(AppError::Internal(anyhow::anyhow!(
                            "authenticated LCB2 EOF footer verification failed during completion reconciliation"
                        )))
                    }
                    FooterReconcileOutcome::Transient(reason) => {
                        tracing::warn!(
                            upload_id = %session.id,
                            reason = %reason,
                            "transient S3 failure during completing footer check; preserving completing status"
                        );
                        Err(AppError::ServiceUnavailable(
                            "Object storage temporarily unavailable during completion verification; please retry."
                                .to_string(),
                        ))
                    }
                }
            }
            Err(s3_err) if is_definite_complete_rejection(&s3_err) => {
                // Definite S3 4xx rejection (e.g. InvalidPart, EntityTooSmall, InvalidPartOrder;
                // excluding 404/NoSuchUpload and 429).
                tracing::warn!(
                    upload_id = %session.id,
                    error = %s3_err,
                    "definite S3 4xx error on CompleteMultipartUpload; transitioning to abort_requested"
                );
                let _ = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'abort_requested',
                         updated_at = now()
                     WHERE id = $1 AND status = 'completing'",
                )
                .bind(session.id)
                .execute(self.pools.main_pool())
                .await;
                Err(AppError::conflict_code(
                    "UPLOAD_CONFLICT",
                    "Object storage rejected multipart completion.",
                ))
            }
            Err(s3_err) => {
                // Uncertain/transient S3 error (Transport body/reset after 200, Protocol, Signing,
                // 5xx, 429) -> MUST preserve `completing` so retry/sweeper reconciles via footer!
                tracing::warn!(
                    upload_id = %session.id,
                    error = %s3_err,
                    "ambiguous/transient S3 error on CompleteMultipartUpload; preserving completing status"
                );
                Err(AppError::ServiceUnavailable(
                    "Object storage completion status is uncertain; please retry.".to_string(),
                ))
            }
        }
    }

    async fn verify_concurrent_complete_transition(&self, upload_id: Uuid) -> Result<(), AppError> {
        let cur: Option<String> =
            sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1")
                .bind(upload_id)
                .fetch_optional(self.pools.main_pool())
                .await
                .map_err(AppError::from_sqlx)?;
        match cur.as_deref() {
            Some("object_committed" | "published") => Ok(()),
            Some("abort_requested" | "aborted") => Err(AppError::conflict_code(
                "UPLOAD_ABORTED",
                "Upload session was aborted during completion.",
            )),
            _ => Err(AppError::ServiceUnavailable(
                "Upload completion state changed concurrently; please retry.".to_string(),
            )),
        }
    }

    async fn reconcile_completing_via_footer(
        &self,
        session: &UploadSessionRow,
        s3_store: &S3BlobStore,
        expected_store_id: StoreId,
        expected_gen_id: u32,
    ) -> FooterReconcileOutcome {
        let Ok(total_size_bytes) = session.total_size_u64() else {
            return FooterReconcileOutcome::Quarantine("invalid total_size_bytes".to_string());
        };
        let Ok(blob_id) = session.blob_id_validated() else {
            return FooterReconcileOutcome::Quarantine("invalid blob_id".to_string());
        };
        let Some(ref expected_sha) = session.computed_sha256 else {
            return FooterReconcileOutcome::Quarantine("missing computed_sha256".to_string());
        };
        let Some(expected_ct_len) = lcb2_ciphertext_len(total_size_bytes) else {
            return FooterReconcileOutcome::Quarantine("ciphertext length overflow".to_string());
        };

        let range = format!(
            "bytes={}-{}",
            expected_ct_len - LCB2_FOOTER_BYTES,
            expected_ct_len - 1
        );
        let resp = match s3_store
            .s3_client()
            .get_object(&session.s3_key, Some(&range), None)
            .await
        {
            Ok(r) => r,
            Err(S3Error::NotFound { .. }) => return FooterReconcileOutcome::ConfirmedAbsent,
            Err(S3Error::RangeNotSatisfiable { message, .. }) => {
                return FooterReconcileOutcome::Quarantine(format!(
                    "S3 416 Range Not Satisfiable on EOF footer fetch: {message}"
                ));
            }
            Err(err) => return FooterReconcileOutcome::Transient(err.to_string()),
        };

        let Some(cr) = resp.content_range else {
            return FooterReconcileOutcome::Quarantine(
                "missing Content-Range header on EOF footer fetch".to_string(),
            );
        };
        if cr.total != expected_ct_len
            || cr.start != expected_ct_len - LCB2_FOOTER_BYTES
            || cr.end_inclusive != expected_ct_len - 1
        {
            return FooterReconcileOutcome::Quarantine(format!(
                "EOF footer Content-Range mismatch: got {cr:?}, expected total {expected_ct_len}"
            ));
        }
        if let Some(cl) = resp.content_length
            && cl != LCB2_FOOTER_BYTES
        {
            return FooterReconcileOutcome::Quarantine(format!(
                "EOF footer Content-Length {cl} != {LCB2_FOOTER_BYTES}"
            ));
        }
        let etag = resp.etag.clone();
        let footer_bytes = match resp.into_bytes_bounded(LCB2_FOOTER_BYTES as usize).await {
            Ok(b) => b,
            Err(S3Error::Transport(e)) => return FooterReconcileOutcome::Transient(e.to_string()),
            Err(e) => return FooterReconcileOutcome::Quarantine(e.to_string()),
        };
        if footer_bytes.len() != LCB2_FOOTER_BYTES as usize {
            return FooterReconcileOutcome::Quarantine(format!(
                "EOF footer truncated ({} bytes)",
                footer_bytes.len()
            ));
        }

        let footer = match open_lcb2_footer(&footer_bytes, s3_store.key_runtime(), blob_id) {
            Ok(f) => f,
            Err(e) => return FooterReconcileOutcome::Quarantine(format!("AEAD open failed: {e}")),
        };
        if footer.header.store_id != expected_store_id {
            return FooterReconcileOutcome::Quarantine("footer store_id mismatch".to_string());
        }
        if footer.header.gen_id != expected_gen_id {
            return FooterReconcileOutcome::Quarantine("footer gen_id mismatch".to_string());
        }
        if footer.header.blob_id != blob_id {
            return FooterReconcileOutcome::Quarantine("footer blob_id mismatch".to_string());
        }
        if footer.header.plaintext_len != total_size_bytes {
            return FooterReconcileOutcome::Quarantine(format!(
                "footer plaintext_len {} != expected {total_size_bytes}",
                footer.header.plaintext_len
            ));
        }
        if !footer.matches_sha256_hex(expected_sha) {
            return FooterReconcileOutcome::Quarantine(
                "footer plaintext_sha256 mismatch against computed_sha256".to_string(),
            );
        }

        FooterReconcileOutcome::Matched { etag }
    }

    async fn publish_object_committed_session(
        &self,
        caller: &MultipartCaller,
        session: &UploadSessionRow,
    ) -> Result<(StatusCode, UploadedFileResult), AppError> {
        let external_uri = session.external_uri();

        // Check under advisory lock whether a prior attempt already committed `vault.files`.
        {
            let mut tx = self
                .pools
                .main_pool()
                .begin()
                .await
                .map_err(AppError::from_sqlx)?;
            acquire_upload_advisory_lock(&mut tx, session.file_id).await?;

            let current_status: Option<String> =
                sqlx::query_scalar("SELECT status FROM mcp.blob_uploads WHERE id = $1 FOR UPDATE")
                    .bind(session.id)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

            match current_status.as_deref() {
                Some("published") => {
                    tx.commit().await.map_err(AppError::from_sqlx)?;
                    let res = self
                        .fetch_published_file_result(
                            caller,
                            session.file_id,
                            session.replace_file_id,
                        )
                        .await?;
                    return Ok((StatusCode::OK, res));
                }
                Some("object_committed") => {
                    let already_published: bool =
                        sqlx::query_scalar("SELECT mcp.check_file_published($1, $2)")
                            .bind(session.file_id)
                            .bind(&external_uri)
                            .fetch_one(&mut *tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                    if already_published {
                        sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'published',
                                 encrypted_dek = NULL,
                                 updated_at = now()
                             WHERE id = $1 AND status = 'object_committed'",
                        )
                        .bind(session.id)
                        .execute(&mut *tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        tx.commit().await.map_err(AppError::from_sqlx)?;
                        let res = self
                            .fetch_published_file_result(
                                caller,
                                session.file_id,
                                session.replace_file_id,
                            )
                            .await?;
                        return Ok((StatusCode::CREATED, res));
                    }
                    tx.commit().await.map_err(AppError::from_sqlx)?;
                }
                _ => {
                    return Err(AppError::conflict_code(
                        "UPLOAD_ABORTED",
                        "Upload session is no longer publishable.",
                    ));
                }
            }
        }

        let store_name = session.store_name_validated()?;
        let blob_id = session.blob_id_validated()?;
        let total_size_bytes = session.total_size_u64()?;
        let Some(ref computed_sha) = session.computed_sha256 else {
            return Err(AppError::Internal(anyhow::anyhow!(
                "object_committed session missing computed_sha256"
            )));
        };
        let Some(ref resolved_mime) = session.resolved_mime_type else {
            return Err(AppError::Internal(anyhow::anyhow!(
                "object_committed session missing resolved_mime_type"
            )));
        };

        let reason = if session.reason.trim().is_empty() {
            "Multipart file upload".to_string()
        } else {
            session.reason.clone()
        };
        let write_ctx = TxContext::read_write(
            caller.user_id,
            session.actor.clone(),
            Some(reason),
            self.pools.file_statement_timeout_ms(),
        );

        let commit_res = commit_staged_upload_with_file_id(
            &self.pools,
            &write_ctx,
            CommitUploadParams {
                item_id: session.item_id,
                filename: session.filename.clone(),
                description: session.description.clone(),
                mime_type: resolved_mime.clone(),
                allow_db_mime_autodetect: false,
                replace_file_id: session.replace_file_id,
            },
            StagedUpload::Blob {
                blob_ref: BlobRef::StoreV1 {
                    store: store_name,
                    blob_id,
                },
                sha256_hex: computed_sha.clone(),
                size_bytes: total_size_bytes,
            },
            Some(session.file_id),
        )
        .await;

        match commit_res {
            Ok(uploaded) => {
                if let Err(err) = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'published',
                         encrypted_dek = NULL,
                         updated_at = now()
                     WHERE id = $1 AND status = 'object_committed'",
                )
                .bind(session.id)
                .execute(self.pools.main_pool())
                .await
                {
                    // `vault.files` is already committed; sweeper / next retry will reconcile via
                    // `mcp.check_file_published == true` and never delete the blob.
                    tracing::warn!(
                        upload_id = %session.id,
                        file_id = %session.file_id,
                        error = %err,
                        "failed marking published after vault.files commit; sweeper will reconcile"
                    );
                }
                tracing::info!(
                    upload_id = %session.id,
                    file_id = %uploaded.file_id,
                    item_id = %uploaded.item_id,
                    store = %session.store_name,
                    size_bytes = uploaded.size_bytes,
                    "published durable S3 multipart upload"
                );
                Ok((StatusCode::CREATED, uploaded))
            }
            Err(pub_err) => {
                if is_definite_business_rejection(&pub_err) {
                    // Definite business rejection (e.g. item archived, write access revoked,
                    // replace target missing, duplicate file). Under advisory lock, verify
                    // `mcp.check_file_published == false` before durably committing
                    // `abort_requested` (leaving actual S3 deletion to sweeper / cleanup).
                    if let Ok(mut tx) = self.pools.main_pool().begin().await
                        && acquire_upload_advisory_lock(&mut tx, session.file_id)
                            .await
                            .is_ok()
                        && let Ok(is_pub) =
                            sqlx::query_scalar::<_, bool>("SELECT mcp.check_file_published($1, $2)")
                                .bind(session.file_id)
                                .bind(&external_uri)
                                .fetch_one(&mut *tx)
                                .await
                    {
                        if is_pub {
                            let _ = sqlx::query(
                                "UPDATE mcp.blob_uploads
                                 SET status = 'published',
                                     encrypted_dek = NULL,
                                     updated_at = now()
                                 WHERE id = $1 AND status = 'object_committed'",
                            )
                            .bind(session.id)
                            .execute(&mut *tx)
                            .await;
                            let _ = tx.commit().await;
                            if let Ok(res) = self
                                .fetch_published_file_result(
                                    caller,
                                    session.file_id,
                                    session.replace_file_id,
                                )
                                .await
                            {
                                return Ok((StatusCode::CREATED, res));
                            }
                        } else {
                            let _ = sqlx::query(
                                "UPDATE mcp.blob_uploads
                                 SET status = 'abort_requested',
                                     updated_at = now()
                                 WHERE id = $1 AND status = 'object_committed'",
                            )
                            .bind(session.id)
                            .execute(&mut *tx)
                            .await;
                            let _ = tx.commit().await;
                        }
                    }
                }
                // Uncertain DB error preserves `object_committed` so retry / sweeper reconciles.
                Err(pub_err)
            }
        }
    }

    async fn fetch_published_file_result(
        &self,
        caller: &MultipartCaller,
        file_id: Uuid,
        replace_file_id: Option<Uuid>,
    ) -> Result<UploadedFileResult, AppError> {
        let tx_ctx = TxContext::read_only(
            caller.user_id,
            caller.actor.clone(),
            self.pools.default_statement_timeout_ms(),
        );
        self.pools
            .with_user_tx(&tx_ctx, move |tx| {
                Box::pin(async move {
                    let row = sqlx::query(
                        "SELECT
                           f.id,
                           f.item_id,
                           i.space,
                           f.filename,
                           f.description,
                           f.mime_type,
                           COALESCE(f.external_size_bytes, f.size_bytes::BIGINT, 0) AS size_bytes,
                           f.checksum,
                           f.external_uri,
                           f.created_by,
                           f.created_at
                         FROM vault.files f
                         JOIN context.items i ON i.id = f.item_id
                         WHERE f.id = $1",
                    )
                    .bind(file_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    let Some(row) = row else {
                        return Err(AppError::NotFound("Published file not found.".to_string()));
                    };
                    let size_i64: i64 = row.get("size_bytes");
                    Ok(UploadedFileResult {
                        file_id: row.get("id"),
                        item_id: row.get("item_id"),
                        space: row.get("space"),
                        filename: row.get("filename"),
                        description: row.get("description"),
                        mime_type: row.get("mime_type"),
                        size_bytes: size_i64.max(0) as u64,
                        checksum: row.get("checksum"),
                        storage: FileStorageKind::Blob,
                        external_uri: row.get("external_uri"),
                        replaced_file_id: replace_file_id,
                        created_by: row.get("created_by"),
                        created_at: row.get("created_at"),
                    })
                })
            })
            .await
    }

    /// 5. `DELETE .../multipart/{upload_id}`: abort an `initializing` or `open` session.
    ///
    /// Returns `409 COMPLETION_IN_PROGRESS` on `completing`, `409 ALREADY_COMMITTED` on
    /// `object_committed`/`published`, and idempotent `204 No Content` on `abort_requested`/`aborted`.
    pub async fn abort_upload(
        &self,
        caller: &MultipartCaller,
        upload_id: Uuid,
    ) -> Result<StatusCode, AppError> {
        let access = self.load_session_access(caller, upload_id).await?;
        if matches!(access.status.as_str(), "initializing" | "open") {
            self.verify_live_write_authz(caller, access.item_id, None)
                .await?;
        } else {
            self.verify_live_read_authz(caller, access.item_id).await?;
        }

        let cleanup_target: Option<(String, String, Option<String>)> = {
            let mut tx = self
                .pools
                .main_pool()
                .begin()
                .await
                .map_err(AppError::from_sqlx)?;
            let row = sqlx::query(
                "SELECT
                   user_id,
                   capability_token_hash,
                   status,
                   store_name,
                   s3_key,
                   s3_upload_id,
                   (expires_at <= now()) AS is_expired
                 FROM mcp.blob_uploads
                 WHERE id = $1
                 FOR UPDATE",
            )
            .bind(upload_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(AppError::from_sqlx)?;
            let Some(row) = row else {
                return Err(AppError::NotFound("Upload session not found.".to_string()));
            };
            let row_user_id: Uuid = row.get("user_id");
            if row_user_id != caller.user_id.as_uuid() {
                return Err(AppError::NotFound("Upload session not found.".to_string()));
            }
            if let Some(ref caller_hash) = caller.capability_token_hash {
                let stored: Option<Vec<u8>> = row.get("capability_token_hash");
                let ok = stored
                    .as_deref()
                    .is_some_and(|h| h.len() == 32 && bool::from(h.ct_eq(caller_hash)));
                if !ok {
                    return Err(AppError::NotFound("Upload session not found.".to_string()));
                }
                let is_expired: bool = row.get("is_expired");
                if is_expired {
                    return Err(AppError::Gone("Upload session has expired.".to_string()));
                }
            }

            let status: String = row.get("status");
            match status.as_str() {
                "initializing" | "open" => {
                    // Clear ONLY the 3 nullable lease columns while preserving `in_flight_lease_epoch`.
                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'abort_requested',
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1 AND status IN ('initializing', 'open')",
                    )
                    .bind(upload_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    tx.commit().await.map_err(AppError::from_sqlx)?;
                    Some((
                        row.get("store_name"),
                        row.get("s3_key"),
                        row.get("s3_upload_id"),
                    ))
                }
                "completing" => {
                    return Err(AppError::conflict_code(
                        "COMPLETION_IN_PROGRESS",
                        "Upload completion is currently in progress and cannot be aborted.",
                    ));
                }
                "object_committed" | "published" => {
                    return Err(AppError::conflict_code(
                        "ALREADY_COMMITTED",
                        "Upload has already been committed and cannot be aborted.",
                    ));
                }
                "abort_requested" | "aborted" => None,
                other => {
                    return Err(AppError::Internal(anyhow::anyhow!(
                        "unexpected upload status {other:?}"
                    )));
                }
            }
        };

        // Best-effort immediate S3 AbortMultipartUpload; on failure, `abort_requested` stays
        // durable for the background sweeper to finish cleanup.
        if let Some((store_name_str, s3_key, s3_upload_id)) = cleanup_target {
            let s3_cleaned = match s3_upload_id {
                None => true,
                Some(ref uid) => {
                    if let Some(ref registry) = self.registry
                        && let Ok(store_name) = StoreName::try_new(&store_name_str)
                        && let Some(s3_store) = registry.s3_store(&store_name)
                    {
                        s3_store
                            .s3_client()
                            .abort_multipart_upload(&s3_key, uid)
                            .await
                            .is_ok()
                    } else {
                        false
                    }
                }
            };
            if s3_cleaned {
                let _ = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'aborted',
                         encrypted_dek = NULL,
                         updated_at = now()
                     WHERE id = $1 AND status = 'abort_requested'",
                )
                .bind(upload_id)
                .execute(self.pools.main_pool())
                .await;
            }
        }

        Ok(StatusCode::NO_CONTENT)
    }

    /// 6. Run one complete pass of the 6-state multipart upload sweeper / reconciler
    ///    (RFC 0006 Section 4.1 Step 4).
    pub async fn run_sweeper_once(&self) -> Result<MultipartSweepStats, AppError> {
        let mut stats = MultipartSweepStats::default();

        // 1. Stale `initializing` (> 15m): no s3_upload_id stored -> `aborted`, clear encrypted_dek.
        let init_res = sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = 'aborted',
                 encrypted_dek = NULL,
                 updated_at = now()
             WHERE status = 'initializing'
               AND updated_at < now() - interval '15 minutes'",
        )
        .execute(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;
        stats.initializing_aborted = init_res.rows_affected();

        // 2. Expired `open` (`expires_at < now()`): `open -> abort_requested`, clearing nullable lease columns.
        let open_res = sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = 'abort_requested',
                 in_flight_part = NULL,
                 in_flight_attempt_id = NULL,
                 in_flight_until = NULL,
                 updated_at = now()
             WHERE status = 'open'
               AND expires_at < now()",
        )
        .execute(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;
        stats.open_expired = open_res.rows_affected();

        // 3. Stalled `completing` (> 15m): reconcile via CompleteMultipartUpload + authenticated 160B footer.
        let completing_rows = sqlx::query(session_select_sql!(
            "WHERE status = 'completing'
               AND updated_at < now() - interval '15 minutes'
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(SWEEPER_BATCH_LIMIT)
        .fetch_all(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        for row in &completing_rows {
            let session = parse_session_row(row);
            // Claim this stalled `completing` row before calling S3 so concurrent sweepers or
            // client retries cannot race on CompleteMultipartUpload -> NoSuchUpload -> abort.
            let claimed: Option<Uuid> = match sqlx::query_scalar(
                "UPDATE mcp.blob_uploads
                 SET updated_at = now()
                 WHERE id = $1
                   AND status = 'completing'
                   AND updated_at < now() - interval '15 minutes'
                 RETURNING id",
            )
            .bind(session.id)
            .fetch_optional(self.pools.main_pool())
            .await
            {
                Ok(v) => v,
                Err(err) => {
                    tracing::warn!(upload_id = %session.id, error = %err, "sweeper failed claiming completing row");
                    continue;
                }
            };
            if claimed.is_none() {
                continue;
            }

            let Ok(VerifiedSessionStore {
                s3_store,
                store_id,
                gen_id,
                ..
            }) = self.resolve_verified_session_store(&session, false)
            else {
                tracing::warn!(
                    upload_id = %session.id,
                    store = %session.store_name,
                    "sweeper skipping completing session whose store/generation is not loaded"
                );
                continue;
            };
            let parts = match load_completed_parts_pool(self.pools.main_pool(), session.id).await {
                Ok(p) => p,
                Err(err) => {
                    tracing::warn!(upload_id = %session.id, error = %err, "sweeper failed loading parts");
                    continue;
                }
            };
            let Some(ref s3_upload_id) = session.s3_upload_id else {
                continue;
            };

            match s3_store
                .s3_client()
                .complete_multipart_upload(&session.s3_key, s3_upload_id, &parts)
                .await
            {
                Ok(out) => {
                    let upd = sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'object_committed',
                             s3_etag = $2,
                             updated_at = now()
                         WHERE id = $1 AND status = 'completing'",
                    )
                    .bind(session.id)
                    .bind(&out.etag)
                    .execute(self.pools.main_pool())
                    .await;
                    if let Ok(r) = upd {
                        stats.completing_reconciled_committed += r.rows_affected();
                    }
                }
                Err(s3_err) if s3_err.is_no_such_upload() => {
                    match self
                        .reconcile_completing_via_footer(&session, &s3_store, store_id, gen_id)
                        .await
                    {
                        FooterReconcileOutcome::Matched { etag } => {
                            if let Ok(r) = sqlx::query(
                                "UPDATE mcp.blob_uploads
                                 SET status = 'object_committed',
                                     s3_etag = COALESCE($2, s3_etag),
                                     updated_at = now()
                                 WHERE id = $1 AND status = 'completing'",
                            )
                            .bind(session.id)
                            .bind(etag.as_deref())
                            .execute(self.pools.main_pool())
                            .await
                            {
                                stats.completing_reconciled_committed += r.rows_affected();
                            }
                        }
                        FooterReconcileOutcome::ConfirmedAbsent => {
                            if let Ok(r) = sqlx::query(
                                "UPDATE mcp.blob_uploads
                                 SET status = 'abort_requested',
                                     updated_at = now()
                                 WHERE id = $1 AND status = 'completing'",
                            )
                            .bind(session.id)
                            .execute(self.pools.main_pool())
                            .await
                            {
                                stats.completing_aborted += r.rows_affected();
                            }
                        }
                        FooterReconcileOutcome::Quarantine(reason) => {
                            tracing::error!(
                                upload_id = %session.id,
                                blob_id = %session.blob_id,
                                s3_key = %session.s3_key,
                                reason = %reason,
                                "CRITICAL: sweeper quarantined completing upload on authenticated EOF footer mismatch; leaving S3 object intact"
                            );
                            if let Ok(r) = sqlx::query(
                                "UPDATE mcp.blob_uploads
                                 SET status = 'aborted',
                                     encrypted_dek = NULL,
                                     updated_at = now()
                                 WHERE id = $1 AND status = 'completing'",
                            )
                            .bind(session.id)
                            .execute(self.pools.main_pool())
                            .await
                            {
                                stats.completing_quarantined += r.rows_affected();
                            }
                        }
                        FooterReconcileOutcome::Transient(reason) => {
                            tracing::warn!(
                                upload_id = %session.id,
                                reason = %reason,
                                "sweeper preserving completing session across transient S3 error"
                            );
                        }
                    }
                }
                Err(s3_err) if is_definite_complete_rejection(&s3_err) => {
                    tracing::warn!(
                        upload_id = %session.id,
                        error = %s3_err,
                        "sweeper moving completing session to abort_requested after definite S3 4xx"
                    );
                    if let Ok(r) = sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'abort_requested',
                             updated_at = now()
                         WHERE id = $1 AND status = 'completing'",
                    )
                    .bind(session.id)
                    .execute(self.pools.main_pool())
                    .await
                    {
                        stats.completing_aborted += r.rows_affected();
                    }
                }
                Err(s3_err) => {
                    tracing::warn!(
                        upload_id = %session.id,
                        error = %s3_err,
                        "sweeper preserving completing session across ambiguous/transient CompleteMultipartUpload error"
                    );
                }
            }
        }

        // 4. `object_committed` (stalled > 15m OR expired): reconcile under shared advisory lock.
        let committed_rows = sqlx::query(session_select_sql!(
            "WHERE status = 'object_committed'
               AND (expires_at < now() OR updated_at < now() - interval '15 minutes')
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(SWEEPER_BATCH_LIMIT)
        .fetch_all(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        for row in &committed_rows {
            let session = parse_session_row(row);
            let external_uri = session.external_uri();
            let reconcile_res: Result<(), sqlx::Error> = async {
                let mut tx = self.pools.main_pool().begin().await?;
                sqlx::query(
                    "SELECT pg_advisory_xact_lock(
                       hashtextextended('lifecontext:blob_upload:' || $1::text, 0)
                     )",
                )
                .bind(session.file_id.to_string())
                .execute(&mut *tx)
                .await?;

                let locked = sqlx::query(
                    "SELECT status, (expires_at < now()) AS is_expired
                     FROM mcp.blob_uploads
                     WHERE id = $1
                     FOR UPDATE",
                )
                .bind(session.id)
                .fetch_optional(&mut *tx)
                .await?;
                let Some(locked) = locked else {
                    tx.commit().await?;
                    return Ok(());
                };
                let cur_status: String = locked.get("status");
                let cur_expired: bool = locked.get("is_expired");
                if cur_status != "object_committed" {
                    tx.commit().await?;
                    return Ok(());
                }

                let is_published: bool =
                    sqlx::query_scalar("SELECT mcp.check_file_published($1, $2)")
                        .bind(session.file_id)
                        .bind(&external_uri)
                        .fetch_one(&mut *tx)
                        .await?;

                if is_published {
                    let r = sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'published',
                             encrypted_dek = NULL,
                             updated_at = now()
                         WHERE id = $1 AND status = 'object_committed'",
                    )
                    .bind(session.id)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    stats.object_committed_published += r.rows_affected();
                } else if cur_expired {
                    // Durably commit `abort_requested` under the advisory lock BEFORE any
                    // destructive S3 `DeleteObject`, fencing out late publishers!
                    let r = sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'abort_requested',
                             updated_at = now()
                         WHERE id = $1 AND status = 'object_committed'",
                    )
                    .bind(session.id)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    stats.object_committed_expired_to_abort += r.rows_affected();
                } else {
                    // Active within TTL and not yet published: leave `object_committed` for client retry.
                    tx.commit().await?;
                }
                Ok(())
            }
            .await;

            if let Err(err) = reconcile_res {
                // Unknown DB outcome: NEVER delete the S3 object; preserve `object_committed`.
                tracing::warn!(
                    upload_id = %session.id,
                    error = %err,
                    "sweeper failed reconciling object_committed session; preserving object"
                );
            }
        }

        // 5. `abort_requested`: abort S3 MPU, verify `check_file_published == false` under
        //    advisory lock before deleting any possibly-assembled S3 object, preserve
        //    `abort_requested` on transient failure, and only then mark `aborted` (DEK = NULL).
        let abort_rows = sqlx::query(session_select_sql!(
            "WHERE status = 'abort_requested'
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(SWEEPER_BATCH_LIMIT)
        .fetch_all(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        for row in &abort_rows {
            let session = parse_session_row(row);
            let s3_store = self.registry.as_ref().and_then(|reg| {
                StoreName::try_new(&session.store_name)
                    .ok()
                    .and_then(|n| reg.s3_store(&n))
            });
            let Some(s3_store) = s3_store else {
                tracing::warn!(
                    upload_id = %session.id,
                    store = %session.store_name,
                    "sweeper deferring abort_requested session because store is not configured"
                );
                stats.abort_requested_deferred += 1;
                continue;
            };

            // Step 5a: Abort multipart upload if an s3_upload_id exists (tolerates NoSuchUpload).
            if let Some(ref s3_upload_id) = session.s3_upload_id
                && let Err(err) = s3_store
                    .s3_client()
                    .abort_multipart_upload(&session.s3_key, s3_upload_id)
                    .await
            {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %err,
                    "sweeper AbortMultipartUpload failed; preserving abort_requested"
                );
                stats.abort_requested_deferred += 1;
                continue;
            }

            // Step 5b: If an object may have been assembled (`s3_etag IS NOT NULL` or all parts
            // were uploaded), confirm `status = 'abort_requested'` is durably committed and
            // `mcp.check_file_published == false` under `pg_advisory_xact_lock` BEFORE DeleteObject.
            let may_have_assembled =
                session.s3_etag.is_some() || session.next_part_number > session.total_parts;
            if may_have_assembled {
                let external_uri = session.external_uri();
                let check_res: Result<Option<bool>, sqlx::Error> = async {
                    let mut tx = self.pools.main_pool().begin().await?;
                    sqlx::query(
                        "SELECT pg_advisory_xact_lock(
                           hashtextextended('lifecontext:blob_upload:' || $1::text, 0)
                         )",
                    )
                    .bind(session.file_id.to_string())
                    .execute(&mut *tx)
                    .await?;

                    let cur_status: Option<String> = sqlx::query_scalar(
                        "SELECT status FROM mcp.blob_uploads WHERE id = $1 FOR UPDATE",
                    )
                    .bind(session.id)
                    .fetch_optional(&mut *tx)
                    .await?;
                    if cur_status.as_deref() != Some("abort_requested") {
                        tx.commit().await?;
                        return Ok(None);
                    }

                    let is_published: bool =
                        sqlx::query_scalar("SELECT mcp.check_file_published($1, $2)")
                            .bind(session.file_id)
                            .bind(&external_uri)
                            .fetch_one(&mut *tx)
                            .await?;
                    if is_published {
                        sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'published',
                                 encrypted_dek = NULL,
                                 updated_at = now()
                             WHERE id = $1 AND status = 'abort_requested'",
                        )
                        .bind(session.id)
                        .execute(&mut *tx)
                        .await?;
                        tx.commit().await?;
                        return Ok(Some(true));
                    }
                    tx.commit().await?;
                    Ok(Some(false))
                }
                .await;

                match check_res {
                    Ok(Some(false)) => {
                        if let Err(err) = s3_store.s3_client().delete_object(&session.s3_key).await
                        {
                            tracing::warn!(
                                upload_id = %session.id,
                                s3_key = %session.s3_key,
                                error = %err,
                                "sweeper DeleteObject failed; preserving abort_requested"
                            );
                            stats.abort_requested_deferred += 1;
                            continue;
                        }
                    }
                    Ok(Some(true)) => {
                        // File is published in vault.files -> NEVER delete S3 object!
                        stats.object_committed_published += 1;
                        continue;
                    }
                    Ok(None) => continue,
                    Err(err) => {
                        tracing::warn!(
                            upload_id = %session.id,
                            error = %err,
                            "sweeper check_file_published failed; preserving abort_requested"
                        );
                        stats.abort_requested_deferred += 1;
                        continue;
                    }
                }
            }

            // Step 5c: Cleanup succeeded -> mark terminal `aborted` and clear `encrypted_dek`.
            match sqlx::query(
                "UPDATE mcp.blob_uploads
                 SET status = 'aborted',
                     encrypted_dek = NULL,
                     updated_at = now()
                 WHERE id = $1 AND status = 'abort_requested'",
            )
            .bind(session.id)
            .execute(self.pools.main_pool())
            .await
            {
                Ok(r) => stats.abort_requested_finalized += r.rows_affected(),
                Err(err) => {
                    tracing::warn!(
                        upload_id = %session.id,
                        error = %err,
                        "sweeper failed finalizing aborted status"
                    );
                    stats.abort_requested_deferred += 1;
                }
            }
        }

        // 6. Terminal pruning: delete `published` and `aborted` rows older than 7 days.
        let prune_res = sqlx::query(
            "DELETE FROM mcp.blob_uploads
             WHERE status IN ('published', 'aborted')
               AND updated_at < now() - interval '7 days'",
        )
        .execute(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;
        stats.terminal_pruned = prune_res.rows_affected();

        Ok(stats)
    }

    /// Background sweeper loop for `lifecontext serve` (runs `run_sweeper_once` on `interval`
    /// until `shutdown_rx` signals `true`).
    pub async fn run_background_sweeper(
        self: Arc<Self>,
        interval: Duration,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    match self.run_sweeper_once().await {
                        Ok(stats) if stats != MultipartSweepStats::default() => {
                            tracing::info!(?stats, "multipart upload sweeper pass completed");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(error = %err, "multipart upload sweeper pass failed");
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }
}

async fn acquire_upload_advisory_lock(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    file_id: Uuid,
) -> Result<(), AppError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(
           hashtextextended('lifecontext:blob_upload:' || $1::text, 0)
         )",
    )
    .bind(file_id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(())
}

async fn load_completed_parts_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    upload_id: Uuid,
) -> Result<Vec<CompletedPart>, AppError> {
    let rows = sqlx::query(
        "SELECT part_number, etag
         FROM mcp.blob_upload_parts
         WHERE upload_id = $1
         ORDER BY part_number ASC",
    )
    .bind(upload_id)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    parse_completed_parts(&rows)
}

async fn load_completed_parts_pool(
    pool: &sqlx::PgPool,
    upload_id: Uuid,
) -> Result<Vec<CompletedPart>, AppError> {
    let rows = sqlx::query(
        "SELECT part_number, etag
         FROM mcp.blob_upload_parts
         WHERE upload_id = $1
         ORDER BY part_number ASC",
    )
    .bind(upload_id)
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    parse_completed_parts(&rows)
}

fn parse_completed_parts(rows: &[sqlx::postgres::PgRow]) -> Result<Vec<CompletedPart>, AppError> {
    let mut parts = Vec::with_capacity(rows.len());
    for row in rows {
        let part_num_i32: i32 = row.get("part_number");
        let part_number = u32::try_from(part_num_i32).map_err(|_| {
            AppError::Internal(anyhow::anyhow!(
                "invalid part_number {part_num_i32} in mcp.blob_upload_parts"
            ))
        })?;
        parts.push(CompletedPart {
            part_number,
            etag: row.get("etag"),
        });
    }
    Ok(parts)
}

fn map_s3_upload_part_error(err: S3Error) -> AppError {
    if err.is_no_such_upload() {
        AppError::conflict_code(
            "UPLOAD_ABORTED",
            "Underlying S3 multipart upload no longer exists.",
        )
    } else {
        AppError::ServiceUnavailable(
            "Object storage error while uploading part; please retry this part.".to_string(),
        )
    }
}

fn map_part_body_error(err: axum::Error, max_part_bytes: u64) -> AppError {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&err);
    while let Some(e) = cur {
        if e.to_string()
            .to_ascii_lowercase()
            .contains("length limit exceeded")
        {
            return AppError::PayloadTooLarge(format!(
                "Part exceeds maximum allowed size of {}.",
                format_bytes(max_part_bytes)
            ));
        }
        cur = e.source();
    }
    AppError::BadRequest(format!("Part upload stream interrupted: {err}"))
}

/// Classify whether a `commit_staged_upload_with_file_id` error is a definite business rejection
/// (safe to transition `object_committed -> abort_requested` under advisory lock after verifying
/// `mcp.check_file_published == false`) vs an uncertain/transient DB error (MUST preserve
/// `object_committed` and NEVER delete the S3 object!).
fn is_definite_business_rejection(err: &AppError) -> bool {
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
        | AppError::UnprocessableEntity(_) => true,
        AppError::Coded { status, .. } => status.is_client_error(),
        AppError::Tool { code, .. } => !matches!(
            code,
            McpErrorCode::QueryTimeout | McpErrorCode::LockTimeout | McpErrorCode::InternalError
        ),
        AppError::TooManyRequests(_)
        | AppError::ServiceUnavailable(_)
        | AppError::Database(_)
        | AppError::Io(_)
        | AppError::Internal(_) => false,
    }
}

/// Convenience helper for boxed byte streams in callers that erase concrete stream types.
pub type BoxedPartStream = Pin<Box<dyn Stream<Item = Result<Bytes, AppError>> + Send>>;

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use lifecontext_core::config::{
        DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
        DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT_SECS, EncryptionMode,
        GenerationConfig, RecipientPolicy, RuntimeSecrets, S3SseMode, StoreEncryptionConfig,
    };
    use lifecontext_core::validated::{AgeRecipient, S3Bucket, S3Prefix, S3Region, StoreId};
    use secrecy::SecretString;
    use sqlx::postgres::PgPoolOptions;

    use super::*;

    fn test_s3_config(
        max_part: u64,
        max_obj: u64,
        chunks_override: Option<u32>,
    ) -> Result<S3StoreConfig> {
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (_, _, commitment) = crate::crypto::GenKekEnvelope::generate(store_id, 1)?;
        Ok(S3StoreConfig {
            endpoint: "https://s3.example.test".to_string(),
            region: S3Region::try_new("auto")?,
            bucket: S3Bucket::try_new("test-bucket")?,
            prefix: S3Prefix::try_new("prod")?,
            path_style: true,
            allow_insecure_http: false,
            upload_cutoff_bytes: None,
            chunks_per_part: chunks_override,
            provider_max_part_bytes: max_part,
            provider_max_object_bytes: max_obj,
            sse: S3SseMode::None,
            request_timeout_secs: DEFAULT_S3_REQUEST_TIMEOUT_SECS,
            connect_timeout_secs: DEFAULT_S3_CONNECT_TIMEOUT_SECS,
            encryption: StoreEncryptionConfig {
                mode: EncryptionMode::Encrypted,
                store_id: Some(store_id),
                recipient_policy: RecipientPolicy::PqRequired,
                active_gen: Some(1),
                min_next_gen: Some(2),
                generations: vec![GenerationConfig { id: 1, commitment }],
                recipients: vec![recipient],
            },
        })
    }

    #[test]
    fn framing_matches_rfc_0006_r2_table_and_enforces_ceilings() -> Result<()> {
        let files = FilesConfig {
            max_blob_bytes: 700 * 1024 * 1024 * 1024, // 700 GiB
            multipart_chunks_per_part: 16,
            max_proxied_chunks_per_part: 64,
            ..FilesConfig::default()
        };

        let s3_r2 = test_s3_config(
            DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
            DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            None,
        )?;
        assert_eq!(s3_r2.provider_max_chunks_per_part(), 5114);

        // 0-byte rejected with 400
        let err_empty = compute_multipart_framing(0, &files, &s3_r2)
            .err()
            .context("0-byte must fail")?;
        assert!(matches!(err_empty, AppError::BadRequest(_)));

        // Exact 16 MiB (single-part MPU M=1) -> 16_778_016 B ciphertext
        let f_16m = compute_multipart_framing(16 * 1_048_576, &files, &s3_r2)?;
        assert_eq!(f_16m.chunks_per_part, 16);
        assert_eq!(f_16m.part_size_bytes, 16_777_216);
        assert_eq!(f_16m.total_parts, 1);
        assert_eq!(f_16m.final_plaintext_bytes, 16_777_216);
        assert_eq!(f_16m.final_chunks, 16);
        assert_eq!(f_16m.expected_part_ciphertext_bytes(1), Some(16_778_016));
        assert_eq!(f_16m.total_ciphertext_bytes, 16_778_016);

        // 32 MiB + 1 byte (3 parts: P1=16 MiB, P2=16 MiB, P3=1 B)
        let size_32m1 = 32 * 1_048_576 + 1;
        let f_32m1 = compute_multipart_framing(size_32m1, &files, &s3_r2)?;
        assert_eq!(f_32m1.chunks_per_part, 16);
        assert_eq!(f_32m1.total_parts, 3);
        assert_eq!(f_32m1.expected_part_plaintext_bytes(1), Some(16_777_216));
        assert_eq!(f_32m1.expected_part_plaintext_bytes(2), Some(16_777_216));
        assert_eq!(f_32m1.expected_part_plaintext_bytes(3), Some(1));
        // Non-final parts MUST be 100% identical byte length (Cloudflare R2 invariant!)
        assert_eq!(f_32m1.expected_part_ciphertext_bytes(1), Some(16_777_856));
        assert_eq!(f_32m1.expected_part_ciphertext_bytes(2), Some(16_777_856));
        // Final 1-byte part: 1 + 40 + 160 = 201 B
        assert_eq!(f_32m1.expected_part_ciphertext_bytes(3), Some(201));
        assert_eq!(
            f_32m1.expected_part_ciphertext_bytes(1).unwrap_or(0)
                + f_32m1.expected_part_ciphertext_bytes(2).unwrap_or(0)
                + f_32m1.expected_part_ciphertext_bytes(3).unwrap_or(0),
            f_32m1.total_ciphertext_bytes
        );

        // Dynamic K scaling above 156.25 GiB (10_000 * 16 MiB): 200 GiB -> K = 21 (<= 64)
        let size_200g = 200 * 1024 * 1024 * 1024u64;
        let f_200g = compute_multipart_framing(size_200g, &files, &s3_r2)?;
        assert_eq!(f_200g.chunks_per_part, 21);
        assert!(f_200g.total_parts <= 10_000);

        // 625 GiB exact (10_000 * 64 MiB) -> K = 64 succeeds!
        let size_625g = 10_000u64 * 64 * 1_048_576;
        let f_625g = compute_multipart_framing(size_625g, &files, &s3_r2)?;
        assert_eq!(f_625g.chunks_per_part, 64);
        assert_eq!(f_625g.total_parts, 10_000);

        // 625 GiB + 1 B requires K = 65 > max_proxied_chunks_per_part (64) -> 413!
        let err_k = compute_multipart_framing(size_625g + 1, &files, &s3_r2)
            .err()
            .context("exceeding max_proxied_chunks_per_part must fail")?;
        assert!(matches!(err_k, AppError::PayloadTooLarge(_)));

        // Exceeding files.max_blob_bytes -> 413
        let err_max = compute_multipart_framing(files.max_blob_bytes + 1, &files, &s3_r2)
            .err()
            .context("exceeding max_blob_bytes must fail")?;
        assert!(matches!(err_max, AppError::PayloadTooLarge(_)));

        // Exceeding provider_max_object_bytes -> 413
        let small_obj_s3 = test_s3_config(DEFAULT_S3_PROVIDER_MAX_PART_BYTES, 1024 * 1024, None)?;
        let err_obj = compute_multipart_framing(1024 * 1024, &files, &small_obj_s3)
            .err()
            .context("ciphertext exceeding provider_max_object_bytes must fail")?;
        assert!(matches!(err_obj, AppError::PayloadTooLarge(_)));
        Ok(())
    }

    #[tokio::test]
    async fn in_process_lock_prevents_concurrent_same_upload_and_releases_cleanly() -> Result<()> {
        let key = ed25519_dalek::SigningKey::from_bytes(&[13u8; 32]);
        let mut der = [0u8; 48];
        der[..16].copy_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        der[16..].copy_from_slice(&key.to_bytes());
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );
        let root = std::env::temp_dir().join(format!("lifecontext-mp-lock-{}", Uuid::now_v7()));
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"

[files]
blob_dir = "{}"
"#,
            root.display()
        );
        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1:5432/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem),
            oauth_signing_key_path: None,
            oidc_client_secret: None,
            oidc_client_secret_path: None,
            oidc_client_secrets: Default::default(),
            oidc_client_secret_paths: Default::default(),
            sources_key: None,
            sources_key_path: None,
            store_secrets: Default::default(),
        };
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let main_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
        let svc = MultipartUploadService::new(config, pools, None, Arc::new(Semaphore::new(4)));

        let upload_a = Uuid::now_v7();
        let upload_b = Uuid::now_v7();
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
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn init_upload_rejects_local_default_store_with_400_coded_error() -> Result<()> {
        let key = ed25519_dalek::SigningKey::from_bytes(&[14u8; 32]);
        let mut der = [0u8; 48];
        der[..16].copy_from_slice(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]);
        der[16..].copy_from_slice(&key.to_bytes());
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );
        let root = std::env::temp_dir().join(format!("lifecontext-mp-local-{}", Uuid::now_v7()));
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"

[files]
blob_dir = "{}"
"#,
            root.display()
        );
        let secrets = RuntimeSecrets {
            db_url: SecretString::from(
                "postgres://lifecontext_mcp:pw@127.0.0.1:5432/context".to_string(),
            ),
            oauth_signing_key_pem: SecretString::from(pem),
            oauth_signing_key_path: None,
            oidc_client_secret: None,
            oidc_client_secret_path: None,
            oidc_client_secrets: Default::default(),
            oidc_client_secret_paths: Default::default(),
            sources_key: None,
            sources_key_path: None,
            store_secrets: Default::default(),
        };
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let main_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
        let svc = MultipartUploadService::new(config, pools, None, Arc::new(Semaphore::new(4)));
        assert!(!svc.is_s3_default_store());

        let caller = MultipartCaller {
            user_id: UserId::from_non_nil(Uuid::now_v7())?,
            username: Username::parse("alice")?,
            actor: "console-ui".to_string(),
            capability_token_hash: None,
        };
        let err = svc
            .init_upload(
                &caller,
                MultipartInitInput {
                    item_id: Uuid::now_v7(),
                    filename: "video.mp4".to_string(),
                    description: String::new(),
                    declared_mime_type: None,
                    total_size_bytes: 20 * 1_048_576,
                    expected_sha256: None,
                    replace_file_id: None,
                    reason: String::new(),
                },
            )
            .await
            .err()
            .context("local store must reject multipart init")?;
        assert!(matches!(
            err,
            AppError::Coded {
                status: StatusCode::BAD_REQUEST,
                code: "MULTIPART_UNSUPPORTED_STORE",
                ..
            }
        ));

        // Also check 503 response includes Retry-After header
        let resp = multipart_error_response(AppError::ServiceUnavailable("retry".to_string()));
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn definite_business_rejection_never_treats_transient_db_errors_as_abortable() {
        assert!(is_definite_business_rejection(&AppError::Forbidden(
            "no".to_string()
        )));
        assert!(is_definite_business_rejection(&AppError::Conflict(
            "archived".to_string()
        )));
        assert!(is_definite_business_rejection(&AppError::tool(
            McpErrorCode::ItemArchived,
            "archived"
        )));
        assert!(!is_definite_business_rejection(
            &AppError::ServiceUnavailable("busy".to_string())
        ));
        assert!(!is_definite_business_rejection(&AppError::tool(
            McpErrorCode::QueryTimeout,
            "timeout"
        )));
        assert!(!is_definite_business_rejection(&AppError::tool(
            McpErrorCode::LockTimeout,
            "lock"
        )));
        assert!(!is_definite_business_rejection(&AppError::Internal(
            anyhow::anyhow!("boom")
        )));
    }

    #[test]
    fn definite_complete_rejection_classifies_only_non_404_429_4xx() {
        // Definite S3 4xx rejections (must transition completing -> abort_requested + 409 UPLOAD_CONFLICT).
        assert!(is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 400,
            code: "InvalidPart".to_string(),
            message: "ETag mismatch".to_string(),
            retry_after: None,
        }));
        assert!(is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 400,
            code: "EntityTooSmall".to_string(),
            message: "too small".to_string(),
            retry_after: None,
        }));
        assert!(is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 403,
            code: "AccessDenied".to_string(),
            message: "denied".to_string(),
            retry_after: None,
        }));

        // Ambiguous or transient errors MUST preserve `completing` (return 503).
        assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 404,
            code: "NoSuchUpload".to_string(),
            message: "gone".to_string(),
            retry_after: None,
        }));
        assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 429,
            code: "SlowDown".to_string(),
            message: "rate limited".to_string(),
            retry_after: Some(Duration::from_secs(5)),
        }));
        assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 503,
            code: "ServiceUnavailable".to_string(),
            message: "busy".to_string(),
            retry_after: None,
        }));
        assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 200,
            code: "AmbiguousPost200Error".to_string(),
            message: "HTTP 200 error body".to_string(),
            retry_after: None,
        }));
        assert!(!is_definite_complete_rejection(&S3Error::Protocol(
            "malformed XML after HTTP 200".to_string()
        )));
        assert!(!is_definite_complete_rejection(&S3Error::Signing(
            "clock skew".to_string()
        )));
        assert!(!is_definite_complete_rejection(&S3Error::NotFound {
            key: "prod/blobs/aa/bb/id".to_string()
        }));
    }
}
