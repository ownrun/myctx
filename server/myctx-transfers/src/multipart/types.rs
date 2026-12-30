use std::ops::DerefMut;

use jiff::Timestamp;
use myctx_blobs::options::S3StoreOptions;
use myctx_blobs::uploads::{CompletedPart, MultipartFraming, PartUpload, SavedUpload};
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::keys::sealed;
use myctx_db::tx::{SystemTx, UserTx};
use myctx_db::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_records::files::place::UploadPlace;
use myctx_secret::SecretText;
use myctx_types::{
    MultipartUploadStatus, OpenedText, RecordUuid, SealedValue, Sha256Hex, StoreName, TokenHash,
    UploadUuid, UserId, Username, VersionUuid,
};
use sqlx::types::Json;
use sqlx::{PgConnection, Row as _};
use uuid::Uuid;

use crate::error::{UploadError, UploadErrorCode};
use crate::options::FileOptions;
use crate::security::format_bytes;

/// Maximum number of candidate rows processed per sweeper category in a single pass.
pub const SWEEPER_BATCH_LIMIT: i64 = 100;

/// Plaintext byte interval between fenced lease heartbeat extensions during streaming part uploads.
pub const LEASE_HEARTBEAT_INTERVAL_BYTES: u64 = 4 * 1024 * 1024;

/// RAII guard ensuring an active fenced part lease is released even if the HTTP handler future
/// is cancelled or dropped mid-stream (e.g. client disconnect or timeout).
pub struct LeaseGuard {
    pools: DbPools,
    upload_id: UploadUuid,
    attempt_id: Uuid,
    lease_epoch: i64,
    active: bool,
}

impl LeaseGuard {
    pub fn new(pools: DbPools, upload_id: UploadUuid, attempt_id: Uuid, lease_epoch: i64) -> Self {
        Self {
            pools,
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
        let pools = self.pools.clone();
        let upload_id = self.upload_id;
        let attempt_id = self.attempt_id;
        let lease_epoch = self.lease_epoch;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                release_fenced_lease(&pools, upload_id, attempt_id, lease_epoch).await;
            });
        }
    }
}

pub async fn release_fenced_lease(
    pools: &DbPools,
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
    .execute(pools.system())
    .await
    {
        tracing::warn!(
            upload_id = %upload_id,
            error = %err,
            "failed releasing fenced multipart upload lease"
        );
    }
}

pub async fn extend_fenced_lease(
    pools: &DbPools,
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
    .execute(pools.system())
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Authenticated caller identity for resumable multipart upload operations.
///
/// Reused by both `/u/{tok}/multipart/*` (`myctx-transfers`) and
/// `/api/content/files/multipart/*` (`myctx-web-server`).
#[derive(Debug, Clone)]
pub struct MultipartCaller {
    pub caller: Caller,
    pub username: Username,
    pub capability_token_hash: Option<TokenHash>,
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
    pub place: UploadPlace,
    pub filename: String,
    /// Checked by [`init_upload`](crate::FileTransfers::init_upload).
    pub description: SecretText,
    pub declared_mime_type: Option<String>,
    pub total_size_bytes: u64,
    pub expected_sha256: Option<Sha256Hex>,
    pub reason: String,
}

/// A new multipart upload.
#[derive(Debug, Clone)]
pub struct MultipartInitResponse {
    pub upload_id: UploadUuid,
    /// The version that the upload will become.
    pub version_id: VersionUuid,
    pub document_id: Option<RecordUuid>,
    pub store_name: StoreName,
    pub filename: String,
    pub total_size_bytes: u64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub chunks_per_part: u32,
    pub next_part_number: u32,
    pub expires_at: Timestamp,
}

/// Progress after one part was saved.
#[derive(Debug, Clone)]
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
    pub resolved_mime_type: Option<String>,
}

/// Progress and state of a multipart upload.
#[derive(Debug, Clone)]
pub struct MultipartStatusResponse {
    pub upload_id: UploadUuid,
    /// The version that the upload will become.
    pub version_id: VersionUuid,
    pub document_id: Option<RecordUuid>,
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
    pub resolved_mime_type: Option<String>,
    pub computed_sha256: Option<Sha256Hex>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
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

/// How to split a file of this size into parts, within the limit for one file.
pub fn compute_multipart_framing(
    total_size_bytes: u64,
    options: &FileOptions,
    store: &S3StoreOptions,
) -> Result<MultipartFraming, ServiceError> {
    if total_size_bytes > options.max_blob_bytes {
        return Err(ServiceError::TooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(options.max_blob_bytes)
        )));
    }
    Ok(MultipartFraming::compute(
        total_size_bytes,
        options.max_proxied_chunks_per_part,
        store,
    )?)
}

/// Lightweight ownership & routing projection loaded before taking row locks.
pub struct SessionAccessRow {
    pub user_id: UserId,
    pub place: UploadPlace,
    pub capability_token_hash: Option<TokenHash>,
    pub status: MultipartUploadStatus,
    pub is_expired: bool,
    /// Its version exists, also if the server stopped before it noted that in `status`.
    pub is_published: bool,
}

/// Full `mcp.blob_uploads` row loaded for state transitions & part processing.
pub struct UploadSessionRow {
    pub id: UploadUuid,
    /// The ID that a new version gets.
    pub file_id: VersionUuid,
    /// The version with these contents. It is another one if the file had them before.
    pub version_id: VersionUuid,
    pub user_id: UserId,
    pub actor: String,
    pub place: UploadPlace,
    pub capability_token_hash: Option<TokenHash>,
    pub store_name: StoreName,
    /// What the store needs to go on with the upload.
    pub upload: SavedUpload,
    pub s3_etag: Option<String>,
    pub filename: String,
    pub description: OpenedText,
    /// The description for a sensitive file.
    pub sealed_description: Option<SealedValue>,
    pub declared_mime_type: Option<String>,
    pub resolved_mime_type: Option<String>,
    pub reason: String,
    pub next_part_number: i32,
    pub in_flight_part: Option<i32>,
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
    pub fn next_part_u32(&self) -> Result<u32, ServiceError> {
        u32::try_from(self.next_part_number).map_err(|_out_of_range| {
            ServiceError::Internal(anyhow::anyhow!("invalid next_part_number in DB row"))
        })
    }

    pub fn uploaded_bytes(&self) -> u64 {
        let total_size = self.upload.total_size_bytes.max(0) as u64;
        let part_size = self.upload.part_size_bytes.max(0) as u64;
        let total_parts = self.upload.total_parts.max(1) as u64;
        let next_part = self.next_part_number.max(1) as u64;
        if next_part > total_parts {
            total_size
        } else {
            (next_part - 1).saturating_mul(part_size).min(total_size)
        }
    }
}

pub enum CompletePhaseAction {
    RunS3Complete {
        session: Box<UploadSessionRow>,
        upload: Box<PartUpload>,
        parts: Vec<CompletedPart>,
    },
    RunPublish {
        session: Box<UploadSessionRow>,
    },
}

pub fn parse_session_row(row: &sqlx::postgres::PgRow) -> Result<UploadSessionRow, ServiceError> {
    Ok(UploadSessionRow {
        id: row.entity_uuid("id")?,
        file_id: row.entity_uuid("file_id")?,
        version_id: row.entity_uuid("version_id")?,
        user_id: row.entity_uuid("user_id")?,
        actor: row.get("actor"),
        place: parse_place(row)?,
        capability_token_hash: row
            .try_get::<Option<[u8; 32]>, _>("capability_token_hash")
            .map_err(from_sqlx)?
            .map(TokenHash::from),
        store_name: row.validated("store_name")?,
        upload: SavedUpload {
            store_id: row.entity_uuid("store_id")?,
            blob_id: row.entity_uuid("blob_id")?,
            s3_key: row.get("s3_key"),
            s3_upload_id: row.get("s3_upload_id"),
            chunks_per_part: row.get("chunks_per_part"),
            gen_id: row.get("gen_id"),
            gen_commitment: row.get("gen_commitment"),
            encrypted_dek: row.get("encrypted_dek"),
            total_size_bytes: row.get("total_size_bytes"),
            part_size_bytes: row.get("part_size_bytes"),
            total_parts: row.get("total_parts"),
            sha256_checkpoint: row.get("sha256_checkpoint"),
            computed_sha256: row.opt_validated("computed_sha256")?,
        },
        s3_etag: row.get("s3_etag"),
        filename: row.get("filename"),
        description: OpenedText::new(row.get::<String, _>("description").into()),
        sealed_description: sealed(row)?,
        declared_mime_type: row.get("declared_mime_type"),
        resolved_mime_type: row.get("resolved_mime_type"),
        reason: row.get("reason"),
        next_part_number: row.get("next_part_number"),
        in_flight_part: row.get("in_flight_part"),
        expected_sha256: row.opt_validated("expected_sha256")?,
        status: row.validated("status")?,
        created_at: row.timestamp("created_at"),
        updated_at: row.timestamp("updated_at"),
        expires_at: row.timestamp("expires_at"),
        is_expired: row.get("is_expired"),
        lease_active: row.get("lease_active"),
        is_stale_15m: row.get("is_stale_15m"),
    })
}

/// Where an upload in parts goes, from its row.
pub fn parse_place(row: &sqlx::postgres::PgRow) -> Result<UploadPlace, ServiceError> {
    Ok(match row.opt_entity_uuid("replace_file_id")? {
        Some(version) => UploadPlace::Replace { version },
        None => UploadPlace::New {
            space: row.opt_validated("space")?,
            prefix: row.validated("prefix")?,
            sensitive: row.get("sensitive"),
            attach_to: row.opt_entity_uuid("document_id")?,
            details: row.try_get::<Json<_>, _>("details").map_err(from_sqlx)?.0,
        },
    })
}

/// The server works on an upload while it runs, and the person publishes the file. On a connection without a
/// transaction, the lock would end at once.
pub trait UploadTx: DerefMut<Target = PgConnection> {}

impl UploadTx for UserTx {}
impl UploadTx for SystemTx {}

pub async fn acquire_upload_advisory_lock(
    tx: &mut impl UploadTx,
    file_id: VersionUuid,
) -> Result<(), ServiceError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(
           hashtextextended('myctx:blob_upload:' || $1::text, 0)
         )",
    )
    .bind(file_id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(())
}

pub async fn load_completed_parts<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    upload_id: UploadUuid,
) -> Result<Vec<CompletedPart>, ServiceError> {
    let rows = sqlx::query(
        "SELECT part_number, etag
         FROM mcp.blob_upload_parts
         WHERE upload_id = $1
         ORDER BY part_number ASC",
    )
    .bind(upload_id.as_uuid())
    .fetch_all(executor)
    .await
    .map_err(from_sqlx)?;
    parse_completed_parts(&rows)
}

pub fn parse_completed_parts(
    rows: &[sqlx::postgres::PgRow],
) -> Result<Vec<CompletedPart>, ServiceError> {
    rows.iter()
        .map(|row| {
            let part_num_i32: i32 = row.get("part_number");
            let part_number = u32::try_from(part_num_i32).map_err(|_out_of_range| {
                ServiceError::Internal(anyhow::anyhow!(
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

pub fn storage_part_error(upload_gone: bool) -> UploadError {
    if upload_gone {
        UploadError::coded(
            UploadErrorCode::UploadAborted,
            "Underlying S3 multipart upload no longer exists.",
        )
    } else {
        ServiceError::Unavailable(
            "Object storage error while uploading part; please retry this part.".to_string(),
        )
        .into()
    }
}

/// Classify whether a `commit_multipart_upload` error is a definite business rejection
/// (safe to transition `object_committed -> abort_requested` under advisory lock after verifying
/// `mcp.check_file_published == false`) vs an uncertain/transient DB error (MUST preserve
/// `object_committed` and NEVER delete the S3 object!). An approval that ended is not definite: the person can give
/// another one before the session expires.
pub fn is_definite_business_rejection(err: &UploadError) -> bool {
    match err {
        UploadError::Coded { .. } => true,
        UploadError::App(app_err) => match app_err {
            ServiceError::Validation(_)
            | ServiceError::Invalid(_)
            | ServiceError::NotSignedIn(_)
            | ServiceError::NotAllowed(_)
            | ServiceError::NotFound(_)
            | ServiceError::Ended(_)
            | ServiceError::Conflict(_)
            | ServiceError::TooLarge(_)
            | ServiceError::WrongFileType(_)
            | ServiceError::Unusable(_) => true,
            ServiceError::Tool { code, .. } => !matches!(
                code,
                ErrorCode::QueryTimeout
                    | ErrorCode::LockTimeout
                    | ErrorCode::InternalError
                    | ErrorCode::ApprovalRequired
                    | ErrorCode::PersonRequired
            ),
            ServiceError::LimitReached(_)
            | ServiceError::PluginFailed(_)
            | ServiceError::Unavailable(_)
            | ServiceError::Database(_)
            | ServiceError::Io(_)
            | ServiceError::Internal(_) => false,
        },
    }
}
