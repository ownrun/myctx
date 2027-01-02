use anyhow::{Context as _, Result};
use myctx_blobs::S3EncryptedGcStore;
use myctx_config::S3StoreConfig;
use myctx_config::stores;
use myctx_database::{RowEntityUuid, RowValidated};
use myctx_types::{
    GenerationId, MultipartUploadStatus, StoreId, StoreName, UploadUuid, VersionUuid,
};
use serde::Serialize;
use sqlx::{PgPool, Row as _};

use crate::owner::OwnerTx;
use crate::owner::assert_owner;

/// Summary report returned by `myctx keys --store <name> drain-uploads`.
#[derive(Debug, Clone, Serialize)]
pub struct DrainUploadsReport {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub gen_filter: Option<GenerationId>,
    pub inspected: u64,
    pub reconciled_published: u64,
    pub aborted: u64,
    pub skipped_terminal: u64,
    pub s3_aborted_mpus: u64,
    pub s3_deleted_objects: u64,
    pub s3_cleanup_errors: u64,
    pub remaining_non_terminal: u64,
}

/// Drain and abort all non-terminal `mcp.blob_uploads` rows scoped by `store_id` (and optional
/// `gen_filter`), reconciling any `object_committed` sessions via `mcp.check_file_published` under
/// the lock that an upload takes to publish this file.
///
/// `docs/operations/storage.md` needs it for one generation after a leaked key, and
/// `docs/operations/backup-and-restore.md` for all of them after a restore.
pub async fn run_keys_drain_uploads(
    store_name: &StoreName,
    store: &S3StoreConfig,
    pool: &PgPool,
    gen_filter: Option<GenerationId>,
) -> Result<DrainUploadsReport> {
    assert_owner(pool).await?;
    myctx_database::maintenance::Maintenance::new(pool.clone())
        .run(myctx_database::maintenance::Operation::Drain, async {
            myctx_transfers::gc::recorded(
                store_name,
                Some(store.encryption.require_store_id()?),
                None,
                Box::pin(claimed(store_name, store, pool, gen_filter)),
            )
            .await?
        })
        .await
}

async fn claimed(
    store_name: &StoreName,
    store: &S3StoreConfig,
    pool: &PgPool,
    gen_filter: Option<GenerationId>,
) -> Result<DrainUploadsReport> {
    assert_owner(pool)
        .await
        .context("keys drain-uploads MUST connect as PostgreSQL owner role `myctx_owner`")?;

    let store_id = store.encryption.require_store_id()?;
    let cleanup = S3EncryptedGcStore::open(
        store_name.clone(),
        stores::s3_location(store),
        &store.credentials,
    )
    .with_context(|| format!("failed opening store {store_name:?}"))?;

    let rows = sqlx::query(
        "SELECT id, file_id
         FROM mcp.blob_uploads
         WHERE store_id = $1
           AND ($2::bigint IS NULL OR gen_id = $2)
           AND status NOT IN ('published', 'aborted')
         ORDER BY created_at ASC, id ASC",
    )
    .bind(store_id.as_uuid())
    .bind(gen_filter.map(|gen_id| i64::from(gen_id.get())))
    .fetch_all(pool)
    .await
    .context("failed querying non-terminal mcp.blob_uploads rows for drain-uploads")?;

    let mut inspected = 0u64;
    let mut reconciled_published = 0u64;
    let mut aborted = 0u64;
    let mut skipped_terminal = 0u64;
    let mut s3_aborted_mpus = 0u64;
    let mut s3_deleted_objects = 0u64;
    let mut s3_cleanup_errors = 0u64;

    for row in rows {
        inspected = inspected.saturating_add(1);
        let upload_id: UploadUuid = row
            .entity_uuid("id")
            .context("invalid upload id in mcp.blob_uploads")?;
        let file_id: VersionUuid = row
            .entity_uuid("file_id")
            .context("invalid file_id in mcp.blob_uploads")?;

        let mut tx = OwnerTx::begin(pool)
            .await
            .context("failed starting drain-uploads transaction")?;
        myctx_database::maintenance::lock(&mut tx).await?;
        tx.lock_upload(file_id)
            .await
            .context("failed acquiring drain-uploads advisory lock")?;

        let locked = sqlx::query(
            "SELECT s3_key, s3_upload_id, status,
                    (next_part_number > total_parts) AS all_parts_sent
             FROM mcp.blob_uploads
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(upload_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .context("failed re-reading mcp.blob_uploads row under advisory lock")?;

        let Some(locked) = locked else {
            tx.commit().await?;
            skipped_terminal = skipped_terminal.saturating_add(1);
            continue;
        };

        let status: MultipartUploadStatus = locked
            .validated("status")
            .with_context(|| format!("unexpected mcp.blob_uploads status on row {upload_id}"))?;
        let s3_key: String = locked.get("s3_key");
        let s3_upload_id: Option<String> = locked.get("s3_upload_id");
        // Only then can S3 have joined them, also for an `open` upload: it is open again after an error of S3.
        let all_parts_sent: bool = locked.get("all_parts_sent");

        let (abort_upload, delete_object) = match status {
            MultipartUploadStatus::Published | MultipartUploadStatus::Aborted => {
                skipped_terminal = skipped_terminal.saturating_add(1);
                (None, false)
            }
            MultipartUploadStatus::Initializing
            | MultipartUploadStatus::Open
            | MultipartUploadStatus::ObjectCommitted
            | MultipartUploadStatus::Completing
            | MultipartUploadStatus::AbortRequested => {
                let is_published = all_parts_sent
                    && sqlx::query_scalar::<_, bool>("SELECT mcp.check_file_published($1)")
                        .bind(file_id.as_uuid())
                        .fetch_one(&mut *tx)
                        .await
                        .context("failed calling mcp.check_file_published during drain-uploads")?;
                let now = if is_published {
                    MultipartUploadStatus::Published
                } else {
                    MultipartUploadStatus::Aborted
                };
                sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = $2,
                         encrypted_dek = NULL,
                         in_flight_part = NULL,
                         in_flight_attempt_id = NULL,
                         in_flight_until = NULL,
                         updated_at = now()
                     WHERE id = $1",
                )
                .bind(upload_id.as_uuid())
                .bind(now.as_str())
                .execute(&mut *tx)
                .await
                .with_context(|| {
                    format!("failed marking upload {upload_id} as {}", now.as_str())
                })?;
                if is_published {
                    reconciled_published = reconciled_published.saturating_add(1);
                    (None, false)
                } else {
                    aborted = aborted.saturating_add(1);
                    // S3 no longer knows an upload whose parts it surely joined.
                    let unfinished =
                        s3_upload_id.filter(|_| status != MultipartUploadStatus::ObjectCommitted);
                    (unfinished, all_parts_sent)
                }
            }
        };

        tx.commit()
            .await
            .context("failed committing drain-uploads transaction")?;

        if let Some(s3_upload_id) = abort_upload {
            match cleanup.abort_upload(&s3_key, &s3_upload_id).await {
                Ok(()) => s3_aborted_mpus = s3_aborted_mpus.saturating_add(1),
                Err(err) => {
                    s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                    tracing::warn!(
                        upload_id = %upload_id,
                        key = %s3_key,
                        error = %format!("{:#}", anyhow::Error::from(err)),
                        "best-effort AbortMultipartUpload failed during drain-uploads"
                    );
                }
            }
        }
        if delete_object {
            match cleanup.delete_uploaded_object(&s3_key).await {
                Ok(()) => s3_deleted_objects = s3_deleted_objects.saturating_add(1),
                Err(err) => {
                    s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                    tracing::warn!(
                        upload_id = %upload_id,
                        key = %s3_key,
                        error = %format!("{:#}", anyhow::Error::from(err)),
                        "best-effort DeleteObject failed during drain-uploads"
                    );
                }
            }
        }
    }

    let remaining_non_terminal = count_open_uploads(pool, store_id, gen_filter).await?;

    Ok(DrainUploadsReport {
        store_name: store_name.clone(),
        store_id,
        gen_filter,
        inspected,
        reconciled_published,
        aborted,
        skipped_terminal,
        s3_aborted_mpus,
        s3_deleted_objects,
        s3_cleanup_errors,
        remaining_non_terminal,
    })
}

/// How many uploads to this store are neither published nor aborted, in all generations or in one.
pub(crate) async fn count_open_uploads(
    pool: &PgPool,
    store_id: StoreId,
    gen_filter: Option<GenerationId>,
) -> Result<u64> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM mcp.blob_uploads
         WHERE store_id = $1
           AND ($2::bigint IS NULL OR gen_id = $2)
           AND status NOT IN ('published', 'aborted')",
    )
    .bind(store_id.as_uuid())
    .bind(gen_filter.map(|gen_id| i64::from(gen_id.get())))
    .fetch_one(pool)
    .await
    .context("failed counting non-terminal mcp.blob_uploads rows")?;
    Ok(u64::try_from(count)?)
}
