use anyhow::{Context as _, Result};
use myctx_blobs::S3Client;
use myctx_core::config::S3StoreCliConfig;
use myctx_core::{RowEntityUuid, RowValidated};
use myctx_types::{BlobId, FileUuid, MultipartUploadStatus, StoreId, StoreName, UploadUuid};
use serde::Serialize;
use sqlx::{PgPool, Row as _};

use crate::gc::assert_db_owner_context;

/// Summary report returned by `myctx keys --store <name> drain-uploads`.
#[derive(Debug, Clone, Serialize)]
pub struct DrainUploadsReport {
    pub store_name: StoreName,
    pub store_id: StoreId,
    pub gen_filter: Option<u32>,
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
/// the exact Phase 2 per-`file_id` transaction advisory lock.
///
/// Automates both Playbook B Barrier Step 2 (`--gen <X>`) and Restore Runbook Step 5 (`--all-gens`).
pub async fn run_keys_drain_uploads(
    bundle: &S3StoreCliConfig,
    pool: &PgPool,
    gen_filter: Option<u32>,
) -> Result<DrainUploadsReport> {
    if let Some(0) = gen_filter {
        anyhow::bail!("--gen must be >= 1");
    }

    assert_db_owner_context(pool)
        .await
        .context("keys drain-uploads MUST connect as PostgreSQL owner role `context`")?;

    let store_id = bundle.store.encryption.require_store_id()?;
    let client = S3Client::new(&bundle.store, &bundle.credentials).with_context(|| {
        format!(
            "failed initializing S3 client for store {:?}",
            bundle.store_name
        )
    })?;

    let rows = if let Some(gen_id) = gen_filter {
        sqlx::query(
            "SELECT id, file_id
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND gen_id = $2
               AND status NOT IN ('published', 'aborted')
             ORDER BY created_at ASC, id ASC",
        )
        .bind(store_id.as_uuid())
        .bind(i64::from(gen_id))
        .fetch_all(pool)
        .await
        .context("failed querying non-terminal mcp.blob_uploads rows for drain-uploads")?
    } else {
        sqlx::query(
            "SELECT id, file_id
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND status NOT IN ('published', 'aborted')
             ORDER BY created_at ASC, id ASC",
        )
        .bind(store_id.as_uuid())
        .fetch_all(pool)
        .await
        .context("failed querying non-terminal mcp.blob_uploads rows for drain-uploads")?
    };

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
        let file_id: FileUuid = row
            .entity_uuid("file_id")
            .context("invalid file_id in mcp.blob_uploads")?;

        let mut tx = pool
            .begin()
            .await
            .context("failed starting drain-uploads transaction")?;
        sqlx::query(
            "SELECT pg_advisory_xact_lock(
               hashtextextended('myctx:blob_upload:' || $1::text, 0)
             )",
        )
        .bind(file_id.to_string())
        .execute(&mut *tx)
        .await
        .context("failed acquiring drain-uploads advisory lock")?;

        let locked = sqlx::query(
            "SELECT store_name, blob_id, s3_key, s3_upload_id, s3_etag,
                    next_part_number, total_parts, status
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
        let row_store_name: StoreName = locked
            .validated("store_name")
            .with_context(|| format!("invalid store_name on mcp.blob_uploads row {upload_id}"))?;
        let row_blob_id: BlobId = locked
            .entity_uuid("blob_id")
            .with_context(|| format!("invalid blob_id on mcp.blob_uploads row {upload_id}"))?;
        let s3_key: String = locked.get("s3_key");
        let s3_upload_id: Option<String> = locked.get("s3_upload_id");
        let s3_etag: Option<String> = locked.get("s3_etag");
        let next_part_number: i32 = locked.get("next_part_number");
        let total_parts: i32 = locked.get("total_parts");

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
                // Reconcile against `vault.files` under the advisory lock for ALL states that
                // could have completed S3 assembly or published a row (matching Phase 2 sweeper).
                let may_have_assembled = !matches!(
                    status,
                    MultipartUploadStatus::Initializing | MultipartUploadStatus::Open
                );
                let expected_uri = format!("store:{row_store_name}/v1/{row_blob_id}");
                let is_published = may_have_assembled
                    && sqlx::query_scalar::<_, bool>("SELECT mcp.check_file_published($1, $2)")
                        .bind(file_id.as_uuid())
                        .bind(&expected_uri)
                        .fetch_one(&mut *tx)
                        .await
                        .context("failed calling mcp.check_file_published during drain-uploads")?;
                if is_published {
                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'published',
                             encrypted_dek = NULL,
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1",
                    )
                    .bind(upload_id.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .context("failed marking reconciled upload as published")?;
                    reconciled_published = reconciled_published.saturating_add(1);
                    (None, false)
                } else {
                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'aborted',
                             encrypted_dek = NULL,
                             in_flight_part = NULL,
                             in_flight_attempt_id = NULL,
                             in_flight_until = NULL,
                             updated_at = now()
                         WHERE id = $1",
                    )
                    .bind(upload_id.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .context("failed marking unpublished upload as aborted")?;
                    aborted = aborted.saturating_add(1);
                    if status == MultipartUploadStatus::ObjectCommitted {
                        (None, true)
                    } else {
                        let all_parts_sent = s3_etag.is_some() || next_part_number > total_parts;
                        (s3_upload_id, may_have_assembled && all_parts_sent)
                    }
                }
            }
        };

        tx.commit()
            .await
            .context("failed committing drain-uploads transaction")?;

        if let Some(s3_upload_id) = abort_upload {
            match client.abort_multipart_upload(&s3_key, &s3_upload_id).await {
                Ok(()) => s3_aborted_mpus = s3_aborted_mpus.saturating_add(1),
                Err(err) => {
                    s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                    tracing::warn!(
                        upload_id = %upload_id,
                        key = %s3_key,
                        error = %err,
                        "best-effort AbortMultipartUpload failed during drain-uploads"
                    );
                }
            }
        }
        if delete_object {
            match client.delete_object(&s3_key).await {
                Ok(()) => s3_deleted_objects = s3_deleted_objects.saturating_add(1),
                Err(err) => {
                    s3_cleanup_errors = s3_cleanup_errors.saturating_add(1);
                    tracing::warn!(
                        upload_id = %upload_id,
                        key = %s3_key,
                        error = %err,
                        "best-effort DeleteObject failed during drain-uploads"
                    );
                }
            }
        }
    }

    let remaining_i64: i64 = if let Some(gen_id) = gen_filter {
        sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND gen_id = $2
               AND status NOT IN ('published', 'aborted')",
        )
        .bind(store_id.as_uuid())
        .bind(i64::from(gen_id))
        .fetch_one(pool)
        .await
        .context("failed re-counting remaining non-terminal uploads")?
    } else {
        sqlx::query_scalar(
            "SELECT COUNT(*)
             FROM mcp.blob_uploads
             WHERE store_id = $1
               AND status NOT IN ('published', 'aborted')",
        )
        .bind(store_id.as_uuid())
        .fetch_one(pool)
        .await
        .context("failed re-counting remaining non-terminal uploads")?
    };

    Ok(DrainUploadsReport {
        store_name: bundle.store_name.clone(),
        store_id,
        gen_filter,
        inspected,
        reconciled_published,
        aborted,
        skipped_terminal,
        s3_aborted_mpus,
        s3_deleted_objects,
        s3_cleanup_errors,
        remaining_non_terminal: remaining_i64.max(0) as u64,
    })
}
