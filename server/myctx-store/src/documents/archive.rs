//! Archive and restore documents, and explain why a version-checked change was refused.
use std::collections::HashSet;

use jiff::Timestamp;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, to_raw_uuids};
use myctx_types::{DocumentUuid, SpaceName};
use sqlx::{Postgres, Row, Transaction};

use crate::{VersionConflictDetails, VersionedMutationError};

/// Outcome of `archive_document` or `restore_document`.
#[derive(Debug, Clone)]
pub struct DocumentArchiveStateResult {
    pub id: DocumentUuid,
    pub space: SpaceName,
    pub title: String,
    pub version: i32,
    pub archived_at: Option<Timestamp>,
    pub changed: bool,
}

/// Outcome of `bulk_archive_documents`.
#[derive(Debug, Clone)]
pub struct BulkArchiveResult {
    pub archived_ids: Vec<DocumentUuid>,
    pub already_archived_ids: Vec<DocumentUuid>,
    pub skipped_ids: Vec<DocumentUuid>,
}

/// Why a version-checked edit matched no row. Only a version conflict is returned as `Ok`, so the
/// caller can add its own recovery advice.
pub(super) async fn refused_edit(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    expected_version: i32,
) -> Result<VersionConflictDetails, AppError> {
    let row = fetch_document_diag(tx, document_id).await?;
    if row.get::<i16, _>("my_access") < 2 {
        return Err(AppError::tool(
            ErrorCode::WriteAccessDenied,
            "You only have read access to this document and cannot edit it.",
        ));
    }
    if row.opt_timestamp("archived_at").is_some() {
        return Err(AppError::tool(
            ErrorCode::DocumentArchived,
            "Document is archived and cannot be edited directly.",
        ));
    }
    Ok(version_conflict(expected_version, &row))
}

async fn fetch_document_diag(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
) -> Result<sqlx::postgres::PgRow, AppError> {
    sqlx::query(
        "SELECT id, space, title, version, archived_at, updated_at,
                context.person_name(updated_by) AS updated_by,
                context.my_document_access(id) AS my_access
         FROM context.documents WHERE id = $1::uuid",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Document not found."))
}

fn version_conflict(expected_version: i32, row: &sqlx::postgres::PgRow) -> VersionConflictDetails {
    VersionConflictDetails {
        expected_version,
        current_version: row.get("version"),
        updated_by: row.get("updated_by"),
        updated_at: row.timestamp("updated_at"),
    }
}

fn version_conflict_err(expected_version: i32, row: &sqlx::postgres::PgRow) -> AppError {
    version_conflict(expected_version, row).into_app_error(None)
}

fn map_archive_row(
    row: &sqlx::postgres::PgRow,
    changed: bool,
) -> Result<DocumentArchiveStateResult, AppError> {
    Ok(DocumentArchiveStateResult {
        id: row.entity_uuid("id")?,
        space: row.validated("space")?,
        title: row.get("title"),
        version: row.get("version"),
        archived_at: row.opt_timestamp("archived_at"),
        changed,
    })
}

fn check_archive_diag(
    row: &sqlx::postgres::PgRow,
    archive: bool,
    expected_version: i32,
    owner_msg: &'static str,
) -> Result<Option<DocumentArchiveStateResult>, AppError> {
    if row.get::<i16, _>("my_access") < 3 {
        return Err(AppError::tool(ErrorCode::OwnerAccessRequired, owner_msg));
    }
    let archived_at: Option<Timestamp> = row.opt_timestamp("archived_at");
    if archive == archived_at.is_some() {
        return Ok(Some(map_archive_row(row, false)?));
    }
    if row.get::<i32, _>("version") != expected_version {
        return Err(version_conflict_err(expected_version, row));
    }
    Ok(None)
}

/// Soft-archive (`archive = true`) or restore (`archive = false`) a single document with owner check,
/// idempotency, and optimistic version lock.
pub async fn set_document_archived(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
    expected_version: i32,
    archive: bool,
) -> Result<DocumentArchiveStateResult, VersionedMutationError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let (owner_msg, update_sql) = if archive {
                    (
                        "Only a document owner can archive a document.",
                        "UPDATE context.documents SET archived_at = now()
                         WHERE id = $1::uuid AND version = $2::integer AND archived_at IS NULL
                         RETURNING id, space, title, version, archived_at",
                    )
                } else {
                    (
                        "Only a document owner can restore a document.",
                        "UPDATE context.documents SET archived_at = NULL
                         WHERE id = $1::uuid AND version = $2::integer AND archived_at IS NOT NULL
                         RETURNING id, space, title, version, archived_at",
                    )
                };

                // Plain SELECT first so read-only / non-owner callers get OwnerAccessRequired (403).
                let existing = fetch_document_diag(tx, document_id).await?;
                if let Some(noop) =
                    check_archive_diag(&existing, archive, expected_version, owner_msg)?
                {
                    return Ok(noop);
                }

                let updated = sqlx::query(update_sql)
                    .bind(document_id.as_uuid())
                    .bind(expected_version)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                if let Some(row) = updated {
                    return map_archive_row(&row, true);
                }

                // Diagnostic re-check on concurrent modification
                let recheck = fetch_document_diag(tx, document_id).await?;
                if let Some(noop) =
                    check_archive_diag(&recheck, archive, expected_version, owner_msg)?
                {
                    return Ok(noop);
                }
                Err(version_conflict_err(expected_version, &recheck))
            })
        })
        .await
        .map_err(VersionedMutationError::from_tx_error)?;
    if out.changed {
        if archive {
            pools.wake_embeddings();
        } else {
            pools.wake_file_indexing();
        }
    }
    Ok(out)
}

/// Bulk-archive caller-owned documents in canonical `ORDER BY id ASC` lock order without leaking
/// non-owned or hidden document existence, and without locking already-archived rows.
pub async fn bulk_archive_documents(
    pools: &DbPools,
    ctx: &TxContext,
    dedup_ids: Vec<DocumentUuid>,
    sort_output: bool,
) -> Result<BulkArchiveResult, AppError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT first so already-archived rows are classified without acquiring
                // row locks and non-owned/invisible rows remain indistinguishable.
                let owned_rows = sqlx::query(
                    "SELECT id, archived_at IS NOT NULL AS is_archived
                     FROM context.documents
                     WHERE id = ANY($1::uuid[]) AND context.my_document_access(id) = 3
                     ORDER BY id ASC",
                )
                .bind(to_raw_uuids(&dedup_ids))
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let (archived_rows, active_rows): (Vec<_>, Vec<_>) = owned_rows
                    .iter()
                    .partition(|row| row.get::<bool, _>("is_archived"));
                let to_archive: Vec<DocumentUuid> = active_rows
                    .iter()
                    .map(|row| row.entity_uuid("id"))
                    .collect::<Result<Vec<_>, AppError>>()?;
                let mut already_archived_set: HashSet<DocumentUuid> = archived_rows
                    .iter()
                    .map(|row| row.entity_uuid("id"))
                    .collect::<Result<HashSet<_>, AppError>>()?;

                let archived_set: HashSet<DocumentUuid> = if !to_archive.is_empty() {
                    // Lock and archive strictly active caller-owned candidates in canonical `id ASC` order.
                    let updated: HashSet<DocumentUuid> = sqlx::query(
                        "WITH locked AS (
                           SELECT id
                           FROM context.documents
                           WHERE id = ANY($1::uuid[])
                             AND archived_at IS NULL
                             AND context.my_document_access(id) = 3
                           ORDER BY id ASC
                           FOR UPDATE
                         )
                         UPDATE context.documents i
                         SET archived_at = now()
                         FROM locked
                         WHERE i.id = locked.id
                         RETURNING i.id",
                    )
                    .bind(to_raw_uuids(&to_archive))
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .into_iter()
                    .map(|r| r.entity_uuid("id"))
                    .collect::<Result<HashSet<_>, AppError>>()?;

                    // Re-classify any candidate missed due to a concurrent archive or ownership change.
                    let missed: Vec<DocumentUuid> = to_archive
                        .into_iter()
                        .filter(|id| !updated.contains(id))
                        .collect();
                    if !missed.is_empty() {
                        let recheck = sqlx::query(
                            "SELECT id
                             FROM context.documents
                             WHERE id = ANY($1::uuid[])
                               AND archived_at IS NOT NULL
                               AND context.my_document_access(id) = 3",
                        )
                        .bind(to_raw_uuids(&missed))
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .into_iter()
                        .map(|r| r.entity_uuid::<DocumentUuid>("id"))
                        .collect::<Result<Vec<_>, AppError>>()?;
                        already_archived_set.extend(recheck);
                    }

                    updated
                } else {
                    HashSet::new()
                };

                let mut archived_ids = Vec::with_capacity(archived_set.len());
                let mut already_archived_ids = Vec::with_capacity(already_archived_set.len());
                let mut skipped_ids = Vec::new();
                dedup_ids.into_iter().for_each(|id| {
                    if archived_set.contains(&id) {
                        archived_ids.push(id);
                    } else if already_archived_set.contains(&id) {
                        already_archived_ids.push(id);
                    } else {
                        skipped_ids.push(id);
                    }
                });
                if sort_output {
                    archived_ids.sort();
                    already_archived_ids.sort();
                    skipped_ids.sort();
                }

                Ok(BulkArchiveResult {
                    archived_ids,
                    already_archived_ids,
                    skipped_ids,
                })
            })
        })
        .await?;
    if !out.archived_ids.is_empty() {
        pools.wake_embeddings();
    }
    Ok(out)
}
