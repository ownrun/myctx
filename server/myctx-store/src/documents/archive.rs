//! Archive and restore documents, and explain why a version-checked change was refused.
use std::collections::HashSet;

use jiff::Timestamp;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, to_raw_uuids};
use myctx_types::{AuthScope, RecordKind, RecordLevel, RecordUuid, SpaceName};
use sqlx::postgres::PgRow;
use sqlx::{Postgres, Row, Transaction};

use crate::sharing::{AttachedRecord, check_assistant, own_attached, with_attached};
use crate::{VersionConflictDetails, VersionedMutationError, check_revision};

/// Outcome of `archive_document` or `restore_document`.
#[derive(Debug, Clone)]
pub struct DocumentArchiveStateResult {
    pub id: RecordUuid,
    pub space: SpaceName,
    pub title: String,
    pub revision: i32,
    pub archived_at: Option<Timestamp>,
    pub changed: bool,
    /// Attached files that the caller could restore too, after a document was restored.
    pub files_archived: Vec<AttachedRecord>,
    /// Attached files that stay after an archive.
    pub files_not_archived: Vec<AttachedRecord>,
}

/// Outcome of `bulk_archive_documents`.
#[derive(Debug, Clone)]
pub struct BulkArchiveResult {
    pub archived_ids: Vec<RecordUuid>,
    pub already_archived_ids: Vec<RecordUuid>,
    pub skipped_ids: Vec<RecordUuid>,
}

/// Check that the caller may edit an active record at the revision they have seen, and return what it holds now.
/// The change itself checks again under its lock.
pub(crate) async fn check_edit(
    tx: &mut Transaction<'_, Postgres>,
    id: RecordUuid,
    expected_revision: i32,
) -> Result<PgRow, AppError> {
    let row = lock_record(tx, id).await?;
    if row.get::<i16, _>("my_access") < 2 {
        return Err(AppError::tool(
            ErrorCode::WriteAccessDenied,
            "You only have read access and cannot edit it.",
        ));
    }
    if !row.get::<bool, _>("may_write") {
        return Err(AppError::insufficient_scope(
            match row.validated("kind")? {
                RecordKind::Document => &[AuthScope::ContextRead, AuthScope::ContextWrite],
                RecordKind::File => &[AuthScope::VaultRead, AuthScope::VaultWrite],
            },
        ));
    }
    // An approval does not work for it, so do not send the assistant to ask.
    if row.opt_timestamp("archived_at").is_some() {
        return Err(AppError::tool(
            ErrorCode::DocumentArchived,
            "It is archived and cannot be edited directly.",
        ));
    }
    if !row.get::<bool, _>("may_edit") {
        return Err(AppError::approval_required(&[id], RecordLevel::Edit));
    }
    if row.get::<i32, _>("revision") != expected_revision {
        return Err(version_conflict_err(expected_revision, &row));
    }
    Ok(row)
}

/// Wait for others who change the record, so that the answer still holds for the next statement. An assistant that needs
/// an approval gets no lock here, only in the function that saves.
pub(super) async fn lock_record(
    tx: &mut Transaction<'_, Postgres>,
    id: RecordUuid,
) -> Result<PgRow, AppError> {
    sqlx::query("SELECT FROM context.records WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id.as_uuid())
        .execute(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    fetch_document_diag(tx, id).await
}

async fn fetch_document_diag(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
) -> Result<PgRow, AppError> {
    sqlx::query(
        "SELECT id, kind, space, title, tags, starts_on, ends_on, sensitive, revision, archived_at, updated_at,
                context.has_scope(CASE kind WHEN 'file' THEN 'vault:write' ELSE 'context:write' END) AS may_write,
                context.may_edit(id) AS may_edit,
                context.person_name(updated_by) AS updated_by,
                context.my_record_access(id) AS my_access
         FROM context.records WHERE id = $1::uuid",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Not found."))
}

fn version_conflict_err(expected_revision: i32, row: &PgRow) -> AppError {
    VersionConflictDetails {
        expected_revision,
        current_revision: row.get("revision"),
        updated_by: row.get("updated_by"),
        updated_at: row.timestamp("updated_at"),
    }
    .into_app_error(None)
}

fn map_archive_row(row: &PgRow, changed: bool) -> Result<DocumentArchiveStateResult, AppError> {
    Ok(DocumentArchiveStateResult {
        id: row.entity_uuid("id")?,
        space: row.validated("space")?,
        title: row.get("title"),
        revision: row.get("revision"),
        archived_at: row.opt_timestamp("archived_at"),
        changed,
        files_archived: Vec::new(),
        files_not_archived: Vec::new(),
    })
}

fn check_archive_diag(
    row: &PgRow,
    archive: bool,
    expected_revision: i32,
    owner_msg: &'static str,
) -> Result<Option<DocumentArchiveStateResult>, AppError> {
    if row.get::<i16, _>("my_access") < 3 {
        return Err(AppError::tool(ErrorCode::OwnerAccessRequired, owner_msg));
    }
    let archived_at: Option<Timestamp> = row.opt_timestamp("archived_at");
    if archive == archived_at.is_some() {
        return Ok(Some(map_archive_row(row, false)?));
    }
    if row.get::<i32, _>("revision") != expected_revision {
        return Err(version_conflict_err(expected_revision, row));
    }
    Ok(None)
}

/// Archive (`archive = true`) or restore (`archive = false`) one document or file with owner check,
/// idempotency, and optimistic version lock. Attached files can change with their document.
pub async fn set_document_archived(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: RecordUuid,
    expected_revision: i32,
    archive: bool,
    also: Vec<(RecordUuid, i32)>,
) -> Result<DocumentArchiveStateResult, VersionedMutationError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                archive_records(tx, document_id, expected_revision, archive, &also).await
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

pub(crate) async fn archive_records(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
    expected_revision: i32,
    archive: bool,
    also: &[(RecordUuid, i32)],
) -> Result<DocumentArchiveStateResult, AppError> {
    let records = with_attached(tx, document_id, expected_revision, also).await?;
    let (mut out, mut changed) = (None, false);
    for (id, revision) in records {
        let result = archive_record(tx, id, revision, archive).await?;
        changed |= result.changed;
        if id == document_id {
            out = Some(result);
        }
    }
    let mut out = out.ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Not found."))?;
    if changed && !out.changed {
        check_revision(tx, document_id, expected_revision).await?;
    }
    let mut left = own_attached(tx, document_id).await?;
    left.retain(|file| file.archived != archive);
    if archive {
        out.files_not_archived = left;
    } else {
        out.files_archived = left;
    }
    out.changed = changed;
    Ok(out)
}

async fn archive_record(
    tx: &mut Transaction<'_, Postgres>,
    document_id: RecordUuid,
    expected_revision: i32,
    archive: bool,
) -> Result<DocumentArchiveStateResult, AppError> {
    let (owner_msg, update_sql) = if archive {
        (
            "Only an owner can archive it.",
            "UPDATE context.records SET archived_at = now()
             WHERE id = $1::uuid AND revision = $2::integer AND archived_at IS NULL
             RETURNING id, space, title, revision, archived_at",
        )
    } else {
        (
            "Only an owner can restore it.",
            "UPDATE context.records SET archived_at = NULL
             WHERE id = $1::uuid AND revision = $2::integer AND archived_at IS NOT NULL
             RETURNING id, space, title, revision, archived_at",
        )
    };

    // Plain SELECT first so read-only / non-owner callers get OwnerAccessRequired (403).
    let existing = fetch_document_diag(tx, document_id).await?;
    if let Some(noop) = check_archive_diag(&existing, archive, expected_revision, owner_msg)? {
        return Ok(noop);
    }
    match check_assistant(tx, document_id, false).await {
        // Archiving only takes a record away, so an assistant may do it with a sensitive one too.
        Err(err) if archive && err.code() == ErrorCode::PersonRequired => {}
        checked => checked?,
    }

    let updated = sqlx::query(update_sql)
        .bind(document_id.as_uuid())
        .bind(expected_revision)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

    if let Some(row) = updated {
        return map_archive_row(&row, true);
    }

    // Diagnostic re-check on concurrent modification
    let recheck = fetch_document_diag(tx, document_id).await?;
    if let Some(noop) = check_archive_diag(&recheck, archive, expected_revision, owner_msg)? {
        return Ok(noop);
    }
    Err(version_conflict_err(expected_revision, &recheck))
}

/// Bulk-archive caller-owned documents in canonical `ORDER BY id ASC` lock order without leaking
/// non-owned or hidden document existence, and without locking already-archived rows.
pub async fn bulk_archive_documents(
    pools: &DbPools,
    ctx: &TxContext,
    dedup_ids: Vec<RecordUuid>,
    sort_output: bool,
) -> Result<BulkArchiveResult, AppError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT first so already-archived rows are classified without acquiring
                // row locks and non-owned/invisible rows remain indistinguishable.
                let owned_rows = sqlx::query(
                    "SELECT id, archived_at IS NOT NULL AS is_archived
                     FROM context.records
                     WHERE id = ANY($1::uuid[]) AND context.my_record_access(id) = 3
                     ORDER BY id ASC",
                )
                .bind(to_raw_uuids(&dedup_ids))
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let (archived_rows, active_rows): (Vec<_>, Vec<_>) = owned_rows
                    .iter()
                    .partition(|row| row.get::<bool, _>("is_archived"));
                let to_archive: Vec<RecordUuid> = active_rows
                    .iter()
                    .map(|row| row.entity_uuid("id"))
                    .collect::<Result<Vec<_>, AppError>>()?;
                let mut already_archived_set: HashSet<RecordUuid> = archived_rows
                    .iter()
                    .map(|row| row.entity_uuid("id"))
                    .collect::<Result<HashSet<_>, AppError>>()?;

                let archived_set: HashSet<RecordUuid> = if !to_archive.is_empty() {
                    // Lock and archive strictly active caller-owned candidates in canonical `id ASC` order.
                    let updated: HashSet<RecordUuid> = sqlx::query(
                        "WITH locked AS (
                           SELECT id
                           FROM context.records
                           WHERE id = ANY($1::uuid[])
                             AND archived_at IS NULL
                             AND context.my_record_access(id) = 3
                           ORDER BY id ASC
                           FOR UPDATE
                         )
                         UPDATE context.records i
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
                    let missed: Vec<RecordUuid> = to_archive
                        .into_iter()
                        .filter(|id| !updated.contains(id))
                        .collect();
                    if !missed.is_empty() {
                        let recheck = sqlx::query(
                            "SELECT id
                             FROM context.records
                             WHERE id = ANY($1::uuid[])
                               AND archived_at IS NOT NULL
                               AND context.my_record_access(id) = 3",
                        )
                        .bind(to_raw_uuids(&missed))
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .into_iter()
                        .map(|r| r.entity_uuid::<RecordUuid>("id"))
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
