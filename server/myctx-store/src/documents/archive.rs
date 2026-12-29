//! Archive and restore documents, and explain why a version-checked change was refused.
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_core::db::DbPools;
use myctx_core::tx::UserTx;
use myctx_core::{RowTimestamp, RowValidated, from_sqlx};
use myctx_types::{AuthScope, RecordKind, RecordLevel, RecordUuid};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::VersionConflictDetails;
use crate::sharing::{
    AttachedRecord, ChangedRecords, RecordChange, RecordsToChange, check_assistant, check_seen,
    lock_owned, own_attached_in_tx,
};

/// Check that the caller may edit an active record at the revision they have seen, and return what it holds now.
/// The change itself checks again under its lock.
pub(crate) async fn check_edit(
    tx: &mut UserTx,
    id: RecordUuid,
    expected_revision: i32,
) -> Result<PgRow, ServiceError> {
    let row = lock_record(tx, id).await?;
    if row.get::<i16, _>("my_access") < 2 {
        return Err(ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            "You only have read access and cannot edit it.",
        ));
    }
    if !row.get::<bool, _>("may_write") {
        return Err(ServiceError::insufficient_scope(
            match row.validated("kind")? {
                RecordKind::Document => &[AuthScope::ContextRead, AuthScope::ContextWrite],
                RecordKind::File => &[AuthScope::VaultRead, AuthScope::VaultWrite],
            },
        ));
    }
    // An approval does not work for it, so do not send the assistant to ask.
    if row.opt_timestamp("archived_at").is_some() {
        return Err(ServiceError::tool(
            ErrorCode::DocumentArchived,
            "It is archived and cannot be edited directly.",
        ));
    }
    if !row.get::<bool, _>("may_edit") {
        return Err(ServiceError::approval_required(&[id], RecordLevel::Edit));
    }
    if row.get::<i32, _>("revision") != expected_revision {
        return Err(version_conflict_err(expected_revision, &row));
    }
    Ok(row)
}

/// Wait for others who change the record, so that the answer still holds for the next statement. An assistant that needs
/// an approval gets no lock here, only in the function that saves.
pub(super) async fn lock_record(tx: &mut UserTx, id: RecordUuid) -> Result<PgRow, ServiceError> {
    sqlx::query("SELECT FROM context.records WHERE id = $1 FOR NO KEY UPDATE")
        .bind(id.as_uuid())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    fetch_document_diag(tx, id).await
}

async fn fetch_document_diag(
    tx: &mut UserTx,
    document_id: RecordUuid,
) -> Result<PgRow, ServiceError> {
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
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Not found."))
}

fn version_conflict_err(expected_revision: i32, row: &PgRow) -> ServiceError {
    VersionConflictDetails {
        expected_revision,
        current_revision: row.get("revision"),
        updated_by: row.get("updated_by"),
        updated_at: row.timestamp("updated_at"),
    }
    .into_app_error(None)
}

/// Archive or restore records, all or none, as an owner of each. The files that are left out are those on the records
/// that could follow.
pub async fn archive_records(
    pools: &DbPools,
    caller: &Caller,
    records: RecordsToChange,
    archive: bool,
) -> Result<ChangedRecords<AttachedRecord>, ServiceError> {
    let out = pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { archive_records_in_tx(tx, &records, archive).await })
        })
        .await?;
    if out.changed() {
        if archive {
            pools.wake_embeddings();
        } else {
            pools.wake_file_indexing();
        }
    }
    Ok(out)
}

pub(crate) async fn archive_records_in_tx(
    tx: &mut UserTx,
    records: &RecordsToChange,
    archive: bool,
) -> Result<ChangedRecords<AttachedRecord>, ServiceError> {
    let owned = lock_owned(tx, records).await?;
    if owned.iter().any(|record| record.archived != archive) {
        check_seen(&owned)?;
    }
    let mut changes = Vec::with_capacity(owned.len());
    // One after the other, because of two restored records with the same key only one can keep it.
    for record in &owned {
        let changed = record.archived != archive;
        let revision = if changed {
            archive_record(tx, record.id, archive).await?
        } else {
            record.revision
        };
        changes.push(RecordChange {
            id: record.id,
            revision,
            changed,
        });
    }
    let ids: Vec<_> = records.keys().copied().collect();
    let mut files_left_out = own_attached_in_tx(tx, &ids).await?;
    files_left_out.retain(|file| file.archived != archive);
    Ok(ChangedRecords {
        records: changes,
        files_left_out,
    })
}

/// Returns the new revision.
async fn archive_record(
    tx: &mut UserTx,
    id: RecordUuid,
    archive: bool,
) -> Result<i32, ServiceError> {
    match check_assistant(tx, id, false).await {
        // Archiving only takes a record away, so an assistant may do it with a sensitive one too.
        Err(err) if archive && err.code() == ErrorCode::PersonRequired => {}
        checked => checked?,
    }
    sqlx::query_scalar(
        "UPDATE context.records SET archived_at = CASE WHEN $2 THEN now() END WHERE id = $1 RETURNING revision",
    )
    .bind(id.as_uuid())
    .bind(archive)
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)
}
