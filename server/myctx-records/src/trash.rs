//! Deleted records and versions, which only their owners reach in the console.
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_access::circles::require_document_owner;
use myctx_access::readers::who_can_open_in_tx;
use myctx_access::rights::{RecordsToChange, check_assistant_all, check_seen, read_owned};
use myctx_access::sharing::{FileLeftOut, RecordName};
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_transactions::tx::UserTx;
use myctx_transactions::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
use myctx_types::{RecordKind, RecordPrefix, RecordUuid, SpaceName, VersionUuid};
use sqlx::Row;
use uuid::Uuid;

use crate::Records;

#[derive(Debug, Clone)]
pub struct TrashEntry {
    pub record_id: RecordUuid,
    /// Missing if the whole record was deleted.
    pub version_id: Option<VersionUuid>,
    pub version: Option<i32>,
    pub kind: RecordKind,
    pub title: String,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub deleted_at: Option<Timestamp>,
    pub deleted_by: String,
    pub purge_at: Timestamp,
    /// Somebody else owns it too, so it cannot be deleted for good before that.
    pub other_owners: bool,
}

/// What should be gone for good but is not, for example because the maintenance job does not run.
#[derive(Debug, Clone)]
pub struct OverdueTrash {
    pub records: i64,
    pub versions: i64,
    pub since: Option<Timestamp>,
}

pub async fn list(
    Records { pools, .. }: &Records,
    caller: &Caller,
) -> Result<(Vec<TrashEntry>, OverdueTrash), ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let entries = sqlx::query("SELECT * FROM context.my_trash()")
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .into_iter()
        .map(|row| {
            Ok(TrashEntry {
                record_id: row.entity_uuid("record_id")?,
                version_id: row.opt_entity_uuid("version_id")?,
                version: row.get("version"),
                kind: row.validated("kind")?,
                title: row.get("title"),
                space: row.validated("space")?,
                prefix: row.validated("prefix")?,
                deleted_at: row.opt_timestamp("deleted_at"),
                deleted_by: row.get("deleted_by"),
                purge_at: row.timestamp("purge_at"),
                other_owners: row.get("other_owners"),
            })
        })
        .collect::<Result<_, ServiceError>>()?;
    let overdue = sqlx::query("SELECT * FROM context.my_overdue_trash()")
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    let overdue = OverdueTrash {
        records: overdue.get("records"),
        versions: overdue.get("versions"),
        since: overdue.opt_timestamp("since"),
    };
    Ok((entries, overdue))
}

/// Until when the caller can restore this deleted record. Only its owners in the console get an answer.
pub async fn restorable_until(
    Records { pools, .. }: &Records,
    caller: &Caller,
    id: RecordUuid,
) -> Result<Option<Timestamp>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let found = sqlx::query(
        "SELECT purge_at FROM context.my_trash() WHERE record_id = $1 AND version_id IS NULL",
    )
    .bind(id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(found.map(|row| row.timestamp("purge_at")))
}

/// The files on these documents that stay when the documents are deleted, as far as the caller can see them.
pub(crate) async fn attached_in_tx(
    tx: &mut UserTx,
    documents: &[RecordUuid],
) -> Result<Vec<FileLeftOut>, ServiceError> {
    sqlx::query(
        "SELECT r.id, r.title, r.sensitive, r.archived_at FROM context.records r
         WHERE r.id <> ALL($1) AND r.deleted_at IS NULL AND EXISTS (
           SELECT FROM context.record_links l
           WHERE l.to_id = r.id AND l.from_id = ANY($1) AND l.relation = 'attachment')
         ORDER BY lower(r.title), r.id",
    )
    .bind(to_raw_uuids(documents))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .iter()
    .map(|row| {
        Ok(FileLeftOut {
            file: RecordName {
                id: row.entity_uuid("id")?,
                title: row.get("title"),
                sensitive: row.get("sensitive"),
            },
            archived_at: row.opt_timestamp("archived_at"),
            cannot_change: false,
        })
    })
    .collect()
}

/// The titles of the other documents that these files are on, as far as the caller can see them.
pub(crate) async fn documents_with_in_tx(
    tx: &mut UserTx,
    files: &[RecordUuid],
) -> Result<Vec<String>, ServiceError> {
    sqlx::query_scalar(
        "SELECT r.title FROM context.records r
         WHERE r.id <> ALL($1) AND r.deleted_at IS NULL AND EXISTS (
           SELECT FROM context.record_links l
           WHERE l.from_id = r.id AND l.to_id = ANY($1) AND l.relation = 'attachment')
         ORDER BY lower(r.title), r.id",
    )
    .bind(to_raw_uuids(files))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// Lock what a deletion changes, before anything of it is read.
pub(crate) async fn lock_to_delete(
    tx: &mut UserTx,
    ids: &[RecordUuid],
) -> Result<(), ServiceError> {
    sqlx::query("SELECT context.lock_to_delete($1)")
        .bind(to_raw_uuids(ids))
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Delete records, all or none, after [`lock_to_delete`]. Returns when they will be gone for good.
pub(crate) async fn delete_in_tx(
    tx: &mut UserTx,
    records: &RecordsToChange,
    days: u16,
) -> Result<Timestamp, ServiceError> {
    let owned = read_owned(tx, records).await?;
    check_seen(&owned)?;
    let mut purge_at = Timestamp::now();
    for record in owned {
        purge_at = move_to_trash(tx, record.id, record.revision, days, None).await?;
    }
    Ok(purge_at)
}

/// Whether an assistant may ask the person to delete these. PostgreSQL never lets it do that itself.
pub async fn check_ask_to_delete(
    Records { pools, .. }: &Records,
    caller: &Caller,
    records: &RecordsToChange,
) -> Result<(), ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let owned = read_owned(tx, records).await?;
    check_assistant_all(tx, &owned, false, |_| true).await
}

/// Delete one earlier version of a record. Returns when it will be gone for good.
pub(crate) async fn delete_version_in_tx(
    tx: &mut UserTx,
    id: RecordUuid,
    expected_revision: i32,
    days: u16,
    version: i32,
) -> Result<Timestamp, ServiceError> {
    require_document_owner(tx, id, "Only an owner can delete it.", None).await?;
    let version: Uuid = sqlx::query_scalar(
        "SELECT version_id FROM context.record_history WHERE record_id = $1 AND version = $2",
    )
    .bind(id.as_uuid())
    .bind(version)
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Version not found."))?;
    move_to_trash(tx, id, expected_revision, days, Some(version)).await
}

async fn move_to_trash(
    tx: &mut UserTx,
    id: RecordUuid,
    expected_revision: i32,
    days: u16,
    version: Option<Uuid>,
) -> Result<Timestamp, ServiceError> {
    let row = sqlx::query("SELECT context.move_to_trash($1, $2, $3, $4) AS purge_at")
        .bind(id.as_uuid())
        .bind(expected_revision)
        .bind(i32::from(days))
        .bind(version)
        .fetch_one(&mut **tx)
        .await
        .map_err(|err| not_there(err, "There is no such earlier version."))?;
    Ok(row.timestamp("purge_at"))
}

/// PostgreSQL refuses in the same way what is not there and what belongs to someone else.
fn not_there(err: sqlx::Error, message: &'static str) -> ServiceError {
    match from_sqlx(err) {
        ServiceError::Tool {
            code: ErrorCode::SpaceAccessDenied,
            ..
        } => ServiceError::tool(ErrorCode::NotFound, message),
        other => other,
    }
}

/// Restore a record, or one version, from the trash. Returns the revision of the record.
pub async fn restore(
    Records { pools, signals, .. }: &Records,
    caller: &Caller,
    id: RecordUuid,
    version: Option<VersionUuid>,
) -> Result<i32, ServiceError> {
    let revision = pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { restore_in_tx(tx, id, version).await })
        })
        .await?;
    signals.wake_file_indexing();
    Ok(revision)
}

async fn restore_in_tx(
    tx: &mut UserTx,
    id: RecordUuid,
    version: Option<VersionUuid>,
) -> Result<i32, ServiceError> {
    sqlx::query_scalar("SELECT context.restore_from_trash($1, $2)")
        .bind(id.as_uuid())
        .bind(version.map(VersionUuid::into_uuid))
        .fetch_one(&mut **tx)
        .await
        .map_err(|err| not_there(err, "It is not in your trash."))
}

/// Who can open a record, or one version of it, after a restore from the trash. It restores it and undoes that, so the
/// database decides who may do this and whose names they see.
pub async fn who_can_open_restored(
    Records { pools, .. }: &Records,
    caller: &Caller,
    id: RecordUuid,
    version: Option<VersionUuid>,
) -> Result<String, ServiceError> {
    // Nothing commits this transaction, so it is undone.
    let mut tx = pools.begin_write_tx(caller).await?;
    let _ = restore_in_tx(&mut tx, id, version).await?;
    let replaced_at = match version {
        Some(version) => {
            sqlx::query("SELECT replaced_at FROM context.record_versions WHERE id = $1")
                .bind(version.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(from_sqlx)?
                .opt_timestamp("replaced_at")
        }
        None => None,
    };
    let line = who_can_open_in_tx(&mut tx, id, replaced_at).await?;
    tx.rollback().await.map_err(from_sqlx)?;
    Ok(line)
}

/// Delete a record or version in the trash for good, if it has been there since the caller saw it with this
/// `purge_at`. The contents go with the next `myctx gc`.
pub async fn delete_now(
    Records { pools, .. }: &Records,
    caller: &Caller,
    id: RecordUuid,
    version: Option<VersionUuid>,
    purge_at: Timestamp,
) -> Result<(), ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query("SELECT context.delete_now($1, $2, $3)")
                    .bind(id.as_uuid())
                    .bind(purge_at.to_sqlx())
                    .bind(version.map(VersionUuid::into_uuid))
                    .execute(&mut **tx)
                    .await
                    .map_err(|err| not_there(err, "It is not in your trash."))?;
                Ok(())
            })
        })
        .await
}
