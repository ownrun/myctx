//! Archive and restore records, and check that an edit is allowed and based on the current version.
use myctx_caller::{Caller, ServiceError};
use myctx_types::RecordUuid;

use crate::Database;
use crate::access::rights::{
    ChangedRecords, RecordsToChange, check_assistant_all, check_seen, lock_owned,
};
use crate::from_sqlx;
use crate::records::files::{AttachedRecord, own_attached_in_tx};
use crate::tx::UserTx;

/// Archive or restore records, all or none, as an owner of each. The files that are left out are those on the records
/// that could follow.
pub async fn archive_records(
    Database { pools, .. }: &Database,
    caller: &Caller,
    records: RecordsToChange,
    archive: bool,
) -> Result<ChangedRecords<AttachedRecord>, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { archive_records_in_tx(tx, &records, archive).await })
        })
        .await
}

async fn archive_records_in_tx(
    tx: &mut UserTx,
    records: &RecordsToChange,
    archive: bool,
) -> Result<ChangedRecords<AttachedRecord>, ServiceError> {
    let owned = lock_owned(tx, records).await?;
    if owned.iter().any(|record| record.archived != archive) {
        check_seen(&owned)?;
    }
    // Neither changes who can open a record, so an assistant may do it with a sensitive one too.
    check_assistant_all(tx, &owned, false, |_| false).await?;
    let mut changes = Vec::with_capacity(owned.len());
    // One after the other, because of two restored records with the same key only one can keep it.
    for record in &owned {
        let revision = if record.archived == archive {
            None
        } else {
            Some(archive_record(tx, record.id, archive).await?)
        };
        changes.push(record.after(revision));
    }
    let ids: Vec<_> = records.keys().copied().collect();
    let mut files_left_out = own_attached_in_tx(tx, &ids).await?;
    files_left_out.retain(|file| file.archived_at.is_some() != archive);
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
    sqlx::query_scalar(
        "UPDATE context.records SET archived_at = CASE WHEN $2 THEN now() END WHERE id = $1 RETURNING revision",
    )
    .bind(id.as_uuid())
    .bind(archive)
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)
}
