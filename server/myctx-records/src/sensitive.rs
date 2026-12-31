//! Make records sensitive or ordinary, together with their texts.
use std::collections::BTreeMap;

use myctx_access::rights::{
    ChangedRecords, OwnedRecord, RecordChange, RecordsToChange, check_assistant_all, check_seen,
    lock_owned,
};
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_sealing::Keys;
use myctx_transactions::tx::UserTx;
use myctx_transactions::{RowEntityUuid, from_sqlx, to_raw_uuids};
use myctx_types::RecordUuid;
use sqlx::Row;

use crate::Records;
use crate::files::{AttachedRecord, own_attached_in_tx};
use crate::texts::{RowSealed as _, key_error, text};

/// Make records sensitive or ordinary, all or none, as an owner of each. An assistant can only make them sensitive.
/// The files that are left out are those on the records that stay ordinary.
pub async fn set_sensitive(
    Records {
        pools,
        keys,
        signals,
    }: &Records,
    caller: &Caller,
    records: &RecordsToChange,
    sensitive: bool,
) -> Result<ChangedRecords<AttachedRecord>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let changes = set_sensitive_in_tx(&mut tx, records, sensitive, keys).await?;
    let mut files_left_out = Vec::new();
    if sensitive {
        let ids: Vec<_> = records.keys().copied().collect();
        files_left_out = own_attached_in_tx(&mut tx, &ids).await?;
        files_left_out.retain(|file| !file.record.sensitive);
    }
    tx.commit().await.map_err(from_sqlx)?;
    if !sensitive {
        signals.wake_file_indexing();
    }
    Ok(ChangedRecords {
        records: changes,
        files_left_out,
    })
}

/// [`set_sensitive`] in the transaction of the caller.
pub async fn set_sensitive_in_tx(
    tx: &mut UserTx,
    records: &RecordsToChange,
    sensitive: bool,
    keys: &Keys,
) -> Result<Vec<RecordChange>, ServiceError> {
    let records = lock_owned(tx, records).await?;
    // The others are like this already, and an assistant may not change what is sensitive.
    let (ids, revisions): (Vec<_>, Vec<_>) = records
        .iter()
        .filter(|record| record.sensitive != sensitive)
        .map(|record| (record.id, record.revision))
        .unzip();
    if !ids.is_empty() {
        check_seen(&records)?;
    }
    let changes = |record: &OwnedRecord| record.sensitive != sensitive;
    check_assistant_all(tx, &records, false, changes).await?;
    if let (Some(id), Some(revision)) = (ids.first(), revisions.first()) {
        convert_texts(tx, (*id, *revision), sensitive, (&ids, &revisions), keys).await?;
    }
    let now: BTreeMap<RecordUuid, i32> =
        sqlx::query("SELECT id, revision FROM context.records WHERE id = ANY($1)")
            .bind(to_raw_uuids(&ids))
            .fetch_all(&mut **tx)
            .await
            .map_err(from_sqlx)?
            .iter()
            .map(|row| Ok((row.entity_uuid("id")?, row.get("revision"))))
            .collect::<Result<_, ServiceError>>()?;
    let changes = records.iter().map(|record| {
        if record.sensitive == sensitive {
            return Ok(record.after(None));
        }
        // The person can take a record away from the assistant meanwhile. Then nothing changes.
        let revision = now
            .get(&record.id)
            .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Not found."))?;
        Ok(record.after(Some(*revision)))
    });
    changes.collect()
}

/// Change the records together with their texts.
async fn convert_texts(
    tx: &mut UserTx,
    (first, first_revision): (RecordUuid, i32),
    sensitive: bool,
    (ids, revisions): (&[RecordUuid], &[i32]),
    keys: &Keys,
) -> Result<(), ServiceError> {
    if sensitive {
        keys.require_for_texts().map_err(key_error)?;
    }
    // PostgreSQL has no key, so the server converts the current texts and those of all versions. This locks them.
    let texts =
        sqlx::query("SELECT record_id, body, sealed FROM context.texts_to_convert($1, $2, $3)")
            .bind(to_raw_uuids(ids))
            .bind(revisions)
            .bind(sensitive)
            .fetch_all(&mut **tx)
            .await
            .map_err(from_sqlx)?
            .iter()
            .map(|row| {
                let id: RecordUuid = row.entity_uuid("record_id")?;
                let body = text(keys, id, row)?.unwrap_or_default();
                let sealed = match row.opt_sealed("sealed")? {
                    Some(sealed) => sealed,
                    None => keys.seal_text(id, &body).map_err(key_error)?,
                };
                Ok((id, body, sealed))
            })
            .collect::<Result<Vec<_>, ServiceError>>()?;
    let records: Vec<_> = texts.iter().map(|(id, ..)| id.into_uuid()).collect();
    let bodies: Vec<_> = texts
        .iter()
        .map(|(_, body, _)| body.as_ref().expose())
        .collect();
    let sealed: Vec<_> = texts.iter().map(|(.., sealed)| sealed.as_bytes()).collect();
    sqlx::query("SELECT context.set_sensitive($1, $2, $3, $4, $5, $6, $7, $8)")
        .bind(first.as_uuid())
        .bind(first_revision)
        .bind(sensitive)
        .bind(to_raw_uuids(ids))
        .bind(revisions)
        .bind(records)
        .bind(bodies)
        .bind(sealed)
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}
