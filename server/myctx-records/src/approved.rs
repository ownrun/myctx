//! Open what an assistant may read only because the person approved it.
use myctx_access::approvals::{ApprovedRecord, read_approved};
use myctx_caller::{Caller, ServiceError};
use myctx_core::db::DbPools;
use myctx_core::tx::UserTx;
use myctx_core::{Keys, from_sqlx};
use myctx_types::RecordOrVersionUuid;

/// Read a record with an approval that is in force, and log it.
pub async fn open_approved(
    pools: &DbPools,
    caller: &Caller,
    id: RecordOrVersionUuid,
    version: Option<i32>,
) -> Result<Option<ApprovedRecord>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let approved = open_approved_in_tx(&mut tx, id, version, pools.keys()).await?;
    tx.commit().await.map_err(from_sqlx)?;
    Ok(approved)
}

/// [`read_approved`] with the text.
pub(crate) async fn open_approved_in_tx(
    tx: &mut UserTx,
    id: RecordOrVersionUuid,
    version: Option<i32>,
    keys: &Keys,
) -> Result<Option<ApprovedRecord>, ServiceError> {
    let mut approved = read_approved(tx, id, version).await?;
    if let Some(record) = &mut approved
        && let Some(sealed) = record.sealed.take()
    {
        record.body = keys.open_text(record.record_id, &sealed)?;
    }
    Ok(approved)
}
