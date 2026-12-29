//! Open what an assistant may read only because the person approved it.
use myctx_access::approvals::{ApprovedRecord, read_approved};
use myctx_caller::{Caller, ServiceError};
use myctx_core::tx::UserTx;
use myctx_core::{Keys, from_sqlx};
use myctx_types::RecordOrVersionUuid;

use crate::Records;

/// Read a record with an approval that is in force, and log it.
pub async fn open_approved(
    Records { pools }: &Records,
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
    read_approved(tx, id, version)
        .await?
        .map(|approved| approved.open(|id, sealed| keys.open_text(id, sealed)))
        .transpose()
}
