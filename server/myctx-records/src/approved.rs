//! Open what an assistant may read only because the person approved it.
use myctx_access::approvals::{ApprovedRecord, read_approved};
use myctx_caller::{Caller, ServiceError};
use myctx_transactions::from_sqlx;
use myctx_types::RecordUuid;

use crate::Records;

/// Read a record with an approval that is in force, and log it.
pub async fn open_approved(
    Records { pools, .. }: &Records,
    caller: &Caller,
    id: RecordUuid,
    version: Option<i32>,
) -> Result<Option<ApprovedRecord>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let approved = read_approved(&mut tx, id, version)
        .await?
        .map(|approved| {
            approved.open(|id, text| text.open(|sealed| pools.keys().open_text(id, sealed)))
        })
        .transpose()?;
    tx.commit().await.map_err(from_sqlx)?;
    Ok(approved)
}
