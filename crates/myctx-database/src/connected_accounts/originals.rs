//! Whether somebody may see or change an item in the other system, when there is a record of it.

use std::collections::HashSet;

use myctx_caller::{Caller, ServiceError};
use myctx_types::{RecordLevel, RecordUuid};

use crate::access::approvals::use_approval;
use crate::connected_accounts::triage::deleted_imports_in_tx;
use crate::tx::UserTx;
use crate::{Database, RowEntityUuid as _, from_sqlx};

#[derive(Debug, thiserror::Error)]
pub enum OriginalError {
    /// The caller must hear the same as about an item that the other system does not have.
    #[error("the item must look as if it does not exist")]
    LooksMissing,
    #[error(transparent)]
    Service(#[from] ServiceError),
}

/// For an assistant, an item whose record is in the trash is an item that never existed. A person in the console passes.
pub async fn refuse_deleted(
    Database { pools, .. }: &Database,
    caller: &Caller,
    external_keys: &[String],
) -> Result<(), OriginalError> {
    if caller.scopes().is_console_full() {
        return Ok(());
    }
    let mut tx = pools.begin_read_tx(caller).await?;
    refuse_deleted_in_tx(&mut tx, external_keys).await?;
    Ok(tx.commit().await?)
}

/// The approval that somebody needs before they see the original of a sensitive record. Call it after the other system
/// answered. See [`require_original_in_tx`].
pub async fn require_original(
    Database { pools, .. }: &Database,
    caller: &Caller,
    saved_keys: &[String],
    files: bool,
) -> Result<(), OriginalError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    if !caller.scopes().is_console_full() {
        refuse_deleted_in_tx(&mut tx, saved_keys).await?;
    }
    require_original_in_tx(&mut tx, saved_keys, files, None).await?;
    Ok(tx.commit().await?)
}

/// The approvals that an assistant needs for all these mails at once. `mails` has the keys under which each of them can
/// be saved, and `named` those of mails that may not be there. Returns the keys of those whose record is in the trash.
/// A person in the console needs none, and may hear of the trash.
pub async fn require_originals(
    Database { pools, .. }: &Database,
    caller: &Caller,
    mails: &[Vec<String>],
    named: &[String],
) -> Result<HashSet<String>, OriginalError> {
    if caller.scopes().is_console_full() {
        return Ok(HashSet::new());
    }
    let mut tx = pools.begin_write_tx(caller).await?;
    let deleted = deleted_imports_in_tx(&mut tx, &[&mails.concat(), named].concat()).await?;
    let shown: Vec<String> = mails
        .iter()
        .filter(|keys| !keys.iter().any(|key| deleted.contains(key)))
        .flatten()
        .cloned()
        .collect();
    require_original_in_tx(&mut tx, &shown, false, None).await?;
    tx.commit().await?;
    Ok(deleted)
}

/// See [`refuse_deleted`].
pub(super) async fn refuse_deleted_in_tx(
    tx: &mut UserTx,
    external_keys: &[String],
) -> Result<(), OriginalError> {
    if deleted_imports_in_tx(tx, external_keys).await?.is_empty() {
        Ok(())
    } else {
        Err(OriginalError::LooksMissing)
    }
}

/// The original of a sensitive record needs the same approval as the record, and each approved read is logged.
/// A person passes, and so does an assistant that asks for something else. `files` also asks for the sensitive files
/// on the record, for a caller that gets their contents. `checked` is a record that the caller may read and that keeps
/// its files, so neither counts.
pub(super) async fn require_original_in_tx(
    tx: &mut UserTx,
    saved_keys: &[String],
    files: bool,
    checked: Option<RecordUuid>,
) -> Result<(), OriginalError> {
    let sensitive = sqlx::query("SELECT record_id FROM context.sensitive_imports($1, $2, $3)")
        .bind(saved_keys)
        .bind(files)
        .bind(checked.map(|id| id.as_uuid()))
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    let mut refused = Vec::new();
    for row in &sensitive {
        let id: RecordUuid = row.entity_uuid("record_id")?;
        if !use_approval(tx, id).await? {
            refused.push(id);
        }
    }
    if refused.is_empty() {
        return Ok(());
    }
    // An assistant cannot ask for a record that it does not find, and does not hear of it.
    let ids: Vec<_> = refused.iter().map(|id| id.as_uuid()).collect();
    let found: i64 = sqlx::query_scalar("SELECT count(*) FROM context.records WHERE id = ANY($1)")
        .bind(ids)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if usize::try_from(found).is_ok_and(|found| found < refused.len()) {
        return Err(OriginalError::LooksMissing);
    }
    Err(ServiceError::approval_required(&refused, RecordLevel::Read).into())
}
