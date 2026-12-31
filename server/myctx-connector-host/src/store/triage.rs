use std::collections::HashSet;

use myctx_caller::{AuthUser, Caller, ServiceError};
use myctx_connector_api::ConnectorError;
use myctx_database::db::DbPools;
use myctx_database::from_sqlx;
use myctx_database::tx::UserTx;
use myctx_types::{ConnectedAccountUuid, ExternalKey};
use sqlx::Row;

use super::audit::{ConnectedAccountAuditAction, ConnectedAccountAuditMeta};
use super::crud::insert_connected_account_audit_in_tx;
use super::types::ConnectedAccountOwner;
use crate::error::service_error;

const DISMISS_TRIAGE_SQL: &str =
    "INSERT INTO ingest.email_triage (connected_account_id, external_key, owner_user_id)
         VALUES ($1, $2, context.acting_user_id())
         ON CONFLICT (connected_account_id, external_key) DO NOTHING";

const UNDISMISS_TRIAGE_SQL: &str = "DELETE FROM ingest.email_triage
         WHERE connected_account_id = $1 AND external_key = $2";

/// Hide these items, or show them again: all of them or none. The log is part of the change. The caller checked that the
/// connected account belongs to the person. An item whose record is in the trash is no error, because nobody asked the other
/// system whether the item is there, and an error would tell an assistant about the trash.
pub async fn set_triage_with_audit(
    pools: &DbPools,
    auth: &AuthUser,
    connected_account_id: ConnectedAccountUuid,
    external_keys: &[ExternalKey],
    dismiss: bool,
    audit_meta: ConnectedAccountAuditMeta<'_>,
) -> Result<(), ServiceError> {
    // The daily clean-up locks them in the same order.
    let mut external_keys: Vec<_> = external_keys.iter().collect();
    external_keys.sort_unstable_by_key(|key| key.as_str());
    external_keys.dedup();
    let (sql, action) = if dismiss {
        (
            DISMISS_TRIAGE_SQL,
            ConnectedAccountAuditAction::EmailDismissed,
        )
    } else {
        (
            UNDISMISS_TRIAGE_SQL,
            ConnectedAccountAuditAction::EmailUndismissed,
        )
    };
    let mut tx = pools.begin_write_tx(&auth.caller).await?;
    for external_key in external_keys {
        sqlx::query(sql)
            .bind(connected_account_id.as_uuid())
            .bind(external_key.as_str())
            .execute(&mut *tx)
            .await
            .map_err(from_sqlx)?;
        insert_connected_account_audit_in_tx(
            &mut tx,
            ConnectedAccountOwner::from(auth),
            connected_account_id,
            action,
            audit_meta,
            serde_json::json!({ "external_key": external_key }),
        )
        .await?;
    }
    tx.commit().await
}

/// For an assistant, an item whose record is in the trash is an item that never existed.
pub async fn refuse_deleted_in_tx(
    tx: &mut UserTx,
    external_keys: &[String],
) -> Result<(), ServiceError> {
    if deleted_imports_in_tx(tx, external_keys).await?.is_empty() {
        Ok(())
    } else {
        Err(service_error(ConnectorError::NotFound))
    }
}

/// The keys of records that are in the trash.
pub async fn deleted_imports_in_tx(
    tx: &mut UserTx,
    external_keys: &[String],
) -> Result<HashSet<String>, ServiceError> {
    let deleted: Vec<String> = sqlx::query_scalar("SELECT context.deleted_imports($1)")
        .bind(external_keys)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(deleted.into_iter().collect())
}

/// Show an item again, if somebody hid it.
pub async fn undismiss_triage_key(
    pools: &DbPools,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
    external_key: &ExternalKey,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let res = sqlx::query(UNDISMISS_TRIAGE_SQL)
        .bind(connected_account_id.as_uuid())
        .bind(external_key.as_str())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(res.rows_affected() > 0)
}

/// What our database knows about import keys, besides the records with them.
#[derive(Default)]
pub struct KnownKeys {
    /// Hidden by the person.
    pub dismissed: HashSet<String>,
    /// Their records are in the trash.
    pub deleted: HashSet<String>,
}

/// Look up all keys in a single query.
pub async fn list_known_keys(
    pools: &DbPools,
    caller: &Caller,
    keys: &[String],
) -> Result<KnownKeys, ServiceError> {
    if keys.is_empty() {
        return Ok(KnownKeys::default());
    }
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = sqlx::query(
        "SELECT external_key, false AS deleted FROM ingest.email_triage WHERE external_key = ANY($1)
         UNION ALL
         SELECT external_key, true FROM context.deleted_imports($1) d (external_key)",
    )
    .bind(keys)
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;

    let mut known = KnownKeys::default();
    rows.into_iter().for_each(|row| {
        let of_kind = if row.get("deleted") {
            &mut known.deleted
        } else {
            &mut known.dismissed
        };
        of_kind.insert(row.get("external_key"));
    });
    Ok(known)
}
