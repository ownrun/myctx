//! Items of other systems that a person hid, and those whose record is in the trash.

use std::collections::{HashMap, HashSet};

use myctx_types::{ConnectedAccountUuid, ExternalKey, RecordUuid, SpaceName};
use sqlx::Row;

use crate::connected_accounts::audit::{
    ConnectedAccountAuditAction, ConnectedAccountAuditMeta, ConnectedAccountOwner,
    insert_connected_account_audit_in_tx,
};
use crate::db::DbPools;
use crate::tx::UserTx;
use crate::{
    AuthUser, Caller, Database, RowEntityUuid as _, RowValidated as _, ServiceError, from_sqlx,
};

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
        let result = sqlx::query(sql)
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
            serde_json::json!({ "external_key": external_key, "changed": result.rows_affected() > 0 }),
        )
        .await?;
    }
    tx.commit().await
}

/// The keys of records that are in the trash. To an assistant, these must look as if they do not exist.
pub(super) async fn deleted_imports_in_tx(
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

/// The record of an item that was imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedRecord {
    pub id: RecordUuid,
    pub space: SpaceName,
    pub archived: bool,
}

/// The records with these import keys that the caller finds.
pub async fn imported_records(
    Database { pools, .. }: &Database,
    caller: &Caller,
    keys: &[String],
) -> Result<HashMap<String, ImportedRecord>, ServiceError> {
    // In the order of `find_import`.
    sqlx::query(
        "SELECT DISTINCT ON (i.external_key)
           i.external_key,
           r.id,
           r.space,
           r.archived_at IS NOT NULL AS archived
         FROM context.imported($1) i JOIN context.records r ON r.id = i.record_id
         ORDER BY i.external_key, r.external_key IS DISTINCT FROM i.external_key,
           r.archived_at NULLS FIRST, r.updated_at DESC",
    )
    .bind(keys)
    .fetch_all(&mut *pools.begin_read_tx(caller).await?)
    .await
    .map_err(from_sqlx)?
    .iter()
    .map(|row| {
        Ok((
            row.get("external_key"),
            ImportedRecord {
                id: row.entity_uuid("id")?,
                space: row.validated("space")?,
                archived: row.get("archived"),
            },
        ))
    })
    .collect()
}

/// What our database knows about import keys, besides the records with them.
#[derive(Default)]
pub struct KnownKeys {
    /// Hidden by the person.
    pub dismissed: HashSet<String>,
    /// Their records are in the trash.
    pub deleted: HashSet<String>,
}

/// Look up all keys in a single query. An assistant must not hear which ones are `deleted`.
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

#[cfg(test)]
mod tests {
    #[test]
    fn paperless_triage_table_defines_both_connected_account_bound_check_patterns() {
        let sql = include_str!("../../../myctx-schema/sql/tables/14_connected_accounts.sql");
        assert!(sql.contains("kind context.connector_kind"));
        assert!(sql.contains("chk_ingest_triage_external_key"));
        assert!(sql.contains("^email:[0-9a-f]{32}:[0-9a-f]{24}$"));
        assert!(sql.contains("^paperless:[0-9a-f]{32}:[0-9]{1,12}$"));
        assert!(sql.contains("replace(connected_account_id::text, '-', '')"));
    }
}
