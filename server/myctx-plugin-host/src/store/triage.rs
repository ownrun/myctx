use std::collections::HashSet;

use myctx_caller::{AuthUser, Caller, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::from_sqlx;
use myctx_db::tx::UserTx;
use myctx_plugin_api::PluginError;
use myctx_types::{ExternalKey, PluginUuid};
use sqlx::Row;

use super::audit::{PluginAuditAction, PluginAuditMeta};
use super::crud::insert_plugin_audit_in_tx;
use super::types::PluginOwner;
use crate::error::service_error;

const DISMISS_TRIAGE_SQL: &str =
    "INSERT INTO ingest.email_triage (plugin_id, external_key, owner_user_id)
         VALUES ($1, $2, context.acting_user_id())
         ON CONFLICT (plugin_id, external_key) DO NOTHING";

const UNDISMISS_TRIAGE_SQL: &str = "DELETE FROM ingest.email_triage
         WHERE plugin_id = $1 AND external_key = $2";

/// Hide these items, or show them again: all of them or none. The log is part of the change. The caller checked that the
/// plugin belongs to the person. An item whose record is in the trash is no error, because nobody asked the other
/// system whether the item is there, and an error would tell an assistant about the trash.
pub async fn set_triage_with_audit(
    pools: &DbPools,
    auth: &AuthUser,
    plugin_id: PluginUuid,
    external_keys: &[ExternalKey],
    dismiss: bool,
    audit_meta: PluginAuditMeta<'_>,
) -> Result<(), ServiceError> {
    // The daily clean-up locks them in the same order.
    let mut external_keys: Vec<_> = external_keys.iter().collect();
    external_keys.sort_unstable_by_key(|key| key.as_str());
    external_keys.dedup();
    let (sql, action) = if dismiss {
        (DISMISS_TRIAGE_SQL, PluginAuditAction::EmailDismissed)
    } else {
        (UNDISMISS_TRIAGE_SQL, PluginAuditAction::EmailUndismissed)
    };
    let mut tx = pools.begin_write_tx(&auth.caller).await?;
    for external_key in external_keys {
        sqlx::query(sql)
            .bind(plugin_id.as_uuid())
            .bind(external_key.as_str())
            .execute(&mut *tx)
            .await
            .map_err(from_sqlx)?;
        insert_plugin_audit_in_tx(
            &mut tx,
            PluginOwner::from(auth),
            plugin_id,
            action,
            audit_meta,
            serde_json::json!({ "external_key": external_key }),
        )
        .await?;
    }
    tx.commit().await.map_err(from_sqlx)
}

/// For an assistant, an item whose record is in the trash is an item that never existed.
pub async fn refuse_deleted_in_tx(
    tx: &mut UserTx,
    external_keys: &[String],
) -> Result<(), ServiceError> {
    let deleted: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM context.deleted_imports($1))")
            .bind(external_keys)
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
    if deleted {
        Err(service_error(PluginError::NotFound))
    } else {
        Ok(())
    }
}

/// Show an item again, if somebody hid it.
pub async fn undismiss_triage_key(
    pools: &DbPools,
    caller: &Caller,
    plugin_id: PluginUuid,
    external_key: &ExternalKey,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let res = sqlx::query(UNDISMISS_TRIAGE_SQL)
        .bind(plugin_id.as_uuid())
        .bind(external_key.as_str())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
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
    tx.commit().await.map_err(from_sqlx)?;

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
