use std::collections::HashSet;

use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_db::RowValidated as _;
use myctx_db::db::DbPools;
use myctx_db::from_sqlx;
use myctx_plugin_api::Named;
use myctx_types::{ExternalKey, PluginKind, PluginUuid};
use sqlx::Row;

use super::audit::{PluginAuditAction, PluginAuditMeta};
use super::crud::insert_plugin_audit_in_tx;
use super::types::PluginOwner;
use crate::Connections;
use crate::error::service_error;

const DISMISS_TRIAGE_SQL: &str =
    "INSERT INTO ingest.email_triage (plugin_id, external_key, owner_user_id)
         VALUES ($1, $2, context.acting_user_id())
         ON CONFLICT (plugin_id, external_key) DO NOTHING";

const UNDISMISS_TRIAGE_SQL: &str = "DELETE FROM ingest.email_triage
         WHERE plugin_id = $1 AND external_key = $2";

/// Hide an item, or show it again. The key counts only after the person is known to own the plugin, and the log is part
/// of the change. A caller that works with one kind of plugin passes it as `expected`.
pub async fn set_triage_with_audit(
    Connections { pools, systems }: &Connections,
    auth: &AuthUser,
    plugin_id: PluginUuid,
    expected: Option<PluginKind>,
    named: &Named,
    dismiss: bool,
    audit_meta: PluginAuditMeta<'_>,
) -> Result<ExternalKey, ServiceError> {
    let mut tx = pools.begin_write_tx(&auth.caller).await?;
    let row = sqlx::query("SELECT kind FROM ingest.plugins WHERE id = $1")
        .bind(plugin_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(from_sqlx)?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Plugin not found in your account.")
        })?;
    let kind: PluginKind = row.validated("kind")?;
    if let Some(expected) = expected.filter(|expected| *expected != kind) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            systems.get(expected)?.wording().other_kind,
        ));
    }
    let external_key = systems
        .get(kind)?
        .key(plugin_id, named)
        .map_err(service_error)?;
    let (sql, action) = if dismiss {
        (DISMISS_TRIAGE_SQL, PluginAuditAction::EmailDismissed)
    } else {
        (UNDISMISS_TRIAGE_SQL, PluginAuditAction::EmailUndismissed)
    };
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
    tx.commit().await.map_err(from_sqlx)?;
    Ok(external_key)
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

/// Batch-lookup the caller's dismissed `external_key` values in a single query.
pub async fn list_dismissed_keys(
    pools: &DbPools,
    caller: &Caller,
    keys: &[String],
) -> Result<HashSet<String>, ServiceError> {
    if keys.is_empty() {
        return Ok(HashSet::new());
    }
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = sqlx::query(
        "SELECT external_key
         FROM ingest.email_triage
         WHERE external_key = ANY($1)",
    )
    .bind(keys)
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;

    let mut dismissed = HashSet::with_capacity(rows.len());
    rows.into_iter().for_each(|row| {
        dismissed.insert(row.get::<String, _>("external_key"));
    });
    Ok(dismissed)
}
