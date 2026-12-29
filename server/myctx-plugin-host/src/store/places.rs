use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::from_sqlx;
use myctx_types::{PluginUuid, SyncPart};
use serde_json::Value;

use super::crud::require_current_plugin;
use super::types::PluginRecord;

/// How far the sync came in one part of a plugin. Only its system reads the place.
pub async fn get_place(
    pools: &DbPools,
    caller: &Caller,
    plugin_id: PluginUuid,
    part: &SyncPart,
) -> Result<Option<Value>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let place = sqlx::query_scalar(
        "SELECT place FROM ingest.sync_places WHERE plugin_id = $1 AND part = $2",
    )
    .bind(plugin_id.as_uuid())
    .bind(part.as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    Ok(place)
}

/// Serialize against plugin edits, including resets that delete all places.
/// A worker with a lost advisory lock must still know the place that is saved.
pub async fn save_place(
    pools: &DbPools,
    caller: &Caller,
    plugin: &PluginRecord,
    part: &SyncPart,
    previous: Option<&Value>,
    place: &Value,
) -> Result<(), ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let current = sqlx::query(
        "SELECT 1 FROM ingest.plugins WHERE id=$1 AND enabled AND updated_at=$2 FOR UPDATE",
    )
    .bind(plugin.id.as_uuid())
    .bind(plugin.updated_at.to_sqlx())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    require_current_plugin(current.is_some())?;
    let saved = if let Some(previous) = previous {
        sqlx::query(
            "UPDATE ingest.sync_places SET place = $3, updated_at = now()
             WHERE plugin_id = $1 AND part = $2 AND place = $4",
        )
        .bind(plugin.id.as_uuid())
        .bind(part.as_str())
        .bind(place)
        .bind(previous)
        .execute(&mut *tx)
        .await
    } else {
        sqlx::query(
            "INSERT INTO ingest.sync_places (plugin_id, part, place) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(plugin.id.as_uuid())
        .bind(part.as_str())
        .bind(place)
        .execute(&mut *tx)
        .await
    }
    .map_err(from_sqlx)?;
    require_current_plugin(saved.rows_affected() == 1)?;
    tx.commit().await.map_err(from_sqlx)
}
