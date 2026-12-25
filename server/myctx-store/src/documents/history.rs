//! Version list metadata. Historical bodies are read separately.
use myctx_core::RowTimestamp;
use myctx_core::error::AppError;
use serde::Serialize;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::{format_opt_ts, format_ts};

#[derive(Debug, Serialize)]
pub struct DocumentHistory {
    pub document_id: Uuid,
    pub current_version: i32,
    pub hidden_earlier_versions: bool,
    pub versions: Vec<VersionSummary>,
}

#[derive(Debug, Serialize)]
pub struct VersionSummary {
    pub version: i32,
    pub changed_at: String,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    pub archived_at: Option<String>,
    pub body_chars: i32,
}

const MAX_VERSIONS_LIST_LIMIT: i64 = 100;

pub async fn list(
    tx: &mut Transaction<'_, Postgres>,
    document_id: Uuid,
) -> Result<Option<DocumentHistory>, AppError> {
    let current_version: Option<i32> =
        sqlx::query_scalar("SELECT version FROM context.documents WHERE id = $1::uuid")
            .bind(document_id)
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;

    let Some(current_version) = current_version else {
        return Ok(None);
    };

    // Strictly omit `body` and `changed_from` (`old_data`) from the list query.
    let rows = sqlx::query(
        "SELECT
           version,
           changed_at,
           changed_by,
           actor_app,
           change_reason,
           changed_fields,
           COALESCE(space, '') AS space,
           COALESCE(title, '') AS title,
           COALESCE(tags, '{}'::text[]) AS tags,
           starts_on,
           ends_on,
           archived_at,
           char_length(COALESCE(body, ''))::integer AS body_chars
         FROM context.document_versions
         WHERE document_id = $1::uuid
           AND version IS NOT NULL
         ORDER BY version DESC, changed_at DESC
         LIMIT $2",
    )
    .bind(document_id)
    .bind(MAX_VERSIONS_LIST_LIMIT)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let versions: Vec<VersionSummary> = rows
        .into_iter()
        .map(|r| VersionSummary {
            version: r.get("version"),
            changed_at: format_ts(r.timestamp("changed_at")),
            changed_by: r.get("changed_by"),
            actor_app: r.get("actor_app"),
            change_reason: r.get("change_reason"),
            changed_fields: r.get("changed_fields"),
            space: r.get("space"),
            title: r.get("title"),
            tags: r.get("tags"),
            starts_on: format_opt_ts(r.opt_timestamp("starts_on")),
            ends_on: format_opt_ts(r.opt_timestamp("ends_on")),
            archived_at: format_opt_ts(r.opt_timestamp("archived_at")),
            body_chars: r.get("body_chars"),
        })
        .collect();

    let hidden_earlier_versions = versions
        .last()
        .map(|v| v.version > 1)
        .unwrap_or(current_version >= 1);

    Ok(Some(DocumentHistory {
        document_id,
        current_version,
        hidden_earlier_versions,
        versions,
    }))
}
