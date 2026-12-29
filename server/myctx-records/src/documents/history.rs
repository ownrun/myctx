//! Version list metadata. Historical bodies are read separately.
use jiff::Timestamp;
use myctx_caller::{Caller, ServiceError};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_types::{RecordKind, RecordUuid, Sha256Hex, VersionUuid};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::Records;

#[derive(Debug)]
pub struct DocumentHistory {
    pub document_id: RecordUuid,
    pub current_version: i32,
    pub revision: i32,
    pub hidden_earlier_versions: bool,
    /// Older versions than those in the list.
    pub has_more: bool,
    pub versions: Vec<VersionSummary>,
}

#[derive(Debug)]
pub struct VersionSummary {
    pub version_id: VersionUuid,
    pub version: i32,
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub title: String,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    /// Zero for a sensitive text, because PostgreSQL cannot count its characters.
    pub body_chars: i32,
    /// Only for a version of a file.
    pub contents: Option<VersionContents>,
}

/// The contents of one version of a file.
#[derive(Debug, Clone)]
pub struct VersionContents {
    pub mime_type: Option<String>,
    /// A link to another system, such as `paperless:doc/142`.
    pub external_uri: Option<String>,
    pub size_bytes: Option<i64>,
    pub checksum: Option<Sha256Hex>,
}

impl VersionContents {
    pub(super) fn from_row(row: &PgRow) -> Result<Option<Self>, ServiceError> {
        let kind: RecordKind = row.validated("kind")?;
        if kind == RecordKind::Document {
            return Ok(None);
        }
        Ok(Some(Self {
            mime_type: row.get("mime_type"),
            external_uri: row.get("external_uri"),
            size_bytes: row.get("size_bytes"),
            checksum: row.opt_validated("checksum")?,
        }))
    }
}

const MAX_VERSIONS_LIST_LIMIT: usize = 100;

pub async fn list(
    Records { pools }: &Records,
    caller: &Caller,
    document_id: RecordUuid,
) -> Result<Option<DocumentHistory>, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let current = sqlx::query(
        "SELECT r.revision, r.title, v.version, context.my_record_added_at(r.id) AS added_at FROM context.records r
         JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS NULL
         WHERE r.id = $1",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let Some(current) = current else {
        return Ok(None);
    };
    let current_version: i32 = current.get("version");
    let current_title: String = current.get("title");

    // Leave the body out of the list.
    let rows = sqlx::query(
        "SELECT
           version_id,
           kind,
           version,
           changed_at,
           changed_by,
           actor_app,
           change_reason,
           COALESCE(changed_fields, '{}') AS changed_fields,
           title,
           COALESCE(tags, '{}') AS tags,
           starts_on,
           ends_on,
           mime_type,
           external_uri,
           size_bytes,
           checksum,
           char_length(body)::integer AS body_chars
         FROM context.record_history
         WHERE record_id = $1
         ORDER BY version DESC
         LIMIT $2",
    )
    .bind(document_id.as_uuid())
    .bind(MAX_VERSIONS_LIST_LIMIT as i64 + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    let has_more = rows.len() > MAX_VERSIONS_LIST_LIMIT;
    let versions: Vec<VersionSummary> = rows
        .into_iter()
        .take(MAX_VERSIONS_LIST_LIMIT)
        .map(|r| {
            Ok(VersionSummary {
                contents: VersionContents::from_row(&r)?,
                version_id: r.entity_uuid("version_id")?,
                version: r.get("version"),
                changed_at: r.timestamp("changed_at"),
                changed_by: r.get("changed_by"),
                actor_app: r.get("actor_app"),
                change_reason: r.get("change_reason"),
                changed_fields: r.get("changed_fields"),
                // A file can get a new name without a new version.
                title: if r.get::<i32, _>("version") == current_version {
                    current_title.clone()
                } else {
                    r.get("title")
                },
                tags: r.get("tags"),
                starts_on: r.opt_timestamp("starts_on"),
                ends_on: r.opt_timestamp("ends_on"),
                body_chars: r.get("body_chars"),
            })
        })
        .collect::<Result<Vec<_>, ServiceError>>()?;

    // A number above 1 is not enough. Numbers can have gaps, and the list has an end.
    let added_at = current.opt_timestamp("added_at");
    let hidden_earlier_versions = versions
        .last()
        .is_some_and(|first| first.version > 1 && added_at >= Some(first.changed_at));

    Ok(Some(DocumentHistory {
        document_id,
        current_version,
        revision: current.get("revision"),
        hidden_earlier_versions,
        has_more,
        versions,
    }))
}
