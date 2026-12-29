//! Search in files, and their list.
use std::collections::HashMap;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_access::{check_access_each, check_access_once};
use myctx_caller::{Caller, ServiceError};
use myctx_core::from_sqlx;
use myctx_core::tx::UserTx;
use myctx_records::files::{FileRow, map_file};
use myctx_types::{FILE_EXTRACTOR_VERSION, FileKind, PageNumber, RecordPrefix, RecordUuid};
use sqlx::Row;
use sqlx::types::Json;

use crate::Search;
use crate::documents::shown_page;

pub struct FileMatch {
    pub file: FileRow,
    pub page: Option<PageNumber>,
    pub excerpt: Option<String>,
}

pub struct FilePage {
    pub files: Vec<FileMatch>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FileSearchError {
    #[error("`limit` must be between 1 and 50.")]
    PageSize,
    #[error("Invalid file type filter.")]
    FileType,
    #[error("File search is too long.")]
    QueryTooLong,
    #[error("Invalid file cursor.")]
    Cursor,
}

#[derive(Default)]
pub struct FileFilter {
    pub kind: Option<FileKind>,
    pub space: Option<String>,
    pub prefix: Option<RecordPrefix>,
    /// Only files on a document, or only files on none.
    pub attached: Option<bool>,
    /// Only files on this document.
    pub document: Option<RecordUuid>,
    pub sensitive: Option<bool>,
    /// Only archived files, or only the others.
    pub archived: bool,
}

pub struct FileSearch {
    query: Option<String>,
    filter: FileFilter,
    before: Option<(Timestamp, RecordUuid)>,
    limit: i64,
}

impl FileSearch {
    pub fn new(
        query: Option<String>,
        filter: FileFilter,
        cursor: Option<String>,
        limit: i64,
    ) -> Result<Self, FileSearchError> {
        if !(1..=50).contains(&limit) {
            return Err(FileSearchError::PageSize);
        }
        if query
            .as_ref()
            .is_some_and(|q| q.chars().count() > myctx_types::MAX_QUERY_CHARS)
        {
            return Err(FileSearchError::QueryTooLong);
        }
        let before = cursor
            .map(|s| {
                s.split_once(',')
                    .and_then(|(ts, id)| {
                        Some((
                            ts.parse::<Timestamp>().ok()?,
                            id.parse::<RecordUuid>().ok()?,
                        ))
                    })
                    .ok_or(FileSearchError::Cursor)
            })
            .transpose()?;
        Ok(Self {
            query,
            filter,
            before,
            limit,
        })
    }

    pub fn parse_kind(raw: Option<String>) -> Result<Option<FileKind>, FileSearchError> {
        raw.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| FileKind::parse_case_insensitive(s).ok_or(FileSearchError::FileType))
            .transpose()
    }
}

/// List files, those changed last first, or those that match a search.
pub async fn browse_files(
    Search { pools, .. }: &Search,
    caller: &Caller,
    search: FileSearch,
) -> Result<FilePage, ServiceError> {
    browse_files_in_tx(&mut pools.begin_read_tx(caller).await?, search).await
}

pub async fn browse_files_in_tx(
    tx: &mut UserTx,
    search: FileSearch,
) -> Result<FilePage, ServiceError> {
    check_access_once(tx).await?;
    let (updated_at, id) = search.before.unzip();
    let query = search
        .query
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty());
    let mut rows = sqlx::query(concat!(
        "WITH hits AS MATERIALIZED (
            -- All of them, because the filters and the page come after.
            SELECT h.* FROM context.search_records(
              q => $1, p_space => $3, p_prefix => $4, p_kind => 'file', p_archived => $11, p_limit => NULL, p_sort => 'updated',
              p_extractor => $9) h
            WHERE $1::text IS NOT NULL
         )
         SELECT h.page, h.extractor, ",
        myctx_records::file_columns!(),
        " FROM context.records r
          LEFT JOIN hits h ON h.record_id = r.id
          LEFT JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS NULL
          WHERE r.kind = 'file' AND (r.archived_at IS NOT NULL) = $11 AND r.deleted_at IS NULL AND ($1::text IS NULL OR h.record_id IS NOT NULL)
            AND ($2::text IS NULL OR v.id IS NOT NULL AND $2 = CASE
                 WHEN lower(v.mime_type) = 'application/pdf' THEN 'pdf'
                 WHEN lower(v.mime_type) LIKE 'image/%' THEN 'image'
                 WHEN lower(v.mime_type) LIKE 'text/%' THEN 'text'
                 ELSE 'other' END)
            AND ($3::text IS NULL OR r.space = $3 OR EXISTS (
                 SELECT FROM context.record_circles c WHERE c.record_id = r.id AND c.circle = $3))
            AND ($4::text IS NULL OR lower(r.prefix) = lower($4) OR starts_with(lower(r.prefix), lower($4) || '/'))
            AND ($5::boolean IS NULL OR $5 = EXISTS (
                 SELECT FROM context.record_links a WHERE a.to_id = r.id AND a.relation = 'attachment'))
            AND ($10::uuid IS NULL OR EXISTS (
                 SELECT FROM context.record_links a WHERE a.from_id = $10 AND a.to_id = r.id AND a.relation = 'attachment'))
            AND ($12::boolean IS NULL OR r.sensitive = $12)
            AND ($6::timestamptz IS NULL OR (r.updated_at, r.id) < ($6, $7::uuid))
          ORDER BY r.updated_at DESC, r.id DESC LIMIT $8"
    ))
    .bind(query)
    .bind(search.filter.kind.map(FileKind::as_str))
    .bind(search.filter.space)
    .bind(search.filter.prefix.as_ref().map(RecordPrefix::as_str))
    .bind(search.filter.attached)
    .bind(updated_at.map(ToSqlx::to_sqlx))
    .bind(id.map(RecordUuid::into_uuid))
    .bind(search.limit + 1)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(search.filter.document.map(RecordUuid::into_uuid))
    .bind(search.filter.archived)
    .bind(search.filter.sensitive)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let more = rows.len() > search.limit as usize;
    rows.truncate(search.limit as usize);
    // Each excerpt reads one record, so checking the access to all of them would only cost time.
    // A list never shows a sensitive text.
    let matches: Vec<(uuid::Uuid, i32, i32)> = rows
        .iter()
        .filter(|row| !row.get::<bool, _>("sensitive"))
        .filter_map(|row| {
            Some((
                row.get("id"),
                row.get::<Option<_>, _>("extractor")?,
                row.get::<Option<_>, _>("page")?,
            ))
        })
        .collect();
    let mut excerpts: HashMap<uuid::Uuid, Option<String>> = if matches.is_empty() {
        HashMap::new()
    } else {
        check_access_each(tx).await?;
        sqlx::query_as(
            "SELECT (m->>0)::uuid, context.page_match((m->>0)::uuid, (m->>1)::integer, (m->>2)::integer, $2)
             FROM jsonb_array_elements($1) m",
        )
        .bind(Json(matches))
        .bind(query)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .into_iter()
        .collect()
    };
    let files = rows
        .iter()
        .map(|row| {
            Ok(FileMatch {
                file: map_file(row)?,
                page: shown_page(row.get("page"), row.get("extractor"))?,
                excerpt: excerpts.remove(&row.get::<uuid::Uuid, _>("id")).flatten(),
            })
        })
        .collect::<Result<Vec<_>, ServiceError>>()?;
    let next_cursor = files
        .last()
        .filter(|_| more)
        .map(|hit| format!("{},{}", hit.file.updated_at, hit.file.id));
    Ok(FilePage { files, next_cursor })
}
