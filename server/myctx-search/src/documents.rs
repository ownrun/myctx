//! Search in documents and files, and what a list says about them.
pub mod catalog;
pub mod relations;

use std::collections::HashMap;
use std::ops::Range;
use std::time::Instant;

use jiff::Timestamp;
use myctx_access::check_access_once;
use myctx_caller::{Caller, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
use myctx_records::files::{FileRow, map_file};
pub use myctx_types::DocumentSortOrder;
use myctx_types::{
    AclRole, FileKind, OriginFilter, PageNumber, PluginPrefix, RecordKind, RecordPrefix,
    RecordUuid, SnippetSegment, SpaceName,
};
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::Search;
use crate::lists::RecordFilter;
use crate::options::EmbeddingMode;

/// An instruction for the final, version-checked read. Never includes body text.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum SearchPreview {
    Headline {
        terms: String,
    },
    Title,
    Browse,
    Passage {
        start_char: i32,
        end_char: i32,
    },
    Page {
        extractor: i32,
        page: i32,
    },
    PagePassage {
        extractor: i32,
        page: i32,
        start_char: i32,
        end_char: i32,
    },
}

/// One document or file in a list or among the hits of a search.
#[derive(Debug, Clone)]
pub struct DocumentListRow {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub title: String,
    pub snippet: Option<Vec<SnippetSegment>>,
    pub(crate) preview: Option<SearchPreview>,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub days_left: Option<i32>,
    pub revision: i32,
    pub sensitive: bool,
    pub updated_at: Timestamp,
    pub updated_by: String,
    pub archived_at: Option<Timestamp>,
    pub my_access: Option<AclRole>,
    /// False if an assistant can only find it and must ask for the text.
    pub can_read: bool,
    pub(crate) exact_title: bool,
    pub score: Option<f64>,
    pub match_type: Option<String>,
    /// The page of a file that matches, if the file has pages.
    pub page: Option<PageNumber>,
    pub excerpt: Option<String>,
    /// Attached files that the caller can see, also archived ones. Only in the lists of the console.
    pub file_count: i64,
    /// Only for a file on the page that is shown.
    pub file: Option<FileRow>,
}

pub const MAX_EXPIRING_FILTER_DAYS: i32 = 3_650;
pub const DEFAULT_EXPIRING_DAYS: i32 = 90;

/// Shared retrieval window for console pagination and hybrid rank fusion.
/// Matches the upper bound of context.search.
pub const SEARCH_CANDIDATES: i32 = 100;

/// Parameters for `query_search_documents`.
#[derive(Clone)]
pub struct SearchDocumentsQuery {
    pub query: Option<String>,
    pub filter: RecordFilter,
    pub sql_limit: i32,
    pub sort: DocumentSortOrder,
}

pub struct SearchHits {
    pub rows: Vec<DocumentListRow>,
    /// The search found as many as it may, so there can be more.
    pub at_limit: bool,
    /// `file_type` left out files that match, because the caller must ask for them.
    pub unreadable_left_out: bool,
}

pub(crate) fn map_document_list_row(
    r: PgRow,
    with_search_meta: bool,
) -> Result<DocumentListRow, ServiceError> {
    Ok(DocumentListRow {
        id: r.entity_uuid("id")?,
        kind: r.validated("kind")?,
        space: r.validated("space")?,
        prefix: r.validated("prefix")?,
        title: r.get("title"),
        snippet: if with_search_meta {
            None
        } else {
            r.get::<Option<&str>, _>("snippet").map(split_matches)
        },
        preview: None,
        tags: r.get("tags"),
        external_key: r.get("external_key"),
        starts_on: r.opt_timestamp("starts_on"),
        ends_on: r.opt_timestamp("ends_on"),
        days_left: r.get("days_left"),
        revision: r.get("revision"),
        sensitive: r.get("sensitive"),
        updated_at: r.timestamp("updated_at"),
        updated_by: r.get("updated_by"),
        archived_at: r.opt_timestamp("archived_at"),
        my_access: AclRole::from_level(r.get("my_access_level")),
        can_read: r.get("can_read"),
        exact_title: with_search_meta && r.get("exact_title"),
        score: if with_search_meta {
            Some(r.get("score"))
        } else {
            None
        },
        page: None,
        excerpt: None,
        file_count: 0,
        file: None,
        match_type: if with_search_meta {
            Some(r.get("match_type"))
        } else {
            None
        },
    })
}

/// Both clients rank the same hybrid candidates before applying page limits.
/// Only rows in `preview_range` get snippets and the details of files.
/// Each branch uses its own short user transaction. No connection is held
/// waiting for the encoder, even when the pool has only one connection.
pub async fn query_search_documents(
    Search { pools, options }: &Search,
    caller: &Caller,
    mut q: SearchDocumentsQuery,
    preview_range: Range<usize>,
) -> Result<SearchHits, ServiceError> {
    let plain = q
        .query
        .as_deref()
        .is_some_and(crate::embeddings::plain_text);
    let mode = if plain && q.filter.works_by_meaning() && q.sort == DocumentSortOrder::Relevance {
        options.mode
    } else {
        EmbeddingMode::Off
    };
    let limit = q.sql_limit as usize;
    if mode == EmbeddingMode::Hybrid {
        q.sql_limit = SEARCH_CANDIDATES;
    }
    let keywords = q.clone();
    let query = q.query.clone();
    let start = Instant::now();
    let mut semantic_times = crate::embeddings::QueryTimes::default();
    let mut keyword_us = None;
    let mut access_us = None;
    let mut unreadable_left_out = false;
    let lexical = async {
        let started = Instant::now();
        let result = pools
            .with_read_tx(caller, move |tx| {
                Box::pin(async move {
                    let (rows, access) = lexical_with_timing(tx, &keywords).await?;
                    let left_out = keywords.filter.file_type.is_some()
                        && !search_rows(tx, &keywords, Some("hidden"), 1)
                            .await?
                            .is_empty();
                    Ok((rows, access, left_out))
                })
            })
            .await;
        keyword_us = Some(started.elapsed().as_micros() as u64);
        let (rows, access, left_out) = result?;
        access_us = access;
        unreadable_left_out = left_out;
        Ok::<_, ServiceError>(rows)
    };
    let semantic = crate::embeddings::search(options, pools, caller, q, &mut semantic_times);
    let mut preview_us = None;
    let result: Result<Vec<_>, ServiceError> = async {
        let mut rows = match mode {
            EmbeddingMode::Off => lexical.await?,
            EmbeddingMode::Fallback => {
                let rows = lexical.await?;
                if rows.is_empty() {
                    semantic.await
                } else {
                    rows
                }
            }
            EmbeddingMode::Hybrid => {
                let (rows, dense) = tokio::join!(lexical, semantic);
                crate::embeddings::fuse(rows?, dense, limit)
            }
        };

        // Preserve the complete candidate list for facets and pagination, but never render off-page hits.
        let end = preview_range.end.min(rows.len());
        let page = rows.get(preview_range.start..end).unwrap_or_default();
        if page
            .iter()
            .any(|row| row.preview.is_some() || row.kind == RecordKind::File)
        {
            let started = Instant::now();
            let shown = pools
                .with_read_tx(caller, move |tx| {
                    Box::pin(async move {
                        let page = &mut rows[preview_range.start..end];
                        load_search_previews(tx, page, query.as_deref()).await?;
                        load_files(tx, page).await?;
                        Ok(rows)
                    })
                })
                .await;
            preview_us = Some(started.elapsed().as_micros() as u64);
            rows = shown?;
        }
        Ok(rows)
    }
    .await;

    // Opt-in diagnostics. Never attach the query, IDs, terms or encoder responses.
    // Hybrid branches overlap. Access time is a subset of keyword time.
    tracing::debug!(
        target: "myctx::search",
        mode = ?mode,
        success = result.is_ok(),
        total_us = start.elapsed().as_micros() as u64,
        keyword_us, access_us,
        readiness_us = semantic_times.readiness.map(|d| d.as_micros() as u64),
        budget_us = semantic_times.budget.map(|d| d.as_micros() as u64),
        encode_us = semantic_times.encode.map(|d| d.as_micros() as u64),
        scoring_us = semantic_times.scoring.map(|d| d.as_micros() as u64),
        semantic = semantic_times.outcome,
        profile = semantic_times.profile,
        preview_us,
        "document search"
    );
    result.map(|rows| SearchHits {
        at_limit: rows.len() >= limit,
        unreadable_left_out,
        rows,
    })
}

/// `context.search_headline` encloses each match in the characters 2 and 3. Nothing else knows them.
fn split_matches(marked: &str) -> Vec<SnippetSegment> {
    let segment = |text: &str, highlight| SnippetSegment {
        text: text.to_string(),
        highlight,
    };
    let mut parts = marked.split('\u{2}');
    let before = segment(parts.next().unwrap_or_default(), false);
    std::iter::once(before)
        .chain(parts.flat_map(|part| {
            // A snippet can be cut off inside a match, which then does not highlight.
            let (matched, rest) = part.split_once('\u{3}').unwrap_or(("", part));
            [segment(matched, true), segment(rest, false)]
        }))
        .filter(|segment| !segment.text.is_empty())
        .collect()
}

/// Fetch the snippets of the final page together. Access revoked or a change since ranking leaves the snippet absent.
pub async fn load_search_previews(
    tx: &mut UserTx,
    rows: &mut [DocumentListRow],
    query: Option<&str>,
) -> Result<(), ServiceError> {
    #[derive(Serialize)]
    struct Request {
        id: RecordUuid,
        revision: i32,
        #[serde(flatten)]
        preview: SearchPreview,
    }

    let requests: Vec<_> = rows
        .iter_mut()
        .filter_map(|row| {
            Some(Request {
                id: row.id,
                revision: row.revision,
                preview: row.preview.take()?,
            })
        })
        .collect();
    if requests.is_empty() {
        return Ok(());
    }
    let mut previews: HashMap<RecordUuid, _> = sqlx::query(include_str!("search_previews.sql"))
        .bind(sqlx::types::Json(requests))
        .bind(query)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?
        .into_iter()
        .map(|r| Ok((r.entity_uuid("id")?, r)))
        .collect::<Result<HashMap<_, _>, ServiceError>>()?;
    rows.iter_mut().for_each(|row| {
        if let Some(preview) = previews.remove(&row.id) {
            row.snippet = preview.get::<Option<&str>, _>("snippet").map(split_matches);
            row.excerpt = preview.get("excerpt");
        }
    });
    Ok(())
}

/// The page to name for a hit. Imported text has no pages of its own.
pub(crate) fn shown_page(
    page: Option<i32>,
    extractor: Option<i32>,
) -> Result<Option<PageNumber>, ServiceError> {
    page.filter(|_| extractor == Some(myctx_types::FILE_EXTRACTOR_VERSION))
        .map(PageNumber::try_new)
        .transpose()
        .map_err(|err| ServiceError::Internal(err.into()))
}

/// Execute the keyword branch in the caller's transaction. The grant
/// lookup is shared only within this statement.
pub async fn query_lexical_in_tx(
    tx: &mut UserTx,
    q: &SearchDocumentsQuery,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    lexical_with_timing(tx, q).await.map(|(rows, _)| rows)
}

/// The type `hidden` stands for files that the caller cannot read.
async fn search_rows(
    tx: &mut UserTx,
    q: &SearchDocumentsQuery,
    file_type: Option<&str>,
    limit: i32,
) -> Result<Vec<PgRow>, ServiceError> {
    let filter = &q.filter;
    sqlx::query(include_str!("search_documents.sql"))
        .bind(q.query.as_deref())
        .bind(filter.space.as_deref())
        .bind(filter.prefix.as_ref().map(RecordPrefix::as_str))
        .bind(filter.kind.map(RecordKind::as_str))
        .bind(filter.tags.as_deref())
        .bind(filter.archived().as_str())
        .bind(limit)
        .bind(q.sort.as_str())
        .bind(filter.expiring_within_days)
        .bind(filter.origin.map(OriginFilter::as_str))
        .bind(
            filter
                .plugin_prefix
                .as_ref()
                .map(PluginPrefix::email_external_key_prefix),
        )
        .bind(myctx_types::FILE_EXTRACTOR_VERSION)
        .bind(file_type)
        .bind(filter.document_id.map(RecordUuid::into_uuid))
        .bind(filter.attached)
        .bind(filter.sensitive)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)
}

async fn lexical_with_timing(
    tx: &mut UserTx,
    q: &SearchDocumentsQuery,
) -> Result<(Vec<DocumentListRow>, Option<i64>), ServiceError> {
    let file_type = q.filter.file_type.map(FileKind::as_str);
    let rows = search_rows(tx, q, file_type, q.sql_limit).await?;
    let access_us = rows.first().map(|r| r.get("access_us"));
    let hits = rows
        .into_iter()
        .map(|r| -> Result<DocumentListRow, ServiceError> {
            let terms: Option<String> = r.get("terms");
            let page: Option<i32> = r.get("page");
            let extractor: Option<i32> = r.get("extractor");
            let mut row = map_document_list_row(r, true)?;
            row.page = shown_page(page, extractor)?;
            row.preview = match (terms, page.zip(extractor), row.match_type.as_deref()) {
                // Nobody reads a sensitive text without an entry in its log.
                _ if !row.can_read || row.sensitive => None,
                (_, Some((page, extractor)), _) => Some(SearchPreview::Page { extractor, page }),
                (Some(terms), ..) => Some(SearchPreview::Headline { terms }),
                (None, _, Some("title+fts")) => Some(SearchPreview::Title),
                (None, _, Some("filter")) => Some(SearchPreview::Browse),
                _ => None,
            };
            Ok(row)
        })
        .collect::<Result<Vec<_>, ServiceError>>()?;
    Ok((hits, access_us))
}

/// What a list says about each file in it. One query for the page.
pub(crate) async fn load_files(
    tx: &mut UserTx,
    rows: &mut [DocumentListRow],
) -> Result<(), ServiceError> {
    let ids: Vec<_> = rows
        .iter()
        .filter(|row| row.kind == RecordKind::File)
        .map(|row| row.id)
        .collect();
    if ids.is_empty() {
        return Ok(());
    }
    let mut files = sqlx::query(concat!(
        "SELECT ",
        myctx_records::file_columns!(),
        " FROM context.records r
          LEFT JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS NULL
          WHERE r.id = ANY($1::uuid[])"
    ))
    .bind(to_raw_uuids(&ids))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .iter()
    .map(|row| map_file(row).map(|file| (file.id, file)))
    .collect::<Result<HashMap<_, _>, _>>()?;
    rows.iter_mut()
        .for_each(|row| row.file = files.remove(&row.id));
    Ok(())
}

/// How many attached files of each document the caller can see, also archived ones.
pub async fn load_file_counts(
    tx: &mut UserTx,
    ids: &[RecordUuid],
) -> Result<HashMap<RecordUuid, i64>, ServiceError> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    check_access_once(tx).await?;
    sqlx::query(
        "SELECT l.from_id, count(*) AS files FROM context.record_links l
         JOIN context.records f ON f.id = l.to_id
         WHERE l.from_id = ANY($1::uuid[]) AND l.relation = 'attachment'
         GROUP BY l.from_id",
    )
    .bind(to_raw_uuids(ids))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|r| Ok((r.entity_uuid("from_id")?, r.get("files"))))
    .collect()
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::split_matches;

    #[rstest]
    #[case::empty("", &[])]
    #[case::no_match("Plain text", &[("Plain text", false)])]
    #[case::one_match("Renew \u{2}passport\u{3} soon", &[("Renew ", false), ("passport", true), (" soon", false)])]
    #[case::bold_is_no_match("**Policy** for the \u{2}car\u{3}", &[("**Policy** for the ", false), ("car", true)])]
    #[case::several_matches("\u{2}паспорт\u{3} до \u{2}весны\u{3}", &[("паспорт", true), (" до ", false), ("весны", true)])]
    #[case::cut_off("Truncated \u{2}passpor", &[("Truncated ", false), ("passpor", false)])]
    fn matches_are_split(#[case] marked: &str, #[case] expected: &[(&str, bool)]) {
        let segments = split_matches(marked);
        let segments: Vec<_> = segments
            .iter()
            .map(|s| (s.text.as_str(), s.highlight))
            .collect();
        assert_eq!(segments, expected);
    }
}
