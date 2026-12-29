//! Search in documents and files, and the lists of documents.
pub mod catalog;
pub mod relations;

use std::collections::HashMap;
use std::ops::Range;
use std::time::Instant;

use jiff::Timestamp;
use myctx_access::check_access_once;
use myctx_caller::{Caller, ServiceError};
use myctx_core::db::DbPools;
use myctx_core::tx::UserTx;
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
pub use myctx_types::DocumentSortOrder;
use myctx_types::{
    AclRole, OriginFilter, PageNumber, RecordKind, RecordPrefix, RecordUuid, SnippetSegment,
    SourcePrefix, SpaceName,
};
use serde::Serialize;
use sqlx::Row;

use crate::options::{EmbeddingMode, SearchOptions};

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
}

pub const MAX_EXPIRING_FILTER_DAYS: i32 = 3_650;
pub const DEFAULT_EXPIRING_DAYS: i32 = 90;

/// Expiry window filter for `query_search_documents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiringSearchFilter {
    /// Console semantics matching `context.expiring_soon`: `days_left <= days`, excluding overdue `'travel'` documents.
    ConsoleWindow { days: i32 },
    /// MCP semantics: `ends_on <= now() + make_interval(days => days)` with optional overdue inclusion.
    McpWindow { days: i32, include_overdue: bool },
}

/// Shared retrieval window for console pagination and hybrid rank fusion.
/// Matches the upper bound of context.search.
pub const SEARCH_CANDIDATES: i32 = 100;

/// Parameters for `query_search_documents`.
#[derive(Clone)]
pub struct SearchDocumentsQuery {
    pub query: Option<String>,
    pub kind: Option<RecordKind>,
    pub space: Option<String>,
    pub prefix: Option<RecordPrefix>,
    pub tags: Option<Vec<String>>,
    pub include_archived: bool,
    pub sql_limit: i32,
    pub expiring: Option<ExpiringSearchFilter>,
    pub origin: Option<OriginFilter>,
    pub source_prefix: Option<SourcePrefix>,
    pub sort: DocumentSortOrder,
}

/// Parameters for `query_expiring_documents` (`context.expiring_soon`).
pub struct ExpiringDocumentsQuery<'a> {
    /// `None` for documents and files.
    pub kind: Option<RecordKind>,
    pub days: i32,
    pub include_overdue: bool,
    pub include_snippet: bool,
    pub space: Option<&'a str>,
    pub prefix: Option<&'a RecordPrefix>,
    pub tags: Option<&'a [String]>,
    pub origin: Option<OriginFilter>,
    pub source_prefix: Option<&'a SourcePrefix>,
    pub sort: DocumentSortOrder,
    pub limit: i64,
    pub offset: i64,
}

/// Parameters for `query_browse_documents` (`context.records`).
pub struct BrowseDocumentsQuery<'a> {
    pub include_archived: bool,
    pub space: Option<&'a str>,
    pub prefix: Option<&'a RecordPrefix>,
    pub tags: Option<&'a [String]>,
    pub origin: Option<OriginFilter>,
    pub source_prefix: Option<&'a SourcePrefix>,
    pub sort: DocumentSortOrder,
    pub limit: i64,
    pub offset: i64,
}

pub(crate) fn map_document_list_row(
    r: sqlx::postgres::PgRow,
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
        match_type: if with_search_meta {
            Some(r.get("match_type"))
        } else {
            None
        },
    })
}

/// Both clients rank the same hybrid candidates before applying page limits.
/// Only rows in `preview_range` get snippets, excluding pagination lookahead.
/// Each branch uses its own short user transaction. No connection is held
/// waiting for the encoder, even when the pool has only one connection.
pub async fn query_search_documents(
    pools: &DbPools,
    caller: &Caller,
    options: &SearchOptions,
    mut q: SearchDocumentsQuery,
    preview_range: Range<usize>,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    let plain = q
        .query
        .as_deref()
        .is_some_and(crate::embeddings::plain_text);
    let mode = if plain
        && q.expiring.is_none()
        && q.origin.is_none()
        && q.source_prefix.is_none()
        && q.sort == DocumentSortOrder::Relevance
    {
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
    let lexical = async {
        let started = Instant::now();
        let result = pools
            .with_read_tx(caller, move |tx| {
                Box::pin(async move { lexical_with_timing(tx, &keywords).await })
            })
            .await;
        keyword_us = Some(started.elapsed().as_micros() as u64);
        let (rows, access) = result?;
        access_us = access;
        Ok::<_, ServiceError>(rows)
    };
    let semantic = crate::embeddings::search(options, pools, caller, q, &mut semantic_times);
    let mut preview_us = None;
    let result = async {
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

        // Preserve the complete candidate list for facets and pagination, but
        // never render off-page hits or the extra row used to detect more hits.
        let end = preview_range.end.min(rows.len());
        let Some(page) = rows.get_mut(preview_range.start..end) else {
            return Ok(rows);
        };
        if page.iter().any(|row| row.preview.is_some()) {
            let started = Instant::now();
            let page = pools
                .with_read_tx(caller, move |tx| {
                    Box::pin(async move {
                        load_search_previews(
                            tx,
                            &mut rows[preview_range.start..end],
                            query.as_deref(),
                        )
                        .await?;
                        Ok(rows)
                    })
                })
                .await;
            preview_us = Some(started.elapsed().as_micros() as u64);
            return page;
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
    result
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

async fn lexical_with_timing(
    tx: &mut UserTx,
    q: &SearchDocumentsQuery,
) -> Result<(Vec<DocumentListRow>, Option<i64>), ServiceError> {
    let (expiring_days, include_overdue, console_window) = match q.expiring {
        None => (None, false, false),
        Some(ExpiringSearchFilter::ConsoleWindow { days }) => (Some(days), true, true),
        Some(ExpiringSearchFilter::McpWindow {
            days,
            include_overdue,
        }) => (Some(days), include_overdue, false),
    };

    let rows = sqlx::query(include_str!("search_documents.sql"))
        .bind(q.query.as_deref())
        .bind(q.space.as_deref())
        .bind(q.prefix.as_ref().map(RecordPrefix::as_str))
        .bind(q.kind.map(RecordKind::as_str))
        .bind(q.tags.as_deref())
        .bind(q.include_archived)
        .bind(q.sql_limit)
        .bind(q.sort.as_str())
        .bind(expiring_days)
        .bind(include_overdue)
        .bind(console_window)
        .bind(q.origin.map(OriginFilter::as_str))
        .bind(
            q.source_prefix
                .as_ref()
                .map(SourcePrefix::email_external_key_prefix),
        )
        .bind(myctx_types::FILE_EXTRACTOR_VERSION)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?;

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

/// Records that expire soon, from `context.expiring_soon`.
pub async fn query_expiring_documents(
    pools: &DbPools,
    caller: &Caller,
    q: &ExpiringDocumentsQuery<'_>,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    query_expiring_documents_in_tx(&mut pools.begin_read_tx(caller).await?, q).await
}

pub(crate) async fn query_expiring_documents_in_tx(
    tx: &mut UserTx,
    q: &ExpiringDocumentsQuery<'_>,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    check_access_once(tx).await?;
    macro_rules! expiring_sql {
        ($snippet:literal, $order:literal) => {
            concat!(
                "SELECT
                   e.id, i.kind, e.space, i.prefix, e.title, ",
                $snippet,
                " AS snippet,
                   e.tags, context.record_key(i.id, i.space, i.external_key) AS external_key, e.starts_on, e.ends_on, e.days_left,
                   i.revision, i.sensitive, e.updated_at, context.person_name(i.updated_by) AS updated_by, i.archived_at,
                   context.my_record_access(i.id) AS my_access_level, context.may_read(i.id) AS can_read
                 FROM context.expiring_soon e
                 JOIN context.records i ON i.id = e.id
                 WHERE e.days_left <= $1
                   AND ($2::boolean OR e.days_left >= 0)
                   AND ($3::text IS NULL OR e.space = $3 OR EXISTS (
                         SELECT 1 FROM context.record_circles ic
                         WHERE ic.record_id = e.id AND ic.circle = $3
                       ))
                   AND ($4::text[] IS NULL OR e.tags @> $4::text[])
                   AND (
                     $5::text IS NULL
                     OR ($5 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
                     OR ($5 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
                   )
                   AND (
                     $6::text IS NULL
                     OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $6))
                   )
                   AND ($9::text IS NULL OR lower(i.prefix) = lower($9) OR starts_with(lower(i.prefix), lower($9) || '/'))
                   AND ($10::text IS NULL OR i.kind = $10)
                 ORDER BY ",
                $order,
                " LIMIT $7 OFFSET $8"
            )
        };
    }

    macro_rules! select_expiring_order {
        ($snippet:literal) => {
            match q.sort {
                DocumentSortOrder::Expiring | DocumentSortOrder::Relevance => {
                    expiring_sql!($snippet, "e.ends_on ASC, e.id ASC")
                }
                DocumentSortOrder::Updated => {
                    expiring_sql!($snippet, "i.updated_at DESC, i.id DESC")
                }
                DocumentSortOrder::Created => {
                    expiring_sql!($snippet, "i.created_at DESC, i.id DESC")
                }
                DocumentSortOrder::Title => expiring_sql!($snippet, "lower(i.title) ASC, i.id ASC"),
                DocumentSortOrder::Version => {
                    expiring_sql!($snippet, "i.revision DESC, i.updated_at DESC, i.id DESC")
                }
            }
        };
    }

    let sql: &'static str = if q.include_snippet {
        select_expiring_order!(
            "(SELECT left(regexp_replace(left(t.body, 1000), E'[\\r\\n\\t ]+', ' ', 'g'), 240)
              FROM context.record_texts t WHERE t.record_id = i.id AND NOT i.sensitive)"
        )
    } else {
        select_expiring_order!("NULL::text")
    };

    let rows = sqlx::query(sql)
        .bind(q.days)
        .bind(q.include_overdue)
        .bind(q.space)
        .bind(q.tags)
        .bind(q.origin.map(OriginFilter::as_str))
        .bind(q.source_prefix.map(SourcePrefix::email_external_key_prefix))
        .bind(q.limit)
        .bind(q.offset)
        .bind(q.prefix.map(RecordPrefix::as_str))
        .bind(q.kind.map(RecordKind::as_str))
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?;

    rows.into_iter()
        .map(|r| map_document_list_row(r, false))
        .collect()
}

/// Execute browse query on `context.records` with space/circle, tag, origin, and sort filters.
pub async fn query_browse_documents(
    tx: &mut UserTx,
    q: &BrowseDocumentsQuery<'_>,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    check_access_once(tx).await?;
    macro_rules! browse_sql {
        ($order:literal) => {
            concat!(
                "SELECT
                   i.id, i.kind, i.space, i.prefix, i.title,
                   (SELECT left(regexp_replace(left(t.body, 1000), E'[\\r\\n\\t ]+', ' ', 'g'), 240)
                    FROM context.record_texts t WHERE t.record_id = i.id AND NOT i.sensitive) AS snippet,
                   i.tags, context.record_key(i.id, i.space, i.external_key) AS external_key, i.starts_on, i.ends_on,
                   CASE WHEN i.ends_on IS NOT NULL
                     THEN FLOOR(EXTRACT(EPOCH FROM (i.ends_on - now())) / 86400)::integer
                     ELSE NULL
                   END AS days_left,
                   i.revision, i.sensitive, i.updated_at, context.person_name(i.updated_by) AS updated_by, i.archived_at,
                   context.my_record_access(i.id) AS my_access_level, context.may_read(i.id) AS can_read
                 FROM context.records i
                 WHERE i.kind = 'document' AND i.deleted_at IS NULL AND ($1::boolean OR i.archived_at IS NULL)
                   AND ($2::text IS NULL OR i.space = $2 OR EXISTS (
                         SELECT 1 FROM context.record_circles ic
                         WHERE ic.record_id = i.id AND ic.circle = $2
                       ))
                   AND ($3::text[] IS NULL OR i.tags @> $3::text[])
                   AND (
                     $4::text IS NULL
                     OR ($4 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
                     OR ($4 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
                   )
                   AND (
                     $5::text IS NULL
                     OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $5))
                   )
                   AND ($8::text IS NULL OR lower(i.prefix) = lower($8) OR starts_with(lower(i.prefix), lower($8) || '/'))
                 ORDER BY ",
                $order,
                " LIMIT $6 OFFSET $7"
            )
        };
    }

    let sql: &'static str = match q.sort {
        DocumentSortOrder::Updated | DocumentSortOrder::Relevance => {
            browse_sql!("i.updated_at DESC, i.id DESC")
        }
        DocumentSortOrder::Created => browse_sql!("i.created_at DESC, i.id DESC"),
        DocumentSortOrder::Title => browse_sql!("lower(i.title) ASC, i.id ASC"),
        DocumentSortOrder::Expiring => {
            browse_sql!("i.ends_on ASC NULLS LAST, i.updated_at DESC, i.id DESC")
        }
        DocumentSortOrder::Version => browse_sql!("i.revision DESC, i.updated_at DESC, i.id DESC"),
    };

    let rows = sqlx::query(sql)
        .bind(q.include_archived)
        .bind(q.space)
        .bind(q.tags)
        .bind(q.origin.map(OriginFilter::as_str))
        .bind(q.source_prefix.map(SourcePrefix::email_external_key_prefix))
        .bind(q.limit)
        .bind(q.offset)
        .bind(q.prefix.map(RecordPrefix::as_str))
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?;

    rows.into_iter()
        .map(|r| map_document_list_row(r, false))
        .collect()
}

/// How many attached files of each document the caller can see.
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
         WHERE l.from_id = ANY($1::uuid[]) AND l.relation = 'attachment' AND f.archived_at IS NULL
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
