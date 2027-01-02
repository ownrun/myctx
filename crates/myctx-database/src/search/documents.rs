//! The search by words in documents and files, and what a list says about them.

use std::collections::HashMap;
use std::ops::Range;

use jiff::Timestamp;
use myctx_types::{
    AclRole, ConnectedAccountPrefix, DocumentSortOrder, FileKind, OriginFilter, PageNumber,
    RecordKind, RecordPrefix, RecordUuid, SnippetSegment, SpaceName,
};
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::access::check_access_once;
use crate::records::files::{FileRow, file_columns, map_file};
use crate::search::lists::RecordFilter;
use crate::tx::UserTx;
use crate::{
    Caller, Database, RowEntityUuid, RowTimestamp, RowValidated, ServiceError, from_sqlx,
    to_raw_uuids,
};

/// An instruction for the final, version-checked read. Never includes body text.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SearchPreview {
    Headline {
        terms: String,
    },
    Start,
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
    pub preview: Option<SearchPreview>,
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
    pub exact_title: bool,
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

/// Shared retrieval window for console pagination and hybrid rank fusion.
/// Matches the upper bound of context.search.
pub const SEARCH_CANDIDATES: i32 = 100;

/// What to search for.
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

pub(super) fn map_document_list_row(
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

/// The hits of a search by words.
pub struct WordHits {
    pub rows: Vec<DocumentListRow>,
    /// How many microseconds the check of the access took. Missing without hits.
    pub access_us: Option<i64>,
    /// `file_type` left out files that match, because the caller must ask for them.
    pub unreadable_left_out: bool,
}

/// Search by words only. Show the hits with [`load_shown`].
pub async fn search_by_words(
    Database { pools, .. }: &Database,
    caller: &Caller,
    q: SearchDocumentsQuery,
) -> Result<WordHits, ServiceError> {
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let (rows, access_us) = lexical_with_timing(tx, &q).await?;
                let unreadable_left_out = q.filter.file_type.is_some()
                    && !search_rows(tx, &q, Some("hidden"), 1).await?.is_empty();
                Ok(WordHits {
                    rows,
                    access_us,
                    unreadable_left_out,
                })
            })
        })
        .await
}

/// Load what only the hits in `shown` need: their snippets, and what a list says about a file. There can be fewer hits.
pub async fn load_shown(
    Database { pools, .. }: &Database,
    caller: &Caller,
    mut rows: Vec<DocumentListRow>,
    shown: Range<usize>,
    query: Option<String>,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let end = shown.end.min(rows.len());
                let page = rows.get_mut(shown.start..end).unwrap_or_default();
                load_search_previews(tx, page, query.as_deref()).await?;
                load_files(tx, page).await?;
                Ok(rows)
            })
        })
        .await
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
async fn load_search_previews(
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
pub(super) fn shown_page(
    page: Option<i32>,
    extractor: Option<i32>,
) -> Result<Option<PageNumber>, ServiceError> {
    page.filter(|_| extractor == Some(myctx_types::FILE_EXTRACTOR_VERSION))
        .map(PageNumber::try_new)
        .transpose()
        .map_err(|err| ServiceError::Internal(err.into()))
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
                .connected_account_prefix
                .as_ref()
                .map(ConnectedAccountPrefix::email_external_key_prefix),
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

/// The hits by words, and how many microseconds the check of the access took.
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
                (None, _, Some("title+fts" | "filter")) => Some(SearchPreview::Start),
                _ => None,
            };
            Ok(row)
        })
        .collect::<Result<Vec<_>, ServiceError>>()?;
    Ok((hits, access_us))
}

/// What a list says about each file in it. One query for the page.
pub(super) async fn load_files(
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
        file_columns!(),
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
pub(super) async fn load_file_counts(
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
    use anyhow::Result;
    use myctx_types::{DocumentSortOrder, PageNumber, SnippetSegment};
    use rstest::rstest;
    use sqlx::Executor as _;

    use super::{SearchDocumentsQuery, lexical_with_timing, load_search_previews, split_matches};
    use crate::search::lists::RecordFilter;
    use crate::workload::{StoreFixture, checks, with_many_records};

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

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18 and pgvector"]
    async fn a_search_works_only_for_its_hits() -> Result<()> {
        with_many_records(async |env| {
            keyword_search(env).await?;
            page_search(env).await?;
            passage_search(env).await
        })
        .await
    }

    fn plain(text: &str) -> SnippetSegment {
        SnippetSegment {
            text: text.to_string(),
            highlight: false,
        }
    }

    fn relevance(text: &str, limit: i32) -> SearchDocumentsQuery {
        SearchDocumentsQuery {
            query: Some(text.into()),
            filter: RecordFilter::default(),
            sql_limit: limit,
            sort: DocumentSortOrder::Relevance,
        }
    }

    // Use the application's prepared page read, including its parent version
    // guard. A long note with a title-only match needs no body highlighting.
    async fn passage_search(env: &StoreFixture) -> Result<()> {
        let mut tx = env.begin_vault_tx().await?;
        tx.execute("RESET ROLE; SET LOCAL track_functions = 'all'; SET LOCAL plan_cache_mode = force_generic_plan")
        .await?;
        tx.execute(
            "SET LOCAL ROLE myctx_request; SET LOCAL myctx.scopes = 'context:read,context:write'",
        )
        .await?;
        tx.execute(
        "SELECT context.add_record('document',context.acting_user(),'Observatory',repeat('quiet garden path ',800)),
                context.add_record('document',context.acting_user(),'Garden',repeat('quiet garden path ',800)||'Observatory')",
    )
    .await?;
        // A reused backend can have unflushed function counts from a prior
        // transaction. Count only the work performed by this search.
        let calls = "SELECT coalesce(pg_stat_get_xact_function_calls(
             'context.preview_window(text,tsquery,regconfig[],context.preview_passages)'::regprocedure),0),
             coalesce(pg_stat_get_xact_function_calls(
             'context.search_headline(text,tsquery,regconfig[])'::regprocedure),0)";
        let before: (i64, i64) = sqlx::query_as(calls).fetch_one(&mut *tx).await?;
        let query = relevance("observatory", 10);
        let (mut hits, _) = lexical_with_timing(&mut tx, &query).await?;
        assert_eq!(hits.len(), 2);
        let mut stale = hits.clone();
        stale[0].revision -= 1;
        load_search_previews(&mut tx, &mut stale[..1], query.query.as_deref()).await?;
        assert!(stale[0].snippet.is_none());
        load_search_previews(&mut tx, &mut hits, query.query.as_deref()).await?;
        assert_eq!(hits[0].title, "Observatory");
        assert_eq!(
            hits[0].snippet,
            Some(vec![plain(&"quiet garden path ".repeat(14)[..240])])
        );
        assert!(
            hits[1]
                .snippet
                .as_deref()
                .is_some_and(|s| s.iter().any(|s| s.highlight && s.text == "Observatory"))
        );
        let after: (i64, i64) = sqlx::query_as(calls).fetch_one(&mut *tx).await?;
        assert_eq!(
            (after.0 - before.0, after.1 - before.1),
            (2, 1),
            "two visible previews, only one headline"
        );
        tx.rollback().await?;
        Ok(())
    }

    // All titles match. One batch ranks every record. Point policies still check the winners on a generic plan.
    async fn keyword_search(env: &StoreFixture) -> Result<()> {
        let mut tx = env.begin_vault_tx().await?;
        tx.execute(
        "RESET ROLE; SET LOCAL track_functions='all'; SET LOCAL plan_cache_mode=force_generic_plan",
    )
    .await?;
        let before = checks(&mut tx).await?;
        tx.execute(
            "SET LOCAL ROLE myctx_request; SET LOCAL myctx.scopes='context:read,vault:read'",
        )
        .await?;
        let query = relevance("review", 10);
        let (mut hits, _) = lexical_with_timing(&mut tx, &query).await?;
        assert_eq!(hits.len(), query.sql_limit as usize);
        assert!(
            hits.iter()
                .all(|hit| hit.snippet.is_none() && hit.my_access.is_some())
        );
        let calls = "SELECT coalesce(pg_stat_get_xact_function_calls(
         'context.search_headline(text,tsquery,regconfig[])'::regprocedure),0),
         coalesce(pg_stat_get_xact_function_calls('context.search_norm(text)'::regprocedure),0)";
        let (rendered, _): (i64, i64) = sqlx::query_as(calls).fetch_one(&mut *tx).await?;
        assert_eq!(rendered, 0, "ranking must not render headlines");

        tx.execute("RESET ROLE").await?;
        let ranked = checks(&mut tx).await?;
        assert_eq!(ranked.1 - before.1, 1, "one batch for all keyword sources");
        assert!(
            ranked.0 - before.0 <= 2 * i64::from(query.sql_limit),
            "{} checks of single records",
            ranked.0 - before.0
        );
        tx.execute("SET LOCAL ROLE myctx_request").await?;

        // Only the selected page should render, even with a cached plan.
        load_search_previews(&mut tx, &mut hits[3..5], query.query.as_deref()).await?;
        // A changed revision or narrower read scope must suppress the second read.
        hits[5].revision -= 1;
        load_search_previews(&mut tx, &mut hits[5..6], query.query.as_deref()).await?;
        tx.execute("SET LOCAL myctx.scopes='vault:read'").await?;
        load_search_previews(&mut tx, &mut hits[6..7], query.query.as_deref()).await?;
        hits.iter().enumerate().for_each(|(pos, hit)| {
            let shown = (3..5).contains(&pos).then(|| vec![plain("abcdefgh")]);
            assert_eq!(hit.snippet, shown);
            assert_eq!(hit.match_type.as_deref(), Some("title+fts"));
        });
        let (rendered, normalized): (i64, i64) = sqlx::query_as(calls).fetch_one(&mut *tx).await?;
        assert_eq!(rendered, 2, "render one headline per visible page row");
        assert!(normalized < 20, "normalized stored text {normalized} times");
        tx.rollback().await?;
        Ok(())
    }

    // Both pages of every file match. Only the files that are shown read a page again.
    async fn page_search(env: &StoreFixture) -> Result<()> {
        let mut tx = env.begin_vault_tx().await?;
        tx.execute(
        "RESET ROLE; SET LOCAL track_functions='all'; SET LOCAL plan_cache_mode=force_generic_plan",
    )
    .await?;
        let excerpts = "SELECT coalesce(pg_stat_get_xact_function_calls(
        'context.page_excerpt(text,text,tsvector[])'::regprocedure),0)";
        let before = checks(&mut tx).await?;
        tx.execute(
            "SET LOCAL ROLE myctx_request; SET LOCAL myctx.scopes='context:read,vault:read'",
        )
        .await?;
        let mut query = relevance("zircon", 2);
        query.sort = DocumentSortOrder::Title;
        let (mut hits, _) = lexical_with_timing(&mut tx, &query).await?;
        let pages: Vec<_> = hits
            .iter()
            .map(|hit| (hit.title.as_str(), hit.page))
            .collect();
        let first = PageNumber::try_new(1).ok();
        assert_eq!(pages, [("Scan 1", first), ("Scan 10", first)]);
        assert_eq!(
            sqlx::query_scalar::<_, i64>(excerpts)
                .fetch_one(&mut *tx)
                .await?,
            0
        );

        // A new extraction keeps the revision. Do not show other text as the match.
        let mut stale = hits.clone();
        load_search_previews(&mut tx, &mut hits[..1], query.query.as_deref()).await?;
        assert_eq!(hits[0].excerpt.as_deref(), Some("zircon page 1"));
        assert_eq!(
            sqlx::query_scalar::<_, i64>(excerpts)
                .fetch_one(&mut *tx)
                .await?,
            1
        );
        tx.execute("RESET ROLE; UPDATE context.record_pages SET body='different text'; SET LOCAL ROLE myctx_request")
        .await?;
        load_search_previews(&mut tx, &mut stale, query.query.as_deref()).await?;
        assert!(stale.iter().all(|hit| hit.excerpt.is_none()));
        tx.execute("RESET ROLE").await?;
        let after = checks(&mut tx).await?;
        assert_eq!(after.1 - before.1, 1, "one batch for all pages");
        assert!(
            after.0 - before.0 <= 30,
            "{} checks of single records",
            after.0 - before.0
        );
        tx.rollback().await?;
        Ok(())
    }
}
