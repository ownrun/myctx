//! Optional hosted encoding with local retrieval. No HTTP inside PostgreSQL transactions.
mod index;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use myctx_caller::{Caller, ServiceError};
use myctx_database::db::DbPools;
use myctx_database::from_sqlx;
use myctx_database::tx::UserTx;
use myctx_embeddings::{EmbeddingError, EmbeddingProvider};
use myctx_records::quotas;
use myctx_types::{EmbeddingModelKey, RecordKind, RecordPrefix};
use sqlx::Row;
use tokio::sync::Semaphore;
use tokio::time::error::Elapsed;

pub use self::index::run_indexer;
use crate::documents::{
    DocumentListRow, SearchDocumentsQuery, SearchPreview, map_document_list_row, shown_page,
};
use crate::options::SearchOptions;

const QUERY_TIMEOUT: Duration = Duration::from_millis(900);
static QUERY_SLOTS: Semaphore = Semaphore::const_new(4);

pub(crate) fn plain_text(query: &str) -> bool {
    query.chars().any(char::is_alphanumeric)
        && !query.contains('"')
        && !query
            .split_whitespace()
            .any(|s| s.starts_with('-') || s.eq_ignore_ascii_case("OR"))
}

/// Durations are absent for stages the request skipped.
#[derive(Default)]
pub(crate) struct QueryTimes {
    pub readiness: Option<Duration>,
    pub budget: Option<Duration>,
    pub encode: Option<Duration>,
    pub scoring: Option<Duration>,
    pub outcome: Option<&'static str>,
    pub profile: Option<String>,
}

/// The search still succeeds with keyword results, so nobody else sees this.
fn unavailable(stage: &'static str, profile: Option<&str>, error: &dyn std::fmt::Display) {
    tracing::warn!(
        target: "myctx::search",
        stage,
        profile,
        error = %error,
        "semantic search failed, using keyword results"
    );
}

/// Leaves out an answer that came too late, no matter who noticed it: the deadline of the search and the one of the
/// request end at almost the same time.
fn in_time<T>(
    encoded: Result<Result<T, EmbeddingError>, Elapsed>,
) -> Option<Result<T, EmbeddingError>> {
    encoded
        .ok()
        .filter(|result| !matches!(result, Err(EmbeddingError::Timeout)))
}

/// Check enrollment and accessible vectors before sending any query text.
/// The caller handles fallback using the actual keyword results.
pub(crate) async fn search(
    options: &SearchOptions,
    pools: &DbPools,
    caller: &Caller,
    q: SearchDocumentsQuery,
    times: &mut QueryTimes,
) -> Vec<DocumentListRow> {
    let result = try_search(options, pools, caller, q, times).await;
    if result.is_some() {
        times.outcome = Some("ranked");
    }
    result.unwrap_or_default()
}

enum Selection<'a> {
    Active {
        default: Option<&'a EmbeddingModelKey>,
        trusted: bool,
    },
    Pinned {
        key: &'a EmbeddingModelKey,
        trusted: bool,
    },
}

async fn set_search_scope(
    tx: &mut UserTx,
    selection: Selection<'_>,
    q: &SearchDocumentsQuery,
) -> Result<Option<(String, EmbeddingModelKey, bool)>, ServiceError> {
    let (key, trusted, resolve) = match selection {
        Selection::Active { default, trusted } => (default, trusted, true),
        Selection::Pinned { key, trusted } => (Some(key), trusted, false),
    };
    let scope: Option<(String, String, bool)> = sqlx::query_as(include_str!("scope.sql"))
        .bind(key.map(EmbeddingModelKey::as_str))
        .bind(trusted)
        .bind(resolve)
        .bind(&q.filter.space)
        .bind(q.filter.prefix.as_ref().map(RecordPrefix::as_str))
        .bind(q.filter.kind.map(RecordKind::as_str))
        .bind(&q.filter.tags)
        .bind(q.filter.archived().as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    scope
        .map(|(name, key, trusted)| Ok((name, EmbeddingModelKey::try_new(key)?, trusted)))
        .transpose()
        .map_err(ServiceError::Internal)
}

async fn try_search(
    options: &SearchOptions,
    pools: &DbPools,
    caller: &Caller,
    q: SearchDocumentsQuery,
    times: &mut QueryTimes,
) -> Option<Vec<DocumentListRow>> {
    let query = q.query.as_deref()?;
    let profiles = &options.profiles;
    let default = profiles.get("default");
    let default_key = default
        .map(EmbeddingProvider::model_key)
        .transpose()
        .map_err(|e| unavailable("configuration", None, &e))
        .ok()?;
    let trusted = default.is_some_and(|p| p.accepts_protected_inputs());
    let filters = q.clone();
    times.outcome = Some("readiness_error");
    let started = Instant::now();
    let ready = pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let selection = Selection::Active {
                    default: default_key.as_ref(),
                    trusted,
                };
                let Some(profile) = set_search_scope(tx, selection, &filters).await? else {
                    return Ok(None);
                };
                let ready = sqlx::query_scalar::<_, bool>(include_str!("ready.sql"))
                    .bind(profile.1.as_str())
                    .bind(myctx_types::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_types::IMPORTED_OCR_VERSION)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                Ok(ready.then_some(profile))
            })
        })
        .await;
    times.readiness = Some(started.elapsed());
    let ready = ready.map_err(|e| unavailable("readiness", None, &e)).ok()?;
    times.outcome = Some("ineligible");
    let (name, model_key, trusted) = ready?;
    times.outcome = Some("profile_unavailable");
    times.profile = Some(name.clone());
    let provider = profiles.get(name.as_str()).filter(|p| {
        p.model_key().as_ref() == Ok(&model_key) && p.accepts_protected_inputs() == trusted
    });
    let Some(provider) = provider else {
        unavailable(
            "configuration",
            Some(&name),
            &"the active model does not match this server's embedding settings",
        );
        return None;
    };
    times.outcome = Some("busy");
    let permit = QUERY_SLOTS.try_acquire().ok()?;
    times.outcome = Some("budget_error");
    let started = Instant::now();
    let reservation = if options.limits_embeddings {
        quotas::reserve_embedding_bytes(pools, caller, None, query.len()).await
    } else {
        Ok(true)
    };
    times.budget = Some(started.elapsed());
    let reserved = reservation
        .map_err(|e| unavailable("budget", Some(&name), &e))
        .ok()?;
    if !reserved {
        times.outcome = Some("quota");
        return None;
    }
    let started = Instant::now();
    let encoded =
        tokio::time::timeout(QUERY_TIMEOUT, provider.embed(&[query], QUERY_TIMEOUT)).await;
    times.encode = Some(started.elapsed());
    drop(permit);
    times.outcome = Some("timeout");
    let Some(encoded) = in_time(encoded) else {
        let error = format!("no reply within {} ms", QUERY_TIMEOUT.as_millis());
        unavailable("encoder", Some(&name), &error);
        return None;
    };
    times.outcome = Some("encoder_error");
    let vector = encoded
        .map_err(|e| {
            let error = anyhow::Error::from(e);
            unavailable("encoder", Some(&name), &format_args!("{error:#}"));
        })
        .ok()?
        .pop()?;
    times.outcome = Some("scoring_error");
    let started = Instant::now();
    let rows = pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let selection = Selection::Pinned {
                    key: &model_key,
                    trusted,
                };
                set_search_scope(tx, selection, &q).await?;
                sqlx::query(include_str!("rank.sql"))
                    .bind(vector.as_slice())
                    .bind(model_key.as_str())
                    .bind(q.sql_limit)
                    .bind(myctx_types::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_types::IMPORTED_OCR_VERSION)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await;
    times.scoring = Some(started.elapsed());
    let rows = rows
        .map_err(|e| unavailable("ranking", Some(&name), &e))
        .ok()?;
    Some(
        rows.into_iter()
            .map(|r| {
                let start_char: i32 = r.get("start_char");
                let end_char: i32 = r.get("end_char");
                let page: Option<i32> = r.get("page");
                let extractor: i32 = r.get("extractor");
                let mut row = map_document_list_row(r, true)?;
                row.page = shown_page(page, Some(extractor))?;
                // Nobody reads a sensitive text without an entry in its log.
                row.preview = (!row.sensitive).then_some(match page {
                    None => SearchPreview::Passage {
                        start_char,
                        end_char,
                    },
                    Some(page) => SearchPreview::PagePassage {
                        extractor,
                        page,
                        start_char,
                        end_char,
                    },
                });
                Ok(row)
            })
            .filter_map(|row: Result<_, ServiceError>| {
                row.map_err(
                    |e| tracing::error!(error = %e, "left out a search result that cannot be read"),
                )
                .ok()
            })
            .collect(),
    )
}

// A record can match keywords in its name and semantics on a page.
fn merge_matches(hit: &mut DocumentListRow, other: DocumentListRow) {
    if hit.revision == other.revision
        && hit.page.is_none()
        && (other.page.is_some() || hit.preview.is_none())
    {
        hit.page = other.page;
        hit.preview = other.preview;
    }
}

pub(crate) fn fuse(
    mut lexical: Vec<DocumentListRow>,
    mut dense: Vec<DocumentListRow>,
    limit: usize,
) -> Vec<DocumentListRow> {
    if dense.is_empty() {
        lexical.truncate(limit);
        return lexical;
    }
    if lexical.is_empty() {
        dense.truncate(limit);
        return dense;
    }
    // Reciprocal rank fusion. Prefer lexical snippets when both branches hit.
    let reciprocal_rank = |pos: usize| 1.0 / (11 + pos) as f64;
    let mut indices = HashMap::new();
    let mut hits: Vec<(f64, DocumentListRow)> = Vec::new();
    [lexical, dense]
        .into_iter()
        .flat_map(|arm| arm.into_iter().enumerate())
        .for_each(|(pos, row)| {
            let idx = match indices.entry(row.id) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let index = hits.len();
                    entry.insert(index);
                    // Exact titles lead the keyword list. Give them the
                    // equivalent of a first-place hit so even an unindexed
                    // title beats a partial match in both lists.
                    let bonus = if row.exact_title {
                        reciprocal_rank(0)
                    } else {
                        0.0
                    };
                    hits.push((bonus, row));
                    index
                }
                std::collections::hash_map::Entry::Occupied(entry) => {
                    let index = *entry.get();
                    merge_matches(&mut hits[index].1, row);
                    index
                }
            };
            hits[idx].0 += reciprocal_rank(pos);
        });
    hits.sort_by(|a, b| b.0.total_cmp(&a.0));
    hits.into_iter()
        .take(limit)
        .map(|(score, mut row)| {
            row.score = Some(score);
            row
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use myctx_types::{PageNumber, RecordUuid};

    use super::*;

    fn doc_id(id: u128) -> anyhow::Result<RecordUuid> {
        Ok(RecordUuid::from_non_nil(uuid::Uuid::from_u128(id))?)
    }

    fn hit(id: u128, source: &str) -> anyhow::Result<DocumentListRow> {
        Ok(DocumentListRow {
            id: doc_id(id)?,
            kind: RecordKind::File,
            prefix: RecordPrefix::try_new("")?,
            space: myctx_types::SpaceName::try_new("example")?,
            title: "example".into(),
            snippet: None,
            preview: Some(SearchPreview::Headline {
                terms: source.into(),
            }),
            tags: vec![],
            external_key: None,
            starts_on: None,
            ends_on: None,
            days_left: None,
            revision: 1,
            sensitive: false,
            updated_at: jiff::Timestamp::now(),
            updated_by: "test".into(),
            archived_at: None,
            my_access: Some(myctx_types::AclRole::Owner),
            can_read: true,
            exact_title: false,
            score: Some(0.7),
            match_type: Some(source.into()),
            page: None,
            excerpt: None,
            file_count: 0,
            file: None,
        })
    }

    #[test]
    fn fusion_deduplicates_and_prefers_lexical_snippets() -> anyhow::Result<()> {
        let result = fuse(
            vec![hit(1, "fts")?, hit(2, "fts")?],
            vec![hit(3, "semantic")?, hit(2, "semantic")?],
            3,
        );
        let ids: Vec<_> = result.iter().map(|r| r.id.as_uuid().as_u128()).collect();
        assert_eq!(ids, [2, 1, 3]);
        assert!(
            matches!(&result[0].preview, Some(SearchPreview::Headline { terms }) if terms == "fts")
        );
        assert_eq!(fuse(vec![hit(1, "fts")?], vec![], 1)[0].score, Some(0.7));
        Ok(())
    }

    #[test]
    fn fusion_only_carries_the_page_of_the_same_revision() -> anyhow::Result<()> {
        let mut dense = hit(1, "semantic")?;
        dense.page = Some(PageNumber::try_new(4)?);
        let result = fuse(vec![hit(1, "fts")?], vec![dense.clone()], 1);
        assert_eq!(result[0].page, dense.page);
        let mut lexical = hit(1, "page")?;
        lexical.page = Some(PageNumber::try_new(2)?);
        let result = fuse(vec![lexical.clone()], vec![dense.clone()], 1);
        assert_eq!(result[0].page, lexical.page);
        dense.revision += 1;
        let result = fuse(vec![hit(1, "fts")?], vec![dense], 1);
        assert!(result[0].page.is_none());
        Ok(())
    }

    #[test]
    fn exact_titles_keep_priority_without_vectors() -> anyhow::Result<()> {
        let mut exact = hit(1, "title+fts")?;
        exact.exact_title = true;
        let mut another = hit(2, "title+fts")?;
        another.exact_title = true;
        let result = fuse(
            vec![exact, another, hit(3, "title+fts")?],
            vec![hit(3, "semantic")?],
            3,
        );
        let ids: Vec<_> = result.iter().map(|r| r.id.as_uuid().as_u128()).collect();
        assert_eq!(ids, [1, 2, 3]);
        assert!(result[1].score > result[2].score);
        Ok(())
    }

    #[test]
    fn fusion_trims_single_branch_results() -> anyhow::Result<()> {
        let rows = || -> anyhow::Result<Vec<_>> { Ok(vec![hit(1, "fts")?, hit(2, "fts")?]) };
        assert_eq!(fuse(rows()?, vec![], 1).len(), 1);
        assert_eq!(fuse(vec![], rows()?, 1).len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn both_deadlines_are_the_same_outcome() {
        let limit = Duration::ZERO;
        let search = tokio::time::timeout(limit, std::future::pending()).await;
        assert!(search.is_err() && in_time::<()>(search).is_none());
        assert!(in_time::<()>(Ok(Err(EmbeddingError::Timeout))).is_none());
        // Any other error is one of the provider.
        let failed = EmbeddingError::Failed(anyhow::anyhow!("no key"));
        assert!(in_time::<()>(Ok(Err(failed))).is_some_and(|e| e.is_err()));
        assert!(in_time(Ok(Ok(()))).is_some_and(|vectors| vectors.is_ok()));
    }

    #[test]
    fn keep_structured_search_local() {
        assert!(plain_text("как починить EB-1A"));
        [
            "",
            "  ",
            "!!",
            "travel -visa",
            "\"exact phrase\"",
            "foo OR bar",
        ]
        .into_iter()
        .for_each(|q| {
            assert!(!plain_text(q));
        });
    }
}
