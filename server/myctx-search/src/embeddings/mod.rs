//! Optional hosted encoding with local retrieval. No HTTP inside PostgreSQL transactions.
mod index;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use myctx_caller::Caller;
use myctx_database::Database;
use myctx_database::search::documents::{DocumentListRow, SearchDocumentsQuery};
use myctx_database::search::meaning::{ready_model, reserve_query, search_by_vector};
use myctx_embeddings::{EmbeddingError, EmbeddingProvider};
use tokio::sync::Semaphore;

pub use self::index::run_indexer;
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

/// Check enrollment and accessible vectors before sending any query text.
/// The caller handles fallback using the actual keyword results.
pub(crate) async fn search(
    options: &SearchOptions,
    database: &Database,
    caller: &Caller,
    q: SearchDocumentsQuery,
    times: &mut QueryTimes,
) -> Vec<DocumentListRow> {
    let result = try_search(options, database, caller, q, times).await;
    if result.is_some() {
        times.outcome = Some("ranked");
    }
    result.unwrap_or_default()
}

async fn try_search(
    options: &SearchOptions,
    database: &Database,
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
    times.outcome = Some("readiness_error");
    let started = Instant::now();
    let ready = ready_model(database, caller, default_key, trusted, q.clone()).await;
    times.readiness = Some(started.elapsed());
    let ready = ready.map_err(|e| unavailable("readiness", None, &e)).ok()?;
    times.outcome = Some("ineligible");
    let model = ready?;
    let name = model.name().to_owned();
    times.outcome = Some("profile_unavailable");
    times.profile = Some(name.clone());
    let provider = profiles.get(name.as_str()).filter(|p| {
        p.model_key().as_ref() == Ok(model.key()) && p.accepts_protected_inputs() == model.trusted()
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
        reserve_query(database, caller, query.len()).await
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
    let encoded = provider.embed(&[query], QUERY_TIMEOUT).await;
    times.encode = Some(started.elapsed());
    drop(permit);
    times.outcome = Some("timeout");
    if let Err(EmbeddingError::Timeout) = encoded {
        let error = format!("no reply within {} ms", QUERY_TIMEOUT.as_millis());
        unavailable("encoder", Some(&name), &error);
        return None;
    }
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
    let rows = search_by_vector(database, caller, q, model, vector.into_inner()).await;
    times.scoring = Some(started.elapsed());
    rows.map_err(|e| unavailable("ranking", Some(&name), &e))
        .ok()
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
    use myctx_database::search::documents::SearchPreview;
    use myctx_types::{PageNumber, RecordKind, RecordPrefix, RecordUuid};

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
