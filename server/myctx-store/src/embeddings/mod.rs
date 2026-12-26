//! Optional hosted encoding with local retrieval. No HTTP inside PostgreSQL transactions.
mod index;
mod provider;
mod vector;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use myctx_core::config::Config;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::types::SearchMatch;
use myctx_types::{EmbeddingModelKey, FileUuid};
use sqlx::Row;
use tokio::sync::Semaphore;

pub use self::index::run_indexer;
use self::provider::EmbeddingProvider;
pub use self::provider::{ProviderCheck, check_provider, model_identity};
use crate::documents::{
    DocumentListRow, SearchDocumentsQuery, SearchPreview, map_document_list_row,
};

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
    cfg: &Config,
    pools: &DbPools,
    ctx: &TxContext,
    q: SearchDocumentsQuery,
    times: &mut QueryTimes,
) -> Vec<DocumentListRow> {
    let result = try_search(cfg, pools, ctx, q, times).await;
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
    conn: &mut sqlx::PgConnection,
    selection: Selection<'_>,
    q: &SearchDocumentsQuery,
) -> Result<Option<(String, EmbeddingModelKey, bool)>, AppError> {
    let (key, trusted, resolve) = match selection {
        Selection::Active { default, trusted } => (default, trusted, true),
        Selection::Pinned { key, trusted } => (Some(key), trusted, false),
    };
    let scope: Option<(String, String, bool)> = sqlx::query_as(include_str!("scope.sql"))
        .bind(key.map(EmbeddingModelKey::as_str))
        .bind(&q.space)
        .bind(&q.tags)
        .bind(crate::FILE_EXTRACTOR_VERSION)
        .bind(myctx_core::types::IMPORTED_OCR_VERSION)
        .bind(q.include_archived)
        .bind(trusted)
        .bind(resolve)
        .fetch_optional(conn)
        .await
        .map_err(AppError::from_sqlx)?;
    scope
        .map(|(name, key, trusted)| Ok((name, EmbeddingModelKey::try_new(key)?, trusted)))
        .transpose()
        .map_err(AppError::Internal)
}

async fn try_search(
    cfg: &Config,
    pools: &DbPools,
    ctx: &TxContext,
    q: SearchDocumentsQuery,
    times: &mut QueryTimes,
) -> Option<Vec<DocumentListRow>> {
    let query = q.query.as_deref()?;
    let profiles = &cfg.secrets.embedding_profiles;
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
        .with_user_tx(ctx, move |tx| {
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
                    .bind(crate::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_core::types::IMPORTED_OCR_VERSION)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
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
    let reservation = pools.reserve_embedding_bytes(ctx, None, query.len()).await;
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
        tokio::time::timeout(QUERY_TIMEOUT, provider.encode(&[query], QUERY_TIMEOUT)).await;
    times.encode = Some(started.elapsed());
    drop(permit);
    // The HTTP client and the outer deadline can expire on the same poll.
    let encoded = encoded.ok().filter(|result| {
        !result.as_ref().is_err_and(|e| {
            e.downcast_ref::<reqwest::Error>()
                .is_some_and(reqwest::Error::is_timeout)
        })
    });
    times.outcome = Some("timeout");
    let Some(encoded) = encoded else {
        let error = format!("no reply within {} ms", QUERY_TIMEOUT.as_millis());
        unavailable("encoder", Some(&name), &error);
        return None;
    };
    times.outcome = Some("encoder_error");
    let vector = encoded
        .map_err(|e| unavailable("encoder", Some(&name), &format_args!("{e:#}")))
        .ok()?
        .pop()?;
    times.outcome = Some("scoring_error");
    let started = Instant::now();
    let rows = pools
        .with_user_tx(ctx, move |tx| {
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
                    .bind(crate::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_core::types::IMPORTED_OCR_VERSION)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
            })
        })
        .await;
    times.scoring = Some(started.elapsed());
    let rows = rows
        .map_err(|e| unavailable("ranking", Some(&name), &e))
        .ok()?;
    Some(
        rows.into_iter()
            .filter_map(|r| {
                let start: Option<i32> = r.get("start_char");
                let end: Option<i32> = r.get("end_char");
                let evidence = r.get("semantic_evidence");
                let mut row = map_document_list_row(r, true).ok()?;
                row.semantic_evidence = evidence;
                row.preview = start
                    .zip(end)
                    .map(|(start_char, end_char)| SearchPreview::Passage {
                        start_char,
                        end_char,
                    });
                Some(row)
            })
            .collect(),
    )
}

// A document can match keywords in its body and semantics on an attachment.
fn merge_matches(hit: &mut DocumentListRow, other: DocumentListRow) {
    if hit.version == other.version {
        if hit.preview.is_none() {
            hit.preview = other.preview;
        }
        hit.semantic_evidence = other.semantic_evidence;
    }
    merge_targets(hit, other.matches);
}

#[derive(PartialEq, Eq, Hash)]
enum MatchIdentity {
    File(FileUuid),
    SecretField(String),
}

fn match_identity(m: &SearchMatch) -> MatchIdentity {
    match m {
        SearchMatch::SecretField { key } => MatchIdentity::SecretField(key.clone()),
        SearchMatch::SecretFile { file_id, .. } | SearchMatch::File { file_id, .. } => {
            MatchIdentity::File(*file_id)
        }
    }
}

pub(crate) fn merge_targets(hit: &mut DocumentListRow, other: Option<Vec<SearchMatch>>) {
    let Some(extra) = other else {
        return;
    };
    if extra.is_empty() {
        return;
    }
    let matches = hit.matches.get_or_insert_with(Vec::new);
    let mut positions: HashMap<MatchIdentity, usize> = matches
        .iter()
        .enumerate()
        .map(|(i, target)| (match_identity(target), i))
        .collect();
    extra.into_iter().for_each(|target| {
        let id = match_identity(&target);
        if let Some(&index) = positions.get(&id) {
            let same = &mut matches[index];
            if same.page().is_none() && target.page().is_some() {
                *same = target;
            }
        } else {
            positions.insert(id, matches.len());
            matches.push(target);
        }
    });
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
    use myctx_types::{DocumentUuid, PageNumber};

    use super::*;

    fn doc_id(id: u128) -> anyhow::Result<DocumentUuid> {
        Ok(DocumentUuid::from_non_nil(uuid::Uuid::from_u128(id))?)
    }

    fn file_id(id: u128) -> anyhow::Result<FileUuid> {
        Ok(FileUuid::from_non_nil(uuid::Uuid::from_u128(id))?)
    }

    fn hit(id: u128, source: &str) -> anyhow::Result<DocumentListRow> {
        Ok(DocumentListRow {
            id: doc_id(id)?,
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
            version: 1,
            updated_at: jiff::Timestamp::now(),
            updated_by: "test".into(),
            archived_at: None,
            my_access: Some(myctx_core::types::AclRole::Owner),
            exact_title: false,
            score: Some(0.7),
            match_type: Some(source.into()),
            matches: None,
            evidence: None,
            semantic_evidence: None,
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
    fn fusion_only_carries_semantic_evidence_for_the_same_version() -> anyhow::Result<()> {
        let mut dense = hit(1, "semantic")?;
        let evidence = Some(serde_json::json!([{"label":"report.pdf"}]));
        dense.semantic_evidence = evidence.clone();
        let result = fuse(vec![hit(1, "fts")?], vec![dense.clone()], 1);
        assert_eq!(result[0].semantic_evidence, evidence);
        assert!(matches!(
            result[0].preview,
            Some(SearchPreview::Headline { .. })
        ));
        dense.version += 1;
        let result = fuse(vec![hit(1, "fts")?], vec![dense], 1);
        assert!(result[0].semantic_evidence.is_none());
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
    fn fusion_preserves_file_pages_and_deduplicates_labels() -> anyhow::Result<()> {
        let file_a = file_id(0xa)?;
        let file_b = file_id(0xb)?;
        let mut lexical = hit(1, "fts")?;
        lexical.matches = Some(vec![
            SearchMatch::File {
                file_id: file_a,
                filename: "a.pdf".to_string(),
                page: None,
                excerpt: None,
            },
            SearchMatch::SecretField {
                key: "pin".to_string(),
            },
        ]);
        let mut dense = hit(1, "semantic")?;
        dense.matches = Some(vec![
            SearchMatch::File {
                file_id: file_a,
                filename: "a.pdf".to_string(),
                page: PageNumber::try_new(4).ok(),
                excerpt: None,
            },
            SearchMatch::SecretField {
                key: "pin".to_string(),
            },
            SearchMatch::File {
                file_id: file_b,
                filename: "b.pdf".to_string(),
                page: None,
                excerpt: None,
            },
        ]);
        let result = fuse(vec![lexical], vec![dense], 1);
        assert_eq!(
            result[0].matches,
            Some(vec![
                SearchMatch::File {
                    file_id: file_a,
                    filename: "a.pdf".to_string(),
                    page: PageNumber::try_new(4).ok(),
                    excerpt: None,
                },
                SearchMatch::SecretField {
                    key: "pin".to_string(),
                },
                SearchMatch::File {
                    file_id: file_b,
                    filename: "b.pdf".to_string(),
                    page: None,
                    excerpt: None,
                },
            ])
        );
        Ok(())
    }

    #[test]
    fn fusion_keeps_all_matching_attachments() -> anyhow::Result<()> {
        let mut a = hit(1, "fts")?;
        let mut b = hit(1, "semantic")?;
        let targets = |range: std::ops::Range<u128>| -> anyhow::Result<Vec<_>> {
            range
                .map(|i| {
                    Ok(SearchMatch::File {
                        file_id: file_id(i + 1)?,
                        filename: format!("f{i}.pdf"),
                        page: None,
                        excerpt: None,
                    })
                })
                .collect()
        };
        a.matches = Some(targets(0..40)?);
        b.matches = Some(targets(20..60)?);
        assert_eq!(fuse(vec![a], vec![b], 1)[0].matches, Some(targets(0..60)?));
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
