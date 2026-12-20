//! Optional hosted encoding with local retrieval. No HTTP inside PostgreSQL transactions.
mod index;
mod provider;
mod vector;

use std::collections::HashMap;
use std::time::Duration;

use myctx_core::config::Config;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use tokio::sync::Semaphore;

pub use self::index::run_indexer;
use self::provider::EmbeddingProvider;
use crate::documents::{DocumentListRow, SearchDocumentsQuery, map_document_list_row};

const QUERY_TIMEOUT: Duration = Duration::from_millis(900);
static QUERY_SLOTS: Semaphore = Semaphore::const_new(4);

pub(crate) fn plain_text(query: &str) -> bool {
    query.chars().any(char::is_alphanumeric)
        && !query.contains('"')
        && !query
            .split_whitespace()
            .any(|s| s.starts_with('-') || s.eq_ignore_ascii_case("OR"))
}

/// Check enrollment and accessible vectors before sending any query text.
/// The caller handles fallback using the actual keyword results.
pub(crate) async fn search(
    cfg: &Config,
    pools: &DbPools,
    ctx: &TxContext,
    q: SearchDocumentsQuery,
) -> Vec<DocumentListRow> {
    try_search(cfg, pools, ctx, q).await.unwrap_or_default()
}

async fn try_search(
    cfg: &Config,
    pools: &DbPools,
    ctx: &TxContext,
    q: SearchDocumentsQuery,
) -> Option<Vec<DocumentListRow>> {
    let query = q.query.as_deref()?;
    let provider = cfg.secrets.embedding_backend.as_ref()?;
    let model_key = provider.model_key();
    let search_key = model_key.clone();
    let space = q.space.clone();
    let tags = q.tags.clone();
    let include_archived = q.include_archived;
    let protected = provider.accepts_protected_inputs() && cfg.server.allow_secrets;
    let ready = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar::<_, bool>(
                    "WITH eligible AS MATERIALIZED (
                        SELECT i.id FROM context.documents i
                        WHERE ($2::text IS NULL OR i.space=$2 OR EXISTS (
                            SELECT FROM context.document_circles c WHERE c.document_id=i.id AND c.circle=$2))
                          AND ($3::text[] IS NULL OR i.tags @> $3)
                          AND ($4 OR i.archived_at IS NULL)
                     )
                     SELECT to_regtype('public.vector') IS NOT NULL
                      AND EXISTS (SELECT FROM eligible i WHERE
                          EXISTS (SELECT FROM context.document_embeddings e WHERE e.document_id=i.id AND e.model=$1)
                          OR EXISTS (SELECT FROM context.target_embeddings t
                              WHERE t.document_id=i.id AND t.model=$1 AND t.extractor IN (0,$5,$6)
                              AND ($7 OR context.search_target_kind(t.document_id,t.file_id,t.label,t.page_no)='file')))",
                )
                .bind(search_key)
                .bind(space)
                .bind(tags)
                .bind(include_archived)
                .bind(crate::FILE_EXTRACTOR_VERSION)
                .bind(myctx_core::types::IMPORTED_OCR_VERSION)
                .bind(protected)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)
            })
        })
        .await
        .ok()?;
    if !ready {
        return None;
    }
    let permit = QUERY_SLOTS.try_acquire().ok()?;
    if !pools
        .reserve_embedding_bytes(ctx, None, query.len())
        .await
        .ok()?
    {
        return None;
    }
    let mut vectors = tokio::time::timeout(QUERY_TIMEOUT, provider.encode(&[query], QUERY_TIMEOUT))
        .await
        .ok()?
        .ok()?;
    drop(permit);
    let vector = vectors.pop()?;
    let rows = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query(include_str!("rank.sql"))
                    .bind(vector.as_slice())
                    .bind(model_key)
                    .bind(q.space)
                    .bind(q.tags)
                    .bind(q.sql_limit)
                    .bind(q.include_archived)
                    .bind(protected)
                    .bind(crate::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_core::types::IMPORTED_OCR_VERSION)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
            })
        })
        .await
        .map_err(|_| tracing::warn!("semantic ranking unavailable, using keyword search"))
        .ok()?;
    Some(
        rows.into_iter()
            .map(|r| map_document_list_row(r, true))
            .collect(),
    )
}

// A document can match keywords in its body and semantics on an attachment.
fn merge_matches(hit: &mut DocumentListRow, other: DocumentListRow) {
    if hit.snippet.is_none() {
        hit.snippet = other.snippet;
    }
    let Some(serde_json::Value::Array(extra)) = other.matches else {
        return;
    };
    let existing = hit.matches.get_or_insert_with(|| serde_json::json!([]));
    if let Some(matches) = existing.as_array_mut() {
        let identity = |m: &serde_json::Value| {
            (
                m["file_id"].as_str().map(str::to_owned),
                m["key"].as_str().map(str::to_owned),
            )
        };
        let mut positions: HashMap<_, _> = matches
            .iter()
            .enumerate()
            .map(|(i, target)| (identity(target), i))
            .collect();
        for target in extra {
            if let Some(&index) = positions.get(&identity(&target)) {
                let same = &mut matches[index];
                if same.get("page").is_none() && target.get("page").is_some() {
                    *same = target;
                }
            } else {
                positions.insert(identity(&target), matches.len());
                matches.push(target);
            }
        }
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
    for arm in [lexical, dense] {
        for (pos, row) in arm.into_iter().enumerate() {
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
        }
    }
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
    use super::*;

    fn hit(id: u128, source: &str) -> DocumentListRow {
        DocumentListRow {
            id: uuid::Uuid::from_u128(id),
            space: "example".into(),
            title: "example".into(),
            snippet: Some(source.into()),
            tags: vec![],
            external_key: None,
            starts_on: None,
            ends_on: None,
            days_left: None,
            version: 1,
            updated_at: chrono::Utc::now(),
            updated_by: "test".into(),
            archived_at: None,
            my_access_level: 3,
            exact_title: false,
            score: Some(0.7),
            match_type: Some(source.into()),
            matches: None,
        }
    }

    #[test]
    fn fusion_deduplicates_and_prefers_lexical_snippets() {
        let result = fuse(
            vec![hit(1, "fts"), hit(2, "fts")],
            vec![hit(3, "semantic"), hit(2, "semantic")],
            3,
        );
        let ids: Vec<_> = result.iter().map(|r| r.id.as_u128()).collect();
        assert_eq!(ids, [2, 1, 3]);
        assert_eq!(result[0].snippet.as_deref(), Some("fts"));
        assert_eq!(fuse(vec![hit(1, "fts")], vec![], 1)[0].score, Some(0.7));
    }

    #[test]
    fn exact_titles_keep_priority_without_vectors() {
        let mut exact = hit(1, "title+fts");
        exact.exact_title = true;
        let mut another = hit(2, "title+fts");
        another.exact_title = true;
        let result = fuse(
            vec![exact, another, hit(3, "title+fts")],
            vec![hit(3, "semantic")],
            3,
        );
        let ids: Vec<_> = result.iter().map(|r| r.id.as_u128()).collect();
        assert_eq!(ids, [1, 2, 3]);
        assert!(result[1].score > result[2].score);
    }

    #[test]
    fn fusion_trims_single_branch_results() {
        let rows = || vec![hit(1, "fts"), hit(2, "fts")];
        assert_eq!(fuse(rows(), vec![], 1).len(), 1);
        assert_eq!(fuse(vec![], rows(), 1).len(), 1);
    }

    #[test]
    fn fusion_preserves_file_pages_and_deduplicates_labels() {
        let mut lexical = hit(1, "fts");
        lexical.matches = Some(serde_json::json!([{"file_id":"a"}, {"key":"pin"}]));
        let mut dense = hit(1, "semantic");
        dense.matches =
            Some(serde_json::json!([{"file_id":"a","page":4}, {"key":"pin"}, {"file_id":"b"}]));
        let result = fuse(vec![lexical], vec![dense], 1);
        assert_eq!(
            result[0].matches,
            Some(serde_json::json!([
                {"file_id":"a","page":4}, {"key":"pin"}, {"file_id":"b"}
            ]))
        );
    }

    #[test]
    fn fusion_keeps_all_matching_attachments() {
        let mut a = hit(1, "fts");
        let mut b = hit(1, "semantic");
        let targets = |range: std::ops::Range<i32>| {
            serde_json::Value::Array(
                range
                    .map(|i| serde_json::json!({"file_id":i.to_string()}))
                    .collect(),
            )
        };
        a.matches = Some(targets(0..40));
        b.matches = Some(targets(20..60));
        assert_eq!(fuse(vec![a], vec![b], 1)[0].matches, Some(targets(0..60)));
    }

    #[test]
    fn keep_structured_search_local() {
        assert!(plain_text("как починить EB-1A"));
        for q in [
            "",
            "  ",
            "!!",
            "travel -visa",
            "\"exact phrase\"",
            "foo OR bar",
        ] {
            assert!(!plain_text(q));
        }
    }
}
