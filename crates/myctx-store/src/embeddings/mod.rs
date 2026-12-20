//! Optional hosted encoding with local retrieval. No HTTP inside PostgreSQL transactions.
mod index;
mod provider;
mod vector;

use std::collections::HashMap;
use std::time::Duration;

use myctx_core::config::{Config, EmbeddingMode};
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use sqlx::{Acquire, Postgres, Transaction};
use tokio::sync::Semaphore;

pub use self::index::run_indexer;
use self::provider::EmbeddingProvider;
use self::vector::Embedding;
use crate::items::{ItemListRow, SearchItemsQuery, map_item_list_row};

const QUERY_TIMEOUT: Duration = Duration::from_millis(900);
static QUERY_SLOTS: Semaphore = Semaphore::const_new(4);

pub struct QueryVector {
    model_key: String,
    mode: EmbeddingMode,
    embedding: Embedding,
    protected: bool,
}

fn plain_text(query: &str) -> bool {
    query.chars().any(char::is_alphanumeric)
        && !query.contains('"')
        && !query
            .split_whitespace()
            .any(|s| s.starts_with('-') || s.eq_ignore_ascii_case("OR"))
}

/// The preflight ends before sending anything. In fallback mode even a partial
/// lexical hit keeps the entire query local.
pub async fn prepare_query(
    cfg: &Config,
    pools: &DbPools,
    ctx: &TxContext,
    query: Option<&str>,
    space: Option<&str>,
    tags: Option<&[String]>,
    include_archived: bool,
) -> Option<QueryVector> {
    let query = query?;
    if cfg.embeddings.mode == EmbeddingMode::Off || !plain_text(query) {
        return None;
    }
    let provider = cfg.secrets.embedding_backend.as_ref()?;
    let model_key = provider.model_key();
    let search_key = model_key.clone();
    let text = query.to_owned();
    let space = space.map(str::to_owned);
    let tags = tags.filter(|ts| !ts.is_empty()).map(<[String]>::to_vec);
    let hybrid = cfg.embeddings.mode == EmbeddingMode::Hybrid;
    let include_secrets = cfg.server.allow_secrets;
    let protected = provider.accepts_protected_inputs() && include_secrets;
    let ready = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar::<_, bool>(
                    "WITH eligible AS MATERIALIZED (
                        SELECT i.id FROM context.items i
                        WHERE ($2::text IS NULL OR i.space=$2 OR EXISTS (
                            SELECT FROM context.item_circles c WHERE c.item_id=i.id AND c.circle=$2))
                          AND ($3::text[] IS NULL OR i.tags @> $3)
                          AND ($6 OR i.archived_at IS NULL)
                     )
                     SELECT to_regtype('public.vector') IS NOT NULL
                      AND EXISTS (SELECT FROM eligible i WHERE
                          EXISTS (SELECT FROM context.item_embeddings e WHERE e.item_id=i.id AND e.model=$1)
                          OR EXISTS (SELECT FROM context.target_embeddings t
                              WHERE t.item_id=i.id AND t.model=$1 AND t.extractor IN (0,$8,$9)
                              AND ($10 OR context.search_target_kind(t.item_id,t.file_id,t.label,t.page_no)='file')))
                      AND ($4 OR (NOT EXISTS (SELECT FROM context.search($5,$2,$3,$6,1))
                          AND NOT EXISTS (SELECT FROM context.search_targets(
                              $5,$7,$8,CASE WHEN $2 IS NULL AND $3 IS NULL THEN NULL
                                            ELSE ARRAY(SELECT id FROM eligible) END))))",
                )
                .bind(search_key)
                .bind(space)
                .bind(tags)
                .bind(hybrid)
                .bind(text)
                .bind(include_archived)
                .bind(include_secrets)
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
    let _permit = QUERY_SLOTS.try_acquire().ok()?;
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
    Some(QueryVector {
        model_key,
        mode: cfg.embeddings.mode,
        embedding: vectors.pop()?,
        protected,
    })
}

pub(crate) async fn rank(
    tx: &mut Transaction<'_, Postgres>,
    q: &SearchItemsQuery<'_>,
    lexical: Vec<ItemListRow>,
) -> Result<Vec<ItemListRow>, AppError> {
    let Some(vector) = q.embedding else {
        return Ok(lexical);
    };
    if vector.mode == EmbeddingMode::Fallback && !lexical.is_empty() {
        return Ok(lexical);
    }
    // A savepoint lets a missing operator/extension or semantic statement
    // timeout leave the lexical results and the caller's transaction usable.
    let mut nested = tx.begin().await.map_err(AppError::from_sqlx)?;
    let rows = sqlx::query(include_str!("rank.sql"))
        .bind(vector.embedding.as_slice())
        .bind(&vector.model_key)
        .bind(q.space)
        .bind(q.tags)
        .bind(q.sql_limit)
        .bind(q.include_archived)
        .bind(vector.protected)
        .bind(crate::FILE_EXTRACTOR_VERSION)
        .bind(myctx_core::types::IMPORTED_OCR_VERSION)
        .fetch_all(&mut *nested)
        .await;
    let Ok(rows) = rows else {
        nested.rollback().await.map_err(AppError::from_sqlx)?;
        tracing::warn!("semantic ranking unavailable, using lexical search");
        return Ok(lexical);
    };
    nested.commit().await.map_err(AppError::from_sqlx)?;
    let dense = rows
        .into_iter()
        .map(|r| map_item_list_row(r, true))
        .collect();
    Ok(fuse(lexical, dense, q.sql_limit as usize))
}

// A document can match keywords in its body and semantics on an attachment.
fn merge_matches(hit: &mut ItemListRow, other: ItemListRow) {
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

fn fuse(lexical: Vec<ItemListRow>, dense: Vec<ItemListRow>, limit: usize) -> Vec<ItemListRow> {
    if dense.is_empty() {
        return lexical;
    }
    if lexical.is_empty() {
        return dense;
    }
    // Reciprocal rank fusion. Prefer lexical snippets when both branches hit.
    let mut indices = HashMap::new();
    let mut hits: Vec<(f64, ItemListRow)> = Vec::new();
    for arm in [lexical, dense] {
        for (pos, row) in arm.into_iter().enumerate() {
            let idx = match indices.entry(row.id) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let index = hits.len();
                    entry.insert(index);
                    hits.push((0.0, row));
                    index
                }
                std::collections::hash_map::Entry::Occupied(entry) => {
                    let index = *entry.get();
                    merge_matches(&mut hits[index].1, row);
                    index
                }
            };
            hits[idx].0 += 1.0 / (11 + pos) as f64;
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

    fn hit(id: u128, source: &str) -> ItemListRow {
        ItemListRow {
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
