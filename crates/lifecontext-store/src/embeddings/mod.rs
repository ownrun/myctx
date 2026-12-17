//! Optional hosted encoding with local retrieval. No HTTP inside PostgreSQL transactions.
mod index;
mod provider;
mod vector;

use std::collections::HashMap;
use std::time::Duration;

use lifecontext_core::config::{Config, EmbeddingMode};
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::AppError;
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
    let ready = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar::<_, bool>(
                    "SELECT to_regtype('public.vector') IS NOT NULL
                    AND EXISTS (SELECT FROM context.item_embeddings e
                                JOIN context.items i ON i.id = e.item_id
                                WHERE e.model = $1 AND ($2::text IS NULL OR i.space = $2)
                                  AND ($3::text[] IS NULL OR i.tags @> $3)
                                  AND ($6 OR i.archived_at IS NULL))
                    AND ($4 OR NOT EXISTS (SELECT FROM context.search($5, $2, $3, $6, 1)))",
                )
                .bind(search_key)
                .bind(space)
                .bind(tags)
                .bind(hybrid)
                .bind(text)
                .bind(include_archived)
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
    let rows = sqlx::query(
        "WITH best AS (
           SELECT DISTINCT ON (e.item_id) e.item_id, e.start_char, e.end_char,
             (e.embedding::public.vector OPERATOR(public.<=>) $1::real[]::public.vector) AS distance
           FROM context.item_embeddings e JOIN context.items i ON e.item_id=i.id
           WHERE e.model=$2 AND ($6 OR i.archived_at IS NULL)
             AND ($3::text IS NULL OR i.space=$3) AND ($4::text[] IS NULL OR i.tags @> $4)
           ORDER BY e.item_id, distance, e.chunk_no
         )
         SELECT i.id,i.space,i.title,substring(i.body FROM b.start_char+1 FOR least(260,b.end_char-b.start_char)) AS snippet,
                i.tags,i.external_key,i.starts_on,i.ends_on,NULL::integer AS days_left,i.version,
                i.updated_at,i.updated_by,i.archived_at,context.my_item_access(i.id) AS my_access_level,
                (1-b.distance)::float8 AS score,'semantic'::text AS match_type
         FROM best b JOIN context.items i ON i.id=b.item_id
         WHERE b.distance <= 0.5
         ORDER BY b.distance, i.id LIMIT $5",
    )
    .bind(vector.embedding.as_slice())
    .bind(&vector.model_key)
    .bind(q.space)
    .bind(q.tags)
    .bind(q.sql_limit)
    .bind(q.include_archived)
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
            let idx = *indices.entry(row.id).or_insert_with(|| {
                hits.push((0.0, row));
                hits.len() - 1
            });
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
