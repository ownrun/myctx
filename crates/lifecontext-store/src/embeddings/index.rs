use std::time::Duration;

use anyhow::{Result, ensure};
use lifecontext_core::config::{EmbeddingMode, EmbeddingsConfig};
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::AppError;
use lifecontext_core::validated::{AuthScope, EffectiveScopes, UserId};
use tokio::sync::watch;
use uuid::Uuid;

use super::INDEX_KEY;
use super::provider::{BATCH_SIZE, encode};

const WINDOW: usize = 1600;
const OVERLAP: usize = 160;

struct Chunk {
    start: i32,
    end: i32,
    input: String,
}

fn chunks(title: &str, body: &str) -> Vec<Chunk> {
    // Postgres substring offsets count Unicode characters, not UTF-8 bytes.
    let chars: Vec<_> = body.chars().collect();
    let mut chunks = Vec::new();
    let mut start = 0;
    loop {
        let end = (start + WINDOW).min(chars.len());
        let passage: String = chars[start..end].iter().collect();
        chunks.push(Chunk {
            start: start as i32,
            end: end as i32,
            input: format!("{title}\n{passage}"),
        });
        if end == chars.len() {
            break;
        }
        start = end - OVERLAP;
    }
    chunks
}

type Candidate = (Uuid, i32, String, String);

/// Missing rows are the work queue. Edits invalidate derived rows in PostgreSQL.
async fn next_item(
    pools: &DbPools,
    ctx: &TxContext,
    after: Option<Uuid>,
) -> Result<Option<Candidate>, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_as::<_, Candidate>(
                    "SELECT i.id, i.version, i.title, i.body FROM context.items i
                     WHERE i.space = context.acting_user() AND i.archived_at IS NULL
                       AND context.my_item_access(i.id) >= 2
                       AND NOT ('no-embed' = ANY(i.tags))
                       AND to_regtype('public.vector') IS NOT NULL
                       AND NOT EXISTS (SELECT FROM context.item_embeddings e
                                       WHERE e.item_id = i.id AND e.model = $1)
                     ORDER BY (i.id > $2::uuid) DESC, i.id LIMIT 1",
                )
                .bind(INDEX_KEY)
                .bind(after)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)
            })
        })
        .await
}

async fn publish(
    pools: &DbPools,
    ctx: &TxContext,
    id: Uuid,
    version: i32,
    parts: Vec<Chunk>,
    vectors: Vec<Vec<f32>>,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                // Lock before checking the cache. An editor or another worker can win
                // while HTTP is in flight. Never attach work to a new version.
                let current = sqlx::query_scalar::<_, Uuid>(
                    "SELECT id FROM context.items WHERE id = $1 AND version = $2
                 AND space = context.acting_user() AND archived_at IS NULL
                 AND NOT ('no-embed' = ANY(tags)) FOR UPDATE",
                )
                .bind(id)
                .bind(version)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if current.is_none() {
                    return Ok(());
                }
                let indexed = sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS (SELECT FROM context.item_embeddings
                                WHERE item_id = $1 AND model = $2)",
                )
                .bind(id)
                .bind(INDEX_KEY)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if indexed {
                    return Ok(());
                }
                for (n, (part, vector)) in parts.into_iter().zip(vectors).enumerate() {
                    sqlx::query(
                        "INSERT INTO context.item_embeddings
                       (item_id, model, chunk_no, start_char, end_char, embedding)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                    )
                    .bind(id)
                    .bind(INDEX_KEY)
                    .bind(n as i32)
                    .bind(part.start)
                    .bind(part.end)
                    .bind(vector)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                }
                Ok(())
            })
        })
        .await
}

async fn index_one(
    cfg: &EmbeddingsConfig,
    pools: &DbPools,
    user: UserId,
    cursor: &mut Option<Uuid>,
) -> Result<bool> {
    let scopes = EffectiveScopes::from_scopes([AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let ctx = TxContext::read_write(
        user,
        scopes,
        "embedding-worker".into(),
        None,
        pools.default_statement_timeout_ms(),
    );
    let Some((id, version, title, body)) = next_item(pools, &ctx, *cursor).await? else {
        return Ok(false);
    };
    *cursor = Some(id);
    let parts = chunks(&title, &body);
    let mut vectors = Vec::with_capacity(parts.len());
    for batch in parts.chunks(BATCH_SIZE) {
        let texts: Vec<_> = batch.iter().map(|p| p.input.as_str()).collect();
        vectors.extend(encode(cfg, &texts, Duration::from_secs(15)).await?);
    }
    ensure!(parts.len() == vectors.len(), "incomplete passage set");
    publish(pools, &ctx, id, version, parts, vectors).await?;
    Ok(true)
}

/// One article at a time per enrolled user. No HTTP while a transaction is open.
pub async fn run_indexer(
    cfg: EmbeddingsConfig,
    pools: DbPools,
    mut shutdown: watch::Receiver<bool>,
) {
    if cfg.mode == EmbeddingMode::Off {
        return;
    }
    let mut cursors = vec![None; cfg.user_ids.len()];
    loop {
        let mut busy = false;
        let mut failed = false;
        for (&user, cursor) in cfg.user_ids.iter().zip(&mut cursors) {
            tokio::select! {
                _ = shutdown.changed() => return,
                result = index_one(&cfg, &pools, user, cursor) => match result {
                    Ok(did_work) => busy |= did_work,
                    Err(_) => {
                        failed = true;
                        tracing::warn!("embedding indexer could not process a personal space, retrying later");
                    }
                }
            }
        }
        let wait = if failed {
            60
        } else if busy {
            1
        } else {
            15
        };
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_overlap_on_character_boundaries() {
        assert_eq!(chunks("title", "").len(), 1);
        assert_eq!(chunks("title", &"x".repeat(WINDOW)).len(), 1);
        let parts = chunks("Заметка", &"я".repeat(WINDOW + 1));
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].start, (WINDOW - OVERLAP) as i32);
        assert_eq!(parts[1].end, (WINDOW + 1) as i32);
        assert_eq!(
            parts[1].input,
            format!("Заметка\n{}", "я".repeat(OVERLAP + 1))
        );
    }
}
