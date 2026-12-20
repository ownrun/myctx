use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use anyhow::{Result, ensure};
use myctx_core::config::EmbeddingBackend;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::validated::{AuthScope, EffectiveScopes, UserId};
use tokio::sync::watch;
use uuid::Uuid;

use super::provider::{BATCH_SIZE, EmbeddingProvider};
use super::vector::Embedding;

const WINDOW: usize = 1600;
const OVERLAP: usize = 160;

struct Worker {
    name: String,
    model: String,
    provider: EmbeddingBackend,
}

impl Worker {
    async fn enabled(&self, pools: &DbPools) -> Result<bool, AppError> {
        sqlx::query_scalar("SELECT mcp.embedding_worker_enabled($1,$2,$3)")
            .bind(&self.name)
            .bind(&self.model)
            .bind(self.provider.accepts_protected_inputs())
            .fetch_one(pools.main_pool())
            .await
            .map_err(AppError::from_sqlx)
    }
}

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
async fn next_document(
    pools: &DbPools,
    ctx: &TxContext,
    after: Option<Uuid>,
    model_key: String,
) -> Result<Option<Candidate>, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_as::<_, Candidate>(
                    "SELECT i.id, i.version, i.title, i.body FROM context.documents i
                     WHERE context.embedding_access(i.space) >= 2
                       AND context.my_document_access(i.id) >= 2
                       AND NOT ('no-embed' = ANY(i.tags))
                       AND to_regtype('public.vector') IS NOT NULL
                       AND NOT EXISTS (SELECT FROM context.document_embeddings e
                                       WHERE e.document_id = i.id AND e.model = $1)
                     ORDER BY (i.id > $2::uuid) DESC, i.id LIMIT 1",
                )
                .bind(&model_key)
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
    vectors: Vec<Embedding>,
    model_key: String,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                // Lock before checking the cache. An editor or another worker can win
                // while HTTP is in flight. Never attach work to a new version.
                let current = sqlx::query_scalar::<_, Uuid>(
                    "SELECT id FROM context.documents WHERE id = $1 AND version = $2
                 AND context.embedding_access(space) >= 2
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
                    "SELECT EXISTS (SELECT FROM context.document_embeddings
                                WHERE document_id = $1 AND model = $2)",
                )
                .bind(id)
                .bind(&model_key)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if indexed {
                    return Ok(());
                }
                for (n, (part, vector)) in parts.into_iter().zip(vectors).enumerate() {
                    sqlx::query(
                        "INSERT INTO context.document_embeddings
                       (document_id, model, chunk_no, start_char, end_char, embedding)
                     VALUES ($1, $2, $3, $4, $5, $6::real[])",
                    )
                    .bind(id)
                    .bind(&model_key)
                    .bind(n as i32)
                    .bind(part.start)
                    .bind(part.end)
                    .bind(vector.as_slice())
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
    worker: &Worker,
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
    let model_key = worker.model.clone();
    let Some((id, version, title, body)) =
        next_document(pools, &ctx, *cursor, model_key.clone()).await?
    else {
        return Ok(false);
    };
    *cursor = Some(id);
    let parts = chunks(&title, &body);
    let Some(vectors) = encode_parts(worker, pools, &ctx, id, &parts).await? else {
        return Ok(false);
    };
    publish(pools, &ctx, id, version, parts, vectors, model_key).await?;
    Ok(true)
}

async fn encode_parts(
    worker: &Worker,
    pools: &DbPools,
    ctx: &TxContext,
    id: Uuid,
    parts: &[Chunk],
) -> Result<Option<Vec<Embedding>>> {
    let bytes = parts.iter().map(|part| part.input.len()).sum();
    if !pools.reserve_embedding_bytes(ctx, Some(id), bytes).await? {
        // Keep the cursor moving so a large document cannot block smaller ones.
        return Ok(None);
    }
    let mut vectors = Vec::with_capacity(parts.len());
    for batch in parts.chunks(BATCH_SIZE) {
        // Retirement can occur between users or batches in a long pass.
        // PostgreSQL also fences publication of an already in-flight batch.
        if !worker.enabled(pools).await? {
            return Ok(None);
        }
        let texts: Vec<_> = batch.iter().map(|p| p.input.as_str()).collect();
        vectors.extend(
            worker
                .provider
                .encode(&texts, Duration::from_secs(15))
                .await?,
        );
    }
    ensure!(parts.len() == vectors.len(), "incomplete passage set");
    Ok(Some(vectors))
}

type Target = (Uuid, Option<Uuid>, String, i32, i32, Option<String>, String);

/// Index labels independently from pages. This internal worker runs with the
/// user's document and file privileges. It never selects a field value.
async fn index_target(
    worker: &Worker,
    pools: &DbPools,
    user: UserId,
    cursor: &mut Option<Uuid>,
    protected: bool,
) -> Result<bool> {
    let ctx = TxContext::read_write(
        user,
        EffectiveScopes::console_full(),
        "embedding-worker".into(),
        Some("Index searchable attachment metadata and passages".into()),
        pools.default_statement_timeout_ms(),
    );
    let after = *cursor;
    let model = worker.model.clone();
    let target = pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_as::<_, Target>(include_str!("next_target.sql"))
                    .bind(protected)
                    .bind(crate::FILE_EXTRACTOR_VERSION)
                    .bind(model)
                    .bind(after)
                    .bind(myctx_core::types::IMPORTED_OCR_VERSION)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
            })
        })
        .await?;
    let Some((doc, file, label, page, extractor, checksum, body)) = target else {
        return Ok(false);
    };
    *cursor = Some(doc);
    // A filename alone should never create a page match.
    let parts = chunks(if page == 0 { &label } else { "" }, &body);
    let Some(vectors) = encode_parts(worker, pools, &ctx, doc, &parts).await? else {
        return Ok(false);
    };
    let model = worker.model.clone();
    pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                // Recheck the exact source after inference. Lock in document order
                // so invalidation cannot race publication of a partial chunk set.
                let current = sqlx::query_scalar::<_, Uuid>(
                    "SELECT i.id FROM context.documents i WHERE i.id=$1 AND i.archived_at IS NULL
                     AND context.file_embedding_access(i.space)>=2 AND context.my_document_access(i.id)>=2
                     AND NOT ('no-embed'=ANY(i.tags)) FOR SHARE",
                )
                .bind(doc)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if current.is_none() {
                    return Ok(());
                }
                let live = if let Some(id) = file {
                    sqlx::query_scalar::<_, Uuid>(
                        "SELECT id FROM vault.files WHERE id=$1 AND document_id=$2 AND filename=$3
                         AND checksum=$4 AND archived_at IS NULL AND (NOT is_secret OR $5) FOR SHARE",
                    )
                    .bind(id)
                    .bind(doc)
                    .bind(&label)
                    .bind(checksum)
                    .bind(protected)
                    .fetch_optional(&mut **tx)
                    .await
                } else {
                    sqlx::query_scalar::<_, Uuid>(
                        "SELECT document_id FROM vault.secrets WHERE document_id=$1 AND data ? $2 FOR SHARE",
                    )
                    .bind(doc)
                    .bind(&label)
                    .fetch_optional(&mut **tx)
                    .await
                }
                .map_err(AppError::from_sqlx)?;
                if live.is_none() {
                    return Ok(());
                }
                for (n, (part, vector)) in parts.into_iter().zip(vectors).enumerate() {
                    sqlx::query(
                        "INSERT INTO context.target_embeddings
                         (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
                         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::real[]) ON CONFLICT DO NOTHING",
                    )
                    .bind(doc)
                    .bind(&model)
                    .bind(file)
                    .bind(&label)
                    .bind(page)
                    .bind(extractor)
                    .bind(n as i32)
                    .bind(part.start)
                    .bind(part.end)
                    .bind(vector.as_slice())
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                }
                Ok(())
            })
        })
        .await?;
    Ok(true)
}

/// Each profile has independent cursors and retry delays. Dropping the
/// supervisor also cancels workers waiting for their next inference.
pub async fn run_indexer(
    profiles: BTreeMap<String, EmbeddingBackend>,
    allow_secrets: bool,
    pools: DbPools,
    shutdown: watch::Receiver<bool>,
) {
    let mut workers = tokio::task::JoinSet::new();
    for (name, provider) in profiles {
        workers.spawn(run_profile(
            name,
            provider,
            allow_secrets,
            pools.clone(),
            shutdown.clone(),
        ));
    }
    while let Some(result) = workers.join_next().await {
        if result.is_err() {
            tracing::error!("embedding worker stopped unexpectedly");
        }
    }
}

async fn run_profile(
    name: String,
    provider: EmbeddingBackend,
    allow_secrets: bool,
    pools: DbPools,
    mut shutdown: watch::Receiver<bool>,
) {
    let protected = provider.accepts_protected_inputs() && allow_secrets;
    let worker = Worker {
        name,
        model: provider.model_key(),
        provider,
    };
    let mut work = pools.subscribe_embedding_work();
    let mut cursors = HashMap::new();
    loop {
        work.mark_unchanged();
        let mut busy = false;
        let mut failed = false;
        // Refresh users on each pass. The worker reads articles only through
        // with_user_tx, where enrollment and document permissions are checked live.
        let users = match worker.enabled(&pools).await {
            Ok(true) => pools.list_enabled_users().await,
            Ok(false) => Ok(Vec::new()),
            Err(error) => Err(error),
        };
        let users = match users {
            Ok(users) => users,
            Err(_) => {
                failed = true;
                tracing::warn!("embedding worker could not list users");
                Vec::new()
            }
        };
        let mut current = HashMap::with_capacity(users.len());
        for entry in users {
            let user = entry.user_id;
            let (cursor, target_cursor) = current
                .entry(user)
                .or_insert_with(|| cursors.remove(&user).unwrap_or_default());
            tokio::select! {
                _ = shutdown.changed() => return,
                result = index_one(&worker, &pools, user, cursor) => match result {
                    Ok(did_work) => busy |= did_work,
                    Err(_) => {
                        failed = true;
                        tracing::warn!("embedding indexer could not process an article, retrying later");
                    }
                }
            }
            tokio::select! {
                _ = shutdown.changed() => return,
                result = index_target(&worker, &pools, user, target_cursor, protected) => match result {
                    Ok(did_work) => busy |= did_work,
                    Err(_) => {
                        failed = true;
                        tracing::warn!("Could not index a file or field name, retrying later");
                    }
                }
            }
        }
        cursors = current;
        let wait = if failed {
            if sqlx::query("SELECT mcp.embedding_worker_failed($1)")
                .bind(&worker.model)
                .execute(pools.main_pool())
                .await
                .is_err()
            {
                tracing::warn!(profile = %worker.name, "could not record embedding worker failure");
            }
            60
        } else if busy {
            1
        } else {
            15
        };
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = work.changed(), if !busy && !failed => {},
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
