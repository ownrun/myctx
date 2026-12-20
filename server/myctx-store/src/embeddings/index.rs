use std::collections::BTreeMap;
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

/// The lease identifies one parent. RLS and live writer checks still
/// decide whether this user can read the source for indexing.
async fn next_document(
    pools: &DbPools,
    ctx: &TxContext,
    ticket: Uuid,
    model_key: String,
) -> Result<Option<Candidate>, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_as::<_, Candidate>(
                    "SELECT i.id, i.version, i.title, i.body FROM context.documents i
                     WHERE i.id = (SELECT context.embedding_work_document($2))
                       AND context.embedding_access(i.space) >= 2
                       AND context.my_document_access(i.id) >= 2
                       AND NOT ('no-embed' = ANY(i.tags))
                       AND to_regtype('public.vector') IS NOT NULL
                       AND NOT EXISTS (SELECT FROM context.document_embeddings e
                                       WHERE e.document_id = i.id AND e.model = $1)",
                )
                .bind(&model_key)
                .bind(ticket)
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress {
    Complete,
    Indexed,
    Deferred,
}

async fn index_one(
    worker: &Worker,
    pools: &DbPools,
    user: UserId,
    ticket: Uuid,
) -> Result<Progress> {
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
        next_document(pools, &ctx, ticket, model_key.clone()).await?
    else {
        return Ok(Progress::Complete);
    };
    let parts = chunks(&title, &body);
    let Some(vectors) = encode_parts(worker, pools, &ctx, id, &parts).await? else {
        return Ok(Progress::Deferred);
    };
    publish(pools, &ctx, id, version, parts, vectors, model_key).await?;
    Ok(Progress::Indexed)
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
        // Let another eligible writer try, then defer only this job.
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
    ticket: Uuid,
    protected: bool,
) -> Result<Progress> {
    let ctx = TxContext::read_write(
        user,
        EffectiveScopes::console_full(),
        "embedding-worker".into(),
        Some("Index searchable attachment metadata and passages".into()),
        pools.default_statement_timeout_ms(),
    );
    let model = worker.model.clone();
    let target = pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                sqlx::query("SELECT set_config('myctx.embedding_ticket',$1,true)")
                    .bind(ticket.to_string())
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                sqlx::query_as::<_, Target>(include_str!("next_target.sql"))
                    .bind(protected)
                    .bind(crate::FILE_EXTRACTOR_VERSION)
                    .bind(model)
                    .bind(ticket)
                    .bind(myctx_core::types::IMPORTED_OCR_VERSION)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
            })
        })
        .await?;
    let Some((doc, file, label, page, extractor, checksum, body)) = target else {
        return Ok(Progress::Complete);
    };
    // A filename alone should never create a page match.
    let parts = chunks(if page == 0 { &label } else { "" }, &body);
    let Some(vectors) = encode_parts(worker, pools, &ctx, doc, &parts).await? else {
        return Ok(Progress::Deferred);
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
                // An edit during inference can replace a page with the same
                // file checksum. Only publish for the still-current lease.
                if live.is_none() || sqlx::query_scalar::<_, Option<Uuid>>(
                    "SELECT context.embedding_work_document($1)",
                )
                .bind(ticket)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)? != Some(doc) {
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
    Ok(Progress::Indexed)
}

/// Each profile has independent leases and retry delays. Dropping the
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
    loop {
        work.mark_unchanged();
        let pass = tokio::select! {
            _ = shutdown.changed() => return,
            result = process_next(&worker, &pools, protected) => result,
        };
        let wait = match pass {
            Ok(Some(Progress::Complete | Progress::Deferred)) => continue,
            Ok(Some(Progress::Indexed)) => 1,
            Ok(None) => 15,
            Err(_) => {
                tracing::warn!(profile = %worker.name, "embedding worker pass failed");
                if sqlx::query("SELECT mcp.embedding_worker_failed($1)")
                    .bind(&worker.model)
                    .execute(pools.main_pool())
                    .await
                    .is_err()
                {
                    tracing::warn!(profile = %worker.name, "could not record embedding worker failure");
                }
                60
            }
        };
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = work.changed(), if wait == 15 => {},
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
        }
    }
}

async fn process_next(
    worker: &Worker,
    pools: &DbPools,
    protected: bool,
) -> Result<Option<Progress>> {
    let job: Option<(Uuid, Vec<Uuid>)> =
        sqlx::query_as("SELECT ticket,writers FROM mcp.claim_embedding_work($1,$2,$3,$4,$5)")
            .bind(&worker.name)
            .bind(&worker.model)
            .bind(worker.provider.accepts_protected_inputs())
            .bind(protected)
            .bind([
                crate::FILE_EXTRACTOR_VERSION,
                myctx_core::types::IMPORTED_OCR_VERSION,
            ])
            .fetch_optional(pools.main_pool())
            .await?;
    let Some((ticket, writers)) = job else {
        return Ok(None);
    };
    let result = process_document(worker, pools, protected, ticket, writers).await;
    // Another page may be waiting. Recheck after publishing, without
    // dropping newer edits or treating a quota refusal as completion.
    let retry: Option<i32> = match result {
        Ok(Progress::Complete) => None,
        Ok(Progress::Indexed) => Some(0),
        Ok(Progress::Deferred) | Err(_) => Some(60),
    };
    sqlx::query("SELECT mcp.finish_embedding_work($1,$2)")
        .bind(ticket)
        .bind(retry)
        .execute(pools.main_pool())
        .await?;
    result.map(Some)
}

async fn process_document(
    worker: &Worker,
    pools: &DbPools,
    protected: bool,
    ticket: Uuid,
    writers: Vec<Uuid>,
) -> Result<Progress> {
    let mut progress = Progress::Complete;
    for id in writers {
        let user = UserId::from_non_nil(id)?;
        let body = index_one(worker, pools, user, ticket).await?;
        let target = index_target(worker, pools, user, ticket, protected).await?;
        if body == Progress::Indexed || target == Progress::Indexed {
            return Ok(Progress::Indexed);
        }
        if body == Progress::Deferred || target == Progress::Deferred {
            progress = Progress::Deferred;
        }
    }
    Ok(progress)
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
