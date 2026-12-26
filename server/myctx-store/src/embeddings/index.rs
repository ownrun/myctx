use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Result;
use myctx_config::EmbeddingBackend;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::{RowEntityUuid, collect_entity_uuids};
use myctx_types::{
    AuthScope, DocumentUuid, EffectiveScopes, EmbeddingModelKey, EmbeddingProfile, FileUuid, UserId,
};
use sqlx::{PgConnection, Row};
use tokio::sync::watch;
use uuid::Uuid;

use super::provider::{BATCH_SIZE, EmbeddingProvider, describe};
use super::vector::Embedding;

const WINDOW: usize = 1600;
const OVERLAP: usize = 160;

struct Worker {
    name: EmbeddingProfile,
    model: EmbeddingModelKey,
    provider: EmbeddingBackend,
}

impl Worker {
    #[expect(clippy::disallowed_methods, reason = "the worker queue lives in mcp.*")]
    async fn enabled(&self, pools: &DbPools) -> Result<bool, AppError> {
        sqlx::query_scalar("SELECT mcp.embedding_worker_enabled($1,$2,$3)")
            .bind(self.name.as_str())
            .bind(self.model.as_str())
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
    // A chunk that starts within the last OVERLAP characters would repeat the previous one.
    let starts = 0..chars.len().saturating_sub(OVERLAP).max(1);
    starts
        .step_by(WINDOW - OVERLAP)
        .map(|start| {
            let end = (start + WINDOW).min(chars.len());
            let passage: String = chars[start..end].iter().collect();
            Chunk {
                start: start as i32,
                end: end as i32,
                input: format!("{title}\n{passage}"),
            }
        })
        .collect()
}

struct Candidate {
    id: DocumentUuid,
    version: i32,
    title: String,
    body: String,
}

/// The lease identifies one parent. RLS and live writer checks still
/// decide whether this user can read the source for indexing.
async fn next_document(
    pools: &DbPools,
    ctx: &TxContext,
    ticket: Uuid,
    model_key: EmbeddingModelKey,
) -> Result<Option<Candidate>, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let row = sqlx::query(
                    "SELECT i.id, i.version, i.title, i.body FROM context.documents i
                     WHERE i.id = (SELECT context.embedding_work_document($2))
                       AND context.embedding_access(i.space) >= 2
                       AND context.my_document_access(i.id) >= 2
                       AND NOT ('no-embed' = ANY(i.tags))
                       AND to_regtype('public.vector') IS NOT NULL
                       AND NOT EXISTS (SELECT FROM context.document_embeddings e
                                       WHERE e.document_id = i.id AND e.model = $1)",
                )
                .bind(model_key.as_str())
                .bind(ticket)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                row.map(|r| {
                    Ok(Candidate {
                        id: r.entity_uuid("id")?,
                        version: r.get("version"),
                        title: r.get("title"),
                        body: r.get("body"),
                    })
                })
                .transpose()
            })
        })
        .await
}

struct Claim {
    ticket: Uuid,
    doc: DocumentUuid,
}

impl Claim {
    // Lock last, after all source checks. The transaction holds the job
    // through every chunk insert, never through the encoder request.
    async fn lock(
        &self,
        tx: &mut PgConnection,
        model: &EmbeddingModelKey,
    ) -> Result<bool, AppError> {
        sqlx::query_scalar("SELECT context.lock_embedding_claim($1,$2,$3)")
            .bind(self.ticket)
            .bind(self.doc.as_uuid())
            .bind(model.as_str())
            .fetch_one(tx)
            .await
            .map_err(AppError::from_sqlx)
    }
}

async fn publish(
    pools: &DbPools,
    ctx: &TxContext,
    claim: Claim,
    version: i32,
    parts: Vec<Chunk>,
    vectors: Vec<Embedding>,
    model_key: EmbeddingModelKey,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let id = claim.doc;
                // Lock before checking the cache. An editor or another worker can win
                // while HTTP is in flight. Never attach work to a new version.
                let current = sqlx::query_scalar::<_, i32>(
                    "SELECT 1 FROM context.documents WHERE id = $1 AND version = $2
                 AND context.embedding_access(space) >= 2
                 AND NOT ('no-embed' = ANY(tags)) FOR UPDATE",
                )
                .bind(id.as_uuid())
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
                .bind(id.as_uuid())
                .bind(model_key.as_str())
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if indexed || !claim.lock(tx, &model_key).await? {
                    return Ok(());
                }
                for (n, (part, vector)) in parts.into_iter().zip(vectors).enumerate() {
                    sqlx::query(
                        "INSERT INTO context.document_embeddings
                       (document_id, model, chunk_no, start_char, end_char, embedding)
                     VALUES ($1, $2, $3, $4, $5, $6::real[])",
                    )
                    .bind(id.as_uuid())
                    .bind(model_key.as_str())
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
    let scopes = EffectiveScopes::from_scopes([AuthScope::ContextRead, AuthScope::ContextWrite])?
        .for_background();
    let ctx = TxContext::read_write(
        user,
        scopes,
        "embedding-worker".into(),
        None,
        pools.default_statement_timeout(),
    );
    let model_key = worker.model.clone();
    let Some(Candidate {
        id,
        version,
        title,
        body,
    }) = next_document(pools, &ctx, ticket, model_key.clone()).await?
    else {
        return Ok(Progress::Complete);
    };
    let parts = chunks(&title, &body);
    let Some(vectors) = encode_parts(worker, pools, &ctx, id, &parts).await? else {
        return Ok(Progress::Deferred);
    };
    publish(
        pools,
        &ctx,
        Claim { ticket, doc: id },
        version,
        parts,
        vectors,
        model_key,
    )
    .await?;
    Ok(Progress::Indexed)
}

async fn encode_parts(
    worker: &Worker,
    pools: &DbPools,
    ctx: &TxContext,
    id: DocumentUuid,
    parts: &[Chunk],
) -> Result<Option<Vec<Embedding>>> {
    let bytes = parts.iter().map(|part| part.input.len()).sum();
    if !pools.reserve_embedding_bytes(ctx, Some(id), bytes).await? {
        // Reservations are billed to the document account, regardless of writer.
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
    anyhow::ensure!(parts.len() == vectors.len(), "incomplete passage set");
    tracing::debug!(
        target: "myctx::embeddings",
        profile = %worker.name,
        document_id = %id,
        passages = parts.len(),
        "encoded passages"
    );
    Ok(Some(vectors))
}

struct Target {
    doc: DocumentUuid,
    file: Option<FileUuid>,
    label: String,
    page: i32,
    extractor: i32,
    checksum: Option<String>,
    body: String,
}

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
        EffectiveScopes::console_full().for_background(),
        "embedding-worker".into(),
        Some("Index searchable attachment metadata and passages".into()),
        pools.default_statement_timeout(),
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
                let row = sqlx::query(include_str!("next_target.sql"))
                    .bind(protected)
                    .bind(myctx_types::FILE_EXTRACTOR_VERSION)
                    .bind(model.as_str())
                    .bind(ticket)
                    .bind(myctx_types::IMPORTED_OCR_VERSION)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                row.map(|r| {
                    Ok(Target {
                        doc: r.entity_uuid("document_id")?,
                        file: r.opt_entity_uuid("file_id")?,
                        label: r.get("label"),
                        page: r.get("page_no"),
                        extractor: r.get("extractor"),
                        checksum: r.get("checksum"),
                        body: r.get("body"),
                    })
                })
                .transpose()
            })
        })
        .await?;
    let Some(Target {
        doc,
        file,
        label,
        page,
        extractor,
        checksum,
        body,
    }) = target
    else {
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
                let current = sqlx::query_scalar::<_, i32>(
                    "SELECT 1 FROM context.documents i WHERE i.id=$1 AND i.archived_at IS NULL
                     AND context.file_embedding_access(i.space)>=2 AND context.my_document_access(i.id)>=2
                     AND NOT ('no-embed'=ANY(i.tags)) FOR SHARE",
                )
                .bind(doc.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if current.is_none() {
                    return Ok(());
                }
                let live = if let Some(id) = file {
                    sqlx::query_scalar::<_, i32>(
                        "SELECT 1 FROM vault.file_versions f JOIN vault.entries e ON e.id=f.entry_id
                         WHERE f.id=$1 AND e.document_id=$2 AND f.filename=$3
                           AND f.checksum IS NOT DISTINCT FROM $4
                           AND f.replaced_at IS NULL AND e.archived_at IS NULL AND (NOT e.is_secret OR $5)
                         FOR SHARE",
                    )
                    .bind(id.as_uuid())
                    .bind(doc.as_uuid())
                    .bind(&label)
                    .bind(checksum)
                    .bind(protected)
                    .fetch_optional(&mut **tx)
                    .await
                } else {
                    sqlx::query_scalar::<_, i32>(
                        "SELECT 1 FROM vault.entries
                         WHERE document_id=$1 AND kind='field' AND name=$2 AND archived_at IS NULL FOR SHARE",
                    )
                    .bind(doc.as_uuid())
                    .bind(&label)
                    .fetch_optional(&mut **tx)
                    .await
                }
                .map_err(AppError::from_sqlx)?;
                if live.is_none() {
                    return Ok(());
                }
                if page > 0 && !sqlx::query_scalar::<_, bool>(
                    "SELECT context.lock_embedding_page($1,$2,$3,$4)",
                )
                .bind(ticket)
                .bind(file.map(FileUuid::into_uuid))
                .bind(extractor)
                .bind(page)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)? {
                    return Ok(());
                }
                let claim = Claim { ticket, doc };
                if !claim.lock(tx, &model).await? {
                    return Ok(());
                }
                for (n, (part, vector)) in parts.into_iter().zip(vectors).enumerate() {
                    sqlx::query(
                        "INSERT INTO context.target_embeddings
                         (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
                         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::real[]) ON CONFLICT DO NOTHING",
                    )
                    .bind(doc.as_uuid())
                    .bind(model.as_str())
                    .bind(file.map(FileUuid::into_uuid))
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
    profiles: BTreeMap<EmbeddingProfile, EmbeddingBackend>,
    pools: DbPools,
    shutdown: watch::Receiver<bool>,
) {
    let mut workers = tokio::task::JoinSet::new();
    profiles.into_iter().for_each(|(name, provider)| {
        workers.spawn(run_profile(name, provider, pools.clone(), shutdown.clone()));
    });
    while let Some(result) = workers.join_next().await {
        if let Err(err) = result {
            tracing::error!(error = %err, "embedding worker stopped unexpectedly");
        }
    }
}

#[expect(clippy::disallowed_methods, reason = "the worker queue lives in mcp.*")]
async fn run_profile(
    name: EmbeddingProfile,
    provider: EmbeddingBackend,
    pools: DbPools,
    mut shutdown: watch::Receiver<bool>,
) {
    let protected = provider.accepts_protected_inputs();
    let model = match provider.model_key() {
        Ok(model) => model,
        Err(error) => {
            tracing::error!(profile = %name, %error, "embedding worker not started");
            return;
        }
    };
    let worker = Worker {
        name,
        model,
        provider,
    };
    let (provider, model) = describe(&worker.provider);
    tracing::info!(profile = %worker.name, provider, model, protected, "embedding worker started");
    let mut work = pools.subscribe_embedding_work();
    let mut paused = false;
    loop {
        work.mark_unchanged();
        let pass = tokio::select! {
            _ = shutdown.changed() => return,
            result = process_next(&worker, &pools, protected) => result,
        };
        // A refusal repeats on every pass. Report only the change.
        if let Ok(Some(progress)) = &pass {
            let deferred = *progress == Progress::Deferred;
            if deferred && !paused {
                tracing::warn!(
                    profile = %worker.name,
                    "indexing paused, the embedding budget is used up or the model was retired"
                );
            }
            paused = deferred;
        }
        if let Err(err) = &pass {
            tracing::warn!(
                profile = %worker.name,
                provider,
                error = %format_args!("{err:#}"),
                "embedding worker pass failed, retrying in a minute"
            );
            if let Err(err) = sqlx::query("SELECT mcp.embedding_worker_failed($1)")
                .bind(worker.model.as_str())
                .execute(pools.main_pool())
                .await
            {
                tracing::warn!(profile = %worker.name, error = %err, "could not record embedding worker failure");
            }
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = wait_for_next_pass(pass, &mut work) => {}
        }
    }
}

async fn wait_for_next_pass(pass: Result<Option<Progress>>, work: &mut watch::Receiver<()>) {
    let seconds = match pass {
        Ok(Some(Progress::Complete)) => return,
        Ok(Some(Progress::Indexed)) => 1,
        Ok(Some(Progress::Deferred) | None) => 15,
        Err(_) => 60,
    };
    tokio::select! {
        // New writes may wake an idle poll, never a quota backoff.
        _ = work.changed(), if matches!(pass, Ok(None)) => {},
        _ = tokio::time::sleep(Duration::from_secs(seconds)) => {}
    }
}

#[expect(clippy::disallowed_methods, reason = "the worker queue lives in mcp.*")]
async fn process_next(
    worker: &Worker,
    pools: &DbPools,
    protected: bool,
) -> Result<Option<Progress>> {
    let job = sqlx::query("SELECT ticket,writers FROM mcp.claim_embedding_work($1,$2,$3,$4,$5)")
        .bind(worker.name.as_str())
        .bind(worker.model.as_str())
        .bind(worker.provider.accepts_protected_inputs())
        .bind(protected)
        .bind([
            myctx_types::FILE_EXTRACTOR_VERSION,
            myctx_types::IMPORTED_OCR_VERSION,
        ])
        .fetch_optional(pools.main_pool())
        .await?;
    let Some(job) = job else {
        return Ok(None);
    };
    let ticket: Uuid = job.try_get("ticket")?;
    let writers: Vec<UserId> = collect_entity_uuids(job.try_get::<Vec<Uuid>, _>("writers")?)?;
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
    writers: Vec<UserId>,
) -> Result<Progress> {
    // PostgreSQL chooses the widest eligible writer and checks again
    // when acknowledging the lease. A second writer has the same quota.
    let Some(user) = writers.into_iter().next() else {
        return Ok(Progress::Complete);
    };
    let body = index_one(worker, pools, user, ticket).await?;
    let target = index_target(worker, pools, user, ticket, protected).await?;
    Ok(match (body, target) {
        (Progress::Deferred, _) | (_, Progress::Deferred) => Progress::Deferred,
        (Progress::Indexed, _) | (_, Progress::Indexed) => Progress::Indexed,
        _ => Progress::Complete,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn quota_denials_bound_claims_even_under_continuous_writes() {
        let (send, mut work) = watch::channel(());
        let mut claims = 0;
        let backlog = async {
            for _ in 0..256 {
                claims += 1;
                send.send_replace(());
                wait_for_next_pass(Ok(Some(Progress::Deferred)), &mut work).await;
            }
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(59), backlog)
                .await
                .is_err()
        );
        assert_eq!(claims, 4);
        // A genuine idle poll can still be interrupted immediately.
        assert!(
            tokio::time::timeout(
                Duration::from_secs(1),
                wait_for_next_pass(Ok(None), &mut work)
            )
            .await
            .is_ok()
        );
    }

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
