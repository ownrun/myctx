use std::ops::ControlFlow;
use std::time::Duration;

use anyhow::Result;
use myctx_caller::{Caller, ServiceError};
use myctx_records::quotas;
use myctx_records::signals::Signals;
use myctx_transactions::db::DbPools;
use myctx_transactions::tx::UserTx;
use myctx_transactions::{RowEntityUuid, collect_entity_uuids, from_sqlx};
use myctx_types::{
    EffectiveScopes, EmbeddingModelKey, EmbeddingProfile, RecordUuid, UserId, VersionUuid,
};
use sqlx::Row;
use tokio::sync::watch;
use uuid::Uuid;

use super::provider::{BATCH_SIZE, EmbeddingProvider, describe};
use super::vector::Embedding;
use crate::options::{EmbeddingBackend, SearchOptions};

const WINDOW: usize = 1600;
const OVERLAP: usize = 160;
/// A long text is encoded in steps of so many chunks. Each step is saved, and ends well within the 5 minutes of a
/// lease: it takes eight requests of at most 15 seconds.
const STEP: usize = 8 * BATCH_SIZE;

struct Worker {
    name: EmbeddingProfile,
    model: EmbeddingModelKey,
    provider: EmbeddingBackend,
    limits_embeddings: bool,
}

impl Worker {
    async fn enabled(&self, pools: &DbPools) -> Result<bool, ServiceError> {
        sqlx::query_scalar("SELECT mcp.embedding_worker_enabled($1,$2,$3)")
            .bind(self.name.as_str())
            .bind(self.model.as_str())
            .bind(self.provider.accepts_protected_inputs())
            .fetch_one(pools.system())
            .await
            .map_err(from_sqlx)
    }
}

/// Whether the claim still holds and the model may still have the text.
async fn may_send(pools: &DbPools, caller: &Caller, ticket: Uuid) -> Result<bool, ServiceError> {
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar("SELECT context.embedding_work_record($1) IS NOT NULL")
                    .bind(ticket)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await
}

struct Chunk {
    start: i32,
    end: i32,
    input: String,
}

/// The next step of a text that has chunks up to the character `indexed_to`.
fn chunks(title: &str, body: &str, indexed_to: usize) -> Vec<Chunk> {
    // Postgres substring offsets count Unicode characters, not UTF-8 bytes.
    let chars: Vec<_> = body.chars().collect();
    // A chunk that starts within the last OVERLAP characters would repeat the previous one.
    let first = indexed_to.saturating_sub(OVERLAP);
    let starts = first..chars.len().saturating_sub(OVERLAP).max(first + 1);
    starts
        .step_by(WINDOW - OVERLAP)
        .take(STEP)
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress {
    Complete,
    Indexed,
    Deferred,
}

/// The vectors of a step, or how the step ended without them.
async fn encode_parts(
    worker: &Worker,
    pools: &DbPools,
    caller: &Caller,
    ticket: Uuid,
    id: RecordUuid,
    parts: &[Chunk],
) -> Result<ControlFlow<Progress, Vec<Embedding>>> {
    let bytes = parts.iter().map(|part| part.input.len()).sum();
    if worker.limits_embeddings
        && !quotas::reserve_embedding_bytes(pools, caller, Some(id), bytes).await?
    {
        // Reservations are billed to the account of the record, regardless of writer.
        return Ok(ControlFlow::Break(Progress::Deferred));
    }
    let mut vectors = Vec::with_capacity(parts.len());
    for batch in parts.chunks(BATCH_SIZE) {
        // Retirement can occur between users or batches in a long pass.
        // PostgreSQL also fences publication of an already in-flight batch.
        if !worker.enabled(pools).await? {
            return Ok(ControlFlow::Break(Progress::Deferred));
        }
        // The text can become sensitive or change between two requests. Then the rest must not go out.
        if !may_send(pools, caller, ticket).await? {
            return Ok(ControlFlow::Break(Progress::Indexed));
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
        record_id = %id,
        passages = parts.len(),
        "encoded passages"
    );
    Ok(ControlFlow::Continue(vectors))
}

/// Page 0 is the title and text of a document, or the name and description of a file. The others are pages.
struct Target {
    record: RecordUuid,
    version: VersionUuid,
    extractor: i32,
    page: i32,
    title: String,
    body: String,
    next_chunk: i32,
    indexed_to: i32,
}

/// Index one step of the record of a lease. PostgreSQL decides whether this user can read it for indexing, and
/// whether the model may have a sensitive text.
async fn index_one(
    worker: &Worker,
    pools: &DbPools,
    user: UserId,
    ticket: Uuid,
) -> Result<Progress> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a worker reads and indexes for each person"
    )]
    let caller = Caller::new(
        user,
        EffectiveScopes::console_full().for_background(),
        "embedding-worker",
    );
    let model = worker.model.clone();
    let target = pools
        .with_write_tx(&caller, move |tx| {
            Box::pin(async move {
                sqlx::query(include_str!("next_target.sql"))
                    .bind(ticket)
                    .bind(model.as_str())
                    .bind(myctx_types::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_types::IMPORTED_OCR_VERSION)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(from_sqlx)?
                    .map(|r| {
                        Ok(Target {
                            record: r.entity_uuid("id")?,
                            version: r.entity_uuid("version_id")?,
                            extractor: r.get("extractor"),
                            page: r.get("page_no"),
                            title: r.get("title"),
                            body: r.get("body"),
                            next_chunk: r.get("next_chunk"),
                            indexed_to: r.get("indexed_to"),
                        })
                    })
                    .transpose()
            })
        })
        .await?;
    let Some(target) = target else {
        return Ok(Progress::Complete);
    };
    let parts = chunks(
        &target.title,
        &target.body,
        usize::try_from(target.indexed_to)?,
    );
    let vectors = match encode_parts(worker, pools, &caller, ticket, target.record, &parts).await? {
        ControlFlow::Continue(vectors) => vectors,
        ControlFlow::Break(progress) => return Ok(progress),
    };
    let model = worker.model.clone();
    pools
        .with_write_tx(&caller, move |tx| {
            Box::pin(async move { publish(tx, ticket, &model, target, parts, vectors).await })
        })
        .await?;
    Ok(Progress::Indexed)
}

/// Save the chunks if nobody changed their source while the model worked.
async fn publish(
    tx: &mut UserTx,
    ticket: Uuid,
    model: &EmbeddingModelKey,
    target: Target,
    parts: Vec<Chunk>,
    vectors: Vec<Embedding>,
) -> Result<(), ServiceError> {
    let current: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM context.records r
         JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS NULL
         JOIN context.record_texts t ON t.record_id = r.id
         WHERE r.id = $1 AND v.id = $2 AND ($3 > 0 OR r.title = $4 AND t.body = $5) FOR SHARE OF r",
    )
    .bind(target.record.as_uuid())
    .bind(target.version.as_uuid())
    .bind(target.page)
    .bind(&target.title)
    .bind(&target.body)
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if current.is_none() {
        return Ok(());
    }
    if target.page > 0 {
        let live: bool = sqlx::query_scalar("SELECT context.lock_embedding_page($1, $2, $3, $4)")
            .bind(ticket)
            .bind(target.version.as_uuid())
            .bind(target.extractor)
            .bind(target.page)
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
        if !live {
            return Ok(());
        }
    }
    // Lock the job last, after all checks of the source, and hold it through every insert.
    let claimed: bool = sqlx::query_scalar("SELECT context.lock_embedding_claim($1, $2, $3)")
        .bind(ticket)
        .bind(target.record.as_uuid())
        .bind(model.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if !claimed {
        return Ok(());
    }
    for (n, (part, vector)) in (target.next_chunk..).zip(parts.into_iter().zip(vectors)) {
        sqlx::query(
            "INSERT INTO context.record_chunks
             (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::real[]) ON CONFLICT DO NOTHING",
        )
        .bind(target.version.as_uuid())
        .bind(target.record.as_uuid())
        .bind(model.as_str())
        .bind(target.extractor)
        .bind(target.page)
        .bind(n)
        .bind(part.start)
        .bind(part.end)
        .bind(vector.as_slice())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    }
    Ok(())
}

/// Each profile has independent leases and retry delays. Dropping the
/// supervisor also cancels workers waiting for their next inference.
pub async fn run_indexer(
    options: SearchOptions,
    pools: DbPools,
    signals: Signals,
    shutdown: watch::Receiver<bool>,
) {
    let mut workers = tokio::task::JoinSet::new();
    let limits_embeddings = options.limits_embeddings;
    options.profiles.into_iter().for_each(|(name, provider)| {
        workers.spawn(run_profile(
            name,
            provider,
            limits_embeddings,
            pools.clone(),
            signals.clone(),
            shutdown.clone(),
        ));
    });
    while let Some(result) = workers.join_next().await {
        if let Err(err) = result {
            tracing::error!(error = %err, "embedding worker stopped unexpectedly");
        }
    }
}

async fn run_profile(
    name: EmbeddingProfile,
    provider: EmbeddingBackend,
    limits_embeddings: bool,
    pools: DbPools,
    signals: Signals,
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
        limits_embeddings,
    };
    let (provider, model) = describe(&worker.provider);
    tracing::info!(profile = %worker.name, provider, model, protected, "embedding worker started");
    let mut work = signals.subscribe_embedding_work();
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
                .execute(pools.system())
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
        .fetch_optional(pools.system())
        .await?;
    let Some(job) = job else {
        return Ok(None);
    };
    let ticket: Uuid = job.try_get("ticket")?;
    let writers: Vec<UserId> = collect_entity_uuids(job.try_get::<Vec<Uuid>, _>("writers")?)?;
    // PostgreSQL chooses the widest eligible writer and checks again
    // when acknowledging the lease. A second writer has the same quota.
    let result = match writers.first() {
        Some(user) => index_one(worker, pools, *user, ticket).await,
        None => Ok(Progress::Complete),
    };
    // The rest of a long text or another page may be waiting. Recheck after publishing, without
    // dropping newer edits or treating a quota refusal as completion.
    let retry: Option<i32> = match result {
        Ok(Progress::Complete) => None,
        Ok(Progress::Indexed) => Some(0),
        Ok(Progress::Deferred) | Err(_) => Some(60),
    };
    sqlx::query("SELECT mcp.finish_embedding_work($1,$2)")
        .bind(ticket)
        .bind(retry)
        .execute(pools.system())
        .await?;
    result.map(Some)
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
    fn a_step_starts_where_the_last_chunk_ends() {
        let body = "x".repeat(WINDOW * 3);
        // Also after an odd end, for example from a version that cut texts in another way.
        [1, OVERLAP, WINDOW, WINDOW + 7, body.len() - 1]
            .into_iter()
            .for_each(|indexed_to| {
                let parts = chunks("title", &body, indexed_to);
                assert_eq!(parts[0].start, indexed_to.saturating_sub(OVERLAP) as i32);
                assert!(parts.windows(2).all(|w| w[1].start < w[0].end));
                assert_eq!(parts.last().map(|p| p.end), Some(body.len() as i32));
                assert!(parts[0].end > indexed_to as i32, "no progress");
            });
    }

    #[test]
    fn chunks_overlap_on_character_boundaries() {
        assert_eq!(chunks("title", "", 0).len(), 1);
        assert_eq!(chunks("title", &"x".repeat(WINDOW), 0).len(), 1);
        let parts = chunks("Заметка", &"я".repeat(WINDOW + 1), 0);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[1].start, (WINDOW - OVERLAP) as i32);
        assert_eq!(parts[1].end, (WINDOW + 1) as i32);
        assert_eq!(
            parts[1].input,
            format!("Заметка\n{}", "я".repeat(OVERLAP + 1))
        );
    }
}
