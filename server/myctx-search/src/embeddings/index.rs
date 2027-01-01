use std::ops::ControlFlow;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use myctx_database::Caller;
use myctx_database::db::DbPools;
use myctx_database::records::quotas;
use myctx_database::search::vectors::{
    Passage, VectorJob, WorkerModel, claim_job, count_failure, finish_job, is_enabled, may_send,
    next_text, save_passages,
};
use myctx_embeddings::{BATCH_SIZE, Embedding, EmbeddingError, EmbeddingProvider};
use myctx_types::{EffectiveScopes, EmbeddingProfile, RecordUuid, UserId};
use tokio::sync::watch;

use crate::options::SearchOptions;

const WINDOW: usize = 1600;
const OVERLAP: usize = 160;
/// A long text is encoded in steps of so many chunks. Each step is saved, and ends well within the 5 minutes of a
/// lease: it takes eight requests of at most 15 seconds.
const STEP: usize = 8 * BATCH_SIZE;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// The provider refuses the same text again, and each try takes from the budget. The job is due earlier if somebody
/// changes the title or text, shares the record or moves it.
const RETRY_REFUSED: Duration = Duration::from_secs(24 * 60 * 60);

struct Worker {
    model: WorkerModel,
    provider: EmbeddingProvider,
    limits_embeddings: bool,
}

struct Chunk {
    start: i32,
    end: i32,
    input: String,
}

/// The next step of a text that has chunks up to the character `indexed_to`.
///
/// The saved vectors belong to exactly these inputs. Whoever changes how they are made, also [`WINDOW`] or [`OVERLAP`],
/// has to raise the versions in `EmbeddingProvider::model_key`. Then everything is indexed again.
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
    /// The provider does not take this text, but it may take others.
    Refused,
}

/// The vectors of a step, or how the step ended without them. They are only those of the first parts if the provider
/// refused a later one. The next step then starts with that one.
async fn encode_parts(
    worker: &Worker,
    pools: &DbPools,
    caller: &Caller,
    job: &VectorJob,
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
    let mut waited = Duration::ZERO;
    for batch in parts.chunks(BATCH_SIZE) {
        // Retirement can occur between users or batches in a long pass.
        // PostgreSQL also fences publication of an already in-flight batch.
        if !is_enabled(pools, &worker.model).await? {
            return Ok(ControlFlow::Break(Progress::Deferred));
        }
        // The text can become sensitive or change between two requests. Then the rest must not go out.
        if !may_send(pools, caller, job).await? {
            return Ok(ControlFlow::Break(Progress::Indexed));
        }
        let texts: Vec<_> = batch.iter().map(|p| p.input.as_str()).collect();
        let started = Instant::now();
        let encoded = worker.provider.embed(&texts, REQUEST_TIMEOUT).await;
        if let Err(error @ EmbeddingError::Refused(_)) = &encoded {
            if !vectors.is_empty() {
                break;
            }
            // A provider that refuses everything must not make each job wait a day.
            worker
                .provider
                .try_short_text(REQUEST_TIMEOUT)
                .await
                .with_context(|| format!("{error}, and a short test text failed too"))?;
            tracing::warn!(
                profile = %worker.model.profile,
                provider = worker.provider.name(),
                record_id = %id,
                %error,
                "a text was refused, trying it again in a day"
            );
            return Ok(ControlFlow::Break(Progress::Refused));
        }
        vectors.extend(encoded?);
        waited += started.elapsed();
    }
    tracing::debug!(
        target: "myctx::embeddings",
        profile = %worker.model.profile,
        record_id = %id,
        passages = vectors.len(),
        encode_us = waited.as_micros() as u64,
        "encoded passages"
    );
    Ok(ControlFlow::Continue(vectors))
}

/// Index one step of the record of a job, for the person who may have it indexed.
async fn index_one(
    worker: &Worker,
    pools: &DbPools,
    writer: UserId,
    job: &VectorJob,
) -> Result<Progress> {
    #[expect(
        clippy::disallowed_methods,
        reason = "a worker reads and indexes for each person"
    )]
    let caller = Caller::new(
        writer,
        EffectiveScopes::console_full().for_background(),
        "embedding-worker",
    );
    let Some(text) = next_text(pools, &caller, job).await? else {
        return Ok(Progress::Complete);
    };
    let parts = chunks(
        text.title(),
        text.body(),
        usize::try_from(text.indexed_to())?,
    );
    let vectors = match encode_parts(worker, pools, &caller, job, text.record(), &parts).await? {
        ControlFlow::Continue(vectors) => vectors,
        ControlFlow::Break(progress) => return Ok(progress),
    };
    let passages = parts
        .into_iter()
        .zip(vectors)
        .map(|(part, vector)| Passage {
            start: part.start,
            end: part.end,
            vector: vector.into_inner(),
        })
        .collect();
    save_passages(pools, &caller, job, text, passages).await?;
    Ok(Progress::Indexed)
}

/// Each profile has independent leases and retry delays. Dropping the
/// supervisor also cancels workers waiting for their next inference. An idle worker looks for work each `poll_interval`.
pub async fn run_indexer(
    options: SearchOptions,
    pools: DbPools,
    poll_interval: Duration,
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
            poll_interval,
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
    provider: EmbeddingProvider,
    limits_embeddings: bool,
    pools: DbPools,
    poll_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let trusted = provider.is_trusted_local();
    let key = match provider.model_key() {
        Ok(key) => key,
        Err(error) => {
            tracing::error!(profile = %name, %error, "embedding worker not started");
            return;
        }
    };
    let worker = Worker {
        model: WorkerModel {
            profile: name,
            key,
            trusted,
        },
        provider,
        limits_embeddings,
    };
    let (provider, model) = (worker.provider.name(), worker.provider.model());
    tracing::info!(profile = %worker.model.profile, provider, model, protected = trusted, "embedding worker started");
    let mut paused = false;
    loop {
        let pass = tokio::select! {
            _ = shutdown.changed() => return,
            result = process_next(&worker, &pools) => result,
        };
        // A used-up budget or a retired model stops every pass. Report only the change.
        if let Ok(Some(progress)) = &pass {
            let deferred = *progress == Progress::Deferred;
            if deferred && !paused {
                tracing::warn!(
                    profile = %worker.model.profile,
                    "indexing paused, the embedding budget is used up or the model was retired"
                );
            }
            paused = deferred;
        }
        if let Err(err) = &pass {
            tracing::warn!(
                profile = %worker.model.profile,
                provider,
                error = %format_args!("{err:#}"),
                "embedding worker pass failed, retrying in a minute"
            );
        }
        if matches!(pass, Ok(Some(Progress::Refused)) | Err(_))
            && let Err(err) = count_failure(&pools, &worker.model).await
        {
            let err = anyhow::Error::from(err);
            tracing::warn!(profile = %worker.model.profile, error = %format_args!("{err:#}"), "could not record embedding worker failure");
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(wait_after(&pass, poll_interval)) => {}
        }
    }
}

fn wait_after(pass: &Result<Option<Progress>>, poll_interval: Duration) -> Duration {
    match pass {
        Ok(Some(Progress::Complete)) => Duration::ZERO,
        Ok(Some(Progress::Indexed | Progress::Refused)) => Duration::from_secs(1),
        Ok(None) => poll_interval,
        Ok(Some(Progress::Deferred)) => Duration::from_secs(15),
        Err(_) => Duration::from_secs(60),
    }
}

async fn process_next(worker: &Worker, pools: &DbPools) -> Result<Option<Progress>> {
    let Some(job) = claim_job(pools, &worker.model).await? else {
        return Ok(None);
    };
    let result = match job.writer {
        Some(writer) => index_one(worker, pools, writer, &job).await,
        None => Ok(Progress::Complete),
    };
    // The rest of a long text or another page may be waiting. Recheck after publishing, without
    // dropping newer edits or treating a quota refusal as completion.
    let retry = match result {
        Ok(Progress::Complete) => None,
        Ok(Progress::Indexed) => Some(Duration::ZERO),
        Ok(Progress::Refused) => Some(RETRY_REFUSED),
        Ok(Progress::Deferred) | Err(_) => Some(Duration::from_secs(60)),
    };
    let finished = finish_job(pools, job, retry).await;
    if let (Err(err), Err(_)) = (&result, &finished) {
        // The caller only gets the second error.
        tracing::warn!(profile = %worker.model.profile, error = %format_args!("{err:#}"), "indexing failed");
    }
    finished?;
    result.map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_of_the_budget_waits_longer_than_an_empty_queue() {
        let refused = wait_after(&Ok(Some(Progress::Deferred)), Duration::from_secs(2));
        assert!(wait_after(&Ok(None), Duration::from_secs(2)) < refused);
        assert!(refused < wait_after(&Err(anyhow::anyhow!("offline")), Duration::from_secs(2)));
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

    // Written down here, and not made with the constants above, so that it notices when they change.
    #[test]
    fn the_inputs_belong_to_the_version_in_the_model_key() {
        let lines = |numbers: std::ops::Range<u32>| -> String {
            numbers.map(|n| format!("{n:09}\n")).collect()
        };
        let inputs: Vec<_> = chunks("Diary", &lines(0..170), 0)
            .into_iter()
            .map(|chunk| chunk.input)
            .collect();
        assert_eq!(
            inputs,
            [
                format!("Diary\n{}", lines(0..160)),
                format!("Diary\n{}", lines(144..170))
            ],
            "the model gets other texts than before, so the saved vectors are not valid any more: \
             raise the versions in EmbeddingProvider::model_key in myctx-embeddings"
        );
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
