//! The queue of records that need vectors, and the vectors that the search by meaning compares.
//!
//! Only for the worker of a model. It claims a job, and then reads, sends and saves one step of a text. It asks the model
//! between two of these functions, so no transaction waits for it. What reads or saves a text checks again that the job
//! is still its own and that the text may go to a model.

use std::time::Duration;

use myctx_caller::{Caller, ServiceError};
use myctx_types::{EmbeddingModelKey, EmbeddingProfile, RecordUuid, UserId, VersionUuid};
use sqlx::Row;
use uuid::Uuid;

use crate::db::DbPools;
use crate::tx::UserTx;
use crate::{RowEntityUuid, collect_entity_uuids, from_sqlx};

/// The model that a worker asks, as it is in the settings.
pub struct WorkerModel {
    pub profile: EmbeddingProfile,
    pub key: EmbeddingModelKey,
    /// Whether its profile is `trusted_local`. Not even such a model gets a sensitive text.
    pub trusted: bool,
}

/// A record that one worker may index for some minutes, with the model that it claimed the record for.
pub struct VectorJob {
    ticket: Uuid,
    model: EmbeddingModelKey,
    /// Whose rights the worker takes. Without one, nobody can have the record indexed any more.
    pub writer: Option<UserId>,
}

/// A text with parts that have no vectors yet. It stays as it was read, because [`save_passages`] compares it with the
/// text that the record has then.
pub struct TextToIndex {
    record: RecordUuid,
    version: VersionUuid,
    extractor: i32,
    /// 0 is the title and text of a document, or the name and description of a file. The others are pages.
    page: i32,
    title: String,
    body: String,
    next_chunk: i32,
    indexed_to: i32,
}

impl TextToIndex {
    pub fn record(&self) -> RecordUuid {
        self.record
    }

    /// Empty for a page.
    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn body(&self) -> &str {
        &self.body
    }

    /// The character up to which there are vectors.
    pub fn indexed_to(&self) -> i32 {
        self.indexed_to
    }
}

/// A part of a text with its vector. The positions count characters.
pub struct Passage {
    pub start: i32,
    pub end: i32,
    pub vector: Vec<f32>,
}

/// Whether the worker may go on. It may not once its model is retired.
pub async fn is_enabled(pools: &DbPools, model: &WorkerModel) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT mcp.embedding_worker_enabled($1,$2,$3)")
        .bind(model.profile.as_str())
        .bind(model.key.as_str())
        .bind(model.trusted)
        .fetch_one(pools.system())
        .await
        .map_err(from_sqlx)
}

/// Count a failure of the worker, for the owner of the server to see.
pub async fn count_failure(pools: &DbPools, model: &WorkerModel) -> Result<(), ServiceError> {
    sqlx::query("SELECT mcp.embedding_worker_failed($1)")
        .bind(model.key.as_str())
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Take the next job. Give it back with [`finish_job`]. Otherwise another worker gets it after its time.
pub async fn claim_job(
    pools: &DbPools,
    model: &WorkerModel,
) -> Result<Option<VectorJob>, ServiceError> {
    let job = sqlx::query("SELECT ticket,writers FROM mcp.claim_embedding_work($1,$2,$3,$4,$5)")
        .bind(model.profile.as_str())
        .bind(model.key.as_str())
        .bind(model.trusted)
        .bind(model.trusted)
        .bind([
            myctx_types::FILE_EXTRACTOR_VERSION,
            myctx_types::IMPORTED_OCR_VERSION,
        ])
        .fetch_optional(pools.system())
        .await
        .map_err(from_sqlx)?;
    let Some(job) = job else {
        return Ok(None);
    };
    // PostgreSQL chooses the widest eligible writer and checks again
    // when acknowledging the lease. A second writer has the same quota.
    let writers = job.try_get::<Vec<Uuid>, _>("writers").map_err(from_sqlx)?;
    let writers: Vec<UserId> = collect_entity_uuids(writers)?;
    Ok(Some(VectorJob {
        ticket: job.try_get("ticket").map_err(from_sqlx)?,
        model: model.key.clone(),
        writer: writers.first().copied(),
    }))
}

/// Give a job back. With `retry` it is due again after this time. Without, it is done, unless the record has another
/// writer now. Nothing happens if another worker has the job meanwhile.
pub async fn finish_job(
    pools: &DbPools,
    job: VectorJob,
    retry: Option<Duration>,
) -> Result<(), ServiceError> {
    let retry = retry
        .map(|time| i32::try_from(time.as_secs()))
        .transpose()
        .map_err(|err| ServiceError::Internal(err.into()))?;
    sqlx::query("SELECT mcp.finish_embedding_work($1,$2)")
        .bind(job.ticket)
        .bind(retry)
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// The next text of the job. PostgreSQL decides whether this person can read it for indexing. It never gives a sensitive
/// one.
pub async fn next_text(
    pools: &DbPools,
    caller: &Caller,
    job: &VectorJob,
) -> Result<Option<TextToIndex>, ServiceError> {
    let ticket = job.ticket;
    let model = job.model.clone();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query(include_str!("vectors/next_text.sql"))
                    .bind(ticket)
                    .bind(model.as_str())
                    .bind(myctx_types::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_types::IMPORTED_OCR_VERSION)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(from_sqlx)?
                    .map(|r| {
                        Ok(TextToIndex {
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
        .await
}

/// Whether the claim still holds and the text may still go to a model. Ask before each request.
pub async fn may_send(
    pools: &DbPools,
    caller: &Caller,
    job: &VectorJob,
) -> Result<bool, ServiceError> {
    let ticket = job.ticket;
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

/// Save the passages that follow the ones in `text`. Nothing is saved, and that is no error, if somebody changed the text
/// while the model worked, if the worker may no longer index it, if the claim is over, or if the model was retired.
pub async fn save_passages(
    pools: &DbPools,
    caller: &Caller,
    job: &VectorJob,
    text: TextToIndex,
    passages: Vec<Passage>,
) -> Result<(), ServiceError> {
    let ticket = job.ticket;
    let model = job.model.clone();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { save_in_tx(tx, ticket, &model, &text, passages).await })
        })
        .await
}

async fn save_in_tx(
    tx: &mut UserTx,
    ticket: Uuid,
    model: &EmbeddingModelKey,
    target: &TextToIndex,
    passages: Vec<Passage>,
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
    for (n, passage) in (target.next_chunk..).zip(passages) {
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
        .bind(passage.start)
        .bind(passage.end)
        .bind(passage.vector)
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    }
    Ok(())
}
