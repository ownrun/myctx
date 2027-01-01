//! The queue of files whose text is not saved yet.
//!
//! Only for the worker that reads them. It claims a job, and reads the file between two of these functions, so no
//! transaction waits for a file store. [`save_text`](crate::records::files::text::save_text) saves what it read.

use std::time::Duration;

use myctx_caller::{Caller, ServiceError};
use myctx_types::{FILE_EXTRACTOR_VERSION, UserId};
use sqlx::Row;
use uuid::Uuid;

use crate::db::DbPools;
use crate::records::files::text::FileToRead;
use crate::{RowEntityUuid, from_sqlx};

/// A file that one worker may read for some minutes.
pub struct TextJob {
    ticket: Uuid,
    /// Whose rights the worker takes.
    pub reader: UserId,
}

/// What a claim found.
pub enum Claim {
    Job(TextJob),
    /// The job that was due needs no work now. Others may be due.
    NothingToRead,
    NoneDue,
}

/// Add the files that have neither a text nor a job.
pub async fn queue_missing(pools: &DbPools) -> Result<(), ServiceError> {
    sqlx::query("SELECT mcp.queue_missing_file_texts($1)")
        .bind(FILE_EXTRACTOR_VERSION)
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Take the next job. Give it back with [`finish_job`]. Otherwise another worker gets it after its time. `embeddings`
/// says whether semantic search is on.
pub async fn claim_job(pools: &DbPools, embeddings: bool) -> Result<Claim, ServiceError> {
    let job = sqlx::query("SELECT ticket, reader FROM mcp.claim_file_text_work($1, $2)")
        .bind(embeddings)
        .bind(FILE_EXTRACTOR_VERSION)
        .fetch_optional(pools.system())
        .await
        .map_err(from_sqlx)?;
    let Some(job) = job else {
        return Ok(Claim::NoneDue);
    };
    let ticket = job.try_get("ticket").map_err(from_sqlx)?;
    Ok(match (ticket, job.opt_entity_uuid("reader")?) {
        (Some(ticket), Some(reader)) => Claim::Job(TextJob { ticket, reader }),
        _ => Claim::NothingToRead,
    })
}

/// The file of the job, if the job is still the worker's own and the caller may still have the file read.
pub async fn file_of_job(
    pools: &DbPools,
    caller: &Caller,
    job: &TextJob,
    embeddings: bool,
) -> Result<Option<FileToRead>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let file = sqlx::query(
        "SELECT v.id, v.record_id, v.mime_type FROM context.record_versions v
         WHERE v.record_id = context.file_text_work_record($1, $2) AND v.replaced_at IS NULL",
    )
    .bind(job.ticket)
    .bind(embeddings)
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    file.map(|file| {
        Ok(FileToRead {
            version: file.entity_uuid("id")?,
            file: file.entity_uuid("record_id")?,
            mime_type: file.try_get("mime_type").map_err(from_sqlx)?,
        })
    })
    .transpose()
}

/// Give a job back. It is done without `retry`, and otherwise due again after this time. Nothing happens if the job
/// changed meanwhile.
pub async fn finish_job(
    pools: &DbPools,
    job: TextJob,
    retry: Option<Duration>,
) -> Result<(), ServiceError> {
    let retry = retry
        .map(|time| i32::try_from(time.as_secs()))
        .transpose()
        .map_err(|err| ServiceError::Internal(err.into()))?;
    sqlx::query("SELECT mcp.finish_file_text_work($1, $2)")
        .bind(job.ticket)
        .bind(retry)
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}
