//! Save the text of files for search. No database transaction spans a read of a file.
use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_caller::{Caller, ServiceError};
use myctx_records::files::FileContents;
use myctx_records::files::text::{FileText, save_text, saved_text};
use myctx_records::signals::Signals;
use myctx_transactions::RowEntityUuid as _;
use myctx_transactions::db::DbPools;
use myctx_transfers::download::{find_contents, log_unreadable};
use myctx_transfers::{FileStore, FileTransfers};
use myctx_types::{EffectiveScopes, FILE_EXTRACTOR_VERSION, RecordText, UserId};
use sqlx::Row as _;
use tokio::sync::watch;
use uuid::Uuid;

use crate::Search;

const MAX_BYTES: u64 = 25 * 1024 * 1024;
const MAX_TEXT: usize = 2 * 1024 * 1024;

const RETRY_UNREADABLE: Duration = Duration::from_secs(24 * 60 * 60);
/// Longer than `AFTER_ERROR`, so that a damaged file does not stop the others again and again.
const RETRY_ERROR: Duration = Duration::from_secs(60 * 60);
const RETRY_CHANGED: Duration = Duration::from_secs(60);
/// How long the worker does nothing, so that a store that is down does not fail every job.
const AFTER_ERROR: Duration = Duration::from_secs(60);
/// Between two looks into the queue when nothing is due.
const IDLE: Duration = Duration::from_secs(30);

pub struct Extractor {
    /// Whether semantic search is on.
    pub embeddings: bool,
}

/// What the file preview shows for text in another encoding. `None` if it is not text.
fn readable_text(bytes: &[u8]) -> Option<String> {
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    // A replacement character is longer than the byte it stands for.
    text.truncate(text.floor_char_boundary(MAX_TEXT));
    (!bytes.contains(&0)).then_some(text)
}

/// Why there is no text to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoText {
    /// Not a text file, and nothing was imported with it, as for a PDF that somebody uploaded.
    NoText,
    TooLarge,
    /// The store is down or lost the contents.
    Unreadable,
}

/// The text of a version that the caller may read: that of a text file, or what Paperless read from a scan.
pub async fn read_text(
    Search { pools, .. }: &Search,
    transfers: &FileTransfers,
    caller: &Caller,
    file: &FileContents,
) -> Result<Result<RecordText, NoText>, ServiceError> {
    let is_text = file.mime_type.starts_with("text/")
        || file
            .mime_type
            .strip_prefix("application/")
            .and_then(|kind| kind.rsplit('+').next())
            .is_some_and(|kind| matches!(kind, "json" | "xml" | "yaml" | "x-yaml"));
    if is_text && let Some(stored) = transfers.find_contents(caller, file.version_id).await? {
        let bytes = match stored.read_all(MAX_TEXT as u64).await {
            Ok(bytes) => bytes,
            Err(err) => {
                log_unreadable(file.version_id, err)?;
                return Ok(Err(NoText::Unreadable));
            }
        };
        return Ok(bytes.ok_or(NoText::TooLarge).and_then(|bytes| {
            readable_text(&bytes)
                .and_then(|text| RecordText::try_new(text.into()).ok())
                .ok_or(NoText::NoText)
        }));
    }
    let version = file.version_id;
    // A read with an approval is logged.
    let text = pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { saved_text(tx, version).await })
        })
        .await?;
    Ok(text
        .filter(|text| !text.is_empty())
        .map(|text| RecordText::try_new(text.into()))
        .transpose()
        .map_err(|err| ServiceError::Internal(err.into()))?
        .ok_or(NoText::NoText))
}

/// What became of a job.
enum Read {
    Saved,
    /// The file or the access to it changed meanwhile.
    Changed,
    /// The contents are lost or no text. Not stored as an empty page, because that would delete text imported from Paperless.
    Unreadable,
}

impl Read {
    /// When to try again.
    fn retry(&self) -> Option<Duration> {
        match self {
            Self::Saved => None,
            Self::Changed => Some(RETRY_CHANGED),
            Self::Unreadable => Some(RETRY_UNREADABLE),
        }
    }
}

impl Extractor {
    /// Take the next job of `context.file_text_work`. Returns false if none is due.
    pub async fn index_next(
        &self,
        pools: &DbPools,
        signals: &Signals,
        store: &FileStore,
    ) -> Result<bool> {
        let job = sqlx::query("SELECT ticket, reader FROM mcp.claim_file_text_work($1, $2)")
            .bind(self.embeddings)
            .bind(FILE_EXTRACTOR_VERSION)
            .fetch_optional(pools.system())
            .await?;
        let Some(job) = job else {
            return Ok(false);
        };
        let (Some(ticket), Some(reader)) = (job.try_get("ticket")?, job.opt_entity_uuid("reader")?)
        else {
            return Ok(true);
        };
        let read = self.read(pools, store, reader, ticket).await;
        let retry = read.as_ref().map_or(Some(RETRY_ERROR), Read::retry);
        let finished = sqlx::query("SELECT mcp.finish_file_text_work($1, $2)")
            .bind(ticket)
            .bind(
                retry
                    .map(|time| i32::try_from(time.as_secs()))
                    .transpose()?,
            )
            .execute(pools.system())
            .await;
        if let (Err(err), Err(_)) = (&read, &finished) {
            // The caller only gets the second error.
            tracing::warn!(error = %format!("{err:#}"), "file indexing failed");
        }
        finished?;
        if matches!(read?, Read::Saved) {
            signals.wake_embeddings();
        }
        Ok(true)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a worker reads and indexes for each person"
    )]
    async fn read(
        &self,
        pools: &DbPools,
        store: &FileStore,
        reader: UserId,
        ticket: Uuid,
    ) -> Result<Read> {
        let scopes = EffectiveScopes::console_full().for_background();
        let embeddings = self.embeddings;
        let caller = Caller::new(reader, scopes, "file-worker");
        let pools = &pools.with_file_timeout();
        let mut tx = pools.begin_read_tx(&caller).await?;
        let file = sqlx::query(
            "SELECT v.id, v.record_id, v.mime_type FROM context.record_versions v
             WHERE v.record_id = context.file_text_work_record($1, $2) AND v.replaced_at IS NULL",
        )
        .bind(ticket)
        .bind(embeddings)
        .fetch_optional(&mut *tx)
        .await?;
        drop(tx);
        let Some(file) = file else {
            return Ok(Read::Changed);
        };
        let version = file.entity_uuid("id")?;
        let Some(contents) = find_contents(pools, store, &caller, version).await? else {
            return Ok(Read::Changed);
        };
        let bytes = match contents.read_all(MAX_BYTES).await {
            Err(ServiceError::NotFound(_)) => None,
            bytes => bytes.with_context(|| format!("cannot read file {version}"))?,
        };
        let Some(text) = bytes.as_deref().and_then(readable_text) else {
            tracing::warn!(file_id = %version, "file text cannot be read; next try in a day");
            return Ok(Read::Unreadable);
        };
        let text = FileText {
            version,
            file: file.entity_uuid("record_id")?,
            mime_type: file.try_get("mime_type")?,
            text,
        };
        let saved = pools
            .with_write_tx(&caller.with_reason("Index file text"), move |tx| {
                Box::pin(async move { save_text(tx, embeddings, &text).await })
            })
            .await?;
        Ok(if saved { Read::Saved } else { Read::Changed })
    }

    pub async fn run(
        self,
        pools: DbPools,
        signals: Signals,
        store: FileStore,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut queued = false;
        loop {
            let pass = async {
                if !queued {
                    queue_missing(&pools).await?;
                    queued = true;
                }
                self.index_next(&pools, &signals, &store).await
            };
            let pass = tokio::select! {
                _ = shutdown.changed() => return,
                pass = pass => pass,
            };
            let delay = match &pass {
                Ok(true) => continue,
                Ok(false) => IDLE,
                Err(err) => {
                    tracing::warn!(error = %format!("{err:#}"), "file indexing failed");
                    AFTER_ERROR
                }
            };
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = signals.wait_for_extraction_work(), if pass.is_ok() => {},
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }
}

/// Add the files that have neither a text nor a job.
pub async fn queue_missing(pools: &DbPools) -> Result<()> {
    sqlx::query("SELECT mcp.queue_missing_file_texts($1)")
        .bind(FILE_EXTRACTOR_VERSION)
        .execute(pools.system())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_bounded_utf8() -> Result<()> {
        assert_eq!(
            readable_text("résumé".as_bytes()).as_deref(),
            Some("résumé")
        );
        assert_eq!(
            readable_text(b"r\xe9sum\xe9 2026").as_deref(),
            Some("r\u{fffd}sum\u{fffd} 2026")
        );
        assert_eq!(readable_text(&[0]), None);
        let long = readable_text(&vec![0xff; MAX_TEXT]).context("long text")?;
        assert!((MAX_TEXT - 2..=MAX_TEXT).contains(&long.len()));
        Ok(())
    }
}
