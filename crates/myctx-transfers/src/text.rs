//! Save the text of files for search. No database transaction spans a read of a file.
use std::time::Duration;

use anyhow::{Context as _, Result};
use myctx_database::Caller;
use myctx_database::db::DbPools;
use myctx_database::records::files::FileContents;
use myctx_database::records::files::text::{save_text, saved_text};
use myctx_database::search::file_texts::{
    Claim, TextJob, claim_job, file_of_job, finish_job, queue_missing,
};
use myctx_types::{BlobError, EffectiveScopes, RecordText, TextOf};
use tokio::sync::watch;

use crate::download::{find_contents, log_unreadable};
use crate::{FileStore, FileTransfers, TransferError};

const MAX_BYTES: u64 = 25 * 1024 * 1024;
const MAX_TEXT: usize = 2 * 1024 * 1024;
/// What `OfLargeText::Start` shows.
const START_BYTES: usize = 64 * 1024;

const RETRY_UNREADABLE: Duration = Duration::from_secs(24 * 60 * 60);
/// Longer than `AFTER_ERROR`, so that a damaged file does not stop the others again and again.
const RETRY_ERROR: Duration = Duration::from_secs(60 * 60);
const RETRY_CHANGED: Duration = Duration::from_secs(60);
/// How long the worker does nothing, so that a store that is down does not fail every job.
const AFTER_ERROR: Duration = Duration::from_secs(60);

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

/// What to show of a text that is too large to read all of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfLargeText {
    Start,
    Nothing,
}

/// Which text of a version of a file to show.
#[derive(Debug, PartialEq, Eq)]
pub enum TextToShow {
    Contents(ContentsText),
    /// With the reason if the contents would come first.
    Description(Option<NoText>),
    /// Somebody asked for the contents, and the description must not look like them.
    Nothing(NoText),
}

#[derive(Debug, PartialEq, Eq)]
pub struct ContentsText {
    pub text: RecordText,
    pub only_the_start: bool,
}

/// Choose between the two texts of a version that the caller may read. Without `wanted` the contents come first, and
/// the description if there are none.
pub async fn text_to_show(
    transfers: &FileTransfers,
    caller: &Caller,
    file: &FileContents,
    wanted: Option<TextOf>,
    of_large: OfLargeText,
) -> Result<TextToShow, TransferError> {
    if wanted == Some(TextOf::Description) {
        return Ok(TextToShow::Description(None));
    }
    Ok(match read_text(transfers, caller, file, of_large).await? {
        Ok(contents) => TextToShow::Contents(contents),
        Err(reason) if wanted.is_none() => TextToShow::Description(Some(reason)),
        Err(reason) => TextToShow::Nothing(reason),
    })
}

/// The contents as text: those of a text file, or what Paperless read from a scan.
async fn read_text(
    transfers: &FileTransfers,
    caller: &Caller,
    file: &FileContents,
    of_large: OfLargeText,
) -> Result<Result<ContentsText, NoText>, TransferError> {
    if file.is_text
        && let Some(stored) = transfers.find_contents(caller, file.version_id).await?
    {
        let bytes = match stored.read_all(MAX_TEXT as u64).await {
            Ok(bytes) => bytes,
            Err(err) => {
                log_unreadable(file.version_id, err)?;
                return Ok(Err(NoText::Unreadable));
            }
        };
        let (bytes, only_the_start) = match (bytes, of_large) {
            (Some(bytes), _) => (bytes, false),
            (None, OfLargeText::Nothing) => return Ok(Err(NoText::TooLarge)),
            (None, OfLargeText::Start) => match stored.total_size().await? {
                Some(total) => (stored.read_start(total, START_BYTES).await?, true),
                None => return Ok(Err(NoText::NoText)),
            },
        };
        return Ok(readable_text(&bytes)
            .and_then(|text| RecordText::try_new(text.into()).ok())
            .map(|text| ContentsText {
                text,
                only_the_start,
            })
            .ok_or(NoText::NoText));
    }
    let text = saved_text(&transfers.database, caller, file.version_id).await?;
    Ok(text
        .filter(|text| !text.is_empty())
        .map(|text| RecordText::try_new(text.into()))
        .transpose()
        .map_err(|err| TransferError::Internal(err.into()))?
        .map(|text| ContentsText {
            text,
            only_the_start: false,
        })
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
    /// Read the file of the next job. Returns false if none is due.
    pub async fn index_next(&self, pools: &DbPools, store: &FileStore) -> Result<bool> {
        let job = match claim_job(pools, self.embeddings).await? {
            Claim::Job(job) => job,
            Claim::NothingToRead => return Ok(true),
            Claim::NoneDue => return Ok(false),
        };
        let read = self.read(pools, store, &job).await;
        let retry = read.as_ref().map_or(Some(RETRY_ERROR), Read::retry);
        let finished = finish_job(pools, job, retry).await;
        if let (Err(err), Err(_)) = (&read, &finished) {
            // The caller only gets the second error.
            tracing::warn!(error = %format!("{err:#}"), "file indexing failed");
        }
        finished?;
        read?;
        Ok(true)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a worker reads and indexes for each person"
    )]
    async fn read(&self, pools: &DbPools, store: &FileStore, job: &TextJob) -> Result<Read> {
        let scopes = EffectiveScopes::console_full().for_background();
        let embeddings = self.embeddings;
        let caller = Caller::new(job.reader, scopes, "file-worker");
        let pools = &pools.with_file_timeout();
        let Some(file) = file_of_job(pools, &caller, job, embeddings).await? else {
            return Ok(Read::Changed);
        };
        let version = file.version;
        let Some(contents) = find_contents(pools, store, &caller, version).await? else {
            return Ok(Read::Changed);
        };
        let bytes = match contents.read_all(MAX_BYTES).await {
            Err(TransferError::Store(BlobError::NotFound(_))) => None,
            bytes => bytes.with_context(|| format!("cannot read file {version}"))?,
        };
        let Some(text) = bytes.as_deref().and_then(readable_text) else {
            tracing::warn!(file_id = %version, "file text cannot be read; next try in a day");
            return Ok(Read::Unreadable);
        };
        let caller = caller.with_reason("Index file text");
        let saved = save_text(pools, &caller, embeddings, file, text).await?;
        Ok(if saved { Read::Saved } else { Read::Changed })
    }

    /// Read all files that are queued until `shutdown`, and look for new ones each `poll_interval`.
    pub async fn run(
        self,
        pools: DbPools,
        store: FileStore,
        poll_interval: Duration,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut queued = false;
        loop {
            let pass = async {
                if !queued {
                    queue_missing(&pools).await?;
                    queued = true;
                }
                self.index_next(&pools, &store).await
            };
            let pass = tokio::select! {
                _ = shutdown.changed() => return,
                pass = pass => pass,
            };
            let delay = match &pass {
                Ok(true) => continue,
                Ok(false) => poll_interval,
                Err(err) => {
                    tracing::warn!(error = %format!("{err:#}"), "file indexing failed");
                    AFTER_ERROR
                }
            };
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }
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
