//! Save the text of files for search. No database transaction spans a read of a file.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use myctx_blobs::BlobStore;
use myctx_core::db::{DbPools, TxContext, TxMode};
use myctx_core::error::AppError;
use myctx_store::check_access_once;
use myctx_store::files::FileContents;
use myctx_types::{EffectiveScopes, FILE_EXTRACTOR_VERSION, Sha256Hex, UserId, VersionUuid};
use sqlx::{Postgres, Transaction};
use tokio::sync::watch;
use uuid::Uuid;

use crate::download::find_contents;

const MAX_BYTES: u64 = 25 * 1024 * 1024;
const MAX_TEXT: usize = 2 * 1024 * 1024;

const RETRY_UNREADABLE: Duration = Duration::from_secs(24 * 60 * 60);

/// Files whose content could not be read, by ID and checksum.
/// Not stored as an empty page, because that would delete text imported from Paperless.
pub type UnreadableFiles = HashSet<(VersionUuid, String)>;

/// The version, the file, the checksum and the MIME type.
pub type FileCandidate = (Uuid, Uuid, String, String);

/// Whether the worker may read the version `f` of the file `r`. The text is saved unencrypted, so the
/// contents of an encrypted store and sensitive files are read only for semantic search ($1) with files.
macro_rules! may_read_text {
    () => {
        "NOT r.sensitive AND (($1 AND context.file_embedding_access(r.space)>=2 AND NOT ('no-embed'=ANY(r.tags)))
          OR EXISTS (SELECT FROM context.blobs b WHERE b.sha256=f.checksum
            AND (b.uri IS NULL OR b.uri LIKE 'blob:%')))"
    };
}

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
}

/// The text of a version that the caller may read: that of a text file, or what Paperless read from a scan.
pub async fn read_text(
    pools: &DbPools,
    blobs: &Arc<dyn BlobStore>,
    ctx: &TxContext,
    file: &FileContents,
) -> Result<Result<String, NoText>, AppError> {
    let is_text = file.mime_type.starts_with("text/")
        || file
            .mime_type
            .strip_prefix("application/")
            .and_then(|kind| kind.rsplit('+').next())
            .is_some_and(|kind| matches!(kind, "json" | "xml" | "yaml" | "x-yaml"));
    if is_text
        && let Some(stored) = find_contents(pools, blobs, ctx, file.version_id).await?
        // With an approval, the ID of an old file means its current version, and this may be the first one.
        && file.checksum.as_ref().map(Sha256Hex::as_str) == Some(stored.checksum.as_str())
    {
        let bytes = stored.read_all(MAX_TEXT as u64).await?;
        return Ok(bytes
            .ok_or(NoText::TooLarge)
            .and_then(|bytes| readable_text(&bytes).ok_or(NoText::NoText)));
    }
    let version = file.version_id;
    let mut ctx = ctx.clone();
    // A read with an approval is logged.
    ctx.mode = TxMode::ReadWrite;
    let pages: Option<String> = pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar(
                    "SELECT coalesce(
                       (SELECT string_agg(body, E'\\n\\n' ORDER BY page_no) FROM context.record_pages WHERE version_id = $1),
                       context.read_approved_pages($1))",
                )
                .bind(version.as_uuid())
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)
            })
        })
        .await?;
    Ok(pages.filter(|text| !text.is_empty()).ok_or(NoText::NoText))
}

/// The next file after `after` that has no text yet.
pub async fn next_candidate(
    tx: &mut Transaction<'_, Postgres>,
    embeddings: bool,
    after: Option<VersionUuid>,
    unreadable: &UnreadableFiles,
) -> Result<Option<FileCandidate>, AppError> {
    // The worker asks for each person again and again, and mostly finds nothing.
    check_access_once(tx).await?;
    let (skip_ids, skip_checksums): (Vec<Uuid>, Vec<&str>) = unreadable
        .iter()
        .map(|(id, checksum)| (id.into_uuid(), checksum.as_str()))
        .unzip();
    sqlx::query_as(concat!(
        "SELECT f.id, r.id, f.checksum, f.mime_type
         FROM context.my_records() m JOIN context.records r ON r.id = m.record_id
         JOIN context.record_versions f ON f.record_id = r.id
         WHERE r.kind = 'file' AND r.archived_at IS NULL AND f.replaced_at IS NULL
           AND m.access_level >= 2
           AND (f.mime_type LIKE 'text/%' OR f.mime_type='application/json')
           AND COALESCE(f.size_bytes,0)<=$2 AND f.checksum IS NOT NULL
           AND ",
        may_read_text!(),
        "
           AND ($3::uuid IS NULL OR f.id > $3)
           AND NOT EXISTS (SELECT FROM context.record_pages p WHERE p.version_id = f.id
               AND p.extractor = $4)
           AND NOT EXISTS (SELECT FROM unnest($5::uuid[], $6::text[]) AS skip(id, checksum)
               WHERE skip.id = f.id AND skip.checksum = f.checksum)
         ORDER BY f.id LIMIT 1",
    ))
    .bind(embeddings)
    .bind(MAX_TEXT as i64)
    .bind(after.map(VersionUuid::into_uuid))
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(skip_ids)
    .bind(skip_checksums)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)
}

impl Extractor {
    /// Index the next file after `cursor`. Returns false at the end of the list.
    pub async fn index_one(
        &self,
        pools: &DbPools,
        blobs: &Arc<dyn BlobStore>,
        user: UserId,
        cursor: &mut Option<VersionUuid>,
        unreadable: &mut UnreadableFiles,
    ) -> Result<bool> {
        let scopes = EffectiveScopes::console_full().for_background();
        let embeddings = self.embeddings;
        let ctx = TxContext::read_only(
            user,
            scopes.clone(),
            "file-worker".into(),
            pools.file_statement_timeout(),
        );
        let (after, skip) = (*cursor, unreadable.clone());
        let candidate = pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move { next_candidate(tx, embeddings, after, &skip).await })
            })
            .await?;
        let Some((raw_id, record, checksum, mime)) = candidate else {
            *cursor = None;
            return Ok(false);
        };
        let id = VersionUuid::from_non_nil(raw_id)?;
        *cursor = Some(id);
        let bytes = find_contents(pools, blobs, &ctx, id)
            .await?
            .context("File changed")?
            .read_all(MAX_BYTES)
            .await?
            .context("File too large")?;
        let Some(text) = readable_text(&bytes) else {
            tracing::warn!(file_id = %id, "file text cannot be read; next try in a day or after a restart");
            unreadable.insert((id, checksum));
            return Ok(true);
        };
        let write = TxContext::read_write(
            user,
            scopes,
            "file-worker".into(),
            Some("Index file text".into()),
            pools.file_statement_timeout(),
        );
        let inserted = pools
            .with_user_tx(&write, move |tx| {
                Box::pin(async move {
                    // Lock the file, then the version, and check again that it is current and may be read.
                    // The policy for new pages checks the access.
                    let result = sqlx::query(concat!(
                        "WITH source AS (
                    SELECT f.id, r.id AS record_id FROM context.records r
                    JOIN context.record_versions f ON f.record_id = r.id
                    WHERE r.id = $3 AND f.id = $2 AND f.replaced_at IS NULL AND r.archived_at IS NULL
                      AND f.mime_type = $4 AND ",
                        may_read_text!(),
                        "
                    FOR SHARE OF r
                 )
                 INSERT INTO context.record_pages(version_id, record_id, extractor, page_no, body)
                 SELECT s.id, s.record_id, $5, 1, $6 FROM source s
                 ON CONFLICT DO NOTHING",
                    ))
                    .bind(embeddings)
                    .bind(id.as_uuid())
                    .bind(record)
                    .bind(mime)
                    .bind(FILE_EXTRACTOR_VERSION)
                    .bind(text)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    Ok(result.rows_affected() > 0)
                })
            })
            .await?;
        if inserted {
            pools.wake_embeddings();
        }
        Ok(true)
    }

    pub async fn run(
        self,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut cursors = HashMap::new();
        let mut unreadable = UnreadableFiles::new();
        let mut cleared = Instant::now();
        loop {
            if cleared.elapsed() >= RETRY_UNREADABLE {
                unreadable.clear();
                cleared = Instant::now();
            }
            let mut busy = false;
            let mut failed = false;
            match pools.list_enabled_users().await {
                Ok(users) => {
                    let mut current = HashMap::new();
                    for u in users {
                        let mut cursor = cursors.remove(&u.user_id).flatten();
                        tokio::select! {
                            _ = shutdown.changed() => return,
                            result = self.index_one(&pools, &blobs, u.user_id, &mut cursor, &mut unreadable) => match result {
                                Ok(processed) => busy |= processed,
                                Err(err) => {
                                    failed = true;
                                    tracing::warn!(user_id = %u.user_id, file_id = ?cursor, error = %err, "file indexing failed");
                                }
                            }
                        }
                        current.insert(u.user_id, cursor);
                    }
                    cursors = current;
                }
                Err(err) => {
                    failed = true;
                    tracing::warn!(error = %err, "could not list users for file indexing");
                }
            }
            let delay = if busy {
                1
            } else if failed {
                60
            } else {
                30
            };
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = pools.wait_for_extraction_work(), if !busy && !failed => {},
                _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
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
