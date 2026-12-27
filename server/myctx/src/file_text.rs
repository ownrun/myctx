//! Save the text of files for search. No database transaction spans a read of a file.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use myctx_blobs::BlobStore;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_files::download::find_contents;
use myctx_types::{EffectiveScopes, FILE_EXTRACTOR_VERSION, FileUuid, UserId};
use tokio::sync::watch;
use uuid::Uuid;

const MAX_BYTES: u64 = 25 * 1024 * 1024;
const MAX_TEXT: usize = 2 * 1024 * 1024;

const RETRY_UNREADABLE: Duration = Duration::from_secs(24 * 60 * 60);

/// Files whose content could not be read, by ID and checksum.
/// Not stored as an empty page, because that would delete text imported from Paperless.
pub type UnreadableFiles = HashSet<(FileUuid, String)>;

type FileCandidate = (Uuid, String, String);

/// Whether the worker may read the text file `f` of entry `e`. The text is saved unencrypted, so the
/// contents of an encrypted store and secret files are read only for semantic search ($1) with files.
macro_rules! may_read_text {
    () => {
        "(($1 AND EXISTS (SELECT FROM context.documents i WHERE i.id=e.document_id
            AND context.file_embedding_access(i.space)>=2 AND NOT ('no-embed'=ANY(i.tags))))
          OR (NOT e.is_secret AND EXISTS (SELECT FROM vault.blobs b WHERE b.sha256=f.checksum
            AND (b.uri IS NULL OR b.uri LIKE 'blob:%'))))"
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

impl Extractor {
    /// Index the next file after `cursor`. Returns false at the end of the list.
    pub async fn index_one(
        &self,
        pools: &DbPools,
        blobs: &Arc<dyn BlobStore>,
        user: UserId,
        cursor: &mut Option<FileUuid>,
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
        let after = cursor.map(FileUuid::into_uuid);
        let (skip_ids, skip_checksums): (Vec<Uuid>, Vec<String>) = unreadable
            .iter()
            .map(|(id, checksum)| (id.into_uuid(), checksum.clone()))
            .unzip();
        let candidate = pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    sqlx::query_as::<_, FileCandidate>(
                        concat!(
                            "SELECT f.id, f.checksum, f.mime_type
                     FROM vault.entries e JOIN vault.file_versions f ON f.entry_id = e.id
                     CROSS JOIN LATERAL context.vault_parent_document_meta(e.document_id, true) m
                     WHERE f.replaced_at IS NULL AND e.archived_at IS NULL AND m.archived_at IS NULL
                       AND (f.mime_type LIKE 'text/%' OR f.mime_type='application/json')
                       AND COALESCE(f.size_bytes,0)<=$2 AND f.checksum IS NOT NULL
                       AND ",
                            may_read_text!(),
                            "
                       AND ($3::uuid IS NULL OR f.id > $3)
                       AND NOT EXISTS (SELECT FROM vault.file_pages p WHERE p.file_id = f.id
                           AND p.checksum = f.checksum AND p.extractor = $4)
                       AND NOT EXISTS (SELECT FROM unnest($5::uuid[], $6::text[]) AS skip(id, checksum)
                           WHERE skip.id = f.id AND skip.checksum = f.checksum)
                     ORDER BY f.id LIMIT 1",
                        ),
                    )
                    .bind(embeddings)
                    .bind(MAX_TEXT as i64)
                    .bind(after)
                    .bind(FILE_EXTRACTOR_VERSION)
                    .bind(skip_ids)
                    .bind(skip_checksums)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
                })
            })
            .await?;
        let Some((raw_id, checksum, mime)) = candidate else {
            *cursor = None;
            return Ok(false);
        };
        let id = FileUuid::from_non_nil(raw_id)?;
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
                    // Lock and recheck the same file, version, active parent and current write grant.
                    // The insert policy independently enforces the live checks.
                    let result = sqlx::query(concat!(
                        "WITH source AS (
                    SELECT f.id, f.checksum FROM vault.file_versions f JOIN vault.entries e ON e.id = f.entry_id
                    CROSS JOIN LATERAL context.vault_parent_document_meta(e.document_id, true) m
                    WHERE f.id = $2 AND f.checksum = $3 AND f.replaced_at IS NULL AND e.archived_at IS NULL
                      AND m.archived_at IS NULL AND f.mime_type = $4 AND ",
                        may_read_text!(),
                        "
                    FOR SHARE OF f, e
                 )
                 INSERT INTO vault.file_pages(file_id, checksum, extractor, page_no, body)
                 SELECT s.id, s.checksum, $5, 1, $6 FROM source s
                 ON CONFLICT DO NOTHING",
                    ))
                    .bind(embeddings)
                    .bind(id.as_uuid())
                    .bind(checksum)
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
