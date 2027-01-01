//! The text of files, which is kept for search.
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_hidden_text::mark_hidden;
use myctx_types::{FILE_EXTRACTOR_VERSION, RecordUuid, VersionUuid};

use crate::access::approved_files::read_approved_pages;
use crate::db::DbPools;
use crate::tx::UserTx;
use crate::{Database, from_sqlx};

/// The limit of `context.record_pages.body`.
const MAX_PAGE: usize = 2 * 1024 * 1024;

/// The current version of a file, whose text is to be read.
pub struct FileToRead {
    pub version: VersionUuid,
    pub file: RecordUuid,
    /// The type that it had when the worker started. The text is saved only if it still has it.
    pub mime_type: String,
}

/// Save the text of a file, unless it changed meanwhile or may no longer be read. Returns whether it was saved.
pub async fn save_text(
    pools: &DbPools,
    caller: &Caller,
    embeddings: bool,
    read: FileToRead,
    text: String,
) -> Result<bool, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { save_in_tx(tx, embeddings, &read, &text).await })
        })
        .await
}

async fn save_in_tx(
    tx: &mut UserTx,
    embeddings: bool,
    read: &FileToRead,
    text: &str,
) -> Result<bool, ServiceError> {
    let mut body = mark_hidden(text);
    // A mark can be longer than what it stands for.
    body.truncate(body.floor_char_boundary(MAX_PAGE));
    // Lock the file, then the version, and check again that it is current and may be read, by the same rule as
    // context.file_text_reader. The policy for new pages checks the access.
    let result = sqlx::query(
        "WITH source AS (
            SELECT f.id, r.id AS record_id FROM context.records r
            JOIN context.record_versions f ON f.record_id = r.id
            WHERE r.id = $3 AND f.id = $2 AND f.replaced_at IS NULL AND r.archived_at IS NULL
              AND f.mime_type = $4 AND NOT r.sensitive
              AND ($1 AND context.file_embedding_access(r.space) >= 2 AND NOT ('no-embed' = ANY(r.tags))
                OR EXISTS (SELECT FROM context.blobs b WHERE b.sha256 = f.checksum
                  AND (b.uri IS NULL OR b.uri LIKE 'blob:%')))
            FOR SHARE OF r
         )
         INSERT INTO context.record_pages(version_id, record_id, extractor, page_no, body)
         SELECT s.id, s.record_id, $5, 1, $6 FROM source s
         ON CONFLICT DO NOTHING",
    )
    .bind(embeddings)
    .bind(read.version.as_uuid())
    .bind(read.file.as_uuid())
    .bind(&read.mime_type)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(body)
    .execute(&mut **tx)
    .await
    .map_err(from_sqlx);
    match result {
        Ok(result) => Ok(result.rows_affected() > 0),
        // Somebody replaced the file while this waited for its lock. PostgreSQL undoes the transaction.
        Err(err) if err.code() == ErrorCode::VersionConflict => Ok(false),
        Err(err) => Err(err),
    }
}

/// The saved text of a version, also with an approval.
pub async fn saved_text(
    Database { pools, .. }: &Database,
    caller: &Caller,
    version: VersionUuid,
) -> Result<Option<String>, ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { saved_in_tx(tx, version).await })
        })
        .await
}

/// A read with an approval is logged, so the transaction must be able to write.
async fn saved_in_tx(
    tx: &mut UserTx,
    version: VersionUuid,
) -> Result<Option<String>, ServiceError> {
    let pages: Option<String> = sqlx::query_scalar(
        "SELECT string_agg(body, E'\\n\\n' ORDER BY page_no) FROM context.record_pages WHERE version_id = $1",
    )
    .bind(version.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    match pages {
        Some(pages) => Ok(Some(pages)),
        None => read_approved_pages(tx, version).await,
    }
}
