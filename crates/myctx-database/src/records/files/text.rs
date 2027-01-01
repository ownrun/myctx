//! The text of files, which is kept for search.
use myctx_caller::{ErrorCode, ServiceError};
use myctx_hidden_text::mark_hidden;
use myctx_types::{FILE_EXTRACTOR_VERSION, RecordUuid, VersionUuid};

use crate::access::approved_files::read_approved_pages;
use crate::from_sqlx;
use crate::tx::UserTx;

/// The limit of `context.record_pages.body`.
const MAX_PAGE: usize = 2 * 1024 * 1024;

/// The text of a version that was read from it.
#[derive(Debug)]
pub struct FileText {
    pub version: VersionUuid,
    pub file: RecordUuid,
    /// The type that it had when it was read.
    pub mime_type: String,
    pub text: String,
}

/// Save the text of a file, unless it changed meanwhile or may no longer be read. Returns whether it was saved.
pub async fn save_text(
    tx: &mut UserTx,
    embeddings: bool,
    read: &FileText,
) -> Result<bool, ServiceError> {
    let mut body = mark_hidden(&read.text);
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

/// The saved text of a version, also with an approval. That read is logged, so the transaction must be able to write.
pub async fn saved_text(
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
