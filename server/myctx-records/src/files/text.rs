//! The text of files, which is kept for search.
use myctx_access::approved_files::read_approved_pages;
use myctx_caller::ServiceError;
use myctx_hidden_text::mark_hidden;
use myctx_transactions::from_sqlx;
use myctx_transactions::tx::UserTx;
use myctx_types::{FILE_EXTRACTOR_VERSION, RecordUuid, VersionUuid};

/// Whether a job may read the version `f` of the file `r`, and save its text. The text is saved unencrypted, so the
/// contents of an encrypted store and sensitive files are read only for semantic search ($1) with files.
#[macro_export]
macro_rules! may_read_text {
    () => {
        "NOT r.sensitive AND (($1 AND context.file_embedding_access(r.space)>=2 AND NOT ('no-embed'=ANY(r.tags)))
          OR EXISTS (SELECT FROM context.blobs b WHERE b.sha256=f.checksum
            AND (b.uri IS NULL OR b.uri LIKE 'blob:%')))"
    };
}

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
    // Lock the file, then the version, and check again that it is current and may be read. The policy for new pages
    // checks the access.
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
    .bind(read.version.as_uuid())
    .bind(read.file.as_uuid())
    .bind(&read.mime_type)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(mark_hidden(&read.text))
    .execute(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(result.rows_affected() > 0)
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
