//! What an assistant may read of a file only because the person approved it. Each function logs the read, so it needs a
//! transaction that can write. `None` without an approval in force.
use myctx_caller::ServiceError;
use myctx_types::VersionUuid;

use crate::from_sqlx;
use crate::tx::UserTx;

/// Where the contents of one version of a file are.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FileLocation {
    pub filename: String,
    pub mime_type: String,
    pub sha256: String,
    pub size_bytes: Option<i64>,
    /// Missing if the database holds them.
    pub uri: Option<String>,
    /// Whether the caller may read them only because of an approval.
    pub approved: bool,
}

/// Find the contents. `None` also for a file that is only a link to another system.
pub(crate) async fn find_approved_contents(
    tx: &mut UserTx,
    version: VersionUuid,
) -> Result<Option<FileLocation>, ServiceError> {
    sqlx::query_as(
        "SELECT title AS filename, mime_type, checksum AS sha256, size_bytes, uri, true AS approved
         FROM context.read_approved($1, p_is_version => true) WHERE checksum IS NOT NULL",
    )
    .bind(version.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// Read `length` bytes after the first `skip`, and the size of all, of contents that the database holds.
pub(crate) async fn read_approved_range(
    tx: &mut UserTx,
    version: VersionUuid,
    skip: i32,
    length: i32,
) -> Result<Option<(i64, Vec<u8>)>, ServiceError> {
    sqlx::query_as(
        "SELECT octet_length(data)::bigint, substring(data FROM $2 + 1 FOR $3)
         FROM context.read_approved($1, p_is_version => true) WHERE data IS NOT NULL",
    )
    .bind(version.as_uuid())
    .bind(skip)
    .bind(length)
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// Read the text that was saved for search.
pub(crate) async fn read_approved_pages(
    tx: &mut UserTx,
    version: VersionUuid,
) -> Result<Option<String>, ServiceError> {
    sqlx::query_scalar("SELECT context.read_approved_pages($1)")
        .bind(version.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}
