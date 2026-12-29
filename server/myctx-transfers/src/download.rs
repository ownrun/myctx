use std::io::Cursor;
use std::pin::Pin;
use std::sync::Arc;

use myctx_access::approved_files::{find_approved_contents, read_approved_range};
use myctx_blobs::{BlobRangeStream, BlobStore};
use myctx_caller::{Caller, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::from_sqlx;
use myctx_types::{BlobError, BlobMeta, BlobPutResult, BlobRef, BoxFuture, Sha256Hex, VersionUuid};
use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::FileStore;

/// The contents of one file, wherever they are.
pub struct StoredFile {
    pub filename: String,
    pub mime_type: String,
    store: Arc<dyn BlobStore>,
    blob: BlobRef,
    pub size_bytes: Option<i64>,
    checksum: String,
}

impl StoredFile {
    pub(crate) fn new(
        filename: String,
        mime_type: String,
        store: Arc<dyn BlobStore>,
        blob: BlobRef,
        size_bytes: Option<i64>,
        checksum: String,
    ) -> Self {
        Self {
            filename,
            mime_type,
            store,
            blob,
            size_bytes,
            checksum,
        }
    }

    /// The size that the database knows. Old rows can lack it.
    pub fn known_size(&self) -> Option<u64> {
        self.size_bytes.and_then(|size| size.try_into().ok())
    }

    fn known_checksum(&self) -> Option<&str> {
        (!self.checksum.trim().is_empty()).then_some(self.checksum.as_str())
    }

    /// `None` if the contents are gone. It asks the store only if the database does not know the size.
    pub async fn total_size(&self) -> Result<Option<u64>, ServiceError> {
        match self.known_size() {
            Some(size) => Ok(Some(size)),
            None => Ok(self.store.stat(&self.blob).await?.map(|m| m.size_bytes)),
        }
    }

    /// The bytes from the first to the last, both included.
    pub async fn open_range(&self, first: u64, last: u64) -> Result<BlobRangeStream, ServiceError> {
        Ok(self
            .store
            .open_range(
                &self.blob,
                first,
                Some(last),
                self.known_size(),
                self.known_checksum(),
            )
            .await?)
    }

    /// All of it, checked against its size and checksum.
    pub async fn open_all(&self) -> Result<BlobRangeStream, ServiceError> {
        Ok(self
            .store
            .open_verified_full(&self.blob, self.known_size(), self.known_checksum())
            .await?)
    }

    /// Read all of it, or `None` if it is larger than `max_bytes`.
    pub async fn read_all(&self, max_bytes: u64) -> Result<Option<Vec<u8>>, ServiceError> {
        if self.known_size().is_some_and(|size| size > max_bytes) {
            return Ok(None);
        }
        let source = self.open_all().await?;
        if source.total_size > max_bytes {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        source
            .reader
            .take(source.total_size + 1)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() as u64 != source.total_size {
            return Err(ServiceError::Internal(anyhow::anyhow!("incomplete file")));
        }
        Ok(Some(bytes))
    }
}

/// Log that the store is down or lost the contents, for an answer that can do without them.
/// An error of the database stays an error.
pub fn log_unreadable(version: VersionUuid, err: ServiceError) -> Result<(), ServiceError> {
    // `DatabaseContents` wraps its errors.
    if let ServiceError::Internal(cause) = &err
        && cause.is::<ServiceError>()
    {
        return Err(err);
    }
    let error = format!("{:#}", anyhow::Error::from(err));
    tracing::error!(%version, error, "cannot read the contents of a file");
    Ok(())
}

#[derive(sqlx::FromRow)]
struct FoundContents {
    sha256: String,
    size_bytes: Option<i64>,
    uri: Option<String>,
    filename: String,
    mime_type: String,
}

/// Find the contents of a version of a file that the caller can read, an assistant also with an approval, which is
/// checked and logged each time. `None` means that the file is not visible or only links to another system.
pub async fn find_contents(
    pools: &DbPools,
    store: &FileStore,
    caller: &Caller,
    file_id: VersionUuid,
) -> Result<Option<StoredFile>, ServiceError> {
    let mut approved = false;
    let mut tx = pools.begin_read_tx(caller).await?;
    let mut found: Option<FoundContents> = sqlx::query_as(
        "SELECT b.sha256, b.size_bytes, b.uri, v.mime_type,
                CASE WHEN v.replaced_at IS NULL THEN r.title ELSE v.title END AS filename
         FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
         JOIN context.blobs b ON b.sha256 = v.checksum
         WHERE v.id = $1",
    )
    .bind(file_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    if found.is_none() && caller.scopes().agent_id().is_some() {
        approved = true;
        // The read is logged.
        let mut tx = pools.begin_write_tx(caller).await?;
        found = find_approved_contents(&mut tx, file_id)
            .await?
            .map(|contents| FoundContents {
                sha256: contents.sha256,
                size_bytes: contents.size_bytes,
                uri: contents.uri,
                filename: contents.filename,
                mime_type: contents.mime_type,
            });
        tx.commit().await.map_err(from_sqlx)?;
    }
    let Some(FoundContents {
        sha256: checksum,
        size_bytes,
        uri,
        filename,
        mime_type,
    }) = found
    else {
        return Ok(None);
    };
    let (store, blob): (Arc<dyn BlobStore>, _) = match uri {
        Some(uri) => (
            Arc::clone(store.blobs()),
            BlobRef::parse(&uri).ok_or_else(|| {
                ServiceError::Internal(anyhow::anyhow!("invalid address of contents {checksum}"))
            })?,
        ),
        None => {
            let sha256 =
                Sha256Hex::try_new(&checksum).map_err(|e| ServiceError::Internal(e.into()))?;
            (
                Arc::new(DatabaseContents {
                    pools: pools.with_file_timeout(),
                    caller: caller.clone(),
                    file_id,
                    approved,
                }),
                BlobRef::LocalSha256(sha256),
            )
        }
    };
    Ok(Some(StoredFile::new(
        filename, mime_type, store, blob, size_bytes, checksum,
    )))
}

/// Older versions kept small files in the database. Read them like any other store, under the
/// access rules of the caller. `migrate-blobs --from database` moves them out.
struct DatabaseContents {
    pools: DbPools,
    caller: Caller,
    file_id: VersionUuid,
    /// Only an approval lets the caller read it.
    approved: bool,
}

fn read_only<'a, T>() -> BoxFuture<'a, Result<T, BlobError>> {
    Box::pin(async {
        Err(BlobError::Forbidden(
            "Contents in the database are read-only.".into(),
        ))
    })
}

impl BlobStore for DatabaseContents {
    fn put(
        &self,
        _reader: Pin<Box<dyn AsyncRead + Send>>,
        _max_bytes: u64,
    ) -> BoxFuture<'_, Result<BlobPutResult, BlobError>> {
        read_only()
    }

    fn open_range(
        &self,
        _blob_ref: &BlobRef,
        start: u64,
        end_inclusive: Option<u64>,
        _expected_external_size: Option<u64>,
        _expected_sha256: Option<&str>,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>> {
        let file_id = self.file_id;
        Box::pin(async move {
            // The table limits these files to 25 MiB, so both numbers fit.
            let first = i32::try_from(start).unwrap_or(i32::MAX - 1);
            let length = end_inclusive
                .and_then(|end| i32::try_from(end.saturating_sub(start) + 1).ok())
                .unwrap_or(i32::MAX - 1 - first);
            let found: Result<Option<(i64, Vec<u8>)>, ServiceError> = async {
                if self.approved {
                    // The read is logged.
                    let mut tx = self.pools.begin_file_write_tx(&self.caller).await?;
                    let found = read_approved_range(&mut tx, file_id, first, length).await?;
                    tx.commit().await.map_err(from_sqlx)?;
                    return Ok(found);
                }
                let mut tx = self.pools.begin_file_read_tx(&self.caller).await?;
                let found = sqlx::query_as(
                    "SELECT octet_length(b.data)::bigint, substring(b.data FROM $2 + 1 FOR $3)
                     FROM context.record_versions f JOIN context.blobs b ON b.sha256 = f.checksum
                     WHERE f.id = $1 AND b.data IS NOT NULL",
                )
                .bind(file_id.as_uuid())
                .bind(first)
                .bind(length)
                .fetch_optional(&mut *tx)
                .await
                .map_err(from_sqlx)?;
                tx.commit().await.map_err(from_sqlx)?;
                Ok(found)
            }
            .await;
            let (total, bytes) = found
                .map_err(|err| BlobError::Internal(err.into()))?
                .ok_or_else(|| BlobError::NotFound("File contents moved. Try again.".into()))?;
            let content_length = bytes.len() as u64;
            Ok(BlobRangeStream {
                reader: Box::pin(Cursor::new(bytes)),
                total_size: total.unsigned_abs(),
                start,
                end_inclusive: (start + content_length).saturating_sub(1),
                content_length,
            })
        })
    }

    fn stat(&self, _blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<BlobMeta>, BlobError>> {
        read_only()
    }

    fn delete(&self, _blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>> {
        read_only()
    }
}
