use std::io::Cursor;
use std::pin::Pin;
use std::sync::Arc;

use myctx_blobs::{BlobRangeStream, BlobStore};
use myctx_database::access::approved_files::FileLocation;
use myctx_database::db::DbPools;
use myctx_database::records::files::contents;
use myctx_database::{Caller, ServiceError};
use myctx_types::{BlobError, BlobPutResult, BlobRef, BoxFuture, Sha256Hex, VersionUuid};
use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::FileStore;
use crate::error::TransferError;

/// The contents of one file, wherever they are.
pub struct StoredFile {
    pub filename: String,
    pub mime_type: String,
    store: Arc<dyn BlobStore>,
    blob: BlobRef,
    pub size_bytes: Option<i64>,
    checksum: Sha256Hex,
}

impl StoredFile {
    pub(crate) fn new(
        filename: String,
        mime_type: String,
        store: Arc<dyn BlobStore>,
        blob: BlobRef,
        size_bytes: Option<i64>,
        checksum: Sha256Hex,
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

    /// `None` if the contents are gone. It asks the store only if the database does not know the size.
    pub async fn total_size(&self) -> Result<Option<u64>, TransferError> {
        match self.known_size() {
            Some(size) => Ok(Some(size)),
            None => Ok(self.store.size(&self.blob).await?),
        }
    }

    /// The bytes from the first to the last, both included.
    pub async fn open_range(
        &self,
        first: u64,
        last: u64,
    ) -> Result<BlobRangeStream, TransferError> {
        Ok(self
            .store
            .open_range(
                &self.blob,
                first,
                Some(last),
                self.known_size(),
                &self.checksum,
            )
            .await?)
    }

    /// All of it, checked against its size and checksum. What older versions kept in the database is not checked.
    pub async fn open_all(&self) -> Result<BlobRangeStream, TransferError> {
        Ok(self
            .store
            .open_range(&self.blob, 0, None, self.known_size(), &self.checksum)
            .await?)
    }

    /// The first bytes of the `total`, at most `limit` of them.
    pub async fn read_start(&self, total: u64, limit: usize) -> Result<Vec<u8>, TransferError> {
        let len = total.min(limit as u64);
        if len == 0 {
            return Ok(Vec::new());
        }
        let stream = self.open_range(0, len - 1).await?;
        let mut bytes = Vec::with_capacity(len as usize);
        stream
            .reader
            .take(len)
            .read_to_end(&mut bytes)
            .await
            .map_err(BlobError::from)?;
        Ok(bytes)
    }

    /// Read all of it, or `None` if it is larger than `max_bytes`.
    pub async fn read_all(&self, max_bytes: u64) -> Result<Option<Vec<u8>>, TransferError> {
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
            .await
            .map_err(BlobError::from)?;
        if bytes.len() as u64 != source.total_size {
            return Err(TransferError::Internal(anyhow::anyhow!("incomplete file")));
        }
        Ok(Some(bytes))
    }
}

/// Log that the store is down or lost the contents, for an answer that can do without them.
/// An error of the database stays an error.
pub fn log_unreadable(version: VersionUuid, err: TransferError) -> Result<(), TransferError> {
    match &err {
        TransferError::Database(_) => return Err(err),
        // `DatabaseContents` wraps its errors.
        TransferError::Store(BlobError::Internal(cause)) if cause.is::<ServiceError>() => {
            return Err(err);
        }
        _ => {}
    }
    let error = format!("{:#}", anyhow::Error::from(err));
    tracing::error!(%version, error, "cannot read the contents of a file");
    Ok(())
}

/// Find the contents of a version of a file that the caller can read, an assistant also with an approval, which is
/// checked and logged each time. `None` means that the file is not visible or only links to another system.
pub async fn find_contents(
    pools: &DbPools,
    store: &FileStore,
    caller: &Caller,
    file_id: VersionUuid,
) -> Result<Option<StoredFile>, ServiceError> {
    let Some(FileLocation {
        sha256,
        size_bytes,
        uri,
        filename,
        mime_type,
        approved,
    }) = contents::find_contents(pools, caller, file_id).await?
    else {
        return Ok(None);
    };
    let checksum = Sha256Hex::try_new(sha256).map_err(|e| ServiceError::Internal(e.into()))?;
    let (store, blob): (Arc<dyn BlobStore>, _) = match uri {
        Some(uri) => (
            Arc::clone(store.blobs()),
            BlobRef::parse(&uri).ok_or_else(|| {
                ServiceError::Internal(anyhow::anyhow!("invalid address of contents {checksum}"))
            })?,
        ),
        None => (
            Arc::new(DatabaseContents {
                pools: pools.clone(),
                caller: caller.clone(),
                file_id,
                approved,
            }),
            BlobRef::LocalSha256(checksum.clone()),
        ),
    };
    Ok(Some(StoredFile::new(
        filename, mime_type, store, blob, size_bytes, checksum,
    )))
}

/// Older versions kept small files in the database. Read them like any other store, under the
/// access rules of the caller. The administrator can move them out.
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
        _expected_sha256: &Sha256Hex,
    ) -> BoxFuture<'_, Result<BlobRangeStream, BlobError>> {
        let file_id = self.file_id;
        Box::pin(async move {
            // The table limits these files to 25 MiB, so both numbers fit.
            let first = i32::try_from(start).unwrap_or(i32::MAX - 1);
            let length = end_inclusive
                .and_then(|end| i32::try_from(end.saturating_sub(start) + 1).ok())
                .unwrap_or(i32::MAX - 1 - first);
            let (total, bytes) = contents::read_old_contents(
                &self.pools,
                &self.caller,
                file_id,
                self.approved,
                first,
                length,
            )
            .await
            .map_err(|err| BlobError::Internal(err.into()))?
            .ok_or_else(|| BlobError::NotFound("File contents moved. Try again.".into()))?;
            Ok(BlobRangeStream {
                reader: Box::pin(Cursor::new(bytes)),
                total_size: total.unsigned_abs(),
            })
        })
    }

    fn size(&self, _blob_ref: &BlobRef) -> BoxFuture<'_, Result<Option<u64>, BlobError>> {
        read_only()
    }

    fn delete(&self, _blob_ref: &BlobRef) -> BoxFuture<'_, Result<bool, BlobError>> {
        read_only()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_error_of_the_database_stays_an_error() {
        let version = VersionUuid::now_v7();
        let of_database = || ServiceError::Unavailable("test".into());
        [
            BlobError::NotFound("test".into()).into(),
            BlobError::Io(std::io::Error::other("test")).into(),
            BlobError::Internal(anyhow::anyhow!("test")).into(),
            TransferError::Internal(anyhow::anyhow!("incomplete file")),
        ]
        .into_iter()
        .for_each(|err| assert!(log_unreadable(version, err).is_ok()));
        [
            of_database().into(),
            BlobError::Internal(of_database().into()).into(),
        ]
        .into_iter()
        .for_each(|err| assert!(log_unreadable(version, err).is_err()));
    }
}
