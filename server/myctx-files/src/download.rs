use std::io::Cursor;
use std::pin::Pin;
use std::sync::Arc;

use myctx_blobs::{BlobRangeStream, BlobStore};
use myctx_core::config::DbRole;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::types::{BlobError, BlobMeta, BlobPutResult, BlobRef, BoxFuture};
use myctx_types::{FileUuid, Sha256Hex};
use sqlx::Row;
use tokio::io::{AsyncRead, AsyncReadExt as _};

use crate::{FilesState, TransferSlot};

/// The contents of one file, wherever they are.
pub struct StoredFile {
    pub store: Arc<dyn BlobStore>,
    pub blob: BlobRef,
    pub size_bytes: Option<i64>,
    pub checksum: String,
}

impl StoredFile {
    /// Read all of it, or `None` if it is larger than `max_bytes`.
    pub async fn read_all(&self, max_bytes: u64) -> Result<Option<Vec<u8>>, AppError> {
        let size = self.size_bytes.and_then(|size| u64::try_from(size).ok());
        if size.is_some_and(|size| size > max_bytes) {
            return Ok(None);
        }
        let source = self
            .store
            .open_verified_full(&self.blob, size, Some(&self.checksum))
            .await?;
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
            return Err(AppError::Internal(anyhow::anyhow!("incomplete file")));
        }
        Ok(Some(bytes))
    }
}

/// Find the contents of a file that the caller can read. `None` means that the file is not
/// visible or only links to another system.
pub async fn find_contents(
    pools: &DbPools,
    blobs: &Arc<dyn BlobStore>,
    ctx: &TxContext,
    file_id: FileUuid,
) -> Result<Option<StoredFile>, AppError> {
    let found: Option<(String, Option<i64>, Option<String>)> = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_as(
                    "SELECT b.sha256, b.size_bytes, b.uri
                     FROM vault.files f JOIN vault.blobs b ON b.sha256 = f.blob_sha256
                     WHERE f.id = $1",
                )
                .bind(file_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)
            })
        })
        .await?;
    let Some((checksum, size_bytes, uri)) = found else {
        return Ok(None);
    };
    let (store, blob): (Arc<dyn BlobStore>, _) = match uri {
        Some(uri) => (
            Arc::clone(blobs),
            BlobRef::parse(&uri).ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!("invalid address of contents {checksum}"))
            })?,
        ),
        None => {
            let mut ctx = ctx.clone();
            ctx.statement_timeout = pools.file_statement_timeout();
            let sha256 = Sha256Hex::try_new(&checksum).map_err(|e| AppError::Internal(e.into()))?;
            (
                Arc::new(DatabaseContents {
                    pools: pools.clone(),
                    ctx,
                    file_id,
                }),
                BlobRef::LocalSha256(sha256),
            )
        }
    };
    Ok(Some(StoredFile {
        store,
        blob,
        size_bytes,
        checksum,
    }))
}

/// Older versions kept small files in the database. Read them like any other store, under the
/// access rules of the caller. `migrate-blobs --from database` moves them out.
struct DatabaseContents {
    pools: DbPools,
    ctx: TxContext,
    file_id: FileUuid,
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
            let (total, bytes): (i64, Vec<u8>) = self
                .pools
                .with_file_user_tx(&self.ctx, move |tx| {
                    Box::pin(async move {
                        sqlx::query_as(
                            "SELECT octet_length(b.data)::bigint, substring(b.data FROM $2 + 1 FOR $3)
                             FROM vault.files f JOIN vault.blobs b ON b.sha256 = f.blob_sha256
                             WHERE f.id = $1 AND b.data IS NOT NULL",
                        )
                        .bind(file_id.as_uuid())
                        .bind(first)
                        .bind(length)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)
                    })
                })
                .await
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

pub struct DownloadMetadata {
    pub filename: String,
    pub mime_type: String,
}

pub struct RedeemedFile {
    pub file_id: FileUuid,
    pub db_role: DbRole,
    pub filename: String,
    pub mime_type: String,
    pub data: Option<Vec<u8>>,
    pub uri: Option<String>,
    pub size_bytes: Option<i64>,
    pub checksum: String,
    pub slot: TransferSlot,
}

impl FilesState {
    pub async fn download_metadata(
        &self,
        tx_ctx: &TxContext,
        file_id: FileUuid,
    ) -> Result<Option<DownloadMetadata>, AppError> {
        self.pools
            .with_user_tx(tx_ctx, move |tx| {
                Box::pin(async move {
                    let row = sqlx::query(
                        "SELECT
                       filename,
                       mime_type
                     FROM vault.files
                     WHERE id = $1 AND archived_at IS NULL",
                    )
                    .bind(file_id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let Some(r) = row else {
                        return Ok(None);
                    };
                    Ok(Some(DownloadMetadata {
                        filename: r.try_get("filename")?,
                        mime_type: r.try_get("mime_type")?,
                    }))
                })
            })
            .await
    }

    pub async fn redeem_secret_download(&self, tok: &str) -> Result<RedeemedFile, AppError> {
        let unavailable = || AppError::NotFound("Secret file unavailable.".into());
        if !self.config.server.allow_secrets {
            return Err(unavailable());
        }
        let cap = self
            .links()
            .secret_download(tok)
            .await?
            .ok_or_else(unavailable)?;
        let approval = cap.approval.ok_or_else(unavailable)?;
        let digest = crate::hash_capability_token(tok);
        let slot = self.transfers.acquire().await?;
        let mut ctx = TxContext::read_write(
            cap.user_id,
            cap.scopes,
            cap.actor,
            Some("Approved file download".into()),
            self.pools.file_statement_timeout(),
        );
        ctx.secret_client = Some(approval.client);
        let file_id = cap.file_id;
        let row = self
            .pools
            .with_file_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    crate::capability::spend(tx, file_id.as_uuid(), None, Some(digest)).await?;
                    sqlx::query(
                        "SELECT filename, mime_type, data, uri, size_bytes, checksum
                         FROM vault.redeem_secret_file($1,$2)",
                    )
                    .bind(file_id.as_uuid())
                    .bind(approval.grant.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(unavailable)
                })
            })
            .await?;

        Ok(RedeemedFile {
            file_id,
            db_role: cap.db_role,
            filename: row.try_get("filename")?,
            mime_type: row.try_get("mime_type")?,
            data: row.try_get("data")?,
            uri: row.try_get("uri")?,
            size_bytes: row.try_get("size_bytes")?,
            checksum: row.try_get("checksum")?,
            slot,
        })
    }
}
