use std::io::Cursor;
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::StreamExt as _;
use myctx_blobs::BlobStore;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::types::BlobRef;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::io::ReaderStream;
use tracing::Instrument as _;
use uuid::Uuid;

use crate::security::{ParsedRange, parse_byte_range};
use crate::{FileTransfers, TransferSlot};

const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;
const DOWNLOAD_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const SNIFF_BYTES: usize = 16;

/// Authorized blob metadata. Legacy rows can lack a size or checksum.
pub struct ManagedBlob<'a> {
    store: &'a dyn BlobStore,
    blob: &'a BlobRef,
    size: Option<u64>,
    checksum: Option<&'a str>,
}

/// A request prepared against the shared transfer budget.
pub struct Download<'a>(DownloadKind<'a>);

enum DownloadKind<'a> {
    Head {
        _slot: Option<TransferSlot>,
    },
    Get {
        headers: &'a HeaderMap,
        slot: TransferSlot,
        sniff: bool,
    },
}

impl<'a> Download<'a> {
    /// Reserve a stream before redeeming a single-use download.
    pub async fn get(
        transfers: &FileTransfers,
        headers: &'a HeaderMap,
        sniff: bool,
    ) -> Result<Self, AppError> {
        Ok(Self(DownloadKind::Get {
            headers,
            slot: transfers.acquire().await?,
            sniff,
        }))
    }
}

impl<'a> ManagedBlob<'a> {
    pub fn new(
        store: &'a dyn BlobStore,
        blob: &'a BlobRef,
        size: Option<i64>,
        checksum: &'a str,
    ) -> Self {
        Self {
            store,
            blob,
            size: size.and_then(|n| n.try_into().ok()),
            checksum: (!checksum.trim().is_empty()).then_some(checksum),
        }
    }

    /// A HEAD request needs a slot only for a legacy metadata lookup.
    pub async fn request<'h>(
        &self,
        transfers: &FileTransfers,
        headers: &'h HeaderMap,
        is_head: bool,
        sniff: bool,
    ) -> Result<Download<'h>, AppError> {
        if is_head {
            let permit = if self.size.is_none() {
                Some(transfers.acquire().await?)
            } else {
                None
            };
            Ok(Download(DownloadKind::Head { _slot: permit }))
        } else {
            Download::get(transfers, headers, sniff).await
        }
    }

    async fn total_size(&self) -> Result<Option<u64>, AppError> {
        match self.size {
            Some(size) => Ok(Some(size)),
            None => Ok(self.store.stat(self.blob).await?.map(|m| m.size_bytes)),
        }
    }

    /// Read at most the requested prefix for a text preview, with the full length for truncation.
    pub async fn preview(&self, limit: usize) -> Result<Option<(Vec<u8>, u64)>, AppError> {
        let Some(total) = self.total_size().await? else {
            return Ok(None);
        };
        Ok(Some((self.prefix(total, limit).await?, total)))
    }

    async fn prefix(&self, total: u64, limit: usize) -> Result<Vec<u8>, AppError> {
        let len = total.min(limit as u64);
        if len == 0 {
            return Ok(Vec::new());
        }
        let stream = self
            .store
            .open_range(self.blob, 0, Some(len - 1), self.size, self.checksum)
            .await?;
        let mut bytes = Vec::with_capacity(len as usize);
        stream.reader.take(len).read_to_end(&mut bytes).await?;
        Ok(bytes)
    }

    /// HEAD and unsatisfiable ranges never open the payload. The caller supplies
    /// browser policy for successful responses and can inspect the optional MIME prefix.
    pub async fn serve(
        &self,
        request: Download<'_>,
        apply: impl FnOnce(&mut HeaderMap, u64, Option<&[u8]>),
    ) -> Result<Option<Response>, AppError> {
        let Some(total) = self.total_size().await? else {
            return Ok(None);
        };
        let DownloadKind::Get {
            headers,
            slot,
            sniff,
        } = request.0
        else {
            let mut resp = StatusCode::OK.into_response();
            apply(resp.headers_mut(), total, None);
            return Ok(Some(resp));
        };
        let range = match parse_byte_range(headers, total) {
            ParsedRange::Unsatisfiable => {
                return Ok(Some(build_range_not_satisfiable_response(total)));
            }
            ParsedRange::Satisfiable {
                start,
                end_inclusive,
            } => Some((start, end_inclusive, total)),
            ParsedRange::None => None,
        };
        let len = range.map_or(total, |(start, end, _)| end - start + 1);
        // Only fetch a separate prefix when the requested range cannot supply
        // it. Finish that read before opening the payload stream.
        let separate = sniff
            && range.is_some_and(|(start, _, _)| start != 0 || len < total.min(SNIFF_BYTES as u64));
        let mut prefix = if separate {
            Some(self.prefix(total, SNIFF_BYTES).await?)
        } else {
            None
        };
        let mut stream = match range {
            Some((start, end, _)) => {
                self.store
                    .open_range(self.blob, start, Some(end), self.size, self.checksum)
                    .await?
            }
            None => {
                self.store
                    .open_verified_full(self.blob, self.size, self.checksum)
                    .await?
            }
        };
        if sniff && !separate {
            prefix = Some(read_sniff_prefix(&mut stream.reader).await?);
        }
        let mut response_headers = HeaderMap::new();
        apply(&mut response_headers, len, prefix.as_deref());
        let replay = if separate {
            Vec::new()
        } else {
            prefix.unwrap_or_default()
        };
        let status = if range.is_some() {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        };
        let mut resp = streaming_blob_response(
            status,
            Cursor::new(replay).chain(stream.reader),
            slot.0,
            range,
        );
        resp.headers_mut().extend(response_headers);
        Ok(Some(resp))
    }
}

async fn read_sniff_prefix(reader: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(SNIFF_BYTES);
    reader
        .take(SNIFF_BYTES as u64)
        .read_to_end(&mut buf)
        .await?;
    Ok(buf)
}

/// Read legacy inline `vault.files.data` bytes via the dedicated `file` pool under RLS.
pub async fn load_legacy_inline_file_bytes(
    pools: &DbPools,
    tx_ctx: &TxContext,
    file_id: Uuid,
) -> Result<Option<Vec<u8>>, AppError> {
    pools
        .with_file_user_tx(tx_ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar::<_, Vec<u8>>(
                    "SELECT data FROM vault.files WHERE id = $1 AND archived_at IS NULL AND data IS NOT NULL",
                )
                .bind(file_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)
            })
        })
        .await
}

/// Build a base `416 Range Not Satisfiable` response with `Content-Range`, `Accept-Ranges`,
/// and `Cache-Control: private, no-store`.
fn build_range_not_satisfiable_response(total_size: u64) -> Response {
    let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
    if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{total_size}")) {
        resp.headers_mut().insert(header::CONTENT_RANGE, cr);
    }
    resp.headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp
}

/// Wrap an async reader and transfer permit into an HTTP streaming response, attaching
/// `Content-Range` when serving a partial `206` byte range. The reader and permit are released
/// when the body ends, the client disconnects, or the client accepts no chunk for
/// `DOWNLOAD_IDLE_TIMEOUT`.
fn streaming_blob_response<R>(
    status: StatusCode,
    reader: R,
    permit: OwnedSemaphorePermit,
    content_range: Option<(u64, u64, u64)>,
) -> Response
where
    R: AsyncRead + Send + Unpin + 'static,
{
    // hyper stops polling a body whose client stopped reading, so a timer inside the body never
    // fires. The reader and permit live in this task instead; the body only drains the channel.
    // shortcut: the stalled socket itself stays open, closing it needs a listener write timeout.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(1);
    tokio::spawn(
        async move {
            let mut chunks = ReaderStream::with_capacity(reader, DOWNLOAD_CHUNK_BYTES);
            let stalled = loop {
                let next = tokio::select! {
                    biased;
                    () = tx.closed() => break false,
                    next = chunks.next() => next,
                };
                let Some(chunk) = next else { break false };
                match tokio::time::timeout(DOWNLOAD_IDLE_TIMEOUT, tx.send(chunk)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => break false,
                    Err(_) => break true,
                }
            };
            drop(chunks);
            drop(permit);
            if stalled {
                tracing::warn!("download stalled; blob reader and transfer permit released");
                // Ends the body with an error if the client reads again, so a cut download is
                // never taken for a complete file.
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "download stalled",
                    )))
                    .await;
            }
        }
        .in_current_span(),
    );
    let body_stream = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx));
    let mut resp = (status, Body::from_stream(body_stream)).into_response();
    if let Some((start, end_inclusive, total_size)) = content_range
        && let Ok(cr) =
            HeaderValue::from_str(&format!("bytes {start}-{end_inclusive}/{total_size}"))
    {
        resp.headers_mut().insert(header::CONTENT_RANGE, cr);
    }
    resp
}

#[cfg(test)]
mod tests;
