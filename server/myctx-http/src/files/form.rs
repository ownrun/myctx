use std::error::Error as StdError;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use axum::extract::Multipart;
use axum::extract::multipart::{Field, MultipartError, MultipartRejection};
use axum::http::StatusCode;
use bytes::Bytes;
use myctx_blobs::BlobStore;
use myctx_blobs::registry::StoreRegistry;
use myctx_blobs::safe_fs::StoreLockGuard;
use myctx_core::db::UploadBudget;
use myctx_core::error::AppError;
use myctx_core::types::BlobRef;
use myctx_core::validated::{AuditReason, ShortDescription, UploadFilename};
use myctx_files::security::{
    extract_and_validate_filename, format_bytes, resolve_and_enforce_upload_policy, sniff_mime,
};
use myctx_files::upload::StagedUpload;
use tokio::io::{AsyncRead, ReadBuf};

/// Hard byte cap when reading the `description` form field or `X-Description` header (`4 KiB`).
pub const MAX_DESCRIPTION_BYTES: usize = 4 * 1024;

fn is_length_limit_error(err: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        let msg = e.to_string();
        if msg.contains("length limit exceeded") || msg.contains("LengthLimitError") {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Map an Axum `MultipartRejection` into a bounded `AppError` (preserving `413 Payload Too Large`).
pub fn map_multipart_rejection(rej: MultipartRejection, max_bytes: u64) -> AppError {
    if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return AppError::PayloadTooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(max_bytes)
        ));
    }
    AppError::BadRequest(format!(
        "Invalid multipart upload request: {}",
        rej.body_text()
    ))
}

/// Map an Axum `MultipartError` into a bounded `AppError` (preserving `413 Payload Too Large`
/// including nested `http_body_util::LengthLimitError` causes).
pub fn map_multipart_error(err: MultipartError, max_bytes: u64) -> AppError {
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE || is_length_limit_error(&err) {
        return AppError::PayloadTooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(max_bytes)
        ));
    }
    AppError::BadRequest(format!(
        "Invalid multipart upload stream: {}",
        err.body_text()
    ))
}

/// Read a small multipart text field chunk-by-chunk with a hard byte cap, rejecting file parts,
/// invalid UTF-8, NUL bytes, and oversized payloads (mapping framing length-limit errors to `413`).
pub async fn read_bounded_multipart_text_field(
    mut field: Field<'_>,
    field_name: &str,
    max_field_bytes: usize,
    max_body_bytes: u64,
) -> Result<String, AppError> {
    if field.file_name().is_some() {
        return Err(AppError::BadRequest(format!(
            "Field `{field_name}` must be a text field, not a file."
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|err| map_multipart_error(err, max_body_bytes))?
    {
        if buf.len().saturating_add(chunk.len()) > max_field_bytes {
            return Err(AppError::PayloadTooLarge(format!(
                "Field `{field_name}` exceeds maximum allowed size of {max_field_bytes} bytes."
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(buf)
        .map_err(|_| AppError::BadRequest(format!("Field `{field_name}` must be valid UTF-8.")))?;
    if text.contains('\0') {
        return Err(AppError::BadRequest(format!(
            "Field `{field_name}` contains invalid NUL characters."
        )));
    }
    Ok(text)
}

/// Accumulate at least `min_prefix_bytes` across fragmented multipart chunks (or until EOF) to
/// sniff magic bytes while enforcing the exact `max_bytes` cap.
async fn read_multipart_file_prefix(
    field: &mut Field<'_>,
    min_prefix_bytes: usize,
    max_bytes: u64,
) -> Result<(Vec<u8>, bool), AppError> {
    let mut prefix = Vec::with_capacity(min_prefix_bytes.max(64));
    let mut hit_eof = false;
    while prefix.len() < min_prefix_bytes {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                let next_len = (prefix.len() as u64).checked_add(chunk.len() as u64);
                if next_len.is_none_or(|n| n > max_bytes) {
                    return Err(AppError::PayloadTooLarge(format!(
                        "File exceeds maximum allowed size of {}.",
                        format_bytes(max_bytes)
                    )));
                }
                prefix.extend_from_slice(&chunk);
            }
            Ok(None) => {
                hit_eof = true;
                break;
            }
            Err(err) => return Err(map_multipart_error(err, max_bytes)),
        }
    }
    Ok((prefix, hit_eof))
}

struct ChannelReader {
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
    current: Bytes,
}

impl AsyncRead for ChannelReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.current.is_empty() {
                let to_copy = buf.remaining().min(self.current.len());
                let chunk = self.current.split_to(to_copy);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                Poll::Ready(Some(Ok(bytes))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    self.current = bytes;
                }
            }
        }
    }
}

/// Stream a multipart file field into either `BlobStore::put` (O(1) RAM via a bounded channel
/// with stalled-pump abort on consumer close) or an inline `Vec<u8>` buffer when
/// `inline_threshold` is `Some(t)` (`t > 0`) and the total size stays within `t`.
///
/// Pass `inline_threshold = None` to always stream straight to `BlobStore::put` (e.g. encrypted
/// stores or Console single-shot uploads that must bypass `inline_threshold_bytes`).
async fn stage_multipart_file_field(
    blobs: &dyn BlobStore,
    mut prefix: Vec<u8>,
    hit_eof: bool,
    mut field: Field<'_>,
    inline_threshold: Option<u64>,
    max_bytes: u64,
) -> Result<StagedUpload, AppError> {
    if let Some(threshold) = inline_threshold
        && threshold > 0
        && (prefix.len() as u64) <= threshold
    {
        if hit_eof {
            let size_bytes = prefix.len() as u64;
            return Ok(StagedUpload::Inline {
                bytes: prefix,
                size_bytes,
            });
        }
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    let next_len = (prefix.len() as u64).checked_add(chunk.len() as u64);
                    let Some(next_len) = next_len.filter(|&n| n <= max_bytes) else {
                        return Err(AppError::PayloadTooLarge(format!(
                            "File exceeds maximum allowed size of {}.",
                            format_bytes(max_bytes)
                        )));
                    };
                    if next_len <= threshold {
                        prefix.extend_from_slice(&chunk);
                    } else {
                        return spill_multipart_file_to_blob_store(
                            blobs,
                            prefix,
                            Some(chunk),
                            field,
                            max_bytes,
                        )
                        .await;
                    }
                }
                Ok(None) => {
                    let size_bytes = prefix.len() as u64;
                    return Ok(StagedUpload::Inline {
                        bytes: prefix,
                        size_bytes,
                    });
                }
                Err(err) => return Err(map_multipart_error(err, max_bytes)),
            }
        }
    }

    if hit_eof {
        let put = blobs
            .put(Box::pin(std::io::Cursor::new(prefix)), max_bytes)
            .await?;
        return Ok(StagedUpload::Blob {
            blob_ref: put.blob_ref,
            sha256_hex: put.sha256_hex,
            size_bytes: put.size_bytes,
        });
    }

    spill_multipart_file_to_blob_store(blobs, prefix, None, field, max_bytes).await
}

async fn spill_multipart_file_to_blob_store(
    blobs: &dyn BlobStore,
    prefix: Vec<u8>,
    extra_chunk: Option<Bytes>,
    mut field: Field<'_>,
    max_bytes: u64,
) -> Result<StagedUpload, AppError> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let reader = ChannelReader {
        rx,
        current: Bytes::new(),
    };
    let put_fut = blobs.put(Box::pin(reader), max_bytes);

    let pump_fut = async move {
        let mut streamed_bytes = prefix.len() as u64;
        if tx.send(Ok(Bytes::from(prefix))).await.is_err() {
            return Ok::<(), AppError>(());
        }
        if let Some(chunk) = extra_chunk {
            streamed_bytes = streamed_bytes.saturating_add(chunk.len() as u64);
            if tx.send(Ok(chunk)).await.is_err() {
                return Ok(());
            }
        }
        loop {
            let next_chunk = tokio::select! {
                biased;
                () = tx.closed() => break,
                chunk = field.chunk() => chunk,
            };
            match next_chunk {
                Ok(Some(chunk)) => {
                    if chunk.is_empty() {
                        if tx.is_closed() {
                            break;
                        }
                        continue;
                    }
                    let next_len = streamed_bytes.checked_add(chunk.len() as u64);
                    let Some(total) = next_len.filter(|&n| n <= max_bytes) else {
                        let err = AppError::PayloadTooLarge(format!(
                            "File exceeds maximum allowed size of {}.",
                            format_bytes(max_bytes)
                        ));
                        if tx
                            .send(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                err.to_string(),
                            )))
                            .await
                            .is_err()
                        {
                            tracing::debug!("stream receiver closed before error delivery");
                        }
                        return Err(err);
                    };
                    streamed_bytes = total;
                    if tx.send(Ok(chunk)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(mp_err) => {
                    let err = map_multipart_error(mp_err, max_bytes);
                    let kind = match &err {
                        AppError::PayloadTooLarge(_) => std::io::ErrorKind::InvalidData,
                        _ => std::io::ErrorKind::BrokenPipe,
                    };
                    if tx
                        .send(Err(std::io::Error::new(kind, err.to_string())))
                        .await
                        .is_err()
                    {
                        tracing::debug!("stream receiver closed before error delivery");
                    }
                    return Err(err);
                }
            }
        }
        drop(tx);
        Ok(())
    };

    let (pump_res, put_res) = tokio::join!(pump_fut, put_fut);
    pump_res?;
    let put = put_res?;
    Ok(StagedUpload::Blob {
        blob_ref: put.blob_ref,
        sha256_hex: put.sha256_hex,
        size_bytes: put.size_bytes,
    })
}

/// Filename and MIME resolution policy applied to the multipart `file` field.
#[derive(Debug, Clone, Copy)]
pub enum UploadMimePolicy {
    /// Share links require an allowed file signature. Use "upload" for an omitted or
    /// empty name and validate the final filename with the detected extension.
    SniffedAllowlist,
    /// Require a valid client filename, then resolve the MIME type from the declared part
    /// `Content-Type`, extension, and magic bytes via [`resolve_and_enforce_upload_policy`].
    Declared { strict_allowlist: bool },
}

/// Caller policy for [`parse_and_stage_multipart_upload`].
pub struct MultipartUploadOpts<'a> {
    pub blobs: &'a dyn BlobStore,
    pub registry: Option<&'a StoreRegistry>,
    pub budget: UploadBudget,
    pub max_bytes: u64,
    /// `Some(t)` stages files of at most `t` bytes inline (see [`stage_multipart_file_field`]).
    pub inline_threshold: Option<u64>,
    pub mime_policy: UploadMimePolicy,
    /// Maximum number of form parts accepted before rejecting the request.
    pub max_fields: Option<usize>,
    /// Reject parts without a field name as malformed instead of as unexpected fields.
    pub reject_unnamed_fields: bool,
    /// Accept an optional `reason` text field.
    pub allow_reason: bool,
    /// `400` body returned when a second `file` part arrives.
    pub duplicate_file_message: &'static str,
    /// Delete an already staged `StoreV1` blob when a later part fails before any commit.
    pub delete_staged_blob_on_error: bool,
}

/// Parsed and staged upload, ready for [`commit_staged_upload`].
pub struct ParsedUpload {
    pub filename: String,
    pub mime_type: String,
    pub allow_db_mime_autodetect: bool,
    pub description: Option<String>,
    pub reason: Option<String>,
    pub staged: StagedUpload,
    /// Shared store write lock that must stay held until the staged upload is committed.
    pub write_lock: Option<StoreLockGuard>,
}

async fn read_unique_text_field(
    slot: &mut Option<String>,
    field: Field<'_>,
    field_name: &str,
    normalize: fn(&str) -> Result<String, AppError>,
    max_body_bytes: u64,
) -> Result<(), AppError> {
    if slot.is_some() {
        return Err(AppError::BadRequest(format!(
            "Duplicate {field_name} field in upload."
        )));
    }
    let text =
        read_bounded_multipart_text_field(field, field_name, MAX_DESCRIPTION_BYTES, max_body_bytes)
            .await?;
    *slot = Some(normalize(&text)?);
    Ok(())
}

fn resolve_multipart_file_type(
    policy: UploadMimePolicy,
    filename: &str,
    declared_mime: Option<&str>,
    prefix: &[u8],
) -> Result<(String, String, bool), AppError> {
    match policy {
        UploadMimePolicy::SniffedAllowlist => {
            let filename = if filename.is_empty() {
                "upload"
            } else {
                filename
            };
            let filename = extract_and_validate_filename(filename)?;
            let Some(sniffed) = sniff_mime(prefix) else {
                return Err(AppError::UnsupportedMediaType(
                    "Unsupported file type. Allowed formats: PDF, JPEG, PNG, GIF, WebP, HEIC."
                        .to_string(),
                ));
            };
            let filename = UploadFilename::try_with_mime(&filename, sniffed.mime)?.into_inner();
            Ok((
                filename,
                sniffed.mime.to_string(),
                sniffed.db_auto_detectable,
            ))
        }
        UploadMimePolicy::Declared { strict_allowlist } => {
            let (filename, mime_type) = resolve_and_enforce_upload_policy(
                filename,
                declared_mime,
                prefix,
                strict_allowlist,
            )?;
            Ok((filename, mime_type, false))
        }
    }
}

/// Parse a `multipart/form-data` upload with exactly 1 `file` part plus optional `description`
/// (and, when allowed, `reason`) text parts: sniff the file prefix, enforce the MIME policy,
/// acquire the shared store write lock, and stage the bytes without committing them.
pub async fn parse_and_stage_multipart_upload(
    opts: MultipartUploadOpts<'_>,
    mut multipart: Multipart,
) -> Result<ParsedUpload, AppError> {
    let max_bytes = opts.budget.file_limit(opts.max_bytes);
    let mut field_count: usize = 0;
    let mut description: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut file: Option<ParsedUpload> = None;

    let loop_res: Result<(), AppError> = async {
        loop {
            let next_field = match multipart.next_field().await {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(err) => return Err(map_multipart_error(err, max_bytes)),
            };

            field_count += 1;
            if let Some(max_fields) = opts.max_fields
                && field_count > max_fields
            {
                return Err(AppError::BadRequest(format!(
                    "Too many multipart fields in upload (maximum {max_fields})."
                )));
            }

            let field_name = next_field.name().unwrap_or("").to_string();
            if field_name.is_empty() && opts.reject_unnamed_fields {
                return Err(AppError::BadRequest(
                    "Malformed multipart field: missing field name.".to_string(),
                ));
            }

            match field_name.as_str() {
                "description" => {
                    read_unique_text_field(
                        &mut description,
                        next_field,
                        "description",
                        |text| Ok(ShortDescription::try_truncated(text)?.into_inner()),
                        max_bytes,
                    )
                    .await?;
                }
                "reason" if opts.allow_reason => {
                    read_unique_text_field(
                        &mut reason,
                        next_field,
                        "reason",
                        |text| {
                            Ok(AuditReason::try_optional(Some(text))?
                                .map(AuditReason::into_inner)
                                .unwrap_or_default())
                        },
                        max_bytes,
                    )
                    .await?;
                }
                "file" => {
                    if file.is_some() {
                        return Err(AppError::BadRequest(
                            opts.duplicate_file_message.to_string(),
                        ));
                    }

                    let mut field = next_field;

                    // Accumulate >= 12 bytes across fragmented chunks to sniff magic bytes
                    // and enforce the exact `max_bytes` cap before staging.
                    let (prefix, hit_eof) =
                        read_multipart_file_prefix(&mut field, 12, max_bytes).await?;

                    if prefix.is_empty() {
                        return Err(AppError::BadRequest("Uploaded file is empty.".to_string()));
                    }

                    let (filename, mime_type, allow_db_mime_autodetect) =
                        resolve_multipart_file_type(
                            opts.mime_policy,
                            field.file_name().unwrap_or_default(),
                            field.content_type(),
                            &prefix,
                        )?;

                    opts.budget.check_content(&filename, "")?;
                    let write_lock = match opts.registry {
                        Some(reg) => reg.acquire_default_write_lock().await?,
                        None => None,
                    };

                    let staged = stage_multipart_file_field(
                        opts.blobs,
                        prefix,
                        hit_eof,
                        field,
                        opts.inline_threshold,
                        max_bytes,
                    )
                    .await?;

                    file = Some(ParsedUpload {
                        filename,
                        mime_type,
                        allow_db_mime_autodetect,
                        description: None,
                        reason: None,
                        staged,
                        write_lock,
                    });
                }
                _ => {
                    return Err(AppError::BadRequest(
                        "Unexpected form field in upload.".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = loop_res {
        if opts.delete_staged_blob_on_error
            && let Some(ParsedUpload {
                staged:
                    StagedUpload::Blob {
                        blob_ref: blob_ref @ BlobRef::StoreV1 { .. },
                        ..
                    },
                ..
            }) = &file
            && let Err(err) = opts.blobs.delete(blob_ref).await
        {
            tracing::warn!(error = %err, "failed to delete staged blob");
        }
        return Err(opts.budget.stream_error(opts.max_bytes, err));
    }

    let Some(file) = file else {
        return Err(AppError::BadRequest(
            "No file was included in the upload.".to_string(),
        ));
    };

    Ok(ParsedUpload {
        description,
        reason,
        ..file
    })
}
