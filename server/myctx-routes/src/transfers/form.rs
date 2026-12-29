use axum::extract::Multipart;
use axum::extract::multipart::{Field, MultipartError, MultipartRejection};
use axum::http::StatusCode;
use bytes::Bytes;
use myctx_blobs::BlobStore;
use myctx_caller::ServiceError;
use myctx_console_api::transfers::NewFileDetails;
use myctx_records::files::place::UploadPlace;
use myctx_records::quotas::UploadBudget;
use myctx_transfers::security::{
    extract_and_validate_filename, format_bytes, resolve_and_enforce_upload_policy, sniff_mime,
};
use myctx_types::{AuditReason, BlobPutResult, BlobRef, DocumentBody, UploadFilename};
use tokio_util::io::StreamReader;

use super::upload::file_details;

/// Byte cap of each text field of an upload form and of the `X-Description` header.
pub const MAX_DESCRIPTION_BYTES: usize = 64 * 1024;

/// Map an Axum `MultipartRejection` into a bounded `ServiceError` (preserving `413 Payload Too Large`).
pub fn map_multipart_rejection(rej: MultipartRejection, max_bytes: u64) -> ServiceError {
    if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return ServiceError::PayloadTooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(max_bytes)
        ));
    }
    ServiceError::BadRequest(format!(
        "Invalid multipart upload request: {}",
        rej.body_text()
    ))
}

/// Map an Axum `MultipartError` into a bounded `ServiceError` (preserving `413 Payload Too Large`
/// including nested `http_body_util::LengthLimitError` causes).
pub fn map_multipart_error(err: MultipartError, max_bytes: u64) -> ServiceError {
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return ServiceError::PayloadTooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(max_bytes)
        ));
    }
    ServiceError::BadRequest(format!(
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
) -> Result<String, ServiceError> {
    if field.file_name().is_some() {
        return Err(ServiceError::BadRequest(format!(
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
            return Err(ServiceError::PayloadTooLarge(format!(
                "Field `{field_name}` exceeds maximum allowed size of {max_field_bytes} bytes."
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(buf).map_err(|_not_text| {
        ServiceError::BadRequest(format!("Field `{field_name}` must be valid UTF-8."))
    })?;
    if text.contains('\0') {
        return Err(ServiceError::BadRequest(format!(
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
) -> Result<(Vec<u8>, bool), ServiceError> {
    let mut prefix = Vec::with_capacity(min_prefix_bytes.max(64));
    let mut hit_eof = false;
    while prefix.len() < min_prefix_bytes {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                let next_len = (prefix.len() as u64).checked_add(chunk.len() as u64);
                if next_len.is_none_or(|n| n > max_bytes) {
                    return Err(ServiceError::PayloadTooLarge(format!(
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

/// Stream a file field into the store with bounded memory. Stops reading if the store fails.
async fn stage_multipart_file_field(
    blobs: &dyn BlobStore,
    prefix: Vec<u8>,
    hit_eof: bool,
    mut field: Field<'_>,
    max_bytes: u64,
) -> Result<BlobPutResult, ServiceError> {
    if hit_eof {
        return Ok(blobs
            .put(Box::pin(std::io::Cursor::new(prefix)), max_bytes)
            .await?);
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let reader = StreamReader::new(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)));
    let put_fut = blobs.put(Box::pin(reader), max_bytes);

    let pump_fut = async move {
        let mut streamed_bytes = prefix.len() as u64;
        if tx.send(Ok(Bytes::from(prefix))).await.is_err() {
            return Ok::<(), ServiceError>(());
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
                        let err = ServiceError::PayloadTooLarge(format!(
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
                        ServiceError::PayloadTooLarge(_) => std::io::ErrorKind::InvalidData,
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
    Ok(put_res?)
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
    pub budget: UploadBudget,
    pub max_bytes: u64,
    pub mime_policy: UploadMimePolicy,
    /// Maximum number of form parts accepted before rejecting the request.
    pub max_fields: Option<usize>,
    /// Reject parts without a field name as malformed instead of as unexpected fields.
    pub reject_unnamed_fields: bool,
    /// Accept an optional `reason` text field.
    pub allow_reason: bool,
    /// Accept an optional `details` field with JSON for a file that goes here.
    pub place: Option<&'a UploadPlace>,
    /// `400` body returned when a second `file` part arrives.
    pub duplicate_file_message: &'static str,
}

/// Parsed and staged upload, ready for [`commit_direct_upload`].
pub struct ParsedUpload {
    pub filename: String,
    pub mime_type: String,
    pub description: Option<String>,
    pub reason: Option<String>,
    /// Where the file goes, if the form had details for it.
    pub place: Option<UploadPlace>,
    pub staged: BlobPutResult,
}

fn parse_details(text: &str) -> Result<NewFileDetails, ServiceError> {
    serde_json::from_str(text)
        .map_err(|err| ServiceError::BadRequest(format!("Invalid `details` in upload: {err}")))
}

async fn read_unique_text_field<T>(
    slot: &mut Option<T>,
    field: Field<'_>,
    field_name: &str,
    normalize: impl FnOnce(&str) -> Result<T, ServiceError>,
    max_body_bytes: u64,
) -> Result<(), ServiceError> {
    if slot.is_some() {
        return Err(ServiceError::BadRequest(format!(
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
) -> Result<(String, String), ServiceError> {
    match policy {
        UploadMimePolicy::SniffedAllowlist => {
            let filename = if filename.is_empty() {
                "upload"
            } else {
                filename
            };
            let filename = extract_and_validate_filename(filename)?;
            let Some(sniffed) = sniff_mime(prefix) else {
                return Err(ServiceError::UnsupportedMediaType(
                    "Unsupported file type. Allowed formats: PDF, JPEG, PNG, GIF, WebP, HEIC."
                        .to_string(),
                ));
            };
            let filename =
                UploadFilename::try_with_mime(filename.as_str(), sniffed.mime)?.into_inner();
            Ok((filename, sniffed.mime.to_string()))
        }
        UploadMimePolicy::Declared { strict_allowlist } => {
            let (filename, mime_type) = resolve_and_enforce_upload_policy(
                filename,
                declared_mime,
                prefix,
                strict_allowlist,
            )?;
            Ok((filename.into_inner(), mime_type))
        }
    }
}

/// Parse a `multipart/form-data` upload with exactly 1 `file` part plus optional `description`
/// (and, when allowed, `reason`) text parts: sniff the file prefix, enforce the MIME policy,
/// acquire the shared store write lock, and stage the bytes without committing them.
pub async fn parse_and_stage_multipart_upload(
    opts: MultipartUploadOpts<'_>,
    mut multipart: Multipart,
) -> Result<ParsedUpload, ServiceError> {
    let max_bytes = opts.budget.file_limit(opts.max_bytes);
    let mut field_count: usize = 0;
    let mut description: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut place: Option<UploadPlace> = None;
    let mut file: Option<ParsedUpload> = None;

    let loop_res: Result<(), ServiceError> = async {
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
                return Err(ServiceError::BadRequest(format!(
                    "Too many multipart fields in upload (maximum {max_fields})."
                )));
            }

            let field_name = next_field.name().unwrap_or("").to_string();
            if field_name.is_empty() && opts.reject_unnamed_fields {
                return Err(ServiceError::BadRequest(
                    "Malformed multipart field: missing field name.".to_string(),
                ));
            }

            match field_name.as_str() {
                "description" => {
                    read_unique_text_field(
                        &mut description,
                        next_field,
                        "description",
                        |text| Ok(DocumentBody::try_new(text.trim())?.into_inner()),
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
                "details" if let Some(target) = opts.place => {
                    read_unique_text_field(
                        &mut place,
                        next_field,
                        "details",
                        |text| {
                            target
                                .clone()
                                .with_details(file_details(parse_details(text)?))
                        },
                        max_bytes,
                    )
                    .await?;
                }
                "file" => {
                    if file.is_some() {
                        return Err(ServiceError::BadRequest(
                            opts.duplicate_file_message.to_string(),
                        ));
                    }

                    let mut field = next_field;

                    // Accumulate >= 12 bytes across fragmented chunks to sniff magic bytes
                    // and enforce the exact `max_bytes` cap before staging.
                    let (prefix, hit_eof) =
                        read_multipart_file_prefix(&mut field, 12, max_bytes).await?;

                    if prefix.is_empty() {
                        return Err(ServiceError::BadRequest(
                            "Uploaded file is empty.".to_string(),
                        ));
                    }

                    let (filename, mime_type) = resolve_multipart_file_type(
                        opts.mime_policy,
                        field.file_name().unwrap_or_default(),
                        field.content_type(),
                        &prefix,
                    )?;

                    let staged =
                        stage_multipart_file_field(opts.blobs, prefix, hit_eof, field, max_bytes)
                            .await?;

                    file = Some(ParsedUpload {
                        filename,
                        mime_type,
                        description: None,
                        reason: None,
                        place: None,
                        staged,
                    });
                }
                _ => {
                    return Err(ServiceError::BadRequest(
                        "Unexpected form field in upload.".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = loop_res {
        // Nothing refers to the staged file yet. Other stores name it by its contents, so it can belong to another upload.
        if let Some(ParsedUpload {
            staged:
                BlobPutResult {
                    blob_ref: blob_ref @ BlobRef::StoreV1 { .. },
                    ..
                },
            ..
        }) = &file
            && let Err(err) = opts.blobs.delete(blob_ref).await
        {
            tracing::warn!(error = %err, "failed to delete staged blob");
        }
        return Err(crate::transfers::upload_stream_error(
            opts.budget,
            opts.max_bytes,
            err,
        ));
    }

    let Some(file) = file else {
        return Err(ServiceError::BadRequest(
            "No file was included in the upload.".to_string(),
        ));
    };

    Ok(ParsedUpload {
        description,
        reason,
        place,
        ..file
    })
}
