use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use bytes::Bytes;
use futures_util::StreamExt;
use myctx_blobs::BlobStore;
use myctx_blobs::registry::StoreRegistry;
use myctx_core::db::{TxContext, UploadBudget, UploadTarget};
use myctx_core::error::AppError;
use myctx_core::http_util::apply_json_security_headers;
use myctx_core::validated::MAX_SHORT_DESCRIPTION_CHARS;
use serde::Deserialize;
use tokio_util::io::StreamReader;

use super::download::{TRANSFER_SEMAPHORE_WAIT, acquire_transfer_permit};
use super::{
    FilesState, UploadLockGuard, apply_interstitial_headers, html_error_page, is_cap_user_active,
    upload_error_response,
};
use crate::security::{
    decode_header_filename, enforce_mime_extension, escape_html, extract_and_validate_filename,
    format_bytes, normalize_and_validate_mime_type, resolve_upload_mime, verify_same_origin,
};
use crate::upload::{
    CommitUploadParams, MAX_DESCRIPTION_BYTES, MAX_INLINE_BYTEA_BYTES, MultipartUploadOpts,
    ParsedMultipartUpload, ReplaceMissingBehavior, StagedUpload, UploadMimePolicy,
    commit_staged_upload, parse_and_stage_multipart_upload, verify_upload_preflight,
};

#[derive(Debug, Deserialize, Default)]
pub struct RawUploadQuery {
    #[serde(default)]
    filename: Option<String>,
}

pub async fn parse_and_stage_gateway_multipart(
    blobs: &Arc<dyn BlobStore>,
    registry: Option<&Arc<StoreRegistry>>,
    multipart: Multipart,
    budget: UploadBudget,
    max_bytes: u64,
    inline_threshold: u64,
) -> Result<ParsedMultipartUpload, AppError> {
    let opts = MultipartUploadOpts {
        blobs,
        registry,
        budget,
        max_bytes,
        inline_threshold: (inline_threshold > 0).then_some(inline_threshold),
        mime_policy: UploadMimePolicy::SniffedAllowlist,
        max_fields: None,
        reject_unnamed_fields: false,
        allow_reason: false,
        duplicate_file_message: "Only one file may be uploaded per link.",
        delete_staged_blob_on_error: false,
    };
    parse_and_stage_multipart_upload(opts, multipart).await
}

/// `POST /u/{tok}`: 2-phase locked streaming multipart upload (1 file max, O(1) RAM for `blob_dir`).
pub async fn post_upload_file(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
    headers: HeaderMap,
    multipart: Multipart,
) -> Response {
    if !verify_same_origin(&headers, state.config.server.public_base_url_trimmed()) {
        return html_error_page(
            StatusCode::FORBIDDEN,
            "Cross-origin upload blocked",
            "Uploads must be submitted directly from the upload page.",
        );
    }

    // Validate and atomically lock the upload token BEFORE acquiring `transfer_semaphore`
    // so unauthenticated bogus-token floods can never starve legitimate transfers.
    let cap = match state.caps.try_begin_upload(&tok) {
        Ok(c) => c,
        Err(AppError::NotFound(msg)) => {
            return html_error_page(StatusCode::NOT_FOUND, "Link expired", &msg);
        }
        Err(AppError::Conflict(msg)) => {
            return html_error_page(StatusCode::CONFLICT, "Upload unavailable", &msg);
        }
        Err(err) => return err.into_response(),
    };
    let guard = UploadLockGuard::new(state.caps.clone(), tok.clone());

    let _permit =
        match acquire_transfer_permit(&state.transfer_semaphore, TRANSFER_SEMAPHORE_WAIT).await {
            Ok(permit) => permit,
            Err(err) => {
                return html_error_page(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Server busy",
                    &err.to_string(),
                );
            }
        };

    if !is_cap_user_active(&state.pools, cap.user_id, cap.issued_at).await {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "Upload link expired",
            "This upload link is invalid or has expired. Ask your assistant for a new link.",
        );
    }

    // Pre-flight RLS, document write access (`my_document_access >= 2`), and vault privilege check
    // BEFORE reading multipart bytes or writing to BlobStore::put (prevents orphan blobs on demotion).
    let preflight_ctx = TxContext::read_only(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        state.pools.default_statement_timeout_ms(),
    );
    let document_id = cap.document_id;
    let replace_file_id = cap.target.replace_file_id();
    let preflight = state
        .pools
        .with_user_tx(&preflight_ctx, move |tx| {
            Box::pin(async move {
                let _ = verify_upload_preflight(
                    tx,
                    document_id,
                    replace_file_id,
                    ReplaceMissingBehavior::Conflict,
                )
                .await?;
                Ok(())
            })
        })
        .await;

    if let Err(err) = preflight {
        return upload_error_response(err);
    }

    // Parse multipart stream: strictly 1 file field + optional description field
    let maximum = state.config.files.max_blob_bytes;
    let budget = match state
        .pools
        .upload_budget(&preflight_ctx, UploadTarget::Attachment)
        .await
    {
        Ok(budget) => budget,
        Err(err) => return upload_error_response(err),
    };
    let inline_threshold = state
        .config
        .files
        .inline_threshold_bytes
        .min(MAX_INLINE_BYTEA_BYTES)
        .min(budget.file_limit(maximum));

    let ParsedMultipartUpload {
        filename,
        mime_type,
        allow_db_mime_autodetect,
        description: description_override,
        reason: _,
        staged,
        write_lock: _write_lock,
    } = match parse_and_stage_gateway_multipart(
        &state.blobs,
        state.registry.as_ref(),
        multipart,
        budget,
        maximum,
        inline_threshold,
    )
    .await
    {
        Ok(parsed) => parsed,
        Err(err) => return upload_error_response(err),
    };

    let final_description = description_override.unwrap_or_else(|| cap.description.clone());
    let reason = if cap.reason.trim().is_empty() {
        "Mobile file upload".to_string()
    } else {
        cap.reason.clone()
    };

    let write_ctx = TxContext::read_write(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        Some(reason),
        state.pools.file_statement_timeout_ms(),
    );

    let result = match commit_staged_upload(
        &state.pools,
        &write_ctx,
        CommitUploadParams {
            is_secret: false,
            destination: crate::upload::UploadDestination::Existing(document_id),
            filename: filename.clone(),
            description: final_description,
            mime_type,
            allow_db_mime_autodetect,
            replace_file_id,
        },
        staged,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return upload_error_response(err),
    };

    // PostgreSQL transaction committed -> permanently consume upload token
    guard.complete();

    tracing::info!(
        file_id = %result.file_id,
        document_id = %result.document_id,
        db_role = %cap.db_role,
        mime_type = %result.mime_type,
        size_bytes = result.size_bytes,
        storage = ?result.storage,
        "uploaded file"
    );

    let escaped_name = escape_html(&result.filename);
    let escaped_mime = escape_html(&result.mime_type);
    let attached_target_html = if cap.document_title.trim().is_empty() {
        format!("document <code>{}</code>", result.document_id)
    } else {
        format!("<strong>{}</strong>", escape_html(&cap.document_title))
    };
    let size_label = format_bytes(result.size_bytes);
    let short_sha: String = result.checksum.chars().take(12).collect();
    let file_id = result.file_id;

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>myctx - Upload Complete</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:480px;margin:40px auto;padding:0 18px;color:#111;background:#fafafa}}
.card{{background:#fff;border:1px solid #d1fae5;border-radius:14px;padding:24px;box-shadow:0 1px 3px rgba(0,0,0,.05)}}
h1{{font-size:1.25rem;margin:0 0 8px;color:#065f46}}
p{{color:#374151;font-size:.95rem;line-height:1.5;margin:0 0 12px}}
.details{{background:#f9fafb;border:1px solid #e5e7eb;border-radius:10px;padding:12px;font-size:.88rem;line-height:1.55}}
code{{font-family:ui-monospace,SFMono-Regular,monospace;font-size:.84rem}}
</style>
</head>
<body>
<div class="card">
<h1>Upload Complete</h1>
<p>Attached to {attached_target_html}. You can close this tab and return to Claude or Grok.</p>
<div class="details">
<div><strong>File:</strong> {escaped_name}</div>
<div><strong>Type:</strong> {escaped_mime} &middot; {size_label}</div>
<div><strong>SHA-256:</strong> <code>{short_sha}...</code></div>
<div><strong>ID:</strong> <code>{file_id}</code></div>
</div>
</div>
</body>
</html>"#
    );

    let mut resp = (StatusCode::OK, Html(html)).into_response();
    apply_interstitial_headers(
        resp.headers_mut(),
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
    );
    resp
}

/// `PUT /u/{tok}/raw`: Programmatic 2-phase locked streaming upload for CLI/agent callers
/// (e.g., `curl -X PUT --data-binary @scan.pdf -H "X-Filename: scan.pdf"`).
///
/// Rejects any request carrying a browser `Origin` header (`403`), streams bytes in O(1) RAM
/// into `BlobStore::put` (or inline `BYTEA` below `inline_threshold_bytes`), and returns
/// `201 Created` JSON metadata.
pub async fn put_upload_raw(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
    Query(query): Query<RawUploadQuery>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // CSRF protection: non-browser programmatic endpoint; reject any browser `Origin` header.
    if headers.contains_key(header::ORIGIN) {
        return AppError::Forbidden(
            "Cross-origin browser requests are not allowed on raw upload endpoints.".to_string(),
        )
        .into_response();
    }

    // Parse & validate filename from `X-Filename` header (URL-decoded or raw UTF-8) or `?filename=`
    let raw_filename = if let Some(hv) = headers.get("x-filename") {
        let Ok(raw_str) = std::str::from_utf8(hv.as_bytes()) else {
            return AppError::BadRequest("X-Filename header must be valid UTF-8.".to_string())
                .into_response();
        };
        decode_header_filename(raw_str)
    } else if let Some(q_name) = query.filename {
        q_name
    } else {
        return AppError::BadRequest(
            "Missing filename: provide X-Filename header or ?filename= query parameter."
                .to_string(),
        )
        .into_response();
    };
    let filename = match extract_and_validate_filename(&raw_filename) {
        Ok(name) => name,
        Err(err) => return err.into_response(),
    };

    // Parse optional `X-Description` header (bounded at 4 KiB bytes, trimmed & capped at 500 chars)
    let description_override = if let Some(hv) = headers.get("x-description") {
        if hv.as_bytes().len() > MAX_DESCRIPTION_BYTES {
            return AppError::PayloadTooLarge(format!(
                "X-Description header exceeds maximum allowed size of {MAX_DESCRIPTION_BYTES} bytes."
            ))
            .into_response();
        }
        let Ok(desc_str) = std::str::from_utf8(hv.as_bytes()) else {
            return AppError::BadRequest("X-Description header must be valid UTF-8.".to_string())
                .into_response();
        };
        let trimmed: String = desc_str
            .trim()
            .chars()
            .take(MAX_SHORT_DESCRIPTION_CHARS)
            .collect();
        Some(trimmed)
    } else {
        None
    };

    // Parse optional `Content-Type` header (validated against vault.files mime_type regex)
    let explicit_mime = if let Some(hv) = headers.get(header::CONTENT_TYPE) {
        let Ok(ct_str) = hv.to_str() else {
            return AppError::BadRequest("Content-Type header must be valid ASCII.".to_string())
                .into_response();
        };
        let trimmed = ct_str.trim();
        if trimmed.is_empty() {
            None
        } else {
            match normalize_and_validate_mime_type(trimmed) {
                Some(norm) => Some(norm),
                None => {
                    return AppError::BadRequest(
                        "Invalid Content-Type header (expected lowercase type/subtype such as application/pdf or text/plain)."
                            .to_string(),
                    )
                    .into_response();
                }
            }
        }
    } else {
        None
    };

    let Ok(_permit) = state.transfer_semaphore.clone().acquire_owned().await else {
        return AppError::ServiceUnavailable("Server shutting down.".to_string()).into_response();
    };

    // Atomic 2-phase transition: Idle -> InFlight (auto-reverted on drop unless completed)
    let cap = match state.caps.try_begin_upload(&tok) {
        Ok(c) => c,
        Err(err) => return err.into_response(),
    };
    let guard = UploadLockGuard::new(state.caps.clone(), tok.clone());

    if !is_cap_user_active(&state.pools, cap.user_id, cap.issued_at).await {
        return AppError::NotFound("Upload link is invalid or expired.".to_string())
            .into_response();
    }

    // Pre-flight RLS, document write access (`my_document_access >= 2`), vault privileges, and
    // optional `replace_file_id` check BEFORE reading request bytes or writing to BlobStore::put.
    let preflight_ctx = TxContext::read_only(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        state.pools.default_statement_timeout_ms(),
    );
    let document_id = cap.document_id;
    let replace_file_id = cap.target.replace_file_id();
    let preflight = state
        .pools
        .with_user_tx(&preflight_ctx, move |tx| {
            Box::pin(async move {
                let _ = verify_upload_preflight(
                    tx,
                    document_id,
                    replace_file_id,
                    ReplaceMissingBehavior::Conflict,
                )
                .await?;
                Ok(())
            })
        })
        .await;
    if let Err(err) = preflight {
        return err.into_response();
    }

    let maximum = state.config.files.max_blob_bytes;
    let budget = match state
        .pools
        .upload_budget(&preflight_ctx, UploadTarget::Attachment)
        .await
    {
        Ok(budget) => budget,
        Err(err) => return err.into_response(),
    };
    let inline_threshold = state
        .config
        .files
        .inline_threshold_bytes
        .min(MAX_INLINE_BYTEA_BYTES)
        .min(budget.file_limit(maximum));

    let _write_lock = match &state.registry {
        Some(reg) => match reg.acquire_default_write_lock().await {
            Ok(g) => g,
            Err(err) => return AppError::from(err).into_response(),
        },
        None => None,
    };

    let (resolved_mime, staged) = match stage_raw_body_stream(
        &state.blobs,
        body,
        explicit_mime.as_deref(),
        inline_threshold,
        budget.file_limit(maximum),
    )
    .await
    {
        Ok(v) => v,
        Err(err) => return budget.stream_error(maximum, err).into_response(),
    };

    let final_description = description_override.unwrap_or_else(|| {
        cap.description
            .trim()
            .chars()
            .take(MAX_SHORT_DESCRIPTION_CHARS)
            .collect()
    });
    let reason = if cap.reason.trim().is_empty() {
        "Programmatic file upload".to_string()
    } else {
        cap.reason.clone()
    };

    let write_ctx = TxContext::read_write(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        Some(reason),
        state.pools.file_statement_timeout_ms(),
    );
    let filename = enforce_mime_extension(&filename, &resolved_mime);
    let result = match commit_staged_upload(
        &state.pools,
        &write_ctx,
        CommitUploadParams {
            is_secret: false,
            destination: crate::upload::UploadDestination::Existing(document_id),
            filename,
            description: final_description,
            mime_type: resolved_mime,
            allow_db_mime_autodetect: false,
            replace_file_id,
        },
        staged,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => return err.into_response(),
    };

    // PostgreSQL transaction committed -> permanently consume upload token
    guard.complete();

    tracing::info!(
        file_id = %result.file_id,
        document_id = %result.document_id,
        db_role = %cap.db_role,
        mime_type = %result.mime_type,
        size_bytes = result.size_bytes,
        storage = ?result.storage,
        "uploaded file via raw put"
    );

    let mut resp = (StatusCode::CREATED, Json(result)).into_response();
    apply_json_security_headers(resp.headers_mut());
    resp
}

/// Classify an Axum body stream error, mapping `DefaultBodyLimit` / `LengthLimitError`
/// to `413 Payload Too Large` and other transport failures to `400 Bad Request`.
fn map_body_stream_error(err: axum::Error, max_bytes: u64) -> AppError {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&err);
    while let Some(e) = cur {
        let msg = e.to_string();
        if msg.to_ascii_lowercase().contains("length limit exceeded") {
            return AppError::PayloadTooLarge(format!(
                "File exceeds maximum allowed size of {}.",
                format_bytes(max_bytes)
            ));
        }
        cur = e.source();
    }
    AppError::BadRequest(format!("Upload stream interrupted: {err}"))
}

/// Stream a raw HTTP request `Body` (`PUT /u/{tok}/raw`) into `BlobStore::put` (O(1) RAM)
/// or an inline `Vec<u8>` buffer when `inline_threshold > 0` and size stays within threshold.
/// Rejects 0-byte bodies (`400`) and bodies exceeding `max_bytes` (`413`).
pub async fn stage_raw_body_stream(
    blobs: &Arc<dyn BlobStore>,
    body: Body,
    explicit_mime: Option<&str>,
    inline_threshold: u64,
    max_bytes: u64,
) -> Result<(String, StagedUpload), AppError> {
    let mut stream = body.into_data_stream();

    // Read >= 12 bytes first to reject 0-byte uploads and sniff magic bytes cleanly.
    let mut prefix = Vec::with_capacity(64);
    let mut hit_eof = false;
    while prefix.len() < 12 {
        match stream.next().await {
            Some(Ok(chunk)) => {
                if (prefix.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
                    return Err(AppError::PayloadTooLarge(format!(
                        "File exceeds maximum allowed size of {}.",
                        format_bytes(max_bytes)
                    )));
                }
                prefix.extend_from_slice(&chunk);
            }
            Some(Err(err)) => {
                return Err(map_body_stream_error(err, max_bytes));
            }
            None => {
                hit_eof = true;
                break;
            }
        }
    }

    if prefix.is_empty() {
        return Err(AppError::BadRequest("Uploaded file is empty.".to_string()));
    }

    let resolved_mime = resolve_upload_mime(explicit_mime, &prefix, false)?;

    // Fast inline path if enabled and prefix is still within inline_threshold
    if inline_threshold > 0 && (prefix.len() as u64) <= inline_threshold {
        if hit_eof {
            let size_bytes = prefix.len() as u64;
            return Ok((
                resolved_mime,
                StagedUpload::Inline {
                    bytes: prefix,
                    size_bytes,
                },
            ));
        }
        loop {
            match stream.next().await {
                Some(Ok(chunk)) => {
                    let next_len = (prefix.len() as u64)
                        .checked_add(chunk.len() as u64)
                        .ok_or_else(|| {
                            AppError::PayloadTooLarge("File exceeds maximum allowed size.".into())
                        })?;
                    if next_len > max_bytes {
                        return Err(AppError::PayloadTooLarge(format!(
                            "File exceeds maximum allowed size of {}.",
                            format_bytes(max_bytes)
                        )));
                    }
                    if next_len <= inline_threshold {
                        prefix.extend_from_slice(&chunk);
                    } else {
                        let staged = spill_raw_stream_to_blob_store(
                            blobs,
                            prefix,
                            Some(chunk),
                            stream,
                            max_bytes,
                        )
                        .await?;
                        return Ok((resolved_mime, staged));
                    }
                }
                Some(Err(err)) => {
                    return Err(map_body_stream_error(err, max_bytes));
                }
                None => {
                    let size_bytes = prefix.len() as u64;
                    return Ok((
                        resolved_mime,
                        StagedUpload::Inline {
                            bytes: prefix,
                            size_bytes,
                        },
                    ));
                }
            }
        }
    }

    if hit_eof {
        let put = blobs
            .put(Box::pin(std::io::Cursor::new(prefix)), max_bytes)
            .await?;
        return Ok((
            resolved_mime,
            StagedUpload::Blob {
                blob_ref: put.blob_ref,
                sha256_hex: put.sha256_hex,
                size_bytes: put.size_bytes,
            },
        ));
    }

    let staged = spill_raw_stream_to_blob_store(blobs, prefix, None, stream, max_bytes).await?;
    Ok((resolved_mime, staged))
}

async fn spill_raw_stream_to_blob_store(
    blobs: &Arc<dyn BlobStore>,
    prefix: Vec<u8>,
    extra_chunk: Option<Bytes>,
    stream: axum::body::BodyDataStream,
    max_bytes: u64,
) -> Result<StagedUpload, AppError> {
    // Stream directly via StreamReader so any mid-stream transport or LengthLimitError
    // propagates as an io::Error into `blobs.put` (aborting & unlinking the `.part` file
    // immediately instead of committing a partial orphan blob on EOF).
    let captured_err: Arc<std::sync::Mutex<Option<AppError>>> =
        Arc::new(std::sync::Mutex::new(None));
    let err_slot = captured_err.clone();

    let mut head_chunks: Vec<Result<Bytes, std::io::Error>> = vec![Ok(Bytes::from(prefix))];
    if let Some(chunk) = extra_chunk {
        head_chunks.push(Ok(chunk));
    }

    let tail = stream.map(move |chunk| {
        chunk.map_err(|axum_err| {
            let mapped = map_body_stream_error(axum_err, max_bytes);
            let kind = match &mapped {
                AppError::PayloadTooLarge(_) => std::io::ErrorKind::InvalidData,
                _ => std::io::ErrorKind::BrokenPipe,
            };
            let msg = mapped.to_string();
            if let Ok(mut guard) = err_slot.lock()
                && guard.is_none()
            {
                *guard = Some(mapped);
            }
            std::io::Error::new(kind, msg)
        })
    });

    let combined = futures_util::stream::iter(head_chunks).chain(tail);
    let reader = StreamReader::new(combined);

    match blobs.put(Box::pin(reader), max_bytes).await {
        Ok(put) => Ok(StagedUpload::Blob {
            blob_ref: put.blob_ref,
            sha256_hex: put.sha256_hex,
            size_bytes: put.size_bytes,
        }),
        Err(put_err) => {
            if let Ok(mut guard) = captured_err.lock()
                && let Some(stream_err) = guard.take()
            {
                return Err(stream_err);
            }
            Err(put_err.into())
        }
    }
}
