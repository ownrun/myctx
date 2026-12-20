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
use myctx_core::types::UploadCap;
use myctx_core::validated::{ShortDescription, UploadFilename};
use myctx_files::UploadLockGuard;
use myctx_files::upload::{
    CommitUploadParams, MAX_INLINE_BYTEA_BYTES, StagedUpload, UploadDestination,
    UploadedFileResult, commit_staged_upload,
};
use myctx_files::{
    extract_and_validate_filename, format_bytes, normalize_and_validate_mime_type,
    resolve_upload_mime,
};
use serde::Deserialize;
use tokio_util::io::StreamReader;

use super::{FilesState, apply_interstitial_headers, html_error_page, upload_error_response};
use crate::error::HttpError;
use crate::files::form::{
    MAX_DESCRIPTION_BYTES, MultipartUploadOpts, ParsedUpload, UploadMimePolicy,
    parse_and_stage_multipart_upload,
};
use crate::files::headers::decode_header_filename;
use crate::files::headers::verify_same_origin;
use crate::http_util::apply_json_security_headers;
use crate::http_util::escape_html;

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
) -> Result<ParsedUpload, AppError> {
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
    let (cap, guard) = match UploadLockGuard::begin(&state, &tok) {
        Ok(c) => c,
        Err(AppError::NotFound(msg)) => {
            return html_error_page(StatusCode::NOT_FOUND, "Link expired", &msg);
        }
        Err(AppError::Conflict(msg)) => {
            return html_error_page(StatusCode::CONFLICT, "Upload unavailable", &msg);
        }
        Err(err) => return err.into_response(),
    };

    let _permit = match state.transfers.acquire().await {
        Ok(permit) => permit,
        Err(err) => {
            return html_error_page(
                StatusCode::SERVICE_UNAVAILABLE,
                "Server busy",
                &err.to_string(),
            );
        }
    };

    if !state.is_cap_user_active(cap.user_id, cap.issued_at).await {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "Upload link expired",
            "This upload link is invalid or has expired. Ask your assistant for a new link.",
        );
    }

    let result = match upload_from_link(&state, &cap, guard, LinkBody::Form(multipart)).await {
        Ok(result) => result,
        Err(err) => return upload_error_response(err),
    };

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
    raw_upload(&state, &tok, query, headers, body)
        .await
        .unwrap_or_else(HttpError::into_response)
}

async fn raw_upload(
    state: &FilesState,
    tok: &str,
    query: RawUploadQuery,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, AppError> {
    if headers.contains_key(header::ORIGIN) {
        return Err(AppError::Forbidden(
            "Cross-origin browser requests are not allowed on raw upload endpoints.".to_string(),
        ));
    }

    let input = LinkBody::raw(&headers, query, body)?;
    let _permit = state.transfers.acquire().await?;
    let (cap, guard) = UploadLockGuard::begin(state, tok)?;
    if !state.is_cap_user_active(cap.user_id, cap.issued_at).await {
        return Err(AppError::NotFound(
            "Upload link is invalid or expired.".to_string(),
        ));
    }

    let result = upload_from_link(state, &cap, guard, input).await?;
    let mut resp = (StatusCode::CREATED, Json(result)).into_response();
    apply_json_security_headers(resp.headers_mut());
    Ok(resp)
}

enum LinkBody {
    Form(Multipart),
    Raw {
        body: Body,
        filename: String,
        mime_type: Option<String>,
        description: Option<ShortDescription>,
    },
}

impl LinkBody {
    fn raw(headers: &HeaderMap, query: RawUploadQuery, body: Body) -> Result<Self, AppError> {
        let name = match headers.get("x-filename") {
            Some(value) => {
                decode_header_filename(std::str::from_utf8(value.as_bytes()).map_err(|_| {
                    AppError::BadRequest("X-Filename header must be valid UTF-8.".into())
                })?)
            }
            None => query.filename.ok_or_else(|| {
                AppError::BadRequest(
                    "Missing filename: provide X-Filename header or ?filename= query parameter."
                        .into(),
                )
            })?,
        };
        let filename = extract_and_validate_filename(&name)?;
        let description = if let Some(value) = headers.get("x-description") {
            if value.as_bytes().len() > MAX_DESCRIPTION_BYTES {
                return Err(AppError::PayloadTooLarge(format!(
                    "X-Description header exceeds maximum allowed size of {MAX_DESCRIPTION_BYTES} bytes."
                )));
            }
            let text = std::str::from_utf8(value.as_bytes()).map_err(|_| {
                AppError::BadRequest("X-Description header must be valid UTF-8.".into())
            })?;
            Some(ShortDescription::try_truncated(text)?)
        } else {
            None
        };
        let mime_type = match headers.get(header::CONTENT_TYPE) {
            Some(value) => {
                let text = value
                    .to_str()
                    .map_err(|_| {
                        AppError::BadRequest("Content-Type header must be valid ASCII.".into())
                    })?
                    .trim();
                if text.is_empty() {
                    None
                } else {
                    Some(normalize_and_validate_mime_type(text).ok_or_else(|| {
                        AppError::BadRequest(
                            "Invalid Content-Type header (expected lowercase type/subtype such as application/pdf or text/plain).".into(),
                        )
                    })?)
                }
            }
            None => None,
        };
        Ok(Self::Raw {
            body,
            filename,
            mime_type,
            description,
        })
    }
}

/// Both single-use link formats authorize before reading bytes and keep the
/// storage lock through publication. Only a committed upload consumes the link.
async fn upload_from_link(
    state: &FilesState,
    cap: &UploadCap,
    guard: UploadLockGuard<'_>,
    input: LinkBody,
) -> Result<UploadedFileResult, AppError> {
    let ctx = state.preflight_upload_link(cap).await?;
    let budget = state
        .pools
        .upload_budget(&ctx, UploadTarget::Attachment)
        .await?;
    let maximum = state.config.files.max_blob_bytes;
    let limit = budget.file_limit(maximum);
    let inline = state
        .config
        .files
        .inline_threshold_bytes
        .min(MAX_INLINE_BYTEA_BYTES)
        .min(limit);
    let registry = state.transfers.registry();
    let (file, default_reason) = match input {
        LinkBody::Form(multipart) => (
            parse_and_stage_gateway_multipart(
                &state.blobs,
                registry,
                multipart,
                budget,
                maximum,
                inline,
            )
            .await?,
            "Mobile file upload",
        ),
        LinkBody::Raw {
            body,
            filename,
            mime_type,
            description,
        } => {
            let write_lock = match registry {
                Some(registry) => registry.acquire_default_write_lock().await?,
                None => None,
            };
            let (filename, mime_type, staged) = stage_raw_body_stream(
                &state.blobs,
                body,
                &filename,
                mime_type.as_deref(),
                inline,
                limit,
            )
            .await
            .map_err(|err| budget.stream_error(maximum, err))?;
            (
                ParsedUpload {
                    filename,
                    mime_type,
                    description: description.map(ShortDescription::into_inner),
                    allow_db_mime_autodetect: false,
                    reason: None,
                    staged,
                    write_lock,
                },
                "Programmatic file upload",
            )
        }
    };
    let write_ctx = TxContext::read_write(
        ctx.user_id,
        ctx.scopes,
        ctx.actor,
        Some(cap.reason_or(default_reason)),
        state.pools.file_statement_timeout_ms(),
    );
    let result = commit_staged_upload(
        &state.pools,
        &write_ctx,
        CommitUploadParams {
            is_secret: false,
            destination: UploadDestination::Existing(cap.document_id),
            filename: file.filename,
            description: file
                .description
                .unwrap_or_else(|| cap.description.as_str().to_owned()),
            mime_type: file.mime_type,
            allow_db_mime_autodetect: file.allow_db_mime_autodetect,
            replace_file_id: cap.target.replace_file_id(),
        },
        file.staged,
    )
    .await?;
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
    Ok(result)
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
    filename: &str,
    explicit_mime: Option<&str>,
    inline_threshold: u64,
    max_bytes: u64,
) -> Result<(String, String, StagedUpload), AppError> {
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
    let filename = UploadFilename::try_with_mime(filename, &resolved_mime)?.into_inner();

    // Fast inline path if enabled and prefix is still within inline_threshold
    if inline_threshold > 0 && (prefix.len() as u64) <= inline_threshold {
        if hit_eof {
            let size_bytes = prefix.len() as u64;
            return Ok((
                filename,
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
                        return Ok((filename, resolved_mime, staged));
                    }
                }
                Some(Err(err)) => {
                    return Err(map_body_stream_error(err, max_bytes));
                }
                None => {
                    let size_bytes = prefix.len() as u64;
                    return Ok((
                        filename,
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
            filename,
            resolved_mime,
            StagedUpload::Blob {
                blob_ref: put.blob_ref,
                sha256_hex: put.sha256_hex,
                size_bytes: put.size_bytes,
            },
        ));
    }

    let staged = spill_raw_stream_to_blob_store(blobs, prefix, None, stream, max_bytes).await?;
    Ok((filename, resolved_mime, staged))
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
