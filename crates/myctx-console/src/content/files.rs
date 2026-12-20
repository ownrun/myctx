use std::io::Cursor;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::IntoResponse;
use myctx_core::db::TxContext;
use myctx_core::error::AppError;
use myctx_core::types::{BlobRef, is_valid_sha256_hex};
use myctx_core::validated::EffectiveScopes;
use myctx_files::routes::{
    build_range_not_satisfiable_response, load_legacy_inline_file_bytes, resolve_blob_total_size,
    streaming_blob_response,
};
use myctx_files::security::{
    ParsedRange, build_content_disposition, is_inline_preview_allowed, parse_byte_range, sniff_mime,
};
use myctx_sources::store::AUDIT_ACTOR_UI;
use myctx_store::{file_history, load_active_file_meta};
use sqlx::Row;
use tokio::io::AsyncReadExt as _;

use super::dto::{ContentFileDisposition, ContentFileTextResponse, FileDownloadQuery};
use super::parsing::{is_text_preview_allowed, parse_file_id, parse_opt_bool};
use crate::circles::{ApiErr, ApiResult, bad_request, parse_query, require_session, ui_ro_tx};
use crate::routes::{SourcesState, api_error, api_json};

const MAX_TEXT_PREVIEW_BYTES: usize = 65_536;
pub(super) const HEADER_CORP: &str = "cross-origin-resource-policy";
pub(super) const CSP_ATTACHMENT_SANDBOX: &str =
    "default-src 'none'; sandbox; frame-ancestors 'none'";
pub(super) const CSP_INLINE_PDF: &str = "default-src 'none'; script-src 'none'; object-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'";

pub fn resolve_content_file_mode(
    inline_requested: bool,
    declared_mime: &str,
    head: Option<&[u8]>,
) -> (ContentFileDisposition, String) {
    if !inline_requested {
        return (
            ContentFileDisposition::Attachment,
            declared_mime.to_string(),
        );
    }
    let normalized = declared_mime.trim().to_ascii_lowercase();
    if is_inline_preview_allowed(&normalized)
        && let Some(bytes) = head
        && let Some(sniffed) = sniff_mime(bytes)
        && sniffed.mime == normalized
    {
        if sniffed.mime == "application/pdf" {
            return (
                ContentFileDisposition::InlinePdf,
                "application/pdf".to_string(),
            );
        }
        return (
            ContentFileDisposition::InlineImage(sniffed.mime),
            sniffed.mime.to_string(),
        );
    }
    (
        ContentFileDisposition::Attachment,
        "application/octet-stream".to_string(),
    )
}

/// Build a strong ETag for `GET /api/content/files/{id}` bound to the immutable plaintext
/// SHA-256 checksum and requested disposition mode (`inline` vs `dl`).
pub fn build_content_file_etag(checksum: &str, inline_requested: bool) -> Option<String> {
    let trimmed = checksum.trim();
    if !is_valid_sha256_hex(trimmed) {
        return None;
    }
    let mode = if inline_requested { "inline" } else { "dl" };
    Some(format!("\"sha256:{trimmed}-{mode}\""))
}

/// Evaluate RFC 9110 Section 13.1.2 `If-None-Match` against a strong `etag` using weak comparison.
pub fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers.get_all(header::IF_NONE_MATCH).iter().any(|val| {
        let Ok(raw) = val.to_str() else {
            return false;
        };
        raw.split(',').any(|candidate| {
            let trimmed = candidate.trim();
            if trimmed == "*" {
                return true;
            }
            let normalized = trimmed
                .strip_prefix("W/")
                .or_else(|| trimmed.strip_prefix("w/"))
                .unwrap_or(trimmed);
            normalized == etag
        })
    })
}

/// Apply RFC 9110 Section 15.4.5 headers for `304 Not Modified` on `GET /api/content/files/{id}`.
pub fn apply_content_file_not_modified_headers(headers: &mut HeaderMap, etag: &str) {
    if let Ok(val) = HeaderValue::from_str(etag) {
        headers.insert(header::ETAG, val);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-cache"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Cookie"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(HEADER_CORP, HeaderValue::from_static("same-origin"));
}

/// Read up to 16 leading plaintext bytes for magic-byte sniffing without failing on shorter files.
pub async fn read_sniff_prefix<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(16);
    let mut tmp = [0u8; 16];
    while buf.len() < 16 {
        let n = reader.read(&mut tmp[..16 - buf.len()]).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(buf)
}

/// Apply strict security & framing headers for `GET /api/content/files/{id}`.
pub fn apply_content_file_headers(
    headers: &mut HeaderMap,
    filename: &str,
    mime_type: &str,
    disposition: ContentFileDisposition,
    content_length: u64,
    accept_ranges: bool,
    etag: Option<&str>,
) {
    let (inline, effective_mime, csp, xfo) = match disposition {
        ContentFileDisposition::Attachment => (false, mime_type, CSP_ATTACHMENT_SANDBOX, "DENY"),
        ContentFileDisposition::InlineImage(sniffed) => {
            (true, sniffed, CSP_ATTACHMENT_SANDBOX, "DENY")
        }
        ContentFileDisposition::InlinePdf => {
            (true, "application/pdf", CSP_INLINE_PDF, "SAMEORIGIN")
        }
    };

    let ct = HeaderValue::from_str(effective_mime)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, ct);

    let cd = build_content_disposition(filename, inline);
    if let Ok(cd_val) = HeaderValue::from_str(&cd) {
        headers.insert(header::CONTENT_DISPOSITION, cd_val);
    }

    if let Ok(len_val) = HeaderValue::from_str(&content_length.to_string()) {
        headers.insert(header::CONTENT_LENGTH, len_val);
    }

    if accept_ranges {
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Some(tag) = etag
        && let Ok(val) = HeaderValue::from_str(tag)
    {
        headers.insert(header::ETAG, val);
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-cache"),
        );
        headers.insert(header::VARY, HeaderValue::from_static("Cookie"));
    } else {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(HEADER_CORP, HeaderValue::from_static("same-origin"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static(xfo));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
}

// ============================================================================
// 4. GET /api/content/files/{id}?inline=1
// ============================================================================

pub async fn get_api_content_file(
    State(state): State<Arc<SourcesState>>,
    method: Method,
    Path(raw_id): Path<String>,
    query: Result<Query<FileDownloadQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let is_head = method == Method::HEAD;
    let session = require_session(&state, &headers).await?;
    let file_id = parse_file_id(&raw_id)?;
    let query = parse_query(query)?;
    let inline_requested =
        parse_opt_bool(query.inline.as_deref(), "inline").map_err(bad_request)?;

    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let history_of = query.history_of;
    let meta_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                if let Some(current) = history_of {
                    Ok(file_history(tx, current, Some(file_id), None).await?.pop())
                } else {
                    Ok(load_active_file_meta(tx, file_id, None)
                        .await?
                        .map(|m| m.raw))
                }
            })
        })
        .await;

    let file_meta = match meta_res {
        Ok(Some(m)) => m,
        // Uniform 404 across nonexistent files, non-vault roles, and other users' spaces.
        Ok(None) | Err(AppError::Tool { .. }) => {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "File not found.",
            )));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };

    let managed_blob_ref = file_meta.external_uri.as_deref().and_then(BlobRef::parse);
    let etag = if managed_blob_ref.is_some() || file_meta.has_data {
        build_content_file_etag(&file_meta.checksum, inline_requested)
    } else {
        None
    };

    // Fast 304 Not Modified after PostgreSQL RLS authorization (0 S3 calls, 0 decryption).
    if !headers.contains_key(header::RANGE)
        && let Some(ref tag) = etag
        && if_none_match_matches(&headers, tag)
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        apply_content_file_not_modified_headers(resp.headers_mut(), tag);
        tracing::info!(
            file_id = %file_id,
            db_role = %session.db_role,
            inline_requested,
            status = 304,
            "served content preview file not modified"
        );
        return Ok(resp);
    }

    // Path 1: Server-owned managed blob (`blob:sha256/<64-hex>` or `store:<name>/v1/<uuidv7>`)
    if let Some(blob_ref) = managed_blob_ref {
        let persisted_size = file_meta
            .external_size_bytes
            .and_then(|v| u64::try_from(v).ok());
        let expected_sha256 = if file_meta.checksum.trim().is_empty() {
            None
        } else {
            Some(file_meta.checksum.as_str())
        };

        // Explicit metadata-only HEAD branch BEFORE `stat` + magic sniffing:
        // - Makes 0 S3 calls whenever `external_size_bytes` is persisted in PostgreSQL.
        // - Ignores `Range` per RFC 9110 Section 14.2 and returns 200 OK with full Content-Length.
        // - Uses conservative `attachment` disposition since magic bytes are not sniffed on HEAD.
        if is_head {
            let Some(total_size) =
                resolve_blob_total_size(&state.blobs, &blob_ref, persisted_size).await?
            else {
                return Err(ApiErr::from(api_error(
                    StatusCode::NOT_FOUND,
                    "File not found.",
                )));
            };
            let mut resp = StatusCode::OK.into_response();
            apply_content_file_headers(
                resp.headers_mut(),
                &file_meta.filename,
                &file_meta.mime_type,
                ContentFileDisposition::Attachment,
                total_size,
                true,
                etag.as_deref(),
            );
            tracing::info!(
                file_id = %file_id,
                db_role = %session.db_role,
                mime_type = %file_meta.mime_type,
                inline_requested,
                size_bytes = total_size,
                storage = "blob",
                status = 200,
                "served content preview file head"
            );
            return Ok(resp);
        }

        let Ok(permit) = state.transfer_semaphore.clone().acquire_owned().await else {
            return Err(ApiErr::from(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Server shutting down.",
            )));
        };

        let Some(total_size) =
            resolve_blob_total_size(&state.blobs, &blob_ref, persisted_size).await?
        else {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "File not found.",
            )));
        };

        match parse_byte_range(&headers, total_size) {
            ParsedRange::Unsatisfiable => {
                let mut resp = build_range_not_satisfiable_response(total_size);
                resp.headers_mut()
                    .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
                resp.headers_mut().insert(
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                );
                resp.headers_mut().insert(
                    header::REFERRER_POLICY,
                    HeaderValue::from_static("no-referrer"),
                );
                resp.headers_mut()
                    .insert(HEADER_CORP, HeaderValue::from_static("same-origin"));
                return Ok(resp);
            }
            ParsedRange::Satisfiable {
                start,
                end_inclusive,
            } => {
                // Mandatory magic-byte defense-in-depth before ANY inline range response.
                let head_bytes =
                    if inline_requested && is_inline_preview_allowed(&file_meta.mime_type) {
                        if total_size == 0 {
                            Some(Vec::new())
                        } else {
                            let sniff_end = 15u64.min(total_size - 1);
                            let head_stream = state
                                .blobs
                                .open_range(
                                    &blob_ref,
                                    0,
                                    Some(sniff_end),
                                    persisted_size,
                                    expected_sha256,
                                )
                                .await?;
                            let mut buf = Vec::with_capacity(16);
                            head_stream
                                .reader
                                .take(16)
                                .read_to_end(&mut buf)
                                .await
                                .map_err(AppError::Io)?;
                            Some(buf)
                        }
                    } else {
                        None
                    };
                let (disposition, effective_mime) = resolve_content_file_mode(
                    inline_requested,
                    &file_meta.mime_type,
                    head_bytes.as_deref(),
                );
                let content_len = end_inclusive - start + 1;
                let stream = state
                    .blobs
                    .open_range(
                        &blob_ref,
                        start,
                        Some(end_inclusive),
                        persisted_size,
                        expected_sha256,
                    )
                    .await?;
                let mut resp = streaming_blob_response(
                    StatusCode::PARTIAL_CONTENT,
                    stream.reader,
                    permit,
                    Some((start, end_inclusive, total_size)),
                );
                apply_content_file_headers(
                    resp.headers_mut(),
                    &file_meta.filename,
                    &effective_mime,
                    disposition,
                    content_len,
                    true,
                    etag.as_deref(),
                );
                tracing::info!(
                    file_id = %file_id,
                    db_role = %session.db_role,
                    mime_type = %effective_mime,
                    inline_requested,
                    size_bytes = content_len,
                    storage = "blob",
                    status = 206,
                    "served content preview file range"
                );
                return Ok(resp);
            }
            ParsedRange::None => {
                // Single-pass verified full stream: sniff leading 16 bytes directly from the open
                // stream instead of issuing a separate range fetch before the full download.
                let mut stream = state
                    .blobs
                    .open_verified_full(&blob_ref, persisted_size, expected_sha256)
                    .await?;
                let head_bytes =
                    if inline_requested && is_inline_preview_allowed(&file_meta.mime_type) {
                        Some(
                            read_sniff_prefix(&mut stream.reader)
                                .await
                                .map_err(AppError::Io)?,
                        )
                    } else {
                        None
                    };
                let (disposition, effective_mime) = resolve_content_file_mode(
                    inline_requested,
                    &file_meta.mime_type,
                    head_bytes.as_deref(),
                );
                let combined_reader =
                    Cursor::new(head_bytes.unwrap_or_default()).chain(stream.reader);
                let mut resp =
                    streaming_blob_response(StatusCode::OK, combined_reader, permit, None);
                apply_content_file_headers(
                    resp.headers_mut(),
                    &file_meta.filename,
                    &effective_mime,
                    disposition,
                    total_size,
                    true,
                    etag.as_deref(),
                );
                tracing::info!(
                    file_id = %file_id,
                    db_role = %session.db_role,
                    mime_type = %effective_mime,
                    inline_requested,
                    size_bytes = total_size,
                    storage = "blob",
                    status = 200,
                    "served content preview file"
                );
                return Ok(resp);
            }
        }
    }

    // Path 2: Legacy inline `vault.files.data` (BYTEA <= 25 MiB) via dedicated `file` pool.
    if file_meta.has_data {
        if is_head {
            let len = file_meta.size_bytes.unwrap_or(0).max(0) as u64;
            let mut resp = StatusCode::OK.into_response();
            apply_content_file_headers(
                resp.headers_mut(),
                &file_meta.filename,
                &file_meta.mime_type,
                ContentFileDisposition::Attachment,
                len,
                false,
                etag.as_deref(),
            );
            return Ok(resp);
        }
        let Ok(permit) = state.transfer_semaphore.clone().acquire_owned().await else {
            return Err(ApiErr::from(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Server shutting down.",
            )));
        };

        let file_tx_ctx = TxContext::read_only(
            session.user_id,
            EffectiveScopes::console_full(),
            AUDIT_ACTOR_UI.to_string(),
            state.pools.file_statement_timeout_ms(),
        );
        let bytes_res = if let Some(current) = history_of {
            state
                .pools
                .with_file_user_tx(&file_tx_ctx, move |tx| {
                    Box::pin(async move {
                        sqlx::query_scalar::<_, Vec<u8>>(
                            "SELECT f.data FROM vault.files f JOIN vault.files h
                       ON coalesce(f.attachment_id,f.id)=coalesce(h.attachment_id,h.id)
                     WHERE f.id=$1 AND h.id=$2 AND f.superseded AND h.archived_at IS NULL
                       AND f.data IS NOT NULL AND context.has_scope('console:full')",
                        )
                        .bind(file_id)
                        .bind(current)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)
                    })
                })
                .await
        } else {
            load_legacy_inline_file_bytes(&state.pools, &file_tx_ctx, file_id).await
        };

        drop(permit);

        let data = match bytes_res {
            Ok(Some(b)) => b,
            Ok(None) | Err(AppError::Tool { .. }) => {
                return Err(ApiErr::from(api_error(
                    StatusCode::NOT_FOUND,
                    "File not found.",
                )));
            }
            Err(err) => return Err(ApiErr::from(err)),
        };
        let head = &data[..data.len().min(16)];
        let (disposition, effective_mime) =
            resolve_content_file_mode(inline_requested, &file_meta.mime_type, Some(head));
        let len = data.len() as u64;
        let mut resp = (StatusCode::OK, Body::from(data)).into_response();
        apply_content_file_headers(
            resp.headers_mut(),
            &file_meta.filename,
            &effective_mime,
            disposition,
            len,
            false,
            etag.as_deref(),
        );
        tracing::info!(
            file_id = %file_id,
            db_role = %session.db_role,
            mime_type = %effective_mime,
            inline_requested,
            size_bytes = len,
            storage = "inline",
            status = 200,
            "served content preview legacy inline file"
        );
        return Ok(resp);
    }

    // Path 3: External non-blob references (`paperless:*`, `immich:*`) are metadata-only.
    Err(ApiErr::from(api_error(
        StatusCode::NOT_FOUND,
        "File not found.",
    )))
}

// ============================================================================
// 5. GET /api/content/files/{id}/text
// ============================================================================

pub async fn get_api_content_file_text(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let file_id = parse_file_id(&raw_id)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let meta_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move { load_active_file_meta(tx, file_id, None).await })
        })
        .await;

    let file_meta = match meta_res {
        Ok(Some(m)) => m.raw,
        Ok(None) | Err(AppError::Tool { .. }) => {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "File not found.",
            )));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };

    let blob_ref = file_meta.external_uri.as_deref().and_then(BlobRef::parse);
    if blob_ref.is_none() && !file_meta.has_data {
        return Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "File not found.",
        )));
    }
    if !is_text_preview_allowed(&file_meta.mime_type) {
        return Err(ApiErr::from(api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Text preview is not supported for this file type.",
        )));
    }

    let Ok(permit) = state.transfer_semaphore.clone().acquire_owned().await else {
        return Err(ApiErr::from(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Server shutting down.",
        )));
    };

    let (raw_bytes, total_bytes) = if let Some(blob_ref) = blob_ref {
        let persisted_size = file_meta
            .external_size_bytes
            .and_then(|v| u64::try_from(v).ok());
        let expected_sha256 = if file_meta.checksum.trim().is_empty() {
            None
        } else {
            Some(file_meta.checksum.as_str())
        };
        let total = match persisted_size {
            Some(size) => size,
            None => match state.blobs.stat(&blob_ref).await? {
                Some(m) => m.size_bytes,
                None => {
                    return Err(ApiErr::from(api_error(
                        StatusCode::NOT_FOUND,
                        "File not found.",
                    )));
                }
            },
        };
        if total == 0 {
            (Vec::new(), 0)
        } else {
            let cap_end = ((MAX_TEXT_PREVIEW_BYTES as u64) - 1).min(total - 1);
            let stream = state
                .blobs
                .open_range(&blob_ref, 0, Some(cap_end), persisted_size, expected_sha256)
                .await?;
            let mut buf = Vec::with_capacity(
                usize::try_from(total.min(MAX_TEXT_PREVIEW_BYTES as u64)).unwrap_or(0),
            );
            stream
                .reader
                .take(MAX_TEXT_PREVIEW_BYTES as u64)
                .read_to_end(&mut buf)
                .await
                .map_err(AppError::Io)?;
            (buf, total)
        }
    } else {
        let file_tx_ctx = TxContext::read_only(
            session.user_id,
            EffectiveScopes::console_full(),
            AUDIT_ACTOR_UI.to_string(),
            state.pools.file_statement_timeout_ms(),
        );
        let chunk_res = state
            .pools
            .with_file_user_tx(&file_tx_ctx, move |tx| {
                Box::pin(async move {
                    let row = sqlx::query(
                        "SELECT substring(data FROM 1 FOR $2::integer) AS chunk,
                                octet_length(data)::bigint AS total_bytes
                         FROM vault.files
                         WHERE id = $1::uuid AND archived_at IS NULL AND data IS NOT NULL",
                    )
                    .bind(file_id)
                    .bind(MAX_TEXT_PREVIEW_BYTES as i32)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    Ok(row.map(|r| {
                        let chunk: Vec<u8> = r.get("chunk");
                        let total: i64 = r.get("total_bytes");
                        (chunk, total.max(0) as u64)
                    }))
                })
            })
            .await;

        match chunk_res {
            Ok(Some(pair)) => pair,
            Ok(None) | Err(AppError::Tool { .. }) => {
                return Err(ApiErr::from(api_error(
                    StatusCode::NOT_FOUND,
                    "File not found.",
                )));
            }
            Err(err) => return Err(ApiErr::from(err)),
        }
    };

    drop(permit);

    if raw_bytes.contains(&0) {
        return Err(ApiErr::from(api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Binary file cannot be previewed as text.",
        )));
    }

    let truncated = total_bytes > (raw_bytes.len() as u64);
    let text = String::from_utf8_lossy(&raw_bytes).into_owned();

    Ok(api_json(
        StatusCode::OK,
        &ContentFileTextResponse {
            id: file_id,
            filename: file_meta.filename,
            mime_type: file_meta.mime_type,
            text,
            truncated,
            total_bytes,
        },
    ))
}
