use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use myctx_core::error::AppError;
use myctx_files::download::find_contents;
use myctx_files::security::{is_inline_preview_allowed, sniff_mime};
use myctx_oauth::{ConsoleSessionError, WebSessionUser};
use myctx_store::approvals::log_opened;
use myctx_store::files::{FileContents, FileRow, load_file};
use myctx_types::{RecordOrVersionUuid, Sha256Hex};
use myctx_wire::auth::ConsoleFlashError;
use myctx_wire::endpoints;

use super::dto::{ContentFileTextResponse, FileDownloadQuery};
use super::parsing::{is_text_preview_allowed, parse_file_id};
use crate::ConsoleState;
use crate::cookies::AuthCookie;
use crate::files::download::ManagedBlob;
use crate::files::headers::build_content_disposition;
use crate::files::links::html_error_page;
use crate::http::ConsoleRouter;
use crate::http::EndpointRouter as _;
use crate::http::{
    ApiErr, ApiResult, api_error, api_json, parse_query, redirect_found, redirect_with_err,
};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    let downloads = crate::http::browser_headers(
        ConsoleRouter::new()
            .on(endpoints::DOWNLOAD_FILE, get_api_content_file)
            .route_layer(crate::http::same_origin()),
    );
    downloads.on(endpoints::GET_FILE_TEXT, get_api_content_file_text)
}

const MAX_TEXT_PREVIEW_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentFileDisposition {
    /// Default download, disallowed MIME, or failed magic-byte sniff.
    Attachment,
    /// Verified raster image (`?inline=1` + magic-byte match).
    InlineImage(&'static str),
    /// Verified PDF (`?inline=1` + `%PDF-` magic-byte match).
    InlinePdf,
}

impl ContentFileDisposition {
    fn apply_framing(self, headers: &mut HeaderMap) {
        const SANDBOX: HeaderValue =
            HeaderValue::from_static("default-src 'none'; sandbox; frame-ancestors 'none'");
        const INLINE_PDF: HeaderValue = HeaderValue::from_static(
            "default-src 'none'; script-src 'none'; object-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
        );

        let (csp, frame_options) = match self {
            Self::Attachment | Self::InlineImage(_) => (SANDBOX, HeaderValue::from_static("DENY")),
            Self::InlinePdf => (INLINE_PDF, HeaderValue::from_static("SAMEORIGIN")),
        };
        headers.insert(header::CONTENT_SECURITY_POLICY, csp);
        headers.insert(header::X_FRAME_OPTIONS, frame_options);
    }
}

fn resolve_content_file_mode(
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
/// SHA-256 checksum, the version, since versions can differ in name and type only, and the
/// requested disposition mode (`inline` vs `dl`).
fn build_content_file_etag(checksum: &Sha256Hex, version: i32, inline_requested: bool) -> String {
    let mode = if inline_requested { "inline" } else { "dl" };
    format!("\"sha256:{checksum}-{version}-{mode}\"")
}

/// Evaluate RFC 9110 Section 13.1.2 `If-None-Match` against a strong `etag` using weak comparison.
fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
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

/// A 304 must carry the same validators and cache policy as the matching file response.
fn apply_file_cache_headers(headers: &mut HeaderMap, etag: Option<&str>) {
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
}

/// `GET /f/{id}`: the link an assistant gives a person. It holds no token, so it opens only for
/// someone who is signed in and can read the file themselves.
pub(super) async fn open_file(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let unavailable = || {
        html_error_page(
            StatusCode::NOT_FOUND,
            "File unavailable",
            "This file does not exist or you do not have access to it.",
        )
    };
    let Ok(file_id) = raw_id.parse::<RecordOrVersionUuid>() else {
        return unavailable();
    };
    let session = match AuthCookie::WebSession.read(&state.config, &headers) {
        Some(raw) => state.oauth.verify_web_session(raw).await,
        None => Err(ConsoleSessionError::Unauthorized),
    };
    let session = match session {
        Ok(session) => session,
        // Sign-in just failed and came back here. Show why instead of starting it again.
        Err(_)
            if let Some(code) = query
                .get("err")
                .and_then(|raw| ConsoleFlashError::from_code(raw)) =>
        {
            return redirect_with_err(code);
        }
        Err(ConsoleSessionError::Unauthorized) => {
            return redirect_found(&format!("/login?return_to=/f/{file_id}"));
        }
        Err(ConsoleSessionError::EligibilityRecheckRequired { reauth_url, .. }) => {
            return redirect_found(&format!("{reauth_url}&return_to=/f/{file_id}"));
        }
    };
    let keys = state.pools.keys().clone();
    let found = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(async move { load_file(tx, file_id, None, &keys).await })
        })
        .await;
    match found {
        Ok(Some(_)) => {
            let query = FileDownloadQuery {
                version: None,
                inline: Some(true),
            };
            redirect_found(&endpoints::DOWNLOAD_FILE.url(&file_id, &query))
        }
        Ok(None) | Err(AppError::Tool { .. }) => unavailable(),
        Err(err) => ApiErr::from(err).into_response(),
    }
}

/// Apply strict security & framing headers for `GET /api/content/files/{id}`.
fn apply_content_file_headers(
    headers: &mut HeaderMap,
    filename: &str,
    mime_type: &str,
    disposition: ContentFileDisposition,
    content_length: u64,
    accept_ranges: bool,
    etag: Option<&str>,
) {
    let (inline, effective_mime) = match disposition {
        ContentFileDisposition::Attachment => (false, mime_type),
        ContentFileDisposition::InlineImage(sniffed) => (true, sniffed),
        ContentFileDisposition::InlinePdf => (true, "application/pdf"),
    };

    let ct = HeaderValue::from_str(effective_mime)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, ct);

    let cd = build_content_disposition(filename, inline);
    if let Ok(cd_val) = HeaderValue::from_str(&cd) {
        headers.insert(header::CONTENT_DISPOSITION, cd_val);
    }

    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(content_length));

    if accept_ranges {
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }

    apply_file_cache_headers(headers, etag);
    disposition.apply_framing(headers);
}

/// Load a file with its contents. If they will be `shown` and the file is sensitive, write down who opened it.
async fn open_contents(
    state: &ConsoleState,
    session: &WebSessionUser,
    id: RecordOrVersionUuid,
    version: Option<i32>,
    shown: impl FnOnce(&FileContents) -> bool + Send + 'static,
) -> Result<(FileRow, FileContents), ApiErr> {
    let ctx = state.write_tx(session.user_id, "Opened file in web console".to_string());
    let keys = state.pools.keys().clone();
    let found = state
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                let Some(mut file) = load_file(tx, id, version, &keys).await? else {
                    return Ok(None);
                };
                let Some(contents) = file.contents.take() else {
                    return Ok(None);
                };
                if file.sensitive && shown(&contents) {
                    log_opened(tx, contents.version_id).await?;
                }
                Ok(Some((file, contents)))
            })
        })
        .await;
    match found {
        Ok(Some(found)) => Ok(found),
        // Uniform 404 across nonexistent files, tokens without file access, and other users' spaces.
        Ok(None) | Err(AppError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "File not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}

// ============================================================================
// 4. GET /api/content/files/{id}?inline=1
// ============================================================================

async fn get_api_content_file(
    State(state): State<Arc<ConsoleState>>,
    method: Method,
    Path(raw_id): Path<String>,
    query: Result<Query<FileDownloadQuery>, QueryRejection>,
    Session(session): Session,
    headers: HeaderMap,
) -> ApiResult {
    let is_head = method == Method::HEAD;
    let file_id = parse_file_id(&raw_id)?;
    let query = parse_query(query)?;
    let inline_requested = query.inline.unwrap_or(false);

    let tx_ctx = state.read_tx(session.user_id);
    let (file, contents) =
        open_contents(&state, &session, file_id, query.version, move |_| !is_head).await?;
    // Without a tag the browser stores nothing, and a sensitive file must not stay on a computer after signing out.
    let etag = contents
        .checksum
        .as_ref()
        .filter(|_| !file.sensitive)
        .map(|sum| build_content_file_etag(sum, contents.version, inline_requested));

    // Fast 304 Not Modified after PostgreSQL RLS authorization (0 S3 calls, 0 decryption).
    if !headers.contains_key(header::RANGE)
        && let Some(ref tag) = etag
        && if_none_match_matches(&headers, tag)
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        apply_file_cache_headers(resp.headers_mut(), Some(tag));
        tracing::info!(
            file_id = %file_id,
            db_role = %session.db_role,
            inline_requested,
            status = 304,
            "served content preview file not modified"
        );
        return Ok(resp);
    }

    // A link to another system has no contents to send.
    let stored = find_contents(&state.pools, &state.blobs, &tx_ctx, contents.version_id)
        .await?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "File not found."))?;
    let blob = ManagedBlob::of(&stored);
    let request = blob
        .request(
            &state.transfers,
            &headers,
            is_head,
            inline_requested && is_inline_preview_allowed(&contents.mime_type),
        )
        .await?;
    let mut resp = blob
        .serve(request, |headers, len, prefix| {
            // Metadata-only HEAD cannot establish a safe inline disposition.
            let (disposition, mime) = resolve_content_file_mode(
                !is_head && inline_requested,
                &contents.mime_type,
                prefix,
            );
            apply_content_file_headers(
                headers,
                &file.filename,
                &mime,
                disposition,
                len,
                true,
                etag.as_deref(),
            );
        })
        .await?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "File not found."))?;
    if resp.status() == StatusCode::RANGE_NOT_SATISFIABLE {
        resp.headers_mut()
            .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
    tracing::info!(
        %file_id, db_role = %session.db_role, inline_requested,
        storage = "blob",
        status = resp.status().as_u16(),
        "served content preview file"
    );
    Ok(resp)
}

// ============================================================================
// 5. GET /api/content/files/{id}/text
// ============================================================================

async fn get_api_content_file_text(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    query: Result<Query<FileDownloadQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let file_id = parse_file_id(&raw_id)?;
    let version = parse_query(query)?.version;
    let (file, contents) = open_contents(&state, &session, file_id, version, |contents| {
        is_text_preview_allowed(&contents.mime_type)
    })
    .await?;
    let tx_ctx = state.read_tx(session.user_id);
    let stored = find_contents(&state.pools, &state.blobs, &tx_ctx, contents.version_id)
        .await?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "File not found."))?;
    if !is_text_preview_allowed(&contents.mime_type) {
        return Err(ApiErr::from(api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Text preview is not supported for this file type.",
        )));
    }

    let permit = state.transfers.acquire().await?;

    let (raw_bytes, total_bytes) = ManagedBlob::of(&stored)
        .preview(MAX_TEXT_PREVIEW_BYTES)
        .await?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "File not found."))?;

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
            id: file.id,
            version: contents.version,
            filename: file.filename,
            mime_type: contents.mime_type,
            text,
            truncated,
            total_bytes,
        },
    ))
}

#[cfg(test)]
mod tests;
