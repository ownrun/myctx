use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use bytes::Bytes;
use chrono::Utc;
use cookie::time::Duration as CookieDuration;
use cookie::{Cookie, SameSite};
use myctx_core::db::TxContext;
use myctx_core::error::AppError;
use myctx_core::types::{BlobRef, DownloadState};
use serde::Deserialize;
use sqlx::Row;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{FilesState, apply_interstitial_headers, html_error_page, is_cap_user_active};
use crate::capability::generate_nonce_128;
use crate::download::{Download, ManagedBlob, load_legacy_inline_file_bytes};
use crate::security::{
    build_content_disposition, escape_html, extract_cookie, is_inline_preview_allowed,
    verify_same_origin,
};

/// Browser cookie name holding the 128-bit download activation nonce.
const DOWNLOAD_COOKIE_NAME: &str = "lc_dl";

#[derive(Debug, Deserialize, Default)]
pub struct DownloadRawQuery {
    #[serde(default)]
    dl: Option<String>,
}

pub async fn get_download_interstitial(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
) -> Response {
    let Some(cap) = state.caps.get_download(&tok) else {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "Link expired",
            "This file link is invalid or has expired. Ask your assistant for a new link.",
        );
    };

    if !is_cap_user_active(&state.pools, cap.user_id, cap.issued_at).await {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "Link expired",
            "This file link is invalid or has expired. Ask your assistant for a new link.",
        );
    }

    // Non-destructive RLS verification via vault.active_files (omits BYTEA);
    // `run_user_tx` also atomically enforces `mcp.users_ro.enabled = TRUE` and `cap.scopes`.
    let tx_ctx = TxContext::read_only(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        state.pools.default_statement_timeout_ms(),
    );
    let file_id = cap.file_id;
    let exists_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let row = sqlx::query("SELECT 1 FROM vault.active_files WHERE id = $1")
                    .bind(file_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                Ok(row.is_some())
            })
        })
        .await;

    match exists_res {
        Ok(true) => {}
        _ => {
            return html_error_page(
                StatusCode::NOT_FOUND,
                "File unavailable",
                "This file is no longer available or you do not have access.",
            );
        }
    }

    let escaped_tok = escape_html(&tok);
    let remaining_mins = (cap.expires_at - Utc::now()).num_minutes().max(1);
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>myctx - Open File</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:460px;margin:48px auto;padding:0 20px;color:#111;background:#fafafa}}
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:24px;box-shadow:0 1px 3px rgba(0,0,0,.05)}}
h1{{font-size:1.25rem;margin:0 0 8px}}
p{{color:#4b5563;font-size:.95rem;line-height:1.45;margin:0 0 20px}}
.actions{{display:flex;flex-direction:column;gap:10px}}
button{{font-size:1rem;font-weight:600;padding:12px 16px;border-radius:10px;border:none;cursor:pointer}}
.primary{{background:#111827;color:#fff}}
.secondary{{background:#f3f4f6;color:#111827;border:1px solid #d1d5db}}
</style>
</head>
<body>
<div class="card">
<h1>Protected File</h1>
<p>Tap below to view or download your file. This link expires in about {remaining_mins} min.</p>
<form method="POST" action="/f/{escaped_tok}" class="actions">
<button type="submit" name="dl" value="0" class="primary">Open File</button>
<button type="submit" name="dl" value="1" class="secondary">Download</button>
</form>
</div>
</body>
</html>"#
    );

    let mut resp = (StatusCode::OK, Html(html)).into_response();
    apply_interstitial_headers(
        resp.headers_mut(),
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
    );
    resp
}

/// `POST /f/{tok}`: Human-tap confirmation.
/// Validates same-origin, binds a 128-bit `lc_dl` HttpOnly cookie nonce to the capability,
/// and redirects `303 See Other` to `/f/{tok}/raw` (enabling native Safari `GET`/`HEAD`/`Range`).
pub async fn post_download_activate(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !verify_same_origin(&headers, state.config.server.public_base_url_trimmed()) {
        return html_error_page(
            StatusCode::FORBIDDEN,
            "Cross-origin request blocked",
            "Please open the file link directly in your browser.",
        );
    }

    let nonce = generate_nonce_128();
    let Ok(cap) = state.caps.activate_download(&tok, nonce.clone()) else {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "Link expired",
            "This file link is invalid or has expired. Ask your assistant for a new link.",
        );
    };
    if !is_cap_user_active(&state.pools, cap.user_id, cap.issued_at).await {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "File unavailable",
            "This file is no longer available or you do not have access.",
        );
    }

    let force_dl = url::form_urlencoded::parse(&body)
        .find(|(k, _)| k == "dl")
        .is_some_and(|(_, v)| v.trim() == "1" || v.eq_ignore_ascii_case("true"));
    let location = if force_dl {
        format!("/f/{tok}/raw?dl=1")
    } else {
        format!("/f/{tok}/raw")
    };

    let is_https = state
        .config
        .server
        .public_base_url_trimmed()
        .starts_with("https://");
    let cookie = Cookie::build((DOWNLOAD_COOKIE_NAME, nonce))
        .path(format!("/f/{tok}"))
        .http_only(true)
        .secure(is_https)
        .same_site(SameSite::Strict)
        .max_age(CookieDuration::seconds(120))
        .build()
        .to_string();

    let mut resp = StatusCode::SEE_OTHER.into_response();
    if let Ok(loc_val) = HeaderValue::from_str(&location) {
        resp.headers_mut().insert(header::LOCATION, loc_val);
    }
    if let Ok(cookie_val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie_val);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

pub async fn get_download_raw(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
    Query(query): Query<DownloadRawQuery>,
    headers: HeaderMap,
) -> Response {
    serve_download_raw(state, tok, query, headers, false).await
}

pub async fn head_download_raw(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
    Query(query): Query<DownloadRawQuery>,
    headers: HeaderMap,
) -> Response {
    serve_download_raw(state, tok, query, headers, true).await
}

struct FileMetaRow {
    filename: String,
    mime_type: String,
    external_uri: Option<String>,
    has_data: bool,
    size_bytes: Option<i64>,
    external_size_bytes: Option<i64>,
    checksum: String,
}

/// Only explicit POST may consume this URL. Never serve previews or ranges.
pub(super) async fn post_secret_download(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
) -> Result<Response, AppError> {
    let unavailable = || AppError::NotFound("Secret file unavailable.".into());
    if !state.config.server.allow_secrets || !state.caps.has_secret_download(&tok) {
        return Err(unavailable());
    }
    // A busy gateway must leave the URL retryable. The atomic take below
    // rechecks expiry and resolves any race with another POST while waiting.
    let headers = HeaderMap::new();
    let request = Download::get(&state.transfers, &headers, false).await?;
    let cap = state
        .caps
        .take_secret_download(&tok)
        .ok_or_else(unavailable)?;
    let approval = cap.approval.ok_or_else(unavailable)?;
    if !is_cap_user_active(&state.pools, cap.user_id, cap.issued_at).await {
        return Err(unavailable());
    }
    let mut ctx = TxContext::read_write(
        cap.user_id,
        cap.scopes,
        cap.actor,
        Some("Approved file download".into()),
        state.pools.file_statement_timeout_ms(),
    );
    ctx.secret_client = Some(approval.client);
    let file_id = cap.file_id;
    let row = state
        .pools
        .with_file_user_tx(&ctx, move |tx| {
            Box::pin(async move {
                sqlx::query("SELECT * FROM vault.redeem_secret_file($1,$2)")
                    .bind(file_id)
                    .bind(approval.grant)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
            })
        })
        .await?
        .ok_or_else(unavailable)?;
    let filename: &str = row.get("filename");
    let mime: &str = row.get("mime_type");
    if let Some(data) = row.get::<Option<Vec<u8>>, _>("data") {
        let len = data.len() as u64;
        let mut resp = Body::from(data).into_response();
        apply_file_download_headers(resp.headers_mut(), filename, mime, false, len, false);
        return Ok(resp);
    }
    let blob = row
        .get::<Option<&str>, _>("external_uri")
        .and_then(BlobRef::parse_uri)
        .ok_or_else(unavailable)?;
    let blob = ManagedBlob::new(
        state.blobs.as_ref(),
        &blob,
        row.get("external_size_bytes"),
        row.get("checksum"),
    );
    let mut resp = gateway_download(
        blob,
        request,
        filename,
        mime,
        false,
        file_id,
        cap.db_role.as_str(),
    )
    .await;
    resp.headers_mut().remove(header::ACCEPT_RANGES);
    Ok(resp)
}

async fn serve_download_raw(
    state: Arc<FilesState>,
    tok: String,
    query: DownloadRawQuery,
    req_headers: HeaderMap,
    is_head: bool,
) -> Response {
    let Some(cap) = state.caps.get_download(&tok) else {
        return AppError::NotFound("Download link is invalid or expired.".to_string())
            .into_response();
    };

    // Constant-time verification of the browser activation cookie
    let DownloadState::Activated {
        browser_nonce: ref expected_nonce,
    } = cap.state
    else {
        return AppError::Forbidden(
            "Download link has not been activated via browser tap.".to_string(),
        )
        .into_response();
    };
    let Some(provided_nonce) = extract_cookie(&req_headers, DOWNLOAD_COOKIE_NAME) else {
        return AppError::Forbidden("Missing download session cookie.".to_string()).into_response();
    };
    let nonce_ok: bool = provided_nonce
        .as_bytes()
        .ct_eq(expected_nonce.as_bytes())
        .into();
    if !nonce_ok {
        return AppError::Forbidden("Invalid download session cookie.".to_string()).into_response();
    }

    if !is_cap_user_active(&state.pools, cap.user_id, cap.issued_at).await {
        return AppError::NotFound("Download link is invalid or expired.".to_string())
            .into_response();
    }

    // Re-enforce RLS at download time (reads metadata only on main pool)
    let tx_ctx = TxContext::read_only(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        state.pools.default_statement_timeout_ms(),
    );
    let file_id = cap.file_id;
    let meta_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let row = sqlx::query(
                    "SELECT
                       filename,
                       mime_type,
                       external_uri,
                       (data IS NOT NULL) AS has_data,
                       size_bytes::BIGINT AS size_bytes,
                       external_size_bytes,
                       checksum
                     FROM vault.files
                     WHERE id = $1 AND archived_at IS NULL",
                )
                .bind(file_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(r) = row else {
                    return Ok(None);
                };
                Ok(Some(FileMetaRow {
                    filename: r.get("filename"),
                    mime_type: r.get("mime_type"),
                    external_uri: r.get("external_uri"),
                    has_data: r.get("has_data"),
                    size_bytes: r.get("size_bytes"),
                    external_size_bytes: r.get("external_size_bytes"),
                    checksum: r.get("checksum"),
                }))
            })
        })
        .await;

    let file_meta = match meta_res {
        Ok(Some(m)) => m,
        // Never leak cross-space existence or privilege details on download
        Ok(None) | Err(AppError::Tool { .. }) => {
            return AppError::NotFound("File not found.".to_string()).into_response();
        }
        Err(err) => return err.into_response(),
    };

    let force_dl = query
        .dl
        .as_deref()
        .is_some_and(|v| v.trim() == "1" || v.eq_ignore_ascii_case("true"));
    let inline = !force_dl && is_inline_preview_allowed(&file_meta.mime_type);

    // Path 1: Server-owned managed blob (`blob:sha256/<64-hex>` or `store:<name>/v1/<uuidv7>`)
    if let Some(uri) = file_meta.external_uri.as_deref()
        && let Some(blob_ref) = BlobRef::parse_uri(uri)
    {
        let blob = ManagedBlob::new(
            state.blobs.as_ref(),
            &blob_ref,
            file_meta.external_size_bytes,
            &file_meta.checksum,
        );
        let request = match blob
            .request(&state.transfers, &req_headers, is_head, false)
            .await
        {
            Ok(req) => req,
            Err(err) => return err.into_response(),
        };
        return gateway_download(
            blob,
            request,
            &file_meta.filename,
            &file_meta.mime_type,
            inline,
            file_id,
            cap.db_role.as_str(),
        )
        .await;
    }

    // Path 2: Legacy inline `vault.files.data` (BYTEA <= 25 MiB)
    // Uses dedicated 2-conn BYTEA pool and omits `Accept-Ranges` to prevent Safari TOAST amplification.
    if file_meta.has_data {
        if is_head {
            let size = file_meta.size_bytes.unwrap_or(0).max(0) as u64;
            let mut resp = StatusCode::OK.into_response();
            apply_file_download_headers(
                resp.headers_mut(),
                &file_meta.filename,
                &file_meta.mime_type,
                inline,
                size,
                false,
            );
            return resp;
        }

        let permit = match state.transfers.acquire().await {
            Ok(permit) => permit,
            Err(err) => return err.into_response(),
        };

        let file_tx_ctx = TxContext::read_only(
            cap.user_id,
            cap.scopes.clone(),
            cap.actor.clone(),
            state.pools.file_statement_timeout_ms(),
        );
        let bytes_res = load_legacy_inline_file_bytes(&state.pools, &file_tx_ctx, file_id).await;

        let data = match bytes_res {
            Ok(Some(b)) => b,
            Ok(None) => return AppError::NotFound("File not found.".to_string()).into_response(),
            Err(err) => return err.into_response(),
        };
        let len = data.len() as u64;
        drop(permit);

        let mut resp = (StatusCode::OK, Body::from(data)).into_response();
        apply_file_download_headers(
            resp.headers_mut(),
            &file_meta.filename,
            &file_meta.mime_type,
            inline,
            len,
            false,
        );
        tracing::info!(
            file_id = %file_id,
            db_role = %cap.db_role,
            mime_type = %file_meta.mime_type,
            size_bytes = len,
            storage = "inline",
            status = 200,
            "served legacy inline file"
        );
        return resp;
    }

    AppError::NotFound("File has no server-stored content.".to_string()).into_response()
}

pub async fn gateway_download(
    blob: ManagedBlob<'_>,
    request: Download<'_>,
    filename: &str,
    mime_type: &str,
    inline: bool,
    file_id: Uuid,
    db_role: &str,
) -> Response {
    match blob
        .serve(request, |headers, len, _| {
            apply_file_download_headers(headers, filename, mime_type, inline, len, true);
        })
        .await
    {
        Ok(Some(resp)) => {
            tracing::info!(
                %file_id, %db_role, %mime_type,
                storage = "blob",
                status = resp.status().as_u16(),
                "served file"
            );
            resp
        }
        Ok(None) => AppError::NotFound("File content not found.".to_string()).into_response(),
        Err(err) => err.into_response(),
    }
}

fn apply_file_download_headers(
    headers: &mut HeaderMap,
    filename: &str,
    mime_type: &str,
    inline: bool,
    content_length: u64,
    accept_ranges: bool,
) {
    let ct = HeaderValue::from_str(mime_type)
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
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));

    let csp = if inline {
        "default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
    } else {
        "default-src 'none'; sandbox; frame-ancestors 'none'"
    };
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
}
