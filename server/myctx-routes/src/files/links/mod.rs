mod download;
mod multipart;
mod page;
#[cfg(test)]
mod tests;
mod upload;

use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRef};
use axum::handler::Handler;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use myctx_caller::ServiceError;
use myctx_transfers::FilesState;

use self::multipart::{
    delete_cap_multipart_abort, get_cap_multipart_status, post_cap_multipart_complete,
    post_cap_multipart_init, put_cap_multipart_part,
};
use self::page::get_upload_page;
use self::upload::{post_upload_file, put_upload_raw};
use crate::error::HttpError as _;
use crate::http_util::escape_html;

/// Multipart framing & form field overhead added on top of `files.max_blob_bytes` (`1 MiB`).
const MULTIPART_OVERHEAD_BYTES: usize = 1_048_576;

/// What the handlers of the links need. Most take only the files.
#[derive(Clone)]
struct LinksState {
    files: Arc<FilesState>,
    /// The address of the server without a slash at the end. Uploads of a browser have to come from there.
    public_base_url: Arc<str>,
}

impl FromRef<LinksState> for Arc<FilesState> {
    fn from_ref(state: &LinksState) -> Self {
        state.files.clone()
    }
}

/// Mount all server-owned mobile & programmatic file routes:
/// - `GET` / `HEAD /f/raw`: streaming delivery for programs, with the link token in `Authorization` (no `Origin`;
///   `Range`/`206` for stored blobs, `200` no-`Range` for legacy `BYTEA`)
/// - `GET /u/{tok}`: HTML-escaped 1-file upload page with per-request nonce-CSP JS (progressive multipart for S3)
/// - `POST /u/{tok}`: 2-phase locked streaming multipart upload (bounded `DefaultBodyLimit::max(max_blob_bytes + 1 MiB)`)
/// - `PUT /u/{tok}/raw`: programmatic upload capped by the streaming reader (no `Origin`)
/// - `/u/{tok}/multipart/*`: 5 resumable S3 multipart upload endpoints (init, parts, status, complete, abort)
pub fn router(files: Arc<FilesState>, public_base_url: &str) -> Router {
    let (standard, multipart_part) = split_routers(files, public_base_url);
    standard.merge(multipart_part)
}

/// Split file gateway routes into `(standard_routes, multipart_part_route)` so callers such as
/// `server.rs` can attach an extended timeout (`>= max(file_request_timeout, 360s)`) to
/// `PUT /u/{tok}/multipart/{upload_id}/parts/{part_number}` without extending non-part routes.
pub fn split_routers(files: Arc<FilesState>, public_base_url: &str) -> (Router, Router) {
    let max_body_bytes = usize::try_from(files.transfers.options().max_blob_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(MULTIPART_OVERHEAD_BYTES);
    let state = LinksState {
        files,
        public_base_url: public_base_url.into(),
    };
    let upload_post = post_upload_file.layer(DefaultBodyLimit::max(max_body_bytes));

    // Raw Body streams enforce file limits as they read. Only the multipart
    // extractor needs a separate allowance for framing and text fields.
    let standard = Router::new()
        .route("/f/raw", get(download::program_download))
        .route("/u/{tok}", get(get_upload_page).post(upload_post))
        .route("/u/{tok}/raw", put(put_upload_raw))
        .route("/u/{tok}/multipart/init", post(post_cap_multipart_init))
        .route(
            "/u/{tok}/multipart/{upload_id}/status",
            get(get_cap_multipart_status),
        )
        .route(
            "/u/{tok}/multipart/{upload_id}/complete",
            post(post_cap_multipart_complete),
        )
        .route(
            "/u/{tok}/multipart/{upload_id}",
            delete(delete_cap_multipart_abort),
        )
        .with_state(state.clone());

    // Raw-body size ceiling (`max_proxied_plaintext_part_bytes() + 64 KiB`) is enforced directly
    // inside `FileTransfers::upload_part` (Axum 0.8 `DefaultBodyLimit` does not wrap `Body`).
    let multipart_part = Router::new()
        .route(
            "/u/{tok}/multipart/{upload_id}/parts/{part_number}",
            put(put_cap_multipart_part),
        )
        .with_state(state);

    (standard, multipart_part)
}

fn apply_interstitial_headers(headers: &mut HeaderMap, csp: &str) {
    if let Ok(v) = HeaderValue::from_str(csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

pub(crate) fn html_error_page(status: StatusCode, title: &str, message: &str) -> Response {
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>myctx - {title}</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:460px;margin:48px auto;padding:0 20px;color:#111;background:#fafafa}}
.card{{background:#fff;border:1px solid #fecaca;border-radius:14px;padding:24px}}
h1{{font-size:1.2rem;margin:0 0 8px;color:#991b1b}}
p{{color:#4b5563;font-size:.95rem;line-height:1.45;margin:0}}
</style>
</head>
<body>
<div class="card">
<h1>{title}</h1>
<p>{msg}</p>
</div>
</body>
</html>"#,
        title = escape_html(title),
        msg = escape_html(message),
    );
    let mut resp = (status, Html(html)).into_response();
    apply_interstitial_headers(
        resp.headers_mut(),
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
    );
    resp
}

fn upload_error_response(err: ServiceError) -> Response {
    err.log_hidden_cause();
    let status = err.status_code();
    let title = match status {
        StatusCode::PAYLOAD_TOO_LARGE => "File too large",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "Unsupported file type",
        StatusCode::CONFLICT => "Upload conflict",
        StatusCode::FORBIDDEN => "Access denied",
        StatusCode::NOT_FOUND => "Not found",
        StatusCode::BAD_REQUEST => "Invalid upload",
        _ => "Upload failed",
    };
    let msg = match &err {
        ServiceError::Database(_) | ServiceError::Io(_) | ServiceError::Internal(_) => {
            "An internal error occurred while saving your file. Please retry.".to_string()
        }
        other => other.to_string(),
    };
    html_error_page(status, title, &msg)
}
