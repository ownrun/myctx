mod download;
mod multipart;
mod page;
#[cfg(test)]
mod tests;
mod upload;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::handler::Handler;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use chrono::{DateTime, Utc};
use myctx_blobs::BlobStore;
use myctx_blobs::registry::StoreRegistry;
use myctx_core::config::Config;
use myctx_core::db::DbPools;
use myctx_core::error::AppError;
use myctx_core::types::CapabilityStore;
use myctx_core::validated::UserId;
use tokio::sync::Semaphore;

use self::download::{
    get_download_interstitial, get_download_raw, head_download_raw, post_download_activate,
};
use self::multipart::{
    delete_cap_multipart_abort, get_cap_multipart_status, post_cap_multipart_complete,
    post_cap_multipart_init, put_cap_multipart_part,
};
use self::page::get_upload_page;
use self::upload::{post_upload_file, put_upload_raw};
use crate::multipart::MultipartUploadService;
use crate::security::escape_html;

pub use self::download::{
    DOWNLOAD_CHUNK_BYTES, DOWNLOAD_IDLE_TIMEOUT, TRANSFER_SEMAPHORE_WAIT, acquire_transfer_permit,
    apply_file_download_headers, build_range_not_satisfiable_response,
    load_legacy_inline_file_bytes, resolve_blob_total_size, streaming_blob_response,
};

/// Multipart framing & form field overhead added on top of `files.max_blob_bytes` (`1 MiB`).
const MULTIPART_OVERHEAD_BYTES: usize = 1_048_576;

/// Shared state for mobile file download (`/f/{tok}`) and upload (`/u/{tok}`) HTTP routes.
#[derive(Clone)]
pub struct FilesState {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub caps: Arc<dyn CapabilityStore>,
    pub blobs: Arc<dyn BlobStore>,
    pub registry: Option<Arc<StoreRegistry>>,
    pub transfer_semaphore: Arc<Semaphore>,
    pub multipart: Arc<MultipartUploadService>,
}

impl FilesState {
    pub fn new(
        config: Arc<Config>,
        pools: DbPools,
        caps: Arc<dyn CapabilityStore>,
        blobs: Arc<dyn BlobStore>,
    ) -> Self {
        let concurrency = config.files.max_concurrent_transfers.max(1);
        let transfer_semaphore = Arc::new(Semaphore::new(concurrency));
        let multipart = Arc::new(MultipartUploadService::new(
            config.clone(),
            pools.clone(),
            None,
            transfer_semaphore.clone(),
        ));
        Self {
            config,
            pools,
            caps,
            blobs,
            registry: None,
            transfer_semaphore,
            multipart,
        }
    }

    /// Construct `FilesState` backed by a concrete [`StoreRegistry`] so `/u/{tok}/multipart/*`,
    /// progressive chunked browser uploads, and per-operation `LocalEncrypted` write locks are
    /// enabled automatically.
    pub fn with_registry(
        config: Arc<Config>,
        pools: DbPools,
        caps: Arc<dyn CapabilityStore>,
        registry: Arc<StoreRegistry>,
    ) -> Self {
        let concurrency = config.files.max_concurrent_transfers.max(1);
        let transfer_semaphore = Arc::new(Semaphore::new(concurrency));
        let multipart = Arc::new(MultipartUploadService::new(
            config.clone(),
            pools.clone(),
            Some(registry.clone()),
            transfer_semaphore.clone(),
        ));
        let blobs: Arc<dyn BlobStore> = registry.clone();
        Self {
            config,
            pools,
            caps,
            blobs,
            registry: Some(registry),
            transfer_semaphore,
            multipart,
        }
    }

    /// Construct `FilesState` reusing a shared [`MultipartUploadService`] (sharing the same
    /// transfer semaphore, store registry write locks, and in-process upload locks with Console
    /// multipart routes and sweeper).
    pub fn with_multipart(
        config: Arc<Config>,
        pools: DbPools,
        caps: Arc<dyn CapabilityStore>,
        blobs: Arc<dyn BlobStore>,
        multipart: Arc<MultipartUploadService>,
    ) -> Self {
        let transfer_semaphore = multipart.transfer_semaphore().clone();
        let registry = multipart.registry().cloned();
        Self {
            config,
            pools,
            caps,
            blobs,
            registry,
            transfer_semaphore,
            multipart,
        }
    }
}

/// Mount all server-owned mobile & programmatic file routes:
/// - `GET /f/{tok}`: unfurler-safe 1-tap interstitial page
/// - `POST /f/{tok}`: human-tap activation setting `lc_dl` cookie + `303` redirect to `/f/{tok}/raw`
/// - `GET` / `HEAD /f/{tok}/raw`: streaming delivery (`Range`/`206` for `blob_dir`; `200` no-`Range` for legacy `BYTEA`)
/// - `GET /u/{tok}`: HTML-escaped 1-file upload page with per-request nonce-CSP JS (progressive multipart for S3)
/// - `POST /u/{tok}`: 2-phase locked streaming multipart upload (bounded `DefaultBodyLimit::max(max_blob_bytes + 1 MiB)`)
/// - `PUT /u/{tok}/raw`: 2-phase locked programmatic raw streaming upload (bounded `DefaultBodyLimit::max(max_blob_bytes + 64 KiB)`, no `Origin`)
/// - `/u/{tok}/multipart/*`: 5 resumable S3 multipart upload endpoints (init, parts, status, complete, abort)
pub fn router(state: Arc<FilesState>) -> Router {
    let (standard, multipart_part) = split_routers(state);
    standard.merge(multipart_part)
}

/// Split file gateway routes into `(standard_routes, multipart_part_route)` so callers such as
/// `server.rs` can attach an extended timeout (`>= max(file_request_timeout_secs, 360)`) to
/// `PUT /u/{tok}/multipart/{upload_id}/parts/{part_number}` without extending non-part routes.
pub fn split_routers(state: Arc<FilesState>) -> (Router, Router) {
    let max_raw_body_bytes =
        usize::try_from(state.config.files.max_blob_bytes).unwrap_or(usize::MAX);
    let max_body_bytes = max_raw_body_bytes.saturating_add(MULTIPART_OVERHEAD_BYTES);
    let upload_post = post_upload_file.layer(DefaultBodyLimit::max(max_body_bytes));
    // Give DefaultBodyLimit 64 KiB headroom above `max_blob_bytes` so `stage_raw_body_stream` /
    // `blobs.put(..., max_bytes)` always observes byte `max_bytes + 1` cleanly and returns 413
    // with zero partial orphan blobs.
    let upload_put_raw = put_upload_raw.layer(DefaultBodyLimit::max(
        max_raw_body_bytes.saturating_add(DOWNLOAD_CHUNK_BYTES),
    ));

    let standard = Router::new()
        .route(
            "/f/{tok}",
            get(get_download_interstitial).post(post_download_activate),
        )
        .route(
            "/f/{tok}/raw",
            get(get_download_raw).head(head_download_raw),
        )
        .route("/f/{tok}/secret", post(download::post_secret_download))
        .route("/u/{tok}", get(get_upload_page).post(upload_post))
        .route("/u/{tok}/raw", put(upload_put_raw))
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
    // inside `MultipartUploadService::upload_part` (Axum 0.8 `DefaultBodyLimit` does not wrap `Body`).
    let multipart_part = Router::new()
        .route(
            "/u/{tok}/multipart/{upload_id}/parts/{part_number}",
            put(put_cap_multipart_part),
        )
        .with_state(state);

    (standard, multipart_part)
}

/// RAII guard reverting an `InFlight` upload capability back to `Idle` on ANY early return,
/// validation error (`413`/`415`), DB failure, or dropped client connection.
struct UploadLockGuard {
    caps: Arc<dyn CapabilityStore>,
    token: String,
    completed: bool,
}

impl UploadLockGuard {
    fn new(caps: Arc<dyn CapabilityStore>, token: String) -> Self {
        Self {
            caps,
            token,
            completed: false,
        }
    }

    fn complete(mut self) {
        self.completed = true;
        self.caps.complete_upload(&self.token);
    }
}

impl Drop for UploadLockGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.caps.revert_upload(&self.token);
        }
    }
}

/// Fail-closed check that `user_id` is still enabled in `mcp.users_ro` AND that the capability
/// was minted at or after `tokens_valid_after`, so emergency revocation or `logout-all`
/// immediately invalidates active `/f/*` and `/u/*` links.
async fn is_cap_user_active(pools: &DbPools, user_id: UserId, issued_at: DateTime<Utc>) -> bool {
    let Ok(Some(user)) = pools.lookup_user_by_id(user_id).await else {
        return false;
    };
    if !user.enabled {
        return false;
    }
    if let Some(cutoff) = user.tokens_valid_after
        && issued_at < cutoff
    {
        return false;
    }
    true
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

fn html_error_page(status: StatusCode, title: &str, message: &str) -> Response {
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

fn upload_error_response(err: AppError) -> Response {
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
        AppError::Database(_) | AppError::Io(_) | AppError::Internal(_) => {
            "An internal error occurred while saving your file. Please retry.".to_string()
        }
        other => other.to_string(),
    };
    html_error_page(status, title, &msg)
}
