use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, State};
use axum::handler::Handler;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::{Stream, StreamExt};
use lifecontext_core::config::Config;
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::AppError;
use lifecontext_core::types::{
    BlobRef, BlobStore, CapabilityStore, DownloadState, UploadState, UploadTarget,
};
use lifecontext_core::validated::UserId;
use serde::Deserialize;
use sqlx::Row;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::io::{ReaderStream, StreamReader};
use uuid::Uuid;

use crate::capability::generate_nonce_128;
use crate::multipart::{
    MultipartCaller, MultipartInitInput, MultipartUploadService, hash_capability_token,
    multipart_error_response,
};
use crate::registry::StoreRegistry;
use crate::security::{
    ParsedRange, build_content_disposition, decode_header_filename, enforce_mime_extension,
    escape_html, extract_and_validate_filename, extract_cookie, format_bytes,
    is_inline_preview_allowed, normalize_and_validate_mime_type, parse_byte_range,
    resolve_upload_mime, sanitize_filename, sniff_mime, verify_same_origin,
};
use crate::upload::{
    CommitUploadParams, MAX_DESCRIPTION_BYTES, MAX_DESCRIPTION_CHARS, MAX_INLINE_BYTEA_BYTES,
    ReplaceMissingBehavior, StagedUpload, commit_staged_upload, verify_upload_preflight,
};

/// Streaming chunk size for HTTP blob downloads (`64 KiB`).
pub const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;

/// Multipart framing & form field overhead added on top of `files.max_blob_bytes` (`1 MiB`).
const MULTIPART_OVERHEAD_BYTES: usize = 1_048_576;

/// Browser cookie name holding the 128-bit download activation nonce.
const DOWNLOAD_COOKIE_NAME: &str = "lc_dl";

/// Shared state for mobile file download (`/f/{tok}`) and upload (`/u/{tok}`) HTTP routes.
#[derive(Clone)]
pub struct FilesState {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub caps: Arc<dyn CapabilityStore>,
    pub blobs: Arc<dyn BlobStore>,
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
            transfer_semaphore,
            multipart,
        }
    }

    /// Construct `FilesState` backed by a concrete [`StoreRegistry`] so `/u/{tok}/multipart/*`
    /// and progressive chunked browser uploads are enabled when `default_store` is S3.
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
        let blobs: Arc<dyn BlobStore> = registry;
        Self {
            config,
            pools,
            caps,
            blobs,
            transfer_semaphore,
            multipart,
        }
    }

    /// Construct `FilesState` reusing a shared [`MultipartUploadService`] (sharing the same
    /// transfer semaphore and in-process upload locks with Console multipart routes and sweeper).
    pub fn with_multipart(
        config: Arc<Config>,
        pools: DbPools,
        caps: Arc<dyn CapabilityStore>,
        blobs: Arc<dyn BlobStore>,
        multipart: Arc<MultipartUploadService>,
    ) -> Self {
        let transfer_semaphore = multipart.transfer_semaphore().clone();
        Self {
            config,
            pools,
            caps,
            blobs,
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

#[derive(Debug, Deserialize, Default)]
struct DownloadRawQuery {
    #[serde(default)]
    dl: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct RawUploadQuery {
    #[serde(default)]
    filename: Option<String>,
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

/// Stream wrapper keeping the concurrency semaphore permit alive until the HTTP body finishes.
pub struct PermitStream<S> {
    pub inner: S,
    pub _permit: OwnedSemaphorePermit,
}

impl<S: Stream + Unpin> Stream for PermitStream<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

// ============================================================================
// Download Routes: GET /f/{tok}, POST /f/{tok}, GET/HEAD /f/{tok}/raw
// ============================================================================

/// `GET /f/{tok}`: Unfurler-safe 1-tap interstitial page.
/// Verifies capability & RLS (non-destructively), omits filename/title/bytes so chat link
/// unfurlers learn nothing sensitive, and offers Open + Download buttons via POST.
const TRANSFER_SEMAPHORE_WAIT: Duration = Duration::from_secs(5);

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

async fn get_download_interstitial(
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
<title>lifecontext - Open File</title>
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
async fn post_download_activate(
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

    let secure_attr = if state
        .config
        .server
        .public_base_url_trimmed()
        .starts_with("https://")
    {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{DOWNLOAD_COOKIE_NAME}={nonce}; Path=/f/{tok}; HttpOnly{secure_attr}; SameSite=Strict; Max-Age=120"
    );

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

async fn get_download_raw(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
    Query(query): Query<DownloadRawQuery>,
    headers: HeaderMap,
) -> Response {
    serve_download_raw(state, tok, query, headers, false).await
}

async fn head_download_raw(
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
        let persisted_size = file_meta
            .external_size_bytes
            .and_then(|v| u64::try_from(v).ok());

        // Zero-call HEAD short-circuit BEFORE acquiring transfer semaphore:
        // RFC 9110 Section 14.2 ignores Range on HEAD and answers from persisted PostgreSQL metadata.
        if is_head && let Some(total_size) = persisted_size {
            let mut resp = StatusCode::OK.into_response();
            apply_file_download_headers(
                resp.headers_mut(),
                &file_meta.filename,
                &file_meta.mime_type,
                inline,
                total_size,
                true,
            );
            tracing::info!(
                file_id = %file_id,
                db_role = %cap.db_role,
                mime_type = %file_meta.mime_type,
                size_bytes = total_size,
                storage = "blob",
                status = 200,
                "served file head"
            );
            return resp;
        }

        let permit = match tokio::time::timeout(
            TRANSFER_SEMAPHORE_WAIT,
            state.transfer_semaphore.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                return AppError::ServiceUnavailable("Server shutting down.".to_string())
                    .into_response();
            }
            Err(_) => {
                return AppError::ServiceUnavailable(
                    "Too many concurrent file transfers; please retry shortly.".to_string(),
                )
                .into_response();
            }
        };

        let expected_sha256 = if file_meta.checksum.trim().is_empty() {
            None
        } else {
            Some(file_meta.checksum.as_str())
        };
        return serve_managed_blob_response(
            &state.blobs,
            &blob_ref,
            &file_meta.filename,
            &file_meta.mime_type,
            inline,
            persisted_size,
            expected_sha256,
            &req_headers,
            is_head,
            permit,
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

        let permit = match tokio::time::timeout(
            TRANSFER_SEMAPHORE_WAIT,
            state.transfer_semaphore.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => {
                return AppError::ServiceUnavailable("Server shutting down.".to_string())
                    .into_response();
            }
            Err(_) => {
                return AppError::ServiceUnavailable(
                    "Too many concurrent file transfers; please retry shortly.".to_string(),
                )
                .into_response();
            }
        };

        let file_tx_ctx = TxContext::read_only(
            cap.user_id,
            cap.scopes.clone(),
            cap.actor.clone(),
            state.pools.file_statement_timeout_ms(),
        );
        let bytes_res = state
            .pools
            .with_file_user_tx(&file_tx_ctx, move |tx| {
                Box::pin(async move {
                    let data: Option<Vec<u8>> = sqlx::query_scalar(
                        "SELECT data FROM vault.files WHERE id = $1 AND archived_at IS NULL AND data IS NOT NULL",
                    )
                    .bind(file_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    Ok(data)
                })
            })
            .await;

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

/// Serve a managed blob (`GET` or `HEAD`) with RFC 9110 Section 14.2 compliance:
/// - `HEAD` ignores any incoming `Range` header, answers from persisted `external_size_bytes`
///   with zero blob-store calls when present (falling back to `stat` only on legacy rows), and
///   always returns `200 OK` with `Content-Length: <total_size>` and `Accept-Ranges: bytes`.
/// - `GET` evaluates `parse_byte_range`, returning `416` without payload calls when unsatisfiable,
///   `206` with `Content-Range` for satisfiable ranges, and `200` for full reads (including
///   authenticated empty `200` for nonzero suffix ranges on 0-byte resources).
#[allow(clippy::too_many_arguments)]
async fn serve_managed_blob_response(
    blobs: &Arc<dyn BlobStore>,
    blob_ref: &BlobRef,
    filename: &str,
    mime_type: &str,
    inline: bool,
    persisted_size: Option<u64>,
    expected_sha256: Option<&str>,
    req_headers: &HeaderMap,
    is_head: bool,
    permit: OwnedSemaphorePermit,
    file_id: uuid::Uuid,
    db_role: &str,
) -> Response {
    let total_size = match persisted_size {
        Some(size) => size,
        None => match blobs.stat(blob_ref).await {
            Ok(Some(m)) => m.size_bytes,
            Ok(None) => {
                return AppError::NotFound("File content not found.".to_string()).into_response();
            }
            Err(err) => return err.into_response(),
        },
    };

    // RFC 9110 Section 14.2: HEAD ignores Range and returns 200 OK with full Content-Length.
    if is_head {
        drop(permit);
        let mut resp = StatusCode::OK.into_response();
        apply_file_download_headers(
            resp.headers_mut(),
            filename,
            mime_type,
            inline,
            total_size,
            true,
        );
        tracing::info!(
            file_id = %file_id,
            db_role = %db_role,
            mime_type = %mime_type,
            size_bytes = total_size,
            storage = "blob",
            status = 200,
            "served file head"
        );
        return resp;
    }

    match parse_byte_range(req_headers, total_size) {
        ParsedRange::Unsatisfiable => {
            drop(permit);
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
        ParsedRange::Satisfiable {
            start,
            end_inclusive,
        } => {
            let content_len = end_inclusive - start + 1;
            let stream = match blobs
                .open_range(
                    blob_ref,
                    start,
                    Some(end_inclusive),
                    persisted_size,
                    expected_sha256,
                )
                .await
            {
                Ok(s) => s,
                Err(err) => return err.into_response(),
            };
            let body_stream = PermitStream {
                inner: ReaderStream::with_capacity(stream.reader, DOWNLOAD_CHUNK_BYTES),
                _permit: permit,
            };
            let mut resp =
                (StatusCode::PARTIAL_CONTENT, Body::from_stream(body_stream)).into_response();
            apply_file_download_headers(
                resp.headers_mut(),
                filename,
                mime_type,
                inline,
                content_len,
                true,
            );
            if let Ok(cr) =
                HeaderValue::from_str(&format!("bytes {start}-{end_inclusive}/{total_size}"))
            {
                resp.headers_mut().insert(header::CONTENT_RANGE, cr);
            }
            tracing::info!(
                file_id = %file_id,
                db_role = %db_role,
                mime_type = %mime_type,
                size_bytes = content_len,
                storage = "blob",
                status = 206,
                "served file range"
            );
            resp
        }
        ParsedRange::None => {
            let stream = match blobs
                .open_range(blob_ref, 0, None, persisted_size, expected_sha256)
                .await
            {
                Ok(s) => s,
                Err(err) => return err.into_response(),
            };
            let body_stream = PermitStream {
                inner: ReaderStream::with_capacity(stream.reader, DOWNLOAD_CHUNK_BYTES),
                _permit: permit,
            };
            let mut resp = (StatusCode::OK, Body::from_stream(body_stream)).into_response();
            apply_file_download_headers(
                resp.headers_mut(),
                filename,
                mime_type,
                inline,
                total_size,
                true,
            );
            tracing::info!(
                file_id = %file_id,
                db_role = %db_role,
                mime_type = %mime_type,
                size_bytes = total_size,
                storage = "blob",
                status = 200,
                "served file"
            );
            resp
        }
    }
}

pub fn apply_file_download_headers(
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

// ============================================================================
// Upload Routes: GET /u/{tok}, POST /u/{tok}, PUT /u/{tok}/raw
// ============================================================================

/// `GET /u/{tok}`: HTML-escaped 1-file mobile upload page with per-request nonce-CSP JS.
async fn get_upload_page(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
) -> Response {
    let Some(cap) = state.caps.get_upload(&tok) else {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "Upload link expired",
            "This upload link is invalid or has expired. Ask your assistant for a new link.",
        );
    };

    if cap.state == UploadState::Consumed {
        return html_error_page(
            StatusCode::GONE,
            "Already uploaded",
            "This upload link has already been used. Ask your assistant for a new link to attach another file.",
        );
    }

    if !is_cap_user_active(&state.pools, cap.user_id, cap.issued_at).await {
        return html_error_page(
            StatusCode::NOT_FOUND,
            "Upload link expired",
            "This upload link is invalid or has expired. Ask your assistant for a new link.",
        );
    }

    // Re-verify active parent item, write access (`access_level >= 2`), and vault privileges
    // under SET LOCAL ROLE (`run_user_tx` also enforces `mcp.users_ro.enabled = TRUE`; omit private
    // title/space/description from unauthenticated GET HTML so link unfurlers learn nothing).
    let tx_ctx = TxContext::read_only(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        state.pools.default_statement_timeout_ms(),
    );
    let item_id = cap.item_id;
    let replace_file_id = cap.target.replace_file_id();
    let item_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                verify_upload_preflight(
                    tx,
                    item_id,
                    replace_file_id,
                    ReplaceMissingBehavior::Conflict,
                )
                .await
            })
        })
        .await;

    match item_res {
        Ok(_) => {}
        Err(AppError::NotFound(_)) => {
            return html_error_page(
                StatusCode::NOT_FOUND,
                "Item unavailable",
                "The target item is archived or no longer accessible.",
            );
        }
        Err(err) => return upload_error_response(err),
    }

    let script_nonce = generate_nonce_128();
    let max_bytes = state.config.files.max_blob_bytes;
    let max_label = format_bytes(max_bytes);
    let remaining_mins = (cap.expires_at - Utc::now()).num_minutes().max(1);
    let multipart_enabled = state.multipart.is_s3_default_store();
    let upload_cutoff_bytes = state.multipart.default_upload_cutoff_bytes();
    let strict_mime = state.config.files.multipart_strict_mime_allowlist;

    let escaped_tok = escape_html(&tok);

    let replace_notice = match cap.target {
        UploadTarget::ReplaceExisting { .. } => {
            r#"<div class="notice">Replacing an existing attachment (the previous file stays archived).</div>"#
        }
        UploadTarget::AttachNew => "",
    };

    let (accept_attr, format_hint) = if multipart_enabled && !strict_mime {
        ("", "resumable chunked uploads enabled for large files")
    } else {
        (
            r#" accept="application/pdf,image/*""#,
            "PDF, JPEG, PNG, GIF, WebP, HEIC",
        )
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>lifecontext - Upload File</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:480px;margin:32px auto;padding:0 18px;color:#111;background:#fafafa}}
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:14px;padding:22px;box-shadow:0 1px 3px rgba(0,0,0,.05)}}
h1{{font-size:1.2rem;margin:0 0 6px}}
.meta{{color:#4b5563;font-size:.9rem;margin:0 0 16px}}
.notice{{background:#fffbeb;border:1px solid #fde68a;color:#92400e;border-radius:8px;padding:10px 12px;font-size:.88rem;margin-bottom:16px}}
label{{display:block;font-size:.88rem;font-weight:600;margin:12px 0 6px}}
input[type=file],input[type=text]{{width:100%;box-sizing:border-box;padding:10px;border:1px solid #d1d5db;border-radius:8px;font-size:1rem;background:#fff}}
button{{width:100%;margin-top:18px;font-size:1rem;font-weight:600;padding:13px;border-radius:10px;border:none;background:#111827;color:#fff;cursor:pointer}}
button:disabled{{opacity:.55;cursor:not-allowed}}
.hint{{font-size:.82rem;color:#6b7280;margin-top:8px}}
.err{{color:#b91c1c;font-size:.9rem;margin-top:10px;display:none}}
.mp-panel{{display:none;margin-top:16px;padding:14px;border:1px solid #e5e7eb;border-radius:10px;background:#f9fafb}}
.mp-track{{width:100%;height:10px;background:#e5e7eb;border-radius:999px;overflow:hidden;margin:8px 0}}
.mp-bar{{height:100%;width:0%;background:#111827;transition:width .15s ease}}
.mp-status{{font-size:.86rem;color:#374151;margin:0 0 10px}}
.mp-actions{{display:flex;gap:8px}}
.mp-actions button{{margin-top:0;padding:9px 12px;font-size:.9rem}}
.mp-secondary{{background:#f3f4f6;color:#111827;border:1px solid #d1d5db}}
.mp-danger{{background:#fee2e2;color:#991b1b;border:1px solid #fecaca}}
.mp-done{{display:none;margin-top:14px;padding:14px;border:1px solid #d1fae5;border-radius:10px;background:#ecfdf5;color:#065f46;font-size:.9rem;line-height:1.5}}
code{{font-family:ui-monospace,SFMono-Regular,monospace;font-size:.84rem}}
</style>
</head>
<body>
<div class="card">
<h1>Attach File</h1>
<p class="meta">Protected upload link &middot; Expires in ~{remaining_mins} min<br>Max {max_label} ({format_hint})</p>
{replace_notice}
<form id="upload-form" method="POST" action="/u/{escaped_tok}" enctype="multipart/form-data">
<label for="file-input">File</label>
<input id="file-input" type="file" name="file"{accept_attr} required>
<label for="desc-input">Description (optional)</label>
<input id="desc-input" type="text" name="description" value="" maxlength="{MAX_DESCRIPTION_CHARS}" placeholder="e.g. Bio page scan">
<div id="client-err" class="err"></div>
<button id="submit-btn" type="submit">Upload File</button>
<div id="mp-panel" class="mp-panel">
<div id="mp-status" class="mp-status">Preparing upload...</div>
<div class="mp-track"><div id="mp-bar" class="mp-bar"></div></div>
<div class="mp-actions">
<button id="mp-pause" type="button" class="mp-secondary">Pause</button>
<button id="mp-cancel" type="button" class="mp-danger">Cancel</button>
</div>
</div>
<div id="mp-done" class="mp-done"></div>
<p class="hint">Uploads stream directly to your lifecontext server.</p>
</form>
</div>
<script nonce="{script_nonce}">
(function(){{
  var maxBytes = {max_bytes};
  var multipartEnabled = {multipart_enabled};
  var uploadCutoffBytes = {upload_cutoff_bytes};
  var form = document.getElementById('upload-form');
  var baseUrl = form.getAttribute('action');
  var input = document.getElementById('file-input');
  var descInput = document.getElementById('desc-input');
  var btn = document.getElementById('submit-btn');
  var err = document.getElementById('client-err');
  var mpPanel = document.getElementById('mp-panel');
  var mpStatus = document.getElementById('mp-status');
  var mpBar = document.getElementById('mp-bar');
  var mpPause = document.getElementById('mp-pause');
  var mpCancel = document.getElementById('mp-cancel');
  var mpDone = document.getElementById('mp-done');
  var session = null;
  var paused = false;
  var cancelled = false;
  var runSeq = 0;
  var activeController = null;
  var storageKey = 'lifecontext.cap.multipart:' + baseUrl;

  function loadStored(){{
    try {{
      var raw = window.sessionStorage && window.sessionStorage.getItem(storageKey);
      if (!raw) return null;
      var obj = JSON.parse(raw);
      return obj && obj.upload_id ? obj : null;
    }} catch (_) {{ return null; }}
  }}
  function saveStored(rec){{
    try {{ if (window.sessionStorage) window.sessionStorage.setItem(storageKey, JSON.stringify(rec)); }} catch (_) {{}}
  }}
  function clearStored(){{
    try {{ if (window.sessionStorage) window.sessionStorage.removeItem(storageKey); }} catch (_) {{}}
  }}
  function showErr(msg){{ err.textContent = msg; err.style.display = msg ? 'block' : 'none'; }}
  function fmtBytes(n){{
    if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GiB';
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MiB';
    if (n >= 1024) return (n / 1024).toFixed(1) + ' KiB';
    return n + ' B';
  }}
  function setProgress(uploaded, total, label){{
    var pct = total > 0 ? Math.min(100, Math.round((uploaded / total) * 100)) : 0;
    mpBar.style.width = pct + '%';
    mpStatus.textContent = label + ' (' + pct + '% - ' + fmtBytes(uploaded) + ' / ' + fmtBytes(total) + ')';
  }}
  function sleep(ms){{ return new Promise(function(r){{ setTimeout(r, ms); }}); }}
  function retryDelayMs(attempt, retryAfter){{
    var jitter = Math.floor(Math.random() * 500);
    if (retryAfter) {{
      var s = parseFloat(retryAfter);
      if (isFinite(s) && s >= 0) return Math.min(30000, Math.round(s * 1000)) + jitter;
    }}
    return Math.min(16000, 1000 * Math.pow(2, attempt)) + jitter;
  }}
  function isRetryableStatus(st){{
    return st === 408 || st === 429 || st === 502 || st === 503 || st === 504;
  }}
  function readErrMsg(data, fallback){{
    if (data && data.error && data.error.message) return data.error.message;
    if (data && data.message) return data.message;
    return fallback;
  }}

  async function waitStatusReady(uploadId, seq){{
    for (var poll = 0; poll < 6; poll++) {{
      if (paused || cancelled || seq !== runSeq) return null;
      var r = await fetch(baseUrl + '/multipart/' + uploadId + '/status');
      if (seq !== runSeq) return null;
      var d = await r.json().catch(function(){{ return {{}}; }});
      if (!r.ok) return {{ ok: false, status: r.status, data: d }};
      if (!d.in_flight_part) return {{ ok: true, data: d }};
      mpStatus.textContent = 'Waiting for previous part attempt to finish...';
      await sleep(retryDelayMs(poll, null));
    }}
    return null;
  }}

  async function runMultipart(file){{
    var seq = ++runSeq;
    showErr('');
    paused = false;
    cancelled = false;
    btn.disabled = true;
    input.disabled = true;
    descInput.disabled = true;
    mpPanel.style.display = 'block';
    mpDone.style.display = 'none';
    mpPause.disabled = false;
    mpPause.textContent = 'Pause';
    mpCancel.disabled = false;

    try {{
      if (!session) {{
        var saved = loadStored();
        if (saved && saved.filename === file.name && saved.size === file.size && saved.lastModified === file.lastModified) {{
          session = {{
            file: file,
            uploadId: saved.upload_id,
            partSize: saved.part_size_bytes,
            totalParts: saved.total_parts,
            nextPart: 1
          }};
        }}
      }}

      if (session) {{
        mpStatus.textContent = 'Checking upload progress...';
        var stResp = await fetch(baseUrl + '/multipart/' + session.uploadId + '/status');
        if (seq !== runSeq) return;
        var stData = await stResp.json().catch(function(){{ return {{}}; }});
        if (!stResp.ok) {{
          if (stResp.status === 404 || stResp.status === 410) {{
            clearStored();
            session = null;
          }} else {{
            throw new Error(readErrMsg(stData, 'Failed checking upload status (' + stResp.status + '). Tap Resume to retry.'));
          }}
        }} else if (stData.status === 'aborted' || stData.status === 'abort_requested') {{
          clearStored();
          session = null;
        }} else {{
          session.partSize = stData.part_size_bytes || session.partSize;
          session.totalParts = stData.total_parts || session.totalParts;
          session.nextPart = stData.next_part_number || session.nextPart;
        }}
      }}

      if (!session) {{
        mpStatus.textContent = 'Initializing resumable upload...';
        var initResp = await fetch(baseUrl + '/multipart/init', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{
            filename: file.name,
            total_size_bytes: file.size,
            description: descInput.value || '',
            mime_type: file.type || null
          }})
        }});
        if (seq !== runSeq) return;
        var initData = await initResp.json().catch(function(){{ return {{}}; }});
        if (!initResp.ok) {{
          throw new Error(readErrMsg(initData, 'Failed to initialize upload (' + initResp.status + ').'));
        }}
        session = {{
          file: file,
          uploadId: initData.upload_id,
          partSize: initData.part_size_bytes,
          totalParts: initData.total_parts,
          nextPart: initData.next_part_number || 1
        }};
        saveStored({{
          upload_id: initData.upload_id,
          filename: file.name,
          size: file.size,
          lastModified: file.lastModified,
          part_size_bytes: initData.part_size_bytes,
          total_parts: initData.total_parts
        }});
      }}

      while (session.nextPart <= session.totalParts) {{
        if (paused || cancelled || seq !== runSeq) return;
        var partNum = session.nextPart;
        var start = (partNum - 1) * session.partSize;
        var end = Math.min(session.file.size, start + session.partSize);
        var blob = session.file.slice(start, end);
        var uploadedBefore = start;
        setProgress(uploadedBefore, session.file.size, 'Uploading part ' + partNum + ' of ' + session.totalParts);

        var attempts = 0;
        while (true) {{
          if (paused || cancelled || seq !== runSeq) return;
          activeController = new AbortController();
          var partResp;
          try {{
            partResp = await fetch(baseUrl + '/multipart/' + session.uploadId + '/parts/' + partNum, {{
              method: 'PUT',
              headers: {{ 'Content-Type': 'application/octet-stream' }},
              body: blob,
              signal: activeController.signal
            }});
          }} catch (netErr) {{
            if (paused || cancelled || seq !== runSeq) return;
            attempts += 1;
            if (attempts >= 5) throw new Error('Network error uploading part ' + partNum + '. Tap Resume to retry.');
            mpStatus.textContent = 'Connection interrupted on part ' + partNum + '; retrying...';
            await sleep(retryDelayMs(attempts - 1, null));
            continue;
          }} finally {{
            activeController = null;
          }}
          if (seq !== runSeq) return;

          var partData = await partResp.json().catch(function(){{ return {{}}; }});
          if (partResp.ok) {{
            session.nextPart = partData.next_part_number || (partNum + 1);
            setProgress(partData.uploaded_bytes || end, session.file.size, 'Uploaded part ' + partNum + ' of ' + session.totalParts);
            break;
          }}
          if (partResp.status === 409 && partData.code === 'PART_ALREADY_UPLOADED' && partData.next_part_number) {{
            session.nextPart = partData.next_part_number;
            break;
          }}
          var retryLease = partResp.status === 408 || (partResp.status === 409 && (partData.code === 'PART_IN_FLIGHT' || partData.code === 'LEASE_EXPIRED'));
          if ((isRetryableStatus(partResp.status) || retryLease) && attempts < 5) {{
            attempts += 1;
            mpStatus.textContent = 'Server busy on part ' + partNum + '; retrying...';
            await sleep(retryDelayMs(attempts - 1, partResp.headers.get('Retry-After')));
            if (retryLease) {{
              var synced = await waitStatusReady(session.uploadId, seq);
              if (seq !== runSeq) return;
              if (synced && synced.ok && synced.data.next_part_number && synced.data.next_part_number > partNum) {{
                session.nextPart = synced.data.next_part_number;
                break;
              }}
            }}
            continue;
          }}
          if (partResp.status === 404 || partResp.status === 410 || partResp.status === 415 || partResp.status === 422) {{
            clearStored();
            session = null;
          }}
          throw new Error(readErrMsg(partData, 'Part ' + partNum + ' upload failed (' + partResp.status + ').'));
        }}
      }}

      if (paused || cancelled || seq !== runSeq) return;
      mpPause.disabled = true;
      mpCancel.disabled = true;
      mpStatus.textContent = 'Finalizing encrypted upload...';
      var compAttempts = 0;
      var compData = null;
      while (true) {{
        if (cancelled || seq !== runSeq) return;
        var compResp = await fetch(baseUrl + '/multipart/' + session.uploadId + '/complete', {{ method: 'POST' }});
        if (seq !== runSeq) return;
        compData = await compResp.json().catch(function(){{ return {{}}; }});
        if (compResp.ok) break;
        if (isRetryableStatus(compResp.status) && compAttempts < 5) {{
          compAttempts += 1;
          mpStatus.textContent = 'Finalizing temporarily busy; retrying...';
          await sleep(retryDelayMs(compAttempts - 1, compResp.headers.get('Retry-After')));
          continue;
        }}
        if (compResp.status === 404 || compResp.status === 410 || compResp.status === 422) {{
          clearStored();
          session = null;
        }}
        throw new Error(readErrMsg(compData, 'Failed completing upload (' + compResp.status + ').'));
      }}

      clearStored();
      mpBar.style.width = '100%';
      mpStatus.textContent = 'Upload complete.';
      mpPanel.style.display = 'none';
      btn.style.display = 'none';
      mpDone.textContent = 'Upload complete: ' + (compData.filename || file.name) + ' (' + fmtBytes(compData.size_bytes || file.size) + ', ID ' + (compData.file_id || '') + '). You can close this tab.';
      mpDone.style.display = 'block';
      session = null;
    }} catch (e) {{
      if (paused || cancelled || seq !== runSeq) return;
      showErr(e && e.message ? e.message : 'Upload failed.');
      if (session) {{
        paused = true;
        mpPause.disabled = false;
        mpPause.textContent = 'Resume';
        mpCancel.disabled = false;
      }} else {{
        mpPanel.style.display = 'none';
        btn.disabled = false;
        btn.textContent = 'Upload File';
        input.disabled = false;
        descInput.disabled = false;
      }}
    }}
  }}

  mpPause.addEventListener('click', function(){{
    if (!session) return;
    if (!paused) {{
      paused = true;
      runSeq += 1;
      if (activeController) activeController.abort();
      mpPause.textContent = 'Resume';
      mpStatus.textContent = 'Upload paused at part ' + session.nextPart + ' of ' + session.totalParts + '.';
    }} else {{
      paused = false;
      mpPause.textContent = 'Pause';
      runMultipart(session.file);
    }}
  }});

  mpCancel.addEventListener('click', async function(){{
    cancelled = true;
    paused = false;
    runSeq += 1;
    if (activeController) activeController.abort();
    var cur = session;
    session = null;
    clearStored();
    if (cur) {{
      try {{ await fetch(baseUrl + '/multipart/' + cur.uploadId, {{ method: 'DELETE' }}); }} catch (_) {{}}
    }}
    mpPanel.style.display = 'none';
    mpBar.style.width = '0%';
    showErr('Upload cancelled.');
    btn.disabled = false;
    btn.textContent = 'Upload File';
    input.disabled = false;
    descInput.disabled = false;
  }});

  input.addEventListener('change', function(){{
    var f = input.files && input.files[0];
    if (f && f.size > maxBytes) {{
      showErr('File is too large (max {max_label}).');
      btn.disabled = true;
    }} else {{
      showErr('');
      btn.disabled = false;
    }}
  }});

  form.addEventListener('submit', function(e){{
    var f = input.files && input.files[0];
    if (!f) {{ e.preventDefault(); showErr('Please select a file.'); return; }}
    if (f.size > maxBytes) {{ e.preventDefault(); showErr('File is too large (max {max_label}).'); return; }}
    if (multipartEnabled && f.size > uploadCutoffBytes) {{
      e.preventDefault();
      runMultipart(f);
      return;
    }}
    btn.disabled = true;
    btn.textContent = 'Uploading...';
  }});
}})();
</script>
</body>
</html>"#
    );

    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{script_nonce}'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'"
    );
    let mut resp = (StatusCode::OK, Html(html)).into_response();
    apply_interstitial_headers(resp.headers_mut(), &csp);
    resp
}

/// `POST /u/{tok}`: 2-phase locked streaming multipart upload (1 file max, O(1) RAM for `blob_dir`).
async fn post_upload_file(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
    headers: HeaderMap,
    mut multipart: Multipart,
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

    let _permit = match tokio::time::timeout(
        TRANSFER_SEMAPHORE_WAIT,
        state.transfer_semaphore.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            return html_error_page(
                StatusCode::SERVICE_UNAVAILABLE,
                "Server busy",
                "The server is shutting down. Please retry shortly.",
            );
        }
        Err(_) => {
            return html_error_page(
                StatusCode::SERVICE_UNAVAILABLE,
                "Server busy",
                "Too many concurrent uploads in progress. Please retry shortly.",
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

    // Pre-flight RLS, item write access (`my_item_access >= 2`), and vault privilege check
    // BEFORE reading multipart bytes or writing to BlobStore::put (prevents orphan blobs on demotion).
    let preflight_ctx = TxContext::read_only(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        state.pools.default_statement_timeout_ms(),
    );
    let item_id = cap.item_id;
    let replace_file_id = cap.target.replace_file_id();
    let preflight = state
        .pools
        .with_user_tx(&preflight_ctx, move |tx| {
            Box::pin(async move {
                let _ = verify_upload_preflight(
                    tx,
                    item_id,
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
    let max_bytes = state.config.files.max_blob_bytes;
    let inline_threshold = state
        .config
        .files
        .inline_threshold_bytes
        .min(MAX_INLINE_BYTEA_BYTES)
        .min(max_bytes);

    let mut description_override: Option<String> = None;
    let mut uploaded: Option<(String, crate::security::SniffedMime, StagedUpload)> = None;

    loop {
        let next_field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(err) => {
                return upload_error_response(AppError::BadRequest(format!(
                    "Invalid multipart upload stream: {err}"
                )));
            }
        };

        let field_name = next_field.name().unwrap_or("").to_string();
        if field_name == "description" {
            if description_override.is_some() {
                return upload_error_response(AppError::BadRequest(
                    "Duplicate description field in upload.".to_string(),
                ));
            }
            match read_bounded_field_text(next_field, MAX_DESCRIPTION_BYTES).await {
                Ok(text) => {
                    let trimmed: String = text.trim().chars().take(MAX_DESCRIPTION_CHARS).collect();
                    description_override = Some(trimmed);
                }
                Err(err) => return upload_error_response(err),
            }
            continue;
        }

        if field_name != "file" {
            return upload_error_response(AppError::BadRequest(
                "Unexpected form field in upload.".to_string(),
            ));
        }

        if uploaded.is_some() {
            return upload_error_response(AppError::BadRequest(
                "Only one file may be uploaded per link.".to_string(),
            ));
        }

        let raw_filename = next_field.file_name().unwrap_or("").to_string();
        let mut field = next_field;

        // Read >= 12 bytes to sniff magic bytes before buffering/writing
        let mut prefix = Vec::with_capacity(64);
        let mut hit_eof = false;
        while prefix.len() < 12 {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    if (prefix.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
                        return upload_error_response(AppError::PayloadTooLarge(format!(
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
                Err(err) => {
                    return upload_error_response(AppError::BadRequest(format!(
                        "Upload stream interrupted: {err}"
                    )));
                }
            }
        }

        if prefix.is_empty() {
            return upload_error_response(AppError::BadRequest(
                "Uploaded file is empty.".to_string(),
            ));
        }

        let Some(sniffed) = sniff_mime(&prefix) else {
            return upload_error_response(AppError::UnsupportedMediaType(
                "Unsupported file type. Allowed formats: PDF, JPEG, PNG, GIF, WebP, HEIC."
                    .to_string(),
            ));
        };
        let filename = enforce_mime_extension(
            &sanitize_filename(&raw_filename, sniffed.mime),
            sniffed.mime,
        );

        let staged = match stage_upload_stream(
            &state.blobs,
            prefix,
            hit_eof,
            field,
            inline_threshold,
            max_bytes,
        )
        .await
        {
            Ok(s) => s,
            Err(err) => return upload_error_response(err),
        };

        uploaded = Some((filename, sniffed, staged));
    }

    let Some((filename, sniffed, staged)) = uploaded else {
        return upload_error_response(AppError::BadRequest(
            "No file was included in the upload.".to_string(),
        ));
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
            item_id,
            filename: filename.clone(),
            description: final_description,
            mime_type: sniffed.mime.to_string(),
            allow_db_mime_autodetect: sniffed.db_auto_detectable,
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
        item_id = %result.item_id,
        db_role = %cap.db_role,
        mime_type = %result.mime_type,
        size_bytes = result.size_bytes,
        storage = ?result.storage,
        "uploaded file"
    );

    let escaped_name = escape_html(&result.filename);
    let escaped_mime = escape_html(&result.mime_type);
    let attached_target_html = if cap.item_title.trim().is_empty() {
        format!("item <code>{}</code>", result.item_id)
    } else {
        format!("<strong>{}</strong>", escape_html(&cap.item_title))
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
<title>lifecontext - Upload Complete</title>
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
async fn put_upload_raw(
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
            .take(MAX_DESCRIPTION_CHARS)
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

    // Pre-flight RLS, item write access (`my_item_access >= 2`), vault privileges, and
    // optional `replace_file_id` check BEFORE reading request bytes or writing to BlobStore::put.
    let preflight_ctx = TxContext::read_only(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        state.pools.default_statement_timeout_ms(),
    );
    let item_id = cap.item_id;
    let replace_file_id = cap.target.replace_file_id();
    let preflight = state
        .pools
        .with_user_tx(&preflight_ctx, move |tx| {
            Box::pin(async move {
                let _ = verify_upload_preflight(
                    tx,
                    item_id,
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

    let max_bytes = state.config.files.max_blob_bytes;
    let inline_threshold = state
        .config
        .files
        .inline_threshold_bytes
        .min(MAX_INLINE_BYTEA_BYTES)
        .min(max_bytes);

    let (resolved_mime, staged) = match stage_raw_body_stream(
        &state.blobs,
        body,
        explicit_mime.as_deref(),
        inline_threshold,
        max_bytes,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => return err.into_response(),
    };

    let final_description = description_override.unwrap_or_else(|| {
        cap.description
            .trim()
            .chars()
            .take(MAX_DESCRIPTION_CHARS)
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
            item_id,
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
        item_id = %result.item_id,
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

// ============================================================================
// Resumable Multipart Capability Routes: /u/{tok}/multipart/*
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapMultipartInitRequest {
    filename: String,
    total_size_bytes: u64,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    expected_sha256: Option<String>,
}

/// CSRF verification for `/u/{tok}/multipart/*`:
/// - Browser requests carrying `Origin` must strictly match `public_base_url` via `verify_same_origin`.
/// - Browser requests sending `Sec-Fetch-Site` without `Origin` must be `same-origin` or `none`.
/// - Programmatic CLI clients sending neither `Origin` nor `Sec-Fetch-Site` are permitted.
fn verify_capability_multipart_origin(headers: &HeaderMap, public_base_url: &str) -> bool {
    if headers.contains_key(header::ORIGIN) {
        return verify_same_origin(headers, public_base_url);
    }
    if let Some(sfs_val) = headers.get("sec-fetch-site") {
        let Ok(sfs) = sfs_val.to_str() else {
            return false;
        };
        let trimmed = sfs.trim();
        return trimmed.eq_ignore_ascii_case("same-origin") || trimmed.eq_ignore_ascii_case("none");
    }
    true
}

fn apply_json_security_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

/// `POST /u/{tok}/multipart/init`: reserve `UploadCap`, bind target/caller strictly from `cap`,
/// create durable `mcp.blob_uploads` session + S3 MPU, and consume `UploadCap` once `open`.
async fn post_cap_multipart_init(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
    headers: HeaderMap,
    Json(req): Json<CapMultipartInitRequest>,
) -> Response {
    if !verify_capability_multipart_origin(&headers, state.config.server.public_base_url_trimmed())
    {
        return AppError::Forbidden(
            "Cross-origin requests are not allowed on upload endpoints.".to_string(),
        )
        .into_response();
    }

    let cap = match state.caps.try_begin_upload(&tok) {
        Ok(c) => c,
        Err(err) => return multipart_error_response(err),
    };
    let guard = UploadLockGuard::new(state.caps.clone(), tok.clone());

    if state.multipart.is_s3_default_store()
        && !is_cap_user_active(&state.pools, cap.user_id, cap.issued_at).await
    {
        return multipart_error_response(AppError::NotFound(
            "Upload link is invalid or expired.".to_string(),
        ));
    }

    let caller = MultipartCaller {
        user_id: cap.user_id,
        username: cap.db_role.clone(),
        actor: cap.actor.clone(),
        scopes: cap.scopes.clone(),
        capability_token_hash: Some(hash_capability_token(&tok)),
    };
    let description = req.description.unwrap_or_else(|| cap.description.clone());
    let reason = if cap.reason.trim().is_empty() {
        "Multipart capability upload".to_string()
    } else {
        cap.reason.clone()
    };

    match state
        .multipart
        .init_upload(
            &caller,
            MultipartInitInput {
                item_id: cap.item_id,
                filename: req.filename,
                description,
                declared_mime_type: req.mime_type,
                total_size_bytes: req.total_size_bytes,
                expected_sha256: req.expected_sha256,
                replace_file_id: cap.target.replace_file_id(),
                reason,
            },
        )
        .await
    {
        Ok(init_resp) => {
            // Session is now durable in PostgreSQL (`status = 'open'`) -> consume UploadCap.
            guard.complete();
            let mut resp = (StatusCode::CREATED, Json(init_resp)).into_response();
            apply_json_security_headers(resp.headers_mut());
            resp
        }
        Err(err) => {
            // Guard drop reverts UploadCap back to Idle so caller can retry init cleanly.
            multipart_error_response(err)
        }
    }
}

/// `PUT /u/{tok}/multipart/{upload_id}/parts/{part_number}`: stream-encrypt and upload one part.
async fn put_cap_multipart_part(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id, part_number)): Path<(String, Uuid, u32)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if !verify_capability_multipart_origin(&headers, state.config.server.public_base_url_trimmed())
    {
        return AppError::Forbidden(
            "Cross-origin requests are not allowed on upload endpoints.".to_string(),
        )
        .into_response();
    }

    let caller = match state
        .multipart
        .authenticate_capability_session(&tok, upload_id)
        .await
    {
        Ok(c) => c,
        Err(err) => return multipart_error_response(err),
    };

    match state
        .multipart
        .upload_part(&caller, upload_id, part_number, body)
        .await
    {
        Ok(part_resp) => {
            let mut resp = (StatusCode::OK, Json(part_resp)).into_response();
            apply_json_security_headers(resp.headers_mut());
            resp
        }
        Err(err) => multipart_error_response(err),
    }
}

/// `GET /u/{tok}/multipart/{upload_id}/status`: inspect resumable upload cursor & state.
async fn get_cap_multipart_status(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> Response {
    if !verify_capability_multipart_origin(&headers, state.config.server.public_base_url_trimmed())
    {
        return AppError::Forbidden(
            "Cross-origin requests are not allowed on upload endpoints.".to_string(),
        )
        .into_response();
    }

    let caller = match state
        .multipart
        .authenticate_capability_session(&tok, upload_id)
        .await
    {
        Ok(c) => c,
        Err(err) => return multipart_error_response(err),
    };

    match state.multipart.get_status(&caller, upload_id).await {
        Ok(status_resp) => {
            let mut resp = (StatusCode::OK, Json(status_resp)).into_response();
            apply_json_security_headers(resp.headers_mut());
            resp
        }
        Err(err) => multipart_error_response(err),
    }
}

/// `POST /u/{tok}/multipart/{upload_id}/complete`: finalize S3 MPU and publish into `vault.files`.
async fn post_cap_multipart_complete(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> Response {
    if !verify_capability_multipart_origin(&headers, state.config.server.public_base_url_trimmed())
    {
        return AppError::Forbidden(
            "Cross-origin requests are not allowed on upload endpoints.".to_string(),
        )
        .into_response();
    }

    let caller = match state
        .multipart
        .authenticate_capability_session(&tok, upload_id)
        .await
    {
        Ok(c) => c,
        Err(err) => return multipart_error_response(err),
    };

    match state.multipart.complete_upload(&caller, upload_id).await {
        Ok((status, result)) => {
            let mut resp = (status, Json(result)).into_response();
            apply_json_security_headers(resp.headers_mut());
            resp
        }
        Err(err) => multipart_error_response(err),
    }
}

/// `DELETE /u/{tok}/multipart/{upload_id}`: abort an open/initializing multipart upload.
async fn delete_cap_multipart_abort(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> Response {
    if !verify_capability_multipart_origin(&headers, state.config.server.public_base_url_trimmed())
    {
        return AppError::Forbidden(
            "Cross-origin requests are not allowed on upload endpoints.".to_string(),
        )
        .into_response();
    }

    let caller = match state
        .multipart
        .authenticate_capability_session(&tok, upload_id)
        .await
    {
        Ok(c) => c,
        Err(err) => return multipart_error_response(err),
    };

    match state.multipart.abort_upload(&caller, upload_id).await {
        Ok(status) => {
            let mut resp = status.into_response();
            apply_json_security_headers(resp.headers_mut());
            resp
        }
        Err(err) => multipart_error_response(err),
    }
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
async fn stage_raw_body_stream(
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

    let tail = stream.map(move |item| {
        item.map_err(|axum_err| {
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
            Err(put_err)
        }
    }
}

/// Stream a multipart file field into either `BlobStore::put` (O(1) RAM via `tokio::io::duplex`)
/// or an inline `Vec<u8>` buffer when `inline_threshold > 0` and size stays within threshold.
async fn stage_upload_stream(
    blobs: &Arc<dyn BlobStore>,
    mut prefix: Vec<u8>,
    hit_eof: bool,
    mut field: axum::extract::multipart::Field<'_>,
    inline_threshold: u64,
    max_bytes: u64,
) -> Result<StagedUpload, AppError> {
    // Fast inline path if enabled and prefix is still within inline_threshold
    if inline_threshold > 0 && (prefix.len() as u64) <= inline_threshold {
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
                        // Exceeded inline threshold -> spill prefix + current chunk + rest to BlobStore
                        return spill_to_blob_store(blobs, prefix, Some(chunk), field, max_bytes)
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
                Err(err) => {
                    return Err(AppError::BadRequest(format!(
                        "Upload stream interrupted: {err}"
                    )));
                }
            }
        }
    }

    // Default O(1) RAM streaming path straight to BlobStore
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

    spill_to_blob_store(blobs, prefix, None, field, max_bytes).await
}

async fn spill_to_blob_store(
    blobs: &Arc<dyn BlobStore>,
    prefix: Vec<u8>,
    extra_chunk: Option<Bytes>,
    mut field: axum::extract::multipart::Field<'_>,
    max_bytes: u64,
) -> Result<StagedUpload, AppError> {
    let (mut writer, reader) = tokio::io::duplex(DOWNLOAD_CHUNK_BYTES);
    let put_fut = blobs.put(Box::pin(reader), max_bytes);

    let pump_fut = async move {
        if writer.write_all(&prefix).await.is_err() {
            return Ok::<(), AppError>(());
        }
        if let Some(chunk) = extra_chunk
            && writer.write_all(&chunk).await.is_err()
        {
            return Ok(());
        }
        while let Some(chunk) = field
            .chunk()
            .await
            .map_err(|e| AppError::BadRequest(format!("Upload stream interrupted: {e}")))?
        {
            if writer.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
        Ok(())
    };

    let (pump_res, put_res) = tokio::join!(pump_fut, put_fut);
    // Surface BlobStore errors (e.g. PayloadTooLarge) first, then stream interruption errors.
    let put = put_res?;
    pump_res?;
    Ok(StagedUpload::Blob {
        blob_ref: put.blob_ref,
        sha256_hex: put.sha256_hex,
        size_bytes: put.size_bytes,
    })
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
<title>lifecontext - {title}</title>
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

/// Read a small multipart text field chunk-by-chunk with a hard byte cap to prevent OOM DoS.
async fn read_bounded_field_text(
    mut field: axum::extract::multipart::Field<'_>,
    max_bytes: usize,
) -> Result<String, AppError> {
    let mut buf = Vec::new();
    while let Some(chunk) = field
        .chunk()
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid form field: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AppError::PayloadTooLarge(format!(
                "Form field exceeds maximum allowed size of {max_bytes} bytes."
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|_| AppError::BadRequest("Form field must be valid UTF-8.".to_string()))
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use axum::extract::FromRequest;
    use axum::http::Request;
    use uuid::Uuid;

    use super::*;

    async fn extract_first_field_text(
        body_value: &str,
        max_bytes: usize,
    ) -> anyhow::Result<Result<String, AppError>> {
        let boundary = "BOUNDARY123";
        let payload = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"description\"\r\n\r\n{body_value}\r\n--{boundary}--\r\n"
        );
        let req = Request::builder()
            .method("POST")
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(payload))?;
        let mut mp = Multipart::from_request(req, &()).await?;
        let field = mp.next_field().await?.context("missing multipart field")?;
        Ok(read_bounded_field_text(field, max_bytes).await)
    }

    #[tokio::test]
    async fn bounded_description_reads_empty_and_rejects_oversized() -> anyhow::Result<()> {
        // Explicitly cleared description must succeed and return empty string
        let empty = extract_first_field_text("   ", MAX_DESCRIPTION_BYTES).await??;
        assert_eq!(empty.trim(), "");

        // Normal UTF-8 description within cap succeeds
        let ok = extract_first_field_text("Passport bio page", MAX_DESCRIPTION_BYTES).await??;
        assert_eq!(ok, "Passport bio page");

        // Oversized description (> 4 KiB) is rejected before unbounded allocation
        let oversized = "a".repeat(MAX_DESCRIPTION_BYTES + 1);
        let err = extract_first_field_text(&oversized, MAX_DESCRIPTION_BYTES)
            .await?
            .err()
            .context("oversized description must fail")?;
        assert!(matches!(err, AppError::PayloadTooLarge(_)));
        Ok(())
    }

    #[tokio::test]
    async fn upload_error_response_maps_read_only_forbidden_to_403_html() -> anyhow::Result<()> {
        let resp = upload_error_response(AppError::Forbidden(
            "You have read-only access to this item and cannot attach files.".to_string(),
        ));
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(resp.into_body(), 16 * 1024).await?;
        let html = std::str::from_utf8(&body)?;
        assert!(html.contains("Access denied"));
        assert!(html.contains("read-only access"));
        Ok(())
    }

    type TestFilesRouter = (
        Router,
        Arc<dyn CapabilityStore>,
        Arc<crate::LocalFsBlobStore>,
        std::path::PathBuf,
    );

    fn test_files_router() -> anyhow::Result<TestFilesRouter> {
        use lifecontext_core::config::{Config, RuntimeSecrets};
        use sqlx::postgres::PgPoolOptions;

        use crate::{InMemoryCapabilityStore, LocalFsBlobStore};

        let root = std::env::temp_dir().join(format!("lifecontext-routes-test-{}", Uuid::now_v7()));
        let toml = format!(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "lifecontext-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

[files]
blob_dir = "{}"
max_blob_bytes = 1048576
"#,
            root.display()
        );
        let secrets = RuntimeSecrets::empty_for_db_url(
            "postgres://lifecontext_mcp:pw@127.0.0.1:5432/context",
        );
        let config = Arc::new(Config::from_toml_and_secrets(&toml, secrets)?);
        let main_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool = PgPoolOptions::new()
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(main_pool, file_pool, 10_000, 30_000);
        let caps: Arc<dyn CapabilityStore> =
            Arc::new(InMemoryCapabilityStore::from_config(&config.files));
        let local_blobs = Arc::new(LocalFsBlobStore::open(root.clone())?);
        let blobs: Arc<dyn BlobStore> = local_blobs.clone();
        let state = Arc::new(FilesState::new(config, pools, caps.clone(), blobs));
        Ok((router(state), caps, local_blobs, root))
    }

    #[tokio::test]
    async fn put_upload_raw_enforces_origin_headers_and_token_checks() -> anyhow::Result<()> {
        use axum::http::Method;
        use lifecontext_core::config::DbRole;
        use lifecontext_core::types::MintUploadRequest;
        use tower::ServiceExt as _;

        let (app, caps, blobs, root) = test_files_router()?;
        let (tok, _) = caps.mint_upload(MintUploadRequest {
            item_id: Uuid::now_v7(),
            item_title: "Passport".to_string(),
            space: "alice".to_string(),
            user_id: UserId::from_non_nil(Uuid::now_v7())?,
            db_role: DbRole::parse("alice")?,
            actor: "claude-mcp".to_string(),
            scopes: lifecontext_core::validated::EffectiveScopes::from_scopes([
                lifecontext_core::validated::AuthScope::VaultRead,
                lifecontext_core::validated::AuthScope::VaultWrite,
            ])?,
            description: "Scan".to_string(),
            target: UploadTarget::AttachNew,
            reason: "Upload".to_string(),
        })?;

        // 1. Any Origin header -> 403 Forbidden, zero CORS headers, token stays Idle
        let resp_origin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/u/{tok}/raw"))
                    .header(header::ORIGIN, "https://ctx.example.com")
                    .header("x-filename", "scan.pdf")
                    .body(Body::from("%PDF-1.7\nhello"))?,
            )
            .await?;
        assert_eq!(resp_origin.status(), StatusCode::FORBIDDEN);
        assert!(
            !resp_origin
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        assert_eq!(
            caps.get_upload(&tok).context("upload cap missing")?.state,
            UploadState::Idle { failed_attempts: 0 }
        );

        // 2. Missing filename (no X-Filename and no ?filename=) -> 400 Bad Request, token stays Idle
        let resp_missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/u/{tok}/raw"))
                    .body(Body::from("hello"))?,
            )
            .await?;
        assert_eq!(resp_missing.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            caps.get_upload(&tok).context("upload cap missing")?.state,
            UploadState::Idle { failed_attempts: 0 }
        );

        // 3. Traversal-only filename -> 400 Bad Request
        let resp_traversal = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/u/{tok}/raw"))
                    .header("x-filename", "../../..")
                    .body(Body::from("hello"))?,
            )
            .await?;
        assert_eq!(resp_traversal.status(), StatusCode::BAD_REQUEST);

        // 4. Invalid Content-Type -> 400 Bad Request
        let resp_ct = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/u/{tok}/raw"))
                    .header("x-filename", "scan.pdf")
                    .header(header::CONTENT_TYPE, "invalid mime type")
                    .body(Body::from("hello"))?,
            )
            .await?;
        assert_eq!(resp_ct.status(), StatusCode::BAD_REQUEST);

        // 5. Oversized X-Description (> 4 KiB) -> 413 Payload Too Large
        let resp_desc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri(format!("/u/{tok}/raw"))
                    .header("x-filename", "scan.pdf")
                    .header("x-description", "a".repeat(MAX_DESCRIPTION_BYTES + 1))
                    .body(Body::from("hello"))?,
            )
            .await?;
        assert_eq!(resp_desc.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 6. Unknown token -> 404 Not Found
        let resp_unknown = app
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/u/nonexistent-token/raw?filename=notes.txt")
                    .body(Body::from("hello"))?,
            )
            .await?;
        assert_eq!(resp_unknown.status(), StatusCode::NOT_FOUND);

        assert!(blobs.list_all_local().await?.is_empty());
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn stage_raw_body_stream_rejects_empty_and_oversized_and_streams_blob()
    -> anyhow::Result<()> {
        use crate::LocalFsBlobStore;

        let root =
            std::env::temp_dir().join(format!("lifecontext-rawstream-test-{}", Uuid::now_v7()));
        let local_blobs = Arc::new(LocalFsBlobStore::open(root.clone())?);
        let blobs: Arc<dyn BlobStore> = local_blobs.clone();

        // 1. 0-byte body -> 400 BadRequest
        let err_empty = stage_raw_body_stream(&blobs, Body::empty(), None, 0, 1024)
            .await
            .err()
            .context("empty body must fail")?;
        assert!(matches!(err_empty, AppError::BadRequest(_)));

        // 2. Oversized body -> 413 PayloadTooLarge and zero blobs written
        let err_big = stage_raw_body_stream(&blobs, Body::from(vec![b'A'; 2048]), None, 0, 1024)
            .await
            .err()
            .context("oversized body must fail")?;
        assert!(matches!(err_big, AppError::PayloadTooLarge(_)));
        assert!(local_blobs.list_all_local().await?.is_empty());

        // 3. Valid PDF with curl default Content-Type -> upgrades MIME to application/pdf & stores blob
        let pdf_bytes = b"%PDF-1.7\nraw put stream payload".to_vec();
        let (mime, staged) = stage_raw_body_stream(
            &blobs,
            Body::from(pdf_bytes.clone()),
            Some("application/x-www-form-urlencoded"),
            0,
            4096,
        )
        .await?;
        assert_eq!(mime, "application/pdf");
        match staged {
            StagedUpload::Blob {
                blob_ref,
                size_bytes,
                ..
            } => {
                assert_eq!(size_bytes, pdf_bytes.len() as u64);
                assert!(blobs.stat(&blob_ref).await?.is_some());
            }
            StagedUpload::Inline { .. } => {
                anyhow::bail!("expected Blob storage when inline_threshold=0")
            }
        }

        // 4. Inline threshold active -> keeps small text payload inline
        let (mime_txt, staged_inline) = stage_raw_body_stream(
            &blobs,
            Body::from("hello raw inline"),
            Some("text/plain"),
            1024,
            4096,
        )
        .await?;
        assert_eq!(mime_txt, "text/plain");
        assert!(matches!(
            staged_inline,
            StagedUpload::Inline { size_bytes: 16, .. }
        ));

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn raw_put_oversized_and_broken_stream_return_413_400_with_zero_orphan_blobs()
    -> anyhow::Result<()> {
        use axum::http::Method;
        use tower::ServiceExt as _;

        use crate::LocalFsBlobStore;

        let root =
            std::env::temp_dir().join(format!("lifecontext-rawlimit-test-{}", Uuid::now_v7()));
        let local_blobs = Arc::new(LocalFsBlobStore::open(root.clone())?);
        let blobs: Arc<dyn BlobStore> = local_blobs.clone();
        let max_blob_bytes: u64 = 1024;

        // Route wired with the exact same DefaultBodyLimit headroom as `router()`.
        let blobs_for_route = blobs.clone();
        let handler = (move |body: Body| {
            let blobs = blobs_for_route.clone();
            async move {
                match stage_raw_body_stream(&blobs, body, None, 0, max_blob_bytes).await {
                    Ok(_) => StatusCode::CREATED.into_response(),
                    Err(err) => err.into_response(),
                }
            }
        })
        .layer(DefaultBodyLimit::max(
            (max_blob_bytes as usize).saturating_add(DOWNLOAD_CHUNK_BYTES),
        ));
        let app = Router::new().route("/u/{tok}/raw", put(handler));

        // 1. max_blob_bytes + 1 streamed in multiple chunks -> 413 Payload Too Large, zero blobs
        let over_by_one_chunks = futures_util::stream::iter(vec![
            Ok::<Bytes, std::io::Error>(Bytes::from(vec![b'a'; 512])),
            Ok(Bytes::from(vec![b'b'; 512])),
            Ok(Bytes::from(vec![b'c'; 1])),
        ]);
        let resp_plus_one = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/u/test-tok/raw")
                    .body(Body::from_stream(over_by_one_chunks))?,
            )
            .await?;
        assert_eq!(resp_plus_one.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(local_blobs.list_all_local().await?.is_empty());

        // 2. Exceeds DefaultBodyLimit headroom itself -> still 413 Payload Too Large, zero blobs
        let huge_chunks = futures_util::stream::iter(vec![
            Ok::<Bytes, std::io::Error>(Bytes::from(vec![b'x'; 512])),
            Ok(Bytes::from(vec![b'y'; DOWNLOAD_CHUNK_BYTES + 2048])),
        ]);
        let resp_huge = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/u/test-tok/raw")
                    .body(Body::from_stream(huge_chunks))?,
            )
            .await?;
        assert_eq!(resp_huge.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(local_blobs.list_all_local().await?.is_empty());

        // 3. Mid-stream network error after first chunk -> 400 Bad Request, zero partial orphan blobs
        let broken_chunks = futures_util::stream::iter(vec![
            Ok::<Bytes, std::io::Error>(Bytes::from(vec![b'p'; 256])),
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection reset by peer",
            )),
        ]);
        let resp_broken = app
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/u/test-tok/raw")
                    .body(Body::from_stream(broken_chunks))?,
            )
            .await?;
        assert_eq!(resp_broken.status(), StatusCode::BAD_REQUEST);
        assert!(local_blobs.list_all_local().await?.is_empty());

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn managed_blob_head_ignores_range_with_zero_s3_calls_and_handles_zero_byte_suffix()
    -> anyhow::Result<()> {
        use age::secrecy::ExposeSecret as _;
        use lifecontext_core::config::{
            DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            DEFAULT_S3_PROVIDER_MAX_PART_BYTES, DEFAULT_S3_REQUEST_TIMEOUT_SECS, EncryptionMode,
            FilesConfig, GenerationConfig, RecipientPolicy, S3Credentials, S3SseMode,
            S3StoreConfig, StoreEncryptionConfig,
        };
        use lifecontext_core::validated::{
            AgeRecipient, S3Bucket, S3Prefix, S3Region, StoreId, StoreName,
        };
        use secrecy::SecretString;

        use crate::crypto::{GenKekEnvelope, encrypt_gen_kek_envelope};
        use crate::mock_s3::MockS3Server;
        use crate::s3_store::S3BlobStore;

        let mock = MockS3Server::start("head-test").await?;
        let pq_id = age::pq::Identity::generate();
        let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
        let store_id = StoreId::now_v7();
        let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let env_ct = encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&recipient),
            RecipientPolicy::PqRequired,
        )?;
        mock.put_raw_object("keys/gen-1.age", env_ct);

        let store_cfg = S3StoreConfig {
            endpoint: mock.endpoint(),
            region: S3Region::try_new("auto")?,
            bucket: S3Bucket::try_new("head-test")?,
            prefix: S3Prefix::try_new("")?,
            path_style: true,
            allow_insecure_http: true,
            upload_cutoff_bytes: None,
            chunks_per_part: None,
            provider_max_part_bytes: DEFAULT_S3_PROVIDER_MAX_PART_BYTES,
            provider_max_object_bytes: DEFAULT_S3_PROVIDER_MAX_OBJECT_BYTES,
            sse: S3SseMode::None,
            request_timeout_secs: DEFAULT_S3_REQUEST_TIMEOUT_SECS,
            connect_timeout_secs: DEFAULT_S3_CONNECT_TIMEOUT_SECS,
            encryption: StoreEncryptionConfig {
                mode: EncryptionMode::Encrypted,
                store_id: Some(store_id),
                recipient_policy: RecipientPolicy::PqRequired,
                active_gen: Some(1),
                min_next_gen: Some(2),
                generations: vec![GenerationConfig { id: 1, commitment }],
                recipients: vec![recipient],
            },
        };
        let creds = S3Credentials {
            access_key_id: SecretString::from("AKIA_HEAD".to_string()),
            access_key_id_path: None,
            secret_access_key: SecretString::from("SECRET_HEAD".to_string()),
            secret_access_key_path: None,
            session_token: None,
            session_token_path: None,
        };
        let s3 = Arc::new(
            S3BlobStore::open(
                StoreName::try_new("myb2")?,
                store_cfg,
                &FilesConfig::default(),
                &creds,
                &SecretString::from(pq_id.to_string().expose_secret().to_string()),
            )
            .await?,
        );
        let blobs: Arc<dyn BlobStore> = s3;
        let sem = Arc::new(Semaphore::new(4));

        // Put non-empty PDF blob
        let payload = b"%PDF-1.7 test document bytes".to_vec();
        let put = blobs
            .put(Box::pin(std::io::Cursor::new(payload.clone())), 4096)
            .await?;

        // 1. Ranged HEAD with persisted external_size_bytes -> 200 OK (NOT 206!), full Content-Length,
        //    NO Content-Range, and ZERO S3 calls!
        mock.reset_request_count();
        let mut range_headers = HeaderMap::new();
        range_headers.insert(header::RANGE, HeaderValue::from_static("bytes=0-3"));
        let head_resp = serve_managed_blob_response(
            &blobs,
            &put.blob_ref,
            "doc.pdf",
            "application/pdf",
            true,
            Some(put.size_bytes),
            Some(&put.sha256_hex),
            &range_headers,
            true,
            sem.clone().acquire_owned().await?,
            Uuid::now_v7(),
            "alice",
        )
        .await;
        assert_eq!(head_resp.status(), StatusCode::OK);
        assert_eq!(mock.request_count(), 0);
        assert_eq!(
            head_resp.headers().get(header::CONTENT_LENGTH),
            Some(&HeaderValue::from_str(&payload.len().to_string())?)
        );
        assert!(head_resp.headers().get(header::CONTENT_RANGE).is_none());
        assert_eq!(
            head_resp.headers().get(header::ACCEPT_RANGES),
            Some(&HeaderValue::from_static("bytes"))
        );

        // 2. Ranged GET -> 206 Partial Content with exact slice
        let get_range_resp = serve_managed_blob_response(
            &blobs,
            &put.blob_ref,
            "doc.pdf",
            "application/pdf",
            true,
            Some(put.size_bytes),
            Some(&put.sha256_hex),
            &range_headers,
            false,
            sem.clone().acquire_owned().await?,
            Uuid::now_v7(),
            "alice",
        )
        .await;
        assert_eq!(get_range_resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            get_range_resp.headers().get(header::CONTENT_RANGE),
            Some(&HeaderValue::from_str(&format!(
                "bytes 0-3/{}",
                payload.len()
            ))?)
        );
        let range_body = axum::body::to_bytes(get_range_resp.into_body(), 1024).await?;
        assert_eq!(&range_body[..], b"%PDF");

        // 3. 0-byte blob: nonzero suffix range -> authenticated empty 200 OK; bytes=0-0 -> 416
        let empty_put = blobs
            .put(Box::pin(std::io::Cursor::new(Vec::new())), 4096)
            .await?;
        assert_eq!(empty_put.size_bytes, 0);

        let mut suffix_hdrs = HeaderMap::new();
        suffix_hdrs.insert(header::RANGE, HeaderValue::from_static("bytes=-100"));
        let resp_empty_suffix = serve_managed_blob_response(
            &blobs,
            &empty_put.blob_ref,
            "empty.bin",
            "application/octet-stream",
            false,
            Some(0),
            Some(&empty_put.sha256_hex),
            &suffix_hdrs,
            false,
            sem.clone().acquire_owned().await?,
            Uuid::now_v7(),
            "alice",
        )
        .await;
        assert_eq!(resp_empty_suffix.status(), StatusCode::OK);
        assert_eq!(
            resp_empty_suffix.headers().get(header::CONTENT_LENGTH),
            Some(&HeaderValue::from_static("0"))
        );

        let mut zero_explicit = HeaderMap::new();
        zero_explicit.insert(header::RANGE, HeaderValue::from_static("bytes=0-0"));
        let resp_416 = serve_managed_blob_response(
            &blobs,
            &empty_put.blob_ref,
            "empty.bin",
            "application/octet-stream",
            false,
            Some(0),
            Some(&empty_put.sha256_hex),
            &zero_explicit,
            false,
            sem.clone().acquire_owned().await?,
            Uuid::now_v7(),
            "alice",
        )
        .await;
        assert_eq!(resp_416.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            resp_416.headers().get(header::CONTENT_RANGE),
            Some(&HeaderValue::from_static("bytes */0"))
        );
        Ok(())
    }

    #[test]
    fn capability_multipart_origin_allows_cli_and_same_origin_and_blocks_foreign() {
        let base = "https://ctx.example.com";

        // CLI without Origin or Sec-Fetch-Site -> allowed
        assert!(verify_capability_multipart_origin(&HeaderMap::new(), base));

        // Same-origin browser Origin -> allowed
        let mut same = HeaderMap::new();
        same.insert(header::ORIGIN, HeaderValue::from_static(base));
        assert!(verify_capability_multipart_origin(&same, base));

        // Foreign browser Origin -> blocked
        let mut foreign = HeaderMap::new();
        foreign.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.test"),
        );
        assert!(!verify_capability_multipart_origin(&foreign, base));

        // Origin: null -> blocked
        let mut null_orig = HeaderMap::new();
        null_orig.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!verify_capability_multipart_origin(&null_orig, base));

        // Cross-site Sec-Fetch-Site without Origin -> blocked
        let mut cross_sfs = HeaderMap::new();
        cross_sfs.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(!verify_capability_multipart_origin(&cross_sfs, base));

        // Same-origin Sec-Fetch-Site without Origin -> allowed
        let mut same_sfs = HeaderMap::new();
        same_sfs.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(verify_capability_multipart_origin(&same_sfs, base));
    }

    #[tokio::test]
    async fn cap_multipart_init_route_enforces_csrf_schema_and_reverts_cap_on_local_store()
    -> anyhow::Result<()> {
        use axum::http::Method;
        use lifecontext_core::config::DbRole;
        use lifecontext_core::types::MintUploadRequest;
        use tower::ServiceExt as _;

        let (app, caps, _blobs, root) = test_files_router()?;
        let (tok, _) = caps.mint_upload(MintUploadRequest {
            item_id: Uuid::now_v7(),
            item_title: "Video".to_string(),
            space: "alice".to_string(),
            user_id: UserId::from_non_nil(Uuid::now_v7())?,
            db_role: DbRole::parse("alice")?,
            actor: "claude-mcp".to_string(),
            scopes: lifecontext_core::validated::EffectiveScopes::from_scopes([
                lifecontext_core::validated::AuthScope::VaultRead,
                lifecontext_core::validated::AuthScope::VaultWrite,
            ])?,
            description: "Clip".to_string(),
            target: UploadTarget::AttachNew,
            reason: "Upload".to_string(),
        })?;

        // 1. Foreign Origin -> 403 Forbidden, capability stays Idle (failed_attempts = 0)
        let resp_foreign = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/u/{tok}/multipart/init"))
                    .header(header::ORIGIN, "https://evil.example")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"filename":"clip.mp4","total_size_bytes":20000000}"#,
                    ))?,
            )
            .await?;
        assert_eq!(resp_foreign.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            caps.get_upload(&tok).context("cap missing")?.state,
            UploadState::Idle { failed_attempts: 0 }
        );

        // 2. Spoofed item_id in JSON body -> rejected (deny_unknown_fields), cap untouched
        let resp_spoof = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/u/{tok}/multipart/init"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"filename":"clip.mp4","total_size_bytes":20000000,"item_id":"{}"}}"#,
                        Uuid::now_v7()
                    )))?,
            )
            .await?;
        assert!(resp_spoof.status().is_client_error());
        assert_eq!(
            caps.get_upload(&tok).context("cap missing")?.state,
            UploadState::Idle { failed_attempts: 0 }
        );

        // 3. Valid CLI request (no Origin) against local default_store -> 400 MULTIPART_UNSUPPORTED_STORE
        //    and UploadCap reverts cleanly (not permanently Consumed!)
        let resp_local = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/u/{tok}/multipart/init"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"filename":"clip.mp4","total_size_bytes":20000000}"#,
                    ))?,
            )
            .await?;
        assert_eq!(resp_local.status(), StatusCode::BAD_REQUEST);
        let body_bytes = axum::body::to_bytes(resp_local.into_body(), 16 * 1024).await?;
        let json: serde_json::Value = serde_json::from_slice(&body_bytes)?;
        assert_eq!(json["code"], "MULTIPART_UNSUPPORTED_STORE");
        assert_eq!(
            caps.get_upload(&tok).context("cap missing")?.state,
            UploadState::Idle { failed_attempts: 1 }
        );

        // 4. Same-origin browser request against unknown token -> 404 Not Found
        let resp_unknown = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/u/unknown-token/multipart/init")
                    .header(header::ORIGIN, "https://ctx.example.com")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"filename":"clip.mp4","total_size_bytes":20000000}"#,
                    ))?,
            )
            .await?;
        assert_eq!(resp_unknown.status(), StatusCode::NOT_FOUND);

        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }
}
