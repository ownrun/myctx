use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::DefaultBodyLimit;
use axum::extract::Request;
use axum::extract::multipart::MultipartRejection;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Multipart, Path, Query, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use myctx_blobs::BlobStore;
use myctx_blobs::registry::StoreRegistry;
use myctx_blobs::safe_fs::StoreLockGuard;
use myctx_core::audit::AUDIT_ACTOR_UI;
use myctx_core::db::{DbPools, TxContext, UploadBudget, UploadTarget};
use myctx_core::error::AppError;
use myctx_core::validated::{EffectiveScopes, FileUuid, UploadUuid};
use myctx_files::multipart::{MultipartCaller, MultipartInitInput};
use myctx_files::upload::{
    CommitUploadParams, ReplaceMissingBehavior, StagedUpload, UploadDestination,
    UploadedFileResult, commit_staged_upload,
};
use myctx_oauth::WebSessionUser;
use serde::Deserialize;

use crate::ConsoleState;
use crate::files::form::{
    MultipartUploadOpts, UploadMimePolicy, map_multipart_rejection,
    parse_and_stage_multipart_upload,
};
use crate::files::parts::{completion_status, multipart_error_response, upload_part};
use crate::http::{
    ApiErr, ApiResult, api_error, api_json, parse_document_id, parse_json, parse_query,
};
use crate::http::{ConsoleRouter, api_error_with_code};
use crate::http_util::apply_json_security_headers;
use crate::session::Session;

pub fn router(state: &Arc<ConsoleState>, file_timeout: Duration) -> ConsoleRouter {
    use axum::middleware;
    use tower::limit::GlobalConcurrencyLimitLayer;

    use crate::http::limited;
    use crate::session::protected;

    let control = ConsoleRouter::new()
        .route(
            "/api/content/documents/{id}/files/multipart/init",
            post(post_api_content_document_file_multipart_init),
        )
        .route(
            "/api/content/documents/{id}/files/multipart/{upload_id}/status",
            get(get_api_content_document_file_multipart_status),
        )
        .route(
            "/api/content/documents/{id}/files/multipart/{upload_id}/complete",
            post(post_api_content_document_file_multipart_complete),
        )
        .route(
            "/api/content/documents/{id}/files/multipart/{upload_id}",
            delete(delete_api_content_document_file_multipart_abort),
        );
    // The multipart service bounds raw part bodies directly.
    let parts = ConsoleRouter::new().route(
        "/api/content/documents/{id}/files/multipart/{upload_id}/parts/{part_number}",
        put(put_api_content_document_file_multipart_part),
    );
    let single = ConsoleRouter::new()
        .route("/api/content/files", post(post_api_private_file))
        .route(
            "/api/content/documents/{id}/files",
            post(post_api_content_document_file_upload),
        );
    let upload_timeout = file_timeout.max(Duration::from_secs(360));
    let single = protected(single, state)
        .layer(DefaultBodyLimit::max(single_shot_body_limit(
            state.config.files.max_blob_bytes,
        )))
        .layer(GlobalConcurrencyLimitLayer::new(16))
        .layer(middleware::from_fn_with_state(
            upload_timeout,
            single_shot_timeout_middleware,
        ));
    limited(
        protected(control, state).layer(DefaultBodyLimit::max(64 * 1024)),
        16,
        file_timeout,
    )
    .merge(limited(protected(parts, state), 16, upload_timeout))
    .merge(single)
}

// ============================================================================
// Resumable Multipart File Upload Routes: /api/content/documents/{id}/files/multipart/*
// ============================================================================

fn console_multipart_caller(session: &WebSessionUser) -> MultipartCaller {
    MultipartCaller {
        user_id: session.user_id,
        username: session.db_role.clone(),
        actor: AUDIT_ACTOR_UI.to_string(),
        scopes: EffectiveScopes::console_full(),
        capability_token_hash: None,
    }
}

fn parse_upload_id(raw: &str) -> Result<UploadUuid, ApiErr> {
    raw.parse::<UploadUuid>().map_err(|_not_a_uuid| {
        ApiErr::from(api_error(StatusCode::BAD_REQUEST, "Invalid upload ID."))
    })
}

fn console_multipart_err(err: AppError) -> Response {
    let mut resp = multipart_error_response(err);
    apply_json_security_headers(resp.headers_mut());
    resp
}

/// Raw HTTP body for `POST /api/content/documents/{id}/files/multipart/init`.
/// Kept raw at the JSON layer so `FileTransfers::init_upload` preserves its exact error ordering
/// (`MultipartUnsupportedStore` before filename/description normalization and truncation).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMultipartInitInput {
    #[serde(default)]
    is_secret: bool,
    filename: String,
    total_size_bytes: u64,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    replace_file_id: Option<FileUuid>,
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /api/content/documents/{id}/files/multipart/init`:
/// Initialize a durable resumable S3 multipart upload session for the target document.
async fn post_api_content_document_file_multipart_init(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawMultipartInitInput>, JsonRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;

    let caller = console_multipart_caller(&session);
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Multipart file upload via web console")
        .to_string();

    let expected_sha256 = match req.expected_sha256.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let norm = raw.trim().to_ascii_lowercase();
            let sha = myctx_core::validated::Sha256Hex::try_new(&norm).map_err(|_invalid| {
                AppError::BadRequest(
                    "Invalid expected_sha256 (expected 64 lowercase hexadecimal characters)."
                        .to_string(),
                )
            })?;
            Some(sha)
        }
        _ => None,
    };

    match state
        .transfers
        .init_upload(
            &caller,
            MultipartInitInput {
                is_secret: req.is_secret,
                document_id,
                filename: req.filename,
                description: req.description.unwrap_or_default(),
                declared_mime_type: req.mime_type,
                total_size_bytes: req.total_size_bytes,
                expected_sha256,
                replace_file_id: req.replace_file_id,
                reason,
            },
        )
        .await
    {
        Ok(init_resp) => Ok(api_json(StatusCode::CREATED, &init_resp)),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

async fn resolve_console_multipart_upload(
    state: &ConsoleState,
    session: &WebSessionUser,
    raw_id: &str,
    raw_upload_id: &str,
) -> Result<(MultipartCaller, UploadUuid), ApiErr> {
    let document_id = parse_document_id(raw_id)?;
    let upload_id = parse_upload_id(raw_upload_id)?;
    let caller = console_multipart_caller(session);

    if let Err(err) = state
        .transfers
        .assert_upload_belongs_to_document(&caller, upload_id, document_id)
        .await
    {
        return Err(console_multipart_err(err).into());
    }
    Ok((caller, upload_id))
}

async fn put_api_content_document_file_multipart_part(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_upload_id, part_number)): Path<(String, String, u32)>,
    Session(session): Session,
    body: Body,
) -> ApiResult {
    let (caller, upload_id) =
        resolve_console_multipart_upload(&state, &session, &raw_id, &raw_upload_id).await?;

    match upload_part(
        &state.transfers,
        state.config.files.max_proxied_plaintext_part_bytes(),
        &caller,
        upload_id,
        part_number,
        body,
    )
    .await
    {
        Ok(part_resp) => Ok(api_json(StatusCode::OK, &part_resp)),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

/// `GET /api/content/documents/{id}/files/multipart/{upload_id}/status`:
/// Return the durable upload progress cursor and status for reload/resume recovery.
async fn get_api_content_document_file_multipart_status(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_upload_id)): Path<(String, String)>,
    Session(session): Session,
) -> ApiResult {
    let (caller, upload_id) =
        resolve_console_multipart_upload(&state, &session, &raw_id, &raw_upload_id).await?;

    match state.transfers.get_status(&caller, upload_id).await {
        Ok(status_resp) => Ok(api_json(StatusCode::OK, &status_resp)),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

/// `POST /api/content/documents/{id}/files/multipart/{upload_id}/complete`:
/// Finalize the S3 multipart upload and publish the encrypted attachment row into `vault.files`.
async fn post_api_content_document_file_multipart_complete(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_upload_id)): Path<(String, String)>,
    Session(session): Session,
) -> ApiResult {
    let (caller, upload_id) =
        resolve_console_multipart_upload(&state, &session, &raw_id, &raw_upload_id).await?;

    match state.transfers.complete_upload(&caller, upload_id).await {
        Ok((completion, result)) => Ok(api_json(completion_status(completion), &result)),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

/// `DELETE /api/content/documents/{id}/files/multipart/{upload_id}`:
/// Abort an in-progress multipart upload session for the scoped document.
async fn delete_api_content_document_file_multipart_abort(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_upload_id)): Path<(String, String)>,
    Session(session): Session,
) -> ApiResult {
    let (caller, upload_id) =
        resolve_console_multipart_upload(&state, &session, &raw_id, &raw_upload_id).await?;

    match state.transfers.abort_upload(&caller, upload_id).await {
        Ok(()) => {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            apply_json_security_headers(resp.headers_mut());
            Ok(resp)
        }
        Err(err) => Ok(console_multipart_err(err)),
    }
}

// ============================================================================
// Single-Shot Attachment Upload Route: POST /api/content/documents/{id}/files
// ============================================================================

const SINGLE_SHOT_MULTIPART_OVERHEAD_BYTES: u64 = 256 * 1024;
const MAX_SINGLE_SHOT_FIELDS: usize = 4;
const DEFAULT_SINGLE_SHOT_UPLOAD_REASON: &str = "File upload via web console";

/// Bounded route-scoped body limit (`max_blob_bytes + 256 KiB` framing headroom) for
/// `POST /api/content/documents/{id}/files` (RFC 0008 Section 6.4).
fn single_shot_body_limit(max_blob_bytes: u64) -> usize {
    max_blob_bytes
        .checked_add(SINGLE_SHOT_MULTIPART_OVERHEAD_BYTES)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(usize::MAX)
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SingleShotUploadQuery {
    #[serde(default)]
    is_secret: bool,
    #[serde(default)]
    replace_file_id: Option<String>,
}

fn parse_single_shot_replace_file_id(
    query: &SingleShotUploadQuery,
) -> Result<Option<FileUuid>, AppError> {
    let Some(raw) = query.replace_file_id.as_deref() else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "Invalid `replace_file_id` query parameter.".to_string(),
        ));
    }
    trimmed
        .parse::<FileUuid>()
        .map(Some)
        .map_err(|_not_a_uuid| {
            AppError::BadRequest("Invalid `replace_file_id` query parameter.".to_string())
        })
}

struct ParsedSingleShotUpload {
    filename: String,
    mime_type: String,
    description: String,
    reason: String,
    staged: StagedUpload,
    _write_lock: Option<StoreLockGuard>,
}

async fn parse_and_stage_single_shot_multipart(
    blobs: &dyn BlobStore,
    registry: Option<&StoreRegistry>,
    strict_mime_allowlist: bool,
    multipart: Multipart,
    budget: UploadBudget,
    max_bytes: u64,
) -> Result<ParsedSingleShotUpload, AppError> {
    let opts = MultipartUploadOpts {
        blobs,
        registry,
        budget,
        max_bytes,
        // Always pass `inline_threshold = None` so Console single-shot uploads
        // bypass `inline_threshold_bytes` (RFC 0008 Section 6.4).
        inline_threshold: None,
        mime_policy: UploadMimePolicy::Declared {
            strict_allowlist: strict_mime_allowlist,
        },
        max_fields: Some(MAX_SINGLE_SHOT_FIELDS),
        reject_unnamed_fields: true,
        allow_reason: true,
        duplicate_file_message: "Only one file may be uploaded per request.",
        delete_staged_blob_on_error: true,
    };
    let parsed = parse_and_stage_multipart_upload(opts, multipart).await?;

    Ok(ParsedSingleShotUpload {
        filename: parsed.filename,
        mime_type: parsed.mime_type,
        description: parsed.description.unwrap_or_default(),
        reason: parsed
            .reason
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SINGLE_SHOT_UPLOAD_REASON.to_string()),
        staged: parsed.staged,
        _write_lock: parsed.write_lock,
    })
}

async fn run_commit_holding_write_lock<F, T>(
    write_lock: Option<StoreLockGuard>,
    commit_fut: F,
) -> Result<T, AppError>
where
    F: std::future::Future<Output = Result<T, AppError>> + Send + 'static,
    T: Send + 'static,
{
    // Spawn the commit future together with the shared `.maintenance.lock` guard onto an
    // independent Tokio task. If the outer HTTP handler future is dropped mid-COMMIT (for
    // example by `single_shot_timeout_middleware` or a client disconnect), dropping the
    // `JoinHandle` detaches the task instead of cancelling it, so the shared write lock stays
    // held until PostgreSQL finishes committing or rolling back and is released cleanly once
    // the inner future returns.
    tokio::spawn(async move {
        let _write_lock = write_lock;
        let result = commit_fut.await;
        drop(_write_lock);
        result
    })
    .await
    .map_err(|err| AppError::Internal(err.into()))?
}

async fn commit_single_shot_upload(
    pools: DbPools,
    write_ctx: TxContext,
    destination: UploadDestination,
    replace_file_id: Option<FileUuid>,
    is_secret: bool,
    parsed: ParsedSingleShotUpload,
) -> Result<UploadedFileResult, AppError> {
    // Intentionally do NOT delete `parsed.staged` on `commit_staged_upload` errors:
    // a lost PostgreSQL commit acknowledgement returns through the same error path
    // as a rollback, so eager deletion could destroy live ciphertext referenced by a
    // committed `vault.files` row. Reference-aware GC reclaims genuinely uncommitted
    // blobs (matching `myctx-files/src/routes.rs`).
    let ParsedSingleShotUpload {
        filename,
        mime_type,
        description,
        reason: _,
        staged,
        _write_lock,
    } = parsed;

    run_commit_holding_write_lock(_write_lock, async move {
        commit_staged_upload(
            &pools,
            &write_ctx,
            CommitUploadParams {
                is_secret,
                destination,
                filename,
                description,
                mime_type,
                allow_db_mime_autodetect: false,
                replace_file_id,
            },
            staged,
        )
        .await
    })
    .await
}

/// `POST /api/content/documents/{id}/files`:
/// Single-shot streaming attachment upload fallback for writable stores (RFC 0008 Section 6.4).
async fn post_api_content_document_file_upload(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    query: Result<Query<SingleShotUploadQuery>, QueryRejection>,
    Session(session): Session,
    multipart: Result<Multipart, MultipartRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let query = parse_query(query)?;
    let replace_file_id = match parse_single_shot_replace_file_id(&query) {
        Ok(id) => id,
        Err(err) => return Ok(console_multipart_err(err)),
    };

    upload_to(
        state,
        session,
        UploadDestination::Existing(document_id),
        replace_file_id,
        query.is_secret,
        multipart,
    )
    .await
}

/// A personal upload has no caller-supplied space, document ID or replacement.
async fn post_api_private_file(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<SingleShotUploadQuery>, QueryRejection>,
    Session(session): Session,
    multipart: Result<Multipart, MultipartRejection>,
) -> ApiResult {
    let query = parse_query(query)?;
    if query.replace_file_id.is_some() {
        return Ok(console_multipart_err(AppError::BadRequest(
            "A new document cannot replace a file.".into(),
        )));
    }
    upload_to(
        state,
        session,
        UploadDestination::NewPrivate,
        None,
        query.is_secret,
        multipart,
    )
    .await
}

async fn upload_to(
    state: Arc<ConsoleState>,
    session: WebSessionUser,
    destination: UploadDestination,
    replace_file_id: Option<FileUuid>,
    is_secret: bool,
    multipart: Result<Multipart, MultipartRejection>,
) -> ApiResult {
    if !state
        .config
        .files
        .default_store_config()
        .is_some_and(|s| s.is_writable())
    {
        return Ok(console_multipart_err(AppError::Forbidden(
            "Attachment uploads are disabled because the default blob store is read-only."
                .to_string(),
        )));
    }

    let ctx = state.read_tx(session.user_id);
    if let Err(err) = destination
        .preflight(
            &state.pools,
            &ctx,
            replace_file_id,
            ReplaceMissingBehavior::Conflict,
        )
        .await
    {
        return Ok(console_multipart_err(err));
    }
    let maximum = state.config.files.max_blob_bytes;
    let budget = match state
        .pools
        .upload_budget(
            &ctx,
            match destination {
                UploadDestination::NewPrivate => UploadTarget::NewDocument,
                UploadDestination::Existing(_) => UploadTarget::Attachment,
            },
        )
        .await
    {
        Ok(budget) => budget,
        Err(err) => return Ok(console_multipart_err(err)),
    };
    let multipart = match multipart {
        Ok(mp) => mp,
        Err(rej) => {
            return Ok(console_multipart_err(map_multipart_rejection(rej, maximum)));
        }
    };

    let _permit = match state.transfers.acquire().await {
        Ok(permit) => permit,
        Err(err) => return Ok(console_multipart_err(err)),
    };

    let parsed = match parse_and_stage_single_shot_multipart(
        state.blobs.as_ref(),
        state.transfers.registry().map(AsRef::as_ref),
        state.config.files.multipart_strict_mime_allowlist,
        multipart,
        budget,
        maximum,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return Ok(console_multipart_err(err)),
    };

    let write_ctx = TxContext::read_write(
        session.user_id,
        EffectiveScopes::console_full(),
        AUDIT_ACTOR_UI.to_string(),
        Some(parsed.reason.clone()),
        state.pools.file_statement_timeout_ms(),
    );

    let result = match commit_single_shot_upload(
        state.pools.clone(),
        write_ctx,
        destination,
        replace_file_id,
        is_secret,
        parsed,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return Ok(console_multipart_err(err)),
    };

    tracing::info!(
        file_id = %result.file_id,
        document_id = %result.document_id,
        db_role = %session.db_role,
        mime_type = %result.mime_type,
        size_bytes = result.size_bytes,
        storage = ?result.storage,
        "uploaded single-shot attachment via web console"
    );

    Ok(api_json(StatusCode::CREATED, &result))
}

/// Request timeout wrapper for single-shot Console attachment uploads returning a Console
/// JSON error envelope (`408 Request Timeout`). Note that `post_api_content_document_file_upload`
/// spawns its PostgreSQL commit together with the `.maintenance.lock` shared write guard onto
/// an independent task so timeout-driven cancellation mid-`COMMIT` cannot release the write
/// lock while the database commit outcome is unresolved.
async fn single_shot_timeout_middleware(
    State(timeout): State<Duration>,
    req: Request,
    next: Next,
) -> Response {
    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => api_error_with_code(
            StatusCode::REQUEST_TIMEOUT,
            "request_timeout",
            "Upload request timed out before completion.",
        ),
    }
}

#[cfg(test)]
mod tests;
