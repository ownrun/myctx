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
use myctx_core::db::{DbPools, TxContext, UploadBudget, UploadTarget};
use myctx_core::error::AppError;
use myctx_files::UploadError;
use myctx_files::multipart::{MultipartCaller, MultipartInitInput};
use myctx_files::upload::{
    CommitUploadParams, PlaceRequest, UploadPlace, UploadedFileResult, commit_staged_upload,
};
use myctx_oauth::WebSessionUser;
use myctx_types::{
    AUDIT_ACTOR_UI, BlobPutResult, EffectiveScopes, RecordPrefix, RecordUuid, SpaceName, UploadUuid,
};
use serde::Deserialize;

use crate::ConsoleState;
use crate::files::form::{
    MultipartUploadOpts, UploadMimePolicy, map_multipart_rejection,
    parse_and_stage_multipart_upload,
};
use crate::files::parts::{completion_status, multipart_error_response, upload_part};
use crate::files::views::{init_view, part_view, status_view, uploaded_file_view};
use crate::http::{ApiErr, ApiResult, api_error, api_json, parse_json, parse_query};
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
            "/api/content/files/multipart/init",
            post(post_api_content_file_multipart_init),
        )
        .route(
            "/api/content/files/multipart/{upload_id}/status",
            get(get_api_content_file_multipart_status),
        )
        .route(
            "/api/content/files/multipart/{upload_id}/complete",
            post(post_api_content_file_multipart_complete),
        )
        .route(
            "/api/content/files/multipart/{upload_id}",
            delete(delete_api_content_file_multipart_abort),
        );
    // The multipart service bounds raw part bodies directly.
    let parts = ConsoleRouter::new().route(
        "/api/content/files/multipart/{upload_id}/parts/{part_number}",
        put(put_api_content_file_multipart_part),
    );
    let single =
        ConsoleRouter::new().route("/api/content/files", post(post_api_content_file_upload));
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
// Resumable Multipart File Upload Routes: /api/content/files/multipart/*
// ============================================================================

fn console_multipart_caller(session: &WebSessionUser) -> MultipartCaller {
    MultipartCaller {
        user_id: session.user_id,
        username: session.db_role.clone(),
        actor: AUDIT_ACTOR_UI.to_string(),
        scopes: EffectiveScopes::console_full(),
        capability_token_hash: None,
        client: None,
    }
}

fn parse_upload_id(raw: &str) -> Result<UploadUuid, ApiErr> {
    raw.parse::<UploadUuid>().map_err(|_not_a_uuid| {
        ApiErr::from(api_error(StatusCode::BAD_REQUEST, "Invalid upload ID."))
    })
}

fn console_multipart_err(err: impl Into<UploadError>) -> Response {
    let mut resp = multipart_error_response(err);
    apply_json_security_headers(resp.headers_mut());
    resp
}

/// A text that is missing or blank stays out.
fn parse_given<T, E: Into<AppError>>(
    raw: Option<String>,
    parse: impl FnOnce(String) -> Result<T, E>,
) -> Result<Option<T>, AppError> {
    raw.filter(|text| !text.trim().is_empty())
        .map(parse)
        .transpose()
        .map_err(Into::into)
}

/// An empty prefix is a choice. Without one, the file gets that of its document.
fn parse_prefix(raw: Option<String>) -> Result<Option<RecordPrefix>, AppError> {
    Ok(raw.map(RecordPrefix::try_new).transpose()?)
}

async fn resolve_place(
    state: &ConsoleState,
    session: &WebSessionUser,
    place: PlaceRequest,
) -> Result<UploadPlace, AppError> {
    state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(place.resolve(tx))
        })
        .await
}

/// Raw HTTP body for `POST /api/content/files/multipart/init`.
/// Kept raw at the JSON layer so `FileTransfers::init_upload` preserves its exact error ordering
/// (`MultipartUnsupportedStore` before filename/description normalization and truncation).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMultipartInitInput {
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    attach_to: Option<RecordUuid>,
    #[serde(default)]
    replace_file_id: Option<RecordUuid>,
    #[serde(default)]
    expected_revision: Option<i32>,
    #[serde(default)]
    sensitive: bool,
    filename: String,
    total_size_bytes: u64,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// `POST /api/content/files/multipart/init`:
/// Initialize a durable resumable S3 multipart upload session for a new file, or a new version of one.
async fn post_api_content_file_multipart_init(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<RawMultipartInitInput>, JsonRejection>,
) -> ApiResult {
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
            let sha = myctx_types::Sha256Hex::try_new(&norm).map_err(|_invalid| {
                AppError::BadRequest(
                    "Invalid expected_sha256 (expected 64 lowercase hexadecimal characters)."
                        .to_string(),
                )
            })?;
            Some(sha)
        }
        _ => None,
    };

    let place = PlaceRequest {
        space: parse_given(req.space, SpaceName::try_new)?,
        prefix: parse_prefix(req.prefix)?,
        sensitive: req.sensitive,
        attach_to: req.attach_to,
        replace_file_id: req.replace_file_id,
        expected_revision: req.expected_revision,
    };
    let place = match resolve_place(&state, &session, place).await {
        Ok(place) => place,
        Err(err) => return Ok(console_multipart_err(err)),
    };
    match state
        .transfers
        .init_upload(
            &caller,
            MultipartInitInput {
                place,
                filename: req.filename,
                description: req.description.unwrap_or_default(),
                declared_mime_type: req.mime_type,
                total_size_bytes: req.total_size_bytes,
                expected_sha256,
                reason,
            },
        )
        .await
    {
        Ok(init_resp) => Ok(api_json(StatusCode::CREATED, &init_view(init_resp))),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

async fn put_api_content_file_multipart_part(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_upload_id, part_number)): Path<(String, u32)>,
    Session(session): Session,
    body: Body,
) -> ApiResult {
    let upload_id = parse_upload_id(&raw_upload_id)?;
    let caller = console_multipart_caller(&session);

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
        Ok(part_resp) => Ok(api_json(StatusCode::OK, &part_view(part_resp))),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

/// `GET /api/content/files/multipart/{upload_id}/status`:
/// Return the durable upload progress cursor and status for reload/resume recovery.
async fn get_api_content_file_multipart_status(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_upload_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let upload_id = parse_upload_id(&raw_upload_id)?;
    let caller = console_multipart_caller(&session);

    match state.transfers.get_status(&caller, upload_id).await {
        Ok(status_resp) => Ok(api_json(StatusCode::OK, &status_view(status_resp))),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

/// `POST /api/content/files/multipart/{upload_id}/complete`:
/// Finalize the S3 multipart upload and publish the encrypted attachment row into `context.record_versions`.
async fn post_api_content_file_multipart_complete(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_upload_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let upload_id = parse_upload_id(&raw_upload_id)?;
    let caller = console_multipart_caller(&session);

    match state.transfers.complete_upload(&caller, upload_id).await {
        Ok((completion, result)) => Ok(api_json(
            completion_status(completion),
            &uploaded_file_view(result),
        )),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

/// `DELETE /api/content/files/multipart/{upload_id}`:
/// Abort an in-progress multipart upload session.
async fn delete_api_content_file_multipart_abort(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_upload_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let upload_id = parse_upload_id(&raw_upload_id)?;
    let caller = console_multipart_caller(&session);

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
// Single-Shot Upload Route: POST /api/content/files
// ============================================================================

const SINGLE_SHOT_MULTIPART_OVERHEAD_BYTES: u64 = 256 * 1024;
const MAX_SINGLE_SHOT_FIELDS: usize = 4;
const DEFAULT_SINGLE_SHOT_UPLOAD_REASON: &str = "File upload via web console";

/// Bounded route-scoped body limit (`max_blob_bytes + 256 KiB` framing headroom) for
/// `POST /api/content/files` (RFC 0008 Section 6.4).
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
    space: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    attach_to: Option<String>,
    #[serde(default)]
    replace_file_id: Option<String>,
    #[serde(default)]
    expected_revision: Option<i32>,
    #[serde(default)]
    sensitive: bool,
}

fn parse_single_shot_place(query: SingleShotUploadQuery) -> Result<PlaceRequest, AppError> {
    let id = |raw: Option<String>, name: &'static str| {
        raw.map(|raw| {
            raw.trim().parse::<RecordUuid>().map_err(|_not_a_uuid| {
                AppError::BadRequest(format!("Invalid `{name}` query parameter."))
            })
        })
        .transpose()
    };
    Ok(PlaceRequest {
        space: parse_given(query.space, SpaceName::try_new)?,
        prefix: parse_prefix(query.prefix)?,
        sensitive: query.sensitive,
        attach_to: id(query.attach_to, "attach_to")?,
        replace_file_id: id(query.replace_file_id, "replace_file_id")?,
        expected_revision: query.expected_revision,
    })
}

struct ParsedSingleShotUpload {
    filename: String,
    mime_type: String,
    description: String,
    reason: String,
    staged: BlobPutResult,
}

async fn parse_and_stage_single_shot_multipart(
    blobs: &dyn BlobStore,
    strict_mime_allowlist: bool,
    multipart: Multipart,
    budget: UploadBudget,
    max_bytes: u64,
) -> Result<ParsedSingleShotUpload, AppError> {
    let opts = MultipartUploadOpts {
        blobs,
        budget,
        max_bytes,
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
    })
}

async fn commit_single_shot_upload(
    pools: DbPools,
    write_ctx: TxContext,
    place: UploadPlace,
    parsed: ParsedSingleShotUpload,
) -> Result<UploadedFileResult, UploadError> {
    // Intentionally do NOT delete `parsed.staged` on `commit_staged_upload` errors:
    // a lost PostgreSQL commit acknowledgement returns through the same error path
    // as a rollback, so eager deletion could destroy live ciphertext referenced by a
    // committed `context.record_versions` row. Reference-aware GC reclaims genuinely uncommitted
    // blobs (matching the upload links).
    let ParsedSingleShotUpload {
        filename,
        mime_type,
        description,
        reason: _,
        staged,
    } = parsed;

    commit_staged_upload(
        &pools,
        &write_ctx,
        CommitUploadParams {
            place,
            filename,
            description,
            mime_type,
        },
        staged,
        None,
    )
    .await
}

/// `POST /api/content/files`:
/// Single-shot streaming upload for writable stores: a new file, or a new version of one.
async fn post_api_content_file_upload(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<SingleShotUploadQuery>, QueryRejection>,
    Session(session): Session,
    multipart: Result<Multipart, MultipartRejection>,
) -> ApiResult {
    let place = match parse_single_shot_place(parse_query(query)?) {
        Ok(place) => place,
        Err(err) => return Ok(console_multipart_err(err)),
    };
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
    let place = match resolve_place(&state, &session, place).await {
        Ok(place) => place,
        Err(err) => return Ok(console_multipart_err(err)),
    };
    let maximum = state.config.files.max_blob_bytes;
    let budget = match state.pools.upload_budget(&ctx, UploadTarget::File).await {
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
        state.pools.file_statement_timeout(),
    );

    let result =
        match commit_single_shot_upload(state.pools.clone(), write_ctx, place, parsed).await {
            Ok(res) => res,
            Err(err) => return Ok(console_multipart_err(err)),
        };

    tracing::info!(
        file_id = %result.file_id,
        version_id = %result.version_id,
        db_role = %session.db_role,
        mime_type = %result.mime_type,
        size_bytes = result.size_bytes,
        storage = "blob",
        "uploaded a file in the web console"
    );

    Ok(api_json(StatusCode::CREATED, &uploaded_file_view(result)))
}

/// Request timeout wrapper for single-shot Console attachment uploads returning a Console
/// JSON error envelope (`408 Request Timeout`).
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
