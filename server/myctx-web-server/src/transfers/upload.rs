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
use myctx_caller::{Caller, ServiceError};
use myctx_console_api::endpoints;
use myctx_console_api::transfers::NewFileDetails;
use myctx_identity::WebSessionUser;
use myctx_records::files::contents::{NewContents, UploadedFileResult};
use myctx_records::files::place::{self, FileToReplace, PlaceRequest, UploadPlace};
use myctx_records::quotas::{UploadBudget, upload_budget};
use myctx_transfers::multipart::{MultipartCaller, MultipartInitInput};
use myctx_transfers::upload::commit_direct_upload;
use myctx_transfers::{FileStore, FileTransfers, Staged, UploadError};
use myctx_types::{DocumentBody, RecordPrefix, RecordUuid, SpaceName, UploadUuid};
use serde::Deserialize;

use super::form::{
    MAX_DESCRIPTION_BYTES, MultipartUploadOpts, UploadMimePolicy, map_multipart_rejection,
    parse_and_stage_multipart_upload,
};
use super::parts::{completion_status, multipart_error_response, upload_part};
use super::views::{init_view, part_view, status_view, uploaded_file_view};
use crate::ConsoleState;
use crate::http::EndpointRouter as _;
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
        .on(
            endpoints::START_UPLOAD,
            post_api_content_file_multipart_init,
        )
        .on(endpoints::GET_UPLOAD, get_api_content_file_multipart_status)
        .on(
            endpoints::COMPLETE_UPLOAD,
            post_api_content_file_multipart_complete,
        )
        .on(
            endpoints::ABORT_UPLOAD,
            delete_api_content_file_multipart_abort,
        );
    // The multipart service bounds raw part bodies directly.
    let parts =
        ConsoleRouter::new().on(endpoints::UPLOAD_PART, put_api_content_file_multipart_part);
    let single = ConsoleRouter::new().on(endpoints::UPLOAD_FILE, post_api_content_file_upload);
    let upload_timeout = file_timeout.max(Duration::from_secs(360));
    let single = protected(single, state)
        .layer(DefaultBodyLimit::max(single_shot_body_limit(
            state.transfers.options().max_blob_bytes,
        )))
        .layer(GlobalConcurrencyLimitLayer::new(16))
        .layer(middleware::from_fn_with_state(
            upload_timeout,
            single_shot_timeout_middleware,
        ));
    limited(
        // The description is JSON here, where a character can take six bytes.
        protected(control, state)
            .layer(DefaultBodyLimit::max(6 * MAX_DESCRIPTION_BYTES + 64 * 1024)),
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
        caller: session.caller(),
        username: session.db_role.clone(),
        capability_token_hash: None,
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
fn parse_given<T, E: Into<ServiceError>>(
    raw: Option<String>,
    parse: impl FnOnce(String) -> Result<T, E>,
) -> Result<Option<T>, ServiceError> {
    raw.filter(|text| !text.trim().is_empty())
        .map(parse)
        .transpose()
        .map_err(Into::into)
}

/// An empty prefix is a choice. Without one, the file gets that of its document.
fn parse_prefix(raw: Option<String>) -> Result<Option<RecordPrefix>, ServiceError> {
    Ok(raw.map(RecordPrefix::try_new).transpose()?)
}

pub(super) fn file_details(details: NewFileDetails) -> place::NewFileDetails {
    let NewFileDetails {
        title,
        tags,
        starts_on,
        ends_on,
        search_aliases,
    } = details;
    place::NewFileDetails {
        title,
        tags,
        starts_on,
        ends_on,
        search_aliases,
    }
}

async fn resolve_place(
    state: &ConsoleState,
    session: &WebSessionUser,
    place: PlaceRequest,
) -> Result<UploadPlace, ServiceError> {
    place.resolve(&state.records, &session.caller()).await
}

/// Raw HTTP body for `POST /api/content/files/multipart/init`.
/// Kept raw at the JSON layer so `FileTransfers::init_upload` preserves its exact error ordering
/// (`MultipartUnsupportedStore` before the filename and description are checked).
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
    details: NewFileDetails,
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
                ServiceError::Invalid(
                    "Invalid expected_sha256 (expected 64 lowercase hexadecimal characters)."
                        .to_string(),
                )
            })?;
            Some(sha)
        }
        _ => None,
    };

    let replace = FileToReplace::parse(req.replace_file_id, req.expected_revision)?;
    let place = PlaceRequest {
        space: parse_given(req.space, SpaceName::try_new)?,
        prefix: parse_prefix(req.prefix)?,
        sensitive: req.sensitive,
        attach_to: req.attach_to,
        details: file_details(req.details),
        replace,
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
                description: DocumentBody::try_new(req.description.unwrap_or_default().into())
                    .map_err(ServiceError::from)?,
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

    match upload_part(&state.transfers, &caller, upload_id, part_number, body).await {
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
const MAX_SINGLE_SHOT_FIELDS: usize = 5;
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

fn parse_single_shot_place(query: SingleShotUploadQuery) -> Result<PlaceRequest, ServiceError> {
    let id = |raw: Option<String>, name: &'static str| {
        raw.map(|raw| {
            raw.trim().parse::<RecordUuid>().map_err(|_not_a_uuid| {
                ServiceError::Invalid(format!("Invalid `{name}` query parameter."))
            })
        })
        .transpose()
    };
    Ok(PlaceRequest {
        space: parse_given(query.space, SpaceName::try_new)?,
        prefix: parse_prefix(query.prefix)?,
        sensitive: query.sensitive,
        attach_to: id(query.attach_to, "attach_to")?,
        // They come in the form, because titles do not belong in an address.
        details: place::NewFileDetails::default(),
        replace: FileToReplace::parse(
            id(query.replace_file_id, "replace_file_id")?,
            query.expected_revision,
        )?,
    })
}

struct ParsedSingleShotUpload {
    filename: String,
    mime_type: String,
    description: DocumentBody,
    place: UploadPlace,
    reason: String,
    staged: Staged,
}

async fn parse_and_stage_single_shot_multipart(
    store: &FileStore,
    strict_mime_allowlist: bool,
    place: UploadPlace,
    multipart: Multipart,
    budget: UploadBudget,
    max_bytes: u64,
) -> Result<ParsedSingleShotUpload, ServiceError> {
    let opts = MultipartUploadOpts {
        store,
        budget,
        max_bytes,
        mime_policy: UploadMimePolicy::Declared {
            strict_allowlist: strict_mime_allowlist,
        },
        max_fields: Some(MAX_SINGLE_SHOT_FIELDS),
        reject_unnamed_fields: true,
        allow_reason: true,
        place: Some(&place),
        duplicate_file_message: "Only one file may be uploaded per request.",
    };
    let parsed = parse_and_stage_multipart_upload(opts, multipart).await?;

    Ok(ParsedSingleShotUpload {
        filename: parsed.filename,
        mime_type: parsed.mime_type,
        description: parsed.description.unwrap_or_default(),
        place: parsed.place.unwrap_or(place),
        reason: parsed
            .reason
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SINGLE_SHOT_UPLOAD_REASON.to_string()),
        staged: parsed.staged,
    })
}

async fn commit_single_shot_upload(
    transfers: &FileTransfers,
    caller: &Caller,
    parsed: ParsedSingleShotUpload,
) -> Result<UploadedFileResult, ServiceError> {
    // Intentionally do NOT delete `parsed.staged` on `commit_direct_upload` errors:
    // a lost PostgreSQL commit acknowledgement returns through the same error path
    // as a rollback, so eager deletion could destroy live ciphertext referenced by a
    // committed `context.record_versions` row. Reference-aware GC reclaims genuinely uncommitted
    // blobs (matching the upload links).
    let ParsedSingleShotUpload {
        filename,
        mime_type,
        description,
        place,
        reason: _,
        staged,
    } = parsed;

    commit_direct_upload(
        transfers,
        caller,
        NewContents {
            place,
            filename,
            description,
            mime_type,
        },
        staged,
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
    if !state.options.accepts_files {
        return Ok(console_multipart_err(ServiceError::NotAllowed(
            "Attachment uploads are disabled because the default blob store is read-only."
                .to_string(),
        )));
    }

    let caller = session.caller();
    let place = match resolve_place(&state, &session, place).await {
        Ok(place) => place,
        Err(err) => return Ok(console_multipart_err(err)),
    };
    let maximum = state.transfers.options().max_blob_bytes;
    let budget = match upload_budget(&state.records, &caller, (&place).into()).await {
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
        state.transfers.store(),
        state.transfers.options().multipart_strict_mime_allowlist,
        place,
        multipart,
        budget,
        maximum,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return Ok(console_multipart_err(err)),
    };

    let caller = caller.with_reason(parsed.reason.clone());
    let result = match commit_single_shot_upload(&state.transfers, &caller, parsed).await {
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
