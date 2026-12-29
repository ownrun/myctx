use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use myctx_caller::ServiceError;
use myctx_files::{LinkMultipartInput, MultipartCaller};
use myctx_types::UploadUuid;

use super::FilesState;
use crate::error::HttpError as _;
use crate::files::headers::verify_same_origin;
use crate::files::parts::{completion_status, multipart_error_response, upload_part};
use crate::files::views::{init_view, part_view, status_view, uploaded_file_view};
use crate::http_util::apply_json_security_headers;

/// Origin guard for `/u/{tok}/multipart/*`: browser `fetch()` requests from the same origin
/// (with matching `Origin` or `Sec-Fetch-Site: same-origin`) and non-browser CLI callers (no
/// `Origin` and no cross-site `Sec-Fetch-Site`) are permitted; cross-origin browser requests are
/// rejected with `403`.
pub fn verify_capability_multipart_origin(headers: &HeaderMap, public_base_url: &str) -> bool {
    if headers.contains_key(axum::http::header::ORIGIN) {
        return verify_same_origin(headers, public_base_url);
    }
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()) {
        let trimmed = sfs.trim();
        return trimmed.eq_ignore_ascii_case("same-origin") || trimmed.eq_ignore_ascii_case("none");
    }
    true
}

async fn authenticate_cap_multipart_request(
    state: &FilesState,
    headers: &HeaderMap,
    tok: &str,
    upload_id: UploadUuid,
) -> Result<MultipartCaller, Response> {
    if !verify_capability_multipart_origin(headers, state.config.server.public_base_url_trimmed()) {
        return Err(ServiceError::Forbidden(
            "Cross-origin requests are not allowed on upload endpoints.".to_string(),
        )
        .into_response());
    }
    state
        .transfers
        .authenticate_capability_session(tok, upload_id)
        .await
        .map_err(multipart_error_response)
}

fn secured_response(mut resp: Response) -> Response {
    apply_json_security_headers(resp.headers_mut());
    resp
}

/// `POST /u/{tok}/multipart/init`: reserve `UploadCap`, bind target/caller strictly from `cap`,
/// create durable `mcp.blob_uploads` session + S3 MPU, and consume `UploadCap` once `open`.
pub async fn post_cap_multipart_init(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
    headers: HeaderMap,
    Json(req): Json<LinkMultipartInput>,
) -> Response {
    if !verify_capability_multipart_origin(&headers, state.config.server.public_base_url_trimmed())
    {
        return ServiceError::Forbidden(
            "Cross-origin requests are not allowed on upload endpoints.".to_string(),
        )
        .into_response();
    }

    match state.init_link_upload(&tok, req).await {
        Ok(init_resp) => {
            secured_response((StatusCode::CREATED, Json(init_view(init_resp))).into_response())
        }
        Err(err) => multipart_error_response(err),
    }
}

/// `PUT /u/{tok}/multipart/{upload_id}/parts/{part_number}`: stream-encrypt and upload one part.
pub async fn put_cap_multipart_part(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id, part_number)): Path<(String, UploadUuid, u32)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let caller = match authenticate_cap_multipart_request(&state, &headers, &tok, upload_id).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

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
        Ok(part_resp) => {
            secured_response((StatusCode::OK, Json(part_view(part_resp))).into_response())
        }
        Err(err) => multipart_error_response(err),
    }
}

/// `GET /u/{tok}/multipart/{upload_id}/status`: inspect resumable upload cursor & state.
pub async fn get_cap_multipart_status(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id)): Path<(String, UploadUuid)>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate_cap_multipart_request(&state, &headers, &tok, upload_id).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match state.transfers.get_status(&caller, upload_id).await {
        Ok(status_resp) => {
            secured_response((StatusCode::OK, Json(status_view(status_resp))).into_response())
        }
        Err(err) => multipart_error_response(err),
    }
}

/// `POST /u/{tok}/multipart/{upload_id}/complete`: finalize S3 MPU and publish into `context.record_versions`.
pub async fn post_cap_multipart_complete(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id)): Path<(String, UploadUuid)>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate_cap_multipart_request(&state, &headers, &tok, upload_id).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match state.transfers.complete_upload(&caller, upload_id).await {
        Ok((completion, result)) => secured_response(
            (
                completion_status(completion),
                Json(uploaded_file_view(result)),
            )
                .into_response(),
        ),
        Err(err) => multipart_error_response(err),
    }
}

/// `DELETE /u/{tok}/multipart/{upload_id}`: abort an open/initializing multipart upload.
pub async fn delete_cap_multipart_abort(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id)): Path<(String, UploadUuid)>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate_cap_multipart_request(&state, &headers, &tok, upload_id).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match state.transfers.abort_upload(&caller, upload_id).await {
        Ok(()) => secured_response(StatusCode::NO_CONTENT.into_response()),
        Err(err) => multipart_error_response(err),
    }
}
