use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use myctx_core::error::AppError;
use myctx_core::http_util::apply_json_security_headers;
use serde::Deserialize;
use uuid::Uuid;

use super::{FilesState, UploadLockGuard, is_cap_user_active};
use crate::multipart::{
    MultipartCaller, MultipartInitInput, hash_capability_token, multipart_error_response,
};
use crate::security::verify_same_origin;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapMultipartInitRequest {
    filename: String,
    total_size_bytes: u64,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    expected_sha256: Option<String>,
}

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
    upload_id: Uuid,
) -> Result<MultipartCaller, Response> {
    if !verify_capability_multipart_origin(headers, state.config.server.public_base_url_trimmed()) {
        return Err(AppError::Forbidden(
            "Cross-origin requests are not allowed on upload endpoints.".to_string(),
        )
        .into_response());
    }
    state
        .multipart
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
                is_secret: false,
                document_id: cap.document_id,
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
            secured_response((StatusCode::CREATED, Json(init_resp)).into_response())
        }
        Err(err) => {
            // Guard drop reverts UploadCap back to Idle so caller can retry init cleanly.
            multipart_error_response(err)
        }
    }
}

/// `PUT /u/{tok}/multipart/{upload_id}/parts/{part_number}`: stream-encrypt and upload one part.
pub async fn put_cap_multipart_part(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id, part_number)): Path<(String, Uuid, u32)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let caller = match authenticate_cap_multipart_request(&state, &headers, &tok, upload_id).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match state
        .multipart
        .upload_part(&caller, upload_id, part_number, body)
        .await
    {
        Ok(part_resp) => secured_response((StatusCode::OK, Json(part_resp)).into_response()),
        Err(err) => multipart_error_response(err),
    }
}

/// `GET /u/{tok}/multipart/{upload_id}/status`: inspect resumable upload cursor & state.
pub async fn get_cap_multipart_status(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate_cap_multipart_request(&state, &headers, &tok, upload_id).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match state.multipart.get_status(&caller, upload_id).await {
        Ok(status_resp) => secured_response((StatusCode::OK, Json(status_resp)).into_response()),
        Err(err) => multipart_error_response(err),
    }
}

/// `POST /u/{tok}/multipart/{upload_id}/complete`: finalize S3 MPU and publish into `vault.files`.
pub async fn post_cap_multipart_complete(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate_cap_multipart_request(&state, &headers, &tok, upload_id).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match state.multipart.complete_upload(&caller, upload_id).await {
        Ok((status, result)) => secured_response((status, Json(result)).into_response()),
        Err(err) => multipart_error_response(err),
    }
}

/// `DELETE /u/{tok}/multipart/{upload_id}`: abort an open/initializing multipart upload.
pub async fn delete_cap_multipart_abort(
    State(state): State<Arc<FilesState>>,
    Path((tok, upload_id)): Path<(String, Uuid)>,
    headers: HeaderMap,
) -> Response {
    let caller = match authenticate_cap_multipart_request(&state, &headers, &tok, upload_id).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    match state.multipart.abort_upload(&caller, upload_id).await {
        Ok(status) => secured_response(status.into_response()),
        Err(err) => multipart_error_response(err),
    }
}
