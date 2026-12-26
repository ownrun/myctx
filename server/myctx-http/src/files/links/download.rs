use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::response::{IntoResponse, Response};
use myctx_core::db::TxContext;
use myctx_core::error::AppError;
use myctx_core::types::BlobRef;
use myctx_files::DownloadCap;
use myctx_files::download::find_contents;
use myctx_types::FileUuid;

use super::FilesState;
use crate::error::HttpError;
use crate::files::download::{Download, ManagedBlob};
use crate::files::headers::build_content_disposition;

/// Only explicit POST may consume this URL. Never serve previews or ranges.
pub async fn post_secret_download(
    State(state): State<Arc<FilesState>>,
    Path(tok): Path<String>,
) -> Response {
    secret_download(&state, &tok)
        .await
        .unwrap_or_else(HttpError::into_response)
}

async fn secret_download(state: &FilesState, tok: &str) -> Result<Response, AppError> {
    let file = state.redeem_secret_download(tok).await?;
    let filename = file.filename.as_str();
    let mime = file.mime_type.as_str();
    if let Some(data) = file.data {
        let len = data.len() as u64;
        let mut resp = Body::from(data).into_response();
        apply_file_download_headers(resp.headers_mut(), filename, mime, len, false);
        return Ok(resp);
    }
    let blob = file
        .uri
        .as_deref()
        .and_then(BlobRef::parse_uri)
        .ok_or_else(|| AppError::NotFound("Secret file unavailable.".into()))?;
    let blob = ManagedBlob::new(state.blobs.as_ref(), &blob, file.size_bytes, &file.checksum);
    let headers = HeaderMap::new();
    let request = Download::reserved(file.slot, &headers, false);
    let mut resp = gateway_download(
        blob,
        request,
        filename,
        mime,
        file.file_id,
        file.db_role.as_str(),
    )
    .await;
    resp.headers_mut().remove(header::ACCEPT_RANGES);
    Ok(resp)
}

/// `GET`/`HEAD /f/raw`: programs send the link token in `Authorization`, so it never
/// enters a URL. A person opens `/f/{id}` in the console router instead.
pub async fn program_download(
    State(state): State<Arc<FilesState>>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim());
    let (Some(token), false) = (token, headers.contains_key(header::ORIGIN)) else {
        return AppError::Forbidden(
            "Send the download token in the Authorization header, without Origin.".to_string(),
        )
        .into_response();
    };
    match link(&state, token).await {
        Ok(cap) => serve_link(&state, cap, &headers, method == Method::HEAD).await,
        Err(err) => err.into_response(),
    }
}

async fn link(state: &FilesState, tok: &str) -> Result<DownloadCap, AppError> {
    state
        .links()
        .get_download(tok)
        .await?
        .ok_or_else(|| AppError::NotFound("Download link is invalid or expired.".to_string()))
}

/// Recheck access and send the file. Callers must authenticate the request first.
async fn serve_link(
    state: &FilesState,
    cap: DownloadCap,
    req_headers: &HeaderMap,
    is_head: bool,
) -> Response {
    // Re-enforce RLS at download time (reads metadata only on main pool)
    let tx_ctx = TxContext::read_only(
        cap.user_id,
        cap.scopes.clone(),
        cap.actor.clone(),
        state.pools.default_statement_timeout(),
    );
    let file_id = cap.file_id;
    let meta_res = state.download_metadata(&tx_ctx, file_id).await;
    let file_meta = match meta_res {
        Ok(Some(m)) => m,
        // Never leak cross-space existence or privilege details on download
        Ok(None) | Err(AppError::Tool { .. }) => {
            return AppError::NotFound("File not found.".to_string()).into_response();
        }
        Err(err) => return err.into_response(),
    };

    let contents = match find_contents(&state.pools, &state.blobs, &tx_ctx, file_id).await {
        Ok(Some(contents)) => contents,
        Ok(None) => {
            return AppError::NotFound("File has no server-stored content.".to_string())
                .into_response();
        }
        Err(err) => return err.into_response(),
    };
    let blob = ManagedBlob::of(&contents);
    let request = match blob
        .request(&state.transfers, req_headers, is_head, false)
        .await
    {
        Ok(req) => req,
        Err(err) => return err.into_response(),
    };
    gateway_download(
        blob,
        request,
        &file_meta.filename,
        &file_meta.mime_type,
        file_id,
        cap.db_role.as_str(),
    )
    .await
}

pub async fn gateway_download(
    blob: ManagedBlob<'_>,
    request: Download<'_>,
    filename: &str,
    mime_type: &str,
    file_id: FileUuid,
    db_role: &str,
) -> Response {
    match blob
        .serve(request, |headers, len, _| {
            apply_file_download_headers(headers, filename, mime_type, len, true);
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
    content_length: u64,
    accept_ranges: bool,
) {
    let ct = HeaderValue::from_str(mime_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, ct);

    let cd = build_content_disposition(filename, false);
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

    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox; frame-ancestors 'none'"),
    );
}
