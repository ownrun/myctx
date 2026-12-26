use std::sync::Arc;

use axum::Json;
use axum::extract::DefaultBodyLimit;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use futures_util::stream::{self, StreamExt};
use myctx_blobs::BlobStore;
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::AclRole;
use myctx_files::upload::resolve_file_size;
use myctx_store::documents::{
    self as documents_domain, DocumentDetailRecord, DocumentLookup, GetDocumentParams,
};
use myctx_store::{MemberOrder, RawFileRow, compute_body_pagination};
use myctx_types::{AuditReason, DocumentTitle, DocumentUuid, FileUuid, Tag};
use serde::Deserialize;

use super::dto::{
    ContentDocumentDetailResponse, ContentFileView, DocumentDetailQuery,
    UpdateContentDocumentRequest, document_circle_view, document_member_view,
};
use super::file_view;
use super::parsing::parse_detail_params;
use crate::ConsoleState;
use crate::http::ConsoleRouter;
use crate::http::{
    ApiErr, ApiResult, api_error, api_error_with_code, api_json, parse_document_id, parse_query,
};
use crate::session::Session;

pub fn router(body_limit: usize) -> ConsoleRouter {
    ConsoleRouter::new().route(
        "/api/content/documents/{id}",
        get(get_api_content_document)
            .patch(patch_api_content_document)
            .layer(DefaultBodyLimit::max(body_limit)),
    )
}

fn detail_params(
    document_id: DocumentUuid,
    body_offset: i32,
    max_body_chars: i32,
    include_archived: bool,
    focus_file: Option<FileUuid>,
) -> GetDocumentParams {
    GetDocumentParams {
        lookup: DocumentLookup::ById {
            id: document_id,
            include_archived,
        },
        body_offset,
        max_body_chars,
        requested_version: None,
        member_order: MemberOrder::RoleThenUsername,
        include_links: false,
        files_newest_first: false,
        focus_file,
        include_secret_privileges: true,
    }
}

async fn resolve_files(blobs: &dyn BlobStore, files: Vec<RawFileRow>) -> Vec<ContentFileView> {
    // Legacy blobs can require a remote stat. Bound the fan-out and keep the
    // original order, including any file promoted by the focus_file parameter.
    stream::iter(files)
        .map(|file| async move {
            let size = resolve_file_size(
                blobs,
                file.size_bytes,
                file.external_size_bytes,
                file.external_uri.as_deref(),
            )
            .await;
            file_view(file, size)
        })
        .buffered(4)
        .collect()
        .await
}

async fn render_detail(
    state: &ConsoleState,
    raw: DocumentDetailRecord,
    body_offset: i32,
) -> ContentDocumentDetailResponse {
    let files = resolve_files(state.blobs.as_ref(), raw.files).await;

    let returned_chars = raw.body.chars().count();
    let (body_total_chars, body_offset, body_truncated, next_body_offset) =
        compute_body_pagination(body_offset, raw.body_total_chars, returned_chars);
    let has_secret = raw.has_secret.unwrap_or(false);
    let (can_reveal_secret, can_manage_secret) = compute_secret_capabilities(
        state.config.server.allow_secrets,
        raw.can_access_vault,
        raw.secret_privileges.can_select_secrets,
        raw.secret_privileges.can_write_secrets,
        raw.secret_version.is_some(),
        raw.my_access,
        raw.archived_at.is_some(),
    );

    ContentDocumentDetailResponse {
        id: raw.id,
        space: raw.space,
        title: raw.title,
        body: raw.body,
        body_total_chars,
        body_offset,
        body_truncated,
        next_body_offset,
        tags: raw.tags,
        external_key: raw.external_key,
        starts_on: raw.starts_on,
        ends_on: raw.ends_on,
        days_left: raw.days_left,
        version: raw.version,
        created_at: raw.created_at,
        updated_at: raw.updated_at,
        archived_at: raw.archived_at,
        has_secret,
        secret_version: raw.secret_version,
        can_reveal_secret,
        can_manage_secret,
        my_access: raw.my_access,
        members: raw.members.into_iter().map(document_member_view).collect(),
        circles: raw.circles.into_iter().map(document_circle_view).collect(),
        files,
    }
}

fn compute_secret_capabilities(
    allow_secrets: bool,
    can_access_vault: bool,
    can_select_secrets: bool,
    can_write_secrets: bool,
    has_secret: bool,
    my_access: AclRole,
    is_archived: bool,
) -> (bool, bool) {
    let can_reveal_secret = allow_secrets && can_access_vault && can_select_secrets && has_secret;
    let can_manage_secret = allow_secrets
        && can_access_vault
        && can_select_secrets
        && can_write_secrets
        && my_access.can_write()
        && !is_archived;
    (can_reveal_secret, can_manage_secret)
}

async fn get_api_content_document(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    query: Result<Query<DocumentDetailQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let query = parse_query(query)?;
    let params = parse_detail_params(&query);
    let tx_ctx = state.read_tx(session.user_id);
    let raw = match documents_domain::get_document_detail(
        &state.pools,
        &tx_ctx,
        detail_params(
            document_id,
            params.body_offset,
            params.max_body_chars,
            params.include_archived,
            query.focus_file,
        ),
    )
    .await
    {
        Ok(document) => document,
        // Uniform 404 across nonexistent IDs, archived rows, and other users' private spaces.
        Err(AppError::Tool {
            code: McpErrorCode::NotFound,
            ..
        }) => {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "Document not found.",
            )));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };

    let detail = render_detail(&state, raw, params.body_offset).await;
    Ok(api_json(StatusCode::OK, &detail))
}

const MAX_DOCUMENT_BODY_CHARS: usize = 250_000;

#[derive(Debug, PartialEq, Eq)]
struct ValidatedUpdateDocument {
    expected_version: i32,
    title: Option<String>,
    body: Option<String>,
    tags: Option<Vec<String>>,
    reason: String,
}

/// Raw HTTP body for `PATCH /api/content/documents/{id}` so JSON syntax/unknown-field
/// rejections stay HTTP 400 while semantic domain validation (`DocumentTitle`, `AuditReason`,
/// `Tag`, body bounds) returns HTTP 422 `invalid_input`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpdateContentDocumentInput {
    expected_version: i32,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawUpdateContentDocumentInput> for UpdateContentDocumentRequest {
    type Error = AppError;

    fn try_from(raw: RawUpdateContentDocumentInput) -> Result<Self, Self::Error> {
        Ok(Self {
            expected_version: raw.expected_version,
            title: raw.title.map(DocumentTitle::try_new).transpose()?,
            body: raw.body,
            tags: raw.tags,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

fn validate_update_document_request(
    req: UpdateContentDocumentRequest,
) -> Result<ValidatedUpdateDocument, AppError> {
    if req.expected_version < 1 {
        return Err(AppError::UnprocessableEntity(
            "expected_version must be >= 1.".to_string(),
        ));
    }
    if req.title.is_none() && req.body.is_none() && req.tags.is_none() {
        return Err(AppError::UnprocessableEntity(
            "Provide at least one of title, body, or tags to update.".to_string(),
        ));
    }

    let title = req.title.map(DocumentTitle::into_inner);

    if let Some(body) = &req.body {
        if body.contains('\0') {
            return Err(AppError::UnprocessableEntity(
                "`body` must not contain NUL bytes.".to_string(),
            ));
        }
        if body.len() > MAX_DOCUMENT_BODY_CHARS && body.chars().count() > MAX_DOCUMENT_BODY_CHARS {
            return Err(AppError::UnprocessableEntity(format!(
                "`body` exceeds maximum length of {MAX_DOCUMENT_BODY_CHARS} characters."
            )));
        }
    }

    let tags = req
        .tags
        .as_deref()
        .map(Tag::normalize_document_tags)
        .transpose()?;

    let reason = req.reason.map_or_else(
        || "Edited in web console".to_string(),
        AuditReason::into_inner,
    );

    Ok(ValidatedUpdateDocument {
        expected_version: req.expected_version,
        title,
        body: req.body,
        tags,
        reason,
    })
}

fn parse_patch_json<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiErr> {
    payload.map(|Json(v)| v).map_err(|err| {
        if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiErr::from(api_error_with_code(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                "Request body exceeds maximum allowed size.",
            ))
        } else {
            ApiErr::from(api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            ))
        }
    })
}

fn unprocessable_entity(msg: AppError) -> ApiErr {
    ApiErr::from(api_error_with_code(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_input",
        msg.to_string(),
    ))
}

async fn patch_api_content_document(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawUpdateContentDocumentInput>, JsonRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let raw = parse_patch_json(payload)?;
    let req = UpdateContentDocumentRequest::try_from(raw).map_err(unprocessable_entity)?;
    let validated = validate_update_document_request(req).map_err(unprocessable_entity)?;
    let tx_ctx = state.write_tx(session.user_id, validated.reason);
    let params = detail_params(document_id, 0, MAX_DOCUMENT_BODY_CHARS as i32, true, None);
    let raw = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                documents_domain::patch_document_in_tx(
                    tx,
                    document_id,
                    validated.expected_version,
                    validated.title.as_deref(),
                    validated.body.as_deref(),
                    validated.tags.as_deref(),
                )
                .await?;
                // Return the exact version saved. A later writer may commit as soon as we release the row.
                documents_domain::get_document_detail_in_tx(tx, params).await
            })
        })
        .await?;
    let detail = render_detail(&state, raw, 0).await;
    Ok(api_json(StatusCode::OK, &detail))
}

#[cfg(test)]
mod tests;
