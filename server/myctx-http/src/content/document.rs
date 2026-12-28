use std::sync::Arc;

use axum::Json;
use axum::extract::DefaultBodyLimit;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::handler::Handler as _;
use axum::http::StatusCode;
use jiff::Timestamp;
use myctx_core::error::{AppError, ErrorCode};
use myctx_store::documents::save::{RecordPatch, patch_record_in_tx};
use myctx_store::documents::{
    self as documents_domain, DocumentDetailRecord, DocumentLookup, GetDocumentParams, RecordText,
};
use myctx_store::{MemberOrder, VersionedMutationError, compute_body_pagination};
use myctx_types::{AuditReason, DocumentBody, RecordPrefix, RecordTitle, RecordUuid, Tag};
use myctx_wire::endpoints;
use serde::{Deserialize, Deserializer};

use super::dto::{
    ContentDocumentDetailResponse, DocumentDetailQuery, UpdateContentDocumentRequest,
    document_circle_view, document_member_view,
};
use super::parsing::parse_detail_params;
use super::{file_view, record_ref};
use crate::ConsoleState;
use crate::http::ConsoleRouter;
use crate::http::EndpointRouter as _;
use crate::http::{
    ApiErr, ApiResult, api_error, api_error_with_code, api_json, parse_document_id, parse_query,
};
use crate::session::Session;

pub fn router(body_limit: usize) -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::GET_RECORD, get_api_content_document)
        .on(
            endpoints::UPDATE_RECORD,
            patch_api_content_document.layer(DefaultBodyLimit::max(body_limit)),
        )
}

fn detail_params(
    document_id: RecordUuid,
    body_offset: i32,
    max_body_chars: i32,
    include_archived: bool,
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
    }
}

fn render_detail(
    (raw, text): (DocumentDetailRecord, RecordText),
    body_offset: i32,
) -> ContentDocumentDetailResponse {
    let returned_chars = text.body.chars().count();
    let (body_total_chars, body_offset, body_truncated, next_body_offset) =
        compute_body_pagination(body_offset, text.body_total_chars, returned_chars);
    let attached_to = raw
        .file
        .iter()
        .flat_map(|file| file.attached_to.iter().cloned().map(record_ref))
        .collect();

    ContentDocumentDetailResponse {
        id: raw.id,
        kind: raw.kind,
        space: raw.space,
        prefix: raw.prefix,
        title: raw.title,
        body: text.body,
        body_total_chars,
        body_offset,
        body_truncated,
        next_body_offset,
        tags: raw.tags,
        external_key: raw.external_key,
        starts_on: raw.starts_on,
        ends_on: raw.ends_on,
        days_left: raw.days_left,
        version: text.version,
        revision: raw.revision,
        created_at: raw.created_at,
        updated_at: raw.updated_at,
        archived_at: raw.archived_at,
        sensitive: raw.sensitive,
        my_access: raw.my_access,
        members: raw.members.into_iter().map(document_member_view).collect(),
        circles: raw.circles.into_iter().map(document_circle_view).collect(),
        files: raw.files.into_iter().filter_map(file_view).collect(),
        contents: raw.file.and_then(file_view),
        attached_to,
    }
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
    let tx_ctx = state.write_tx(session.user_id, "Opened in web console".to_string());
    let detail = detail_params(
        document_id,
        params.body_offset,
        params.max_body_chars,
        params.include_archived,
    );
    let keys = state.pools.keys().clone();
    let opened = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move { documents_domain::open_document(tx, detail, &keys).await })
        })
        .await;
    let raw = match opened {
        Ok(document) => document,
        // Uniform 404 across nonexistent IDs, archived rows, and other users' private spaces.
        Err(AppError::Tool {
            code: ErrorCode::NotFound,
            ..
        }) => {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "Document not found.",
            )));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };

    let detail = render_detail(raw, params.body_offset);
    Ok(api_json(StatusCode::OK, &detail))
}

#[derive(Debug, PartialEq, Eq)]
struct ValidatedUpdateDocument {
    expected_revision: i32,
    patch: RecordPatch,
    reason: String,
}

/// Tell a key with `null` apart from a missing key.
fn present<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<Timestamp>>, D::Error> {
    Option::deserialize(deserializer).map(Some)
}

/// Raw HTTP body for `PATCH /api/content/records/{id}` so JSON syntax/unknown-field
/// rejections stay HTTP 400 while semantic domain validation (`RecordTitle`, `DocumentBody`,
/// `AuditReason`, `Tag`) returns HTTP 422 `invalid_input`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpdateContentDocumentInput {
    expected_revision: i32,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default, deserialize_with = "present")]
    starts_on: Option<Option<Timestamp>>,
    #[serde(default, deserialize_with = "present")]
    ends_on: Option<Option<Timestamp>>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawUpdateContentDocumentInput> for UpdateContentDocumentRequest {
    type Error = AppError;

    fn try_from(raw: RawUpdateContentDocumentInput) -> Result<Self, Self::Error> {
        Ok(Self {
            expected_revision: raw.expected_revision,
            title: raw.title.map(RecordTitle::try_new).transpose()?,
            body: raw.body.map(DocumentBody::try_new).transpose()?,
            tags: raw.tags,
            prefix: raw.prefix.map(RecordPrefix::try_new).transpose()?,
            starts_on: raw.starts_on,
            ends_on: raw.ends_on,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

fn validate_update_document_request(
    req: UpdateContentDocumentRequest,
) -> Result<ValidatedUpdateDocument, AppError> {
    if req.expected_revision < 1 {
        return Err(AppError::UnprocessableEntity(
            "expected_revision must be >= 1.".to_string(),
        ));
    }
    let tags = req
        .tags
        .as_deref()
        .map(Tag::normalize_document_tags)
        .transpose()?;
    let patch = RecordPatch {
        title: req.title,
        body: req.body,
        tags,
        prefix: req.prefix,
        starts_on: req.starts_on,
        ends_on: req.ends_on,
    };
    if patch == RecordPatch::default() {
        return Err(AppError::UnprocessableEntity(
            "Provide at least one of title, body, tags, prefix, starts_on or ends_on to update."
                .to_string(),
        ));
    }
    let reason = req.reason.map_or_else(
        || "Edited in web console".to_string(),
        AuditReason::into_inner,
    );

    Ok(ValidatedUpdateDocument {
        expected_revision: req.expected_revision,
        patch,
        reason,
    })
}

fn parse_patch_json<T>(
    payload: Result<Json<T>, JsonRejection>,
    max_bytes: usize,
) -> Result<T, ApiErr> {
    payload.map(|Json(v)| v).map_err(|err| {
        if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiErr::from(api_error_with_code(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                format!(
                    "This is more than {}, the limit for one save. Split the text into several documents, or upload it as a file.",
                    myctx_files::security::format_bytes(max_bytes as u64)
                ),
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

/// Tell someone who changed an old state what to do.
pub(super) fn reload_first(err: AppError) -> AppError {
    VersionedMutationError::from_tx_error(err).into_app_error("Reload and try again.")
}

async fn patch_api_content_document(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawUpdateContentDocumentInput>, JsonRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let raw = parse_patch_json(payload, state.config.server.mcp_max_request_body_bytes)?;
    let req = UpdateContentDocumentRequest::try_from(raw).map_err(unprocessable_entity)?;
    let validated = validate_update_document_request(req).map_err(unprocessable_entity)?;
    let tx_ctx = state.write_tx(session.user_id, validated.reason);
    let params = detail_params(document_id, 0, i32::MAX, true);
    let keys = state.pools.keys().clone();
    let raw = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let revision = validated.expected_revision;
                patch_record_in_tx(tx, document_id, revision, validated.patch, &keys).await?;
                // Return the exact version saved. A later writer may commit as soon as we release the row.
                documents_domain::open_document(tx, params, &keys).await
            })
        })
        .await
        .map_err(reload_first)?;
    let detail = render_detail(raw, 0);
    Ok(api_json(StatusCode::OK, &detail))
}

#[cfg(test)]
mod tests;
