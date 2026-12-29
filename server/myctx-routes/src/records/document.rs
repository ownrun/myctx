use std::sync::Arc;

use axum::Json;
use axum::extract::DefaultBodyLimit;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::handler::Handler as _;
use axum::http::StatusCode;
use jiff::Timestamp;
use myctx_access::MemberOrder;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_console_api::endpoints;
use myctx_console_api::records::{
    ContentDocumentDetailResponse, DocumentDetailQuery, MailView, UpdateContentDocumentRequest,
};
use myctx_records::documents as documents_domain;
use myctx_records::documents::compute_body_pagination;
use myctx_records::documents::save::RecordPatch;
use myctx_records::documents::save::VersionedMutationError;
use myctx_records::documents::{DocumentLookup, GetDocumentParams, OpenedRecord};
use myctx_types::{AuditReason, DocumentBody, RecordPrefix, RecordTitle, RecordUuid, Tag};
use serde::{Deserialize, Deserializer};

use super::parsing::parse_detail_params;
use super::views::{attached_to_view, file_view};
use crate::ConsoleState;
use crate::access::views::{document_circle_view, document_member_view};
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
    OpenedRecord {
        record: raw,
        text,
        mail,
    }: OpenedRecord,
    body_offset: i32,
) -> ContentDocumentDetailResponse {
    let returned_chars = text.body.chars().count();
    let (body_total_chars, body_offset, body_truncated, next_body_offset) =
        compute_body_pagination(body_offset, text.body_total_chars, returned_chars);
    let attached_to = raw
        .file
        .iter()
        .flat_map(|file| file.attached_to.iter().cloned().map(attached_to_view))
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
        mail: mail.map(|mail| MailView {
            from: mail.sender,
            sent_at: mail.sent_at,
        }),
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
    let caller = session.caller().with_reason("Opened in web console");
    let detail = detail_params(
        document_id,
        params.body_offset,
        params.max_body_chars,
        params.include_archived,
    );
    let opened = documents_domain::open_document(&state.records, &caller, detail).await;
    let raw = match opened {
        Ok(document) => document,
        // Uniform 404 across nonexistent IDs, archived rows, and other users' private spaces.
        Err(ServiceError::Tool {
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
    type Error = ServiceError;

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
) -> Result<ValidatedUpdateDocument, ServiceError> {
    if req.expected_revision < 1 {
        return Err(ServiceError::UnprocessableEntity(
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
        return Err(ServiceError::UnprocessableEntity(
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
                    myctx_transfers::security::format_bytes(max_bytes as u64)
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

fn unprocessable_entity(msg: ServiceError) -> ApiErr {
    ApiErr::from(api_error_with_code(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_input",
        msg.to_string(),
    ))
}

/// Tell someone who changed an old state what to do.
pub(crate) fn reload_first(err: ServiceError) -> ServiceError {
    VersionedMutationError::from_tx_error(err).into_app_error("Reload and try again.")
}

async fn patch_api_content_document(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawUpdateContentDocumentInput>, JsonRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let raw = parse_patch_json(payload, state.options.max_save_request_bytes)?;
    let req = UpdateContentDocumentRequest::try_from(raw).map_err(unprocessable_entity)?;
    let validated = validate_update_document_request(req).map_err(unprocessable_entity)?;
    let caller = session.caller().with_reason(validated.reason);
    let params = detail_params(document_id, 0, i32::MAX, true);
    let raw = documents_domain::patch_document(
        &state.records,
        &caller,
        document_id,
        validated.expected_revision,
        validated.patch,
        params,
    )
    .await
    .map_err(reload_first)?;
    let detail = render_detail(raw, 0);
    Ok(api_json(StatusCode::OK, &detail))
}

#[cfg(test)]
mod tests;
