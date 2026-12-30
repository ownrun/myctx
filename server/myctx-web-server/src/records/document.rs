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
    ContentDocumentDetailResponse, DocumentDetailQuery, InTrashView, MailView,
    UpdateContentDocumentRequest, VersionChangeView,
};
use myctx_records::documents as documents_domain;
use myctx_records::documents::save::{
    RecordPatch, VersionedMutationError, normalize_search_aliases,
};
use myctx_records::documents::{DocumentLookup, GetDocumentParams, OpenedRecord};
use myctx_records::trash::restorable_until;
use myctx_types::{
    AuditReason, DocumentBody, RecordKind, RecordPrefix, RecordTitle, RecordUuid, Tag, TextOf,
};
use serde::{Deserialize, Deserializer};

use super::parsing::text_page;
use super::views::{attached_to_view, file_view};
use crate::ConsoleState;
use crate::access::views::{document_circle_view, document_member_view};
use crate::http::ConsoleRouter;
use crate::http::EndpointRouter as _;
use crate::http::{
    ApiErr, ApiResult, api_error, api_error_with_code, api_json, parse_document_id, parse_query,
};
use crate::session::Session;
use crate::transfers::text_of_contents;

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
    requested_version: Option<i32>,
    body_offset: i32,
    max_body_chars: i32,
) -> GetDocumentParams {
    GetDocumentParams {
        lookup: DocumentLookup::ById(document_id),
        body_offset,
        max_body_chars,
        requested_version,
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
    text_offset: i32,
    text_of: TextOf,
) -> ContentDocumentDetailResponse {
    let next_text_offset = text.next_offset(text_offset);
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
        text: text.body.as_ref().expose().to_owned(),
        text_of: (raw.kind == RecordKind::File).then_some(text_of),
        text_truncated: next_text_offset.is_some(),
        next_text_offset,
        tags: raw.tags,
        search_aliases: text.search_aliases,
        external_key: raw.external_key,
        starts_on: raw.starts_on,
        ends_on: raw.ends_on,
        days_left: raw.days_left,
        version: text.version,
        change: text.change.map(|change| VersionChangeView {
            changed_at: change.changed_at,
            changed_by: change.changed_by,
            change_reason: change.change_reason,
        }),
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
            from: mail
                .sender
                .map(|sender| sender.as_ref().expose().to_owned()),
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
    let (offset, max_chars) = text_page(&query);
    let caller = session.caller().with_reason("Opened in web console");
    let params = detail_params(document_id, query.version, offset, max_chars);
    let opened = documents_domain::open_document(&state.records, &caller, params).await;
    let mut opened = match opened {
        Ok(opened) => opened,
        // Uniform 404 across nonexistent IDs, hidden versions, and other users' private spaces.
        Err(ServiceError::Tool {
            code: ErrorCode::NotFound,
            ..
        }) => {
            if let Some(purge_at) = restorable_until(&state.records, &caller, document_id).await? {
                let details = serde_json::json!(InTrashView { purge_at });
                let message = "This is in the trash. You can restore it there.";
                return Err(
                    ServiceError::tool_with_details(ErrorCode::NotFound, message, details).into(),
                );
            }
            let message = match query.version {
                Some(_) => "Version not found.",
                None => "Document not found.",
            };
            return Err(ApiErr::from(api_error(StatusCode::NOT_FOUND, message)));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };

    let mut text_of = TextOf::Description;
    let mut only_the_start = false;
    let contents = opened
        .record
        .file
        .as_ref()
        .and_then(|file| file.contents.as_ref());
    let found = match contents.filter(|_| query.text_of != Some(TextOf::Description)) {
        Some(contents) => text_of_contents(&state, &caller, contents).await?,
        None => None,
    };
    match found {
        Some(found) => {
            let start = offset as usize;
            opened
                .text
                .show(&found.text, start..start + max_chars as usize);
            text_of = TextOf::Contents;
            only_the_start = found.only_the_start;
        }
        None if opened.record.kind == RecordKind::File
            && query.text_of == Some(TextOf::Contents) =>
        {
            return Err(ApiErr::from(api_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "This file has no text to show.",
            )));
        }
        None => {}
    }
    let mut detail = render_detail(opened, offset, text_of);
    detail.text_truncated |= only_the_start;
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
    text: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default, deserialize_with = "present")]
    starts_on: Option<Option<Timestamp>>,
    #[serde(default, deserialize_with = "present")]
    ends_on: Option<Option<Timestamp>>,
    #[serde(default)]
    search_aliases: Option<Vec<String>>,
    #[serde(default)]
    reason: Option<String>,
}

impl TryFrom<RawUpdateContentDocumentInput> for UpdateContentDocumentRequest {
    type Error = ServiceError;

    fn try_from(raw: RawUpdateContentDocumentInput) -> Result<Self, Self::Error> {
        Ok(Self {
            expected_revision: raw.expected_revision,
            title: raw.title.map(RecordTitle::try_new).transpose()?,
            text: raw
                .text
                .map(|text| DocumentBody::try_new(text.into()))
                .transpose()?,
            tags: raw.tags,
            prefix: raw.prefix.map(RecordPrefix::try_new).transpose()?,
            starts_on: raw.starts_on,
            ends_on: raw.ends_on,
            search_aliases: raw.search_aliases,
            reason: AuditReason::try_optional(raw.reason.as_deref())?,
        })
    }
}

fn validate_update_document_request(
    req: UpdateContentDocumentRequest,
) -> Result<ValidatedUpdateDocument, ServiceError> {
    if req.expected_revision < 1 {
        return Err(ServiceError::Unusable(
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
        body: req.text,
        tags,
        prefix: req.prefix,
        starts_on: req.starts_on,
        ends_on: req.ends_on,
        search_aliases: req
            .search_aliases
            .as_deref()
            .map(normalize_search_aliases)
            .transpose()?,
    };
    if patch == RecordPatch::default() {
        return Err(ServiceError::Unusable(
            "Provide at least one of title, body, tags, prefix, starts_on, ends_on or search_aliases to update."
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
    let params = detail_params(document_id, None, 0, i32::MAX);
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
    let detail = render_detail(raw, 0, TextOf::Description);
    Ok(api_json(StatusCode::OK, &detail))
}

#[cfg(test)]
mod tests;
