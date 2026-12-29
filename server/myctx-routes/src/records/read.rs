use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use myctx_caller::ServiceError;
use myctx_console_api::endpoints;
use myctx_console_api::records::{
    AttachedRecordView, ContentVersionDetailResponse, VersionDetailQuery,
};
use myctx_records::documents::{compute_body_pagination, history, open_document_version};
use myctx_records::files::own_attached;

use super::mutations::parse_version;
use super::parsing::parse_version_detail_params;
use super::views::{history_view, version_contents};
use crate::ConsoleState;
use crate::access::views::record_ref;
use crate::http::{
    ApiErr, ApiResult, api_error, api_json, no_cache_json, parse_document_id, parse_query,
};
use crate::http::{ConsoleRouter, EndpointRouter as _};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::LIST_VERSIONS, get_api_content_document_versions)
        .on(endpoints::GET_VERSION, get_api_content_document_version)
        .on(endpoints::LIST_ATTACHED, get_attached)
}

async fn get_api_content_document_versions(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let caller = session.caller();

    let res = history::list(&state.records, &caller, document_id).await;
    match res {
        Ok(Some(history)) => Ok(api_json(StatusCode::OK, &history_view(history))),
        Ok(None) | Err(ServiceError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Document not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}

async fn get_api_content_document_version(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_version)): Path<(String, String)>,
    query: Result<Query<VersionDetailQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let version = parse_version(&raw_version)?;
    let query = parse_query(query)?;
    let params = parse_version_detail_params(&query);
    let caller = session
        .caller()
        .with_reason("Opened version in web console");
    let res = open_document_version(
        &state.records,
        &caller,
        document_id,
        version,
        params.body_offset,
        params.max_body_chars,
    )
    .await;
    let ver = match res {
        Ok(Some(ver)) => ver,
        Ok(None) | Err(ServiceError::Tool { .. }) => {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "Version not found.",
            )));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };
    let returned_chars = ver.body.chars().count();
    let (body_total_chars, body_offset, body_truncated, next_body_offset) =
        compute_body_pagination(params.body_offset, ver.body_total_chars, returned_chars);

    Ok(api_json(
        StatusCode::OK,
        &ContentVersionDetailResponse {
            record_id: document_id,
            version_id: ver.version_id,
            version: ver.version,
            changed_at: ver.changed_at,
            changed_by: ver.changed_by,
            actor_app: ver.actor_app,
            change_reason: ver.change_reason,
            changed_fields: ver.changed_fields,
            title: ver.title,
            body: ver.body,
            body_total_chars,
            body_offset,
            body_truncated,
            next_body_offset,
            tags: ver.tags,
            starts_on: ver.starts_on,
            ends_on: ver.ends_on,
            contents: ver.contents.map(version_contents),
        },
    ))
}

async fn get_attached(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let found = own_attached(&state.records, &session.caller(), id).await?;
    Ok(no_cache_json(
        &found
            .into_iter()
            .map(|found| AttachedRecordView {
                record: record_ref(found.record),
                revision: found.revision,
                archived: found.archived_at.is_some(),
                also_on: found.also_on,
                shared_with: found.shared_with,
            })
            .collect::<Vec<_>>(),
    ))
}
