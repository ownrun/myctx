//! What a person or circle can see, and sharing several records at once.
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use myctx_access::sharing::{AccessChange, change_access, list_files_to_share};
use myctx_console_api::access::{
    ShareRecordsRequest, UnshareRecordsRequest, UnsharedFileView, UnsharedFilesQuery,
    UnsharedFilesResponse,
};
use myctx_console_api::{OkResponse, endpoints};
use myctx_types::{CircleAccess, MAX_BULK_ARCHIVE_IDS, RecordUuid, ShareWith, UnshareWith};

use super::views::record_ref;
use crate::ConsoleState;
use crate::http::{
    ApiErr, ApiResult, bad_request, no_cache_json, parse_document_id, parse_json, parse_query,
};
use crate::http::{ConsoleRouter, EndpointRouter as _};
use crate::records::mutations::reason_or_default;
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::SHARE_RECORDS, share)
        .on(endpoints::UNSHARE_RECORDS, stop_sharing)
        .on(endpoints::LIST_UNSHARED_FILES, get_unshared_files)
}

async fn get_unshared_files(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    query: Result<Query<UnsharedFilesQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let query = parse_query(query)?;
    if query.member.is_some() == query.circle.is_some() {
        return Err(one_of_two());
    }
    let files = list_files_to_share(
        &state.access,
        &session.caller(),
        id,
        query.member.as_ref(),
        query.circle.as_ref(),
    )
    .await?;
    Ok(no_cache_json(&UnsharedFilesResponse {
        files: files
            .into_iter()
            .map(|found| UnsharedFileView {
                file: record_ref(found.file),
                archived_at: found.archived_at,
                shared: found.shared,
                can_stop: found.can_stop,
            })
            .collect(),
    }))
}

async fn share(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ShareRecordsRequest>, JsonRejection>,
) -> ApiResult {
    let req = parse_json(payload)?;
    check_count(&req.ids)?;
    let with = match (req.member, req.role, req.circle, req.access) {
        (Some(member), Some(role), None, None) => ShareWith::Member(member, role),
        (None, None, Some(circle), access) => {
            ShareWith::Circle(circle, access.unwrap_or(CircleAccess::Write))
        }
        _ => {
            return Err(bad_request(
                "Name either `member` and `role`, or `circle` and `access`.",
            ));
        }
    };
    let reason = reason_or_default(req.reason.as_ref(), "Shared from web console");
    change_access(
        &state.access,
        &session.caller().with_reason(reason),
        req.ids,
        AccessChange::Share(with),
        req.confirm_share_sensitive.unwrap_or(false),
    )
    .await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn stop_sharing(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<UnshareRecordsRequest>, JsonRejection>,
) -> ApiResult {
    let req = parse_json(payload)?;
    check_count(&req.ids)?;
    let with = match (req.member, req.circle) {
        (Some(member), None) => UnshareWith::Member(member),
        (None, Some(circle)) => UnshareWith::Circle(circle),
        _ => return Err(one_of_two()),
    };
    let reason = reason_or_default(req.reason.as_ref(), "Stopped sharing from web console");
    change_access(
        &state.access,
        &session.caller().with_reason(reason),
        req.ids,
        AccessChange::Unshare(with),
        false,
    )
    .await?;
    Ok(no_cache_json(&OkResponse::OK))
}

fn one_of_two() -> ApiErr {
    bad_request("Name either `member` or `circle`.")
}

pub(crate) fn check_count(ids: &[RecordUuid]) -> Result<(), ApiErr> {
    if ids.is_empty() || ids.len() > MAX_BULK_ARCHIVE_IDS {
        return Err(bad_request(format!(
            "Name between 1 and {MAX_BULK_ARCHIVE_IDS} records."
        )));
    }
    Ok(())
}
