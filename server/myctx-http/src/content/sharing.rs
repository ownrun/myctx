//! What a person or circle can see, and sharing several records at once.
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use myctx_store::documents::load_file_counts;
use myctx_store::sharing::{
    ShareWith, UnshareWith, list_files_to_share, own_attached, share_records, shared_with,
    unshare_records,
};
use myctx_types::{CircleAccess, MAX_BULK_ARCHIVE_IDS, RecordUuid};
use myctx_wire::OkResponse;

use super::dto::{
    AttachedRecordView, ShareRecordsRequest, SharedRecordsQuery, SharedRecordsResponse,
    UnshareRecordsRequest, UnsharedFileView, UnsharedFilesQuery, UnsharedFilesResponse,
};
use super::mutations::reason_or_default;
use super::parsing::{DEFAULT_PAGE_SIZE, MAX_DOCUMENTS_OFFSET, MAX_DOCUMENTS_PAGE_SIZE};
use super::read::document_list_row_to_summary;
use super::record_ref;
use crate::ConsoleState;
use crate::http::{
    ApiErr, ApiResult, ConsoleRouter, bad_request, no_cache_json, parse_document_id, parse_json,
    parse_query,
};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/api/content/records", get(get_shared_records))
        .route(
            "/api/content/records/access",
            post(share).delete(stop_sharing),
        )
        .route(
            "/api/content/records/{id}/unshared-files",
            get(get_unshared_files),
        )
        .route("/api/content/records/{id}/attached", get(get_attached))
}

async fn get_shared_records(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<SharedRecordsQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(1, MAX_DOCUMENTS_PAGE_SIZE);
    let offset = query.offset.unwrap_or(0).clamp(0, MAX_DOCUMENTS_OFFSET);
    let (mut rows, files) = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(async move {
                let rows = shared_with(tx, query.with.as_ref(), limit + 1, offset).await?;
                let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
                let files = load_file_counts(tx, &ids).await?;
                Ok((rows, files))
            })
        })
        .await?;
    let next_offset = (rows.len() as i64 > limit)
        .then_some(offset + limit)
        .filter(|next| *next <= MAX_DOCUMENTS_OFFSET);
    rows.truncate(limit as usize);
    Ok(no_cache_json(&SharedRecordsResponse {
        records: rows
            .into_iter()
            .map(|row| {
                let count = files.get(&row.id).copied().unwrap_or(0);
                document_list_row_to_summary(row, false, count)
            })
            .collect(),
        next_offset,
    }))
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
    let files = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(async move {
                list_files_to_share(tx, id, query.member.as_ref(), query.circle.as_ref()).await
            })
        })
        .await?;
    Ok(no_cache_json(&UnsharedFilesResponse {
        files: files
            .into_iter()
            .map(|found| UnsharedFileView {
                file: record_ref(found.file),
                shared: found.shared,
                can_stop: found.can_stop,
            })
            .collect(),
    }))
}

async fn get_attached(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let found = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(own_attached(tx, id))
        })
        .await?;
    Ok(no_cache_json(
        &found
            .into_iter()
            .map(|found| AttachedRecordView {
                record: record_ref(found.record),
                kind: found.kind,
                revision: found.revision,
                archived: found.archived,
                also_on: found.also_on,
                shared_with: found.shared_with,
            })
            .collect::<Vec<_>>(),
    ))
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
    share_records(
        &state.pools,
        &state.write_tx(session.user_id, reason),
        req.ids,
        with,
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
    unshare_records(
        &state.pools,
        &state.write_tx(session.user_id, reason),
        req.ids,
        with,
    )
    .await?;
    Ok(no_cache_json(&OkResponse::OK))
}

fn one_of_two() -> ApiErr {
    bad_request("Name either `member` or `circle`.")
}

fn check_count(ids: &[RecordUuid]) -> Result<(), ApiErr> {
    if ids.is_empty() || ids.len() > MAX_BULK_ARCHIVE_IDS {
        return Err(bad_request(format!(
            "Name between 1 and {MAX_BULK_ARCHIVE_IDS} records."
        )));
    }
    Ok(())
}
