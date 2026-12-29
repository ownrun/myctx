//! The trash. A record or an earlier version waits there until its time is over, and an owner can take it back.
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::routing::{get, post};
use myctx_caller::Caller;
use myctx_oauth::WebSessionUser;
use myctx_store::trash;
use myctx_types::AuditReason;
use myctx_wire::OkResponse;

use super::dto::{
    DeleteNowRequest, DeleteRecordRequest, DeleteRecordResponse, RestoreFromTrashRequest,
    VersionMutationRequest, seen_by_caller, trash_view,
};
use super::mutations::{parse_version, reason_or_default};
use crate::ConsoleState;
use crate::http::{
    ApiResult, ConsoleRouter, many_ids, no_cache_json, parse_document_id, parse_json,
};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/api/trash", get(get_trash))
        .route("/api/trash/{id}/restore", post(restore))
        .route("/api/trash/{id}/delete-now", post(delete_now))
        .route(
            "/api/content/records/{id}/delete",
            post(delete_record).layer(many_ids()),
        )
        .route(
            "/api/content/records/{id}/versions/{version}/delete",
            post(delete_version),
        )
}

async fn get_trash(State(state): State<Arc<ConsoleState>>, Session(session): Session) -> ApiResult {
    let found = trash::list(&state.pools, &session.caller()).await?;
    Ok(no_cache_json(&trash_view(found)))
}

async fn restore(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<RestoreFromTrashRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let version = parse_json(payload)?.version_id;
    let caller = session.caller().with_reason("Restored from the trash");
    trash::restore(&state.pools, &caller, id, version).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn delete_now(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<DeleteNowRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let caller = session.caller().with_reason("Deleted for good");
    trash::delete_now(&state.pools, &caller, id, req.version_id, req.purge_at).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn delete_record(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<DeleteRecordRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let days = state.config.server.trash_days;
    let caller = delete_caller(&session, req.reason);
    let also = seen_by_caller(req.also);
    let purge_at = trash::delete(
        &state.pools,
        &caller,
        id,
        req.expected_revision,
        days,
        &also,
    )
    .await?;
    Ok(no_cache_json(&DeleteRecordResponse { purge_at }))
}

async fn delete_version(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_version)): Path<(String, String)>,
    Session(session): Session,
    payload: Result<Json<VersionMutationRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let version = parse_version(&raw_version)?;
    let req = parse_json(payload)?;
    let days = state.config.server.trash_days;
    let caller = delete_caller(&session, req.reason);
    let purge_at = trash::delete_version(
        &state.pools,
        &caller,
        id,
        req.expected_revision,
        days,
        version,
    )
    .await?;
    Ok(no_cache_json(&DeleteRecordResponse { purge_at }))
}

fn delete_caller(session: &WebSessionUser, reason: Option<AuditReason>) -> Caller {
    let reason = reason_or_default(reason.as_ref(), "Moved to the trash");
    session.caller().with_reason(reason)
}
