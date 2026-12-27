//! The trash. A record or an earlier version waits there until its time is over, and an owner can take it back.
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::routing::{get, post};
use myctx_oauth::WebSessionUser;
use myctx_store::trash;
use myctx_types::{AuditReason, RecordUuid};
use myctx_wire::OkResponse;

use super::dto::{
    DeleteRecordRequest, DeleteRecordResponse, TrashItemRequest, VersionMutationRequest, trash_view,
};
use super::mutations::{parse_version, reason_or_default, refuse_files};
use crate::ConsoleState;
use crate::http::{ApiResult, ConsoleRouter, no_cache_json, parse_document_id, parse_json};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/api/trash", get(get_trash))
        .route("/api/trash/{id}/restore", post(restore))
        .route("/api/trash/{id}/delete-now", post(delete_now))
        .route("/api/content/records/{id}/delete", post(delete_record))
        .route(
            "/api/content/records/{id}/versions/{version}/delete",
            post(delete_version),
        )
}

async fn get_trash(State(state): State<Arc<ConsoleState>>, Session(session): Session) -> ApiResult {
    let found = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), |tx| {
            Box::pin(trash::list(tx))
        })
        .await?;
    Ok(no_cache_json(&trash_view(found)))
}

async fn restore(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<TrashItemRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let version = parse_json(payload)?.version_id;
    let ctx = state.write_tx(session.user_id, "Restored from the trash".into());
    trash::restore(&state.pools, &ctx, id, version).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn delete_now(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<TrashItemRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let version = parse_json(payload)?.version_id;
    let ctx = state.write_tx(session.user_id, "Deleted for good".into());
    trash::delete_now(&state.pools, &ctx, id, version).await?;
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
    refuse_files(&req.also)?;
    delete(&state, &session, id, req.expected_revision, None, req.reason).await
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
    delete(&state, &session, id, req.expected_revision, Some(version), req.reason).await
}

async fn delete(
    state: &ConsoleState,
    session: &WebSessionUser,
    id: RecordUuid,
    expected_revision: i32,
    version: Option<i32>,
    reason: Option<AuditReason>,
) -> ApiResult {
    let days = state.config.server.trash_days;
    let reason = reason_or_default(reason.as_ref(), "Moved to the trash");
    let purge_at = state
        .pools
        .with_user_tx(&state.write_tx(session.user_id, reason), move |tx| {
            Box::pin(trash::delete(tx, id, expected_revision, days, version))
        })
        .await?;
    Ok(no_cache_json(&DeleteRecordResponse { purge_at }))
}
