//! The trash. A record or an earlier version waits there until its time is over, and an owner can take it back.
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::routing::{get, post};
use myctx_core::db::TxContext;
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
    payload: Result<Json<RestoreFromTrashRequest>, JsonRejection>,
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
    payload: Result<Json<DeleteNowRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let ctx = state.write_tx(session.user_id, "Deleted for good".into());
    trash::delete_now(&state.pools, &ctx, id, req.version_id, req.purge_at).await?;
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
    let ctx = delete_ctx(&state, &session, req.reason);
    let also = seen_by_caller(req.also);
    let purge_at = state
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(async move { trash::delete(tx, id, req.expected_revision, days, &also).await })
        })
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
    let ctx = delete_ctx(&state, &session, req.reason);
    let purge_at = state
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(trash::delete_version(
                tx,
                id,
                req.expected_revision,
                days,
                version,
            ))
        })
        .await?;
    Ok(no_cache_json(&DeleteRecordResponse { purge_at }))
}

fn delete_ctx(
    state: &ConsoleState,
    session: &WebSessionUser,
    reason: Option<AuditReason>,
) -> TxContext {
    let reason = reason_or_default(reason.as_ref(), "Moved to the trash");
    state.write_tx(session.user_id, reason)
}
