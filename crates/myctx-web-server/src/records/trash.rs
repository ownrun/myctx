//! The trash. A record or an earlier version waits there until its time is over, and an owner can take it back.
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use myctx_console_api::records::{
    DeleteNowRequest, DeleteRecordResponse, DeleteRecordsRequest, DeleteVersionRequest,
    RestoreFromTrashRequest, WhoCanOpenResponse,
};
use myctx_console_api::{OkResponse, endpoints};
use myctx_database::ServiceError;
use myctx_database::access::assistant_action::AssistantAction;
use myctx_database::access::rights::RecordsToChange;
use myctx_database::records::trash;
use myctx_identity::WebSessionUser;
use myctx_types::{AuditReason, ExpectedRevision, Sha256Hex};

use crate::ConsoleState;
use crate::access::sharing::change;
use crate::http::EndpointRouter as _;
use crate::http::{
    ApiResult, ConsoleRouter, no_cache_json, parse_document_id, parse_json, parse_query,
};
use crate::records::mutations::{parse_version, reason_or_default, records_to_change};
use crate::records::views::trash_view;
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::LIST_TRASH, get_trash)
        .on(endpoints::RESTORE_FROM_TRASH, restore)
        .on(endpoints::WHO_CAN_OPEN_RESTORED, who_can_open)
        .on(endpoints::DELETE_NOW, delete_now)
        .on(endpoints::DELETE_RECORDS, delete_records)
        .on(endpoints::DELETE_VERSION, delete_version)
}

async fn get_trash(State(state): State<Arc<ConsoleState>>, Session(session): Session) -> ApiResult {
    let found = trash::list(&state.database, &session.caller()).await?;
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
    trash::restore(&state.database, &caller, id, version).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn who_can_open(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    query: Result<Query<RestoreFromTrashRequest>, QueryRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let version = parse_query(query)?.version_id;
    let who_can_open =
        trash::who_can_open_restored(&state.database, &session.caller(), id, version).await?;
    Ok(no_cache_json(&WhoCanOpenResponse { who_can_open }))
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
    trash::delete_now(&state.database, &caller, id, req.version_id, req.purge_at).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn delete_records(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<DeleteRecordsRequest>, JsonRejection>,
) -> ApiResult {
    let req = parse_json(payload)?;
    let records = records_to_change(&req.ids, req.expected_revisions, true)?;
    delete(&state, &session, records, None, req.seen, req.reason).await
}

async fn delete_version(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_version)): Path<(String, String)>,
    Session(session): Session,
    payload: Result<Json<DeleteVersionRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let version = parse_version(&raw_version)?;
    let req = parse_json(payload)?;
    let revision = ExpectedRevision::try_new(req.expected_revision).map_err(ServiceError::from)?;
    let record = RecordsToChange::one(id, revision);
    delete(
        &state,
        &session,
        record,
        Some(version),
        req.seen,
        req.reason,
    )
    .await
}

async fn delete(
    state: &ConsoleState,
    session: &WebSessionUser,
    records: RecordsToChange,
    version: Option<i32>,
    seen: Option<Sha256Hex>,
    reason: Option<AuditReason>,
) -> ApiResult {
    let reason = reason_or_default(reason.as_ref(), "Moved to the trash");
    let caller = session.caller().with_reason(reason);
    let action = AssistantAction::Delete {
        ids: records.ids(),
        version,
    };
    let done = change(state, &caller, &action, Some(&records), seen).await?;
    let purge_at = done.purge_at.ok_or_else(|| {
        ServiceError::Internal(anyhow::anyhow!("a deletion has no last day in the trash"))
    })?;
    Ok(no_cache_json(&DeleteRecordResponse { purge_at }))
}
