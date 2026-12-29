//! Changes that an assistant asks the person for: the request, the answer, and that an answer counts once.
//! `myctx-requests` shows what would change and makes the change.
use jiff::Timestamp;
use myctx_caller::{Caller, ServiceError};
use myctx_core::tx::UserTx;
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
use myctx_types::{AssistantAction, AuditReason, CircleName, QuestionUuid, RequestStatus};
use sqlx::types::Json;

use crate::Access;

/// What the assistant learns.
#[derive(Debug, Clone)]
pub struct AskedAction {
    pub status: RequestStatus,
    /// The end of the request or of the denial.
    pub ends_at: Option<Timestamp>,
    pub id: Option<QuestionUuid>,
}

/// What the person said about this action, or a new request if they said nothing yet and `create` is set.
pub async fn ask(
    tx: &mut UserTx,
    action: &AssistantAction,
    why: &AuditReason,
    create: bool,
) -> Result<AskedAction, ServiceError> {
    let row = sqlx::query("SELECT * FROM context.ask_action($1, $2, $3, $4, $5)")
        .bind(Json(action))
        .bind(to_raw_uuids(action.records()))
        .bind(action.circle().map(CircleName::as_str))
        .bind(why.as_str())
        .bind(create)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(AskedAction {
        status: row.validated("status")?,
        ends_at: row.opt_timestamp("ends_at"),
        id: row.opt_entity_uuid("request_id")?,
    })
}

/// Answer a request. Returns what the assistant asked for, or `None` if there is no such open request. Whoever allows
/// it makes the change in the same transaction.
pub async fn answer(
    tx: &mut UserTx,
    id: QuestionUuid,
    allow: bool,
) -> Result<Option<AssistantAction>, ServiceError> {
    let action: Option<Json<AssistantAction>> =
        sqlx::query_scalar("SELECT context.answer_request($1, $2)")
            .bind(id.as_uuid())
            .bind(allow)
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
    Ok(action.map(|Json(action)| action))
}

/// Whether the person allowed exactly this a moment ago. The assistant learns that once, also if it cannot find the
/// record any more.
pub async fn take_request(
    Access { pools }: &Access,
    caller: &Caller,
    action: &AssistantAction,
) -> Result<bool, ServiceError> {
    let action = action.clone();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar("SELECT context.take_request($1)")
                    .bind(Json(&action))
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await
}
