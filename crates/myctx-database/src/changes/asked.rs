//! What an assistant asks the person for: tried and undone before it asks, shown to the person, and made when they
//! allow it, in the transaction that answers the request.
use jiff::Timestamp;
use myctx_types::{AgentId, AuditReason, QuestionUuid, Sha256Hex, StoredOidcIssuer, UserId};
use sqlx::Row;
use sqlx::types::Json;

use crate::access::assistant_action::AssistantAction;
use crate::access::requests::{AskedAction, RequestStatus, answer, ask, finish};
use crate::changes::attempt::try_as_person;
use crate::changes::make_ordinary;
use crate::changes::perform::Outcome;
use crate::changes::run::{Change, run_request};
use crate::db::DbPools;
use crate::tx::UserTx;
use crate::{Caller, Database, ErrorCode, ServiceError};
use crate::{RowTimestamp, RowValidated, from_sqlx};

/// Without the trash a deletion is final, so the person does it on the page of the record.
fn only_a_link(database: &Database, action: &AssistantAction) -> bool {
    database.trash_days == 0 && matches!(action, AssistantAction::Delete { .. })
}

/// Ask the person to let the server do something. It tries that first and undoes it, so that the person gets no
/// question about something that cannot work. For what an assistant may do it always asks, because the answer would
/// tell a limited one what it may not see. The page tells the person. A secret of a password manager changes nothing.
pub async fn ask_action(
    database: &Database,
    caller: &Caller,
    action: &AssistantAction,
    why: &AuditReason,
) -> Result<AskedAction, ServiceError> {
    if matches!(
        action,
        AssistantAction::DeleteMail { .. }
            | AssistantAction::SendMail { .. }
            | AssistantAction::DeleteConnectedFile { .. }
    ) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Use the dedicated connected account request.",
        ));
    }
    let pools = &database.pools;
    let seen = call_ask(pools, caller, action, why, false).await?;
    // A link asks nothing, so it does not matter what waits or was denied.
    if seen.status != RequestStatus::New && !only_a_link(database, action) {
        return Ok(seen);
    }
    if matches!(
        action,
        AssistantAction::SetAssistantAccess { .. }
            | AssistantAction::UseAccount { .. }
            | AssistantAction::ShowPassword(_)
    ) {
        return call_ask(pools, caller, action, why, true).await;
    }
    try_as_person(database, caller, action).await?;
    if only_a_link(database, action) {
        return Ok(AskedAction {
            status: RequestStatus::Link,
            ends_at: None,
            id: None,
        });
    }
    call_ask(pools, caller, action, why, true).await
}

async fn call_ask(
    pools: &DbPools,
    caller: &Caller,
    action: &AssistantAction,
    why: &AuditReason,
    create: bool,
) -> Result<AskedAction, ServiceError> {
    let (action, why) = (action.clone(), why.clone());
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { ask(tx, &action, &why, create).await })
        })
        .await
}

/// A request that waits for the person: for an answer, or for their phone.
#[derive(Debug, Clone)]
pub struct Request {
    pub id: QuestionUuid,
    pub agent_id: AgentId,
    pub agent_name: String,
    pub reported_name: Option<String>,
    pub client: String,
    pub issuer: StoredOidcIssuer,
    pub unidentified: bool,
    pub why: Option<String>,
    pub asked_at: Timestamp,
    pub answer_until: Timestamp,
    pub action: AssistantAction,
    /// The person allowed to show a secret, and the assistant did not get it yet.
    pub allowed: bool,
    /// Missing if it cannot be done any more, for example because the person did it already.
    pub change: Option<Change>,
    /// Then why it cannot be done, if the assistant did not learn that.
    pub problem: Option<String>,
}

/// A request with what it would change now. `None` once it is answered, its time is over, or it belongs to somebody
/// else. One for a secret stays after the answer, until the assistant got it. This makes the change and undoes it.
pub async fn open_request(
    database: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<Request>, ServiceError> {
    let mut tx = database.pools.begin_write_tx(caller).await?;
    let Some(row) = sqlx::query(
        "SELECT context.request_action(q) AS action, g.agent_id, coalesce(g.custom_name, g.default_name, 'Unidentified app') AS agent_name,
                q.reported_name, g.client_id, g.issuer, g.client_id = 'external-as' AS unidentified, q.why, q.asked_at, q.answer_until,
                q.done_at IS NOT NULL AS allowed
         FROM context.action_requests q JOIN context.agents g USING (user_id, agent_id)
         WHERE q.id = $1 AND (context.request_open(q) OR context.password_allowed(q))",
    )
    .bind(id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?
    else {
        return Ok(None);
    };
    let Json(action): Json<AssistantAction> = row.try_get("action").map_err(from_sqlx)?;
    let (change, problem) = if matches!(
        action,
        AssistantAction::DeleteMail { .. }
            | AssistantAction::SendMail { .. }
            | AssistantAction::DeleteConnectedFile { .. }
    ) {
        // The owner opens the sealed request separately.
        (None, None)
    } else {
        match run_if_possible(database, &mut tx, caller.user_id(), id, &action).await? {
            Ok((change, _)) => (Some(change), None),
            Err(err) => {
                let untold = matches!(action, AssistantAction::SetAssistantAccess { .. });
                (None, untold.then(|| err.public_message().into_owned()))
            }
        }
    };
    tx.rollback().await?;
    Ok(Some(Request {
        id,
        agent_id: row.validated("agent_id")?,
        agent_name: row.get("agent_name"),
        reported_name: row.get("reported_name"),
        client: row.get("client_id"),
        issuer: row.validated("issuer")?,
        unidentified: row.get("unidentified"),
        why: row.get("why"),
        asked_at: row.timestamp("asked_at"),
        answer_until: row.timestamp("answer_until"),
        action,
        allowed: row.get("allowed"),
        change,
        problem,
    }))
}

/// Deny a request, or allow it with the digest of the change that the person saw, and make that change. `false` if there
/// is no such open request. A secret that the person allowed already can still be denied.
pub async fn answer_request(
    database: &Database,
    caller: &Caller,
    id: QuestionUuid,
    seen: Option<Sha256Hex>,
) -> Result<bool, ServiceError> {
    let pools = &database.pools;
    let (user, keys, allow) = (caller.user_id(), database.keys.clone(), seen.is_some());
    let attempt = database.clone();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let Some(action) = answer(tx, id, allow).await? else {
                    return Ok(false);
                };
                let Some(seen) = seen else {
                    return Ok(true);
                };
                let now = run_if_possible(&attempt, tx, user, id, &action).await?.ok();
                let digest = now.as_ref().map(|(change, _)| change.digest()).transpose()?;
                let Some((change, outcome)) = now.filter(|_| digest == Some(seen)) else {
                    // This also undoes the change and the answer.
                    return Err(ServiceError::tool(
                        ErrorCode::VersionConflict,
                        "Something changed since you opened this. Load the page again and look once more.",
                    ));
                };
                if matches!(action, AssistantAction::MarkOrdinary { .. }) {
                    make_ordinary(tx, &change.records, &keys).await?;
                }
                let Outcome {
                    unchanged,
                    kept,
                    files_left_out,
                    purge_at,
                    ..
                } = &outcome;
                finish(tx, id, unchanged, kept, files_left_out, *purge_at).await?;
                Ok(true)
            })
        })
        .await
}

/// The inner error is why it cannot be done any more. The log says it too.
async fn run_if_possible(
    database: &Database,
    tx: &mut UserTx,
    user: UserId,
    id: QuestionUuid,
    action: &AssistantAction,
) -> Result<Result<(Change, Outcome), ServiceError>, ServiceError> {
    // The setting can change while a request waits.
    let done = if only_a_link(database, action) {
        Err(ServiceError::person_required())
    } else {
        run_request(tx, user, action, database.trash_days).await
    };
    match done {
        Err(err) if may_pass(&err) => Err(err),
        done => Ok(done.inspect_err(|err| {
            tracing::info!(request = %id, error = %err, "a request cannot be done any more");
        })),
    }
}

/// Trying again can help, so this says nothing about the request.
fn may_pass(err: &ServiceError) -> bool {
    matches!(
        err.code(),
        ErrorCode::InternalError
            | ErrorCode::QueryTimeout
            | ErrorCode::LockTimeout
            | ErrorCode::Unavailable
    )
}
