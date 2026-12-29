//! How is a change made that the person allowed with one click?
//!
//! Never knows: How the change itself works: it asks the service.

mod change;
mod limits;
mod perform;

use jiff::Timestamp;
use myctx_access::Access;
use myctx_access::agents::{AgentDirectoryEntry, directory};
use myctx_access::approvals::{Approvals, RecordRead, approvals_by_agent, record_reads};
use myctx_access::requests::{AskedAction, RequestedRecord, answer, ask, finish, result};
use myctx_access::sharing::RecordName;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowTimestamp, RowValidated, from_sqlx};
use myctx_records::sensitive::set_sensitive_in_tx;
use myctx_types::{
    AUDIT_ACTOR_UI, AgentId, AssistantAction, AuditReason, EffectiveScopes, QuestionUuid,
    RequestStatus, Sha256Hex, StoredOidcIssuer, UserId,
};
use sqlx::Row;
use sqlx::types::Json;

use crate::change::run;
pub use crate::change::{Change, ChangedRecord};
use crate::perform::Outcome;

/// What the person allows with one click.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Requests {
    pools: DbPools,
    access: Access,
}

impl Requests {
    pub fn new(pools: DbPools) -> Self {
        Self {
            access: Access::new(pools.clone()),
            pools,
        }
    }
}

/// Ask the person to let the server do something. It tries that first and undoes it, so that the person gets no
/// question about something that cannot work. Only for what an assistant may do it always asks, because the answer would
/// tell a limited one what it may not see. The page tells the person.
pub async fn ask_action(
    Requests { pools, .. }: &Requests,
    caller: &Caller,
    action: &AssistantAction,
    expected_revision: Option<i32>,
    why: &AuditReason,
) -> Result<AskedAction, ServiceError> {
    let seen = call_ask(pools, caller, action, why, false).await?;
    if seen.status != RequestStatus::New {
        return Ok(seen);
    }
    if matches!(action, AssistantAction::SetAssistantAccess { .. }) {
        return call_ask(pools, caller, action, why, true).await;
    }
    let person = as_person(caller);
    // Nothing commits this transaction, so it is undone.
    let mut tx = pools.begin_write_tx(&person).await?;
    let (change, _) = run(&mut tx, caller.user_id(), action).await?;
    if let (Some(expected), Some(record)) = (expected_revision, change.records.first())
        && expected != record.revision
    {
        return Err(ServiceError::tool(
            ErrorCode::VersionConflict,
            "The record changed. Load it again before you ask the person.",
        ));
    }
    tx.rollback().await.map_err(from_sqlx)?;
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

/// The rights with which the server does what the person allowed, or tries it out before it asks them.
#[expect(
    clippy::disallowed_methods,
    reason = "the person allowed it, or it is undone"
)]
fn as_person(caller: &Caller) -> Caller {
    Caller::new(
        caller.user_id(),
        EffectiveScopes::console_full(),
        AUDIT_ACTOR_UI,
    )
}

/// What the assistant learns with the ID of its request.
#[derive(Debug)]
pub enum RequestAnswer {
    /// The person can still answer until then.
    Waits(Timestamp),
    /// It cannot ask about the same before that.
    Denied(Timestamp),
    Done {
        records: Vec<RequestedRecord>,
        files_left_out: Vec<RecordName>,
    },
    /// The assistants of the person with their approvals.
    Assistants(Vec<(AgentDirectoryEntry, Approvals)>),
    /// Who opened a record.
    Reads(Vec<RecordRead>),
    /// It may read the sign-ins now.
    SignIns,
}

/// What became of a request, for the assistant that made it. `None` for everybody else, and if it ended or never
/// existed. This changes nothing. `approvals` is the most for each assistant.
pub async fn request_answer(
    Requests { access, .. }: &Requests,
    caller: &Caller,
    id: QuestionUuid,
    approvals: u32,
) -> Result<Option<RequestAnswer>, ServiceError> {
    let Some(found) = result(access, caller, id).await? else {
        return Ok(None);
    };
    let person = as_person(caller);
    Ok(Some(match (found.status, found.action) {
        (RequestStatus::Denied, _) => RequestAnswer::Denied(found.ends_at),
        (RequestStatus::Done, AssistantAction::ListAssistants) => {
            let agents = directory(access, &person).await?;
            let ids: Vec<AgentId> = agents.iter().map(|agent| agent.id.clone()).collect();
            let allowed = approvals_by_agent(access, &person, &ids, Some(approvals)).await?;
            RequestAnswer::Assistants(agents.into_iter().zip(allowed).collect())
        }
        (RequestStatus::Done, AssistantAction::ListReads { ids: [record] }) => {
            RequestAnswer::Reads(record_reads(access, &person, record).await?)
        }
        (RequestStatus::Done, AssistantAction::ListSignIns) => RequestAnswer::SignIns,
        (RequestStatus::Done, _) => RequestAnswer::Done {
            records: found.records,
            files_left_out: found.files_left_out,
        },
        _ => RequestAnswer::Waits(found.ends_at),
    }))
}

/// A request that waits for the person.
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
    /// Missing if it cannot be done any more, for example because the person did it already.
    pub change: Option<Change>,
    /// Then why it cannot be done, if the assistant did not learn that.
    pub problem: Option<String>,
}

/// A request with what it would change now. `None` once it is answered, its time is over, or it belongs to somebody
/// else. This makes the change and undoes it.
pub async fn open_request(
    Requests { pools, .. }: &Requests,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<Request>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let Some(row) = sqlx::query(
        "SELECT context.request_action(q) AS action, g.agent_id, coalesce(g.custom_name, g.default_name, 'Unidentified app') AS agent_name,
                q.reported_name, g.client_id, g.issuer, g.client_id = 'external-as' AS unidentified, q.why, q.asked_at, q.answer_until
         FROM context.action_requests q JOIN context.agents g USING (user_id, agent_id)
         WHERE q.id = $1 AND context.request_open(q)",
    )
    .bind(id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?
    else {
        return Ok(None);
    };
    let Json(action): Json<AssistantAction> = row.get("action");
    let (change, problem) = match run_if_possible(&mut tx, caller.user_id(), id, &action).await? {
        Ok((change, _)) => (Some(change), None),
        Err(err) => {
            let untold = matches!(action, AssistantAction::SetAssistantAccess { .. });
            (None, untold.then(|| err.public_message().into_owned()))
        }
    };
    tx.rollback().await.map_err(from_sqlx)?;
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
        change,
        problem,
    }))
}

/// Deny a request, or allow it with the digest of the change that the person saw, and make that change. `false` if there
/// is no such open request.
pub async fn answer_request(
    Requests { pools, .. }: &Requests,
    caller: &Caller,
    id: QuestionUuid,
    seen: Option<Sha256Hex>,
) -> Result<bool, ServiceError> {
    let (user, keys, allow) = (caller.user_id(), pools.keys().clone(), seen.is_some());
    let answered = pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let Some(action) = answer(tx, id, allow).await? else {
                    return Ok(false);
                };
                let Some(seen) = seen else {
                    return Ok(true);
                };
                let now = run_if_possible(tx, user, id, &action).await?.ok();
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
                finish(tx, id, &outcome.unchanged, &outcome.files_left_out).await?;
                Ok(true)
            })
        })
        .await?;
    if answered && allow {
        pools.wake_file_indexing();
        pools.wake_embeddings();
    }
    Ok(answered)
}

/// The inner error is why it cannot be done any more. The log says it too.
async fn run_if_possible(
    tx: &mut UserTx,
    user: UserId,
    id: QuestionUuid,
    action: &AssistantAction,
) -> Result<Result<(Change, Outcome), ServiceError>, ServiceError> {
    match run(tx, user, action).await {
        Err(err) if may_pass(&err) => Err(err),
        done => Ok(done.inspect_err(|err| {
            tracing::info!(request = %id, error = %err, "a request cannot be done any more");
        })),
    }
}

/// Decrypt the records that the person saw, now that they allowed it.
async fn make_ordinary(
    tx: &mut UserTx,
    records: &[ChangedRecord],
    keys: &Keys,
) -> Result<(), ServiceError> {
    let records = records
        .iter()
        .map(|record| (record.id, Some(record.revision)))
        .collect();
    set_sensitive_in_tx(tx, &records, false, keys).await?;
    Ok(())
}

/// Trying again can help, so this says nothing about the request.
fn may_pass(err: &ServiceError) -> bool {
    matches!(
        err.code(),
        ErrorCode::InternalError | ErrorCode::QueryTimeout | ErrorCode::LockTimeout
    )
}
