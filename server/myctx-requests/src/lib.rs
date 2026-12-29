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
use myctx_access::requests::{AskedAction, answer, ask, take_request};
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_core::db::DbPools;
use myctx_core::tx::UserTx;
use myctx_core::{Keys, RowTimestamp, RowValidated, from_sqlx, to_raw_uuids};
use myctx_records::sensitive::set_sensitive_in_tx;
use myctx_types::{
    AUDIT_ACTOR_UI, AgentId, AssistantAction, AuditReason, EffectiveScopes, QuestionUuid,
    RecordUuid, RequestStatus, Sha256Hex, StoredOidcIssuer, UserId,
};
use sqlx::Row;
use sqlx::types::Json;

use crate::change::run;
pub use crate::change::{Change, ChangedRecord};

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
/// question about something that cannot work.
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
    let person = as_person(caller);
    // Nothing commits this transaction, so it is undone.
    let mut tx = pools.begin_write_tx(&person).await?;
    let change = run(&mut tx, caller.user_id(), action).await?;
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

/// The assistants of the person with their approvals, once after the person allowed [`AssistantAction::ListAssistants`].
/// `None` if they did not, or if the assistant got the answer already.
pub async fn take_assistants(
    Requests { access, .. }: &Requests,
    caller: &Caller,
    only: Option<&AgentId>,
    approvals: u32,
) -> Result<Option<Vec<(AgentDirectoryEntry, Approvals)>>, ServiceError> {
    let person = as_person(caller);
    let mut agents = directory(access, &person).await?;
    agents.retain(|agent| only.is_none_or(|id| agent.id == *id));
    let ids: Vec<AgentId> = agents.iter().map(|agent| agent.id.clone()).collect();
    let allowed = approvals_by_agent(access, &person, &ids, Some(approvals)).await?;
    // Last, so that a failed read does not use up the answer.
    let taken = take_request(access, caller, &AssistantAction::ListAssistants).await?;
    Ok(taken.then(|| agents.into_iter().zip(allowed).collect()))
}

/// Who opened a record, once after the person allowed [`AssistantAction::ListReads`]. `None` as in [`take_assistants`].
pub async fn take_reads(
    Requests { access, .. }: &Requests,
    caller: &Caller,
    id: RecordUuid,
) -> Result<Option<Vec<RecordRead>>, ServiceError> {
    let reads = record_reads(access, &as_person(caller), id).await?;
    let taken = take_request(access, caller, &AssistantAction::ListReads { ids: [id] }).await?;
    Ok(taken.then_some(reads))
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
        "SELECT q.action, g.agent_id, coalesce(g.custom_name, g.default_name, 'Unidentified app') AS agent_name,
                q.reported_name, g.client_id, g.issuer, g.client_id = 'external-as' AS unidentified, q.why, q.asked_at, q.answer_until
         FROM context.action_requests q JOIN context.agents g USING (user_id, agent_id) WHERE q.id = $1",
    )
    .bind(id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?
    else {
        return Ok(None);
    };
    let Json(action): Json<AssistantAction> = row.get("action");
    let change = run_if_possible(&mut tx, caller.user_id(), id, &action).await?;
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
                let ordinary = matches!(action, AssistantAction::MarkOrdinary { .. });
                if ordinary {
                    // Editing and sharing them waits, so the look is still true when they change.
                    sqlx::query("SELECT FROM context.records WHERE id = ANY($1) ORDER BY id FOR UPDATE")
                        .bind(to_raw_uuids(action.records()))
                        .execute(&mut **tx)
                        .await
                        .map_err(from_sqlx)?;
                }
                let now = run_if_possible(tx, user, id, &action).await?;
                let digest = now.as_ref().map(Change::digest).transpose()?;
                let Some(change) = now.filter(|_| digest == Some(seen)) else {
                    // This also undoes the change and the answer.
                    return Err(ServiceError::tool(
                        ErrorCode::VersionConflict,
                        "Something changed since you opened this. Load the page again and look once more.",
                    ));
                };
                if ordinary {
                    make_ordinary(tx, &change.records, &keys).await?;
                }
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

/// `None` if it cannot be done any more. The log says why.
async fn run_if_possible(
    tx: &mut UserTx,
    user: UserId,
    id: QuestionUuid,
    action: &AssistantAction,
) -> Result<Option<Change>, ServiceError> {
    match run(tx, user, action).await {
        Ok(change) => Ok(Some(change)),
        Err(err) if may_pass(&err) => Err(err),
        Err(err) => {
            tracing::info!(request = %id, error = %err, "a request cannot be done any more");
            Ok(None)
        }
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
