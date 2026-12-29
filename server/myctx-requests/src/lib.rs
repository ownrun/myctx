//! How is a change made that the person allowed with one click?
//!
//! Never knows: How the change itself works: it asks the service.

mod change;
mod limits;
mod perform;

use jiff::Timestamp;
use myctx_access::Access;
use myctx_access::requests::{AskedAction, RequestedRecord, answer, ask, finish, result};
use myctx_access::rights::{RecordChange, RecordsToChange};
use myctx_access::sharing::FileLeftOut;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowTimestamp, RowValidated, from_sqlx};
use myctx_records::sensitive::set_sensitive_in_tx;
use myctx_records::trash::restore_in_tx;
use myctx_types::{
    AUDIT_ACTOR_UI, AgentId, AskedSecret, AssistantAction, AuditReason, EffectiveScopes,
    QuestionUuid, RecordUuid, RequestStatus, Sha256Hex, StoredOidcIssuer, UserId, VersionUuid,
};
use sqlx::Row;
use sqlx::types::Json;

pub use crate::change::{AccessChanged, Change, ChangedRecord, VersionReaders};
use crate::change::{Ran, readers, run, run_request, version_readers};
use crate::perform::Outcome;

/// What the person allows with one click.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Requests {
    pools: DbPools,
    access: Access,
    /// How long what is deleted stays in the trash.
    trash_days: u16,
}

impl Requests {
    pub fn new(pools: DbPools, trash_days: u16) -> Self {
        Self {
            access: Access::new(pools.clone()),
            pools,
            trash_days,
        }
    }

    /// Without the trash a deletion is final, so the person does it on the page of the record.
    fn only_a_link(&self, action: &AssistantAction) -> bool {
        self.trash_days == 0 && matches!(action, AssistantAction::Delete { .. })
    }
}

/// Ask the person to let the server do something. It tries that first and undoes it, so that the person gets no
/// question about something that cannot work. For what an assistant may do it always asks, because the answer would
/// tell a limited one what it may not see. The page tells the person. A secret of a password manager changes nothing.
pub async fn ask_action(
    requests: &Requests,
    caller: &Caller,
    action: &AssistantAction,
    why: &AuditReason,
) -> Result<AskedAction, ServiceError> {
    let Requests { pools, .. } = requests;
    let seen = call_ask(pools, caller, action, why, false).await?;
    // A link asks nothing, so it does not matter what waits or was denied.
    if seen.status != RequestStatus::New && !requests.only_a_link(action) {
        return Ok(seen);
    }
    if matches!(
        action,
        AssistantAction::SetAssistantAccess { .. } | AssistantAction::ShowPassword(_)
    ) {
        return call_ask(pools, caller, action, why, true).await;
    }
    let person = as_person(caller);
    // Nothing commits this transaction, so it is undone.
    let mut tx = pools.begin_write_tx(&person).await?;
    run_request(&mut tx, caller.user_id(), action, requests.trash_days).await?;
    tx.rollback().await.map_err(from_sqlx)?;
    if requests.only_a_link(action) {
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

/// Change who has access to records, or where they are, with the rights of the caller. It fails with `PERSON_REQUIRED` if
/// only the person can allow it. [`ask_action`] asks them.
pub async fn change_access(
    requests: &Requests,
    caller: &Caller,
    action: &AssistantAction,
) -> Result<AccessChanged, ServiceError> {
    let ran = begin(requests, caller, action, &RecordsToChange::new()).await?;
    commit(requests, action, ran).await
}

/// What the console gets for a change.
#[derive(Debug)]
pub enum ConsoleAnswer {
    Done(AccessChanged),
    /// Nothing changed. The person has to look at this first, and the next call brings the digest of `change`.
    Look {
        change: Change,
        files_left_out: Vec<FileLeftOut>,
    },
}

/// Make a change for the person in the console, if an assistant could make it without a click, or if `seen` is the
/// digest of what the person confirmed. `shown` has the revisions that the page showed.
pub async fn change_in_console(
    requests: &Requests,
    caller: &Caller,
    action: &AssistantAction,
    shown: &RecordsToChange,
    seen: Option<&Sha256Hex>,
) -> Result<ConsoleAnswer, ServiceError> {
    let (mut tx, mut ran) = begin(requests, caller, action, shown).await?;
    let unseen = match &ran.change {
        Some(change) if ran.needs_person => seen != Some(&change.digest()?),
        _ => false,
    };
    if unseen && let Some(change) = ran.change.take() {
        tx.rollback().await.map_err(from_sqlx)?;
        return Ok(ConsoleAnswer::Look {
            change,
            files_left_out: ran.done.files_left_out,
        });
    }
    if matches!(action, AssistantAction::MarkOrdinary { .. })
        && let Some(change) = &ran.change
    {
        let now = make_ordinary(&mut tx, &change.records, requests.pools.keys()).await?;
        ran.done.records.iter_mut().for_each(|record| {
            let revision = now.iter().find(|now| now.id == record.id);
            if let (Some(found), Some(now)) = (&mut record.found, revision) {
                found.revision = Some(now.revision);
            }
        });
    }
    let done = commit(requests, action, (tx, ran)).await?;
    Ok(ConsoleAnswer::Done(done))
}

/// Nothing is changed until [`commit`].
async fn begin(
    requests: &Requests,
    caller: &Caller,
    action: &AssistantAction,
    shown: &RecordsToChange,
) -> Result<(UserTx, Ran), ServiceError> {
    let mut tx = requests.pools.begin_write_tx(caller).await?;
    let days = requests.trash_days;
    let ran = run(&mut tx, caller.user_id(), action, shown, days).await?;
    Ok((tx, ran))
}

async fn commit(
    Requests { pools, .. }: &Requests,
    action: &AssistantAction,
    (tx, ran): (UserTx, Ran),
) -> Result<AccessChanged, ServiceError> {
    tx.commit().await.map_err(from_sqlx)?;
    let ordinary = matches!(action, AssistantAction::MarkOrdinary { .. });
    if ordinary || matches!(action, AssistantAction::Move { .. }) {
        pools.wake_file_indexing();
    }
    if ordinary {
        pools.wake_embeddings();
    }
    Ok(ran.done)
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

/// Who can open a record, or one version of it, after a restore from the trash. It restores it and undoes that, so the
/// database decides who may do this and whose names they see.
pub async fn who_can_open_restored(
    Requests { pools, .. }: &Requests,
    caller: &Caller,
    id: RecordUuid,
    version: Option<VersionUuid>,
) -> Result<String, ServiceError> {
    // Nothing commits this transaction, so it is undone.
    let mut tx = pools.begin_write_tx(caller).await?;
    let _ = restore_in_tx(&mut tx, id, version).await?;
    let replaced_at = match version {
        Some(version) => {
            sqlx::query("SELECT replaced_at FROM context.record_versions WHERE id = $1")
                .bind(version.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(from_sqlx)?
                .opt_timestamp("replaced_at")
        }
        None => None,
    };
    let line = readers(&mut tx, id, replaced_at).await?;
    tx.rollback().await.map_err(from_sqlx)?;
    Ok(line)
}

/// Who can open a record, and who could read an earlier version only after somebody restores it. Nothing if the caller
/// cannot open the record.
pub async fn who_reads_versions(
    Requests { pools, .. }: &Requests,
    caller: &Caller,
    id: RecordUuid,
) -> Result<Option<VersionReaders>, ServiceError> {
    version_readers(&mut pools.begin_read_tx(caller).await?, id).await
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
        kept: Vec<RecordUuid>,
        files_left_out: Vec<FileLeftOut>,
        /// After a deletion: the last day in the trash.
        purge_at: Option<Timestamp>,
    },
}

/// What became of a request, for the assistant that made it. `None` for everybody else, and if it ended or never
/// existed. This changes nothing.
pub async fn request_answer(
    Requests { access, .. }: &Requests,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<RequestAnswer>, ServiceError> {
    let Some(found) = result(access, caller, id).await? else {
        return Ok(None);
    };
    Ok(Some(match found.status {
        RequestStatus::Denied => RequestAnswer::Denied(found.ends_at),
        RequestStatus::Done => RequestAnswer::Done {
            records: found.records,
            kept: found.kept,
            files_left_out: found.files_left_out,
            purge_at: found.purge_at,
        },
        _ => RequestAnswer::Waits(found.ends_at),
    }))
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
    requests: &Requests,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<Request>, ServiceError> {
    let mut tx = requests.pools.begin_write_tx(caller).await?;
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
    let Json(action): Json<AssistantAction> = row.get("action");
    let (change, problem) =
        match run_if_possible(requests, &mut tx, caller.user_id(), id, &action).await? {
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
        action,
        allowed: row.get("allowed"),
        change,
        problem,
    }))
}

/// Which secret this request of the caller is about, if it is about one. This crate cannot know if the password manager
/// still has it.
pub async fn asked_secret(
    Requests { pools, .. }: &Requests,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<AskedSecret>, ServiceError> {
    let action: Option<Json<AssistantAction>> = pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar("SELECT action FROM context.action_requests WHERE id = $1 AND action ->> 'do' = 'show_password'")
                    .bind(id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await?;
    Ok(match action {
        Some(Json(AssistantAction::ShowPassword(secret))) => Some(secret),
        _ => None,
    })
}

/// Deny a request, or allow it with the digest of the change that the person saw, and make that change. `false` if there
/// is no such open request. A secret that the person allowed already can still be denied.
pub async fn answer_request(
    requests: &Requests,
    caller: &Caller,
    id: QuestionUuid,
    seen: Option<Sha256Hex>,
) -> Result<bool, ServiceError> {
    let Requests { pools, .. } = requests;
    let (user, keys, allow) = (caller.user_id(), pools.keys().clone(), seen.is_some());
    let requests = requests.clone();
    let answered = pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let Some(action) = answer(tx, id, allow).await? else {
                    return Ok(false);
                };
                let Some(seen) = seen else {
                    return Ok(true);
                };
                let now = run_if_possible(&requests, tx, user, id, &action).await?.ok();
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
                } = &outcome;
                finish(tx, id, unchanged, kept, files_left_out, *purge_at).await?;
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
    requests: &Requests,
    tx: &mut UserTx,
    user: UserId,
    id: QuestionUuid,
    action: &AssistantAction,
) -> Result<Result<(Change, Outcome), ServiceError>, ServiceError> {
    // The setting can change while a request waits.
    let done = if requests.only_a_link(action) {
        Err(ServiceError::person_required())
    } else {
        run_request(tx, user, action, requests.trash_days).await
    };
    match done {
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
) -> Result<Vec<RecordChange>, ServiceError> {
    let records = records
        .iter()
        .map(|record| (record.id, Some(record.revision)))
        .collect();
    set_sensitive_in_tx(tx, &records, false, keys).await
}

/// Trying again can help, so this says nothing about the request.
fn may_pass(err: &ServiceError) -> bool {
    matches!(
        err.code(),
        ErrorCode::InternalError | ErrorCode::QueryTimeout | ErrorCode::LockTimeout
    )
}
