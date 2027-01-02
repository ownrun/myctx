//! Changes that can need a click of the person: make them, or say first what they do. They can also be about circles
//! and about what an assistant may do. Only `attempt` has the rights of a person for an assistant, and it undoes what it did.

mod asked;
mod attempt;
mod perform;
mod run;

use myctx_sealing::Keys;
use myctx_types::{AuditReason, Sha256Hex};

pub use self::asked::{Request, answer_request, ask_action, open_request};
pub use self::run::{AccessChanged, Change};
use crate::access::assistant_action::AssistantAction;
use crate::access::circles::{CircleDetailOptions, load_circle_detail};
use crate::access::readers::ChangedRecord;
use crate::access::requests::AskedAction;
use crate::access::rights::{RecordChange, RecordsToChange, check_assistant_all, read_owned};
use crate::access::sharing::FileLeftOut;
use crate::changes::perform::perform;
use crate::changes::run::{Ran, run};
use crate::records::sensitive::{set_sensitive, set_sensitive_in_tx};
use crate::tx::UserTx;
use crate::{Caller, Database, ErrorCode, ServiceError};

/// What an assistant gets for a change.
#[derive(Debug)]
pub enum AssistantAnswer {
    Done(AccessChanged),
    /// Nothing changed, because only the person can allow it. The status says if they have a question now.
    Asked(AskedAction),
}

/// Make a change for an assistant with its own rights. If only the person can allow it, ask them.
pub async fn change_or_ask(
    database: &Database,
    caller: &Caller,
    action: &AssistantAction,
    why: &AuditReason,
) -> Result<AssistantAnswer, ServiceError> {
    let caller = caller.with_reason(why.as_str());
    match change(database, &caller, action).await {
        Ok(done) => Ok(AssistantAnswer::Done(done)),
        Err(err) if err.code() == ErrorCode::PersonRequired => {
            let asked = ask_action(database, &caller, action, why).await?;
            Ok(AssistantAnswer::Asked(asked))
        }
        Err(err) => Err(err),
    }
}

async fn change(
    database: &Database,
    caller: &Caller,
    action: &AssistantAction,
) -> Result<AccessChanged, ServiceError> {
    if let AssistantAction::Delete { ids, .. } | AssistantAction::MarkOrdinary { ids } = action {
        let records = RecordsToChange::new(ids, Default::default())?;
        if matches!(action, AssistantAction::Delete { .. }) {
            // Even an ordinary record or one earlier version always needs the person.
            check_ask_to_delete(database, caller, &records).await?;
            return Err(ServiceError::person_required());
        }
        // The preview only checks ownership. Here the assistant needs the right to change every
        // record, even when all are ordinary already.
        let done = set_sensitive(database, caller, &records, false).await?;
        return Ok(AccessChanged {
            records: done.records.into_iter().map(Into::into).collect(),
            ..AccessChanged::default()
        });
    }
    if let Some(name) = action.circle() {
        let mut tx = database.pools.begin_write_tx(caller).await?;
        let user = caller.user_id();
        perform(
            &mut tx,
            user,
            action,
            Default::default(),
            database.trash_days,
        )
        .await?;
        // PostgreSQL requires the person for a leave or removal, so neither reaches this read.
        let circle =
            load_circle_detail(&mut tx, name, user, CircleDetailOptions::ASSISTANT).await?;
        tx.commit().await?;
        return Ok(AccessChanged {
            circle: Some(Box::new(circle)),
            ..AccessChanged::default()
        });
    }
    let (tx, ran) = begin(database, caller, action, None).await?;
    tx.commit().await?;
    Ok(ran.done)
}

/// Check ownership and the right to ask before creating a request. Deletion stays in records::trash.
async fn check_ask_to_delete(
    Database { pools, .. }: &Database,
    caller: &Caller,
    records: &RecordsToChange,
) -> Result<(), ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    let owned = read_owned(tx, records.shown()).await?;
    check_assistant_all(tx, &owned, false, |_| true).await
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
/// digest of what the person confirmed. `shown` has the records with the revisions that the page showed, if
/// it changes records.
pub async fn change_in_console(
    database: &Database,
    caller: &Caller,
    action: &AssistantAction,
    shown: Option<&RecordsToChange>,
    seen: Option<&Sha256Hex>,
) -> Result<ConsoleAnswer, ServiceError> {
    let (mut tx, mut ran) = begin(database, caller, action, shown).await?;
    let unseen = match &ran.change {
        Some(change) if ran.needs_person => seen != Some(&change.digest()?),
        _ => false,
    };
    if unseen && let Some(change) = ran.change.take() {
        tx.rollback().await?;
        return Ok(ConsoleAnswer::Look {
            change,
            files_left_out: ran.done.files_left_out,
        });
    }
    if matches!(action, AssistantAction::MarkOrdinary { .. })
        && let Some(change) = &ran.change
    {
        let now = make_ordinary(&mut tx, &change.records, &database.keys).await?;
        ran.done.records.iter_mut().for_each(|record| {
            let revision = now.iter().find(|now| now.id == record.id);
            if let (Some(found), Some(now)) = (&mut record.found, revision) {
                found.revision = Some(now.revision);
            }
        });
    }
    tx.commit().await?;
    Ok(ConsoleAnswer::Done(ran.done))
}

/// Nothing is changed until the caller commits.
async fn begin(
    database: &Database,
    caller: &Caller,
    action: &AssistantAction,
    shown: Option<&RecordsToChange>,
) -> Result<(UserTx, Ran), ServiceError> {
    let mut tx = database.pools.begin_write_tx(caller).await?;
    let days = database.trash_days;
    let ran = run(&mut tx, caller.user_id(), action, shown, days).await?;
    Ok((tx, ran))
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
