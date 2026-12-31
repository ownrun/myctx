//! Changes that can need a click of the person: make them, or say first what they do. They can also be about circles
//! and about what an assistant may do. Only `attempt` has the rights of a person for an assistant, and it undoes what it did.

mod asked;
mod attempt;
mod perform;
mod run;

use myctx_access::readers::ChangedRecord;
use myctx_access::rights::{RecordChange, RecordsToChange};
use myctx_access::sharing::FileLeftOut;
use myctx_caller::{Caller, ServiceError};
use myctx_sealing::Keys;
use myctx_transactions::db::DbPools;
use myctx_transactions::from_sqlx;
use myctx_transactions::tx::UserTx;
use myctx_types::{AssistantAction, Sha256Hex};

pub use self::asked::{Request, answer_request, ask_action, open_request};
pub use self::run::{AccessChanged, Change};
use self::run::{Ran, run};
use crate::sensitive::set_sensitive_in_tx;
use crate::signals::Signals;

/// The database, and what a change of records needs to know from the settings.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Changes {
    pools: DbPools,
    keys: Keys,
    signals: Signals,
    /// How long what is deleted stays in the trash.
    trash_days: u16,
}

impl Changes {
    pub fn new(pools: DbPools, keys: Keys, signals: Signals, trash_days: u16) -> Self {
        Self {
            pools,
            keys,
            signals,
            trash_days,
        }
    }
}

/// Change who has access to records, or where they are, with the rights of the caller. It fails with `PERSON_REQUIRED` if
/// only the person can allow it. [`ask_action`] asks them.
pub async fn change_access(
    changes: &Changes,
    caller: &Caller,
    action: &AssistantAction,
) -> Result<AccessChanged, ServiceError> {
    let ran = begin(changes, caller, action, &RecordsToChange::new()).await?;
    commit(changes, action, ran).await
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
    changes: &Changes,
    caller: &Caller,
    action: &AssistantAction,
    shown: &RecordsToChange,
    seen: Option<&Sha256Hex>,
) -> Result<ConsoleAnswer, ServiceError> {
    let (mut tx, mut ran) = begin(changes, caller, action, shown).await?;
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
        let now = make_ordinary(&mut tx, &change.records, &changes.keys).await?;
        ran.done.records.iter_mut().for_each(|record| {
            let revision = now.iter().find(|now| now.id == record.id);
            if let (Some(found), Some(now)) = (&mut record.found, revision) {
                found.revision = Some(now.revision);
            }
        });
    }
    let done = commit(changes, action, (tx, ran)).await?;
    Ok(ConsoleAnswer::Done(done))
}

/// Nothing is changed until [`commit`].
async fn begin(
    changes: &Changes,
    caller: &Caller,
    action: &AssistantAction,
    shown: &RecordsToChange,
) -> Result<(UserTx, Ran), ServiceError> {
    let mut tx = changes.pools.begin_write_tx(caller).await?;
    let days = changes.trash_days;
    let ran = run(&mut tx, caller.user_id(), action, shown, days).await?;
    Ok((tx, ran))
}

async fn commit(
    changes: &Changes,
    action: &AssistantAction,
    (tx, ran): (UserTx, Ran),
) -> Result<AccessChanged, ServiceError> {
    tx.commit().await.map_err(from_sqlx)?;
    let ordinary = matches!(action, AssistantAction::MarkOrdinary { .. });
    if ordinary || matches!(action, AssistantAction::Move { .. }) {
        changes.signals.wake_file_indexing();
    }
    if ordinary {
        changes.signals.wake_embeddings();
    }
    Ok(ran.done)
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
