//! What myctx did with mails in a mailbox. No transaction here waits for a mail server.

use std::time::Duration;

use myctx_sealing::{Keys, SealedValue};
use myctx_types::{
    CallUuid, ConnectedAccountUuid, ExternalKey, MailAction, MailAddress, MailChangeState,
    MailChangeUuid, SyncPart,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::db::DbPools;
use crate::records::texts::{RowSealed as _, key_error};
use crate::tx::UserTx;
use crate::{Caller, Database, RowEntityUuid, RowValidated, ServiceError, from_sqlx};

/// What a person needs to recognise a mail, and myctx to move it back. `P` is a place in the mailbox, which only the
/// connector can read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MovedMail<P> {
    pub subject: String,
    pub sender: String,
    /// The folder where it was.
    pub from: SyncPart,
    pub before: P,
    /// The place where it is now, or `before` if the mail server did not say it.
    pub item: P,
    /// To find it if it is not there.
    pub message_id: Option<String>,
}

impl<P: PartialEq> MovedMail<P> {
    /// Without a new place and an ID, nobody can find it in the archive.
    fn can_be_found(&self) -> bool {
        self.item != self.before || self.message_id.is_some()
    }
}

/// `M` is what stays of the mail for 90 days. [`ShownMail`] can read each form of it.
#[derive(Debug)]
pub struct MailChange<M> {
    pub id: MailChangeUuid,
    /// Missing for a draft.
    pub key: Option<ExternalKey>,
    /// For a move back: [`ArchivedMail::id`].
    pub undoes: Option<MailChangeUuid>,
    pub mail: M,
}

/// A move to the archive that nobody took back.
#[derive(Debug)]
pub struct ArchivedMail<P> {
    pub id: MailChangeUuid,
    pub key: String,
    pub mail: MovedMail<P>,
}

/// One mail of a call, for the person.
#[derive(Debug)]
pub struct MailOfCall {
    pub call_id: CallUuid,
    pub state: MailChangeState,
    /// Missing after 90 days.
    pub mail: Option<ShownMail>,
    /// Whether it can still be in the archive because of this call.
    pub can_move_back: bool,
}

/// A moved mail has a sender, and a draft has the others.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ShownMail {
    pub subject: String,
    pub sender: String,
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
}

/// An archived mail that myctx has not moved back since.
macro_rules! in_archive {
    () => {
        "c.action = 'archive' AND c.state <> 'failed' AND c.sealed IS NOT NULL AND NOT EXISTS (
           SELECT FROM ingest.mail_changes later WHERE later.undoes = c.id AND later.state = 'done')"
    };
}

/// PostgreSQL checks it again in [`begin_mail_changes`]. This one is before the server signs in to the mailbox.
pub async fn check_mail_change(
    Database { pools, .. }: &Database,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
) -> Result<(), ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    sqlx::query("SELECT context.check_mail_change($1)")
        .bind(connected_account_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await
}

/// Save what the server is about to do. Until [`end_mail_changes`] nobody knows if it happened. For `time` no other call
/// moves the same mails.
pub async fn begin_mail_changes<M: Serialize>(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
    action: MailAction,
    changes: &[MailChange<M>],
    time: Duration,
) -> Result<(), ServiceError> {
    let (ids, sealed) = seal(keys, changes.iter().map(|one| (one.id, &one.mail)))?;
    let external_keys: Vec<_> = changes
        .iter()
        .map(|one| one.key.as_ref().map(|key| key.as_str()))
        .collect();
    let undoes: Vec<_> = changes
        .iter()
        .map(|one| one.undoes.map(|id| id.as_uuid()))
        .collect();
    let mut tx = pools.begin_write_tx(caller).await?;
    sqlx::query("SELECT context.begin_mail_changes($1, $2, $3, $4, $5, $6, $7)")
        .bind(connected_account_id.as_uuid())
        .bind(action.as_ref())
        .bind(ids)
        .bind(external_keys)
        .bind(undoes)
        .bind(sealed)
        .bind(i32::try_from(time.as_secs() + 1).unwrap_or(i32::MAX))
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await
}

pub async fn end_mail_changes<M: Serialize>(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    results: &[(MailChange<M>, MailChangeState)],
) -> Result<(), ServiceError> {
    let (ids, sealed) = seal(keys, results.iter().map(|(one, _)| (one.id, &one.mail)))?;
    let states: Vec<_> = results.iter().map(|(_, state)| state.as_ref()).collect();
    let mut tx = pools.begin_write_tx(caller).await?;
    sqlx::query("SELECT context.end_mail_changes($1, $2, $3)")
        .bind(ids)
        .bind(states)
        .bind(sealed)
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await
}

/// The moves of these mails to the archive, the newest first. Copies of one mail have the same key.
pub async fn archived_mails<P: DeserializeOwned>(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
    external_keys: &[&str],
) -> Result<Vec<ArchivedMail<P>>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = sqlx::query(concat!(
        "SELECT c.id, c.external_key::text, c.sealed::bytea FROM ingest.mail_changes c
         WHERE c.connected_account_id = $1 AND c.external_key = ANY($2) AND ",
        in_archive!(),
        " ORDER BY c.id DESC"
    ))
    .bind(connected_account_id.as_uuid())
    .bind(external_keys)
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    rows.iter()
        .map(|row| {
            Ok(ArchivedMail {
                id: row.entity_uuid("id")?,
                key: row.get("external_key"),
                mail: open(keys, row, &row.sealed("sealed")?)?,
            })
        })
        .collect()
}

/// The mails of a call that can still be in the archive because of it.
pub async fn mails_to_move_back<P: DeserializeOwned + PartialEq>(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    call_id: CallUuid,
) -> Result<Vec<(ConnectedAccountUuid, P)>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = sqlx::query(concat!(
        "SELECT c.id, c.connected_account_id, c.sealed::bytea FROM ingest.mail_changes c WHERE c.call_id = $1 AND ",
        in_archive!(),
        " ORDER BY c.id"
    ))
    .bind(call_id.as_uuid())
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    rows.iter()
        .map(|row| {
            let mail: MovedMail<P> = open(keys, row, &row.sealed("sealed")?)?;
            let account = row.entity_uuid("connected_account_id")?;
            Ok(mail.can_be_found().then_some((account, mail.item)))
        })
        .filter_map(Result::transpose)
        .collect()
}

/// The mails that these calls changed, for the page **What assistants did**.
pub async fn mails_of_calls(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    call_ids: &[CallUuid],
) -> Result<Vec<MailOfCall>, ServiceError> {
    if call_ids.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = call_ids.iter().map(|id| id.as_uuid()).collect();
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = mails_of_calls_in_tx(&mut tx, ids).await?;
    tx.commit().await?;
    rows.iter()
        .map(|row| {
            let sealed = row.opt_sealed("sealed")?;
            let in_archive = sealed.as_ref().filter(|_| row.get("can_move_back"));
            let moved: Option<MovedMail<Value>> = in_archive
                .map(|sealed| open(keys, row, sealed))
                .transpose()?;
            Ok(MailOfCall {
                call_id: row.entity_uuid("call_id")?,
                state: row.validated("state")?,
                mail: sealed.map(|sealed| open(keys, row, &sealed)).transpose()?,
                can_move_back: moved.is_some_and(|mail| mail.can_be_found()),
            })
        })
        .collect()
}

async fn mails_of_calls_in_tx(tx: &mut UserTx, ids: Vec<Uuid>) -> Result<Vec<PgRow>, ServiceError> {
    sqlx::query(concat!(
        "SELECT c.id, c.call_id, c.state::text, c.sealed::bytea, ",
        in_archive!(),
        " AS can_move_back FROM ingest.mail_changes c WHERE c.call_id = ANY($1) ORDER BY c.id"
    ))
    .bind(ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// The person has seen that assistants can also change mails in this account.
pub async fn explain_mail_changes(
    Database { pools, .. }: &Database,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
) -> Result<(), ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    sqlx::query("SELECT context.explain_mail_changes($1)")
        .bind(connected_account_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await
}

/// Only the page explaining both previous and new actions may mark the current disclosure as read.
pub async fn explain_account_changes(
    Database { pools, .. }: &Database,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
) -> Result<(), ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    sqlx::query("SELECT context.explain_account_changes($1)")
        .bind(connected_account_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await
}

pub(super) fn seal<'a, M: Serialize + 'a>(
    keys: &Keys,
    mails: impl Iterator<Item = (MailChangeUuid, &'a M)>,
) -> Result<(Vec<Uuid>, Vec<Vec<u8>>), ServiceError> {
    mails
        .map(|(id, mail)| {
            let json =
                serde_json::to_vec(mail).map_err(|err| ServiceError::Internal(err.into()))?;
            let sealed = keys.seal_mail_change(id, &json.into()).map_err(key_error)?;
            Ok((id.as_uuid(), sealed.as_bytes().to_vec()))
        })
        .collect()
}

pub(super) fn open<M: DeserializeOwned>(
    keys: &Keys,
    row: &PgRow,
    sealed: &SealedValue,
) -> Result<M, ServiceError> {
    let json = keys
        .open_mail_change(row.entity_uuid("id")?, sealed)
        .map_err(key_error)?;
    // The text of this error can repeat a part of the mail.
    serde_json::from_slice(json.expose()).map_err(|err| {
        let why = err.classify();
        ServiceError::Internal(anyhow::anyhow!(
            "a saved mail does not read as one: {why:?}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn move_back_needs_a_new_place_or_an_id() -> anyhow::Result<()> {
        let can_be_found = |uid: u32, message_id: Option<&str>| {
            let mail: MovedMail<Value> = serde_json::from_value(json!({
                "subject": "Offer", "sender": "", "from": "INBOX",
                "before": { "uid": 1 }, "item": { "uid": uid }, "message_id": message_id,
            }))?;
            anyhow::Ok(mail.can_be_found())
        };
        assert!(can_be_found(2, None)?);
        assert!(can_be_found(1, Some("one@example.com"))?);
        assert!(!can_be_found(1, None)?);
        Ok(())
    }
}
