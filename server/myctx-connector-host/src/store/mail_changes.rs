//! What myctx did with mails in a mailbox. No transaction here waits for a mail server.

use myctx_caller::{Caller, ServiceError};
use myctx_connector_api::ItemRef;
use myctx_database::tx::UserTx;
use myctx_database::{RowEntityUuid, RowValidated, from_sqlx};
use myctx_records::texts::{RowSealed as _, key_error};
use myctx_sealing::{Keys, SealedValue};
use myctx_types::{
    CallUuid, ConnectedAccountUuid, ExternalKey, MailAction, MailChangeState, MailChangeUuid,
    SyncPart,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::Connections;

/// What a person needs to recognise a mail, and myctx to move it back.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct MovedMail {
    pub subject: String,
    pub sender: String,
    /// The folder where it was.
    pub from: SyncPart,
    pub before: ItemRef,
    /// The place where it is now, or `before` if the mail server did not say it.
    pub item: ItemRef,
    /// To find it if it is not there.
    pub message_id: Option<String>,
}

#[derive(Debug)]
pub(crate) struct MailChange {
    pub id: MailChangeUuid,
    pub key: ExternalKey,
    /// For a move back: [`ArchivedMail::id`].
    pub undoes: Option<MailChangeUuid>,
    pub mail: MovedMail,
}

/// A move to the archive that nobody took back.
#[derive(Debug)]
pub(crate) struct ArchivedMail {
    pub id: MailChangeUuid,
    pub key: String,
    pub mail: MovedMail,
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

#[derive(Debug)]
pub struct ShownMail {
    pub subject: String,
    pub sender: String,
}

/// An archived mail that myctx has not moved back since.
macro_rules! in_archive {
    () => {
        "c.action = 'archive' AND c.state <> 'failed' AND c.sealed IS NOT NULL AND NOT EXISTS (
           SELECT FROM ingest.mail_changes later WHERE later.undoes = c.id AND later.state = 'done')"
    };
}

/// PostgreSQL checks it again in [`begin_mail_changes`]. This one is before the server signs in to the mailbox.
pub(crate) async fn check_mail_change(
    Connections { pools, .. }: &Connections,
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

/// Save what the server is about to do. Until [`end_mail_changes`] nobody knows if it happened.
pub(crate) async fn begin_mail_changes(
    Connections { pools, keys, .. }: &Connections,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
    action: MailAction,
    changes: &[MailChange],
) -> Result<(), ServiceError> {
    let (ids, sealed) = seal(keys, changes.iter().map(|one| (one.id, &one.mail)))?;
    let external_keys: Vec<_> = changes.iter().map(|one| one.key.as_str()).collect();
    let undoes: Vec<_> = changes
        .iter()
        .map(|one| one.undoes.map(|id| id.as_uuid()))
        .collect();
    let mut tx = pools.begin_write_tx(caller).await?;
    sqlx::query("SELECT context.begin_mail_changes($1, $2, $3, $4, $5, $6)")
        .bind(connected_account_id.as_uuid())
        .bind(action.as_ref())
        .bind(ids)
        .bind(external_keys)
        .bind(undoes)
        .bind(sealed)
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await
}

pub(crate) async fn end_mail_changes(
    Connections { pools, keys, .. }: &Connections,
    caller: &Caller,
    results: &[(MailChange, MailChangeState)],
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
pub(crate) async fn archived_mails(
    Connections { pools, keys, .. }: &Connections,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
    external_keys: &[&str],
) -> Result<Vec<ArchivedMail>, ServiceError> {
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
pub(crate) async fn mails_to_move_back(
    Connections { pools, keys, .. }: &Connections,
    caller: &Caller,
    call_id: CallUuid,
) -> Result<Vec<(ConnectedAccountUuid, ItemRef)>, ServiceError> {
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
            let mail = open(keys, row, &row.sealed("sealed")?)?;
            Ok((row.entity_uuid("connected_account_id")?, mail.item))
        })
        .collect()
}

/// The mails that these calls changed, for the page **What assistants did**.
pub async fn mails_of_calls(
    Connections { pools, keys, .. }: &Connections,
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
            let mail = row
                .opt_sealed("sealed")?
                .map(|sealed| open(keys, row, &sealed))
                .transpose()?;
            Ok(MailOfCall {
                call_id: row.entity_uuid("call_id")?,
                state: row.validated("state")?,
                mail: mail.map(
                    |MovedMail {
                         subject, sender, ..
                     }| ShownMail { subject, sender },
                ),
                can_move_back: row.get("can_move_back"),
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
    Connections { pools, .. }: &Connections,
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

fn seal<'a>(
    keys: &Keys,
    mails: impl Iterator<Item = (MailChangeUuid, &'a MovedMail)>,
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

fn open(keys: &Keys, row: &PgRow, sealed: &SealedValue) -> Result<MovedMail, ServiceError> {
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
