//! An assistant asks to move mails to the trash. Only the owner can choose which ones and start the move.
//! The list stays sealed, including the names of the folders. No transaction waits for the mailbox.

use std::collections::HashMap;
use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use myctx_types::{
    AuditReason, ConnectedAccountItem, ConnectedAccountUuid, ExternalKey, MailChangeState,
    MailChangeUuid, QuestionUuid, Sha256Hex, SyncPart,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::Row as _;
use uuid::Uuid;

use crate::access::requests::AskedAction;
use crate::connected_accounts::mail_changes::{
    ArchivedMail, MailChange, MovedMail, archived_mails, open, seal,
};
use crate::connected_accounts::syncs::AccountRevision;
use crate::records::texts::{RowSealed as _, key_error};
use crate::{
    Caller, Database, ErrorCode, RowEntityUuid as _, RowTimestamp as _, RowValidated as _,
    ServiceError, from_sqlx,
};

/// One mail as it was when the assistant asked. Only the connector knows the place P.
#[derive(Debug, Serialize, Deserialize)]
pub struct MailToDelete<P> {
    pub item: ConnectedAccountItem,
    pub key: ExternalKey,
    pub saved_keys: Vec<String>,
    pub mail: MovedMail<P>,
    pub date: Option<Timestamp>,
    pub trash: SyncPart,
}

/// The list shown to the owner. The digest identifies the exact sealed list.
#[derive(Debug)]
pub struct MailDeletion<P> {
    pub connected_account_id: ConnectedAccountUuid,
    pub seen: Sha256Hex,
    pub mails: Vec<MailToDelete<P>>,
}

/// A change that is already in the log, in the order of the original list.
#[derive(Debug)]
pub struct SelectedMail<P> {
    pub index: usize,
    pub change: MailChange<MovedMail<P>>,
}

/// Only the first click that chooses mails gets this.
#[derive(Debug)]
pub struct ClaimedMailDeletion<P> {
    pub request: MailDeletion<P>,
    pub selected: Vec<SelectedMail<P>>,
}

/// The original item and what came of it. None means that the person kept it.
pub type MailDeleteResult<P> = (
    ConnectedAccountItem,
    Option<(MailChangeState, MovedMail<P>)>,
);

#[derive(Debug)]
pub enum MailDeleteAnswer<P> {
    Pending(Timestamp),
    /// The person chose the mails and at least one move is still within its deadline.
    Running,
    Denied(Timestamp),
    Done {
        connected_account_id: ConnectedAccountUuid,
        results: Vec<MailDeleteResult<P>>,
    },
}

/// Check before opening the mailbox, including whether its owner knows about requests to move mail to the trash.
pub async fn check_mail_delete(
    Database { pools, .. }: &Database,
    caller: &Caller,
    id: ConnectedAccountUuid,
) -> Result<(), ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    sqlx::query("SELECT context.check_mail_delete($1)")
        .bind(id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await
}

/// Repeating an open question returns its original ID and never changes the list on its page.
pub async fn ask_mail_delete<P: Serialize>(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    account: AccountRevision,
    why: &AuditReason,
    mails: &[MailToDelete<P>],
) -> Result<AskedAction, ServiceError> {
    let id = MailChangeUuid::now_v7();
    let json = serde_json::to_vec(mails).map_err(|err| ServiceError::Internal(err.into()))?;
    let digest = item_digest(mails)?;
    let sealed = keys.seal_mail_change(id, &json.into()).map_err(key_error)?;
    let references: Vec<_> = mails.iter().map(|one| one.key.as_str()).collect();
    let mut tx = pools.begin_write_tx(caller).await?;
    let row = sqlx::query("SELECT * FROM context.ask_mail_delete($1, $2, $3, $4, $5, $6, $7)")
        .bind(account.id.as_uuid())
        .bind(account.updated_at.to_sqlx())
        .bind(references)
        .bind(why.as_str())
        .bind(id.as_uuid())
        .bind(sealed.as_bytes())
        .bind(digest.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(AskedAction {
        status: row.validated("status")?,
        ends_at: row.opt_timestamp("ends_at"),
        id: row.opt_entity_uuid("request_id")?,
    })
}

// Keep readable mail details out of the question, including its fingerprint. Copies have the same
// import key, so include the item ID. A different trash folder needs a new question.
fn item_digest<P>(mails: &[MailToDelete<P>]) -> Result<Sha256Hex, ServiceError> {
    let items: Vec<_> = mails
        .iter()
        .map(|one| (&one.item, &one.key, &one.trash))
        .collect();
    let ids = serde_json::to_vec(&items).map_err(|err| ServiceError::Internal(err.into()))?;
    Ok(Sha256Hex::try_from_bytes(Sha256::digest(ids).into())?)
}

/// The console opens the immutable snapshot through the row rules of the question.
pub async fn open_mail_delete<P: DeserializeOwned>(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<MailDeletion<P>>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let row = sqlx::query(
        "SELECT q.id, (q.action ->> 'connected_account_id')::uuid AS connected_account_id, q.item_list::bytea
         FROM context.action_requests q WHERE q.id = $1 AND q.action ->> 'do' = 'delete_mail'
           AND q.item_list IS NOT NULL AND context.request_open(q)",
    )
    .bind(id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    let Some(row) = row else { return Ok(None) };
    let list = row.sealed("item_list")?;
    Ok(Some(MailDeletion {
        connected_account_id: row.entity_uuid("connected_account_id")?,
        seen: Sha256Hex::try_from_bytes(Sha256::digest(list.as_bytes()).into())?,
        mails: open(keys, &row, &list)?,
    }))
}

impl<P: Clone> MailDeletion<P> {
    fn choose(&self, selected: &[usize]) -> Result<Vec<SelectedMail<P>>, ServiceError> {
        let mut positions = selected.to_vec();
        positions.sort_unstable();
        positions.dedup();
        if positions.is_empty()
            || positions.len() != selected.len()
            || positions.last().is_some_and(|&n| n >= self.mails.len())
        {
            return Err(ServiceError::Invalid(
                "Choose one or more mails from the list, each only once.".into(),
            ));
        }
        Ok(positions
            .into_iter()
            .map(|index| {
                let one = &self.mails[index];
                SelectedMail {
                    index,
                    change: MailChange {
                        id: MailChangeUuid::now_v7(),
                        key: Some(one.key.clone()),
                        undoes: None,
                        mail: one.mail.clone(),
                    },
                }
            })
            .collect())
    }
}

impl<P: PartialEq> MailToDelete<P> {
    // Two copies of one mail have the same external key. Prefer the actual place in the archive.
    // If the server never reported it, a single matching move can still be identified by its message ID.
    fn archive(&self, archived: &[ArchivedMail<P>]) -> Option<MailChangeUuid> {
        let mut matching = archived.iter().filter(|one| one.key == self.key.as_str());
        if let Some(found) = matching
            .clone()
            .find(|one| one.mail.item == self.mail.before)
        {
            return Some(found.id);
        }
        let one = matching.next()?;
        (matching.next().is_none()
            && one.mail.item == one.mail.before
            && self.mail.message_id.is_some()
            && one.mail.message_id == self.mail.message_id)
            .then_some(one.id)
    }
}

/// Reserve the selected changes before contacting the mailbox. Only their results can be updated afterwards.
pub async fn claim_mail_delete<P: DeserializeOwned + Serialize + Clone + PartialEq>(
    db: &Database,
    caller: &Caller,
    id: QuestionUuid,
    seen: Sha256Hex,
    selected: &[usize],
    time: Duration,
) -> Result<Option<ClaimedMailDeletion<P>>, ServiceError> {
    let Some(request) = open_mail_delete::<P>(db, caller, id).await? else {
        return Ok(None);
    };
    if seen != request.seen {
        return Err(ServiceError::tool(
            ErrorCode::VersionConflict,
            "The mail list changed. Load the page again.",
        ));
    }
    let mut selected = request.choose(selected)?;
    let keys: Vec<_> = selected
        .iter()
        .map(|one| request.mails[one.index].key.as_str())
        .collect();
    let archived = archived_mails::<P>(
        &db.pools,
        &db.keys,
        caller,
        request.connected_account_id,
        &keys,
    )
    .await?;
    let undoes: Vec<_> = selected
        .iter_mut()
        .map(|one| {
            one.change.undoes = request.mails[one.index].archive(&archived);
            one.change.undoes.map(|id| id.as_uuid())
        })
        .collect();
    let mut ids = vec![None; request.mails.len()];
    selected
        .iter()
        .for_each(|one| ids[one.index] = Some(one.change.id.as_uuid()));
    let saved: Vec<_> = selected
        .iter()
        .flat_map(|one| &request.mails[one.index].saved_keys)
        .map(String::as_str)
        .collect();
    let (_, sealed) = seal(
        &db.keys,
        selected.iter().map(|one| (one.change.id, &one.change.mail)),
    )?;
    let mut tx = db.pools.begin_write_tx(caller).await?;
    let claimed: bool =
        sqlx::query_scalar("SELECT context.claim_mail_delete($1, $2, $3, $4, $5, $6)")
            .bind(id.as_uuid())
            .bind(ids)
            .bind(sealed)
            .bind(saved)
            .bind(i32::try_from(time.as_secs().saturating_add(1)).unwrap_or(i32::MAX))
            .bind(undoes)
            .fetch_one(&mut *tx)
            .await
            .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(claimed.then_some(ClaimedMailDeletion { request, selected }))
}

/// Read the outcome without starting a move. A lost response from the mailbox stays unknown.
pub async fn mail_delete_answer<P: DeserializeOwned>(
    Database { pools, keys, .. }: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<MailDeleteAnswer<P>>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let Some(row) = sqlx::query("SELECT * FROM context.mail_delete_answer($1)")
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(from_sqlx)?
    else {
        return Ok(None);
    };
    let Some(ids) = row.get::<Option<Vec<Option<Uuid>>>, _>("item_changes") else {
        tx.commit().await?;
        let ends = row.timestamp("ends_at");
        return Ok(Some(if row.get("denied") {
            MailDeleteAnswer::Denied(ends)
        } else {
            MailDeleteAnswer::Pending(ends)
        }));
    };
    let account: ConnectedAccountUuid = row.entity_uuid("connected_account_id")?;
    let changes = sqlx::query(
        "SELECT id, state::text, sealed::bytea, coalesce(runs_until > clock_timestamp(), false) AS running
         FROM ingest.mail_changes
         WHERE connected_account_id = $1 AND action = 'delete' AND id = ANY($2)",
    )
    .bind(account.as_uuid())
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    if changes.iter().any(|row| row.get::<bool, _>("running")) {
        return Ok(Some(MailDeleteAnswer::Running));
    }
    let mails: Vec<MailToDelete<P>> = open(keys, &row, &row.sealed("item_list")?)?;
    let by_id: HashMap<Uuid, _> = changes
        .iter()
        .map(|change| (change.get("id"), change))
        .collect();
    if mails.len() != ids.len() || ids.iter().flatten().any(|id| !by_id.contains_key(id)) {
        return Ok(None);
    }
    let results = mails
        .into_iter()
        .zip(ids)
        .map(|(mail, id)| {
            let outcome = id
                .map(|id| {
                    let change = by_id[&id];
                    Ok::<_, ServiceError>((
                        change.validated("state")?,
                        open(keys, change, &change.sealed("sealed")?)?,
                    ))
                })
                .transpose()?;
            Ok::<_, ServiceError>((mail.item, outcome))
        })
        .collect::<Result<_, _>>()?;
    Ok(Some(MailDeleteAnswer::Done {
        connected_account_id: account,
        results,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trashing_one_copy_only_retires_its_own_archive_move() -> anyhow::Result<()> {
        let account = ConnectedAccountUuid::now_v7();
        let key = ExternalKey::try_new(format!(
            "email:{}:{}",
            account.as_uuid().simple(),
            "a".repeat(24)
        ))?;
        let moved = |item| {
            anyhow::Ok(MovedMail {
                subject: "Tent".into(),
                sender: "alice@example.com".into(),
                from: SyncPart::try_new("INBOX")?,
                before: 1,
                item,
                message_id: Some("tent@example.com".into()),
            })
        };
        let archived = |item| {
            anyhow::Ok(ArchivedMail {
                id: MailChangeUuid::now_v7(),
                key: key.to_string(),
                mail: moved(item)?,
            })
        };
        let changes = [archived(2)?, archived(3)?];
        let mut one = MailToDelete {
            item: ConnectedAccountItem::try_new("a")?,
            key: key.clone(),
            saved_keys: Vec::new(),
            mail: moved(3)?,
            date: None,
            trash: SyncPart::try_new("Trash")?,
        };
        let same = item_digest(std::slice::from_ref(&one))?;
        one.mail.sender = "bob@example.com".into();
        one.mail.subject = "Changed".into();
        assert_eq!(item_digest(std::slice::from_ref(&one))?, same);
        one.trash = SyncPart::try_new("Bin")?;
        assert_ne!(item_digest(std::slice::from_ref(&one))?, same);
        one.trash = SyncPart::try_new("Trash")?;
        one.item = ConnectedAccountItem::try_new("b")?;
        assert_ne!(item_digest(std::slice::from_ref(&one))?, same);
        one.mail.before = 3;
        assert_eq!(one.archive(&changes), Some(changes[1].id));
        one.mail.before = 4;
        assert_eq!(one.archive(&changes), None);
        assert_eq!(one.archive(&changes[..1]), None);
        let unknown = [archived(1)?];
        assert_eq!(one.archive(&unknown), Some(unknown[0].id));
        Ok(())
    }

    #[test]
    fn the_selection_names_each_mail_at_most_once_and_keeps_list_order() -> anyhow::Result<()> {
        let account = ConnectedAccountUuid::now_v7();
        let mails = ["a", "b", "c"]
            .into_iter()
            .map(|item| {
                anyhow::Ok(MailToDelete {
                    item: ConnectedAccountItem::try_new(item)?,
                    key: ExternalKey::try_new(format!(
                        "email:{}:{}",
                        account.as_uuid().simple(),
                        item.repeat(24)
                    ))?,
                    saved_keys: Vec::new(),
                    mail: MovedMail {
                        subject: item.to_string(),
                        sender: "alice@example.com".into(),
                        from: SyncPart::try_new("INBOX")?,
                        before: (),
                        item: (),
                        message_id: None,
                    },
                    date: None,
                    trash: SyncPart::try_new("Trash")?,
                })
            })
            .collect::<anyhow::Result<_>>()?;
        let request = MailDeletion {
            connected_account_id: account,
            seen: Sha256Hex::try_from_bytes([0; 32])?,
            mails,
        };
        assert!(matches!(request.choose(&[]), Err(ServiceError::Invalid(_))));
        assert!(matches!(
            request.choose(&[0, 0]),
            Err(ServiceError::Invalid(_))
        ));
        assert!(matches!(
            request.choose(&[3]),
            Err(ServiceError::Invalid(_))
        ));
        let selected = request.choose(&[2, 0])?;
        assert_eq!(
            selected.iter().map(|mail| mail.index).collect::<Vec<_>>(),
            [0, 2]
        );
        assert_eq!(selected[0].change.mail.subject, "a");
        assert_eq!(selected[1].change.mail.subject, "c");
        Ok(())
    }
}
