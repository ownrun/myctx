//! An assistant can ask and read the answer. Only the person can start the move to the trash.

use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use myctx_connector_api::{ConnectorError, ItemRef, Items as _, Preview};
use myctx_connector_imap::{MailToFind, MailToMove, TrashCheck};
use myctx_database::access::requests::AskedAction;
use myctx_database::connected_accounts::mail_changes::MovedMail;
use myctx_database::connected_accounts::mail_deletions::{
    MailDeleteAnswer, MailToDelete, ask_mail_delete, check_mail_delete, claim_mail_delete,
    mail_delete_answer, open_mail_delete,
};
use myctx_database::connected_accounts::originals::{refuse_deleted, require_originals};
use myctx_database::{AuthUser, Caller};
use myctx_types::{
    AuditReason, ConnectedAccountItem, ConnectedAccountName, ConnectedAccountUuid, MailChangeState,
    QuestionUuid, Sha256Hex, SyncPart,
};
use serde::Serialize;
use tokio::time::Instant;
use tracing::Instrument as _;

use crate::accounts::get_user_connected_account;
use crate::error::ConnectedAccountError;
use crate::sync::ConnectedAccountSyncEngine;
use crate::sync::item::name_item;
use crate::sync::mail_changes::{ChangedMail, places_to_move};

/// Enough to find the mail by hand. Never the body or attachments.
#[derive(Serialize)]
pub struct AskedMail {
    pub folder: SyncPart,
    pub sender: String,
    pub subject: String,
    pub date: Option<Timestamp>,
}

pub struct AskedMailDelete {
    pub connected_account: ConnectedAccountName,
    pub seen: Sha256Hex,
    pub mails: Vec<AskedMail>,
}

pub enum MailDelete {
    Asked(AskedAction),
    /// The mailbox has no safe way to move the mails to the trash.
    Manual(Vec<AskedMail>),
}

pub enum MailDeleteResult {
    Pending(Timestamp),
    Running,
    Denied(Timestamp),
    /// In the order of the request. None means the person left that mail out.
    Done(Vec<(ConnectedAccountItem, Option<ChangedMail>)>),
}

fn at(item: ItemRef) -> MailToFind {
    MailToFind {
        item,
        message_id: None,
        back_to: None,
    }
}

impl ConnectedAccountSyncEngine {
    /// Gather the whole list before asking. A hidden mail stops even the instructions for a manual move.
    pub async fn ask_mail_delete(
        &self,
        auth: &AuthUser,
        items: &[ConnectedAccountItem],
        why: &AuditReason,
        time: Duration,
    ) -> Result<MailDelete, ConnectedAccountError> {
        let (id, places) = places_to_move(items)?;
        let (account, _, login) = self.open_connected_account(auth, id).await?;
        let mailbox = self.connections.systems.mail(account.kind).ok_or_else(|| {
            ConnectedAccountError::invalid("Only a mailbox has mails to move to the trash.")
        })?;
        let caller = auth.caller.with_reason(why.as_str());
        check_mail_delete(&self.database, &caller, id).await?;
        let named = places
            .iter()
            .map(|item| mailbox.key(id, item))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .map(|key| key.to_string())
            .collect::<Vec<_>>();
        // A connector error for the whole batch could otherwise give away a hidden mail.
        if !named.is_empty() {
            refuse_deleted(&self.database, &caller, &named).await?;
        }
        let wanted: Vec<_> = places.into_iter().map(at).collect();
        let connection = self.connection(&account, &login);
        let found = mailbox.find_to_trash(&connection, &wanted, time).await?;
        let keys: Vec<_> = match &found {
            TrashCheck::Missing(_) => return Err(ConnectorError::NotFound.into()),
            TrashCheck::Ready(mails) => {
                mails.iter().map(|m| m.preview.saved_keys.clone()).collect()
            }
            TrashCheck::Manual(mails) => mails.iter().map(|m| m.saved_keys.clone()).collect(),
        };
        let hidden = require_originals(&self.database, &caller, &keys, &named).await?;
        if !hidden.is_empty() || keys.len() != items.len() {
            return Err(ConnectorError::NotFound.into());
        }
        let ready = match found {
            TrashCheck::Missing(_) => return Err(ConnectorError::NotFound.into()),
            TrashCheck::Manual(mails) => {
                let rows = mails.into_iter().map(manual).collect::<Result<_, _>>()?;
                return Ok(MailDelete::Manual(rows));
            }
            TrashCheck::Ready(mails) => mails,
        };
        let mails: Vec<_> = ready
            .into_iter()
            .zip(items)
            .map(|(one, item)| snapshot(item.clone(), one))
            .collect();
        let asked =
            ask_mail_delete(&self.database, &caller, account.revision(), why, &mails).await?;
        Ok(MailDelete::Asked(asked))
    }

    /// The owner reviews the saved list. Opening the page never contacts the mail server.
    pub(super) async fn mail_delete_view(
        &self,
        caller: &Caller,
        id: QuestionUuid,
    ) -> Result<Option<AskedMailDelete>, ConnectedAccountError> {
        let Some(request) = open_mail_delete::<ItemRef>(&self.database, caller, id).await? else {
            return Ok(None);
        };
        let Some(account) =
            get_user_connected_account(&self.connections, caller, request.connected_account_id)
                .await?
        else {
            return Ok(None);
        };
        Ok(Some(AskedMailDelete {
            connected_account: account.name,
            seen: request.seen,
            mails: request
                .mails
                .into_iter()
                .map(|one| AskedMail {
                    folder: one.mail.from,
                    sender: one.mail.sender,
                    subject: one.mail.subject,
                    date: one.date,
                })
                .collect(),
        }))
    }

    /// A repeated call with the question ID reads only the original answers, even when a move is uncertain.
    pub async fn mail_delete_result(
        &self,
        caller: &Caller,
        id: QuestionUuid,
    ) -> Result<Option<MailDeleteResult>, ConnectedAccountError> {
        let Some(answer) = mail_delete_answer::<ItemRef>(&self.database, caller, id).await? else {
            return Ok(None);
        };
        Ok(Some(match answer {
            MailDeleteAnswer::Pending(end) => MailDeleteResult::Pending(end),
            MailDeleteAnswer::Running => MailDeleteResult::Running,
            MailDeleteAnswer::Denied(end) => MailDeleteResult::Denied(end),
            MailDeleteAnswer::Done {
                connected_account_id,
                results,
            } => {
                let answers = results
                    .into_iter()
                    .map(|(item, result)| {
                        let changed = result
                            .map(|(state, mail)| saved_result(connected_account_id, state, mail))
                            .transpose()?;
                        Ok((item, changed))
                    })
                    .collect::<Result<_, ConnectedAccountError>>()?;
                MailDeleteResult::Done(answers)
            }
        }))
    }

    /// Only the console submits the selection. Finish recording the result if the browser closes.
    pub async fn approve_mail_delete(
        self: &Arc<Self>,
        auth: &AuthUser,
        id: QuestionUuid,
        seen: Sha256Hex,
        selected: &[usize],
        time: Duration,
    ) -> Result<(), ConnectedAccountError> {
        if !auth.caller.scopes().is_console_full() {
            return Err(ConnectedAccountError::PersonRequired);
        }
        let (engine, auth) = (Arc::clone(self), auth.clone());
        // Recheck and move in list order, the same order as the reservation.
        let mut selected = selected.to_vec();
        selected.sort_unstable();
        let work = async move { engine.move_to_trash(&auth, id, seen, &selected, time).await };
        tokio::spawn(work.in_current_span())
            .await
            .map_err(|stopped| ConnectedAccountError::Internal(stopped.into()))?
    }

    async fn move_to_trash(
        &self,
        auth: &AuthUser,
        id: QuestionUuid,
        seen: Sha256Hex,
        selected: &[usize],
        time: Duration,
    ) -> Result<(), ConnectedAccountError> {
        let deadline = Instant::now() + time;
        let left = || deadline.saturating_duration_since(Instant::now());
        let caller = &auth.caller;
        let request = open_mail_delete::<ItemRef>(&self.database, caller, id)
            .await?
            .ok_or_else(gone)?;
        if request.seen != seen {
            return Err(changed());
        }
        if selected.is_empty()
            || selected.last().is_some_and(|&n| n >= request.mails.len())
            || selected.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err(ConnectedAccountError::invalid(
                "Select each mail at most once and at least one mail.",
            ));
        }
        let account_id = request.connected_account_id;
        let (account, _, login) = self.open_connected_account(auth, account_id).await?;
        let mailbox = self
            .connections
            .systems
            .mail(account.kind)
            .ok_or_else(changed)?;
        let connection = self.connection(&account, &login);
        let wanted: Vec<_> = selected
            .iter()
            .map(|&n| at(request.mails[n].mail.before.clone()))
            .collect();
        let checked = mailbox
            .find_to_trash(&connection, &wanted, left() / 2)
            .await
            .map_err(|err| match err {
                ConnectorError::NotFound | ConnectorError::Invalid(_) => changed(),
                other => other.into(),
            })?;
        let mails = match checked {
            TrashCheck::Ready(mails) => mails,
            TrashCheck::Missing(n) => {
                return Err(changed_mail(*selected.get(n).ok_or_else(changed)?));
            }
            TrashCheck::Manual(_) => return Err(changed()),
        };
        if mails.len() != selected.len() {
            return Err(changed());
        }
        let moves = selected
            .iter()
            .zip(mails)
            .map(|(&index, one)| {
                if !still_the_same(&request.mails[index], &one) {
                    return Err(changed_mail(index));
                }
                Ok(one.plan)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let remaining = left();
        if remaining.is_zero() {
            return Err(ConnectedAccountError::Failed(
                "The mailbox did not answer in time. Nothing was moved.".to_owned(),
            ));
        }
        // The claim checks the same snapshot under lock and reserves only these moves as unknown.
        // A second click cannot get past this point, even if the server stops before saving the results.
        let claimed =
            claim_mail_delete::<ItemRef>(&self.database, caller, id, seen, selected, remaining)
                .await?
                .ok_or_else(gone)?;
        let changes = claimed.selected.into_iter().map(|one| one.change).collect();
        let moved = mailbox.move_mails(&connection, &moves, left()).await;
        self.finish_moves(auth, account_id, changes, moved).await;
        Ok(())
    }
}

/// The item contains the exact place including UID validity. Never follow a similar message to another folder.
fn still_the_same(saved: &MailToDelete<ItemRef>, fresh: &MailToMove) -> bool {
    saved.mail.before == fresh.plan.item
        && saved.mail.from == fresh.plan.from
        && saved.trash == fresh.plan.to
        && saved.key == fresh.preview.key
        && saved.saved_keys == fresh.preview.saved_keys
        && saved.mail.message_id == fresh.message_id
        && saved.mail.sender == fresh.preview.from
        && saved.mail.subject == fresh.preview.title
        && saved.date == fresh.preview.date
}

fn changed_mail(index: usize) -> ConnectedAccountError {
    ConnectedAccountError::Changed(format!(
        "Mail {} changed or disappeared. Nothing was moved. Leave it out and try again, or ask the assistant for a new request.",
        index + 1
    ))
}

fn changed() -> ConnectedAccountError {
    ConnectedAccountError::Changed("The mailbox or the requested mails changed. Nothing was moved. Ask the assistant for a new request.".into())
}

fn gone() -> ConnectedAccountError {
    ConnectedAccountError::NotFound("This request is no longer open.".into())
}

fn manual(mail: Preview) -> Result<AskedMail, ConnectedAccountError> {
    Ok(AskedMail {
        folder: mail.folder.ok_or(ConnectorError::NotFound)?,
        subject: mail.title,
        sender: mail.from,
        date: mail.date,
    })
}

fn snapshot(item: ConnectedAccountItem, one: MailToMove) -> MailToDelete<ItemRef> {
    let MailToMove {
        plan,
        preview,
        message_id,
    } = one;
    MailToDelete {
        item,
        key: preview.key,
        saved_keys: preview.saved_keys,
        date: preview.date,
        trash: plan.to,
        mail: MovedMail {
            subject: preview.title,
            sender: preview.from,
            from: plan.from,
            before: plan.item.clone(),
            item: plan.item,
            message_id,
        },
    }
}

fn saved_result(
    account: ConnectedAccountUuid,
    state: MailChangeState,
    mail: MovedMail<ItemRef>,
) -> Result<ChangedMail, ConnectedAccountError> {
    let new_item = (state == MailChangeState::Done && mail.item != mail.before)
        .then(|| name_item(account, &mail.item))
        .transpose()?;
    let error = match state {
        MailChangeState::Done => None,
        MailChangeState::Failed => Some(ConnectedAccountError::Failed(
            "The mail could not be moved to the trash.".to_owned(),
        )),
        MailChangeState::Unknown => Some(ConnectedAccountError::Failed(
            "Look for the mail before trying again. The move could not be confirmed.".to_owned(),
        )),
    };
    Ok(ChangedMail {
        state,
        new_item,
        error,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::sync::item::open_item;

    #[test]
    fn a_replayed_move_only_names_a_confirmed_new_place() -> anyhow::Result<()> {
        let account = ConnectedAccountUuid::now_v7();
        let mut mail = MovedMail {
            subject: "Meeting".into(),
            sender: "alice@example.com".into(),
            from: SyncPart::try_new("INBOX")?,
            before: ItemRef::of(&json!({"uid":1}))?,
            item: ItemRef::of(&json!({"uid":2}))?,
            message_id: None,
        };
        let moved = saved_result(account, MailChangeState::Done, mail.clone())?;
        assert_eq!(
            moved.new_item.as_ref().map(open_item).transpose()?,
            Some((account, mail.item.clone()))
        );
        let unknown = saved_result(account, MailChangeState::Unknown, mail.clone())?;
        assert!(unknown.new_item.is_none() && unknown.error.is_some());
        mail.item = mail.before.clone();
        let without_place = saved_result(account, MailChangeState::Done, mail)?;
        assert!(without_place.new_item.is_none() && without_place.error.is_none());
        Ok(())
    }
}
