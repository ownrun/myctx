use std::collections::HashSet;
use std::time::Duration;

use myctx_connector_api::{Connection, ConnectorError, ItemRef, Preview};
use myctx_types::{ConnectedAccountUuid, ImapFolder, MoveAction, SyncPart, ValidationError};
use tokio::time::Instant;

use crate::connector::thread::thread_message;
use crate::connector::{MailConnector, folder_of, open, parse_apart, unreadable};
use crate::group::MailItem;
use crate::moves::{FindToMove, MailMove, MailMoved, MovableMail, WantedMail};
use crate::place::ImapMessageFetchRef;

/// A mail that somebody wants to move.
#[derive(Debug, Clone)]
pub struct MailToFind {
    pub item: ItemRef,
    /// To move it back if it is not at `item`: what [`MailToMove::message_id`] said before it was archived.
    pub message_id: Option<String>,
    /// To move it back: the folder where it was. Missing for the inbox.
    pub back_to: Option<SyncPart>,
}

#[derive(Debug, Clone)]
pub struct MailToMove {
    pub plan: PlannedMove,
    pub preview: Preview,
    /// With this ID the server finds it again. Missing if it has none that a server can search for.
    pub message_id: Option<String>,
}

/// Only the first case has plans that can be used after the person approves.
#[derive(Debug)]
pub enum TrashCheck {
    Ready(Vec<MailToMove>),
    /// There is no single known trash folder or the server cannot move a mail safely.
    Manual(Vec<Preview>),
    /// Index in the lookup. Only the person who opened the list needs the position.
    Missing(usize),
}

#[derive(Debug, Clone)]
pub struct PlannedMove {
    action: MoveAction,
    is_gmail: bool,
    /// Where the mail is now.
    pub item: ItemRef,
    pub from: SyncPart,
    pub to: SyncPart,
    /// The mail also stays in `from`, because that folder always has all mails.
    stays: bool,
}

#[derive(Debug)]
pub enum Moved {
    /// With its new place, if the server says it.
    Done(Option<ItemRef>),
    /// The mail is still where it was.
    Failed(ConnectorError),
    /// Nobody knows if the server did it.
    Unknown,
}

impl MailConnector {
    /// Looks for mails that somebody wants to move, and changes nothing. Returns one result for each, in the same order.
    /// Fails if nothing can be moved there.
    pub async fn find_to_move(
        &self,
        connection: &Connection<'_>,
        action: MoveAction,
        mails: &[MailToFind],
        time: Duration,
    ) -> Result<Vec<Result<MailToMove, ConnectorError>>, ConnectorError> {
        if action == MoveAction::Delete {
            return Err(ConnectorError::Refused(
                "Moving mail to the trash needs the person's approval.".to_owned(),
            ));
        }
        let found = self.locate(connection, action, mails, time).await?;
        let (id, max_file_bytes) = (connection.id, connection.limits.max_file_bytes);
        parse_apart(move || {
            let found = found.into_iter();
            Ok(found
                .map(|one| read_mail(id, one?, max_file_bytes)?.plan(action))
                .collect())
        })
        .await
    }

    /// Looks up the exact mails in order. Call again on approval and compare with what the person saw.
    pub async fn find_to_trash(
        &self,
        connection: &Connection<'_>,
        mails: &[MailToFind],
        time: Duration,
    ) -> Result<TrashCheck, ConnectorError> {
        let found = self
            .locate(connection, MoveAction::Delete, mails, time)
            .await?;
        if let Some(index) = found
            .iter()
            .position(|one| matches!(one, Err(ConnectorError::NotFound)))
        {
            return Ok(TrashCheck::Missing(index));
        }
        let found = found.into_iter().collect::<Result<Vec<_>, _>>()?;
        let items: Vec<_> = mails.iter().map(|one| one.item.clone()).collect();
        let (id, max_file_bytes) = (connection.id, connection.limits.max_file_bytes);
        parse_apart(move || check_trash(id, &items, found, max_file_bytes)).await
    }

    async fn locate(
        &self,
        connection: &Connection<'_>,
        action: MoveAction,
        mails: &[MailToFind],
        time: Duration,
    ) -> Result<Vec<Result<MovableMail, ConnectorError>>, ConnectorError> {
        let deadline = Instant::now() + time;
        let (settings, login) = open(connection)?;
        let limits = connection.limits;
        let wanted = mails
            .iter()
            .map(|one| {
                Ok(WantedMail {
                    place: one.item.read()?,
                    message_id: one.message_id.clone(),
                    back_to: one.back_to.as_ref().map(folder_of).transpose()?,
                })
            })
            .collect::<Result<Vec<_>, ConnectorError>>()?;
        let request = FindToMove {
            action,
            mails: &wanted,
            max_message_bytes: limits.max_item_bytes,
            deadline,
        };
        self.transport
            .find_to_move(&settings, &login, &request, &limits.allowed_private_hosts)
            .await
    }

    /// Moves each of them once, and returns one result for each, in the same order. It starts none in the last quarter of
    /// `time`.
    pub async fn move_mails(
        &self,
        connection: &Connection<'_>,
        moves: &[PlannedMove],
        time: Duration,
    ) -> Vec<Moved> {
        let deadline = Instant::now() + time;
        let planned = open(connection).and_then(|opened| {
            let steps = moves.iter().map(mail_move);
            Ok((opened, steps.collect::<Result<Vec<_>, _>>()?))
        });
        let ((settings, login), steps) = match planned {
            Ok(planned) => planned,
            Err(error) => {
                let why = error.to_string();
                let failed = |_| Moved::Failed(ConnectorError::Invalid(why.clone()));
                return moves.iter().map(failed).collect();
            }
        };
        let hosts = &connection.limits.allowed_private_hosts;
        let moved = self
            .transport
            .move_mails(&settings, &login, &steps, deadline, hosts)
            .await;
        moved
            .into_iter()
            .zip(moves)
            .map(|(moved, plan)| match moved {
                MailMoved::Done(place) => {
                    Moved::Done(place.and_then(|place| moved_item(&plan.item, place)))
                }
                MailMoved::Failed(error) => Moved::Failed(error),
                MailMoved::Unknown => Moved::Unknown,
            })
            .collect()
    }
}

fn mail_move(plan: &PlannedMove) -> Result<MailMove, ConnectorError> {
    Ok(MailMove {
        action: plan.action,
        is_gmail: plan.is_gmail,
        place: plan.item.read()?,
        to: folder_of(&plan.to)?,
        stays: plan.stays,
    })
}

/// The move is done, so an error here only means that nobody learns the new place.
fn moved_item(before: &ItemRef, place: ImapMessageFetchRef) -> Option<ItemRef> {
    let item = before
        .read::<MailItem>()
        .and_then(|item| ItemRef::of(&item.moved_to(place)));
    item.inspect_err(|error| tracing::warn!(%error, "the new place of a mail has no name"))
        .ok()
}

struct LocatedMail {
    is_gmail: bool,
    item: ItemRef,
    preview: Preview,
    message_id: Option<String>,
    to: Option<ImapFolder>,
    stays: bool,
}

impl LocatedMail {
    fn plan(self, action: MoveAction) -> Result<MailToMove, ConnectorError> {
        let to = self.to.ok_or_else(unreadable)?;
        Ok(MailToMove {
            plan: PlannedMove {
                action,
                is_gmail: self.is_gmail,
                item: self.item,
                from: self.preview.folder.clone().ok_or_else(unreadable)?,
                to: to.as_part().map_err(ValidationError::from)?,
                stays: self.stays,
            },
            preview: self.preview,
            message_id: self.message_id,
        })
    }
}

fn read_mail(
    id: ConnectedAccountUuid,
    found: MovableMail,
    max_file_bytes: u64,
) -> Result<LocatedMail, ConnectorError> {
    let place = found.mail.place.clone();
    let message = thread_message(id, found.mail, max_file_bytes)?.ok_or_else(unreadable)?;
    Ok(LocatedMail {
        is_gmail: found.is_gmail,
        // With the key also for a mail without an ID, because myctx finds the earlier move by it.
        item: ItemRef::of(&MailItem::new(place, Some(&message.preview.key)))?,
        preview: message.preview,
        message_id: found.message_id,
        to: found.to,
        stays: found.stays,
    })
}

fn check_trash(
    id: ConnectedAccountUuid,
    items: &[ItemRef],
    found: Vec<MovableMail>,
    max_file_bytes: u64,
) -> Result<TrashCheck, ConnectorError> {
    let target = &found.first().ok_or(ConnectorError::NotFound)?.to;
    if found.len() != items.len() || found.iter().any(|one| &one.to != target || one.stays) {
        return Err(ConnectorError::NotFound);
    }
    let manual = target.is_none();
    let mut seen = HashSet::new();
    let mut labels = HashSet::new();
    let checked = items.iter().zip(found).map(|(item, one)| {
        let place = &one.mail.place;
        if one.to.as_ref() == Some(&place.folder) {
            return Err(ConnectorError::NotFound);
        }
        // A list can omit the import key. If present, it must still name this mail.
        let bare = ItemRef::of(place)?;
        let identity = place.clone();
        let mut mail = read_mail(id, one, max_file_bytes)?;
        if *item != bare && *item != mail.item {
            return Err(ConnectorError::NotFound);
        }
        if !seen.insert(identity) || (mail.is_gmail && !labels.insert(mail.preview.key.clone())) {
            return Err(ConnectorError::Invalid(
                "This mail is in `items` twice.".to_owned(),
            ));
        }
        // A message without an ID needed its text to compute the key. The question needs no text.
        mail.preview.text.clear();
        mail.preview.files.clear();
        Ok(mail)
    });
    if manual {
        let previews = checked.map(|one| one.map(|mail| mail.preview));
        Ok(TrashCheck::Manual(previews.collect::<Result<_, _>>()?))
    } else {
        let plans = checked.map(|one| one?.plan(MoveAction::Delete));
        Ok(TrashCheck::Ready(plans.collect::<Result<_, _>>()?))
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};

    use super::*;
    use crate::FoundMail;

    fn mail(uid: u32, subject: &str, trash: Option<&str>) -> Result<MovableMail> {
        let raw = format!("From: Bob <bob@example.com>\r\nSubject: {subject}\r\n\r\nPrivate");
        Ok(MovableMail {
            is_gmail: false,
            mail: FoundMail {
                place: ImapMessageFetchRef::try_new("School", uid, 42)?,
                raw_headers: raw.as_bytes().to_vec(),
                raw: Some(raw.into_bytes()),
            },
            message_id: None,
            to: trash.map(ImapFolder::try_new).transpose()?,
            stays: false,
        })
    }

    #[test]
    fn manual_deletion_shows_the_mails_in_order_without_their_text() -> Result<()> {
        let id = ConnectedAccountUuid::now_v7();
        let found = vec![mail(7, "First", None)?, mail(3, "Second", None)?];
        let items = found.iter().map(|one| ItemRef::of(&one.mail.place));
        let items = items.collect::<Result<Vec<_>, _>>()?;
        let TrashCheck::Manual(previews) = check_trash(id, &items, found, 1024)? else {
            anyhow::bail!("the server named no trash folder");
        };
        let titles: Vec<_> = previews.iter().map(|one| one.title.as_str()).collect();
        assert_eq!(titles, ["First", "Second"]);
        assert!(previews.iter().all(|one| one.text.is_empty()));
        assert_eq!(previews[0].folder, Some(SyncPart::try_new("School")?));
        Ok(())
    }

    #[test]
    fn two_names_for_the_same_mail_cannot_make_two_entries() -> Result<()> {
        let id = ConnectedAccountUuid::now_v7();
        [None, Some("Bin")].into_iter().try_for_each(|target| {
            let one = mail(7, "Trip", target)?;
            let bare = ItemRef::of(&one.mail.place)?;
            let keyed = read_mail(id, one.clone(), 1024)?.item;
            assert_ne!(bare, keyed);
            assert!(matches!(
                check_trash(id, &[bare, keyed], vec![one.clone(), one], 1024),
                Err(ConnectorError::Invalid(_))
            ));
            Ok(())
        })
    }

    #[test]
    fn keeping_one_label_cannot_allow_another_to_trash_the_same_mail() -> Result<()> {
        let id = ConnectedAccountUuid::now_v7();
        let first = mail(7, "Trip", Some("Bin"))?;
        let mut other = first.clone();
        other.mail.place = ImapMessageFetchRef::try_new("INBOX", 3, 42)?;
        let items = [
            ItemRef::of(&first.mail.place)?,
            ItemRef::of(&other.mail.place)?,
        ];
        let mut copies = vec![first, other];
        assert!(matches!(
            check_trash(id, &items, copies.clone(), 1024)?,
            TrashCheck::Ready(_)
        ));
        copies.iter_mut().for_each(|one| one.is_gmail = true);
        assert!(matches!(
            check_trash(id, &items, copies, 1024),
            Err(ConnectorError::Invalid(_))
        ));
        Ok(())
    }

    #[test]
    fn a_changed_mail_or_place_invalidates_the_whole_question() -> Result<()> {
        let id = ConnectedAccountUuid::now_v7();
        let original = mail(7, "Trip", Some("Bin"))?;
        let item = ItemRef::of(&original.mail.place)?;
        let proposed = check_trash(id, &[item], vec![original.clone()], 1024)?;
        let TrashCheck::Ready(mut plans) = proposed else {
            anyhow::bail!("no plan for a known trash folder");
        };
        let first = plans.pop().context("no mail")?;
        let step = mail_move(&first.plan)?;
        assert_eq!(step.action, MoveAction::Delete);
        assert_eq!(step.to.as_str(), "Bin");
        assert_eq!(step.place, original.mail.place);
        assert!(first.preview.text.is_empty());
        let check = |one| {
            let items = std::slice::from_ref(&first.plan.item);
            check_trash(id, items, vec![one], 1024)
        };
        assert!(matches!(check(original), Ok(TrashCheck::Ready(_))));
        let changed = [
            mail(8, "Trip", Some("Bin"))?,
            mail(7, "Other", Some("Bin"))?,
            mail(7, "Other", None)?,
        ];
        changed.into_iter().for_each(|one| {
            assert!(matches!(check(one), Err(ConnectorError::NotFound)));
        });
        Ok(())
    }
}
