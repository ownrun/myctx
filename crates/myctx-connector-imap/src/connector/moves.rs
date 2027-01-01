use std::time::Duration;

use myctx_connector_api::{Connection, ConnectorError, ItemRef, Preview};
use myctx_types::{ConnectedAccountUuid, MoveAction, SyncPart, ValidationError};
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

#[derive(Debug, Clone)]
pub struct PlannedMove {
    /// Where the mail is now.
    pub item: ItemRef,
    pub from: SyncPart,
    pub to: SyncPart,
    /// The mail also stays in `from`, because that folder always has all mails.
    pub stays: bool,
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
        let found = self
            .transport
            .find_to_move(&settings, &login, &request, &limits.allowed_private_hosts)
            .await?;
        let (id, max_file_bytes) = (connection.id, limits.max_file_bytes);
        parse_apart(move || {
            let found = found.into_iter();
            Ok(found
                .map(|one| mail_to_move(id, one?, max_file_bytes))
                .collect())
        })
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

fn mail_to_move(
    connected_account: ConnectedAccountUuid,
    found: MovableMail,
    max_file_bytes: u64,
) -> Result<MailToMove, ConnectorError> {
    let from = &found.mail.place.folder;
    let (from, to) = (from.as_part(), found.to.as_part());
    let (from, to) = (
        from.map_err(ValidationError::from)?,
        to.map_err(ValidationError::from)?,
    );
    let place = found.mail.place.clone();
    let message =
        thread_message(connected_account, found.mail, max_file_bytes)?.ok_or_else(unreadable)?;
    Ok(MailToMove {
        plan: PlannedMove {
            // With the key also for a mail without an ID, because myctx finds the earlier move by it.
            item: ItemRef::of(&MailItem::new(place, Some(&message.preview.key)))?,
            from,
            to,
            stays: found.stays,
        },
        preview: message.preview,
        message_id: found.message_id,
    })
}
