//! Moves mails in the mailbox itself, to the archive and back.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_connector_api::{ConnectorError, ItemRef, MailToFind, MailToMove, Moved, PlannedMove};
use myctx_database::connected_accounts::mail_changes::{
    ArchivedMail, MailChange, MovedMail, archived_mails, begin_mail_changes, check_mail_change,
    end_mail_changes, mails_to_move_back,
};
use myctx_database::connected_accounts::triage::deleted_imports_in_tx;
use myctx_types::{
    CallUuid, ConnectedAccountItem, ConnectedAccountUuid, ExternalKey, MailAction, MailChangeState,
    MailChangeUuid, MoveAction,
};
use tokio::time::Instant;
use tracing::Instrument as _;

use crate::error::service_error;
use crate::sync::import::require_original_in_tx;
use crate::sync::item::{name_item, open_items_of_one_account};
use crate::sync::{ConnectedAccountSyncEngine, items_of};

const MAX_CHANGED_MAILS: usize = 100;

/// What came of one mail.
#[derive(Debug)]
pub struct ChangedMail {
    pub state: MailChangeState,
    /// Its new place, if the mail server says it.
    pub new_item: Option<ConnectedAccountItem>,
    pub error: Option<ServiceError>,
}

impl From<ConnectorError> for ChangedMail {
    fn from(error: ConnectorError) -> Self {
        Self {
            state: MailChangeState::Failed,
            new_item: None,
            error: Some(service_error(error)),
        }
    }
}

impl ConnectedAccountSyncEngine {
    /// Change mails of one mailbox, and return one result for each in the same order. An error means that nothing changed.
    /// `time` is for the mailbox.
    pub async fn change_mails(
        self: &Arc<Self>,
        auth: &AuthUser,
        action: MoveAction,
        items: &[ConnectedAccountItem],
        time: Duration,
    ) -> Result<Vec<ChangedMail>, ServiceError> {
        let (engine, auth, items) = (Arc::clone(self), auth.clone(), items.to_vec());
        // It goes on if the caller goes away, so that no mail stays halfway and each result is saved.
        let work = async move { engine.change(&auth, action, &items, time).await };
        tokio::spawn(work.in_current_span())
            .await
            .map_err(|stopped| ServiceError::Internal(stopped.into()))?
    }

    async fn change(
        &self,
        auth: &AuthUser,
        action: MoveAction,
        items: &[ConnectedAccountItem],
        time: Duration,
    ) -> Result<Vec<ChangedMail>, ServiceError> {
        let deadline = Instant::now() + time;
        if MailAction::from(action).asks_first() && !auth.caller.scopes().is_console_full() {
            return Err(ServiceError::person_required());
        }
        let (id, places) = open_items_of_one_account(items, MAX_CHANGED_MAILS)?;
        let twice = |(at, item)| places.iter().skip(at + 1).any(|other| other == item);
        if places.iter().enumerate().any(twice) {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "An item is in `items` twice.",
            ));
        }
        let (account, system, login) = self.open_connected_account(auth, id).await?;
        let moves = system.moves().ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::InvalidInput,
                "Only mails can move to the archive and back.",
            )
        })?;
        check_mail_change(&self.database, &auth.caller, id).await?;

        let system = items_of(system)?;
        let keys = places
            .iter()
            .map(|item| system.key(id, item).map_err(service_error))
            .collect::<Result<Vec<_>, _>>()?;
        let mut archived = match action {
            MoveAction::Archive => Vec::new(),
            MoveAction::Unarchive => {
                let known: Vec<_> = keys.iter().flatten().map(|key| key.as_str()).collect();
                archived_mails(&self.pools, &self.keys, &auth.caller, id, &known).await?
            }
        };
        let (mails, mut undone): (Vec<_>, Vec<_>) = places
            .iter()
            .zip(&keys)
            .map(|(item, key)| to_find(item.clone(), key.as_ref(), &archived))
            .unzip();

        let connection = self.connection(&account, &login);
        let find = async |mails: &[MailToFind]| {
            let left = deadline.saturating_duration_since(Instant::now());
            let found = moves.find_to_move(&connection, action, mails, left / 2);
            found.await.map_err(service_error)
        };
        let mut found = find(&mails).await?;
        // An item from a list has no key if the mail has no ID.
        let late: Vec<_> = found
            .iter()
            .zip(&keys)
            .map(|(one, key)| match key {
                None => one
                    .as_ref()
                    .ok()
                    .map(|mail| (mail.plan.item.clone(), mail.preview.key.clone())),
                Some(_) => None,
            })
            .collect();
        let known: Vec<_> = late.iter().flatten().map(|(_, key)| key.as_str()).collect();
        if action == MoveAction::Unarchive && !known.is_empty() {
            let earlier = archived_mails(&self.pools, &self.keys, &auth.caller, id, &known).await?;
            if !earlier.is_empty() {
                archived.extend(earlier);
                // Only the connector knows if the folder is still there.
                let (mails, again): (Vec<_>, Vec<_>) = places
                    .into_iter()
                    .zip(&keys)
                    .zip(late)
                    .map(|((item, key), late)| match late {
                        Some((item, key)) => to_find(item, Some(&key), &archived),
                        None => to_find(item, key.as_ref(), &archived),
                    })
                    .unzip();
                undone = again;
                found = find(&mails).await?;
            }
        }
        let deleted = self.require_originals(auth, &found, &keys).await?;

        let mut seen = HashSet::new();
        // What each mail has to do, or why it stays.
        let checked = found
            .into_iter()
            .zip(&keys)
            .zip(undone)
            .map(|((one, key), undoes)| {
                let in_trash = key
                    .as_ref()
                    .is_some_and(|key| deleted.contains(key.as_str()));
                let known = |mail: &MailToMove| {
                    let mut keys = mail.preview.saved_keys.iter();
                    keys.any(|key| deleted.contains(key))
                };
                Ok(match one {
                    // Any other reason would say that the mail is there.
                    Err(_) if in_trash => Err(ConnectorError::NotFound.into()),
                    Err(error) => Err(ChangedMail::from(error)),
                    Ok(mail) if known(&mail) => Err(ConnectorError::NotFound.into()),
                    Ok(mail) if !seen.insert(name_item(id, &mail.plan.item)?) => Err(
                        ConnectorError::Invalid("This mail is in `items` twice.".to_owned()).into(),
                    ),
                    Ok(mail) => Ok(planned(mail, undoes)),
                })
            })
            .collect::<Result<Vec<_>, ServiceError>>()?;
        let mut to_do = Vec::new();
        let results: Vec<_> = checked
            .into_iter()
            .map(|one| one.map(|mail| to_do.push(mail)).err())
            .collect();
        let mut changed = self
            .run_changes(auth, id, action, to_do, deadline, async |plans| {
                let left = deadline.saturating_duration_since(Instant::now());
                moves.move_mails(&connection, plans, left).await
            })
            .await?
            .into_iter();
        Ok(results
            .into_iter()
            .filter_map(|result| result.or_else(|| changed.next()))
            .collect())
    }

    /// Move the mails of an earlier call back. Those that somebody moved back already do not count.
    pub async fn move_back(
        self: &Arc<Self>,
        auth: &AuthUser,
        call_id: CallUuid,
        time: Duration,
    ) -> Result<Vec<ChangedMail>, ServiceError> {
        let items = mails_to_move_back(&self.pools, &self.keys, &auth.caller, call_id)
            .await?
            .iter()
            .map(|(id, item)| name_item(*id, item))
            .collect::<Result<Vec<_>, _>>()?;
        if items.is_empty() {
            return Err(ServiceError::NotFound(
                "There is no mail to move back.".to_owned(),
            ));
        }
        self.change_mails(auth, MoveAction::Unarchive, &items, time)
            .await
    }

    /// Ask for the approvals that these mails need, for all of them at once. Returns the keys of those whose record is in
    /// the trash.
    async fn require_originals(
        &self,
        auth: &AuthUser,
        found: &[Result<MailToMove, ConnectorError>],
        named: &[Option<ExternalKey>],
    ) -> Result<HashSet<String>, ServiceError> {
        if auth.caller.scopes().is_console_full() {
            return Ok(HashSet::new());
        }
        let mails: Vec<Vec<String>> = found
            .iter()
            .flatten()
            .map(|mail| mail.preview.saved_keys.clone())
            .collect();
        let named: Vec<String> = named.iter().flatten().map(ToString::to_string).collect();
        self.pools
            .with_write_tx(&auth.caller, move |tx| {
                Box::pin(async move {
                    let deleted =
                        deleted_imports_in_tx(tx, &[mails.concat(), named].concat()).await?;
                    let shown: Vec<String> = mails
                        .into_iter()
                        .filter(|keys| !keys.iter().any(|key| deleted.contains(key)))
                        .flatten()
                        .collect();
                    require_original_in_tx(tx, &shown, false, None).await?;
                    Ok(deleted)
                })
            })
            .await
    }

    /// Save the rows, then move the mails, then save the results.
    async fn run_changes(
        &self,
        auth: &AuthUser,
        id: ConnectedAccountUuid,
        action: MoveAction,
        to_do: Vec<(PlannedMove, MailChange<MovedMail<ItemRef>>)>,
        deadline: Instant,
        move_mails: impl AsyncFnOnce(&[PlannedMove]) -> Vec<Moved>,
    ) -> Result<Vec<ChangedMail>, ServiceError> {
        if to_do.is_empty() {
            return Ok(Vec::new());
        }
        let (plans, changes): (Vec<_>, Vec<_>) = to_do.into_iter().unzip();
        // It also checks the account again, after all questions about records.
        let left = deadline.saturating_duration_since(Instant::now());
        begin_mail_changes(
            &self.pools,
            &self.keys,
            &auth.caller,
            id,
            action.into(),
            &changes,
            left,
        )
        .await?;
        let moved = move_mails(&plans).await;
        self.invalidate_feed_cache(auth.caller.user_id());

        let (saved, results): (Vec<_>, Vec<_>) = changes
            .into_iter()
            .zip(moved)
            .map(|(change, moved)| {
                let (change, result) = result_of(id, change, moved);
                ((change, result.state), result)
            })
            .unzip();
        // The mails moved, so an error would be wrong. The rows still say that nobody knows.
        if let Err(error) = end_mail_changes(&self.pools, &self.keys, &auth.caller, &saved).await {
            tracing::error!(connected_account_id = %id, %error, "the results of moved mails were not saved");
        }
        Ok(results)
    }
}

/// What to save of a mail and what to answer, now that the mail server has answered or not.
fn result_of(
    id: ConnectedAccountUuid,
    mut change: MailChange<MovedMail<ItemRef>>,
    moved: Moved,
) -> (MailChange<MovedMail<ItemRef>>, ChangedMail) {
    let result = match moved {
        Moved::Done(place) => {
            // It moved, so an error would be wrong. Then only the new place is missing.
            let new_item = place.as_ref().and_then(|place| {
                name_item(id, place)
                    .inspect_err(
                        |error| tracing::warn!(%error, "the new place of a mail has no name"),
                    )
                    .ok()
            });
            if let Some(place) = place {
                change.mail.item = place;
            }
            ChangedMail {
                state: MailChangeState::Done,
                new_item,
                error: None,
            }
        }
        Moved::Failed(error) => error.into(),
        Moved::Unknown => ChangedMail {
            state: MailChangeState::Unknown,
            new_item: None,
            error: Some(ServiceError::ConnectedAccountFailed(
                "The mail server did not say if this mail moved. Look for it before you try again."
                    .to_owned(),
            )),
        },
    };
    (change, result)
}

/// Two copies of a mail have the same key, so the place says which move it takes back. A mail at another place only takes the
/// folder from the one move that there is.
fn to_find(
    item: ItemRef,
    key: Option<&ExternalKey>,
    archived: &[ArchivedMail<ItemRef>],
) -> (MailToFind, Option<MailChangeUuid>) {
    let at_place = archived
        .iter()
        .find(|one| one.mail.item == item || one.mail.before == item);
    let mut of_key = archived
        .iter()
        .filter(|one| key.is_some_and(|key| key.as_str() == one.key));
    let only = of_key.next().filter(|_| of_key.next().is_none());
    let earlier = at_place.or(only);
    let mail = MailToFind {
        item: at_place.map_or(item, |one| one.mail.item.clone()),
        message_id: earlier.and_then(|one| one.mail.message_id.clone()),
        back_to: earlier.map(|one| one.mail.from.clone()),
    };
    (mail, earlier.map(|one| one.id))
}

fn planned(
    mail: MailToMove,
    undoes: Option<MailChangeUuid>,
) -> (PlannedMove, MailChange<MovedMail<ItemRef>>) {
    let MailToMove {
        plan,
        preview,
        message_id,
    } = mail;
    let change = MailChange {
        id: MailChangeUuid::now_v7(),
        key: Some(preview.key),
        undoes,
        mail: MovedMail {
            subject: preview.title,
            sender: preview.from,
            from: plan.from.clone(),
            before: plan.item.clone(),
            item: plan.item.clone(),
            message_id,
        },
    };
    (plan, change)
}
