//! Ask for one list. Only the owner can claim a selection and only that claim can start the moves.
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use myctx_connector_api::{ConnectorError, FileSnapshot, TrashCheck};
use myctx_database::access::requests::AskedAction;
use myctx_database::connected_accounts::file_changes::{
    FileDeleteAnswer, FileToDelete, ask_file_delete, check_file_change, claim_file_delete,
    end_file_changes, file_delete_answer, open_file_delete,
};
use myctx_database::connected_accounts::originals::refuse_deleted;
use myctx_database::{AuthUser, Caller};
use myctx_types::{
    AuditReason, ConnectedAccountItem, ConnectedAccountName, ConnectedFileAction, FileChangeState,
    QuestionUuid, Sha256Hex,
};
use tokio::time::Instant;
use tracing::Instrument as _;

use crate::accounts::get_user_connected_account;
use crate::error::ConnectedAccountError;
use crate::sync::ConnectedAccountSyncEngine;
use crate::sync::item::open_items_of_one_account;

const MAX_FILES: usize = 100;

pub enum FileDelete {
    Asked(AskedAction),
    Manual(Vec<String>),
}

pub struct AskedFileDelete {
    pub connected_account: ConnectedAccountName,
    pub seen: Sha256Hex,
    pub files: Vec<AskedFile>,
}

pub struct AskedFile {
    pub title: String,
    pub filename: Option<String>,
    pub date: Option<Timestamp>,
    pub link: String,
}

impl ConnectedAccountSyncEngine {
    pub async fn ask_file_delete(
        &self,
        auth: &AuthUser,
        items: &[ConnectedAccountItem],
        why: &AuditReason,
        time: Duration,
    ) -> Result<FileDelete, ConnectedAccountError> {
        let (id, places) = open_items_of_one_account(items, MAX_FILES)?;
        let (account, system, login) = self.open_connected_account(auth, id).await?;
        let files = system.file_changes().ok_or_else(|| {
            ConnectedAccountError::invalid("This account cannot move files to the trash.")
        })?;
        let caller = auth.caller.with_reason(why.as_str());
        check_file_change(&self.database, &caller, id).await?;
        let keys = places
            .iter()
            .map(|place| files.key(id, place)?.ok_or(ConnectorError::NotFound))
            .collect::<Result<Vec<_>, _>>()?;
        if keys.iter().collect::<HashSet<_>>().len() != keys.len() {
            return Err(ConnectedAccountError::invalid(
                "A file is in `items` twice.",
            ));
        }
        let saved: Vec<_> = keys.iter().map(ToString::to_string).collect();
        refuse_deleted(&self.database, &caller, &saved).await?;
        let found = files
            .check_trash(&self.connection(&account, &login), &places, time)
            .await;
        // Even an error or a manual link can reveal something about a sensitive original.
        self.require_original(auth, id, saved, true).await?;
        let snapshots = match found? {
            TrashCheck::Manual(links) => {
                check_file_change(&self.database, &caller, id).await?;
                return Ok(FileDelete::Manual(links));
            }
            TrashCheck::Ready(snapshots) => snapshots,
        };
        if snapshots.iter().map(|one| &one.item).ne(&places) {
            return Err(ConnectorError::NotFound.into());
        }
        let list = items
            .iter()
            .zip(keys)
            .zip(snapshots)
            .map(|((item, key), snapshot)| FileToDelete {
                item: item.clone(),
                key,
                snapshot,
            })
            .collect::<Vec<_>>();
        let asked =
            ask_file_delete(&self.database, &caller, account.revision(), why, &list).await?;
        Ok(FileDelete::Asked(asked))
    }

    /// No connection to the other system, including for an uncertain result.
    pub async fn file_delete_result(
        &self,
        caller: &Caller,
        id: QuestionUuid,
    ) -> Result<Option<FileDeleteAnswer>, ConnectedAccountError> {
        Ok(file_delete_answer(&self.database, caller, id).await?)
    }

    /// Open only the sealed list. Showing it makes no request to the file account.
    pub(super) async fn file_delete_view(
        &self,
        caller: &Caller,
        id: QuestionUuid,
    ) -> Result<Option<AskedFileDelete>, ConnectedAccountError> {
        let Some(list) = open_file_delete::<FileSnapshot>(&self.database, caller, id).await? else {
            return Ok(None);
        };
        let Some(account) =
            get_user_connected_account(&self.connections, caller, list.connected_account_id)
                .await?
        else {
            return Ok(None);
        };
        let files = list
            .files
            .into_iter()
            .map(|one| AskedFile {
                title: one.snapshot.title,
                filename: one.snapshot.filename,
                date: one.snapshot.date,
                link: one.snapshot.link,
            })
            .collect();
        Ok(Some(AskedFileDelete {
            connected_account: account.name,
            seen: list.seen,
            files,
        }))
    }

    /// Finish recording each result if the person closes the browser.
    pub async fn approve_file_delete(
        self: &Arc<Self>,
        auth: &AuthUser,
        id: QuestionUuid,
        seen: Sha256Hex,
        selected: &[usize],
        time: Duration,
    ) -> Result<(), ConnectedAccountError> {
        if !ConnectedFileAction::Delete.asks_first() || !auth.caller.scopes().is_console_full() {
            return Err(ConnectedAccountError::PersonRequired);
        }
        let (engine, auth, selected) = (Arc::clone(self), auth.clone(), selected.to_vec());
        let work = async move {
            engine
                .trash_selected_files(&auth, id, seen, &selected, time)
                .await
        };
        tokio::spawn(work.in_current_span())
            .await
            .map_err(|stopped| ConnectedAccountError::Internal(stopped.into()))?
    }

    async fn trash_selected_files(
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
        let gone = || ConnectedAccountError::NotFound("This request is no longer open.".into());
        let list = open_file_delete::<FileSnapshot>(&self.database, caller, id)
            .await?
            .ok_or_else(gone)?;
        if list.seen != seen {
            return Err(ConnectedAccountError::Changed(
                "The list changed. Open it again.".into(),
            ));
        }
        let mut indices = HashSet::new();
        if selected.is_empty()
            || selected
                .iter()
                .any(|&n| n >= list.files.len() || !indices.insert(n))
        {
            return Err(ConnectedAccountError::invalid(
                "Select at least one file and each at most once.",
            ));
        }
        // Keep this login. The claim checks the original account revision and consumes this question once.
        let account_id = list.connected_account_id;
        let (account, system, login) = self.open_connected_account(auth, account_id).await?;
        let files = system.file_changes().ok_or_else(gone)?;
        let connection = self.connection(&account, &login);
        // A failed check leaves the question open. Each move checks again after the claim.
        let wanted = selected
            .iter()
            .map(|&index| list.files[index].snapshot.item.clone())
            .collect::<Vec<_>>();
        let changed = || {
            ConnectedAccountError::Changed(
                "The account or a selected document changed. Nothing moved. Check the list again."
                    .into(),
            )
        };
        let checked = files
            .check_trash(&connection, &wanted, left() / 2)
            .await
            .map_err(|error| match error {
                ConnectorError::NotFound | ConnectorError::Invalid(_) => changed(),
                other => other.into(),
            })?;
        let TrashCheck::Ready(current) = checked else {
            return Err(changed());
        };
        let reviewed = selected.iter().map(|&index| &list.files[index].snapshot);
        if current.iter().ne(reviewed) || left().is_zero() {
            return Err(changed());
        }
        let claim =
            claim_file_delete::<FileSnapshot>(&self.database, caller, id, seen, selected, left())
                .await?
                .ok_or_else(gone)?;
        for (index, change) in claim.selected {
            let file = claim.request.files.get(index).ok_or_else(gone)?;
            let state = if left().is_zero() {
                FileChangeState::Failed
            } else {
                files
                    .move_to_trash(&connection, &file.snapshot, left())
                    .await
            };
            if let Err(error) = end_file_changes(&self.database, caller, &[(change, state)]).await {
                tracing::error!(%account_id, %error, "the result of moving a file to the trash was not saved");
            }
        }
        Ok(())
    }
}
