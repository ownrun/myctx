//! Saves a new mail as a draft in the other system. It is never sent.

use std::time::Duration;

use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_connector_api::{SavedDraft, WrittenMail};
use myctx_database::connected_accounts::mail_changes::{
    MailChange, ShownMail, begin_mail_changes, check_mail_change, end_mail_changes,
};
use myctx_database::connected_accounts::originals::refuse_deleted;
use myctx_types::{
    ConnectedAccountItem, ConnectedAccountName, ConnectedAccountUuid, MailAction, MailAddress,
    MailChangeState, MailChangeUuid, MailSubject, RecordText, SyncPart,
};
use tokio::time::Instant;

use crate::error::{original_error, service_error};
use crate::sync::item::open_item;
use crate::sync::{ConnectedAccountSyncEngine, items_of};

const MAX_ADDRESSES: usize = 50;

#[derive(Debug)]
pub enum DraftFor {
    /// A new conversation in this account.
    Account(ConnectedAccountUuid),
    AnswerTo(ConnectedAccountItem),
}

#[derive(Debug)]
pub struct NewDraft {
    pub is_for: DraftFor,
    /// Empty only for an answer. Then it goes where the other mail says.
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    pub subject: Option<MailSubject>,
    pub text: RecordText,
}

#[derive(Debug)]
pub struct DraftOutcome {
    pub account_name: ConnectedAccountName,
    pub folder: SyncPart,
    pub from: Option<MailAddress>,
    pub to: Vec<MailAddress>,
    pub cc: Vec<MailAddress>,
    pub subject: Option<MailSubject>,
    pub state: MailChangeState,
    pub error: Option<ServiceError>,
}

impl ConnectedAccountSyncEngine {
    /// Save one draft. An error means that nothing was saved. `time` is for the other system.
    pub async fn save_draft(
        &self,
        auth: &AuthUser,
        draft: NewDraft,
        time: Duration,
    ) -> Result<DraftOutcome, ServiceError> {
        let deadline = Instant::now() + time;
        if MailAction::Draft.asks_first() && !auth.caller.scopes().is_console_full() {
            return Err(ServiceError::person_required());
        }
        let invalid = |text: &str| ServiceError::tool(ErrorCode::InvalidInput, text);
        let (id, answers) = match draft.is_for {
            DraftFor::Account(_) if draft.to.is_empty() => {
                return Err(invalid("A new mail needs `to`."));
            }
            DraftFor::Account(id) => (id, None),
            DraftFor::AnswerTo(item) => {
                let (id, item) = open_item(&item)?;
                (id, Some(item))
            }
        };
        let check_count = |to: &[MailAddress], cc: &[MailAddress]| match to.len() + cc.len() {
            0..=MAX_ADDRESSES => Ok(()),
            _ => Err(invalid("`to` and `cc` take 50 addresses together.")),
        };
        check_count(&draft.to, &draft.cc)?;
        let (account, system, login) = self.open_connected_account(auth, id).await?;
        let drafts = system
            .saves_drafts()
            .ok_or_else(|| invalid("This account cannot save a draft of a mail."))?;
        check_mail_change(&self.database, &auth.caller, id).await?;
        let key = answers
            .as_ref()
            .map(|item| items_of(system)?.key(id, item).map_err(service_error))
            .transpose()?
            .flatten();
        if let Some(key) = key {
            // Any other reason below would say that the mail is there.
            refuse_deleted(&self.database, &auth.caller, &[key.to_string()])
                .await
                .map_err(original_error)?;
        }

        let connection = self.connection(&account, &login);
        let mail = WrittenMail {
            to: draft.to,
            cc: draft.cc,
            subject: draft.subject,
            text: draft.text,
            answers,
        };
        let prepared = drafts
            .prepare_draft(&connection, &mail, time / 2)
            .await
            .map_err(service_error)?;
        if mail.answers.is_some() {
            self.require_original(auth, id, prepared.answered_keys, false)
                .await?;
        }
        // Both can say something about the other mail, so they come after the question about it.
        let ready = prepared.mail.map_err(service_error)?;
        check_count(&ready.to, &ready.cc)?;

        let change = MailChange {
            id: MailChangeUuid::now_v7(),
            key: None,
            undoes: None,
            mail: ShownMail {
                subject: ready
                    .subject
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                sender: String::new(),
                to: ready.to.clone(),
                cc: ready.cc.clone(),
            },
        };
        let changes = [change];
        // It also checks the account again, after the question about the other mail.
        let left = deadline.saturating_duration_since(Instant::now());
        let action = MailAction::Draft;
        begin_mail_changes(
            &self.pools,
            &self.keys,
            &auth.caller,
            id,
            action,
            &changes,
            left,
        )
        .await?;
        let left = deadline.saturating_duration_since(Instant::now());
        let (state, error) = match drafts.save_draft(&connection, &ready, left).await {
            SavedDraft::Done => (MailChangeState::Done, None),
            SavedDraft::Failed(error) => (MailChangeState::Failed, Some(service_error(error))),
            SavedDraft::Unknown => (
                MailChangeState::Unknown,
                Some(ServiceError::ConnectedAccountFailed(
                    "The mail server did not say if it saved the draft. Ask the person to look into the drafts before you try again."
                        .to_owned(),
                )),
            ),
        };
        let results = changes.map(|change| (change, state));
        // The draft can be there, so an error would be wrong. The row still says that nobody knows.
        if let Err(error) = end_mail_changes(&self.pools, &self.keys, &auth.caller, &results).await
        {
            tracing::error!(connected_account_id = %id, %error, "the result of a draft was not saved");
        }
        Ok(DraftOutcome {
            account_name: account.name.clone(),
            folder: ready.folder,
            from: ready.from,
            to: ready.to,
            cc: ready.cc,
            subject: ready.subject,
            state,
            error,
        })
    }
}
