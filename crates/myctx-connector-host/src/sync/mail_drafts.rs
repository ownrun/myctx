//! Writing a draft and preparing a question share input checks. Saving a draft never submits it.
//! Only a separate owner click can release an outgoing message.

use std::time::Duration;

use myctx_connector_api::Items as _;
use myctx_connector_imap::submission::{OutgoingSettings, SubmissionTransport, submit_once};
use myctx_connector_imap::{MailConnector, SavedDraft, WrittenMail};
use myctx_database::access::requests::AskedAction;
use myctx_database::connected_accounts::mail_changes::{
    MailChange, ShownMail, begin_mail_changes, check_mail_change, end_mail_changes,
};
use myctx_database::connected_accounts::mail_sends::{
    ClaimedMailSend, MailRoute, MailToSend, ask_mail_send, check_mail_send, claim_mail_send,
    open_mail_send,
};
use myctx_database::connected_accounts::originals::refuse_deleted;
use myctx_database::db::DbPools;
use myctx_database::{AuthUser, Caller};
use myctx_types::{
    AuditReason, BoxFuture, ConnectedAccountItem, ConnectedAccountName, ConnectedAccountUuid,
    MAX_MAIL_ADDRESSES, MailAction, MailAddress, MailChangeState, MailChangeUuid, MailPreview,
    MailSubject, QuestionUuid, RecordText, Sha256Hex, SyncPart,
};
use tokio::time::{Instant, timeout_at};
use tracing::Instrument as _;

use crate::accounts::{get_user_connected_account, open_login};
use crate::error::ConnectedAccountError;
use crate::sync::ConnectedAccountSyncEngine;
use crate::sync::item::open_item;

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
    pub error: Option<ConnectedAccountError>,
}

impl NewDraft {
    fn into_mail(self) -> Result<(ConnectedAccountUuid, WrittenMail), ConnectedAccountError> {
        let (id, answers) = match self.is_for {
            DraftFor::Account(_) if self.to.is_empty() => {
                return Err(ConnectedAccountError::invalid("A new mail needs `to`."));
            }
            DraftFor::Account(id) => (id, None),
            DraftFor::AnswerTo(item) => {
                let (id, item) = open_item(&item)?;
                (id, Some(item))
            }
        };
        check_count(&self.to, &self.cc)?;
        let mail = WrittenMail {
            to: self.to,
            cc: self.cc,
            subject: self.subject,
            text: self.text,
            answers,
        };
        Ok((id, mail))
    }
}

fn check_count(to: &[MailAddress], cc: &[MailAddress]) -> Result<(), ConnectedAccountError> {
    if to.len() + cc.len() > MAX_MAIL_ADDRESSES {
        return Err(ConnectedAccountError::invalid(format!(
            "`to` and `cc` take {MAX_MAIL_ADDRESSES} addresses together."
        )));
    }
    Ok(())
}

fn route(settings: &OutgoingSettings) -> MailRoute {
    MailRoute {
        account: settings.account,
        setup: settings.setup,
        host: settings.host.to_string(),
        port: settings.port.into_inner(),
        from: settings.from.clone(),
    }
}

/// The review page only gets the display fields and the identity of the sealed message.
pub struct AskedMailSend {
    pub connected_account: ConnectedAccountName,
    pub seen: Sha256Hex,
    pub preview: MailPreview,
}

// Only the host records the result. The transport receives the claimed message and its deadline.
type Submit = dyn FnOnce(
        Vec<MailAddress>,
        Vec<MailAddress>,
        RecordText,
        Instant,
    ) -> BoxFuture<'static, MailChangeState>
    + Send;

/// A local setup and one transport for it. The only way to start it requires a committed claim.
pub struct OutgoingAccount {
    route: MailRoute,
    submit: Box<Submit>,
}

impl OutgoingAccount {
    pub fn new(settings: OutgoingSettings, transport: impl SubmissionTransport) -> Self {
        Self {
            route: route(&settings),
            submit: Box::new(move |to, cc, message, deadline| {
                Box::pin(async move {
                    let left = deadline.saturating_duration_since(Instant::now());
                    submit_once(transport, &settings, &to, &cc, message, left).await
                })
            }),
        }
    }
}

impl ConnectedAccountSyncEngine {
    fn outgoing(&self, caller: &Caller, id: ConnectedAccountUuid) -> Option<OutgoingAccount> {
        let lookup = self.connections.systems.outgoing.as_ref()?;
        lookup(caller.user_id(), id).filter(|account| account.route.account == id)
    }

    /// Open the already resolved message for its owner, without looking up the original again.
    pub(super) async fn mail_send_view(
        &self,
        caller: &Caller,
        id: QuestionUuid,
    ) -> Result<Option<AskedMailSend>, ConnectedAccountError> {
        let Some(request) = open_mail_send(&self.database, caller, id).await? else {
            return Ok(None);
        };
        let account = request.route.account;
        if self
            .outgoing(caller, account)
            .is_none_or(|one| one.route != request.route)
        {
            return Ok(None);
        }
        let Some(account) = get_user_connected_account(&self.connections, caller, account).await?
        else {
            return Ok(None);
        };
        Ok(Some(AskedMailSend {
            connected_account: account.name,
            seen: request.seen,
            preview: request.preview,
        }))
    }

    async fn check_answer(
        &self,
        auth: &AuthUser,
        id: ConnectedAccountUuid,
        mailbox: &MailConnector,
        mail: &WrittenMail,
    ) -> Result<(), ConnectedAccountError> {
        let key = mail
            .answers
            .as_ref()
            .map(|item| mailbox.key(id, item))
            .transpose()?
            .flatten();
        if let Some(key) = key {
            // Any other reason below would say that the mail is there.
            refuse_deleted(&self.database, &auth.caller, &[key.to_string()]).await?;
        }
        Ok(())
    }

    /// Save one draft. An error means that nothing was saved. `time` is for the other system.
    pub async fn save_draft(
        &self,
        auth: &AuthUser,
        draft: NewDraft,
        time: Duration,
    ) -> Result<DraftOutcome, ConnectedAccountError> {
        let deadline = Instant::now() + time;
        if MailAction::Draft.asks_first() && !auth.caller.scopes().is_console_full() {
            return Err(ConnectedAccountError::PersonRequired);
        }
        let (id, mail) = draft.into_mail()?;
        let (account, _, login) = self.open_connected_account(auth, id).await?;
        let mailbox = self.connections.systems.mail(account.kind).ok_or_else(|| {
            ConnectedAccountError::invalid("This account cannot save a draft of a mail.")
        })?;
        check_mail_change(&self.database, &auth.caller, id).await?;
        self.check_answer(auth, id, mailbox, &mail).await?;
        let connection = self.connection(&account, &login);
        let prepared = mailbox.prepare_draft(&connection, &mail, time / 2).await?;
        if mail.answers.is_some() {
            self.require_original(auth, id, prepared.answered_keys, false)
                .await?;
        }
        // Both can say something about the other mail, so they come after the question about it.
        let ready = prepared.mail?;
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
        let (state, error) = match mailbox.save_draft(&connection, &ready, left).await {
            SavedDraft::Done => (MailChangeState::Done, None),
            SavedDraft::Failed(error) => (MailChangeState::Failed, Some(error.into())),
            SavedDraft::Unknown => (
                MailChangeState::Unknown,
                Some(ConnectedAccountError::Failed(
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

    /// The server supplies the owner's separate outgoing settings. Only a reply opens the
    /// incoming login, and only to read the original. No delivery or draft is created here.
    pub async fn ask_mail_send(
        &self,
        auth: &AuthUser,
        draft: NewDraft,
        why: &AuditReason,
        time: Duration,
    ) -> Result<AskedAction, ConnectedAccountError> {
        // A sensitive original opened for a reply needs the same reason as the question.
        let auth = &AuthUser {
            caller: auth.caller.with_reason(why.as_str()),
            ..auth.clone()
        };
        let deadline = Instant::now() + time;
        let (id, mail) = draft.into_mail()?;
        let account = self.connected_account_of_item(auth, id).await?;
        let route = self
            .outgoing(&auth.caller, id)
            .ok_or_else(|| ConnectedAccountError::invalid("Sending is off for this account."))?
            .route;
        check_mail_send(&self.database, &auth.caller, &route).await?;
        let mailbox = self
            .connections
            .systems
            .mail(account.kind)
            .filter(|_| account.enabled)
            .ok_or_else(|| ConnectedAccountError::invalid("This account cannot send mail."))?;
        self.check_answer(auth, id, mailbox, &mail).await?;
        let login = mail
            .answers
            .as_ref()
            .map(|_| open_login(&account, &self.keys))
            .transpose()?;
        let connection = login.as_ref().map(|login| self.connection(&account, login));
        let left = deadline.saturating_duration_since(Instant::now());
        let prepare =
            mailbox.prepare_submission(connection.as_ref(), mail, route.from.clone(), left);
        let prepared = timeout_at(deadline, prepare).await.map_err(|_elapsed| {
            ConnectedAccountError::Failed("Preparing the mail took too long.".into())
        })??;
        if connection.is_some() {
            self.require_original(auth, id, prepared.answered_keys.clone(), false)
                .await?;
        }
        let (preview, raw) = prepared.mail?.into_parts();
        let message = String::from_utf8(raw).map_err(|_contains_mail| {
            ConnectedAccountError::Internal(anyhow::anyhow!("cannot encode the outgoing message"))
        })?;
        let outgoing = MailToSend {
            route,
            preview,
            message: message
                .parse::<RecordText>()
                .map_err(myctx_database::ServiceError::from)?,
            saved_keys: prepared.answered_keys,
        };
        Ok(ask_mail_send(
            &self.pools,
            &self.keys,
            &auth.caller,
            account.revision(),
            why,
            outgoing,
        )
        .await?)
    }

    /// Only the owner's explicit click. No new recipients or text come from the form.
    /// After the claim commits, finish recording the outcome even if the browser closes.
    pub async fn approve_mail_send(
        &self,
        auth: &AuthUser,
        id: QuestionUuid,
        seen: Sha256Hex,
        time: Duration,
    ) -> Result<MailChangeState, ConnectedAccountError> {
        if !auth.caller.scopes().is_console_full() {
            return Err(ConnectedAccountError::PersonRequired);
        }
        let deadline = Instant::now() + time;
        let closed = || ConnectedAccountError::Changed("This question is no longer open.".into());
        let request = open_mail_send(&self.database, &auth.caller, id)
            .await?
            .ok_or_else(closed)?;
        let outgoing = self
            .outgoing(&auth.caller, request.route.account)
            .ok_or_else(closed)?;
        drop(request);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ConnectedAccountError::Failed(
                "The request timed out before approval.".into(),
            ));
        }
        let claim = claim_mail_send(
            &self.database,
            &auth.caller,
            id,
            seen,
            &outgoing.route,
            remaining,
        )
        .await?
        .ok_or_else(closed)?;
        let work = finish(
            claim,
            self.pools.clone(),
            auth.caller.clone(),
            outgoing,
            deadline,
        );
        match tokio::spawn(work.in_current_span()).await {
            Ok(state) => Ok(state),
            Err(stopped) => {
                tracing::error!(%id, cancelled = stopped.is_cancelled(), "sending mail was interrupted");
                Ok(MailChangeState::Unknown)
            }
        }
    }
}

async fn finish(
    claim: ClaimedMailSend,
    pools: DbPools,
    caller: Caller,
    outgoing: OutgoingAccount,
    deadline: Instant,
) -> MailChangeState {
    let account = outgoing.route.account;
    let submit = move |to, cc, message| (outgoing.submit)(to, cc, message, deadline);
    match claim.finish(&pools, &caller, submit).await {
        Ok(state) => state,
        Err(error) => {
            tracing::error!(connected_account_id = %account, %error, "the result of sending mail was not saved");
            MailChangeState::Unknown
        }
    }
}

#[cfg(test)]
mod tests;
