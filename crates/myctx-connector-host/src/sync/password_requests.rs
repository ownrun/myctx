//! The list of a password manager, and one secret of it for an assistant. The person approves on their phone each time
//! that the server reads something.

use jiff::Timestamp;
use myctx_connector_api::{Answer, Login, PasswordList, Passwords, Revealed, SignIn, WantedSecret};
use myctx_database::access::assistant_action::{AskedSecret, AssistantAction};
use myctx_database::access::requests::{RequestAnswer, asked_secret, request_answer};
use myctx_database::changes::{self, Request};
use myctx_database::connected_accounts::audit::ConnectedAccountAuditMeta;
use myctx_database::connected_accounts::passwords::{
    AssistantPoll, PhoneAnswer, Poll, SealedList, SealedSignIn, end_for_assistant, end_request,
    next_poll, poll_for_assistant, save_list, save_sign_in,
};
use myctx_database::{AuthUser, Caller, Database};
use myctx_types::{ConnectedAccountUuid, QuestionUuid, Sha256Hex};
use serde_json::json;

use crate::accounts::ConnectedAccountRecord;
use crate::error::ConnectedAccountError;
use crate::sync::ConnectedAccountSyncEngine;
use crate::sync::file_deletions::AskedFileDelete;
use crate::sync::mail_deletions::AskedMailDelete;
use crate::sync::mail_drafts::AskedMailSend;
use crate::sync::passwords::{ListedSecret, SavedPasswordList};

/// What the console shows while the phone asks.
pub struct PasswordRequest {
    /// Only for the person who is signed in to the console. Nothing saves them.
    pub words: String,
    pub ends_at: Timestamp,
}

pub enum PasswordAnswer {
    Waiting,
    Updated(SavedPasswordList),
    Denied,
    /// Nobody can answer any more. The person has to be asked again.
    Gone,
}

/// What an assistant gets for its request.
#[derive(Debug)]
pub enum PasswordForAssistant {
    /// The person has until then to answer on the page.
    NotAnswered(Timestamp),
    /// The person said no, and the assistant cannot ask again before this.
    Refused(Timestamp),
    /// Only this time.
    Revealed(Revealed),
    /// The person has not approved on the phone yet.
    Waiting,
    /// The phone was asked a moment ago. Ask again after this many seconds.
    TooEarly(i32),
    DeniedOnPhone,
    /// Nobody can answer on the phone any more, or it was not asked yet. The person has to ask it on the page.
    AskPhone,
    /// The assistant does not find this revision of the item in the list any more, so it has to ask again.
    ItemChanged,
    /// Somebody got the secret, or the person ended it.
    Over,
}

/// What the person reads if they allow a secret that the list does not have like this any more.
const ITEM_CHANGED: &str =
    "The item changed since the assistant asked. The assistant has to ask again.";

/// A request on its page, with what it would change now.
pub enum OpenRequest {
    Change(Request),
    DeleteFiles(Request, Box<AskedFileDelete>),
    Secret(Request, Box<ListedSecret>),
    DeleteMail(Request, Box<AskedMailDelete>),
    SendMail(Request, Box<AskedMailSend>),
    /// It is about a secret that an assistant cannot get any more, so the person can only deny it.
    SecretGone(Request),
}

/// Without `sync`, this server has no connected accounts.
pub async fn open_request(
    sync: Option<&ConnectedAccountSyncEngine>,
    database: &Database,
    caller: &Caller,
    id: QuestionUuid,
) -> Result<Option<OpenRequest>, ConnectedAccountError> {
    let Some(mut request) = changes::open_request(database, caller, id).await? else {
        return Ok(None);
    };
    if matches!(request.action, AssistantAction::SendMail { .. }) {
        let mail = match sync {
            Some(sync) => sync.mail_send_view(caller, id).await?,
            None => None,
        };
        request.change = None;
        return Ok(Some(match mail {
            Some(mail) => OpenRequest::SendMail(request, Box::new(mail)),
            None => OpenRequest::Change(request),
        }));
    }
    if matches!(request.action, AssistantAction::DeleteMail { .. }) {
        let list = match sync {
            Some(sync) => sync.mail_delete_view(caller, id).await?,
            None => None,
        };
        request.change = None;
        return Ok(Some(match list {
            Some(list) => OpenRequest::DeleteMail(request, Box::new(list)),
            None => OpenRequest::Change(request),
        }));
    }
    if matches!(request.action, AssistantAction::DeleteConnectedFile { .. }) {
        let list = match sync {
            Some(sync) => sync.file_delete_view(caller, id).await?,
            None => None,
        };
        request.change = None;
        return Ok(Some(match list {
            Some(list) => OpenRequest::DeleteFiles(request, Box::new(list)),
            None => OpenRequest::Change(request),
        }));
    }
    let AssistantAction::ShowPassword(asked) = &request.action else {
        return Ok(Some(OpenRequest::Change(request)));
    };
    Ok(Some(match still_listed(sync, caller, asked).await? {
        Some(secret) => OpenRequest::Secret(request, Box::new(secret)),
        None => {
            request.change = None;
            OpenRequest::SecretGone(request)
        }
    }))
}

/// [`changes::answer_request`], but nobody can allow a secret that an assistant cannot get any more.
pub async fn answer_request(
    sync: Option<&ConnectedAccountSyncEngine>,
    database: &Database,
    caller: &Caller,
    id: QuestionUuid,
    seen: Option<Sha256Hex>,
) -> Result<bool, ConnectedAccountError> {
    // PostgreSQL cannot read the list, so it cannot check this.
    if seen.is_some()
        && let Some(asked) = asked_secret(database, caller, id).await?
        && still_listed(sync, caller, &asked).await?.is_none()
    {
        return Err(ConnectedAccountError::Changed(ITEM_CHANGED.into()));
    }
    Ok(changes::answer_request(database, caller, id, seen).await?)
}

async fn still_listed(
    sync: Option<&ConnectedAccountSyncEngine>,
    caller: &Caller,
    asked: &AskedSecret,
) -> Result<Option<ListedSecret>, ConnectedAccountError> {
    match sync {
        Some(sync) => sync.asked_secret(caller, asked).await,
        None => Ok(None),
    }
}

impl ConnectedAccountSyncEngine {
    async fn open_password_manager(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<(ConnectedAccountRecord, &dyn Passwords, Login), ConnectedAccountError> {
        let (connected_account, system, login) = self
            .open_connected_account(auth, connected_account_id)
            .await?;
        let passwords = system.passwords().ok_or_else(|| {
            ConnectedAccountError::invalid("This connected account is not a password manager.")
        })?;
        Ok((connected_account, passwords, login))
    }

    /// Ask the phone of the person for the list. A new request takes the place of an older one.
    pub async fn request_password_list(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<PasswordRequest, ConnectedAccountError> {
        self.ask_phone(auth, connected_account_id, None, None).await
    }

    /// Ask the phone for the secret of a request. The person must have allowed it, and nobody got the secret yet.
    pub async fn request_password(
        &self,
        auth: &AuthUser,
        request: QuestionUuid,
    ) -> Result<PasswordRequest, ConnectedAccountError> {
        let allowed = changes::open_request(&self.database, &auth.caller, request)
            .await?
            .filter(|request| request.allowed);
        let Some(AssistantAction::ShowPassword(asked)) = allowed.map(|request| request.action)
        else {
            return Err(ConnectedAccountError::NotFound("Request not found.".into()));
        };
        if self.asked_secret(&auth.caller, &asked).await?.is_none() {
            return Err(ConnectedAccountError::Changed(ITEM_CHANGED.into()));
        }
        let wanted = WantedSecret {
            item: asked.item_id,
            key: asked.key,
            revision: asked.revision,
        };
        self.ask_phone(
            auth,
            asked.connected_account_id,
            Some(request),
            Some(wanted),
        )
        .await
    }

    async fn ask_phone(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
        request: Option<QuestionUuid>,
        wanted: Option<WantedSecret>,
    ) -> Result<PasswordRequest, ConnectedAccountError> {
        let (connected_account, passwords, login) = self
            .open_password_manager(auth, connected_account_id)
            .await?;
        let started = passwords
            .start(&self.connection(&connected_account, &login), wanted)
            .await?;
        let sign_in = SealedSignIn::seal(
            &self.keys,
            &connected_account.login_binding(),
            request,
            started.sign_in.as_ref(),
        )?;
        let ends_at = started.ends_at;
        let account = connected_account.revision();
        save_sign_in(&self.pools, &auth.caller, account, &sign_in, ends_at).await?;
        Ok(PasswordRequest {
            words: started.words,
            ends_at,
        })
    }

    /// Look if the person answered, and read the list if they approved.
    pub async fn check_password_request(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
        audit: ConnectedAccountAuditMeta<'_>,
    ) -> Result<PasswordAnswer, ConnectedAccountError> {
        let (connected_account, passwords, login) = self
            .open_password_manager(auth, connected_account_id)
            .await?;
        let connection = self.connection(&connected_account, &login);
        let account = connected_account.revision();
        let saved = match next_poll(&self.pools, &auth.caller, account).await? {
            Poll::Now(saved) => saved,
            Poll::TooEarly => return Ok(PasswordAnswer::Waiting),
            // It ended, or PostgreSQL crashed, which empties the table.
            Poll::Nothing => return Ok(PasswordAnswer::Gone),
        };
        let sign_in = saved.open(&self.keys, &connected_account.login_binding())?;
        let sign_in = SignIn::new(sign_in);
        let approval = match passwords.poll(&connection, &sign_in).await? {
            Answer::Waiting => return Ok(PasswordAnswer::Waiting),
            Answer::Approved(approval) => approval,
            Answer::Denied => {
                end_request(&self.pools, &auth.caller, account, &saved).await?;
                return Ok(PasswordAnswer::Denied);
            }
            Answer::Gone => {
                end_request(&self.pools, &auth.caller, account, &saved).await?;
                return Ok(PasswordAnswer::Gone);
            }
        };
        // Whoever deletes the request uses the approval, so it works once.
        let Some(read_at) = end_request(&self.pools, &auth.caller, account, &saved).await? else {
            return Ok(PasswordAnswer::Gone);
        };
        let list = passwords.list(&connection, sign_in, approval).await?;
        if self
            .save_password_list(auth, connected_account, &list, read_at, audit)
            .await?
        {
            return Ok(PasswordAnswer::Updated(SavedPasswordList { list, read_at }));
        }
        // A request that was approved later was faster, so its list is newer.
        let newer = self.password_list(auth, connected_account_id).await?;
        Ok(newer.map_or(PasswordAnswer::Gone, PasswordAnswer::Updated))
    }

    /// The secret of a request that the calling assistant made, if the person allowed it on the page and approved on the
    /// phone too. Only one call gets it, and nothing saves it.
    pub async fn password_for_assistant(
        &self,
        auth: &AuthUser,
        request: QuestionUuid,
    ) -> Result<PasswordForAssistant, ConnectedAccountError> {
        loop {
            if let Some(answer) = self.look_for_assistant(auth, request).await? {
                return Ok(answer);
            }
        }
    }

    /// `None` if something else happened to the request during this look, so that all of it needs another one.
    async fn look_for_assistant(
        &self,
        auth: &AuthUser,
        request: QuestionUuid,
    ) -> Result<Option<PasswordForAssistant>, ConnectedAccountError> {
        match request_answer(&self.database, &auth.caller, request).await? {
            None => return Ok(Some(PasswordForAssistant::Over)),
            Some(RequestAnswer::Waits(ends_at)) => {
                return Ok(Some(PasswordForAssistant::NotAnswered(ends_at)));
            }
            Some(RequestAnswer::Denied(ends_at)) => {
                return Ok(Some(PasswordForAssistant::Refused(ends_at)));
            }
            Some(RequestAnswer::Done { .. }) => {}
        }
        let polled = poll_for_assistant(&self.pools, &auth.caller, request).await?;
        let Some(AssistantPoll {
            asked,
            sign_in,
            again_in,
        }) = polled
        else {
            return Ok(Some(PasswordForAssistant::Over));
        };
        let Some(saved) = sign_in else {
            return Ok(Some(match again_in {
                Some(seconds) => PasswordForAssistant::TooEarly(seconds),
                None if self.asked_secret(&auth.caller, &asked).await?.is_none() => {
                    PasswordForAssistant::ItemChanged
                }
                None => PasswordForAssistant::AskPhone,
            }));
        };
        // Only now, so that it belongs to the sign-in. If it changes later, that ends the sign-in.
        let (connected_account, passwords, login) = self
            .open_password_manager(auth, asked.connected_account_id)
            .await?;
        let connection = self.connection(&connected_account, &login);
        let sign_in = saved.open(&self.keys, &connected_account.login_binding())?;
        let sign_in = SignIn::new(sign_in);
        let answer = passwords.poll(&connection, &sign_in).await?;
        let end = async |answer| end_for_assistant(&self.pools, &auth.caller, &saved, answer).await;
        let approval = match answer {
            Answer::Waiting => return Ok(Some(PasswordForAssistant::Waiting)),
            Answer::Approved(approval) if end(PhoneAnswer::Approved).await? => approval,
            Answer::Denied if end(PhoneAnswer::Denied).await? => {
                return Ok(Some(PasswordForAssistant::DeniedOnPhone));
            }
            // The next look says if the person can ask the phone again, or if the item changed.
            Answer::Gone => {
                end(PhoneAnswer::Gone).await?;
                return Ok(None);
            }
            // The answer came too late, or was for a request to the phone that something else replaced or ended.
            _ => return Ok(None),
        };
        let revealed = passwords.reveal(&connection, sign_in, approval).await?;
        Ok(Some(PasswordForAssistant::Revealed(revealed)))
    }

    /// Whether it was saved. A list that was read later stays.
    async fn save_password_list(
        &self,
        auth: &AuthUser,
        connected_account: ConnectedAccountRecord,
        list: &PasswordList,
        read_at: Timestamp,
        audit: ConnectedAccountAuditMeta<'_>,
    ) -> Result<bool, ConnectedAccountError> {
        // Not the names: the log is not encrypted.
        let details = json!({ "items": list.items.len(), "unreadable": list.unreadable });
        let list = SealedList::seal(
            &self.keys,
            &connected_account.login_binding(),
            &list.to_bytes()?,
            read_at,
        )?;
        let account = connected_account.revision();
        Ok(save_list(&self.pools, auth, account, &list, details, audit).await?)
    }
}
