//! The list of a password manager, and one secret of it for an assistant. The person approves on their phone each time
//! that the server reads something.

use jiff::Timestamp;
use myctx_connector_api::{Answer, Login, PasswordList, Passwords, Revealed, SignIn, WantedSecret};
use myctx_database::AuthUser;
use myctx_database::access::assistant_action::AskedSecret;
use myctx_database::connected_accounts::audit::ConnectedAccountAuditMeta;
use myctx_database::connected_accounts::passwords::{
    AssistantPoll, PhoneAnswer, Poll, SealedList, SealedSignIn, end_for_assistant, end_request,
    next_poll, poll_for_assistant, save_list, save_sign_in,
};
use myctx_types::{ConnectedAccountUuid, QuestionUuid};
use serde_json::json;

use crate::accounts::ConnectedAccountRecord;
use crate::error::ConnectedAccountError;
use crate::sync::ConnectedAccountSyncEngine;
use crate::sync::passwords::SavedPasswordList;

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

/// What an assistant gets for a request that the person allowed.
#[derive(Debug)]
pub enum PasswordForAssistant {
    /// Only this time.
    Revealed(Revealed),
    /// The person has not approved on the phone yet.
    Waiting,
    /// The phone was asked a moment ago. Ask again after this many seconds.
    TooEarly(i32),
    Denied,
    /// Nobody can answer on the phone any more, or it was not asked yet. The person has to ask it on the page.
    AskPhone,
    /// The assistant does not find this revision of the item in the list any more, so it has to ask again.
    ItemChanged,
    /// Something else happened to the request during this look, so look at all of it again.
    LookAgain,
    /// Somebody got the secret, or the person ended it.
    Over,
}

/// What the person reads if they allow a secret that the list does not have like this any more.
pub const ITEM_CHANGED: &str =
    "The item changed since the assistant asked. The assistant has to ask again.";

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

    /// Ask the phone for the secret of a request that the person allowed.
    pub async fn request_password(
        &self,
        auth: &AuthUser,
        request: QuestionUuid,
        asked: AskedSecret,
    ) -> Result<PasswordRequest, ConnectedAccountError> {
        if self.asked_secret(auth, &asked).await?.is_none() {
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

    /// The secret of a request that the calling assistant made and the person allowed, if they approved on the phone too.
    /// Only one call gets it, and nothing saves it.
    pub async fn password_for_assistant(
        &self,
        auth: &AuthUser,
        request: QuestionUuid,
    ) -> Result<PasswordForAssistant, ConnectedAccountError> {
        let polled = poll_for_assistant(&self.pools, &auth.caller, request).await?;
        let Some(AssistantPoll {
            asked,
            sign_in,
            again_in,
        }) = polled
        else {
            return Ok(PasswordForAssistant::Over);
        };
        let Some(saved) = sign_in else {
            return Ok(match again_in {
                Some(seconds) => PasswordForAssistant::TooEarly(seconds),
                None if self.asked_secret(auth, &asked).await?.is_none() => {
                    PasswordForAssistant::ItemChanged
                }
                None => PasswordForAssistant::AskPhone,
            });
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
            Answer::Waiting => return Ok(PasswordForAssistant::Waiting),
            Answer::Approved(approval) if end(PhoneAnswer::Approved).await? => approval,
            Answer::Denied if end(PhoneAnswer::Denied).await? => {
                return Ok(PasswordForAssistant::Denied);
            }
            // The next look says if the person can ask the phone again, or if the item changed.
            Answer::Gone => {
                end(PhoneAnswer::Gone).await?;
                return Ok(PasswordForAssistant::LookAgain);
            }
            // The answer came too late, or was for a request to the phone that something else replaced or ended.
            _ => return Ok(PasswordForAssistant::LookAgain),
        };
        let revealed = passwords.reveal(&connection, sign_in, approval).await?;
        Ok(PasswordForAssistant::Revealed(revealed))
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
