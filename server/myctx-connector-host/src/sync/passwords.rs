//! The list of a password manager, and one secret of it for an assistant. The person approves on their phone each time
//! that the server reads something.

use jiff::Timestamp;
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_connector_api::{
    Answer, Login, PasswordItem, PasswordList, Passwords, Revealed, SignIn, WantedSecret,
};
use myctx_database::connected_accounts::audit::ConnectedAccountAuditMeta;
use myctx_database::connected_accounts::passwords::{
    AssistantPoll, PhoneAnswer, Poll, SealedList, SealedSignIn, accounts_with_lists,
    end_for_assistant, end_request, next_poll, poll_for_assistant, save_list, save_sign_in,
    saved_list,
};
use myctx_types::{AskedSecret, ConnectedAccountName, ConnectedAccountUuid, QuestionUuid};
use serde_json::json;
use uuid::Uuid;

use crate::accounts::{ConnectedAccountRecord, get_user_connected_account};
use crate::error::service_error;
use crate::sync::ConnectedAccountSyncEngine;

/// What the console shows while the phone asks.
pub struct PasswordRequest {
    /// Only for the person who is signed in to the console. Nothing saves them.
    pub words: String,
    pub ends_at: Timestamp,
}

pub struct SavedPasswordList {
    pub list: PasswordList,
    pub read_at: Timestamp,
}

/// A password manager that was searched.
pub struct SearchedList {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: ConnectedAccountName,
    /// `None` if nothing was read yet.
    pub read_at: Option<Timestamp>,
}

pub struct FoundPasswords {
    pub lists: Vec<SearchedList>,
    /// The best ones first.
    pub items: Vec<(ConnectedAccountUuid, PasswordItem)>,
}

pub enum PasswordAnswer {
    Waiting,
    Updated(SavedPasswordList),
    Denied,
    /// Nobody can answer any more. The person has to be asked again.
    Gone,
}

/// A secret that the saved list names.
pub struct ListedSecret {
    pub connected_account_name: ConnectedAccountName,
    pub item: PasswordItem,
    /// The name that the person gave a field of their own.
    pub label: Option<String>,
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

/// Letter by letter, so that none depends on its place in a word, as the last letter of a Greek one does in lower case.
fn fold(text: &str) -> String {
    text.chars().flat_map(char::to_uppercase).collect()
}

/// Where an item belongs among those that have all words somewhere: first those with all of them in the name. `None` if
/// a word is missing.
fn rank(item: &PasswordItem, words: &[String]) -> Option<(bool, String)> {
    let has_all = |text: &str| words.iter().all(|word| text.contains(word));
    let texts: Vec<&str> = [&item.name]
        .into_iter()
        .chain(&item.username)
        .chain(&item.websites)
        .chain(&item.folder)
        .chain(&item.collections)
        .map(String::as_str)
        .collect();
    // No word has a line break in it, so none matches across two texts.
    has_all(&fold(&texts.join("\n"))).then(|| {
        let name = fold(&item.name);
        (!has_all(&name), name)
    })
}

impl ConnectedAccountSyncEngine {
    async fn open_password_manager(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<(ConnectedAccountRecord, &dyn Passwords, Login), ServiceError> {
        let (connected_account, system, login) = self
            .open_connected_account(auth, connected_account_id)
            .await?;
        let passwords = system.passwords().ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::InvalidInput,
                "This connected account is not a password manager.",
            )
        })?;
        Ok((connected_account, passwords, login))
    }

    /// The list as it was read the last time.
    pub async fn password_list(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<Option<SavedPasswordList>, ServiceError> {
        let connected_account = self
            .connected_account_of_item(auth, connected_account_id)
            .await?;
        self.saved_list(auth, &connected_account).await
    }

    async fn saved_list(
        &self,
        auth: &AuthUser,
        connected_account: &ConnectedAccountRecord,
    ) -> Result<Option<SavedPasswordList>, ServiceError> {
        saved_list(&self.database, &auth.caller, connected_account.id)
            .await?
            .map(|list| self.open_list(connected_account, &list))
            .transpose()
    }

    /// Which secret of which item this is, or `None` if the caller finds no such secret in the saved list.
    pub async fn listed_secret(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
        item_id: Uuid,
        key: &str,
    ) -> Result<Option<ListedSecret>, ServiceError> {
        let Some(connected_account) =
            get_user_connected_account(&self.connections, &auth.caller, connected_account_id)
                .await?
        else {
            return Ok(None);
        };
        let saved = self.saved_list(auth, &connected_account).await?;
        let mut items = saved.into_iter().flat_map(|saved| saved.list.items);
        Ok(items.find(|item| item.id == item_id).and_then(|item| {
            let secret = item.secrets.iter().find(|secret| secret.key == key)?;
            Some(ListedSecret {
                connected_account_name: connected_account.name,
                label: secret.label.clone(),
                item,
            })
        }))
    }

    /// The secret of a request, if the saved list still has this revision of the item and an assistant may get it.
    pub async fn asked_secret(
        &self,
        auth: &AuthUser,
        asked: &AskedSecret,
    ) -> Result<Option<ListedSecret>, ServiceError> {
        let listed = self
            .listed_secret(auth, asked.connected_account_id, asked.item_id, &asked.key)
            .await?;
        Ok(listed.filter(|found| !found.item.reprompt && found.item.revision == asked.revision))
    }

    fn open_list(
        &self,
        connected_account: &ConnectedAccountRecord,
        saved: &SealedList,
    ) -> Result<SavedPasswordList, ServiceError> {
        let list = saved.open(&self.keys, &connected_account.login_binding())?;
        Ok(SavedPasswordList {
            list: PasswordList::from_bytes(&list).map_err(service_error)?,
            read_at: saved.read_at,
        })
    }

    /// Look for words in all password managers that are not paused. PostgreSQL cannot search, because it knows no name.
    /// Nothing logs the words, because a name can say as much as the list.
    pub async fn search_passwords(
        &self,
        auth: &AuthUser,
        query: &str,
    ) -> Result<FoundPasswords, ServiceError> {
        let accounts = accounts_with_lists(&self.database, &auth.caller).await?;
        let words: Vec<String> = query.split_whitespace().map(fold).collect();
        let (mut lists, mut found) = (Vec::new(), Vec::new());
        accounts.into_iter().try_for_each(|(account, list)| {
            let connected_account = self.connections.systems.read_account(account)?;
            if self.system(connected_account.kind)?.passwords().is_none() {
                return Ok(());
            }
            let saved = list
                .map(|list| self.open_list(&connected_account, &list))
                .transpose()?;
            lists.push(SearchedList {
                connected_account_id: connected_account.id,
                connected_account_name: connected_account.name,
                read_at: saved.as_ref().map(|saved| saved.read_at),
            });
            // Only what fits stays in memory.
            let items = saved.into_iter().flat_map(|saved| saved.list.items);
            found.extend(
                items.filter_map(|item| Some((rank(&item, &words)?, connected_account.id, item))),
            );
            Ok::<_, ServiceError>(())
        })?;
        found.sort_by(|(one, ..), (other, ..)| one.cmp(other));
        Ok(FoundPasswords {
            lists,
            items: found.into_iter().map(|(_, id, item)| (id, item)).collect(),
        })
    }

    /// Ask the phone of the person for the list. A new request takes the place of an older one.
    pub async fn request_password_list(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<PasswordRequest, ServiceError> {
        self.ask_phone(auth, connected_account_id, None, None).await
    }

    /// Ask the phone for the secret of a request that the person allowed.
    pub async fn request_password(
        &self,
        auth: &AuthUser,
        request: QuestionUuid,
        asked: AskedSecret,
    ) -> Result<PasswordRequest, ServiceError> {
        if self.asked_secret(auth, &asked).await?.is_none() {
            return Err(ServiceError::Conflict(ITEM_CHANGED.into()));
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
    ) -> Result<PasswordRequest, ServiceError> {
        let (connected_account, passwords, login) = self
            .open_password_manager(auth, connected_account_id)
            .await?;
        let started = passwords
            .start(&self.connection(&connected_account, &login), wanted)
            .await
            .map_err(service_error)?;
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
    ) -> Result<PasswordAnswer, ServiceError> {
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
        let approval = match passwords
            .poll(&connection, &sign_in)
            .await
            .map_err(service_error)?
        {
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
        let list = passwords
            .list(&connection, sign_in, approval)
            .await
            .map_err(service_error)?;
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
    ) -> Result<PasswordForAssistant, ServiceError> {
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
        let answer = passwords
            .poll(&connection, &sign_in)
            .await
            .map_err(service_error)?;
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
        let revealed = passwords
            .reveal(&connection, sign_in, approval)
            .await
            .map_err(service_error)?;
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
    ) -> Result<bool, ServiceError> {
        // Not the names: the log is not encrypted.
        let details = json!({ "items": list.items.len(), "unreadable": list.unreadable });
        let list = SealedList::seal(
            &self.keys,
            &connected_account.login_binding(),
            &list.to_bytes().map_err(service_error)?,
            read_at,
        )?;
        let account = connected_account.revision();
        save_list(&self.pools, auth, account, &list, details, audit).await
    }
}

#[cfg(test)]
mod tests {
    use myctx_connector_api::PasswordItemKind;
    use rstest::rstest;
    use uuid::Uuid;

    use super::*;

    fn item(name: &str, username: &str, website: &str, folder: &str) -> PasswordItem {
        PasswordItem {
            id: Uuid::nil(),
            kind: PasswordItemKind::Login,
            name: name.into(),
            username: Some(username.into()),
            websites: vec![website.into()],
            folder: Some(folder.into()),
            collections: vec!["Shared by Mom".into()],
            reprompt: false,
            revision: String::new(),
            secrets: Vec::new(),
        }
    }

    #[rstest]
    #[case::name_first("BANK", &["Bank", "Savings"])]
    #[case::words_of_several_fields("savings alice", &["Savings"])]
    #[case::website("example.org", &["Water"])]
    #[case::folder("money", &["Bank", "Savings"])]
    #[case::collection("mom water", &["Water"])]
    #[case::the_start_of_a_word("ΟΣ", &["ΟΣΑ"])]
    #[case::the_last_letter_of_a_word("ος", &["ΟΣΑ"])]
    #[case::one_word_is_missing("bank harvey", &[])]
    #[case::not_across_two_fields("wateralice", &[])]
    fn finds_all_words(#[case] query: &str, #[case] expected: &[&str]) {
        let words: Vec<String> = query.split_whitespace().map(fold).collect();
        let mut found: Vec<_> = [
            item(
                "Water",
                "alice@example.com",
                "https://water.example.org",
                "Home",
            ),
            item(
                "Savings",
                "alice@example.com",
                "https://bank.example.com",
                "Money",
            ),
            item(
                "Bank",
                "bob@example.com",
                "https://bank.example.com",
                "Money",
            ),
            item(
                "ΟΣΑ",
                "lee@example.com",
                "https://shop.example.com",
                "Shops",
            ),
        ]
        .into_iter()
        .filter_map(|item| Some((rank(&item, &words)?, item.name)))
        .collect();
        found.sort();
        let names: Vec<_> = found.iter().map(|(_, name)| name.as_str()).collect();
        assert_eq!(names, expected);
    }
}
