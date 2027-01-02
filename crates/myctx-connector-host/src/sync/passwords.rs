//! The saved list of a password manager, and what an assistant may find in it.

use jiff::Timestamp;
use myctx_connector_api::{PasswordItem, PasswordItemKind, PasswordList};
use myctx_database::access::assistant_action::AskedSecret;
use myctx_database::connected_accounts::passwords::{SealedList, accounts_with_lists, saved_list};
use myctx_database::{AuthUser, Caller};
use myctx_types::{ConnectedAccountName, ConnectedAccountUuid};
use uuid::Uuid;

use crate::accounts::{ConnectedAccountRecord, get_user_connected_account};
use crate::error::ConnectedAccountError;
use crate::sync::ConnectedAccountSyncEngine;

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

/// A secret that the saved list names.
pub struct ListedSecret {
    pub connected_account_name: ConnectedAccountName,
    pub item: PasswordItem,
    pub key: String,
    /// The name that the person gave a field of their own.
    pub label: Option<String>,
}

pub enum SecretToAsk {
    Ask(AskedSecret),
    /// The password manager asks for the master password again before it shows a secret of this item.
    NeverShown,
    NotListed,
}

/// Letter by letter, so that none depends on its place in a word, as the last letter of a Greek one does in lower case.
fn fold(text: &str) -> String {
    text.chars().flat_map(char::to_uppercase).collect()
}

/// Where an item belongs among those that have all words somewhere: first those with all of them in the name. `None` if
/// a word is missing.
fn rank(item: &PasswordItem, words: &[String]) -> Option<(bool, String)> {
    // "card" and "credit card" can stand for the kind. A search for "credit" alone still needs a text match.
    let by_kind = item.kind == PasswordItemKind::Card && words.iter().any(|word| word == "CARD");
    let texts: Vec<&str> = [&item.name]
        .into_iter()
        .chain(&item.username)
        .chain(&item.websites)
        .chain(&item.folder)
        .chain(&item.collections)
        .map(String::as_str)
        .collect();
    // No word has a line break in it, so none matches across two texts.
    let text = fold(&texts.join("\n"));
    let has_all = words
        .iter()
        .all(|word| text.contains(word) || (by_kind && matches!(word.as_str(), "CARD" | "CREDIT")));
    has_all.then(|| {
        let name = fold(&item.name);
        let name_first = words.iter().all(|word| name.contains(word));
        (!name_first, name)
    })
}

impl ConnectedAccountSyncEngine {
    /// The list as it was read the last time.
    pub async fn password_list(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
    ) -> Result<Option<SavedPasswordList>, ConnectedAccountError> {
        let connected_account = self
            .connected_account_of_item(auth, connected_account_id)
            .await?;
        self.saved_list(&auth.caller, &connected_account).await
    }

    async fn saved_list(
        &self,
        caller: &Caller,
        connected_account: &ConnectedAccountRecord,
    ) -> Result<Option<SavedPasswordList>, ConnectedAccountError> {
        saved_list(&self.database, caller, connected_account.id)
            .await?
            .map(|list| self.open_list(connected_account, &list))
            .transpose()
    }

    /// Which secret of which item this is, or `None` if the caller finds no such secret in the saved list.
    async fn listed_secret(
        &self,
        caller: &Caller,
        connected_account_id: ConnectedAccountUuid,
        item_id: Uuid,
        key: &str,
    ) -> Result<Option<ListedSecret>, ConnectedAccountError> {
        let Some(connected_account) =
            get_user_connected_account(&self.connections, caller, connected_account_id).await?
        else {
            return Ok(None);
        };
        let saved = self.saved_list(caller, &connected_account).await?;
        let mut items = saved.into_iter().flat_map(|saved| saved.list.items);
        Ok(items.find(|item| item.id == item_id).and_then(|item| {
            let secret = item.secrets.iter().find(|secret| secret.key == key)?;
            Some(ListedSecret {
                connected_account_name: connected_account.name,
                key: secret.key.clone(),
                label: secret.label.clone(),
                item,
            })
        }))
    }

    /// What an assistant can ask the person for.
    pub async fn secret_to_ask(
        &self,
        caller: &Caller,
        connected_account_id: ConnectedAccountUuid,
        item_id: Uuid,
        key: String,
    ) -> Result<SecretToAsk, ConnectedAccountError> {
        let listed = self
            .listed_secret(caller, connected_account_id, item_id, &key)
            .await?;
        Ok(match listed {
            None => SecretToAsk::NotListed,
            Some(found) if found.item.reprompt => SecretToAsk::NeverShown,
            Some(found) => SecretToAsk::Ask(AskedSecret {
                connected_account_id,
                item_id,
                key,
                revision: found.item.revision,
            }),
        })
    }

    /// The secret of a request, if the saved list still has this revision of the item and an assistant may get it.
    pub(super) async fn asked_secret(
        &self,
        caller: &Caller,
        asked: &AskedSecret,
    ) -> Result<Option<ListedSecret>, ConnectedAccountError> {
        let listed = self
            .listed_secret(
                caller,
                asked.connected_account_id,
                asked.item_id,
                &asked.key,
            )
            .await?;
        Ok(listed.filter(|found| !found.item.reprompt && found.item.revision == asked.revision))
    }

    fn open_list(
        &self,
        connected_account: &ConnectedAccountRecord,
        saved: &SealedList,
    ) -> Result<SavedPasswordList, ConnectedAccountError> {
        let list = saved.open(&self.keys, &connected_account.login_binding())?;
        Ok(SavedPasswordList {
            list: PasswordList::from_bytes(&list)?,
            read_at: saved.read_at,
        })
    }

    /// Look for words in all password managers that are not paused. PostgreSQL cannot search, because it knows no name.
    /// Nothing logs the words, because a name can say as much as the list.
    pub async fn search_passwords(
        &self,
        auth: &AuthUser,
        query: &str,
    ) -> Result<FoundPasswords, ConnectedAccountError> {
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
            Ok::<_, ConnectedAccountError>(())
        })?;
        found.sort_by(|(one, ..), (other, ..)| one.cmp(other));
        Ok(FoundPasswords {
            lists,
            items: found.into_iter().map(|(_, id, item)| (id, item)).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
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
    #[case::card_name_first("card", &["Work card", "Daily"])]
    #[case::card_kind("CrEdit CARD", &["Daily"])]
    #[case::kind_and_folder("travel card", &["Daily"])]
    #[case::missing_word("card bank", &[])]
    #[case::credit_alone("credit", &[])]
    #[case::part_of_a_word("car", &["Work card"])]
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
            PasswordItem {
                kind: PasswordItemKind::Card,
                username: None,
                websites: Vec::new(),
                ..item("Daily", "", "", "Travel")
            },
            item(
                "Work card",
                "bob@example.com",
                "https://shop.example.com",
                "Shops",
            ),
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
