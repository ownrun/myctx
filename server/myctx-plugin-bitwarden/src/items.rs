//! What the items of a vault are, without their secrets.

use std::collections::HashMap;

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::client::Login;
use crate::crypto::{CryptoError, SymmetricKey};
use crate::error::Error;
use crate::sign_in::{ApprovedKey, SignIn, run_blocking};
use crate::website::website;

const MAX_VAULT_BYTES: usize = 32 * 1024 * 1024;
const MAX_ITEMS: usize = 20_000;
/// Opening the key of an organization is slow, and a server could send any number of them. The items of further ones
/// count as unreadable.
const MAX_ORGANIZATIONS: usize = 200;
/// The number that Bitwarden gives an address that is a regular expression.
const REGULAR_EXPRESSION: u8 = 4;

/// The items that the account can read. They hold no secrets, but names and user names are private too. So it has no
/// `Debug`, and belongs encrypted into a database.
#[derive(Serialize, Deserialize)]
pub struct ItemList {
    pub items: Vec<Item>,
    /// Items that are there but cannot be read, for example because they are of a new kind or encrypted in a new way.
    pub unreadable: usize,
}

#[derive(Serialize, Deserialize)]
pub struct Item {
    pub id: Uuid,
    pub kind: ItemKind,
    pub name: String,
    /// Only of a login. The user name in the personal details of somebody is a secret.
    pub username: Option<String>,
    /// Only the scheme, host and port of each address, because the rest can hold secrets.
    pub websites: Vec<String>,
    pub folder: Option<String>,
    pub collections: Vec<String>,
    /// The person wants their password to be asked for again before anybody sees a secret of this item.
    pub reprompt: bool,
    /// Changes with every change of the item.
    pub revision: String,
    /// What [`crate::reveal`] can show. Empty if the organization hides the passwords from this account.
    pub secrets: Vec<SecretInfo>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    Login,
    Note,
    Card,
    Identity,
}

#[derive(Serialize, Deserialize)]
pub struct SecretInfo {
    /// Such as `password`, `totp`, `notes`, `card.number`, `identity.passportNumber` or `custom.1`.
    pub key: String,
    /// The name that the person gave a field of their own. Two fields can have the same one.
    pub label: Option<String>,
}

impl ItemList {
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(self).map_err(|_not_json| Error::InvalidSavedData)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        serde_json::from_slice(bytes).map_err(|_may_quote_names| Error::InvalidSavedData)
    }
}

/// Reads the list of items with an approval that was started without a target.
pub async fn list_items(
    login: &Login,
    sign_in: SignIn,
    key: ApprovedKey,
    allowed_private_hosts: &[String],
) -> Result<ItemList, Error> {
    if sign_in.target().is_some() {
        return Err(Error::OtherApproval);
    }
    let session = sign_in.open_session(login, allowed_private_hosts).await?;
    let vault: RawVault = session
        .get("/api/sync?excludeDomains=true", MAX_VAULT_BYTES)
        .await?;
    if vault.ciphers.len() > MAX_ITEMS {
        return Err(Error::TooManyItems(MAX_ITEMS));
    }
    run_blocking(move || {
        let organizations = vault.profile.organizations().take(MAX_ORGANIZATIONS);
        let keys = Keys::open(sign_in.open_key(&key)?, &vault.profile, organizations)?;
        Ok(vault.open(&keys))
    })
    .await
}

/// The keys of the account and its organizations.
pub(crate) struct Keys {
    account: SymmetricKey,
    organizations: HashMap<Uuid, SymmetricKey>,
}

impl Keys {
    /// Also makes sure that `account` is the key of this account: it has to open the private key.
    pub(crate) fn open<'a>(
        account: SymmetricKey,
        profile: &RawProfile,
        needed: impl IntoIterator<Item = &'a RawOrganization>,
    ) -> Result<Self, Error> {
        let private_key = profile.private_key.as_deref().ok_or(Error::NoKeyPair)?;
        let private_key = account.open_private_key(private_key)?;
        let organizations = needed
            .into_iter()
            .filter_map(|organization| {
                SymmetricKey::from_shared(organization.key.as_deref()?, &private_key)
                    .inspect_err(|error| {
                        tracing::warn!(organization = %organization.id, %error, "cannot open the key of an organization");
                    })
                    .ok()
                    .map(|key| (organization.id, key))
            })
            .collect();
        Ok(Self {
            account,
            organizations,
        })
    }

    fn of_owner(&self, organization: Option<Uuid>) -> Result<&SymmetricKey, CryptoError> {
        match organization {
            Some(id) => self.organizations.get(&id).ok_or(CryptoError::WrongKey),
            None => Ok(&self.account),
        }
    }

    /// Newer items have a key of their own.
    pub(crate) fn of_item(&self, item: &RawItem) -> Result<SymmetricKey, CryptoError> {
        let owner = self.of_owner(item.organization_id)?;
        item.key
            .as_deref()
            .map_or_else(|| Ok(owner.clone()), |key| owner.open_key(key))
    }
}

#[derive(Deserialize)]
struct RawVault {
    profile: RawProfile,
    folders: Option<Vec<RawGroup>>,
    collections: Option<Vec<RawGroup>>,
    ciphers: Vec<RawItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawProfile {
    private_key: Option<String>,
    organizations: Option<Vec<RawOrganization>>,
}

impl RawProfile {
    pub(crate) fn organizations(&self) -> impl Iterator<Item = &RawOrganization> {
        self.organizations.iter().flatten()
    }
}

#[derive(Deserialize)]
pub(crate) struct RawOrganization {
    pub(crate) id: Uuid,
    key: Option<String>,
}

/// A folder of the person or a collection of an organization.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawGroup {
    id: Uuid,
    organization_id: Option<Uuid>,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawItem {
    pub(crate) id: Uuid,
    #[serde(rename = "type")]
    kind: u8,
    folder_id: Option<Uuid>,
    pub(crate) organization_id: Option<Uuid>,
    collection_ids: Option<Vec<Uuid>>,
    key: Option<String>,
    name: Option<String>,
    notes: Option<String>,
    login: Option<RawLogin>,
    card: Option<Details>,
    identity: Option<Details>,
    fields: Option<Vec<RawField>>,
    reprompt: Option<u8>,
    view_password: Option<bool>,
    pub(crate) revision_date: String,
    pub(crate) deleted_date: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct RawLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    uris: Option<Vec<RawUri>>,
}

#[derive(Deserialize)]
struct RawUri {
    uri: Option<String>,
    #[serde(rename = "match")]
    rule: Option<u8>,
}

#[derive(Deserialize)]
struct RawField {
    name: Option<String>,
    value: Option<String>,
}

/// The fields of a card or of personal details by the name that the server gives them.
type Details = HashMap<String, Value>;

const CARD_SECRETS: [&str; 5] = ["cardholderName", "number", "expMonth", "expYear", "code"];
const IDENTITY_SECRETS: [&str; 18] = [
    "title",
    "firstName",
    "middleName",
    "lastName",
    "company",
    "username",
    "email",
    "phone",
    "address1",
    "address2",
    "address3",
    "city",
    "state",
    "postalCode",
    "country",
    "ssn",
    "passportNumber",
    "licenseNumber",
];

/// A secret of an item, still encrypted.
pub(crate) struct RawSecret<'a> {
    pub(crate) key: String,
    pub(crate) value: &'a str,
    label: Option<&'a str>,
}

impl RawItem {
    /// The list and [`crate::reveal`] both use this, so a key always means the same secret of one revision.
    ///
    /// The server also sends what it wants to be hidden and leaves it to us to respect that. If it does not say, we
    /// hide it.
    pub(crate) fn secrets(&self) -> Vec<RawSecret<'_>> {
        if self.view_password != Some(true) {
            return Vec::new();
        }
        let login = self.login.as_ref();
        let own = [
            (
                "password",
                login.and_then(|login| login.password.as_deref()),
            ),
            ("totp", login.and_then(|login| login.totp.as_deref())),
            ("notes", self.notes.as_deref()),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value, None));
        let card = details("card", self.card.as_ref(), &CARD_SECRETS);
        let identity = details("identity", self.identity.as_ref(), &IDENTITY_SECRETS);
        // By their position, because two fields can have the same name.
        let custom = self
            .fields
            .iter()
            .flatten()
            .zip(1..)
            .map(|(field, number)| {
                let key = format!("custom.{number}");
                (key, field.value.as_deref(), field.name.as_deref())
            });
        own.chain(card)
            .chain(identity)
            .chain(custom)
            .filter_map(|(key, value, label)| {
                let value = value.filter(|value| !value.is_empty())?;
                Some(RawSecret { key, value, label })
            })
            .collect()
    }

    fn open(&self, keys: &Keys, groups: &Groups) -> Result<Item, CryptoError> {
        let kind = match self.kind {
            1 => ItemKind::Login,
            2 => ItemKind::Note,
            3 => ItemKind::Card,
            4 => ItemKind::Identity,
            _ => return Err(CryptoError::UnsupportedType),
        };
        let key = keys.of_item(self)?;
        let open = |sealed: &str| key.open_text(sealed).map(|text| text.to_string());
        let optional = |sealed: Option<&str>| {
            sealed
                .filter(|sealed| !sealed.is_empty())
                .map(open)
                .transpose()
        };
        let login = self.login.as_ref();
        let websites = login
            .and_then(|login| login.uris.as_ref())
            .into_iter()
            .flatten()
            .filter(|uri| uri.rule != Some(REGULAR_EXPRESSION))
            .filter_map(|uri| uri.uri.as_deref())
            .filter(|uri| !uri.is_empty())
            .map(|uri| Ok(website(&key.open_text(uri)?)))
            .collect::<Result<Vec<_>, CryptoError>>()?;
        Ok(Item {
            id: self.id,
            kind,
            // Items in the new format have no name here.
            name: optional(self.name.as_deref())?.ok_or(CryptoError::UnsupportedType)?,
            username: optional(login.and_then(|login| login.username.as_deref()))?,
            websites: websites.into_iter().flatten().collect(),
            folder: self.folder_id.and_then(|id| groups.get(&id).cloned()),
            collections: self
                .collection_ids
                .iter()
                .flatten()
                .filter_map(|id| groups.get(id).cloned())
                .collect(),
            reprompt: self.reprompt.is_some_and(|reprompt| reprompt != 0),
            revision: self.revision_date.clone(),
            secrets: self
                .secrets()
                .into_iter()
                .map(|secret| {
                    Ok(SecretInfo {
                        key: secret.key,
                        label: optional(secret.label)?,
                    })
                })
                .collect::<Result<_, CryptoError>>()?,
        })
    }
}

fn details<'a>(
    prefix: &'static str,
    details: Option<&'a Details>,
    names: &'static [&'static str],
) -> impl Iterator<Item = (String, Option<&'a str>, Option<&'a str>)> {
    details.into_iter().flat_map(move |details| {
        names.iter().map(move |&name| {
            let value = details.get(name).and_then(Value::as_str);
            (format!("{prefix}.{name}"), value, None)
        })
    })
}

/// The names of folders and collections.
type Groups = HashMap<Uuid, String>;

impl RawVault {
    fn open(&self, keys: &Keys) -> ItemList {
        let groups = [&self.folders, &self.collections]
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|group| {
                keys.of_owner(group.organization_id)
                    .and_then(|key| key.open_text(&group.name))
                    .inspect_err(|error| {
                        tracing::warn!(group = %group.id, %error, "cannot read the name of a folder or collection");
                    })
                    .ok()
                    .map(|name| (group.id, name.to_string()))
            })
            .collect();
        let present: Vec<_> = self
            .ciphers
            .iter()
            .filter(|item| item.deleted_date.is_none())
            .collect();
        let items: Vec<_> = present
            .iter()
            .filter_map(|item| {
                item.open(keys, &groups)
                    .inspect_err(|error| {
                        tracing::debug!(item = %item.id, %error, "cannot read an item of the vault");
                    })
                    .ok()
            })
            .collect();
        ItemList {
            unreadable: present.len() - items.len(),
            items,
        }
    }
}
