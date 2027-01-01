//! What the items of a vault are, without their secrets.

use std::collections::HashMap;
use std::sync::Arc;

use myctx_connector_api::{Approval, PasswordItem, PasswordItemKind, PasswordList, SecretInfo};
use myctx_net_guard::Host;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use uuid::Uuid;

use crate::client::Login;
use crate::crypto::{CryptoError, SymmetricKey};
use crate::error::Error;
use crate::sign_in::{SignIn, run_blocking};
use crate::website::website;

const MAX_VAULT_BYTES: usize = 32 * 1024 * 1024;
const MAX_ITEMS: usize = 20_000;
/// Opening the key of an organization is slow, and a server could send any number of them. The items of further ones
/// count as unreadable.
const MAX_ORGANIZATIONS: usize = 200;
/// The number that Bitwarden gives an address that is a regular expression.
const REGULAR_EXPRESSION: u8 = 4;

/// Reads the list of items with an approval that was started without a target.
pub(crate) async fn list_items(
    login: &Login,
    sign_in: SignIn,
    approval: Approval,
    allowed_private_hosts: &[Host],
) -> Result<PasswordList, Error> {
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
        let keys = Keys::open(sign_in.open_key(&approval)?, &vault.profile, organizations)?;
        Ok(vault.open(&keys))
    })
    .await
}

/// The keys of the account and its organizations.
pub(crate) struct Keys {
    account: Arc<SymmetricKey>,
    organizations: HashMap<Uuid, Arc<SymmetricKey>>,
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
                    .map(|key| (organization.id, key.into()))
            })
            .collect();
        Ok(Self {
            account: account.into(),
            organizations,
        })
    }

    fn of_owner(&self, organization: Option<Uuid>) -> Result<&Arc<SymmetricKey>, CryptoError> {
        match organization {
            Some(id) => self.organizations.get(&id).ok_or(CryptoError::WrongKey),
            None => Ok(&self.account),
        }
    }

    /// Newer items have a key of their own.
    pub(crate) fn of_item(&self, item: &RawItem) -> Result<Arc<SymmetricKey>, CryptoError> {
        let owner = self.of_owner(item.organization_id)?;
        item.key.as_deref().map_or_else(
            || Ok(owner.clone()),
            |key| owner.open_key(key).map(Arc::new),
        )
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

    /// The person wants to enter the master password again before anybody sees a secret of it.
    pub(crate) fn asks_again(&self) -> bool {
        self.reprompt.is_some_and(|reprompt| reprompt != 0)
    }

    fn open(&self, keys: &Keys, groups: &Groups) -> Result<PasswordItem, CryptoError> {
        let kind = match self.kind {
            1 => PasswordItemKind::Login,
            2 => PasswordItemKind::Note,
            3 => PasswordItemKind::Card,
            4 => PasswordItemKind::Identity,
            _ => return Err(CryptoError::UnsupportedType),
        };
        let key = keys.of_item(self)?;
        let open = |sealed: &str| key.open_text(sealed).map(|text| text.expose().to_owned());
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
            .map(|uri| Ok(website(key.open_text(uri)?.expose())))
            .collect::<Result<Vec<_>, CryptoError>>()?;
        Ok(PasswordItem {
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
            reprompt: self.asks_again(),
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
    fn open(&self, keys: &Keys) -> PasswordList {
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
                    .map(|name| (group.id, name.expose().to_owned()))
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
        PasswordList {
            unreadable: present.len() - items.len(),
            items,
        }
    }
}

#[cfg(test)]
mod tests;
