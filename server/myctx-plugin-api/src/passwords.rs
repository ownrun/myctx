use anyhow::Context as _;
use jiff::Timestamp;
use myctx_secret::SecretBytes;
use myctx_types::BoxFuture;
use nutype::nutype;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{Connection, PluginError};

/// A password manager. It opens nothing before the person approved it on their phone, and each approval works once.
pub trait Passwords: Send + Sync {
    /// Ask the phone of the person for one secret, or without it for the list of items.
    fn start<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        secret: Option<WantedSecret>,
    ) -> BoxFuture<'a, Result<Started, PluginError>>;

    /// Ask once if the person answered. The other server limits how often it can be asked.
    fn poll<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        sign_in: &'a SignIn,
    ) -> BoxFuture<'a, Result<Answer, PluginError>>;

    /// Read what the items are called. Delete the saved [`SignIn`] before, so that nobody uses it twice.
    fn list<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        sign_in: SignIn,
        approval: Approval,
    ) -> BoxFuture<'a, Result<PasswordList, PluginError>>;

    /// Read the secret that the [`SignIn`] was made for. Delete the saved one before, as for [`Self::list`].
    fn reveal<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        sign_in: SignIn,
        approval: Approval,
    ) -> BoxFuture<'a, Result<Revealed, PluginError>>;
}

/// Which secret the person is asked for.
pub struct WantedSecret {
    pub item: Uuid,
    /// The key of a [`SecretInfo`].
    pub key: String,
    /// Of the [`PasswordItem`] that the person saw. If the item changed since, nobody gets the secret.
    pub revision: String,
}

/// A secret that the person allowed. It has no `Debug` and is wiped, and nothing may save it.
pub struct Revealed {
    pub secret: Zeroizing<String>,
    /// Only of a one-time code.
    pub valid_until: Option<Timestamp>,
}

/// A request that waits for the person.
pub struct Started {
    pub sign_in: SignIn,
    /// The phone shows the same words. Only the person who is signed in may see them, and never an assistant: whoever
    /// asks for the approval must not be the one who says what is right.
    pub words: String,
    pub ends_at: Timestamp,
}

/// What a password manager keeps while the person is asked. It can hold a key, so save it only encrypted.
#[nutype(derive(Debug, AsRef))]
pub struct SignIn(SecretBytes);

impl SignIn {
    pub fn as_bytes(&self) -> &[u8] {
        self.as_ref().expose()
    }
}

/// What the person answered.
pub enum Answer {
    Waiting,
    Approved(Approval),
    /// The person said no.
    Denied,
    /// There will be no answer, and nobody can know why. The person has to be asked again.
    Gone,
}

/// Opens the vault together with its [`SignIn`]. It is wiped, and there is no reason to save it.
pub struct Approval(Zeroizing<String>);

impl Approval {
    pub fn new(key: Zeroizing<String>) -> Self {
        Self(key)
    }

    pub fn into_key(self) -> Zeroizing<String> {
        self.0
    }
}

/// The items that the person can read. They hold no secrets, but names and user names are private too. So it has no
/// `Debug`, and belongs encrypted into a database.
#[derive(Serialize, Deserialize)]
pub struct PasswordList {
    pub items: Vec<PasswordItem>,
    /// Items that are there but cannot be read, for example because they are of a new kind or encrypted in a new way.
    pub unreadable: usize,
}

#[derive(Serialize, Deserialize)]
pub struct PasswordItem {
    pub id: Uuid,
    pub kind: PasswordItemKind,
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
    /// What the password manager can show. Empty if it hides the passwords from this account.
    pub secrets: Vec<SecretInfo>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordItemKind {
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

impl PasswordList {
    pub fn to_bytes(&self) -> Result<SecretBytes, PluginError> {
        let json = serde_json::to_vec(self).context("the list has no JSON")?;
        Ok(json.into())
    }

    pub fn from_bytes(bytes: &SecretBytes) -> Result<Self, PluginError> {
        serde_json::from_slice(bytes.expose())
            .map_err(|_may_quote_names| anyhow::anyhow!("the saved list is damaged").into())
    }
}
