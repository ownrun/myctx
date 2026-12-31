use jiff::Timestamp;
use myctx_caller::{AuthUser, ServiceError};
use myctx_connector_api::{Login, Settings};
use myctx_sealing::Keys;
use myctx_sealing::SealedValue;
use myctx_types::{
    AccountAccess, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind, UserId, Username,
};

use crate::crypto::LoginBinding;

/// A connected account belongs to an immutable user ID. Audit records also carry the current username.
#[derive(Clone, Copy)]
pub struct ConnectedAccountOwner<'a> {
    pub id: UserId,
    pub username: &'a Username,
}

impl<'a> From<&'a AuthUser> for ConnectedAccountOwner<'a> {
    fn from(auth: &'a AuthUser) -> Self {
        Self {
            id: auth.caller.user_id(),
            username: &auth.db_role,
        }
    }
}

/// A new connected account, or a change of one. A new connected account needs a new login.
pub struct ConnectedAccountChange {
    pub name: ConnectedAccountName,
    pub kind: ConnectorKind,
    /// Checked by [`Connections::check_settings`](crate::Connections::check_settings).
    pub settings: Settings,
    pub login: LoginChange,
    pub enabled: bool,
    /// Only for a new connected account. Without a value it gets the default of its kind. `myctx-database` changes it.
    pub assistant_access: Option<AccountAccess>,
}

#[derive(Debug, Clone)]
pub enum LoginChange {
    /// Its connector checks it before it is saved.
    New(Login),
    /// Refused if the settings name another server. `username` is the name in the login, if it has one, and can be new.
    Keep { username: Option<String> },
}

/// Full row from `ingest.connected_accounts` (includes encrypted credential bytes for internal sync/edit use).
#[derive(Debug, Clone)]
pub struct ConnectedAccountRecord {
    pub id: ConnectedAccountUuid,
    /// Immutable owner user UUID (`ingest.connected_accounts.owner_user_id -> context.users(id)`).
    pub owner_user_id: UserId,
    pub name: ConnectedAccountName,
    pub kind: ConnectorKind,
    pub settings: Settings,
    pub login: SealedValue,
    pub enabled: bool,
    pub assistant_access: AccountAccess,
    /// Whether the person has seen that assistants can also change mails in it.
    pub changes_explained: bool,
    pub last_sync_at: Option<Timestamp>,
    pub last_success_at: Option<Timestamp>,
    pub next_sync_at: Option<Timestamp>,
    pub last_sync_count: i32,
    pub consecutive_errors: i16,
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl ConnectedAccountRecord {
    pub fn login_binding(&self) -> LoginBinding {
        LoginBinding::new(self.id, self.owner_user_id, &self.settings.endpoint)
    }

    pub fn open_login(&self, keys: &Keys) -> Result<Login, ServiceError> {
        self.login_binding().open(keys, &self.login)
    }
}
