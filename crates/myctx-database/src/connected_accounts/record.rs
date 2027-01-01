use jiff::Timestamp;
use myctx_caller::ServiceError;
use myctx_sealing::{Keys, SealedValue};
use myctx_secret::SecretBytes;
use myctx_types::{
    AccountAccess, ConnectedAccountEndpoint, ConnectedAccountName, ConnectedAccountUuid,
    ConnectorKind, SyncMode, UserId,
};
use serde_json::{Map, Value};

use crate::connected_accounts::logins::LoginBinding;
use crate::connected_accounts::syncs::AccountRevision;

/// The login of a connected account. Only [`ConnectedAccountRecord::open_login`] opens it, and only for the server in
/// the settings.
#[derive(Debug, Clone)]
pub struct SealedLogin(SealedValue);

impl From<SealedValue> for SealedLogin {
    fn from(sealed: SealedValue) -> Self {
        Self(sealed)
    }
}

/// A connected account as it is saved. `S` is its settings: plain JSON here, and what its connector reads in them
/// elsewhere.
#[derive(Debug, Clone)]
pub struct ConnectedAccountRecord<S> {
    pub id: ConnectedAccountUuid,
    /// Immutable owner user UUID (`ingest.connected_accounts.owner_user_id -> context.users(id)`).
    pub owner_user_id: UserId,
    pub name: ConnectedAccountName,
    pub kind: ConnectorKind,
    pub settings: S,
    pub login: SealedLogin,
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

impl<S> ConnectedAccountRecord<S> {
    pub fn with_settings<T>(
        self,
        read: impl FnOnce(ConnectorKind, S) -> Result<T, ServiceError>,
    ) -> Result<ConnectedAccountRecord<T>, ServiceError> {
        Ok(ConnectedAccountRecord {
            settings: read(self.kind, self.settings)?,
            id: self.id,
            owner_user_id: self.owner_user_id,
            name: self.name,
            kind: self.kind,
            login: self.login,
            enabled: self.enabled,
            assistant_access: self.assistant_access,
            changes_explained: self.changes_explained,
            last_sync_at: self.last_sync_at,
            last_success_at: self.last_success_at,
            next_sync_at: self.next_sync_at,
            last_sync_count: self.last_sync_count,
            consecutive_errors: self.consecutive_errors,
            last_error: self.last_error,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }

    pub fn revision(&self) -> AccountRevision {
        AccountRevision {
            id: self.id,
            updated_at: self.updated_at,
        }
    }

    /// `endpoint` is the server in the settings.
    pub fn login_binding(&self, endpoint: &ConnectedAccountEndpoint) -> LoginBinding {
        LoginBinding::new(self.id, self.owner_user_id, endpoint)
    }

    /// See [`Self::login_binding`].
    pub fn open_login(
        &self,
        keys: &Keys,
        endpoint: &ConnectedAccountEndpoint,
    ) -> Result<SecretBytes, ServiceError> {
        self.login_binding(endpoint).open(keys, &self.login.0)
    }

    /// The login, encrypted for another data key. `None` if it stays the same.
    pub fn seal_login_again(
        &self,
        from: &Keys,
        to: &Keys,
        endpoint: &ConnectedAccountEndpoint,
    ) -> Result<Option<SealedValue>, ServiceError> {
        let login = self.open_login(from, endpoint)?;
        let sealed = self.login_binding(endpoint).seal(to, &login)?;
        Ok((sealed != self.login.0).then_some(sealed))
    }
}

/// What the queries need of settings that a connector has checked.
#[derive(Clone, Copy)]
pub struct CheckedSettings<'a> {
    pub saved: &'a Value,
    /// The server that gets the login.
    pub endpoint: &'a ConnectedAccountEndpoint,
    pub sync_mode: SyncMode,
    /// What the log of a change shows besides the name.
    pub noted: &'a Map<String, Value>,
}

/// What the person can change of a connected account, besides its login.
pub struct AccountFields<'a> {
    pub name: ConnectedAccountName,
    pub kind: ConnectorKind,
    pub settings: CheckedSettings<'a>,
    pub enabled: bool,
}

pub struct NewConnectedAccount<'a> {
    pub fields: AccountFields<'a>,
    /// Checked by its connector.
    pub login: &'a SecretBytes,
    /// Without a value it gets the default of its kind.
    pub assistant_access: Option<AccountAccess>,
}

pub struct ChangedConnectedAccount<'a> {
    pub id: ConnectedAccountUuid,
    pub fields: AccountFields<'a>,
}

/// A connected account that nobody else can change until the decision about its login is saved.
pub struct LockedAccount<'a> {
    pub settings: Value,
    pub(super) binding: &'a LoginBinding,
    pub(super) login: &'a SealedValue,
    pub(super) keys: &'a Keys,
}

impl LockedAccount<'_> {
    /// Opens only if the new settings name the same server.
    pub fn open_login(&self) -> Result<SecretBytes, ServiceError> {
        self.binding.open(self.keys, self.login)
    }
}

/// The login that a changed connected account gets.
pub struct DecidedLogin {
    pub login: SecretBytes,
    /// Whether the settings name another server, or the old ones cannot be read.
    pub endpoint_changed: bool,
    /// Whether a sync remembers how far it came. It starts again for another server or login.
    pub has_places: bool,
    pub login_changed: bool,
    /// What the log calls a new login.
    pub login_changed_field: &'static str,
}
