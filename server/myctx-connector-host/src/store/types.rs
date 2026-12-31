use jiff::Timestamp;
use myctx_caller::{AuthUser, ServiceError};
use myctx_db::Keys;
use myctx_plugin_api::{Login, Settings};
use myctx_sealing::SealedValue;
use myctx_types::{PluginKind, PluginName, PluginUuid, UserId, Username};

use crate::crypto::LoginBinding;

/// A plugin belongs to an immutable user ID. Audit records also carry the current username.
#[derive(Clone, Copy)]
pub struct PluginOwner<'a> {
    pub id: UserId,
    pub username: &'a Username,
}

impl<'a> From<&'a AuthUser> for PluginOwner<'a> {
    fn from(auth: &'a AuthUser) -> Self {
        Self {
            id: auth.caller.user_id(),
            username: &auth.db_role,
        }
    }
}

/// A new plugin, or a change of one. A new plugin needs a new login.
pub struct PluginChange {
    pub name: PluginName,
    pub kind: PluginKind,
    /// Checked by [`Connections::check_settings`](crate::Connections::check_settings).
    pub settings: Settings,
    pub login: LoginChange,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub enum LoginChange {
    /// Its plugin checks it before it is saved.
    New(Login),
    /// Refused if the settings name another server. `account` is the name in the login, if it has one, and can be new.
    Keep { account: Option<String> },
}

/// Full row from `ingest.plugins` (includes encrypted credential bytes for internal sync/edit use).
#[derive(Debug, Clone)]
pub struct PluginRecord {
    pub id: PluginUuid,
    /// Immutable owner user UUID (`ingest.plugins.owner_user_id -> context.users(id)`).
    pub owner_user_id: UserId,
    pub name: PluginName,
    pub kind: PluginKind,
    pub settings: Settings,
    pub login: SealedValue,
    pub enabled: bool,
    pub last_sync_at: Option<Timestamp>,
    pub last_success_at: Option<Timestamp>,
    pub next_sync_at: Option<Timestamp>,
    pub last_sync_count: i32,
    pub consecutive_errors: i16,
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl PluginRecord {
    pub fn login_binding(&self) -> LoginBinding {
        LoginBinding::new(self.id, self.owner_user_id, &self.settings.endpoint)
    }

    pub fn open_login(&self, keys: &Keys) -> Result<Login, ServiceError> {
        self.login_binding().open(keys, &self.login)
    }
}
