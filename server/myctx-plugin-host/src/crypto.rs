//! The logins of connected services, encrypted with the database key.

use myctx_caller::ServiceError;
use myctx_db::Keys;
use myctx_plugin_api::Login;
use myctx_sealing::{LoginPlace, SealedValue};
use myctx_secret::SecretBytes;
use myctx_types::{PluginUuid, UserId};

/// Whose login it is and where it is sent. A login opens only for the same plugin, owner and server, so a changed row
/// cannot send a password elsewhere.
#[derive(Debug, Clone)]
pub struct LoginBinding {
    plugin: PluginUuid,
    owner: UserId,
    endpoint: String,
}

impl LoginBinding {
    /// `endpoint` is the one of the [`Settings`](myctx_plugin_api::Settings).
    pub fn new(plugin: PluginUuid, owner: UserId, endpoint: &str) -> Self {
        Self {
            plugin,
            owner,
            endpoint: endpoint.to_owned(),
        }
    }

    pub fn place(&self) -> LoginPlace<'_> {
        LoginPlace {
            plugin: self.plugin,
            owner: self.owner,
            endpoint: &self.endpoint,
            part: None,
        }
    }

    pub fn seal(&self, keys: &Keys, login: &Login) -> Result<SealedValue, ServiceError> {
        keys.seal_login(&self.place(), login.as_ref())
    }

    pub fn open(&self, keys: &Keys, sealed: &SealedValue) -> Result<Login, ServiceError> {
        keys.open_login(&self.place(), sealed).map(Login::from_json)
    }

    /// Something else that belongs to the plugin. It never opens as the login or as a part with another name.
    fn part<'a>(&'a self, name: &'a str) -> LoginPlace<'a> {
        LoginPlace {
            part: Some(name),
            ..self.place()
        }
    }

    pub(crate) fn seal_part(
        &self,
        keys: &Keys,
        name: &str,
        data: &SecretBytes,
    ) -> Result<SealedValue, ServiceError> {
        keys.seal_login(&self.part(name), data)
    }

    pub(crate) fn open_part(
        &self,
        keys: &Keys,
        name: &str,
        sealed: &SealedValue,
    ) -> Result<SecretBytes, ServiceError> {
        keys.open_login(&self.part(name), sealed)
    }
}
