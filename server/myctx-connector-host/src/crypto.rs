//! The logins of connected services, encrypted with the data key.

use myctx_caller::ServiceError;
use myctx_connector_api::Login;
use myctx_database::records::texts::key_error;
use myctx_sealing::Keys;
use myctx_sealing::{LoginPlace, SealedValue};
use myctx_secret::SecretBytes;
use myctx_types::{ConnectedAccountEndpoint, ConnectedAccountUuid, UserId};

/// Whose login it is and where it is sent. A login opens only for the same connected account, owner and server, so a changed row
/// cannot send a password elsewhere.
#[derive(Debug, Clone)]
pub struct LoginBinding {
    connected_account: ConnectedAccountUuid,
    owner: UserId,
    endpoint: ConnectedAccountEndpoint,
}

impl LoginBinding {
    pub fn new(
        connected_account: ConnectedAccountUuid,
        owner: UserId,
        endpoint: &ConnectedAccountEndpoint,
    ) -> Self {
        Self {
            connected_account,
            owner,
            endpoint: endpoint.clone(),
        }
    }

    pub fn place(&self) -> LoginPlace<'_> {
        LoginPlace {
            connected_account: self.connected_account,
            owner: self.owner,
            endpoint: &self.endpoint,
            part: None,
        }
    }

    pub fn seal(&self, keys: &Keys, login: &Login) -> Result<SealedValue, ServiceError> {
        keys.seal_login(&self.place(), login.as_ref())
            .map_err(key_error)
    }

    pub fn open(&self, keys: &Keys, sealed: &SealedValue) -> Result<Login, ServiceError> {
        keys.open_login(&self.place(), sealed)
            .map(Login::from_json)
            .map_err(key_error)
    }

    /// Something else that belongs to the connected account. It never opens as the login or as a part with another name.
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
        keys.seal_login(&self.part(name), data).map_err(key_error)
    }

    pub(crate) fn open_part(
        &self,
        keys: &Keys,
        name: &str,
        sealed: &SealedValue,
    ) -> Result<SecretBytes, ServiceError> {
        keys.open_login(&self.part(name), sealed).map_err(key_error)
    }
}
