//! The logins of connected services, encrypted with the database key.

use anyhow::Context;
use myctx_caller::ServiceError;
use myctx_db::Keys;
use myctx_sealing::LoginPlace;
use myctx_types::{SealedValue, SourceUuid, UserId};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::store::SourceConfig;

/// Whose login it is and where it is sent. A login opens only for the same source, owner and server, so a changed row
/// cannot send a password elsewhere.
#[derive(Debug, Clone)]
pub struct LoginBinding {
    source: SourceUuid,
    owner: String,
    endpoint: String,
}

impl LoginBinding {
    pub fn new(source: SourceUuid, owner: UserId, config: &SourceConfig) -> Self {
        Self {
            source,
            owner: owner.to_string(),
            endpoint: config.login_endpoint(),
        }
    }

    pub fn place(&self) -> LoginPlace<'_> {
        LoginPlace {
            source: self.source,
            owner: &self.owner,
            endpoint: &self.endpoint,
        }
    }

    pub fn seal<T: Serialize>(&self, keys: &Keys, login: &T) -> Result<SealedValue, ServiceError> {
        let json = Zeroizing::new(
            serde_json::to_vec(login).map_err(|e| ServiceError::Internal(e.into()))?,
        );
        keys.seal_login(&self.place(), &json)
    }

    pub fn open<T: DeserializeOwned>(
        &self,
        keys: &Keys,
        sealed: &SealedValue,
    ) -> Result<T, ServiceError> {
        let json = keys.open_login(&self.place(), sealed)?;
        serde_json::from_slice(&json)
            .with_context(|| format!("the login of source {} is damaged", self.source))
            .map_err(ServiceError::Internal)
    }
}
