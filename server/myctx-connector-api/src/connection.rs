use anyhow::Context as _;
use myctx_net_guard::Host;
use myctx_types::{ConnectedAccountName, ConnectedAccountUuid};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::ConnectorError;
use crate::login::Login;

/// One connection of a person, for one call.
#[derive(Debug, Clone, Copy)]
pub struct Connection<'a> {
    pub id: ConnectedAccountUuid,
    pub name: &'a ConnectedAccountName,
    /// [`Settings::saved`](crate::Settings::saved).
    pub settings: &'a Value,
    pub login: &'a Login,
    pub limits: &'a Limits,
}

impl Connection<'_> {
    pub fn settings<T: DeserializeOwned>(&self) -> Result<T, ConnectorError> {
        Ok(T::deserialize(self.settings).context("the settings are damaged")?)
    }
}

#[derive(Debug, Clone)]
pub struct Limits {
    /// Hosts that may have a private address.
    pub allowed_private_hosts: Vec<Host>,
    pub max_item_bytes: usize,
    pub max_file_bytes: u64,
}
