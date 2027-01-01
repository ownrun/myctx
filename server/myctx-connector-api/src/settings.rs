use std::time::Duration;

use anyhow::Context as _;
use myctx_types::{ConnectedAccountEndpoint, SyncMode, SyncPart};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::error::ConnectorError;

/// The most tags in one list of the settings.
pub const MAX_TAGS: usize = 20;

/// The checked settings of one connection. The connector reads `saved`, and the rest is what everybody else needs of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    /// The JSON in the database. It is an object with a field `sync_mode`.
    pub saved: Value,
    /// The server that gets the login.
    pub endpoint: ConnectedAccountEndpoint,
    pub sync_mode: SyncMode,
    pub sync_every: Duration,
    /// What syncs on its own, such as folders. Empty if there are no parts.
    pub parts: Vec<SyncPart>,
    /// Whether a sync also saves files. A connector can use it for an import too, if nobody says otherwise.
    pub saves_files: bool,
    /// What the log of a change shows besides the name.
    pub noted: Map<String, Value>,
}

impl AsRef<ConnectedAccountEndpoint> for Settings {
    fn as_ref(&self) -> &ConnectedAccountEndpoint {
        &self.endpoint
    }
}

impl Settings {
    /// The JSON of settings that the connector has checked.
    pub fn json(settings: &impl Serialize) -> Result<Value, ConnectorError> {
        Ok(serde_json::to_value(settings).context("the settings have no JSON")?)
    }

    pub fn set_sync_mode(&mut self, mode: SyncMode) {
        self.sync_mode = mode;
        if let Some(saved) = self.saved.as_object_mut() {
            saved.insert("sync_mode".to_owned(), mode.as_str().into());
        }
    }
}
