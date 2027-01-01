use std::sync::Arc;

use anyhow::Context as _;
use myctx_caller::ServiceError;
use myctx_connector_api::{Connector, Settings};
use myctx_database::connected_accounts::record;
use myctx_types::ConnectorKind;
use serde_json::Value;

use crate::accounts::ConnectedAccountRecord;
use crate::error::service_error;

/// The systems that this server can connect to. The program that starts the server makes the list, because nothing
/// here knows a single system.
#[derive(Clone)]
pub struct Connectors(Arc<[Arc<dyn Connector>]>);

impl Connectors {
    pub fn new(systems: impl IntoIterator<Item = Arc<dyn Connector>>) -> Self {
        Self(systems.into_iter().collect())
    }

    /// Read settings that are saved in the database.
    pub fn read_settings(
        &self,
        kind: ConnectorKind,
        saved: Value,
    ) -> Result<Settings, ServiceError> {
        self.get(kind)?.read_settings(saved).map_err(service_error)
    }

    /// A saved connected account with the settings that its connector reads.
    pub fn read_account(
        &self,
        saved: record::ConnectedAccountRecord<Value>,
    ) -> Result<ConnectedAccountRecord, ServiceError> {
        saved.with_settings(|kind, settings| self.read_settings(kind, settings))
    }

    pub(crate) fn get(&self, kind: ConnectorKind) -> Result<&dyn Connector, ServiceError> {
        self.0
            .iter()
            .map(AsRef::as_ref)
            .find(|system| system.kind() == kind)
            .with_context(|| format!("this server has no connector for {}", kind.as_str()))
            .map_err(ServiceError::Internal)
    }

    /// See [`Items::key_prefixes`](myctx_connector_api::Items::key_prefixes).
    pub(crate) fn key_prefixes(&self) -> impl Iterator<Item = &'static str> {
        self.0
            .iter()
            .filter_map(|system| system.items())
            .flat_map(|items| items.key_prefixes().iter().copied())
    }
}
