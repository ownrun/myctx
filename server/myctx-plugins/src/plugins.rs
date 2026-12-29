use std::sync::Arc;

use anyhow::Context as _;
use myctx_caller::ServiceError;
use myctx_plugin_api::{Plugin, Settings};
use myctx_types::SourceKind;
use serde_json::Value;

use crate::error::service_error;

/// The systems that this server can connect to. The program that starts the server makes the list, because nothing
/// here knows a single system.
#[derive(Clone)]
pub struct Plugins(Arc<[Arc<dyn Plugin>]>);

impl Plugins {
    pub fn new(plugins: impl IntoIterator<Item = Arc<dyn Plugin>>) -> Self {
        Self(plugins.into_iter().collect())
    }

    /// Read settings that are saved in the database.
    pub fn read_settings(&self, kind: SourceKind, saved: Value) -> Result<Settings, ServiceError> {
        self.get(kind)?.read_settings(saved).map_err(service_error)
    }

    pub(crate) fn get(&self, kind: SourceKind) -> Result<&dyn Plugin, ServiceError> {
        self.0
            .iter()
            .map(AsRef::as_ref)
            .find(|plugin| plugin.kind() == kind)
            .with_context(|| format!("this server has no plugin for {}", kind.as_str()))
            .map_err(ServiceError::Internal)
    }

    /// See [`Plugin::key_prefixes`].
    pub(crate) fn key_prefixes(&self) -> impl Iterator<Item = &'static str> {
        self.0
            .iter()
            .flat_map(|plugin| plugin.key_prefixes().iter().copied())
    }
}
