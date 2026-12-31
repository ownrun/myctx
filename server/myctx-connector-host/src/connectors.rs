use std::sync::Arc;

use anyhow::Context as _;
use myctx_caller::ServiceError;
use myctx_plugin_api::{Plugin, Settings};
use myctx_types::PluginKind;
use serde_json::Value;

use crate::error::service_error;

/// The systems that this server can connect to. The program that starts the server makes the list, because nothing
/// here knows a single system.
#[derive(Clone)]
pub struct Plugins(Arc<[Arc<dyn Plugin>]>);

impl Plugins {
    pub fn new(systems: impl IntoIterator<Item = Arc<dyn Plugin>>) -> Self {
        Self(systems.into_iter().collect())
    }

    /// Read settings that are saved in the database.
    pub fn read_settings(&self, kind: PluginKind, saved: Value) -> Result<Settings, ServiceError> {
        self.get(kind)?.read_settings(saved).map_err(service_error)
    }

    pub(crate) fn get(&self, kind: PluginKind) -> Result<&dyn Plugin, ServiceError> {
        self.0
            .iter()
            .map(AsRef::as_ref)
            .find(|system| system.kind() == kind)
            .with_context(|| format!("this server has no plugin for {}", kind.as_str()))
            .map_err(ServiceError::Internal)
    }

    /// See [`Items::key_prefixes`](myctx_plugin_api::Items::key_prefixes).
    pub(crate) fn key_prefixes(&self) -> impl Iterator<Item = &'static str> {
        self.0
            .iter()
            .filter_map(|system| system.items())
            .flat_map(|items| items.key_prefixes().iter().copied())
    }
}
