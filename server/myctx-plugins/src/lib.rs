//! Which systems is a person connected to, and what goes in and out?
//!
//! Never knows: Any single system.

pub mod crypto;
pub mod draft;
mod error;
pub mod options;
mod plugins;
pub mod store;
pub mod sync;

pub use crypto::LoginBinding;
pub use draft::PluginDraft;
pub use error::service_error;
use myctx_caller::ServiceError;
use myctx_db::db::DbPools;
pub use myctx_plugin_api::{Login, Named, Settings};
use myctx_types::PluginKind;
pub use plugins::Plugins;
use serde_json::Value;
pub use store::{
    LoginChange, PluginAuditAction, PluginAuditActor, PluginAuditMeta, PluginRecord,
    list_dismissed_keys,
};
pub use sync::{
    EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedPluginStatus, EmailFeedRequest,
    EmailImportStatus, EmailThreadMember, PluginImportStats, PluginImportedEmailSummary,
    PluginSyncEngine, PluginsHandle, SyncAuditContext, SyncOutcome, query_plugin_import_stats,
};

/// The connections of people to other systems. It works also while the sync is off.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Connections {
    pools: DbPools,
    systems: Plugins,
}

impl Connections {
    pub fn new(pools: DbPools, systems: Plugins) -> Self {
        Self { pools, systems }
    }

    /// Check settings that somebody entered, before they are saved.
    pub fn check_settings(
        &self,
        kind: PluginKind,
        entered: Value,
    ) -> Result<Settings, ServiceError> {
        self.systems
            .get(kind)?
            .check_settings(entered)
            .map_err(service_error)
    }

    /// Check a login that somebody entered, before it is encrypted.
    pub fn check_login(&self, kind: PluginKind, entered: &Login) -> Result<Login, ServiceError> {
        self.systems
            .get(kind)?
            .check_login(entered)
            .map_err(service_error)
    }
}
