//! Which systems is a person connected to, and what goes in and out?
//!
//! Never knows: Any single system.
//!
//! A connection belongs to one person and has settings and a login. The login is encrypted with the database key, and
//! opens only for the same connection, person and server. A plugin gets it for one call and saves nothing itself. This
//! crate saves what the plugin returns.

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
pub use myctx_plugin_api::{
    DocumentDetails, Login, PasswordItemKind, Preview, RevealedSecret, Settings,
};
use myctx_plugin_api::{Items, Plugin};
use myctx_types::PluginKind;
pub use plugins::Plugins;
use serde_json::Value;
pub use store::{LoginChange, PluginAuditAction, PluginAuditActor, PluginAuditMeta, PluginRecord};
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

    /// Whether a person can search and import what is in this system. A password manager has nothing for that.
    pub fn has_items(&self, kind: PluginKind) -> bool {
        let system = self.systems.get(kind).ok();
        system.and_then(Plugin::items).is_some()
    }

    /// Whether a list of this system can be limited to a folder, a sender and dates.
    pub fn can_filter(&self, kind: PluginKind) -> bool {
        let system = self.systems.get(kind).ok();
        system
            .and_then(Plugin::items)
            .is_some_and(Items::can_filter)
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
