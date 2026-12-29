//! Which systems is a person connected to, and what comes in?
//!
//! Never knows: The web addresses and tools of the server.

pub mod crypto;
pub mod draft;
mod error;
pub mod options;
mod plugins;
pub mod store;
pub mod sync;

pub use crypto::LoginBinding;
pub use draft::SourceDraft;
pub use error::service_error;
use myctx_caller::ServiceError;
use myctx_db::db::DbPools;
pub use myctx_plugin_api::{Login, Named, Settings};
use myctx_types::SourceKind;
pub use plugins::Plugins;
use serde_json::Value;
pub use store::{
    LoginChange, SourceAuditAction, SourceAuditActor, SourceAuditMeta, SourceRecord,
    list_dismissed_keys,
};
pub use sync::{
    EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedRequest, EmailFeedSourceStatus,
    EmailImportStatus, EmailThreadMember, SourceImportStats, SourceImportedEmailSummary,
    SourceSyncEngine, SourcesHandle, SyncAuditContext, SyncOutcome, query_source_import_stats,
};

/// The connections of people to other systems. It works also while the sync is off.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Connections {
    pools: DbPools,
    plugins: Plugins,
}

impl Connections {
    pub fn new(pools: DbPools, plugins: Plugins) -> Self {
        Self { pools, plugins }
    }

    /// Check settings that somebody entered, before they are saved.
    pub fn check_settings(
        &self,
        kind: SourceKind,
        entered: Value,
    ) -> Result<Settings, ServiceError> {
        self.plugins
            .get(kind)?
            .check_settings(entered)
            .map_err(service_error)
    }

    /// Check a login that somebody entered, before it is encrypted.
    pub fn check_login(&self, kind: SourceKind, entered: &Login) -> Result<Login, ServiceError> {
        self.plugins
            .get(kind)?
            .check_login(entered)
            .map_err(service_error)
    }
}
