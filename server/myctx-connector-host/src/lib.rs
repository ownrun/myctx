//! Which systems is a person connected to, and what goes in and out?
//!
//! Never knows: Any single system.
//!
//! A connection belongs to one person and has settings and a login. The login is encrypted with the data key, and
//! opens only for the same connection, person and server. A connector gets it for one call and saves nothing itself. This
//! crate saves what the connector returns.

mod connectors;
pub mod crypto;
pub mod draft;
mod error;
pub mod options;
pub mod store;
pub mod sync;

pub use connectors::Connectors;
pub use crypto::LoginBinding;
pub use draft::ConnectedAccountDraft;
pub use error::service_error;
use myctx_caller::ServiceError;
use myctx_connector_api::{Connector, Items};
pub use myctx_connector_api::{
    DocumentDetails, Login, PasswordItemKind, Preview, RevealedSecret, Settings,
};
use myctx_transactions::Keys;
use myctx_transactions::db::DbPools;
use myctx_types::ConnectorKind;
use serde_json::Value;
pub use store::{
    ConnectedAccountAuditAction, ConnectedAccountAuditActor, ConnectedAccountAuditMeta,
    ConnectedAccountRecord, LoginChange,
};
pub use sync::{
    ConnectedAccountImportStats, ConnectedAccountImportedEmailSummary, ConnectedAccountSyncEngine,
    ConnectedAccountsHandle, EmailFeedConnectedAccountStatus, EmailFeedCounts, EmailFeedHit,
    EmailFeedOutcome, EmailFeedRequest, EmailImportStatus, EmailThreadMember, SyncAuditContext,
    SyncOutcome, query_connected_account_import_stats,
};

/// The connections of people to other systems. It works also while the sync is off.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Connections {
    pools: DbPools,
    keys: Keys,
    systems: Connectors,
}

impl Connections {
    pub fn new(pools: DbPools, keys: Keys, systems: Connectors) -> Self {
        Self {
            pools,
            keys,
            systems,
        }
    }

    /// Whether a person can search and import what is in this system. A password manager has nothing for that.
    pub fn has_items(&self, kind: ConnectorKind) -> bool {
        let system = self.systems.get(kind).ok();
        system.and_then(Connector::items).is_some()
    }

    /// Whether a list of this system can be limited to a folder, a sender and dates.
    pub fn can_filter(&self, kind: ConnectorKind) -> bool {
        let system = self.systems.get(kind).ok();
        system
            .and_then(Connector::items)
            .is_some_and(Items::can_filter)
    }

    /// Check settings that somebody entered, before they are saved.
    pub fn check_settings(
        &self,
        kind: ConnectorKind,
        entered: Value,
    ) -> Result<Settings, ServiceError> {
        self.systems
            .get(kind)?
            .check_settings(entered)
            .map_err(service_error)
    }

    /// Check a login that somebody entered, before it is encrypted.
    pub fn check_login(&self, kind: ConnectorKind, entered: &Login) -> Result<Login, ServiceError> {
        self.systems
            .get(kind)?
            .check_login(entered)
            .map_err(service_error)
    }
}
