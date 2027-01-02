//! Which systems is a person connected to, and what goes in and out?
//!
//! Never knows: Any single system, except a mailbox for what nothing else can do.
//!
//! A connection belongs to one person and has settings and a login. The login is encrypted with the data key, and
//! opens only for the same connection, person and server. A connector gets it for one call and saves nothing itself. This
//! crate saves what the connector returns.
//!
//! It uses the database, and the stores for files through `myctx-transfers`. Only the connectors use the network. It logs
//! what no caller hears: a sync in the background, one account that fails while the others answer, and a result that could
//! not be saved after the other system did its part.

pub mod accounts;
mod connectors;
mod error;
pub mod options;
pub mod sync;

pub use accounts::{ConnectedAccountRecord, LoginChange};
pub use connectors::Connectors;
pub use error::ConnectedAccountError;
use myctx_connector_api::{Connector, Items};
pub use myctx_connector_api::{
    DocumentDetails, Login, PasswordItemKind, Preview, RevealedSecret, Settings,
};
use myctx_database::Database;
use myctx_database::db::DbPools;
use myctx_sealing::Keys;
use myctx_types::ConnectorKind;
use serde_json::Value;
pub use sync::{
    ConnectedAccountSyncEngine, ConnectedAccountsHandle, EmailFeedConnectedAccountStatus,
    EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedRequest, EmailImportStatus,
    EmailThreadMember, SyncAuditContext, SyncOutcome, query_connected_account_import_stats,
};

/// The connections of people to other systems. It works also while the sync is off.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Connections {
    database: Database,
    pools: DbPools,
    keys: Keys,
    systems: Connectors,
}

impl Connections {
    pub fn new(database: Database, pools: DbPools, keys: Keys, systems: Connectors) -> Self {
        Self {
            database,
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
    ) -> Result<Settings, ConnectedAccountError> {
        Ok(self.systems.get(kind)?.check_settings(entered)?)
    }

    /// Check a login that somebody entered, before it is encrypted.
    pub fn check_login(
        &self,
        kind: ConnectorKind,
        entered: &Login,
    ) -> Result<Login, ConnectedAccountError> {
        Ok(self.systems.get(kind)?.check_login(entered)?)
    }
}
