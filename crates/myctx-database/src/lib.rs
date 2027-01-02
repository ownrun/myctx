//! What does the server read and change in its database?
//!
//! Never knows: Which web addresses and tools there are, or what happens in the other systems that the server talks to.
//!
//! Each topic is a module: [`auth`], [`access`], [`records`], [`transfers`], [`connected_accounts`], [`changes`],
//! [`search`] and [`maintenance`]. Each public function does one complete thing. No transaction leaves this crate. Its type says
//! whose rights it has: a `UserTx` has the rights of one person or assistant, and a `SystemTx` has no person. One that is
//! dropped is undone.
//!
//! A [`Caller`] says who asks, and a [`ServiceError`] why it was refused.
//!
//! Web addresses and tools have a [`Database`], whose functions check everything themselves. Only what
//! `myctx-server` starts has [`DbPools`](db::DbPools), because those functions trust their caller.
//! The worker uses [`Maintenance`](maintenance::Maintenance) for clean-up. `myctx-admin` also uses it
//! for file moves and backups.
//!
//! This crate also turns the rows and errors of PostgreSQL into our types. `myctx-admin` uses this part, the address of
//! the database, how [`records::texts`] reads encrypted columns, the [`TokenHash`] of an invitation, and the name of the
//! lock of an upload in parts. It checks the [maintenance claim](maintenance::lock) in its own transactions.
//!
//! It logs what the answer to an error of PostgreSQL leaves out: that the database is down, which column cannot be
//! read, or an error that has no answer of its own. It also logs the cause that a [`ServiceError`] hides, a failure to
//! undo, a request that cannot be done any more, a claim that it could not give back, a hit of a search or an
//! upload for the sweeper that it left out because it cannot be read, and each entry of the logs of sign-ins and of connected accounts.
//!
//! It promises that a disabled account gets no transaction, and that the next user of a connection has none of the
//! rights of the last one.

pub mod access;
pub mod auth;
mod caller;
pub mod changes;
mod conflict;
pub mod connected_accounts;
pub mod db;
mod error;
pub mod maintenance;
pub mod options;
pub mod records;
mod row;
mod rule;
pub mod search;
pub mod self_check;
mod service_error;
mod time;
mod token_hash;
pub mod transfers;
mod tx;
mod uuids;
#[cfg(test)]
mod workload;

pub use caller::{AuthUser, Caller, SecretClient};
pub use conflict::VersionConflictDetails;
use error::{answer_for_constraint, from_sqlx};
use myctx_sealing::Keys;
pub use row::RowValidated;
pub use rule::BrokenRule;
pub use service_error::{ErrorCode, ServiceError};
pub use time::RowTimestamp;
pub use token_hash::TokenHash;
pub use uuids::RowEntityUuid;
use uuids::{collect_entity_uuids, to_raw_uuids};

use crate::db::DbPools;

/// What web addresses and tools have of the database. They cannot reach the connections and keys in it, so they can
/// only call the functions that take it. Workflows have it too, for the same functions.
#[derive(Clone)]
pub struct Database {
    pools: DbPools,
    /// For the texts of sensitive records.
    keys: Keys,
    /// How long what is deleted stays in the trash.
    trash_days: u16,
}

impl Database {
    pub fn new(pools: DbPools, keys: Keys, trash_days: u16) -> Self {
        Self {
            pools,
            keys,
            trash_days,
        }
    }
}
