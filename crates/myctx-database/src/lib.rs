//! What does the server read and change in its database?
//!
//! Never knows: Which web addresses and tools there are, or what happens in the other systems that the server talks to.
//!
//! Each topic is a module, so far [`auth`], [`access`], [`records`], [`transfers`], [`changes`], [`search`] and a part
//! of [`connected_accounts`]. Crates that still have queries of their own open a transaction with
//! [`DbPools`](db::DbPools). Its type says whose rights it has: a [`UserTx`](tx::UserTx) has the rights of one
//! person or assistant, and a [`SystemTx`](tx::SystemTx) has no person. The caller must commit: a transaction that
//! is dropped is undone.
//!
//! There are two values to call the functions of the topics with. Web addresses and tools have a [`Database`], whose
//! functions check everything themselves. Only what `myctx-server` starts has [`DbPools`](db::DbPools), because those
//! functions trust their caller.
//!
//! It also turns the rows and errors of PostgreSQL into our types. `myctx-admin` uses only this part, the address of
//! the database, how [`records::texts`] reads encrypted columns, and the name of the lock of an upload in parts.
//!
//! It logs what the answer of [`from_sqlx`] leaves out: that the database is down, which column cannot be read, or an
//! error that has no answer of its own. It also logs a failure to undo, a request that cannot be done any more, a claim
//! that it could not give back, a hit of a search that it left out because it cannot be read, and each entry of the
//! logs of sign-ins and of connected accounts.
//!
//! It promises that a disabled account gets no transaction, and that the next user of a connection has none of the
//! rights of the last one.

pub mod access;
pub mod auth;
pub mod changes;
pub mod connected_accounts;
pub mod db;
mod error;
pub mod options;
pub mod records;
mod row;
mod rule;
pub mod search;
pub mod self_check;
mod time;
pub mod transfers;
pub mod tx;
mod uuids;

pub use error::{answer_for_constraint, from_sqlx};
use myctx_sealing::Keys;
pub use row::RowValidated;
pub use rule::BrokenRule;
pub use time::RowTimestamp;
pub use uuids::{RowEntityUuid, collect_entity_uuids, to_raw_uuids};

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
