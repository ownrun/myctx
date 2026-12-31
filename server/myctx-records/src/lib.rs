//! What is there, and how is a change made, also one that an assistant asks for?
//!
//! Never knows: Stored bytes, how other systems work, or lists.
//!
//! A record is a document or a file. Both are equal, and an attached file is only linked to its document. PostgreSQL
//! decides who may open and change a record.
//!
//! A change that can need a click of the person goes through [`changes`]. The bytes of files are in `myctx-transfers`.

pub mod approved;
pub mod changes;
pub mod documents;
pub mod files;
pub mod imports;
pub mod quotas;
pub mod sensitive;
pub mod signals;
pub mod texts;
pub mod trash;

use myctx_sealing::Keys;
use myctx_transactions::db::DbPools;

use self::signals::Signals;

/// The documents and files.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Records {
    pools: DbPools,
    keys: Keys,
    signals: Signals,
}

impl Records {
    pub fn new(pools: DbPools, keys: Keys, signals: Signals) -> Self {
        Self {
            pools,
            keys,
            signals,
        }
    }
}
