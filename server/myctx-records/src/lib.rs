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
mod signals;
pub mod trash;

use myctx_db::db::DbPools;

use self::signals::Signals;

/// The documents and files.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
///
/// Make one for the whole process and clone it. A second one would not wake the indexers of the first.
#[derive(Clone)]
pub struct Records {
    pools: DbPools,
    signals: Signals,
}

impl Records {
    pub fn new(pools: DbPools) -> Self {
        Self {
            pools,
            signals: Signals::default(),
        }
    }
}
