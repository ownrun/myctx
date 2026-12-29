//! What is there, and how is a change made, also one that an assistant asks for?
//!
//! Never knows: Stored bytes, how other systems work, or lists.

pub mod approved;
pub mod changes;
pub mod documents;
pub mod files;
pub mod imports;
pub mod quotas;
pub mod sensitive;
pub mod trash;

use myctx_db::db::DbPools;

/// The documents and files.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Records {
    pools: DbPools,
}

impl Records {
    pub fn new(pools: DbPools) -> Self {
        Self { pools }
    }
}
