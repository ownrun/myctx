//! How do I find it? This includes the lists of documents and files.
//!
//! Never knows: How it is changed.

pub mod documents;
pub mod embeddings;
pub mod lists;
pub mod options;
pub mod orientation;
pub mod text;

use std::sync::Arc;
use std::time::Duration;

use myctx_sealing::Keys;
use myctx_transactions::db::DbPools;

use crate::options::SearchOptions;

/// Between two looks into a queue when nothing is due.
const LOOK_FOR_WORK: Duration = Duration::from_secs(2);

/// Searches and lists.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Search {
    pools: DbPools,
    keys: Keys,
    options: Arc<SearchOptions>,
}

impl Search {
    pub fn new(options: Arc<SearchOptions>, pools: DbPools, keys: Keys) -> Self {
        Self {
            pools,
            keys,
            options,
        }
    }
}
