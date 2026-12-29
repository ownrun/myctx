//! How do I find it? This includes the lists of documents and files.
//!
//! Never knows: How it is changed.

pub mod documents;
pub mod embeddings;
pub mod files;
pub mod options;
pub mod orientation;
pub mod shared;
pub mod text;

use std::sync::Arc;

use myctx_core::db::DbPools;

use crate::options::SearchOptions;

/// Searches and lists.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Search {
    pools: DbPools,
    options: Arc<SearchOptions>,
}

impl Search {
    pub fn new(options: Arc<SearchOptions>, pools: DbPools) -> Self {
        Self { pools, options }
    }
}
