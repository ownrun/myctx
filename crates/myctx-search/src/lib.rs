//! How do I find it? This includes the lists of documents and files.
//!
//! Never knows: How it is changed.
//!
//! It connects the database with the provider of embeddings.
//!
//! Its worker turns texts into vectors, without anybody who could hear of an error. So it logs why it failed, waits or
//! does not start. A search by meaning that fails is logged too, because
//! the answer then only has the hits by words. For people who look for slow parts, it logs at the level `debug` how
//! long they took. No log line has a text, a title or the words of a search.

pub mod documents;
pub mod embeddings;
pub mod lists;
pub mod options;

use std::sync::Arc;

use myctx_database::Database;

use crate::options::SearchOptions;

/// Searches and lists.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Search {
    database: Database,
    options: Arc<SearchOptions>,
}

impl Search {
    pub fn new(options: Arc<SearchOptions>, database: Database) -> Self {
        Self { database, options }
    }
}
