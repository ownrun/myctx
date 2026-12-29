//! What does the server do for each web address, except `/mcp`?
//!
//! Never knows: SQL, keys and stored secrets.

mod circles;
mod content;
mod cookies;
mod error;
mod files;
mod http;
mod http_util;
pub mod oauth;
mod routes;
mod session;
#[cfg(test)]
mod test_support;

use std::sync::Arc;

pub use files::links as file_links;
pub use files::options::file_options;
use myctx_blobs::BlobStore;
use myctx_config::Config;
use myctx_core::db::DbPools;
use myctx_files::FileTransfers;
use myctx_oauth::OAuthState;
use myctx_search::options::SearchOptions;
use myctx_sources::SourcesHandle;
pub use routes::router;

/// Shared state for the root web Console (`/`), content preview, auth, and optional IMAP sources.
#[derive(Clone)]
pub struct ConsoleState {
    pub config: Arc<Config>,
    pub search: Arc<SearchOptions>,
    pub pools: DbPools,
    pub oauth: Arc<OAuthState>,
    pub sources: Option<SourcesHandle>,
    pub blobs: Arc<dyn BlobStore>,
    pub transfers: Arc<FileTransfers>,
}
