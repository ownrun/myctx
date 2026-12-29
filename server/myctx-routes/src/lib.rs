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
pub mod options;
mod routes;
mod session;
#[cfg(test)]
mod test_support;

use std::sync::Arc;

pub use files::links as file_links;
use myctx_access::Access;
use myctx_blobs::BlobStore;
use myctx_oauth::{OAuthState, SignIns};
use myctx_records::Records;
use myctx_requests::Requests;
use myctx_search::Search;
use myctx_sources::{Connections, SourcesHandle};
use myctx_transfers::FileTransfers;
pub use routes::router;

use crate::options::HttpOptions;

/// Shared state for the root web Console (`/`), content preview, auth, and optional IMAP sources.
#[derive(Clone)]
pub struct ConsoleState {
    pub options: Arc<HttpOptions>,
    pub access: Access,
    pub records: Records,
    pub requests: Requests,
    pub search: Search,
    pub sign_ins: SignIns,
    pub connections: Connections,
    pub oauth: Arc<OAuthState>,
    pub sources: Option<SourcesHandle>,
    pub blobs: Arc<dyn BlobStore>,
    pub transfers: Arc<FileTransfers>,
}
