//! What does the server do for each web address, except `/mcp`?
//!
//! Never knows: SQL, keys and stored secrets.

mod access;
mod auth;
mod cookies;
mod error;
mod headers;
mod http;
mod http_util;
pub mod options;
mod records;
mod routes;
mod search;
mod session;
#[cfg(test)]
mod test_support;
mod transfers;

use std::sync::Arc;

pub use auth::oauth;
use myctx_access::Access;
use myctx_blobs::BlobStore;
use myctx_oauth::{OAuthState, SignIns};
use myctx_records::Records;
use myctx_requests::Requests;
use myctx_search::Search;
use myctx_sources::{Connections, SourcesHandle};
use myctx_transfers::FileTransfers;
pub use routes::router;
pub use transfers::links as file_links;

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
