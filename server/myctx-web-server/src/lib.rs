//! What does the server do for each web address?
//!
//! Never knows: SQL, keys and stored secrets.
//!
//! Only this crate answers over HTTP: handlers, browser pages, headers and status codes. It turns the rows of the services
//! into the types of `myctx-console-api`, which the console reads.

mod access;
mod app;
mod assets;
mod auth;
mod connected_accounts;
mod console;
mod cookies;
mod error;
mod headers;
mod health;
mod http;
mod http_util;
mod icons;
mod log;
mod mcp;
pub mod options;
mod records;
mod search;
mod session;
#[cfg(test)]
mod test_support;
mod transfers;

use std::sync::Arc;

use myctx_connector_host::{ConnectedAccountsHandle, Connections};
use myctx_database::Database;
use myctx_database::access::Access;
use myctx_identity::OAuthState;
use myctx_records::Records;
use myctx_records::changes::Changes;
use myctx_search::Search;
use myctx_transfers::{FileTransfers, FilesState};

pub use self::app::router;
pub use self::health::{Readiness, ReadyCheck};
use crate::options::HttpOptions;

/// What the web server needs. [`router`] turns it into all addresses.
pub struct WebServer<M> {
    pub options: Arc<HttpOptions>,
    pub access: Access,
    pub records: Records,
    pub changes: Changes,
    pub search: Search,
    pub database: Database,
    pub connections: Connections,
    pub oauth: Arc<OAuthState>,
    pub files: Arc<FilesState>,
    /// Without it, connected accounts are off.
    pub connected_accounts: Option<ConnectedAccountsHandle>,
    /// Answers assistants at `/mcp`. Requests without a token only get this far if the list of tools is public.
    pub mcp: M,
    pub ready: ReadyCheck,
}

/// What the addresses of the console need.
#[derive(Clone)]
struct ConsoleState {
    options: Arc<HttpOptions>,
    access: Access,
    records: Records,
    changes: Changes,
    search: Search,
    database: Database,
    connections: Connections,
    oauth: Arc<OAuthState>,
    connected_accounts: Option<ConnectedAccountsHandle>,
    transfers: Arc<FileTransfers>,
}
