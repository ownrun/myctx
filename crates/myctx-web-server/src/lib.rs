//! What does the server do for each web address?
//!
//! Never knows: SQL, keys and stored secrets.
//!
//! Only this crate answers over HTTP: handlers, browser pages, headers and status codes. It turns the rows of the services
//! into the types of `myctx-console-api`, which the console reads.
//!
//! It logs requests to the running application and who downloads or uploads which file, because nobody else sees both
//! the person and the transfer. It logs the cause of an internal error and of a failed connected account, because the
//! browser or app hears only that something failed. It also logs a file that broke off or stood still while it was sent,
//! because then no error can be sent any more. Only fixed reasons for refused keys go to the log.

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
pub mod unlock;

use std::sync::Arc;

use myctx_connector_host::{ConnectedAccountsHandle, Connections};
use myctx_database::Database;
use myctx_identity::OAuthState;
use myctx_search::Search;
use myctx_transfers::FileTransfers;

pub use self::app::router;
pub use self::health::{Readiness, ReadyCheck, startup_probes};
use crate::options::HttpOptions;

/// What the web server needs. [`router`] turns it into all addresses.
pub struct WebServer<M> {
    pub options: Arc<HttpOptions>,
    pub search: Search,
    pub database: Database,
    pub connections: Connections,
    pub oauth: Arc<OAuthState>,
    pub transfers: Arc<FileTransfers>,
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
    search: Search,
    database: Database,
    connections: Connections,
    oauth: Arc<OAuthState>,
    connected_accounts: Option<ConnectedAccountsHandle>,
    transfers: Arc<FileTransfers>,
}
