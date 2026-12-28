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
use myctx_blobs::BlobStore;
use myctx_config::Config;
use myctx_core::db::{DbPools, TxContext};
use myctx_files::FileTransfers;
use myctx_oauth::OAuthState;
use myctx_sources::SourcesHandle;
use myctx_types::{AUDIT_ACTOR_UI, EffectiveScopes, UserId};
pub use routes::router;

/// Shared state for the root web Console (`/`), content preview, auth, and optional IMAP sources.
#[derive(Clone)]
pub struct ConsoleState {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub oauth: Arc<OAuthState>,
    pub sources: Option<SourcesHandle>,
    pub blobs: Arc<dyn BlobStore>,
    pub transfers: Arc<FileTransfers>,
}

impl ConsoleState {
    fn read_tx(&self, user_id: UserId) -> TxContext {
        TxContext::read_only(
            user_id,
            EffectiveScopes::console_full(),
            AUDIT_ACTOR_UI.to_string(),
            self.pools.default_statement_timeout(),
        )
    }

    fn write_tx(&self, user_id: UserId, reason: String) -> TxContext {
        TxContext::read_write(
            user_id,
            EffectiveScopes::console_full(),
            AUDIT_ACTOR_UI.to_string(),
            Some(reason),
            self.pools.default_statement_timeout(),
        )
    }
}
