mod circles;
mod content;
mod http;
mod routes;
mod session;
#[cfg(test)]
mod test_support;

use std::sync::Arc;

use myctx_blobs::BlobStore;
use myctx_core::audit::AUDIT_ACTOR_UI;
use myctx_core::config::Config;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::validated::{EffectiveScopes, UserId};
use myctx_files::multipart::MultipartUploadService;
use myctx_oauth::OAuthState;
use myctx_sources::SourcesHandle;
use tokio::sync::Semaphore;

pub use routes::router;

/// Shared state for the root web Console (`/`), content preview, auth, and optional IMAP sources.
#[derive(Clone)]
pub struct ConsoleState {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub oauth: Arc<OAuthState>,
    pub sources: Option<SourcesHandle>,
    pub blobs: Arc<dyn BlobStore>,
    pub transfer_semaphore: Arc<Semaphore>,
    pub multipart: Arc<MultipartUploadService>,
}

impl ConsoleState {
    fn read_tx(&self, user_id: UserId) -> TxContext {
        TxContext::read_only(
            user_id,
            EffectiveScopes::console_full(),
            AUDIT_ACTOR_UI.to_string(),
            self.pools.default_statement_timeout_ms(),
        )
    }

    fn write_tx(&self, user_id: UserId, reason: String) -> TxContext {
        TxContext::read_write(
            user_id,
            EffectiveScopes::console_full(),
            AUDIT_ACTOR_UI.to_string(),
            Some(reason),
            self.pools.default_statement_timeout_ms(),
        )
    }
}
