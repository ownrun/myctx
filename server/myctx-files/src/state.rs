use std::sync::Arc;

use chrono::{DateTime, Utc};
use myctx_blobs::{BlobStore, StoreRegistry};
use myctx_core::config::Config;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::types::{CapabilityStore, UploadCap};
use myctx_core::validated::UserId;

use crate::{FileTransfers, ReplaceMissingBehavior, UploadDestination};

/// File services shared by link redemption and uploads.
#[derive(Clone)]
pub struct FilesState {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub caps: Arc<dyn CapabilityStore>,
    pub blobs: Arc<dyn BlobStore>,
    pub transfers: Arc<FileTransfers>,
}

impl FilesState {
    /// Fail-closed check that `user_id` is still enabled in `mcp.users_ro` AND that the capability
    /// was minted at or after `tokens_valid_after`, so emergency revocation or `logout-all`
    /// immediately invalidates active `/f/*` and `/u/*` links.
    pub async fn is_cap_user_active(&self, user_id: UserId, issued_at: DateTime<Utc>) -> bool {
        let Ok(Some(user)) = self.pools.lookup_user_by_id(user_id).await else {
            return false;
        };
        if !user.enabled {
            return false;
        }
        if let Some(cutoff) = user.tokens_valid_after
            && issued_at < cutoff
        {
            return false;
        }
        true
    }

    pub async fn preflight_upload_link(&self, cap: &UploadCap) -> Result<TxContext, AppError> {
        let ctx = TxContext::read_only(
            cap.user_id,
            cap.scopes.clone(),
            cap.actor.clone(),
            self.pools.default_statement_timeout_ms(),
        );
        UploadDestination::Existing(cap.document_id)
            .preflight(
                &self.pools,
                &ctx,
                cap.target.replace_file_id(),
                ReplaceMissingBehavior::Conflict,
            )
            .await?;
        Ok(ctx)
    }

    pub fn new(
        config: Arc<Config>,
        pools: DbPools,
        caps: Arc<dyn CapabilityStore>,
        blobs: Arc<dyn BlobStore>,
    ) -> Self {
        let transfers = Arc::new(FileTransfers::new(config.clone(), pools.clone(), None));
        Self {
            config,
            pools,
            caps,
            blobs,
            transfers,
        }
    }

    /// Construct `FilesState` backed by a concrete [`StoreRegistry`] so `/u/{tok}/multipart/*`,
    /// progressive chunked browser uploads, and per-operation `LocalEncrypted` write locks are
    /// enabled automatically.
    pub fn with_registry(
        config: Arc<Config>,
        pools: DbPools,
        caps: Arc<dyn CapabilityStore>,
        registry: Arc<StoreRegistry>,
    ) -> Self {
        let transfers = Arc::new(FileTransfers::new(
            config.clone(),
            pools.clone(),
            Some(registry.clone()),
        ));
        Self {
            config,
            pools,
            caps,
            blobs: registry,
            transfers,
        }
    }
}

/// RAII guard reverting an `InFlight` upload capability back to `Idle` on ANY early return,
/// validation error (`413`/`415`), DB failure, or dropped client connection.
pub struct UploadLockGuard<'a> {
    caps: &'a dyn CapabilityStore,
    token: &'a str,
    completed: bool,
}

impl<'a> UploadLockGuard<'a> {
    pub fn begin(state: &'a FilesState, token: &'a str) -> Result<(UploadCap, Self), AppError> {
        let caps = state.caps.as_ref();
        let cap = caps.try_begin_upload(token)?;
        Ok((
            cap,
            Self {
                caps,
                token,
                completed: false,
            },
        ))
    }

    pub fn complete(mut self) {
        self.completed = true;
        self.caps.complete_upload(self.token);
    }
}

impl Drop for UploadLockGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.caps.revert_upload(self.token);
        }
    }
}
