use std::sync::Arc;

use chrono::{DateTime, Utc};
use myctx_blobs::{BlobStore, StoreRegistry};
use myctx_core::config::Config;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::types::{CapabilityStore, UploadCap};
use myctx_core::validated::UserId;
use serde::Deserialize;

use crate::{
    CommitUploadParams, FileTransfers, MultipartCaller, MultipartInitInput, MultipartInitResponse,
    ReplaceMissingBehavior, StagedUpload, UploadDestination, UploadedFileResult,
    commit_staged_upload, hash_capability_token,
};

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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkMultipartInput {
    filename: String,
    total_size_bytes: u64,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    expected_sha256: Option<String>,
}

/// An exclusive claim. Only successful publication or multipart initialization consumes it.
pub struct ReservedUpload<'a> {
    state: &'a FilesState,
    token: &'a str,
    cap: UploadCap,
    completed: bool,
}

impl FilesState {
    pub fn reserve_upload<'a>(&'a self, token: &'a str) -> Result<ReservedUpload<'a>, AppError> {
        let cap = self.caps.try_begin_upload(token)?;
        Ok(ReservedUpload {
            state: self,
            token,
            cap,
            completed: false,
        })
    }

    pub async fn init_link_upload(
        &self,
        token: &str,
        req: LinkMultipartInput,
    ) -> Result<MultipartInitResponse, AppError> {
        let mut reservation = self.reserve_upload(token)?;
        let cap = reservation.cap();
        if self.transfers.is_s3_default_store()
            && !self.is_cap_user_active(cap.user_id, cap.issued_at).await
        {
            return Err(AppError::NotFound(
                "Upload link is invalid or expired.".to_string(),
            ));
        }

        let caller = MultipartCaller {
            user_id: cap.user_id,
            username: cap.db_role.clone(),
            actor: cap.actor.clone(),
            scopes: cap.scopes.clone(),
            capability_token_hash: Some(hash_capability_token(token)),
        };
        let reason = cap.reason_or("Multipart capability upload");
        let description = req
            .description
            .unwrap_or_else(|| cap.description.as_str().to_owned());

        let result = self
            .transfers
            .init_upload(
                &caller,
                MultipartInitInput {
                    is_secret: false,
                    document_id: cap.document_id,
                    filename: req.filename,
                    description,
                    declared_mime_type: req.mime_type,
                    total_size_bytes: req.total_size_bytes,
                    expected_sha256: req.expected_sha256,
                    replace_file_id: cap.target.replace_file_id(),
                    reason,
                },
            )
            .await?;
        reservation.complete();
        Ok(result)
    }
}

impl ReservedUpload<'_> {
    pub fn cap(&self) -> &UploadCap {
        &self.cap
    }

    pub async fn publish(
        mut self,
        filename: String,
        description: Option<String>,
        mime_type: String,
        allow_db_mime_autodetect: bool,
        staged: StagedUpload,
        default_reason: &'static str,
    ) -> Result<UploadedFileResult, AppError> {
        let state = self.state;
        let cap = &self.cap;
        let write_ctx = TxContext::read_write(
            cap.user_id,
            cap.scopes.clone(),
            cap.actor.clone(),
            Some(cap.reason_or(default_reason)),
            state.pools.file_statement_timeout_ms(),
        );
        let result = commit_staged_upload(
            &state.pools,
            &write_ctx,
            CommitUploadParams {
                is_secret: false,
                destination: UploadDestination::Existing(cap.document_id),
                filename,
                description: description.unwrap_or_else(|| cap.description.as_str().to_owned()),
                mime_type,
                allow_db_mime_autodetect,
                replace_file_id: cap.target.replace_file_id(),
            },
            staged,
        )
        .await?;
        tracing::info!(
            file_id = %result.file_id,
            document_id = %result.document_id,
            db_role = %cap.db_role,
            mime_type = %result.mime_type,
            size_bytes = result.size_bytes,
            storage = ?result.storage,
            "uploaded file"
        );
        self.complete();
        Ok(result)
    }

    fn complete(&mut self) {
        self.completed = true;
        self.state.caps.complete_upload(self.token);
    }
}

impl Drop for ReservedUpload<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.state.caps.revert_upload(self.token);
        }
    }
}
