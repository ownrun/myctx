use std::sync::Arc;
use std::time::Duration;

use myctx_blobs::{BlobStore, StoreRegistry};
use myctx_core::config::Config;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::types::{UploadCap, UploadState};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    CommitUploadParams, FileLinks, FileTransfers, MultipartCaller, MultipartInitInput,
    MultipartInitResponse, ReplaceMissingBehavior, StagedUpload, UploadDestination,
    UploadedFileResult, hash_capability_token,
};

/// File services shared by link redemption and uploads.
#[derive(Clone)]
pub struct FilesState {
    pub config: Arc<Config>,
    pub pools: DbPools,
    pub blobs: Arc<dyn BlobStore>,
    pub transfers: Arc<FileTransfers>,
}

impl FilesState {
    pub fn links(&self) -> FileLinks<'_> {
        FileLinks::new(&self.pools, &self.config.files)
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

    pub fn new(config: Arc<Config>, pools: DbPools, blobs: Arc<dyn BlobStore>) -> Self {
        let transfers = Arc::new(FileTransfers::new(config.clone(), pools.clone(), None));
        Self {
            config,
            pools,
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
            blobs: registry,
            transfers,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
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
    attempt: Uuid,
    cap: UploadCap,
}

impl FilesState {
    pub async fn reserve_upload(&self, token: &str) -> Result<ReservedUpload<'_>, AppError> {
        let cap = self
            .links()
            .get_upload(token)
            .await?
            .ok_or_else(|| AppError::NotFound("Upload link is invalid or expired.".into()))?;
        self.claim_upload(token, cap).await
    }

    #[expect(clippy::disallowed_methods, reason = "upload claims live in mcp.*")]
    async fn claim_upload(
        &self,
        token: &str,
        cap: UploadCap,
    ) -> Result<ReservedUpload<'_>, AppError> {
        match cap.state {
            UploadState::Consumed => {
                return Err(AppError::Conflict(
                    "This upload was already published.".into(),
                ));
            }
            UploadState::Multipart => {
                return Err(AppError::Conflict(
                    "This link already started a multipart upload.".into(),
                ));
            }
            UploadState::Exhausted => {
                return Err(AppError::Conflict(
                    "Upload retry limit reached. Request a new link.".into(),
                ));
            }
            UploadState::Idle { .. } | UploadState::InFlight { .. } => {}
        }
        let attempt: Option<Uuid> = sqlx::query_scalar("SELECT mcp.claim_upload($1)")
            .bind(hash_capability_token(token).as_slice())
            .fetch_one(self.pools.main_pool())
            .await?;
        Ok(ReservedUpload {
            state: self,
            attempt: attempt.ok_or_else(|| {
                AppError::Conflict("Upload link is in use or already spent.".into())
            })?,
            cap,
        })
    }

    pub async fn init_link_upload(
        &self,
        token: &str,
        req: LinkMultipartInput,
    ) -> Result<MultipartInitResponse, AppError> {
        let declaration: [u8; 32] =
            Sha256::digest(serde_json::to_vec(&req).map_err(|e| AppError::Internal(e.into()))?)
                .into();
        let reservation = match self.links().get_upload(token).await? {
            None
            | Some(UploadCap {
                state: UploadState::Multipart,
                ..
            }) => {
                return self.transfers.resume_link_init(token, declaration).await;
            }
            Some(cap) => self.claim_upload(token, cap).await?,
        };
        let cap = reservation.cap();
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

        // Any failure after the claim must happen inside `run`, which releases the link.
        reservation
            .run(async {
                let expected_sha256 = match req.expected_sha256.as_deref() {
                    Some(raw) if !raw.trim().is_empty() => {
                        let norm = raw.trim().to_ascii_lowercase();
                        let sha = myctx_core::validated::Sha256Hex::try_new(&norm).map_err(
                            |_invalid| {
                                AppError::BadRequest(
                                    "Invalid expected_sha256 (expected 64 lowercase hexadecimal characters)."
                                        .to_string(),
                                )
                            },
                        )?;
                        Some(sha)
                    }
                    _ => None,
                };
                self.transfers
                    .init_claimed_upload(
                        &caller,
                        MultipartInitInput {
                            is_secret: false,
                            document_id: cap.document_id,
                            filename: req.filename,
                            description,
                            declared_mime_type: req.mime_type,
                            total_size_bytes: req.total_size_bytes,
                            expected_sha256,
                            replace_file_id: cap.target.replace_file_id(),
                            reason,
                        },
                        Some((reservation.attempt, declaration)),
                    )
                    .await
            })
            .await
    }
}

impl ReservedUpload<'_> {
    /// Cancellation leaves a bounded database lease. No asynchronous work in Drop.
    pub async fn run<T>(
        &self,
        action: impl Future<Output = Result<T, AppError>>,
    ) -> Result<T, AppError> {
        self.run_with_progress(action, || false).await
    }

    #[expect(clippy::disallowed_methods, reason = "upload claims live in mcp.*")]
    pub async fn run_with_progress<T>(
        &self,
        action: impl Future<Output = Result<T, AppError>>,
        mut made_progress: impl FnMut() -> bool,
    ) -> Result<T, AppError> {
        tokio::pin!(action);
        let pool = self.state.pools.main_pool();
        // A renewal can wait for the publication transaction to release the
        // link row. Keep polling the action so it can actually commit.
        let renew = async {
            loop {
                tokio::time::sleep(Duration::from_secs(20)).await;
                if !made_progress() {
                    continue;
                }
                let renewed: Option<bool> = sqlx::query_scalar("SELECT mcp.renew_upload($1)")
                    .bind(self.attempt)
                    .fetch_one(pool)
                    .await?;
                if renewed != Some(true) {
                    return Ok::<(), AppError>(());
                }
            }
        };
        let result = tokio::select! {
            result = &mut action => result,
            renewal = renew => {
                renewal?;
                // Publication may already be committing. Its transactional
                // check decides whether this attempt still owns the link.
                action.await
            }
        };
        if let Err(err) = &result {
            let charge = matches!(
                err,
                AppError::BadRequest(_)
                    | AppError::Validation(_)
                    | AppError::PayloadTooLarge(_)
                    | AppError::UnsupportedMediaType(_)
                    | AppError::UnprocessableEntity(_)
            );
            // Return the upload error, not the cleanup error.
            if let Err(release_err) = sqlx::query("SELECT mcp.release_upload($1,$2)")
                .bind(self.attempt)
                .bind(charge)
                .execute(pool)
                .await
            {
                tracing::warn!(
                    document_id = %self.cap.document_id,
                    error = %release_err,
                    "failed to release upload link claim; its lease will expire"
                );
            }
        }
        result
    }

    pub fn cap(&self) -> &UploadCap {
        &self.cap
    }

    pub async fn publish(
        &self,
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
        let result = crate::upload::commit_upload(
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
            crate::upload::UploadOrigin::Link(self.attempt),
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
        Ok(result)
    }
}
