use std::sync::Arc;
use std::time::Duration;

use myctx_blobs::{BlobStore, StoreRegistry};
use myctx_config::Config;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_types::{BlobPutResult, TokenHash};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::UploadError;
use crate::{
    CommitUploadParams, FileLinks, FileTransfers, MultipartCaller, MultipartInitInput,
    MultipartInitResponse, UploadCap, UploadState, UploadedFileResult,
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
        let mut ctx = TxContext::read_only(
            cap.user_id,
            cap.scopes.clone(),
            cap.actor.clone(),
            self.pools.default_statement_timeout(),
        );
        ctx.secret_client.clone_from(&cap.client);
        cap.place.preflight(&self.pools, &ctx).await?;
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
            .bind(TokenHash::of(token).to_bytes())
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
    ) -> Result<MultipartInitResponse, UploadError> {
        // PostgreSQL keeps this. The token, which it does not know, keeps others from guessing a short description.
        let declaration: [u8; 32] = Sha256::new()
            .chain_update(token)
            .chain_update(serde_json::to_vec(&req).map_err(|e| AppError::Internal(e.into()))?)
            .finalize()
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
            client: cap.client.clone(),
            capability_token_hash: Some(TokenHash::of(token)),
        };
        let reason = cap.reason_or("Multipart capability upload");
        let description = req
            .description
            .unwrap_or_else(|| cap.description.as_str().to_owned());

        // Any failure after the claim must happen inside `run_multipart`, which releases the link.
        reservation
            .run_multipart(async {
                let expected_sha256 = match req.expected_sha256.as_deref() {
                    Some(raw) if !raw.trim().is_empty() => {
                        let norm = raw.trim().to_ascii_lowercase();
                        let sha = myctx_types::Sha256Hex::try_new(&norm).map_err(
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
                            place: cap.place.clone(),
                            filename: req.filename,
                            description,
                            declared_mime_type: req.mime_type,
                            total_size_bytes: req.total_size_bytes,
                            expected_sha256,
                            reason,
                        },
                        Some((reservation.attempt, declaration)),
                    )
                    .await
            })
            .await
    }
}

fn is_chargeable_app_error(err: &AppError) -> bool {
    matches!(
        err,
        AppError::BadRequest(_)
            | AppError::Validation(_)
            | AppError::PayloadTooLarge(_)
            | AppError::UnsupportedMediaType(_)
            | AppError::UnprocessableEntity(_)
    )
}

fn is_chargeable_upload_error(err: &UploadError) -> bool {
    match err {
        UploadError::Coded { .. } => false,
        UploadError::App(app_err) => is_chargeable_app_error(app_err),
    }
}

impl ReservedUpload<'_> {
    /// Cancellation leaves a bounded database lease. No asynchronous work in Drop.
    pub fn run<T>(
        &self,
        action: impl Future<Output = Result<T, AppError>>,
    ) -> impl Future<Output = Result<T, AppError>> {
        self.run_with_progress(action, || false)
    }

    pub fn run_with_progress<T>(
        &self,
        action: impl Future<Output = Result<T, AppError>>,
        made_progress: impl FnMut() -> bool,
    ) -> impl Future<Output = Result<T, AppError>> {
        self.run_with_progress_inner(action, made_progress, is_chargeable_app_error)
    }

    fn run_multipart<T>(
        &self,
        action: impl Future<Output = Result<T, UploadError>>,
    ) -> impl Future<Output = Result<T, UploadError>> {
        self.run_with_progress_inner(action, || false, is_chargeable_upload_error)
    }

    #[expect(clippy::disallowed_methods, reason = "upload claims live in mcp.*")]
    async fn run_with_progress_inner<T, E>(
        &self,
        action: impl Future<Output = Result<T, E>>,
        mut made_progress: impl FnMut() -> bool,
        is_chargeable: impl FnOnce(&E) -> bool,
    ) -> Result<T, E>
    where
        E: From<sqlx::Error>,
    {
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
                    return Ok::<(), E>(());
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
            let charge = is_chargeable(err);
            // Return the upload error, not the cleanup error.
            if let Err(release_err) = sqlx::query("SELECT mcp.release_upload($1,$2)")
                .bind(self.attempt)
                .bind(charge)
                .execute(pool)
                .await
            {
                tracing::warn!(
                    place = ?self.cap.place,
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
        staged: BlobPutResult,
        default_reason: &'static str,
    ) -> Result<UploadedFileResult, AppError> {
        let state = self.state;
        let cap = &self.cap;
        let mut write_ctx = TxContext::read_write(
            cap.user_id,
            cap.scopes.clone(),
            cap.actor.clone(),
            Some(cap.reason_or(default_reason)),
            state.pools.file_statement_timeout(),
        );
        write_ctx.secret_client.clone_from(&cap.client);
        let result = crate::upload::commit_upload(
            &state.pools,
            &write_ctx,
            CommitUploadParams {
                place: cap.place.clone(),
                filename,
                description: description.unwrap_or_else(|| cap.description.as_str().to_owned()),
                mime_type,
            },
            staged,
            crate::upload::UploadOrigin::Link {
                attempt: self.attempt,
                target: crate::capability::link_target(&cap.place),
            },
        )
        .await?;
        tracing::info!(
            file_id = %result.file_id,
            document_id = ?result.document_id,
            db_role = %cap.db_role,
            mime_type = %result.mime_type,
            size_bytes = result.size_bytes,
            "uploaded file"
        );
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use myctx_core::error::{AppError, ErrorCode};
    use myctx_types::UsernameError;

    use super::is_chargeable_upload_error;
    use crate::error::{UploadError, UploadErrorCode};

    #[test]
    fn multipart_link_charging_excludes_coded_errors_and_charges_client_app_errors() {
        let non_chargeable = [
            UploadError::coded(UploadErrorCode::MultipartUnsupportedStore, "local"),
            UploadError::coded(UploadErrorCode::TooManyOpenUploads, "limit"),
            UploadError::coded(UploadErrorCode::UploadAborted, "aborted"),
            UploadError::coded(UploadErrorCode::ChecksumMismatch, "mismatch"),
            UploadError::App(AppError::Conflict("conflict".into())),
            UploadError::App(AppError::Forbidden("forbidden".into())),
            UploadError::App(AppError::NotFound("missing".into())),
            UploadError::App(AppError::Gone("expired".into())),
            UploadError::App(AppError::ServiceUnavailable("busy".into())),
            UploadError::App(AppError::Internal(anyhow::anyhow!("boom"))),
            UploadError::App(AppError::tool(ErrorCode::QuotaExceeded, "quota")),
        ];
        non_chargeable.into_iter().for_each(|err| {
            assert!(!is_chargeable_upload_error(&err), "{err:?}");
        });

        let chargeable = [
            UploadError::App(AppError::BadRequest("bad".into())),
            UploadError::App(AppError::from(UsernameError::InvalidCharacters)),
            UploadError::App(AppError::PayloadTooLarge("big".into())),
            UploadError::App(AppError::UnsupportedMediaType("mime".into())),
            UploadError::App(AppError::UnprocessableEntity("invalid".into())),
        ];
        chargeable.into_iter().for_each(|err| {
            assert!(is_chargeable_upload_error(&err), "{err:?}");
        });
    }
}
