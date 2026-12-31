use std::sync::Arc;
use std::time::Duration;

use myctx_blobs::{BlobStore, StoreRegistry};
use myctx_caller::ServiceError;
use myctx_records::files::contents::{NewContents, UploadedFileResult};
use myctx_records::signals::Signals;
use myctx_secret::SecretText;
use myctx_transactions::Keys;
use myctx_transactions::db::DbPools;
use myctx_transactions::from_sqlx;
use myctx_types::RecordText;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::UploadError;
use crate::options::FileOptions;
use crate::{
    FileLinks, FileStore, FileTransfers, MultipartCaller, MultipartInitInput,
    MultipartInitResponse, Staged, UploadCap, UploadState, UploadToken,
};

/// File services shared by link redemption and uploads.
#[derive(Clone)]
pub struct FilesState {
    pools: DbPools,
    pub transfers: Arc<FileTransfers>,
}

impl FilesState {
    pub fn links(&self) -> FileLinks<'_> {
        self.transfers.links()
    }

    pub fn new(
        options: Arc<FileOptions>,
        pools: DbPools,
        keys: Keys,
        signals: Signals,
        blobs: Arc<dyn BlobStore>,
    ) -> Self {
        let transfers = Arc::new(FileTransfers::new(
            options,
            pools.clone(),
            keys,
            signals,
            FileStore::new(blobs),
        ));
        Self { pools, transfers }
    }

    /// Construct `FilesState` backed by a concrete [`StoreRegistry`] so `/u/{tok}/multipart/*`,
    /// progressive chunked browser uploads, and per-operation `LocalEncrypted` write locks are
    /// enabled automatically.
    pub fn with_registry(
        options: Arc<FileOptions>,
        pools: DbPools,
        keys: Keys,
        signals: Signals,
        registry: Arc<StoreRegistry>,
    ) -> Self {
        let transfers = Arc::new(FileTransfers::with_registry(
            options,
            pools.clone(),
            keys,
            signals,
            registry,
        ));
        Self { pools, transfers }
    }
}

/// Not `Debug`, because the description can be sensitive.
#[derive(Deserialize, Serialize)]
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
    pub async fn reserve_upload(
        &self,
        token: &UploadToken,
    ) -> Result<ReservedUpload<'_>, ServiceError> {
        let cap =
            self.links().get_upload(token).await?.ok_or_else(|| {
                ServiceError::NotFound("Upload link is invalid or expired.".into())
            })?;
        self.claim_upload(token, cap).await
    }

    async fn claim_upload(
        &self,
        token: &UploadToken,
        cap: UploadCap,
    ) -> Result<ReservedUpload<'_>, ServiceError> {
        match cap.state {
            UploadState::Consumed => {
                return Err(ServiceError::Conflict(
                    "This upload was already published.".into(),
                ));
            }
            UploadState::Multipart => {
                return Err(ServiceError::Conflict(
                    "This link already started a multipart upload.".into(),
                ));
            }
            UploadState::Exhausted => {
                return Err(ServiceError::Conflict(
                    "Upload retry limit reached. Request a new link.".into(),
                ));
            }
            UploadState::Idle { .. } | UploadState::InFlight { .. } => {}
        }
        let attempt: Option<Uuid> = sqlx::query_scalar("SELECT mcp.claim_upload($1)")
            .bind(token.hash().to_bytes())
            .fetch_one(self.pools.system())
            .await
            .map_err(from_sqlx)?;
        Ok(ReservedUpload {
            state: self,
            attempt: attempt.ok_or_else(|| {
                ServiceError::Conflict("Upload link is in use or already spent.".into())
            })?,
            cap,
        })
    }

    pub async fn init_link_upload(
        &self,
        token: &UploadToken,
        req: LinkMultipartInput,
    ) -> Result<MultipartInitResponse, UploadError> {
        // PostgreSQL keeps this. The token, which it does not know, keeps others from guessing a short description.
        let declaration: [u8; 32] = Sha256::new()
            .chain_update(token.as_ref().expose())
            .chain_update(serde_json::to_vec(&req).map_err(|e| ServiceError::Internal(e.into()))?)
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
            caller: cap.caller.clone(),
            username: cap.db_role.clone(),
            capability_token_hash: Some(token.hash()),
        };
        let reason = cap.reason_or("Multipart capability upload");
        // The page sends an empty one if the person wrote nothing.
        let description = req
            .description
            .filter(|text| !text.trim().is_empty())
            .map_or_else(|| cap.description.as_ref().clone(), SecretText::from);

        // Any failure after the claim must happen inside `run_multipart`, which releases the link.
        reservation
            .run_multipart(async {
                let expected_sha256 = match req.expected_sha256.as_deref() {
                    Some(raw) if !raw.trim().is_empty() => {
                        let norm = raw.trim().to_ascii_lowercase();
                        let sha = myctx_types::Sha256Hex::try_new(&norm).map_err(
                            |_invalid| {
                                ServiceError::Invalid(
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

fn is_chargeable_app_error(err: &ServiceError) -> bool {
    matches!(
        err,
        ServiceError::Invalid(_)
            | ServiceError::Validation(_)
            | ServiceError::TooLarge(_)
            | ServiceError::WrongFileType(_)
            | ServiceError::Unusable(_)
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
        action: impl Future<Output = Result<T, ServiceError>>,
    ) -> impl Future<Output = Result<T, ServiceError>> {
        self.run_with_progress(action, || false)
    }

    pub fn run_with_progress<T>(
        &self,
        action: impl Future<Output = Result<T, ServiceError>>,
        made_progress: impl FnMut() -> bool,
    ) -> impl Future<Output = Result<T, ServiceError>> {
        self.run_with_progress_inner(action, made_progress, is_chargeable_app_error)
    }

    fn run_multipart<T>(
        &self,
        action: impl Future<Output = Result<T, UploadError>>,
    ) -> impl Future<Output = Result<T, UploadError>> {
        self.run_with_progress_inner(action, || false, is_chargeable_upload_error)
    }

    async fn run_with_progress_inner<T, E>(
        &self,
        action: impl Future<Output = Result<T, E>>,
        mut made_progress: impl FnMut() -> bool,
        is_chargeable: impl FnOnce(&E) -> bool,
    ) -> Result<T, E>
    where
        E: From<ServiceError>,
    {
        tokio::pin!(action);
        let db = self.state.pools.system();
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
                    .fetch_one(db)
                    .await
                    .map_err(from_sqlx)?;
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
                .execute(db)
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
        description: Option<RecordText>,
        mime_type: String,
        staged: Staged,
        default_reason: &'static str,
    ) -> Result<UploadedFileResult, ServiceError> {
        let state = self.state;
        let cap = &self.cap;
        let result = crate::upload::commit_upload(
            &state.pools,
            &state.transfers.keys,
            &state.transfers.signals,
            &cap.caller.with_reason(cap.reason_or(default_reason)),
            NewContents {
                place: cap.place.clone(),
                filename,
                description: description
                    .filter(|text| !text.as_ref().expose().trim().is_empty())
                    .unwrap_or_else(|| cap.description.clone()),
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
    use myctx_caller::{ErrorCode, ServiceError};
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
            UploadError::App(ServiceError::Conflict("conflict".into())),
            UploadError::App(ServiceError::NotAllowed("forbidden".into())),
            UploadError::App(ServiceError::NotFound("missing".into())),
            UploadError::App(ServiceError::Ended("expired".into())),
            UploadError::App(ServiceError::Unavailable("busy".into())),
            UploadError::App(ServiceError::Internal(anyhow::anyhow!("boom"))),
            UploadError::App(ServiceError::tool(ErrorCode::QuotaExceeded, "quota")),
        ];
        non_chargeable.into_iter().for_each(|err| {
            assert!(!is_chargeable_upload_error(&err), "{err:?}");
        });

        let chargeable = [
            UploadError::App(ServiceError::Invalid("bad".into())),
            UploadError::App(ServiceError::from(UsernameError::InvalidCharacters)),
            UploadError::App(ServiceError::TooLarge("big".into())),
            UploadError::App(ServiceError::WrongFileType("mime".into())),
            UploadError::App(ServiceError::Unusable("invalid".into())),
        ];
        chargeable.into_iter().for_each(|err| {
            assert!(is_chargeable_upload_error(&err), "{err:?}");
        });
    }
}
