//! An upload through a link: who may use the link, until when, and what uses it up.

use std::time::Duration;

use myctx_caller::ServiceError;
use myctx_database::records::files::contents::{NewContents, UploadedFileResult};
use myctx_database::transfers::links::{LinkAttempt, claim_link, release_attempt, renew_attempt};
use myctx_database::transfers::multipart::start::LinkClaim;
use myctx_database::transfers::publish::publish_upload;
use myctx_secret::SecretText;
use myctx_types::RecordText;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::UploadError;
use crate::links::UploadLink;
use crate::{
    FileTransfers, MultipartCaller, MultipartInitInput, MultipartInitResponse, Staged, UploadState,
    UploadToken, parse_expected_sha256,
};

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
    transfers: &'a FileTransfers,
    attempt: LinkAttempt,
    link: UploadLink,
}

impl FileTransfers {
    pub async fn reserve_upload(
        &self,
        token: &UploadToken,
    ) -> Result<ReservedUpload<'_>, ServiceError> {
        let link =
            self.links().get_upload(token).await?.ok_or_else(|| {
                ServiceError::NotFound("Upload link is invalid or expired.".into())
            })?;
        self.claim_upload(token, link).await
    }

    async fn claim_upload(
        &self,
        token: &UploadToken,
        link: UploadLink,
    ) -> Result<ReservedUpload<'_>, ServiceError> {
        match link.state {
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
        let attempt = claim_link(&self.pools, token.hash()).await?;
        Ok(ReservedUpload {
            transfers: self,
            attempt: attempt.ok_or_else(|| {
                ServiceError::Conflict("Upload link is in use or already spent.".into())
            })?,
            link,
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
            | Some(UploadLink {
                state: UploadState::Multipart,
                ..
            }) => {
                return self.resume_link_init(token, declaration).await;
            }
            Some(link) => self.claim_upload(token, link).await?,
        };
        let link = reservation.link();
        let caller = MultipartCaller {
            caller: link.caller.clone(),
            capability_token_hash: Some(token.hash()),
        };
        let reason = link.reason_or("Multipart capability upload");
        // The page sends an empty one if the person wrote nothing.
        let description = req
            .description
            .filter(|text| !text.trim().is_empty())
            .map_or_else(|| link.description.as_ref().clone(), SecretText::from);

        // Any failure after the claim must happen inside `run_multipart`, which releases the link.
        reservation
            .run_multipart(async {
                self.init_claimed_upload(
                    &caller,
                    MultipartInitInput {
                        place: link.place.clone(),
                        filename: req.filename,
                        description,
                        declared_mime_type: req.mime_type,
                        total_size_bytes: req.total_size_bytes,
                        expected_sha256: parse_expected_sha256(req.expected_sha256.as_deref())?,
                        reason,
                    },
                    Some(LinkClaim {
                        token: token.hash(),
                        attempt: reservation.attempt,
                        declaration,
                    }),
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
        let pools = &self.transfers.pools;
        // A renewal can wait for the publication transaction to release the
        // link row. Keep polling the action so it can actually commit.
        let renew = async {
            loop {
                tokio::time::sleep(Duration::from_secs(20)).await;
                if !made_progress() {
                    continue;
                }
                if !renew_attempt(pools, self.attempt).await? {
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
            if let Err(release_err) = release_attempt(pools, self.attempt, charge).await {
                tracing::warn!(
                    place = ?self.link.place,
                    error = %format!("{:#}", anyhow::Error::from(release_err)),
                    "failed to release upload link claim; its lease will expire"
                );
            }
        }
        result
    }

    pub fn link(&self) -> &UploadLink {
        &self.link
    }

    pub async fn publish(
        &self,
        filename: String,
        description: Option<RecordText>,
        mime_type: String,
        Staged(blob): Staged,
        default_reason: &'static str,
    ) -> Result<UploadedFileResult, ServiceError> {
        let link = &self.link;
        let result = publish_upload(
            &self.transfers.pools,
            &self.transfers.keys,
            &link.caller.with_reason(link.reason_or(default_reason)),
            NewContents {
                place: link.place.clone(),
                filename,
                description: description
                    .filter(|text| !text.as_ref().expose().trim().is_empty())
                    .unwrap_or_else(|| link.description.clone()),
                mime_type,
            },
            blob,
            Some(self.attempt),
        )
        .await?;
        tracing::info!(
            file_id = %result.file_id,
            document_id = ?result.document_id,
            db_role = %link.db_role,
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

    use crate::error::{UploadError, UploadErrorCode};
    use crate::link_uploads::is_chargeable_upload_error;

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
