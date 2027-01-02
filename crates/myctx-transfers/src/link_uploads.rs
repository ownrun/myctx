//! An upload through a link: who may use the link, until when, and what uses it up.

use std::time::Duration;

use jiff::Timestamp;
use myctx_database::ServiceError;
use myctx_database::records::files::contents::{NewContents, UploadedFileResult};
use myctx_database::records::files::place::{UploadPlace, UploadReaders};
use myctx_database::transfers::links::{LinkAttempt, claim_link, release_attempt, renew_attempt};
use myctx_database::transfers::multipart::start::LinkClaim;
use myctx_database::transfers::multipart::{SessionOfLink, find_session_of_link};
use myctx_database::transfers::publish::publish_upload;
use myctx_secret::SecretText;
use myctx_types::{BlobError, MultipartUploadStatus, RecordText};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{TransferError, UploadError};
use crate::links::UploadLink;
use crate::{
    FileTransfers, IncomingFile, MultipartCaller, MultipartInitInput, MultipartInitResponse,
    ReceivedFile, Staged, UploadState, UploadToken, parse_expected_sha256,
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

/// What somebody with a link must know before they choose a file. They did not choose its place.
#[derive(Debug, PartialEq, Eq)]
pub struct UploadOffer {
    /// It becomes a new version of a file that exists.
    pub replaces: bool,
    pub readers: UploadReaders,
    pub expires_at: Timestamp,
}

/// Why a link takes no file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoUpload {
    /// There is no such link, or it has expired.
    Unknown,
    Published,
    StartedInParts,
    NoRetriesLeft,
    /// The document or file is gone, or the person who made the link may not upload there any more.
    PlaceGone,
}

/// An exclusive claim. Only successful publication or multipart initialization consumes it.
pub struct ReservedUpload<'a> {
    transfers: &'a FileTransfers,
    attempt: LinkAttempt,
    link: UploadLink,
}

impl FileTransfers {
    /// Whether a link still takes a file, and who can open the file then. It does not claim the link.
    pub async fn upload_offer(
        &self,
        token: &UploadToken,
    ) -> Result<Result<UploadOffer, NoUpload>, ServiceError> {
        let Some(link) = self.links().get_upload(token).await? else {
            return Ok(Err(NoUpload::Unknown));
        };
        match link.state {
            UploadState::Consumed => return Ok(Err(NoUpload::Published)),
            UploadState::Multipart => return Ok(Err(NoUpload::StartedInParts)),
            UploadState::Exhausted => return Ok(Err(NoUpload::NoRetriesLeft)),
            UploadState::Idle { .. } | UploadState::InFlight { .. } => {}
        }
        let readers = match link.place.preflight(&self.database, &link.caller).await {
            Ok(()) => link.place.readers(&self.database, &link.caller).await,
            Err(err) => Err(err),
        };
        match readers {
            Ok(readers) => Ok(Ok(UploadOffer {
                replaces: matches!(link.place, UploadPlace::Replace { .. }),
                readers,
                expires_at: link.expires_at,
            })),
            Err(ServiceError::NotFound(_)) => Ok(Err(NoUpload::PlaceGone)),
            Err(err) => Err(err),
        }
    }

    pub async fn reserve_upload(
        &self,
        token: &UploadToken,
    ) -> Result<ReservedUpload<'_>, TransferError> {
        let link =
            self.links().get_upload(token).await?.ok_or_else(|| {
                TransferError::NotFound("Upload link is invalid or expired.".into())
            })?;
        self.claim_upload(token, link).await
    }

    async fn claim_upload(
        &self,
        token: &UploadToken,
        link: UploadLink,
    ) -> Result<ReservedUpload<'_>, TransferError> {
        match link.state {
            UploadState::Consumed => {
                return Err(TransferError::Conflict(
                    "This upload was already published.".into(),
                ));
            }
            UploadState::Multipart => {
                return Err(TransferError::Conflict(
                    "This link already started a multipart upload.".into(),
                ));
            }
            UploadState::Exhausted => {
                return Err(TransferError::Conflict(
                    "Upload retry limit reached. Request a new link.".into(),
                ));
            }
            UploadState::Idle { .. } | UploadState::InFlight { .. } => {}
        }
        let attempt = claim_link(&self.pools, token.hash()).await?;
        Ok(ReservedUpload {
            transfers: self,
            attempt: attempt.ok_or_else(|| {
                TransferError::Conflict("Upload link is in use or already spent.".into())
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
            .chain_update(serde_json::to_vec(&req).map_err(|e| TransferError::Internal(e.into()))?)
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

    /// A lost init response leaves the holder with only their original link.
    /// Recover the open session by digest, then repeat normal session authorization.
    async fn resume_link_init(
        &self,
        token: &UploadToken,
        declaration: [u8; 32],
    ) -> Result<MultipartInitResponse, UploadError> {
        let SessionOfLink {
            id,
            declaration: declared,
        } = find_session_of_link(&self.pools, token.hash())
            .await?
            .ok_or_else(|| TransferError::NotFound("Upload link is invalid or expired.".into()))?;
        let caller = self.caller_of_link(token, id).await?;
        let status = self.get_status(&caller, id).await?;
        if declared.as_deref() != Some(declaration.as_slice())
            || status.status != MultipartUploadStatus::Open
        {
            return Err(TransferError::Conflict(
                "The link already opened a different upload.".into(),
            )
            .into());
        }
        Ok(MultipartInitResponse {
            upload_id: id,
            version_id: status.version_id,
            document_id: status.document_id,
            filename: status.filename,
            total_size_bytes: status.total_size_bytes,
            part_size_bytes: status.part_size_bytes,
            total_parts: status.total_parts,
            next_part_number: status.next_part_number,
            expires_at: status.expires_at,
        })
    }
}

fn is_chargeable_transfer_error(err: &TransferError) -> bool {
    match err {
        TransferError::Invalid(_)
        | TransferError::TooLarge(_)
        | TransferError::WrongFileType(_) => true,
        TransferError::Database(err) => matches!(
            err,
            ServiceError::Invalid(_)
                | ServiceError::Validation(_)
                | ServiceError::TooLarge(_)
                | ServiceError::Unusable(_)
        ),
        TransferError::Store(err) => match err {
            BlobError::BadRequest(_) | BlobError::PayloadTooLarge(_) => true,
            BlobError::Forbidden(_)
            | BlobError::NotFound(_)
            | BlobError::Io(_)
            | BlobError::Internal(_) => false,
        },
        TransferError::Interrupted(_)
        | TransferError::NotFound(_)
        | TransferError::Ended(_)
        | TransferError::Conflict(_)
        | TransferError::LimitReached(_)
        | TransferError::Unavailable(_)
        | TransferError::Internal(_) => false,
    }
}

fn is_chargeable_upload_error(err: &UploadError) -> bool {
    match err {
        UploadError::Coded { .. } => false,
        UploadError::Transfer(err) => is_chargeable_transfer_error(err),
    }
}

/// Run an upload. Every 20 seconds, call `renew` if bytes came since it last succeeded, until it says `false`. The claim
/// of a link lasts for a minute.
async fn run_while_renewing<T, R>(
    action: impl Future<Output = T>,
    mut made_progress: impl FnMut() -> bool,
    mut renew: impl FnMut() -> R,
) -> T
where
    R: Future<Output = Result<bool, ServiceError>>,
{
    tokio::pin!(action);
    // A renewal can wait for the publication transaction to release the
    // link row. Keep polling the action so it can actually commit.
    let renewing = async {
        let mut due = false;
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            // `made_progress` forgets what it has told, so a renewal that failed stays due.
            due |= made_progress();
            if !due {
                continue;
            }
            match renew().await {
                Ok(true) => due = false,
                Ok(false) => return,
                // The claim may still hold at the next renewal. If not, the publication finds out.
                Err(err) => tracing::warn!(
                    error = %format!("{:#}", anyhow::Error::from(err)),
                    "cannot renew the claim of an upload link; trying again"
                ),
            }
        }
    };
    tokio::select! {
        result = &mut action => result,
        // Publication may already be committing. Its transactional
        // check decides whether this attempt still owns the link.
        () = renewing => action.await,
    }
}

impl ReservedUpload<'_> {
    /// Cancellation leaves a bounded database lease. No asynchronous work in Drop.
    pub fn run<T>(
        &self,
        action: impl Future<Output = Result<T, TransferError>>,
    ) -> impl Future<Output = Result<T, TransferError>> {
        self.run_with_progress(action, || false)
    }

    pub fn run_with_progress<T>(
        &self,
        action: impl Future<Output = Result<T, TransferError>>,
        made_progress: impl FnMut() -> bool,
    ) -> impl Future<Output = Result<T, TransferError>> {
        self.run_with_progress_inner(action, made_progress, is_chargeable_transfer_error)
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
        made_progress: impl FnMut() -> bool,
        is_chargeable: impl FnOnce(&E) -> bool,
    ) -> Result<T, E> {
        let pools = &self.transfers.pools;
        let renew = || renew_attempt(pools, self.attempt);
        let result = run_while_renewing(std::pin::pin!(action), made_progress, renew).await;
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

    /// As [`FileTransfers::begin_upload`], and before it check again that the link may still upload to its place.
    pub async fn begin_upload(&self) -> Result<IncomingFile<'_>, TransferError> {
        let UploadLink { place, caller, .. } = &self.link;
        place.preflight(&self.transfers.database, caller).await?;
        self.transfers.begin_upload(caller, place).await
    }

    /// As [`FileTransfers::publish`]. Only this uses up the link.
    pub async fn publish(
        &self,
        file: ReceivedFile,
        description: Option<RecordText>,
        default_reason: &'static str,
    ) -> Result<UploadedFileResult, TransferError> {
        let ReceivedFile {
            filename,
            mime_type,
            staged: Staged(blob),
            _slot,
        } = file;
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
    use myctx_database::ErrorCode;
    use myctx_types::UsernameError;

    use super::*;
    use crate::error::UploadErrorCode;

    #[tokio::test(start_paused = true)]
    async fn an_upload_goes_on_if_its_claim_cannot_be_renewed_once() {
        let upload = async {
            tokio::time::sleep(Duration::from_secs(110)).await;
            "saved"
        };
        // No bytes come between the renewal that fails and the next one.
        let mut progress = [true, false, false, true].into_iter();
        let mut answers = [
            Err(ServiceError::Unavailable("test".into())),
            Ok(true),
            Ok(false),
        ]
        .into_iter();
        let start = tokio::time::Instant::now();
        let mut asked = Vec::new();
        let saved = run_while_renewing(
            upload,
            || progress.next().unwrap_or(true),
            || {
                asked.push(start.elapsed().as_secs());
                std::future::ready(answers.next().unwrap_or(Ok(true)))
            },
        );
        assert_eq!(saved.await, "saved");
        // Nobody asks again after the claim has ended.
        assert_eq!(asked, [20, 40, 80]);
    }

    #[test]
    fn only_what_the_client_sent_wrong_uses_up_an_attempt_of_the_link() {
        let text = || "test".to_owned();
        let cause = || anyhow::anyhow!("test");
        let stays = [
            UploadError::coded(UploadErrorCode::MultipartUnsupportedStore, "test"),
            UploadError::coded(UploadErrorCode::TooManyOpenUploads, "test"),
            UploadError::coded(UploadErrorCode::UploadAborted, "test"),
            UploadError::coded(UploadErrorCode::ChecksumMismatch, "test"),
            TransferError::Interrupted(text()).into(),
            TransferError::NotFound(text()).into(),
            TransferError::Ended(text()).into(),
            TransferError::Conflict(text()).into(),
            TransferError::LimitReached(text()).into(),
            TransferError::Unavailable(text()).into(),
            TransferError::Internal(cause()).into(),
            BlobError::Forbidden(text()).into(),
            BlobError::NotFound(text()).into(),
            BlobError::Io(std::io::Error::other("test")).into(),
            BlobError::Internal(cause()).into(),
            ServiceError::NotAllowed(text()).into(),
            ServiceError::NotFound(text()).into(),
            ServiceError::Conflict(text()).into(),
            ServiceError::LimitReached(text()).into(),
            ServiceError::Unavailable(text()).into(),
            ServiceError::Internal(cause()).into(),
            ServiceError::tool(ErrorCode::QuotaExceeded, "test").into(),
            ServiceError::tool(ErrorCode::InvalidInput, "test").into(),
        ];
        let counts = [
            TransferError::Invalid(text()).into(),
            TransferError::TooLarge(text()).into(),
            TransferError::WrongFileType(text()).into(),
            BlobError::BadRequest(text()).into(),
            BlobError::PayloadTooLarge(text()).into(),
            ServiceError::Invalid(text()).into(),
            ServiceError::from(UsernameError::InvalidCharacters).into(),
            ServiceError::TooLarge(text()).into(),
            ServiceError::Unusable(text()).into(),
        ];
        stays
            .iter()
            .for_each(|err| assert!(!is_chargeable_upload_error(err), "{err:?}"));
        counts
            .iter()
            .for_each(|err| assert!(is_chargeable_upload_error(err), "{err:?}"));
    }
}
