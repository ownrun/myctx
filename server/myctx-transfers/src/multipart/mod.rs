//! A large file arrives in parts, each in a request of its own. So an upload that broke off can go on.

mod caller;
mod cancel;
mod complete;
mod part;
mod start;
mod status;
mod sweep;

use anyhow::Context as _;
use myctx_blobs::multipart_uploads::{
    CompletedPart, FinishUploadOutcome, MultipartUploadStore, ResumeUploadError, ResumedUpload,
};
use myctx_database::ServiceError;
use myctx_database::transfers::multipart::complete::{JoinedParts, note_joined_parts};
use myctx_database::transfers::multipart::{SavedPart, UploadSession};
use myctx_types::{Sha256Hex, StoreName, UploadUuid};

use crate::FileTransfers;
use crate::error::{TransferError, UploadError, UploadErrorCode};
pub use crate::multipart::caller::MultipartCaller;
pub use crate::multipart::complete::UploadCompletion;
pub use crate::multipart::part::MultipartPartResponse;
pub use crate::multipart::start::{MultipartInitInput, MultipartInitResponse};
pub use crate::multipart::status::MultipartStatusResponse;
pub use crate::multipart::sweep::MultipartSweepStats;

/// The bytes that the storage has of an upload in parts are gone or can never become a file. A link starts only one
/// such upload.
const UPLOAD_LOST: &str = "The storage no longer has this upload. Start a new one. If you used a link, ask for a new link.";

/// The same answer if it never existed and if it belongs to somebody else.
fn no_such_upload() -> TransferError {
    TransferError::NotFound("Upload session not found.".to_string())
}

/// The answer to the person does not depend on it, and the sweeper looks at the upload again.
fn log_unsaved<T>(upload_id: UploadUuid, saved: Result<T, ServiceError>) {
    if let Err(err) = saved {
        tracing::warn!(%upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "failed to record upload state; sweeper will reconcile");
    }
}

/// The SHA-256 that a client expects, from the text that it sent. A blank text is none.
pub fn parse_expected_sha256(raw: Option<&str>) -> Result<Option<Sha256Hex>, TransferError> {
    raw.map(str::trim)
        .filter(|text| !text.is_empty())
        .map(|text| Sha256Hex::try_new(text.to_ascii_lowercase()))
        .transpose()
        .map_err(|_invalid| {
            TransferError::Invalid(
                "Invalid expected_sha256 (expected 64 lowercase hexadecimal characters)."
                    .to_string(),
            )
        })
}

/// The parts of an upload as the store takes them.
fn completed_parts(saved: Vec<SavedPart>) -> Result<Vec<CompletedPart>, TransferError> {
    saved
        .into_iter()
        .map(|part| {
            Ok(CompletedPart {
                part_number: part.part_number,
                etag: part
                    .etag
                    .parse()
                    .context("cannot read the ETag of a part")?,
            })
        })
        .collect()
}

impl FileTransfers {
    /// Whether a new file can be sent in parts, so that a broken upload can go on.
    pub fn accepts_uploads_in_parts(&self) -> bool {
        self.default_multipart_upload_store().is_some()
    }

    /// Effective single-shot upload cutoff in bytes for the current `default_store`.
    pub fn default_upload_cutoff_bytes(&self) -> u64 {
        match self.default_multipart_upload_store() {
            Some(upload_store) => upload_store.cutoff_bytes(),
            None => self.options.upload_cutoff_bytes,
        }
    }

    fn default_multipart_upload_store(&self) -> Option<MultipartUploadStore> {
        let upload_store =
            self.multipart_upload_store(self.registry.as_ref()?.default_store_name())?;
        upload_store.accepts_uploads().then_some(upload_store)
    }

    /// `None` if the settings have no store in S3 with this name.
    fn multipart_upload_store(&self, name: &StoreName) -> Option<MultipartUploadStore> {
        self.registry.as_ref()?.multipart_upload_store(name)
    }

    /// The person only gets to know that the settings changed. The log says what the administrator can put back.
    fn resume_session_upload(
        &self,
        session: &UploadSession,
        require_writable_policy: bool,
    ) -> Result<ResumedUpload, UploadError> {
        let settings_changed = |cause: &str| {
            tracing::warn!(
                upload_id = %session.id,
                store = %session.store_name,
                gen_id = %session.upload.gen_id,
                cause,
                "an upload cannot go on with the settings of its store"
            );
            UploadError::coded(
                UploadErrorCode::GenerationRevoked,
                "The storage settings of the server changed, so this upload cannot go on. Start a new one, or ask your administrator. If you used a link, ask for a new link.",
            )
        };
        let Some(upload_store) = self.multipart_upload_store(&session.store_name) else {
            return Err(settings_changed("the settings have no such store in S3"));
        };
        if require_writable_policy && !upload_store.accepts_uploads() {
            return Err(settings_changed("the store is read-only now"));
        }
        upload_store
            .resume_upload(&session.upload)
            .map_err(|err| match err {
                ResumeUploadError::Internal(err) => err.into(),
                ResumeUploadError::OtherStore
                | ResumeUploadError::OtherPrefix
                | ResumeUploadError::GenerationNotLoaded
                | ResumeUploadError::OtherKey => settings_changed(&err.to_string()),
            })
    }

    /// Lets S3 join the parts of a `completing` upload, and saves what its answer means if it is final.
    ///
    /// `false` for any other answer, and if another attempt was faster.
    async fn finish_in_s3(
        &self,
        session: &UploadSession,
        upload: &ResumedUpload,
        parts: &[CompletedPart],
    ) -> (FinishUploadOutcome, Result<bool, ServiceError>) {
        let outcome = upload.finish(parts).await;
        let joined = match &outcome {
            FinishUploadOutcome::Stored { etag } => JoinedParts::Stored {
                etag: etag.as_ref().map(AsRef::as_ref),
            },
            FinishUploadOutcome::Absent | FinishUploadOutcome::Rejected(_) => JoinedParts::Lost,
            FinishUploadOutcome::Damaged(reason) => {
                tracing::error!(
                    upload_id = %session.id,
                    blob_id = %session.upload.blob_id,
                    s3_key = %session.upload.s3_key,
                    reason = %format!("{reason:#}"),
                    "CRITICAL: the check of a completed S3 object failed; copy the object to inspect it, because gc-blobs deletes it after the grace period"
                );
                JoinedParts::Damaged
            }
            FinishUploadOutcome::Unchecked(_)
            | FinishUploadOutcome::NotFinished(_)
            | FinishUploadOutcome::Uncertain(_) => return (outcome, Ok(false)),
        };
        let saved = note_joined_parts(&self.pools, session.id, joined).await;
        (outcome, saved)
    }
}
