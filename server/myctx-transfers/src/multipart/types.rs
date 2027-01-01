use anyhow::Context as _;
use jiff::Timestamp;
use myctx_blobs::multipart_uploads::{CompletedPart, MultipartUploadPlan, MultipartUploadStore};
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_database::records::files::place::UploadPlace;
use myctx_database::transfers::multipart::SavedPart;
use myctx_secret::SecretText;
use myctx_types::{
    MultipartUploadStatus, RecordUuid, Sha256Hex, StoreName, TokenHash, UploadUuid, UserId,
    Username, VersionUuid,
};

use crate::error::{UploadError, UploadErrorCode};
use crate::options::FileOptions;
use crate::security::format_bytes;

/// Authenticated caller identity for resumable multipart upload operations.
///
/// Reused by both `/u/{tok}/multipart/*` (`myctx-transfers`) and
/// `/api/content/files/multipart/*` (`myctx-web-server`).
#[derive(Debug, Clone)]
pub struct MultipartCaller {
    pub caller: Caller,
    pub username: Username,
    pub capability_token_hash: Option<TokenHash>,
}

impl MultipartCaller {
    /// Returns `true` when this request is authenticated via a `/u/{tok}` capability link.
    pub fn is_capability_link(&self) -> bool {
        self.capability_token_hash.is_some()
    }

    /// Refuses the upload of another person or link. A link also ends with its upload, but a signed-in person can
    /// still see or cancel one that has expired.
    pub(crate) fn check_owns(
        &self,
        user_id: UserId,
        link: Option<TokenHash>,
        is_expired: bool,
    ) -> Result<(), ServiceError> {
        if user_id != self.caller.user_id()
            || (self.is_capability_link() && link != self.capability_token_hash)
        {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        }
        if self.is_capability_link() && is_expired {
            return Err(ServiceError::Ended(
                "Upload session has expired.".to_string(),
            ));
        }
        Ok(())
    }
}

/// Input parameters for initiating a resumable S3 multipart upload session (`POST .../multipart/init`).
#[derive(Debug, Clone)]
pub struct MultipartInitInput {
    pub place: UploadPlace,
    pub filename: String,
    /// Checked by [`init_upload`](crate::FileTransfers::init_upload).
    pub description: SecretText,
    pub declared_mime_type: Option<String>,
    pub total_size_bytes: u64,
    pub expected_sha256: Option<Sha256Hex>,
    pub reason: String,
}

/// A new multipart upload.
#[derive(Debug, Clone)]
pub struct MultipartInitResponse {
    pub upload_id: UploadUuid,
    /// The version that the upload will become.
    pub version_id: VersionUuid,
    pub document_id: Option<RecordUuid>,
    pub store_name: StoreName,
    pub filename: String,
    pub total_size_bytes: u64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub chunks_per_part: u32,
    pub next_part_number: u32,
    pub expires_at: Timestamp,
}

/// Progress after one part was saved.
#[derive(Debug, Clone)]
pub struct MultipartPartResponse {
    pub upload_id: UploadUuid,
    pub part_number: u32,
    pub next_part_number: u32,
    pub total_parts: u32,
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub uploaded_bytes: u64,
    pub total_size_bytes: u64,
    pub complete_ready: bool,
    pub resolved_mime_type: Option<String>,
}

/// Progress and state of a multipart upload.
#[derive(Debug, Clone)]
pub struct MultipartStatusResponse {
    pub upload_id: UploadUuid,
    /// The version that the upload will become.
    pub version_id: VersionUuid,
    pub document_id: Option<RecordUuid>,
    pub store_name: StoreName,
    pub filename: String,
    pub status: MultipartUploadStatus,
    pub total_size_bytes: u64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub next_part_number: u32,
    pub uploaded_bytes: u64,
    pub in_flight_part: Option<u32>,
    pub complete_ready: bool,
    pub resolved_mime_type: Option<String>,
    pub computed_sha256: Option<Sha256Hex>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Counters reported by a single execution of [`crate::FileTransfers::run_sweeper_once`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartSweepStats {
    pub initializing_aborted: u64,
    pub open_expired: u64,
    pub completing_reconciled_committed: u64,
    pub completing_aborted: u64,
    pub completing_quarantined: u64,
    pub object_committed_published: u64,
    pub object_committed_expired_to_abort: u64,
    pub abort_requested_finalized: u64,
    pub abort_requested_deferred: u64,
    pub terminal_pruned: u64,
}

/// How to split a file of this size into parts, within the limit for one file.
///
/// The table `mcp.blob_uploads` takes at most 10,000 parts, and 5 to 5,119 chunks in each. Change that too if a provider
/// gets other [`S3Limits`](myctx_blobs::options::S3Limits).
pub(crate) fn plan_multipart_upload(
    total_size_bytes: u64,
    options: &FileOptions,
    upload_store: &MultipartUploadStore,
) -> Result<MultipartUploadPlan, ServiceError> {
    if total_size_bytes > options.max_blob_bytes {
        return Err(ServiceError::TooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(options.max_blob_bytes)
        )));
    }
    Ok(upload_store.plan(total_size_bytes, options.max_proxied_chunks_per_part)?)
}

/// The parts of an upload as the store takes them.
pub fn completed_parts(saved: Vec<SavedPart>) -> Result<Vec<CompletedPart>, ServiceError> {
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

pub fn storage_part_error(upload_gone: bool) -> UploadError {
    if upload_gone {
        UploadError::coded(
            UploadErrorCode::UploadAborted,
            "Underlying S3 multipart upload no longer exists.",
        )
    } else {
        ServiceError::Unavailable(
            "Object storage error while uploading part; please retry this part.".to_string(),
        )
        .into()
    }
}

/// Classify whether an error while publishing is a definite business rejection
/// (safe to transition `object_committed -> abort_requested` under advisory lock after verifying
/// `mcp.check_file_published == false`) vs an uncertain/transient DB error (MUST preserve
/// `object_committed` and NEVER delete the S3 object!). An approval that ended is not definite: the person can give
/// another one before the session expires.
pub fn is_definite_business_rejection(err: &UploadError) -> bool {
    match err {
        UploadError::Coded { .. } => true,
        UploadError::App(app_err) => match app_err {
            ServiceError::Validation(_)
            | ServiceError::Invalid(_)
            | ServiceError::NotSignedIn(_)
            | ServiceError::NotAllowed(_)
            | ServiceError::NotFound(_)
            | ServiceError::Ended(_)
            | ServiceError::Conflict(_)
            | ServiceError::TooLarge(_)
            | ServiceError::WrongFileType(_)
            | ServiceError::Unusable(_) => true,
            ServiceError::Tool { code, .. } => is_final(*code),
            ServiceError::LimitReached(_)
            | ServiceError::ConnectedAccountFailed(_)
            | ServiceError::Unavailable(_)
            | ServiceError::Database(_)
            | ServiceError::Io(_)
            | ServiceError::Internal(_) => false,
        },
    }
}

/// Whether trying again cannot help. The stored contents of the upload are deleted then, so a new code needs a decision
/// here.
fn is_final(code: ErrorCode) -> bool {
    match code {
        ErrorCode::NotFound
        | ErrorCode::SpaceAccessDenied
        | ErrorCode::VaultAccessDenied
        | ErrorCode::WriteAccessDenied
        | ErrorCode::OwnerAccessRequired
        | ErrorCode::CannotModifyCoOwner
        | ErrorCode::LastOwnerProtected
        | ErrorCode::UserDisabled
        | ErrorCode::InsufficientScope
        | ErrorCode::FreshAuthRequired
        | ErrorCode::EligibilityRecheckRequired
        | ErrorCode::InviteInvalidOrExpired
        | ErrorCode::InviteIssuerMismatch
        | ErrorCode::InviteEmailMismatch
        | ErrorCode::InviteLimitExceeded
        | ErrorCode::QuotaExceeded
        | ErrorCode::IdentityAlreadyLinked
        | ErrorCode::VerifiedEmailExists
        | ErrorCode::LastIdentityProtected
        | ErrorCode::VersionConflict
        | ErrorCode::RecordArchived
        | ErrorCode::ExternalKeyConflict
        | ErrorCode::AccountNotAllowed
        | ErrorCode::RequestDenied
        | ErrorCode::TooManyRequests
        | ErrorCode::InvalidInput => true,
        ErrorCode::QueryTimeout
        | ErrorCode::LockTimeout
        | ErrorCode::InternalError
        | ErrorCode::ApprovalRequired
        | ErrorCode::PersonRequired => false,
    }
}
