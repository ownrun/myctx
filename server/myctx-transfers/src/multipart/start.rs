//! Start an upload in parts.

use jiff::Timestamp;
use myctx_blobs::multipart_uploads::{MultipartUploadPlan, MultipartUploadStore};
use myctx_database::records::files::place::UploadPlace;
use myctx_database::records::quotas::check_upload;
use myctx_database::transfers::multipart::start::{
    LinkClaim, NewSession, OpenSessionError, UnopenedSession, abort_reserved_session,
    give_up_session, open_session, reserve_session,
};
use myctx_database::transfers::multipart::{
    SessionOfLink, find_session_of_link, note_session_aborted,
};
use myctx_secret::SecretText;
use myctx_types::{
    AuditReason, MimeType, MultipartUploadStatus, RecordText, RecordUuid, Sha256Hex, UploadUuid,
    VersionUuid, format_bytes,
};

use crate::FileTransfers;
use crate::error::{TransferError, UploadError, UploadErrorCode};
use crate::file_type::extract_and_validate_filename;
use crate::links::UploadToken;
use crate::multipart::caller::MultipartCaller;
use crate::options::FileOptions;

/// What a client says about the file before it sends the first part.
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
    pub filename: String,
    pub total_size_bytes: u64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub next_part_number: u32,
    pub expires_at: Timestamp,
}

/// How to split a file of this size into parts, within the limit for one file.
///
/// The table `mcp.blob_uploads` takes at most 10,000 parts, and 5 to 5,119 chunks in each. Change that too if a provider
/// gets other [`S3Limits`](myctx_blobs::options::S3Limits).
fn plan_multipart_upload(
    total_size_bytes: u64,
    options: &FileOptions,
    upload_store: &MultipartUploadStore,
) -> Result<MultipartUploadPlan, TransferError> {
    if total_size_bytes > options.max_blob_bytes {
        return Err(TransferError::TooLarge(format!(
            "File exceeds maximum allowed size of {}.",
            format_bytes(options.max_blob_bytes)
        )));
    }
    Ok(upload_store.plan(total_size_bytes, options.max_part_bytes)?)
}

impl FileTransfers {
    /// A lost init response leaves the holder with only their original link.
    /// Recover the open session by digest, then repeat normal session authorization.
    pub(crate) async fn resume_link_init(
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

    /// Saves the upload as `initializing` with its key, starts it in S3, and opens it for the parts.
    ///
    /// Fails if the person may not write to the place, or has too many open uploads.
    pub async fn init_upload(
        &self,
        caller: &MultipartCaller,
        input: MultipartInitInput,
    ) -> Result<MultipartInitResponse, UploadError> {
        self.init_claimed_upload(caller, input, None).await
    }

    pub(crate) async fn init_claimed_upload(
        &self,
        caller: &MultipartCaller,
        input: MultipartInitInput,
        claim: Option<LinkClaim>,
    ) -> Result<MultipartInitResponse, UploadError> {
        if caller.uses_link() != claim.is_some() {
            return Err(
                TransferError::Conflict("Multipart link requires a current claim.".into()).into(),
            );
        }
        let Some(upload_store) = self.default_multipart_upload_store() else {
            return Err(UploadError::coded(
                UploadErrorCode::MultipartUnsupportedStore,
                "This server does not take uploads in parts. Send the file in one request.",
            ));
        };

        let filename = extract_and_validate_filename(&input.filename)?;
        let description = RecordText::try_entered(input.description.expose().trim())?;
        let declared_mime_type = match input.declared_mime_type.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let norm = MimeType::from_header(raw).map_err(|_invalid| {
                    TransferError::Invalid(
                        "Invalid mime_type format (expected lowercase type/subtype such as application/pdf)."
                            .to_string(),
                    )
                })?;
                Some(norm)
            }
            _ => None,
        };
        let expected_sha256 = input.expected_sha256;
        let actor = if caller.caller.actor().trim().is_empty() {
            "myctx-upload".to_string()
        } else {
            caller.caller.actor().trim().to_string()
        };
        let reason = AuditReason::parse_or_default(Some(&input.reason), "Multipart file upload")?;

        let plan = plan_multipart_upload(input.total_size_bytes, &self.options, &upload_store)?;

        // Live preflight RLS, write permission, vault USAGE, and optional replace_file_id check.
        input
            .place
            .preflight(&self.database, &caller.caller)
            .await?;
        check_upload(
            &self.database,
            &caller.caller,
            &input.place,
            filename.as_str(),
            description.as_ref().expose(),
            input.total_size_bytes,
        )
        .await?;

        let upload_id = UploadUuid::now_v7();
        let file_id = VersionUuid::now_v7();
        let description = input
            .place
            .store_description(description, file_id, &self.keys)?;
        let saved = upload_store.new_upload(&plan)?;

        let ttl = jiff::SignedDuration::try_from(self.options.multipart_session_ttl)
            .unwrap_or(jiff::SignedDuration::from_hours(24));
        let expires_at = Timestamp::now() + ttl;
        let max_open = self.options.max_open_uploads_per_user;

        // Reserve it BEFORE calling S3.
        let new = NewSession {
            id: upload_id,
            file_id,
            actor: &actor,
            place: &input.place,
            capability_token_hash: caller.capability_token_hash,
            store_name: upload_store.store_name(),
            upload: &saved,
            filename: filename.as_str(),
            description: &description,
            declared_mime_type: declared_mime_type.as_ref().map(MimeType::as_str),
            reason: reason.as_str(),
            expected_sha256: expected_sha256.as_ref(),
            expires_at,
        };
        if !reserve_session(&self.pools, &caller.caller, new, max_open).await? {
            return Err(UploadError::coded(
                UploadErrorCode::TooManyOpenUploads,
                format!(
                    "Maximum open multipart uploads ({max_open}) reached; complete or cancel an existing upload first."
                ),
            ));
        }

        // Call S3 CreateMultipartUpload outside any DB transaction.
        let s3_upload_id = match upload_store.start_upload(&saved).await {
            Ok(uid) => uid,
            Err(s3_err) => {
                tracing::error!(
                    upload_id = %upload_id,
                    store = %upload_store.store_name(),
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "S3 CreateMultipartUpload failed during multipart init"
                );
                if let Err(db_err) = abort_reserved_session(&self.pools, upload_id).await {
                    tracing::warn!(
                        upload_id = %upload_id,
                        error = %format!("{:#}", anyhow::Error::from(db_err)),
                        "failed marking initializing upload aborted after S3 CreateMultipartUpload failure"
                    );
                }
                return Err(TransferError::Unavailable(
                    "Object storage failed to initiate multipart upload; please retry.".to_string(),
                )
                .into());
            }
        };

        // Stage outside SQL, then spend the claim and open the session atomically.
        // A lost COMMIT response must not abort an upload that actually opened.
        let (result, commit_sent) =
            match open_session(&self.pools, upload_id, &s3_upload_id, claim).await {
                Ok(true) => (Ok(()), true),
                Ok(false) => (
                    Err(UploadError::coded(
                        UploadErrorCode::UploadAborted,
                        "Upload session was aborted during initialization.",
                    )),
                    false,
                ),
                Err(OpenSessionError::BeforeCommit(err)) => (Err(err.into()), false),
                Err(OpenSessionError::DuringCommit(err)) => (Err(err.into()), true),
            };
        if let Err(error) = result {
            // COMMIT can fail on the wire after PostgreSQL has opened the
            // session. Never abort S3 on an unknown commit outcome.
            match self
                .reconcile_open(upload_id, &upload_store, &saved.s3_key, &s3_upload_id)
                .await
            {
                Ok(true) => {}
                Ok(false) => return Err(error),
                Err(db_err) => {
                    // The caller gets the first error, which says why the upload did not open.
                    tracing::warn!(%upload_id, error = %format!("{:#}", anyhow::Error::from(db_err)), "failed cleaning up after an upload that did not open");
                    // Before COMMIT we know this attempt cannot publish, even
                    // if the database is still unreachable during cleanup.
                    if !commit_sent
                        && let Err(err) = upload_store
                            .abort_upload(&saved.s3_key, &s3_upload_id)
                            .await
                    {
                        tracing::warn!(%upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "failed aborting unopened multipart upload");
                    }
                    return Err(error);
                }
            }
        }

        tracing::info!(
            upload_id = %upload_id,
            file_id = %file_id,
            place = ?input.place,
            store = %upload_store.store_name(),
            total_size_bytes = input.total_size_bytes,
            part_size_bytes = plan.part_size_bytes,
            total_parts = plan.total_parts,
            "initialized durable S3 multipart upload"
        );

        Ok(MultipartInitResponse {
            upload_id,
            version_id: file_id,
            document_id: input.place.attach_to(),
            filename: filename.into_inner(),
            total_size_bytes: input.total_size_bytes,
            part_size_bytes: plan.part_size_bytes,
            total_parts: plan.total_parts,
            next_part_number: 1,
            expires_at,
        })
    }

    /// The conditional update waits for any in-doubt transaction on this
    /// row. A rollback leaves the link reusable immediately. Persist the S3
    /// handle for the sweeper before attempting cleanup outside PostgreSQL.
    async fn reconcile_open(
        &self,
        upload_id: UploadUuid,
        upload_store: &MultipartUploadStore,
        key: &str,
        s3_id: &str,
    ) -> Result<bool, TransferError> {
        let waits = match give_up_session(&self.pools, upload_id, s3_id).await? {
            UnopenedSession::Open => return Ok(true),
            UnopenedSession::Continued => return Ok(false),
            UnopenedSession::Cancel { waits } => waits,
        };
        if let Err(err) = upload_store.abort_upload(key, s3_id).await {
            tracing::warn!(%upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "failed aborting unopened multipart upload");
        } else if waits {
            note_session_aborted(&self.pools, upload_id).await?;
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use anyhow::{Context as _, Result};
    use myctx_database::Caller;
    use myctx_test_stores::TestS3Fixture;
    use myctx_types::{BlobError, EffectiveScopes, UserId};
    use uuid::Uuid;

    use super::*;
    use crate::test_support::test_options;

    #[tokio::test]
    async fn an_upload_in_parts_keeps_to_the_limits_of_the_settings() -> Result<()> {
        let options = test_options();
        let s3 = TestS3Fixture::open_new("test-bucket", "my_s3", "prod", 1024, 5, 0).await?;
        let upload_store = MultipartUploadStore::new(Arc::new(s3.store));
        let empty_file = plan_multipart_upload(0, &options, &upload_store);
        assert!(matches!(
            empty_file,
            Err(TransferError::Store(BlobError::BadRequest(_)))
        ));
        plan_multipart_upload(options.max_blob_bytes, &options, &upload_store)?;
        let large_file = plan_multipart_upload(options.max_blob_bytes + 1, &options, &upload_store);
        assert!(matches!(large_file, Err(TransferError::TooLarge(_))));

        let options = FileOptions {
            max_part_bytes: 4 << 20,
            ..options
        };
        let large_part = plan_multipart_upload(options.max_blob_bytes, &options, &upload_store);
        assert!(matches!(
            large_part,
            Err(TransferError::Store(BlobError::PayloadTooLarge(_)))
        ));
        Ok(())
    }

    #[tokio::test]
    #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
    async fn init_upload_rejects_local_default_store_with_400_coded_error() -> Result<()> {
        let fixture = crate::test_support::local_files()?;
        let svc = &fixture.transfers;
        assert!(!svc.accepts_uploads_in_parts());
        assert_eq!(
            svc.default_upload_cutoff_bytes(),
            test_options().upload_cutoff_bytes
        );

        let caller = MultipartCaller {
            caller: Caller::new(
                UserId::from_non_nil(Uuid::now_v7())?,
                EffectiveScopes::console_full(),
                "console-ui",
            ),
            capability_token_hash: None,
        };
        let err = svc
            .init_upload(
                &caller,
                MultipartInitInput {
                    place: UploadPlace::New {
                        space: None,
                        prefix: myctx_types::RecordPrefix::default(),
                        sensitive: false,
                        attach_to: None,
                        details: Default::default(),
                    },
                    filename: "video.mp4".to_string(),
                    description: "".into(),
                    declared_mime_type: None,
                    total_size_bytes: 20 * 1_048_576,
                    expected_sha256: None,
                    reason: String::new(),
                },
            )
            .await
            .err()
            .context("local store must reject multipart init")?;
        assert!(matches!(
            err,
            UploadError::Coded {
                code: UploadErrorCode::MultipartUnsupportedStore,
                ..
            }
        ));

        Ok(())
    }
}
