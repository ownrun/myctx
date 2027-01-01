//! How far is an upload in parts?

use jiff::Timestamp;
use myctx_caller::ServiceError;
use myctx_database::transfers::multipart::find_session;
use myctx_types::{MultipartUploadStatus, RecordUuid, Sha256Hex, UploadUuid, VersionUuid};

use crate::FileTransfers;
use crate::multipart::caller::MultipartCaller;

/// Progress and state of a multipart upload.
#[derive(Debug, Clone)]
pub struct MultipartStatusResponse {
    pub upload_id: UploadUuid,
    /// The version that the upload will become.
    pub version_id: VersionUuid,
    pub document_id: Option<RecordUuid>,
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
    pub expires_at: Timestamp,
}

impl FileTransfers {
    /// 3. `GET .../multipart/{upload_id}/status`: live authz + current session state and cursor.
    pub async fn get_status(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<MultipartStatusResponse, ServiceError> {
        let access = self.load_session_access(caller, upload_id).await?;
        // The person who made the upload sees how it ended, whatever happened to the place.
        if !access.status.is_terminal() && !access.is_published {
            access
                .place
                .preflight(&self.database, &caller.caller)
                .await?;
        }

        let Some(session) = find_session(&self.pools, upload_id).await? else {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        };
        caller.check_owns(
            session.user_id,
            session.capability_token_hash,
            session.is_expired,
        )?;

        let total_size_bytes = session.upload.total_size_bytes;
        let part_size_bytes = session.upload.part_size_bytes;
        let total_parts = session.upload.total_parts;
        let next_part_number = session.next_part_number;
        let uploaded_bytes = session.uploaded_bytes();
        let active_in_flight = if session.lease_active {
            session.in_flight_part.and_then(|p| u32::try_from(p).ok())
        } else {
            None
        };

        Ok(MultipartStatusResponse {
            upload_id: session.id,
            version_id: session.version_id,
            document_id: session.place.attach_to(),
            filename: session.filename,
            status: session.status,
            total_size_bytes,
            part_size_bytes,
            total_parts,
            next_part_number,
            uploaded_bytes,
            in_flight_part: active_in_flight,
            complete_ready: session.status == MultipartUploadStatus::Open
                && next_part_number > total_parts
                && active_in_flight.is_none(),
            resolved_mime_type: session.resolved_mime_type,
            computed_sha256: session.upload.computed_sha256,
            expires_at: session.expires_at,
        })
    }
}
