use jiff::Timestamp;
use myctx_types::{
    AuditReason, DocumentBody, RecordPrefix, RecordTitle, RecordUuid, Sha256Hex, SpaceName,
    StoreName, UploadFilename, UploadUuid, VersionUuid,
};
pub use myctx_types::{FileStorageKind, MultipartUploadStatus};
use serde::{Deserialize, Serialize};

use crate::access::CannotSee;
use crate::{deserialize_opt_blank_as_none, deserialize_opt_query_bool, deserialize_opt_query_i64};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDownloadQuery {
    /// An earlier version. Without it, the current one, or the one whose ID is in the address.
    #[serde(default, deserialize_with = "deserialize_opt_query_i32")]
    pub version: Option<i32>,
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub inline: Option<bool>,
}

/// A new file, or a new version of `replace_file_id`. The server reads it with a type of its own, to say
/// which value is wrong.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadFileQuery {
    pub space: Option<SpaceName>,
    pub prefix: Option<RecordPrefix>,
    pub attach_to: Option<RecordUuid>,
    pub sensitive: bool,
    pub replace_file_id: Option<RecordUuid>,
    pub expected_revision: Option<i32>,
}

fn deserialize_opt_query_i32<'de, D>(deserializer: D) -> Result<Option<i32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_opt_query_i64(deserializer)?
        .map(|number| i32::try_from(number).map_err(serde::de::Error::custom))
        .transpose()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentFileTextResponse {
    pub id: RecordUuid,
    pub version: i32,
    pub filename: String,
    pub mime_type: String,
    pub text: String,
    pub truncated: bool,
    pub total_bytes: u64,
}

/// What a new file can have besides its place, name and description. A new version keeps those of the file.
/// An upload in one request sends it as JSON in the form field `details`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NewFileDetails {
    /// Without it, the file name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<RecordTitle>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<Timestamp>,
    pub search_aliases: Vec<String>,
}

impl NewFileDetails {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A new file in `space` and `prefix`, on its own or attached to a document. Or a new version of a file, which
/// needs the revision that it is based on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultipartInitRequest {
    /// Without it, the space and prefix of the document, or the personal space.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_blank_as_none"
    )]
    pub space: Option<SpaceName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<RecordPrefix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attach_to: Option<RecordUuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_file_id: Option<RecordUuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i32>,
    #[serde(default)]
    pub sensitive: bool,
    pub filename: UploadFilename,
    pub total_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<DocumentBody>,
    #[serde(default, skip_serializing_if = "NewFileDetails::is_empty")]
    pub details: NewFileDetails,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<Sha256Hex>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_blank_as_none"
    )]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartInitResponse {
    pub upload_id: UploadUuid,
    /// The version that the upload will become.
    pub version_id: VersionUuid,
    /// The document to attach it to.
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_mime_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartStatusResponse {
    pub upload_id: UploadUuid,
    /// The version that the upload will become.
    pub version_id: VersionUuid,
    /// The document to attach it to.
    pub document_id: Option<RecordUuid>,
    pub store_name: StoreName,
    pub filename: String,
    pub status: MultipartUploadStatus,
    pub total_size_bytes: u64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub next_part_number: u32,
    pub uploaded_bytes: u64,
    #[serde(default)]
    pub in_flight_part: Option<u32>,
    pub complete_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computed_sha256: Option<Sha256Hex>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedFileView {
    pub file_id: RecordUuid,
    pub version_id: VersionUuid,
    /// 1 for a new file. Missing for an assistant that replaced a file it may not read.
    pub version: Option<i32>,
    pub revision: i32,
    /// The document that it was attached to.
    pub document_id: Option<RecordUuid>,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub filename: String,
    #[serde(default)]
    pub description: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub checksum: Sha256Hex,
    pub storage: FileStorageKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cannot_see: Option<CannotSee>,
    pub created_by: String,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UploadResponseError {
    #[error("Uploaded file response is missing filename.")]
    MissingFilename,
    #[error("Uploaded file response is missing mime_type.")]
    MissingMimeType,
    #[error("Uploaded file response document_id does not match the target document.")]
    WrongDocument,
}

impl UploadedFileView {
    pub fn validate(
        &self,
        expected_document_id: Option<RecordUuid>,
    ) -> Result<(), UploadResponseError> {
        if self.filename.trim().is_empty() {
            return Err(UploadResponseError::MissingFilename);
        }
        if self.mime_type.trim().is_empty() {
            return Err(UploadResponseError::MissingMimeType);
        }
        if let Some(expected) = expected_document_id
            && self.document_id != Some(expected)
        {
            return Err(UploadResponseError::WrongDocument);
        }
        Ok(())
    }
}
