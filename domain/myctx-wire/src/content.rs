use std::fmt;

use jiff::Timestamp;
pub use myctx_types::{AclRole, FileStorageKind, MultipartUploadStatus, SearchMatch};
use myctx_types::{
    AgentName, LinkRelation, SecretFieldKey, Sha256Hex, ShortDescription, StoreName,
    UploadFilename, Username,
};
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};
use uuid::Uuid;

use crate::{DocumentCircleView, DocumentMemberView};

// ============================================================================
// Query parameter schemas
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewQuery {
    #[serde(default)]
    pub space: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentsQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub space: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub source_prefix: Option<String>,
    #[serde(default)]
    pub expiring_days: Option<String>,
    #[serde(default)]
    pub include_archived: Option<String>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
    #[serde(default)]
    pub offset: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentDetailQuery {
    #[serde(default)]
    pub focus_file: Option<Uuid>,
    #[serde(default)]
    pub body_offset: Option<String>,
    #[serde(default)]
    pub max_body_chars: Option<String>,
    #[serde(default)]
    pub include_archived: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDownloadQuery {
    #[serde(default)]
    pub history_of: Option<Uuid>,
    #[serde(default)]
    pub inline: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionDetailQuery {
    #[serde(default)]
    pub body_offset: Option<String>,
    #[serde(default)]
    pub max_body_chars: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub space: Option<String>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalFilter {
    #[serde(default)]
    pub document_id: Option<Uuid>,
}

// ============================================================================
// JSON response & request schemas
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentOverviewResponse {
    pub allowed_spaces: Vec<String>,
    pub can_access_vault: bool,
    pub total_documents: i64,
    pub email_count: i64,
    pub archived_count: i64,
    pub expiring_soon_count: i64,
    pub circles: Vec<CircleSummary>,
    pub spaces: Vec<SpaceSummary>,
    pub tags: Vec<TagSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircleSummary {
    pub circle: String,
    pub role: AclRole,
    pub auto_co_own: bool,
    pub description: String,
    pub member_count: i64,
    pub document_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceSummary {
    pub space: String,
    pub document_count: i64,
    pub latest_updated_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagSummary {
    pub tag: String,
    pub document_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetSegment {
    pub text: String,
    pub highlight: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListingMode {
    Browse,
    Expiring,
    Search,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentDocumentsResponse {
    pub mode: ListingMode,
    pub sort: String,
    pub documents: Vec<ContentDocumentSummary>,
    pub related_tags: Vec<TagSummary>,
    pub has_more: bool,
    pub next_offset: Option<i64>,
}

fn deserialize_opt_search_matches<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<SearchMatch>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<Vec<serde_json::Value>>::deserialize(deserializer)?;
    Ok(raw.map(|arr| {
        arr.into_iter()
            .filter_map(|val| serde_json::from_value::<SearchMatch>(val).ok())
            .collect()
    }))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentDocumentSummary {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub snippet: String,
    pub snippet_segments: Option<Vec<SnippetSegment>>,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub days_left: Option<i32>,
    pub version: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub file_count: i64,
    pub has_secret: bool,
    pub my_access: AclRole,
    pub score: Option<f64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_search_matches"
    )]
    pub matches: Option<Vec<SearchMatch>>,
    pub match_type: Option<String>,
}

impl ContentDocumentSummary {
    pub fn parsed_matches(&self) -> &[SearchMatch] {
        self.matches.as_deref().unwrap_or_default()
    }

    pub fn is_email_document(&self) -> bool {
        self.external_key
            .as_deref()
            .is_some_and(|k| k.starts_with("email:"))
            || self.tags.iter().any(|t| t.eq_ignore_ascii_case("email"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentDetailResponse {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub body: String,
    pub body_total_chars: i64,
    pub body_offset: i64,
    pub body_truncated: bool,
    pub next_body_offset: Option<i64>,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub days_left: Option<i32>,
    pub version: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub has_secret: bool,
    pub secret_version: Option<i32>,
    pub can_reveal_secret: bool,
    pub can_manage_secret: bool,
    pub my_access: AclRole,
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
    pub files: Vec<ContentFileView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateContentDocumentRequest {
    pub expected_version: i32,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentDocumentMutationRequest {
    pub expected_version: i32,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentMutationResponse {
    pub id: Uuid,
    pub version: i32,
    pub archived_at: Option<Timestamp>,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentBulkArchiveRequest {
    pub ids: Vec<Uuid>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentBulkArchiveResponse {
    pub archived_ids: Vec<Uuid>,
    pub already_archived_ids: Vec<Uuid>,
    pub skipped_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDocumentLinkRequest {
    pub to_id: Uuid,
    pub relation: LinkRelation,
    #[serde(default)]
    pub note: Option<ShortDescription>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentLinkMutationResponse {
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub relation: String,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
}

#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Display,
    AsRefStr,
    IntoStaticStr,
    EnumString,
    VariantArray,
)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase", ascii_case_insensitive)]
pub enum DocumentLinkDirection {
    #[default]
    Outgoing,
    Incoming,
}

impl<'de> Deserialize<'de> for DocumentLinkDirection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.trim().parse::<Self>().map_err(|_invalid| {
            serde::de::Error::custom("Invalid `direction`: expected \"outgoing\" or \"incoming\".")
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteDocumentLinkRequest {
    pub to_id: Uuid,
    pub relation: LinkRelation,
    #[serde(default)]
    pub direction: Option<DocumentLinkDirection>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteDocumentLinkResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRevealRequest {
    #[serde(default)]
    pub version: Option<i32>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SecretRevealResponse {
    pub document_id: Uuid,
    pub space: String,
    pub version: i32,
    pub latest_version: i32,
    pub is_historical: bool,
    pub updated_by: String,
    pub updated_at: Timestamp,
    pub data: serde_json::Value,
}

impl fmt::Debug for SecretRevealResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRevealResponse")
            .field("document_id", &self.document_id)
            .field("space", &self.space)
            .field("version", &self.version)
            .field("latest_version", &self.latest_version)
            .field("is_historical", &self.is_historical)
            .field("updated_by", &self.updated_by)
            .field("updated_at", &self.updated_at)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretVersionSummary {
    pub version: i32,
    pub changed_by: String,
    pub changed_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretVersionsResponse {
    pub document_id: Uuid,
    pub latest_version: Option<i32>,
    pub versions: Vec<SecretVersionSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretReadTarget {
    Fields(Vec<SecretFieldKey>),
    /// The name is missing once the file is gone.
    File(Option<UploadFilename>),
}

/// How a person read a secret. An app chooses its own name, so the other cases are not names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretReader {
    Console,
    Agent(AgentName),
    RemovedAgent,
    UnidentifiedApp,
}

/// One read of a secret, for the document's owners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretReadView {
    pub read_at: Timestamp,
    pub person: Username,
    pub target: SecretReadTarget,
    pub reader: SecretReader,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutSecretRequest {
    pub data: serde_json::Value,
    #[serde(default)]
    pub expected_version: Option<i32>,
    #[serde(default)]
    pub reason: Option<String>,
}

impl fmt::Debug for PutSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PutSecretRequest")
            .field("data", &"[REDACTED]")
            .field("expected_version", &self.expected_version)
            .field("reason", &self.reason)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutSecretResponse {
    pub document_id: Uuid,
    pub version: i32,
    pub updated_by: String,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentFileView {
    pub revision: i32,
    pub is_secret: bool,
    pub id: Uuid,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    pub external_uri: Option<String>,
    pub size_bytes: Option<u64>,
    pub downloadable: bool,
    pub preview_kind: Option<String>,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileListEntry {
    pub page: Option<i32>,
    pub excerpt: Option<String>,
    #[serde(flatten)]
    pub file: ContentFileView,
    pub document_id: Uuid,
    pub title: String,
    pub space: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesResponse {
    pub files: Vec<FileListEntry>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileVersionsResponse {
    pub versions: Vec<ContentFileView>,
    pub more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreFileVersionResponse {
    pub file_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileProtectionRequest {
    pub is_secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNameRequest {
    pub name: AgentName,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRefStr,
    IntoStaticStr,
    Display,
    EnumString,
    VariantArray,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum ApprovalAction {
    Once,
    Always,
    Deny,
    Revoke,
    RevokeAgent,
    RevokeConnection,
    RevokeField,
}

impl ApprovalAction {
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub fn parse_exact(raw: &str) -> Option<Self> {
        raw.parse().ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecisionRequest {
    pub action: ApprovalAction,
    #[serde(default)]
    pub expected_ids: Option<Vec<Uuid>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentFileTextResponse {
    pub id: Uuid,
    pub filename: String,
    pub mime_type: String,
    pub text: String,
    pub truncated: bool,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentVersionsResponse {
    pub document_id: Uuid,
    pub current_version: i32,
    pub hidden_earlier_versions: bool,
    pub versions: Vec<ContentVersionSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentVersionSummary {
    pub version: i32,
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub archived_at: Option<Timestamp>,
    pub body_chars: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentVersionDetailResponse {
    pub document_id: Uuid,
    pub version: i32,
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub space: String,
    pub title: String,
    pub body: String,
    pub body_total_chars: i64,
    pub body_offset: i64,
    pub body_truncated: bool,
    pub next_body_offset: Option<i64>,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub archived_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentRelationsResponse {
    pub document_id: Uuid,
    pub access: DocumentAccessSummary,
    pub links: Vec<ContentDocumentLinkView>,
    pub related: Vec<RelatedDocumentView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentLinkView {
    pub direction: String,
    pub relation: String,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
    pub document: ContentDocumentLinkTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentLinkTarget {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: Option<String>,
    pub version: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentAccessSummary {
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatedDocumentView {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub version: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub relation_kind: String,
    pub direction: Option<String>,
    pub shared_tags: Vec<String>,
}

// ============================================================================
// Resumable multipart and single-shot file upload schemas
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultipartInitRequest {
    #[serde(default)]
    pub is_secret: bool,
    pub filename: UploadFilename,
    pub total_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<ShortDescription>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<Sha256Hex>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_file_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartInitResponse {
    pub upload_id: Uuid,
    pub file_id: Uuid,
    pub document_id: Uuid,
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
    pub upload_id: Uuid,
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
    pub upload_id: Uuid,
    pub file_id: Uuid,
    pub document_id: Uuid,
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
    pub file_id: Uuid,
    pub document_id: Uuid,
    pub space: String,
    pub filename: String,
    #[serde(default)]
    pub description: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub checksum: String,
    pub storage: FileStorageKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_file_id: Option<Uuid>,
    pub created_by: String,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UploadResponseError {
    #[error("Uploaded file response is missing filename.")]
    MissingFilename,
    #[error("Uploaded file response is missing mime_type.")]
    MissingMimeType,
    #[error("Uploaded file response is missing checksum.")]
    MissingChecksum,
    #[error("Uploaded file response document_id does not match the target document.")]
    WrongDocument,
}

impl UploadedFileView {
    pub fn validate(&self, expected_document_id: Option<Uuid>) -> Result<(), UploadResponseError> {
        if self.filename.trim().is_empty() {
            return Err(UploadResponseError::MissingFilename);
        }
        if self.mime_type.trim().is_empty() {
            return Err(UploadResponseError::MissingMimeType);
        }
        if self.checksum.trim().is_empty() {
            return Err(UploadResponseError::MissingChecksum);
        }
        if let Some(expected) = expected_document_id
            && self.document_id != expected
        {
            return Err(UploadResponseError::WrongDocument);
        }
        Ok(())
    }
}
