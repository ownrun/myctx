use std::fmt;

use jiff::Timestamp;
pub use myctx_types::{
    AclRole, ApprovalAction, DocumentLinkDirection, DocumentSortOrder, FileKind, FileStorageKind,
    ListingMode, MultipartUploadStatus, OriginFilter, PreviewKind, RelatedDocumentKind,
    SearchMatch, SecretUpsertOutcome,
};
use myctx_types::{
    AgentName, ApprovalUuid, AuditReason, CircleName, DocumentBody, DocumentTitle, DocumentUuid,
    FieldVersionUuid, FileUuid, LinkRelation, PageNumber, SecretFieldKey, Sha256Hex,
    ShortDescription, SourcePrefix, SpaceName, StoreName, UploadFilename, UploadUuid, Username,
};
use serde::{Deserialize, Serialize};

use crate::{
    DocumentCircleView, DocumentMemberView, deserialize_opt_blank_as_none,
    deserialize_opt_query_bool, deserialize_opt_query_i64, deserialize_opt_trimmed_blank_as_none,
};

// ============================================================================
// Query parameter schemas
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewQuery {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    #[serde(default)]
    pub tags: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentsQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub origin: Option<OriginFilter>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub source_prefix: Option<SourcePrefix>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub expiring_days: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub include_archived: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub sort: Option<DocumentSortOrder>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub limit: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentDetailQuery {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub focus_file: Option<FileUuid>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub body_offset: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub max_body_chars: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub include_archived: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDownloadQuery {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub history_of: Option<FileUuid>,
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub inline: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionDetailQuery {
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub body_offset: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub max_body_chars: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub kind: Option<FileKind>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalFilter {
    #[serde(default)]
    pub document_id: Option<DocumentUuid>,
}

// ============================================================================
// JSON response & request schemas
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentOverviewResponse {
    pub allowed_spaces: Vec<SpaceName>,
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
    pub circle: CircleName,
    pub role: AclRole,
    pub auto_co_own: bool,
    pub description: String,
    pub member_count: i64,
    pub document_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceSummary {
    pub space: SpaceName,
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentDocumentsResponse {
    pub mode: ListingMode,
    pub sort: DocumentSortOrder,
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
    pub id: DocumentUuid,
    pub space: SpaceName,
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
    pub id: DocumentUuid,
    pub space: SpaceName,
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
    /// The current secret fields. A change of a field changes its ID.
    pub secret_fields: Vec<FieldVersionUuid>,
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
    pub title: Option<DocumentTitle>,
    #[serde(default)]
    pub body: Option<DocumentBody>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentDocumentMutationRequest {
    pub expected_version: i32,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentMutationResponse {
    pub id: DocumentUuid,
    pub version: i32,
    pub archived_at: Option<Timestamp>,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentBulkArchiveRequest {
    pub ids: Vec<DocumentUuid>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentBulkArchiveResponse {
    pub archived_ids: Vec<DocumentUuid>,
    pub already_archived_ids: Vec<DocumentUuid>,
    pub skipped_ids: Vec<DocumentUuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDocumentLinkRequest {
    pub to_id: DocumentUuid,
    pub relation: LinkRelation,
    #[serde(default)]
    pub note: Option<ShortDescription>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentLinkMutationResponse {
    pub from_id: DocumentUuid,
    pub to_id: DocumentUuid,
    pub relation: LinkRelation,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteDocumentLinkRequest {
    pub to_id: DocumentUuid,
    pub relation: LinkRelation,
    #[serde(default)]
    pub direction: Option<DocumentLinkDirection>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteDocumentLinkResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRevealRequest {
    /// One version of a field. Without it, all current fields.
    #[serde(default)]
    pub version_id: Option<FieldVersionUuid>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct RevealedFieldView {
    pub id: FieldVersionUuid,
    pub name: String,
    pub value: serde_json::Value,
    pub created_by: String,
    pub created_at: Timestamp,
}

impl fmt::Debug for RevealedFieldView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedFieldView")
            .field("id", &self.id)
            .field("name", &"[REDACTED]")
            .field("value", &"[REDACTED]")
            .field("created_by", &self.created_by)
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecretRevealResponse {
    pub document_id: DocumentUuid,
    /// The version that was asked for. Missing for all current fields.
    pub version_id: Option<FieldVersionUuid>,
    pub fields: Vec<RevealedFieldView>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretVersionState {
    Current,
    Replaced,
    Removed,
}

/// One version of a secret field, without its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretVersionView {
    pub id: FieldVersionUuid,
    pub name: String,
    pub state: SecretVersionState,
    pub created_by: String,
    pub created_at: Timestamp,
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
pub struct SecretFieldInput {
    pub name: SecretFieldKey,
    pub value: serde_json::Value,
    /// The current version that this value replaces. Missing for a new field.
    #[serde(default)]
    pub replaces: Option<FieldVersionUuid>,
}

impl fmt::Debug for SecretFieldInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretFieldInput")
            .field("name", &"[REDACTED]")
            .field("value", &"[REDACTED]")
            .field("replaces", &self.replaces)
            .finish()
    }
}

/// Save all listed changes or none. Fields that are not listed stay as they are.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutSecretRequest {
    #[serde(default)]
    pub fields: Vec<SecretFieldInput>,
    #[serde(default)]
    pub remove: Vec<FieldVersionUuid>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutSecretResponse {
    pub outcome: SecretUpsertOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentFileView {
    pub revision: i32,
    pub is_secret: bool,
    pub id: FileUuid,
    pub filename: String,
    pub description: String,
    pub mime_type: String,
    pub external_uri: Option<String>,
    pub size_bytes: Option<u64>,
    pub downloadable: bool,
    pub preview_kind: Option<PreviewKind>,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileListEntry {
    pub page: Option<PageNumber>,
    pub excerpt: Option<String>,
    #[serde(flatten)]
    pub file: ContentFileView,
    pub document_id: DocumentUuid,
    pub title: String,
    pub space: SpaceName,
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
    pub file_id: FileUuid,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecisionRequest {
    pub action: ApprovalAction,
    #[serde(default)]
    pub expected_ids: Option<Vec<ApprovalUuid>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentFileTextResponse {
    pub id: FileUuid,
    pub filename: String,
    pub mime_type: String,
    pub text: String,
    pub truncated: bool,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentVersionsResponse {
    pub document_id: DocumentUuid,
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
    pub space: SpaceName,
    pub title: String,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub archived_at: Option<Timestamp>,
    pub body_chars: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentVersionDetailResponse {
    pub document_id: DocumentUuid,
    pub version: i32,
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub space: SpaceName,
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
    pub document_id: DocumentUuid,
    pub access: DocumentAccessSummary,
    pub links: Vec<ContentDocumentLinkView>,
    pub related: Vec<RelatedDocumentView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentLinkView {
    pub direction: DocumentLinkDirection,
    pub relation: LinkRelation,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
    pub document: ContentDocumentLinkTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentLinkTarget {
    pub id: DocumentUuid,
    pub space: SpaceName,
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
    pub id: DocumentUuid,
    pub space: SpaceName,
    pub title: String,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub version: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub relation_kind: RelatedDocumentKind,
    pub direction: Option<DocumentLinkDirection>,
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
    pub replace_file_id: Option<FileUuid>,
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
    pub file_id: FileUuid,
    pub document_id: DocumentUuid,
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
    pub file_id: FileUuid,
    pub document_id: DocumentUuid,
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
    pub file_id: FileUuid,
    pub document_id: DocumentUuid,
    pub space: SpaceName,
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
    pub replaced_file_id: Option<FileUuid>,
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
        expected_document_id: Option<DocumentUuid>,
    ) -> Result<(), UploadResponseError> {
        if self.filename.trim().is_empty() {
            return Err(UploadResponseError::MissingFilename);
        }
        if self.mime_type.trim().is_empty() {
            return Err(UploadResponseError::MissingMimeType);
        }
        if let Some(expected) = expected_document_id
            && self.document_id != expected
        {
            return Err(UploadResponseError::WrongDocument);
        }
        Ok(())
    }
}
