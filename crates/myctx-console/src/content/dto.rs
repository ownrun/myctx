use std::fmt;

use myctx_store::documents::DocumentSortOrder as SortOrder;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const DEFAULT_DOCUMENTS_LIMIT: i64 = 30;
pub const MIN_DOCUMENTS_LIMIT: i64 = 1;
pub const MAX_DOCUMENTS_LIMIT: i64 = 50;
pub const MAX_DOCUMENTS_OFFSET: i64 = 5_000;
pub const MAX_FILTER_TAGS_COUNT: usize = 10;
pub const RELATED_TAGS_SLICE_LIMIT: i64 = 500;
pub const RELATED_TAGS_LIMIT: i64 = 20;

pub const MIN_EXPIRING_DAYS: i32 = 1;
pub const MAX_EXPIRING_DAYS: i32 = 3_650;
pub const OVERVIEW_EXPIRING_DAYS: i32 = 90;
pub const OVERVIEW_TAGS_LIMIT: i64 = 200;

pub const DEFAULT_BODY_CHARS: i32 = 50_000;
pub const MIN_BODY_CHARS: i32 = 1_000;
pub const MAX_BODY_CHARS: i32 = 100_000;
pub const MAX_DETAIL_FILES: i64 = 50;

pub const MAX_TEXT_PREVIEW_BYTES: usize = 65_536;
pub const MAX_VERSIONS_LIST_LIMIT: i64 = 100;
pub const MAX_DOCUMENT_LINKS_PER_DIR: i64 = 50;
#[cfg(test)]
pub const MAX_DOCUMENT_LINK_RELATION_CHARS: usize = myctx_core::validated::MAX_LINK_RELATION_CHARS;
#[cfg(test)]
pub const MAX_DOCUMENT_LINK_NOTE_CHARS: usize = myctx_core::validated::MAX_SHORT_DESCRIPTION_CHARS;
pub const MAX_RELATED_DOCUMENTS: usize = 12;
pub const MAX_PREDECESSOR_LIMIT: i64 = 5;
pub const MAX_REFERENCE_LIMIT: i64 = 5;
pub const MAX_SHARED_TAGS_CANDIDATES: i64 = 24;
pub const MAX_BULK_ARCHIVE_IDS: usize = 100;
pub const MAX_SECRET_VERSIONS_LIST_LIMIT: i64 = 50;
pub const MAX_SECRET_KEYS: usize = 64;
pub const MAX_SECRET_DATA_BYTES: usize = 65_536;

pub const HEADER_CORP: &str = "cross-origin-resource-policy";
pub const CSP_ATTACHMENT_SANDBOX: &str = "default-src 'none'; sandbox; frame-ancestors 'none'";
pub const CSP_INLINE_PDF: &str = "default-src 'none'; script-src 'none'; object-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'";

/// Strict allowlist for bounded JSON text attachment previews (`GET /api/content/files/{id}/text`).
pub const TEXT_PREVIEW_MIMES: &[&str] = &[
    "text/plain",
    "text/markdown",
    "text/csv",
    "application/json",
    "text/xml",
    "application/xml",
    "text/yaml",
    "application/x-yaml",
];

// ============================================================================
// Query parameter schemas
// ============================================================================

#[derive(Debug, Deserialize, Default)]
pub struct OverviewQuery {
    #[serde(default)]
    pub space: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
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

#[derive(Debug, Deserialize, Default)]
pub struct DocumentDetailQuery {
    pub focus_file: Option<Uuid>,
    #[serde(default)]
    pub body_offset: Option<String>,
    #[serde(default)]
    pub max_body_chars: Option<String>,
    #[serde(default)]
    pub include_archived: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct FileDownloadQuery {
    pub history_of: Option<Uuid>,
    #[serde(default)]
    pub inline: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct VersionDetailQuery {
    #[serde(default)]
    pub body_offset: Option<String>,
    #[serde(default)]
    pub max_body_chars: Option<String>,
}

// ============================================================================
// JSON response schemas
// ============================================================================

#[derive(Debug, Serialize)]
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

#[derive(Debug, Serialize)]
pub struct CircleSummary {
    pub circle: String,
    pub role: String,
    pub auto_co_own: bool,
    pub description: String,
    pub member_count: i64,
    pub document_count: i64,
}

#[derive(Debug, Serialize)]
pub struct SpaceSummary {
    pub space: String,
    pub document_count: i64,
    pub latest_updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TagSummary {
    pub tag: String,
    pub document_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnippetSegment {
    pub text: String,
    pub highlight: bool,
}

#[derive(Debug, Serialize)]
pub struct ContentDocumentsResponse {
    pub mode: &'static str,
    pub sort: String,
    pub documents: Vec<ContentDocumentSummary>,
    pub related_tags: Vec<TagSummary>,
    pub has_more: bool,
    pub next_offset: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ContentDocumentSummary {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub snippet: String,
    pub snippet_segments: Option<Vec<SnippetSegment>>,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    pub days_left: Option<i32>,
    pub version: i32,
    pub updated_at: String,
    pub archived_at: Option<String>,
    pub file_count: i64,
    pub has_secret: bool,
    pub my_access: &'static str,
    pub score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matches: Option<serde_json::Value>,
    pub match_type: Option<String>,
}

#[derive(Debug, Serialize)]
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
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    pub days_left: Option<i32>,
    pub version: i32,
    pub created_at: String,
    pub updated_at: String,
    pub archived_at: Option<String>,
    pub has_secret: bool,
    pub secret_version: Option<i32>,
    pub can_reveal_secret: bool,
    pub can_manage_secret: bool,
    pub my_access: &'static str,
    pub members: Vec<DocumentMemberAccess>,
    pub circles: Vec<DocumentCircleAccess>,
    pub files: Vec<ContentFileView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentDocumentMutationRequest {
    pub expected_version: i32,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ContentDocumentMutationResponse {
    pub id: Uuid,
    pub version: i32,
    pub archived_at: Option<String>,
    pub changed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentBulkArchiveRequest {
    pub ids: Vec<Uuid>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ContentBulkArchiveResponse {
    pub archived_ids: Vec<Uuid>,
    pub already_archived_ids: Vec<Uuid>,
    pub skipped_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDocumentLinkRequest {
    pub to_id: Uuid,
    pub relation: String,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ContentDocumentLinkMutationResponse {
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub relation: String,
    pub note: String,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteDocumentLinkRequest {
    pub to_id: Uuid,
    pub relation: String,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DeleteDocumentLinkResponse {
    pub deleted: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRevealRequest {
    #[serde(default)]
    pub version: Option<i32>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Serialize)]
pub struct SecretRevealResponse {
    pub document_id: Uuid,
    pub space: String,
    pub version: i32,
    pub latest_version: i32,
    pub is_historical: bool,
    pub updated_by: String,
    pub updated_at: String,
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

#[derive(Debug, Serialize)]
pub struct SecretVersionSummary {
    pub version: i32,
    pub changed_by: String,
    pub changed_at: String,
}

#[derive(Debug, Serialize)]
pub struct SecretVersionsResponse {
    pub document_id: Uuid,
    pub latest_version: Option<i32>,
    pub versions: Vec<SecretVersionSummary>,
}

#[derive(Deserialize)]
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

#[derive(Debug, Serialize)]
pub struct PutSecretResponse {
    pub document_id: Uuid,
    pub version: i32,
    pub updated_by: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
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
    pub preview_kind: Option<&'static str>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct FilesQuery {
    pub q: Option<String>,
    pub kind: Option<String>,
    pub space: Option<String>,
    pub before: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct FileListEntry {
    pub page: Option<i32>,
    pub excerpt: Option<String>,
    #[serde(flatten)]
    pub file: ContentFileView,
    pub document_id: Uuid,
    pub title: String,
    pub space: String,
}

#[derive(Debug, Serialize)]
pub struct FilesResponse {
    pub files: Vec<FileListEntry>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ContentFileTextResponse {
    pub id: Uuid,
    pub filename: String,
    pub mime_type: String,
    pub text: String,
    pub truncated: bool,
    pub total_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct ContentDocumentVersionsResponse {
    pub document_id: Uuid,
    pub current_version: i32,
    pub hidden_earlier_versions: bool,
    pub versions: Vec<ContentVersionSummary>,
}

#[derive(Debug, Serialize)]
pub struct ContentVersionSummary {
    pub version: i32,
    pub changed_at: String,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    pub archived_at: Option<String>,
    pub body_chars: i32,
}

#[derive(Debug, Serialize)]
pub struct ContentVersionDetailResponse {
    pub document_id: Uuid,
    pub version: i32,
    pub changed_at: String,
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
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    pub archived_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ContentDocumentRelationsResponse {
    pub document_id: Uuid,
    pub access: DocumentAccessSummary,
    pub links: Vec<ContentDocumentLinkView>,
    pub related: Vec<RelatedDocumentView>,
}

#[derive(Debug, Serialize)]
pub struct ContentDocumentLinkView {
    pub direction: &'static str,
    pub relation: String,
    pub note: String,
    pub created_by: String,
    pub created_at: String,
    pub document: ContentDocumentLinkTarget,
}

#[derive(Debug, Serialize)]
pub struct ContentDocumentLinkTarget {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: Option<String>,
    pub version: i32,
    pub updated_at: String,
    pub archived_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DocumentAccessSummary {
    pub members: Vec<DocumentMemberAccess>,
    pub circles: Vec<DocumentCircleAccess>,
}

#[derive(Debug, Serialize)]
pub struct DocumentMemberAccess {
    pub member: String,
    pub role: String,
    pub from_version: i32,
}

#[derive(Debug, Serialize)]
pub struct DocumentCircleAccess {
    pub circle: String,
    pub access: String,
    pub from_version: i32,
}

#[derive(Debug, Serialize)]
pub struct RelatedDocumentView {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub version: i32,
    pub updated_at: String,
    pub archived_at: Option<String>,
    pub relation_kind: &'static str,
    pub direction: Option<&'static str>,
    pub shared_tags: Vec<String>,
}

// ============================================================================
// Internal parsed parameters & DB row holders
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginFilter {
    Email,
    Note,
}

impl OriginFilter {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Note => "note",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentFileDisposition {
    /// Default download, disallowed MIME, or failed magic-byte sniff.
    Attachment,
    /// Verified raster image (`?inline=1` + magic-byte match).
    InlineImage(&'static str),
    /// Verified PDF (`?inline=1` + `%PDF-` magic-byte match).
    InlinePdf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDocumentsParams {
    pub query: Option<String>,
    pub space: Option<String>,
    pub tags: Vec<String>,
    pub origin: Option<OriginFilter>,
    pub source_prefix: Option<String>,
    pub expiring_days: Option<i32>,
    pub include_archived: bool,
    pub sort: Option<SortOrder>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDetailParams {
    pub body_offset: i32,
    pub max_body_chars: i32,
    pub include_archived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedVersionDetailParams {
    pub body_offset: i32,
    pub max_body_chars: i32,
}
