use jiff::Timestamp;
use myctx_types::{
    AclRole, CircleName, DocumentLinkDirection, LinkRelation, PageNumber, PluginPrefix, RecordKind,
    RecordPrefix, RecordUuid, SpaceName,
};
pub use myctx_types::{
    DocumentSortOrder, FileKind, ListingMode, OriginFilter, RelatedDocumentKind, SnippetSegment,
};
use serde::{Deserialize, Serialize};

use crate::access::DocumentAccessSummary;
use crate::records::{AttachedToView, ContentFileView};
use crate::{
    deserialize_opt_blank_as_none, deserialize_opt_query_bool, deserialize_opt_query_i64,
    deserialize_opt_trimmed_blank_as_none,
};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewQuery {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    /// This prefix and what is below it, as in every other list.
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub prefix: Option<RecordPrefix>,
    #[serde(default)]
    pub tags: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentsQuery {
    #[serde(default)]
    pub q: Option<String>,
    /// Only for `GET /api/content/search`, which finds both kinds without it.
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub kind: Option<RecordKind>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub prefix: Option<RecordPrefix>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub origin: Option<OriginFilter>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub plugin_prefix: Option<PluginPrefix>,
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
pub struct FilesQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub kind: Option<FileKind>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub prefix: Option<RecordPrefix>,
    /// Only files that are attached to a document that the person can see, or only the others.
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub attached: Option<bool>,
    /// Only files on this document.
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub document: Option<RecordUuid>,
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub sensitive: Option<bool>,
    /// Only archived files. Without it, only the others.
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub archived: Option<bool>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub limit: Option<i64>,
}

/// Everything that one person or circle can see, for `GET /api/content/records`. Without a name, what
/// others share with the caller from spaces that are not theirs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedRecordsQuery {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub with: Option<SpaceName>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub limit: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixesQuery {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentOverviewResponse {
    pub allowed_spaces: Vec<SpaceName>,
    pub total_documents: i64,
    pub total_files: i64,
    pub email_count: i64,
    /// Archived documents.
    pub archived_count: i64,
    pub archived_file_count: i64,
    /// Documents that end soon.
    pub expiring_soon_count: i64,
    /// The person can find a sensitive record. A search does not look into its text.
    pub has_sensitive: bool,
    pub circles: Vec<CircleSummary>,
    pub spaces: Vec<SpaceSummary>,
    pub prefixes: Vec<PrefixSummary>,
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
    pub file_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceSummary {
    pub space: SpaceName,
    pub document_count: i64,
    pub file_count: i64,
    pub latest_updated_at: Option<Timestamp>,
}

/// A prefix that records have, without the records below it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixSummary {
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub document_count: i64,
    pub file_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixesResponse {
    pub prefixes: Vec<PrefixSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagSummary {
    pub tag: String,
    pub document_count: i64,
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SharedRecordsResponse {
    pub records: Vec<ContentDocumentSummary>,
    pub next_offset: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentDocumentSummary {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub title: String,
    pub snippet: String,
    pub snippet_segments: Option<Vec<SnippetSegment>>,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub days_left: Option<i32>,
    pub revision: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    /// Attached files that the person can see.
    pub file_count: i64,
    pub sensitive: bool,
    pub my_access: AclRole,
    pub score: Option<f64>,
    pub match_type: Option<String>,
    /// The page of a file that matches a search, and the words on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<PageNumber>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
}

impl ContentDocumentSummary {
    pub fn is_email_document(&self) -> bool {
        self.external_key
            .as_deref()
            .is_some_and(|k| k.starts_with("email:"))
            || self.tags.iter().any(|t| t.eq_ignore_ascii_case("email"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileListEntry {
    pub page: Option<PageNumber>,
    pub excerpt: Option<String>,
    #[serde(flatten)]
    pub file: ContentFileView,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    /// The documents that it is attached to and that the person can see.
    pub attached_to: Vec<AttachedToView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesResponse {
    pub files: Vec<FileListEntry>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentRelationsResponse {
    pub record_id: RecordUuid,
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
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: SpaceName,
    pub title: String,
    pub external_key: Option<String>,
    pub revision: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelatedDocumentView {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: SpaceName,
    pub title: String,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub revision: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub relation_kind: RelatedDocumentKind,
    pub direction: Option<DocumentLinkDirection>,
    pub shared_tags: Vec<String>,
}
