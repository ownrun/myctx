use jiff::Timestamp;
use myctx_types::{
    AclRole, CircleName, DocumentLinkDirection, LinkRelation, PageNumber, PluginPrefix, RecordKind,
    RecordPrefix, RecordUuid, SpaceName,
};
pub use myctx_types::{
    ArchivedFilter, DocumentSortOrder, FileKind, OriginFilter, RelatedDocumentKind, SnippetSegment,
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
    /// As in [`RecordsQuery`].
    #[serde(default)]
    pub tags: Option<String>,
}

/// Which documents and files a list holds. `file_type`, `document_id` and `attached` find only files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordsQuery {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub kind: Option<RecordKind>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    /// This prefix and what is below it.
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub prefix: Option<RecordPrefix>,
    /// All of them, one on each line, because a tag can have a comma.
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub archived: Option<ArchivedFilter>,
    /// Those that end within so many days or have ended, without trips that are over.
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub expiring_within_days: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub file_type: Option<FileKind>,
    /// Files on this document.
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub document_id: Option<RecordUuid>,
    /// Files on a document that the person can see, or the others.
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub attached: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub sensitive: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub origin: Option<OriginFilter>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub plugin_prefix: Option<PluginPrefix>,
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub sort: Option<DocumentSortOrder>,
    /// What this person or circle can open of the records that the caller can see. With their own name, what others
    /// share with the caller. Goes only with `limit`, `cursor` and `archived`. A blank name is refused, because without
    /// this filter the list has all records.
    #[serde(default)]
    pub shared_with: Option<SpaceName>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub limit: Option<i64>,
    /// `next_cursor` of the page before, with the same inputs.
    #[serde(default, deserialize_with = "deserialize_opt_trimmed_blank_as_none")]
    pub cursor: Option<String>,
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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RecordsResponse {
    pub records: Vec<ContentDocumentSummary>,
    /// Tags that others of these records have.
    pub related_tags: Vec<TagSummary>,
    /// Missing at the end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// The search ended at its limit, so there may be more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub narrow_search: bool,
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
    /// Only for a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<ContentFileView>,
    /// The documents that a file is attached to and that the person can see.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attached_to: Vec<AttachedToView>,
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
