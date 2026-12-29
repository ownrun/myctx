use jiff::Timestamp;
pub use myctx_types::{
    AclRole, ApprovalTime, DocumentLinkDirection, DocumentSortOrder, FileKind, FileStorageKind,
    ListingMode, MultipartUploadStatus, OriginFilter, PreviewKind, RecordKind, RecordLevel,
    RelatedDocumentKind, SnippetSegment,
};
use myctx_types::{
    AgentId, AgentName, AuditReason, CircleAccess, CircleName, DocumentBody, LinkRelation,
    PageNumber, RecordPrefix, RecordTitle, RecordUuid, Sha256Hex, ShortDescription, SourcePrefix,
    SpaceName, StoreName, UploadFilename, UploadUuid, Username, VersionUuid,
};
use serde::{Deserialize, Serialize};

use crate::{
    DocumentCircleView, DocumentMemberView, deserialize_opt_blank_as_none,
    deserialize_opt_query_bool, deserialize_opt_query_i64, deserialize_opt_trimmed_blank_as_none,
    deserialize_present,
};

// ============================================================================
// Query parameter schemas
// ============================================================================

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
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub body_offset: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_query_i64")]
    pub max_body_chars: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_query_bool")]
    pub include_archived: Option<bool>,
}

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

/// Name one of the two.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsharedFilesQuery {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub member: Option<Username>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub circle: Option<CircleName>,
}

// ============================================================================
// JSON response & request schemas
// ============================================================================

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

fn deserialize_opt_query_i32<'de, D>(deserializer: D) -> Result<Option<i32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_opt_query_i64(deserializer)?
        .map(|number| i32::try_from(number).map_err(serde::de::Error::custom))
        .transpose()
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

/// A document or file by name, where the rest does not matter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordRef {
    pub id: RecordUuid,
    pub title: String,
    pub sensitive: bool,
}

/// One document or file. For a file, the title is its name and the body its description.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentDetailResponse {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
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
    /// Counts the saved texts or contents, for people.
    pub version: i32,
    /// Counts every change. A save names the revision that it is based on.
    pub revision: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub sensitive: bool,
    pub my_access: AclRole,
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
    /// The attached files of a document that the person can see.
    pub files: Vec<ContentFileView>,
    /// The contents of a file.
    pub contents: Option<ContentFileView>,
    /// The documents that a file is attached to and that the person can see.
    pub attached_to: Vec<RecordRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateContentDocumentRequest {
    pub expected_revision: i32,
    #[serde(default)]
    pub title: Option<RecordTitle>,
    #[serde(default)]
    pub body: Option<DocumentBody>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// An empty one removes it.
    #[serde(default)]
    pub prefix: Option<RecordPrefix>,
    /// `null` removes a date. Without the key it stays.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub starts_on: Option<Option<Timestamp>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    pub ends_on: Option<Option<Timestamp>>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// An attached file that changes with its document, with the revision that the person saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachedRecordChange {
    pub id: RecordUuid,
    pub expected_revision: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentDocumentMutationRequest {
    pub expected_revision: i32,
    /// Attached files that archiving or restoring a document takes along.
    #[serde(default)]
    pub also: Vec<AttachedRecordChange>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentMutationResponse {
    pub id: RecordUuid,
    pub revision: i32,
    pub archived_at: Option<Timestamp>,
    pub changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentBulkArchiveRequest {
    pub ids: Vec<RecordUuid>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentBulkArchiveResponse {
    pub archived_ids: Vec<RecordUuid>,
    pub already_archived_ids: Vec<RecordUuid>,
    pub skipped_ids: Vec<RecordUuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDocumentLinkRequest {
    pub to_id: RecordUuid,
    pub relation: LinkRelation,
    #[serde(default)]
    pub note: Option<ShortDescription>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentLinkMutationResponse {
    pub from_id: RecordUuid,
    pub to_id: RecordUuid,
    pub relation: LinkRelation,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
    /// After attaching a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cannot_see: Option<CannotSee>,
}

/// Who sees a document but not the file that was just attached to it. Only for somebody who may share the file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CannotSee {
    pub members: Vec<Username>,
    pub circles: Vec<CircleName>,
}

impl CannotSee {
    pub fn is_empty(&self) -> bool {
        self.members.is_empty() && self.circles.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteDocumentLinkRequest {
    pub to_id: RecordUuid,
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

/// How a person opened a record. An app chooses its own name, so the other cases are not names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordReader {
    Console,
    Agent(AgentName),
    RemovedAgent,
    UnidentifiedApp,
}

/// One time that somebody opened a sensitive record, for its owners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordReadView {
    pub read_at: Timestamp,
    pub person: Username,
    /// Missing once the version is gone.
    pub version: Option<i32>,
    pub reader: RecordReader,
}

/// Which assistants of the person can open a record, and how.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordAgentView {
    pub id: AgentId,
    pub name: String,
    pub level: RecordLevel,
    /// The person approved this record for it. Otherwise its general level allows it.
    pub approved: bool,
    /// Only for an approval that ends by itself.
    pub ends_at: Option<Timestamp>,
}

/// One version of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentFileView {
    pub id: RecordUuid,
    pub version_id: VersionUuid,
    pub version: i32,
    pub revision: i32,
    pub sensitive: bool,
    /// Of the person for the file, which can differ from the document that it is on.
    pub my_access: AclRole,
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
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    /// The documents that it is attached to and that the person can see.
    pub attached_to: Vec<RecordRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesResponse {
    pub files: Vec<FileListEntry>,
    pub next_cursor: Option<String>,
}

/// A change of one version: restore it as a new one, or move it to the trash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionMutationRequest {
    pub expected_revision: i32,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetSensitiveRequest {
    pub expected_revision: i32,
    pub sensitive: bool,
    /// Attached files that change with the document.
    #[serde(default)]
    pub also: Vec<AttachedRecordChange>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

// ============================================================================
// Sharing several records, and the trash
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsharedFileView {
    #[serde(flatten)]
    pub file: RecordRef,
    /// The person or circle can see the file already.
    pub shared: bool,
    /// Without their own share they would no longer see it. Not so for an owner, or if a circle shows it too.
    pub can_stop: bool,
}

/// The attached files that the person may share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsharedFilesResponse {
    pub files: Vec<UnsharedFileView>,
}

/// A file on a document that the person owns. It can be archived, moved, deleted or made sensitive together with
/// the document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedRecordView {
    #[serde(flatten)]
    pub record: RecordRef,
    pub revision: i32,
    pub archived: bool,
    /// The titles of the other documents that it is on and that the person can see.
    pub also_on: Vec<String>,
    /// The other people and the circles that it is shared with.
    pub shared_with: Vec<String>,
}

/// Share records with one person (`member` and `role`) or one circle (`circle` and `access`), all or none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareRecordsRequest {
    pub ids: Vec<RecordUuid>,
    #[serde(default)]
    pub member: Option<Username>,
    #[serde(default)]
    pub role: Option<AclRole>,
    #[serde(default)]
    pub circle: Option<CircleName>,
    #[serde(default)]
    pub access: Option<CircleAccess>,
    #[serde(default)]
    pub confirm_share_sensitive: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// Take records away from one person or one circle, all or none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnshareRecordsRequest {
    pub ids: Vec<RecordUuid>,
    #[serde(default)]
    pub member: Option<Username>,
    #[serde(default)]
    pub circle: Option<CircleName>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteRecordRequest {
    pub expected_revision: i32,
    /// Attached files that go to the trash with the document.
    #[serde(default)]
    pub also: Vec<AttachedRecordChange>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRecordResponse {
    /// Until then, an owner can restore it.
    pub purge_at: Timestamp,
}

/// A record in the trash, or one earlier version of a record that is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashEntryView {
    pub id: RecordUuid,
    pub version_id: Option<VersionUuid>,
    pub version: Option<i32>,
    pub kind: RecordKind,
    pub title: String,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub deleted_at: Option<Timestamp>,
    pub deleted_by: String,
    pub purge_at: Timestamp,
    /// Somebody else owns it too, so it cannot be deleted for good before that.
    pub other_owners: bool,
}

/// What should be gone already, because the clean-up did not run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverdueTrashView {
    pub records: i64,
    pub versions: i64,
    pub since: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrashResponse {
    pub entries: Vec<TrashEntryView>,
    pub overdue: OverdueTrashView,
}

/// Without a version, the whole record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RestoreFromTrashRequest {
    pub version_id: Option<VersionUuid>,
}

/// Delete for good what the person saw in the trash. Without a version, the whole record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteNowRequest {
    #[serde(default)]
    pub version_id: Option<VersionUuid>,
    /// As in the list. It differs if somebody restored it and deleted it again in the meantime.
    pub purge_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNameRequest {
    pub name: AgentName,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentDocumentVersionsResponse {
    pub record_id: RecordUuid,
    pub current_version: i32,
    /// For the next change of the record.
    pub revision: i32,
    pub hidden_earlier_versions: bool,
    pub versions: Vec<ContentVersionSummary>,
}

/// The contents of one version of a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionContentsView {
    pub mime_type: String,
    pub size_bytes: Option<u64>,
    pub external_uri: Option<String>,
    pub downloadable: bool,
    pub preview_kind: Option<PreviewKind>,
}

/// A version keeps its title and text, or name, description and contents. A document also keeps tags and dates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentVersionSummary {
    pub version_id: VersionUuid,
    pub version: i32,
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub title: String,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    /// Zero for a sensitive text, because PostgreSQL cannot count its characters.
    pub body_chars: i32,
    pub contents: Option<VersionContentsView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentVersionDetailResponse {
    pub record_id: RecordUuid,
    pub version_id: VersionUuid,
    pub version: i32,
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub title: String,
    pub body: String,
    pub body_total_chars: i64,
    pub body_offset: i64,
    pub body_truncated: bool,
    pub next_body_offset: Option<i64>,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub contents: Option<VersionContentsView>,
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
pub struct DocumentAccessSummary {
    pub members: Vec<DocumentMemberView>,
    pub circles: Vec<DocumentCircleView>,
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

// ============================================================================
// Resumable multipart and single-shot file upload schemas
// ============================================================================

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
    pub description: Option<ShortDescription>,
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
