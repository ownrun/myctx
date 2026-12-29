use jiff::Timestamp;
use myctx_access::{DocumentCircleRow, DocumentMemberRow};
use myctx_caller::{ErrorCode, ServiceError};
use myctx_records::documents::RecordChange;
use myctx_types::{
    AclRole, CircleName, ImapFolder, PageNumber, RecordKind, RecordLevel, RecordPrefix, RecordUuid,
    SourceKind, SourceUuid, SyncMode, Username,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::files::{FileContentsInfo, FileLinkInfo};
use super::sharing::CircleSummary;

pub const DEFAULT_GET_BODY_CHARS: u32 = 12_000;
pub const MIN_GET_BODY_CHARS: u32 = 200;
pub const MAX_GET_BODY_CHARS: u32 = 40_000;

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrientInput {
    pub space: Option<String>,
    /// 0..=20 (default 10).
    pub recent_limit: Option<u32>,
    /// Tags and prefixes. 1..=200 (default 100).
    pub tag_limit: Option<u32>,
    /// 1..=365 (default 90).
    pub expiring_days: Option<i32>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchRecordsInput {
    /// Omit to browse.
    pub query: Option<String>,
    /// Default both, or only documents with no filter but `space`.
    pub kind: Option<RecordKind>,
    pub space: Option<String>,
    /// This prefix and below.
    pub prefix: Option<String>,
    /// All of them.
    pub tags: Option<Vec<String>>,
    /// 1..=3650.
    pub expiring_within_days: Option<i32>,
    /// Default true. A list leaves out past travel unless you set it.
    pub include_overdue: Option<bool>,
    pub include_archived: Option<bool>,
    /// Username: what they see directly or through your circles. Your own: what others share with you. Only with `limit`, `offset`.
    pub shared_with: Option<String>,
    /// 1..=30 (default 10).
    pub limit: Option<u32>,
    /// From `next_offset`. A `query` finds its best 100.
    pub offset: Option<u32>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetRecordInput {
    /// Pass `id`, or `space` + `external_key`.
    pub id: Option<String>,
    pub space: Option<String>,
    pub external_key: Option<String>,
    pub body_offset: Option<u32>,
    /// 200..=40000 (default 12000).
    pub max_body_chars: Option<u32>,
    pub version: Option<i32>,
    pub include_versions: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct TagEntry {
    pub space: String,
    pub tag: String,
    pub document_count: i64,
    pub file_count: i64,
}

#[derive(Debug, Serialize)]
pub struct PrefixEntry {
    pub space: String,
    pub prefix: RecordPrefix,
    pub document_count: i64,
    pub file_count: i64,
}

#[derive(Debug, Serialize)]
pub struct RecentDocumentSummary {
    pub id: RecordUuid,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<Timestamp>,
    pub revision: i32,
    pub updated_at: Timestamp,
}

#[derive(Debug, Serialize)]
pub struct ExpiringDocumentSummary {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<Timestamp>,
    pub ends_on: Timestamp,
    pub days_left: i32,
    pub updated_at: Timestamp,
}

#[derive(Debug, Serialize)]
pub struct OrientSourceSummary {
    pub id: SourceUuid,
    pub kind: SourceKind,
    pub name: String,
    /// Those that `search_sources` can take. Only for a mailbox.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folders: Option<Vec<ImapFolder>>,
    pub sync_mode: SyncMode,
    pub enabled: bool,
    pub imported_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_success_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Tools take only the username, because two people can have the same name.
#[derive(Debug, Serialize)]
pub struct KnownUserEntry {
    pub member: Username,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
}

#[derive(Debug, Serialize)]
pub struct OrientOutput {
    /// The person that the assistant works for.
    pub username: String,
    pub allowed_spaces: Vec<String>,
    pub circles: Vec<CircleSummary>,
    /// Those that the person can see. Only `restore` of `manage_circle` works on them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub archived_circles: Vec<CircleName>,
    /// Everybody that a record can be shared with.
    pub known_users: Vec<KnownUserEntry>,
    pub effective_scopes: Vec<String>,
    /// The person lets the assistant use only some records and circles.
    pub selected_only: bool,
    /// What the assistant may do without asking.
    pub document_level: Option<RecordLevel>,
    pub file_level: Option<RecordLevel>,
    pub prefixes: Vec<PrefixEntry>,
    pub prefixes_truncated: bool,
    pub tags: Vec<TagEntry>,
    pub tags_truncated: bool,
    pub recent_documents: Vec<RecentDocumentSummary>,
    pub expiring_soon: Vec<ExpiringDocumentSummary>,
    pub expiring_has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<OrientSourceSummary>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources_console_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SearchHit {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: String,
    pub prefix: RecordPrefix,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_left: Option<i32>,
    pub revision: i32,
    pub sensitive: bool,
    pub needs_approval: bool,
    pub updated_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// The page of a file that matches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<PageNumber>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    pub match_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_access: Option<AclRole>,
}

#[derive(Debug, Serialize)]
pub struct SearchRecordsOutput {
    pub records: Vec<SearchHit>,
    pub returned: usize,
    pub has_more: bool,
    /// Missing at the end, and where only a narrower search helps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct RecordLinkEntry {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    pub archived: bool,
    pub relation: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Serialize)]
pub struct RecordLinks {
    pub outgoing: Vec<RecordLinkEntry>,
    pub incoming: Vec<RecordLinkEntry>,
}

/// The text of a document. Withheld from an assistant that must ask first.
#[derive(Debug, Serialize)]
pub struct DocumentText {
    pub body: String,
    pub body_offset: u32,
    pub body_total_chars: i32,
    pub body_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_body_offset: Option<u32>,
    pub version: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<i32>,
    pub is_historical: bool,
    /// Only for the current version, and not after an approval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_aliases: Option<Vec<String>>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub change: Option<RecordChange>,
}

#[derive(Debug, Serialize)]
pub struct VersionEntry {
    pub version: i32,
    pub title: String,
    pub changed_at: Timestamp,
    pub changed_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Versions {
    pub versions: Vec<VersionEntry>,
    pub versions_has_more: bool,
    /// There are versions from before the person got access.
    pub hidden_earlier_versions: bool,
}

#[derive(Debug, Serialize)]
pub struct GetRecordOutput {
    pub id: RecordUuid,
    /// The page for the person.
    pub console_url: String,
    pub kind: RecordKind,
    pub space: String,
    pub prefix: RecordPrefix,
    pub my_access: AclRole,
    pub title: String,
    pub sensitive: bool,
    /// True without `body` and the rest of the text.
    pub needs_approval: bool,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub text: Option<DocumentText>,
    /// What a file holds. Its `body` is the description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contents: Option<FileContentsInfo>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<Timestamp>,
    pub revision: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<Timestamp>,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub files: Vec<FileLinkInfo>,
    /// Get all with `search_files` and `document_id`.
    pub files_has_more: bool,
    /// Newest first. Missing if the assistant may not read the record without an approval.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub versions: Option<Versions>,
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<RecordLinks>,
}

/// Convert `get_record.body_offset` to a PostgreSQL `INTEGER`. One less than the largest leaves room for the
/// first character, which PostgreSQL counts as 1.
pub fn validate_body_offset(body_offset: u32) -> Result<i32, ServiceError> {
    i32::try_from(body_offset)
        .ok()
        .filter(|offset| *offset < i32::MAX)
        .ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::InvalidInput,
                format!("`body_offset` must be between 0 and {}.", i32::MAX - 1),
            )
        })
}
