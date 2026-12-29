use jiff::Timestamp;
use myctx_types::{
    AclRole, CircleName, FileKind, ImapFolder, PageNumber, PluginKind, PluginUuid, RecordKind,
    RecordLevel, RecordPrefix, RecordUuid, SyncMode, Username,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::access::sharing::CircleSummary;
use super::records::files::{AttachedDocument, FileDetails};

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
pub struct OrientPluginSummary {
    pub id: PluginUuid,
    pub kind: PluginKind,
    pub name: String,
    /// Those that `search_plugin_items` can take. Only for a mailbox.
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

/// Where the person sees or does what the assistant cannot. The same for everybody, so it tells the assistant nothing.
#[derive(Debug, Serialize)]
pub struct ConsolePages {
    pub trash: String,
    /// Missing if the server has them turned off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugins: Option<String>,
    pub requests: String,
    pub assistants: String,
    pub account: String,
}

/// All that `orient` returns without `context:read`. It does not say that there is a selection.
#[derive(Debug, Serialize)]
pub struct OrientLimitsOutput {
    pub level: RecordLevel,
    pub console_pages: ConsolePages,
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
    /// What the person lets the assistant do with ordinary records without asking, as far as its scopes allow it.
    pub level: RecordLevel,
    pub prefixes: Vec<PrefixEntry>,
    pub prefixes_truncated: bool,
    pub tags: Vec<TagEntry>,
    pub tags_truncated: bool,
    pub recent_documents: Vec<RecentDocumentSummary>,
    pub expiring_soon: Vec<ExpiringDocumentSummary>,
    pub expiring_has_more: bool,
    /// Whether the person lets the assistant use mail and Paperless. Missing if the server has no plugins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_plugins: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugins: Option<Vec<OrientPluginSummary>>,
    pub console_pages: ConsolePages,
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

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchFilesInput {
    pub query: Option<String>,
    pub kind: Option<FileKind>,
    pub space: Option<String>,
    pub prefix: Option<String>,
    /// Only files on this document.
    pub document_id: Option<String>,
    /// False: on no document that you can find.
    pub attached: Option<bool>,
    /// Only archived ones.
    pub archived: Option<bool>,
    pub cursor: Option<String>,
    /// 1..=50 (default 10).
    pub limit: Option<i64>,
}

/// A file in the results of `search_files`.
#[derive(Debug, Serialize)]
pub struct FileHit {
    pub id: RecordUuid,
    pub attached_to: Vec<AttachedDocument>,
    #[serde(flatten)]
    pub file: FileDetails,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<PageNumber>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SearchFilesOutput {
    pub files: Vec<FileHit>,
    pub next_cursor: Option<String>,
}
