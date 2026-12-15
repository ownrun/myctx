use std::fmt;

use base64::Engine as _;
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::FileLinkInfo;
pub use lifecontext_core::types::MAX_QUERY_CHARS;
use lifecontext_core::validated::{
    ExternalKey, ImapFolder, LinkRelation, MAX_EXTERNAL_KEY_CHARS as CORE_MAX_EXTERNAL_KEY_CHARS,
    MAX_LINK_RELATION_CHARS as CORE_MAX_LINK_RELATION_CHARS,
    MAX_MCP_AUDIT_REASON_CHARS as CORE_MAX_MCP_AUDIT_REASON_CHARS,
    MAX_SHORT_DESCRIPTION_CHARS as CORE_MAX_SHORT_DESCRIPTION_CHARS,
    MAX_TAG_CHARS as CORE_MAX_TAG_CHARS,
    MAX_UPLOAD_FILENAME_CHARS as CORE_MAX_UPLOAD_FILENAME_CHARS, McpAuditReason, SpaceName, Tag,
    UploadFilename, Username,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_TITLE_CHARS: usize = 300;
pub const MAX_BODY_CHARS: usize = 250_000;
pub const MAX_REASON_CHARS: usize = CORE_MAX_MCP_AUDIT_REASON_CHARS;
pub const MAX_DESCRIPTION_CHARS: usize = CORE_MAX_SHORT_DESCRIPTION_CHARS;
pub const MAX_EXTERNAL_KEY_CHARS: usize = CORE_MAX_EXTERNAL_KEY_CHARS;
pub const MAX_TAGS_COUNT: usize = 50;
pub const MAX_SEARCH_TAGS_COUNT: usize = 20;
pub const MAX_TAG_CHARS: usize = CORE_MAX_TAG_CHARS;
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
pub const MAX_CREATE_CIRCLES: usize = 10;
pub const MAX_CREATE_CO_OWNERS: usize = 20;
pub const MAX_FILENAME_CHARS: usize = CORE_MAX_UPLOAD_FILENAME_CHARS;
pub const MAX_LINK_RELATION_CHARS: usize = CORE_MAX_LINK_RELATION_CHARS;
pub const MAX_LINK_NOTE_CHARS: usize = CORE_MAX_SHORT_DESCRIPTION_CHARS;
pub const MAX_BULK_ARCHIVE_IDS: usize = 50;

pub const DEFAULT_GET_BODY_CHARS: u32 = 12_000;
pub const MIN_GET_BODY_CHARS: u32 = 200;
pub const MAX_GET_BODY_CHARS: u32 = 40_000;

pub const ACCEPTED_UPLOAD_MIME_TYPES: &[&str] = &[
    "application/pdf",
    "image/jpeg",
    "image/png",
    "image/gif",
    "image/webp",
    "image/heic",
];

pub const INLINE_IMAGE_MIME_TYPES: &[&str] =
    &["image/jpeg", "image/png", "image/gif", "image/webp"];

// ============================================================================
// Tool Inputs (Flat JSON Schemas for Claude iOS / Grok iOS reliability)
// ============================================================================

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OrientInput {
    pub space: Option<String>,
    /// 0..=20 (default 10).
    pub recent_limit: Option<u32>,
    /// 1..=200 (default 100).
    pub catalog_limit: Option<u32>,
    /// 1..=365 (default 90).
    pub expiring_days: Option<i32>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchItemsInput {
    /// FTS/fuzzy query; omit to browse.
    pub query: Option<String>,
    pub space: Option<String>,
    /// All required lowercase tags.
    pub tags: Option<Vec<String>>,
    /// Expiring within N days (1..=3650).
    pub expiring_within_days: Option<i32>,
    /// Default true.
    pub include_overdue: Option<bool>,
    /// Default false.
    pub include_archived: Option<bool>,
    /// 1..=30 (default 10).
    pub limit: Option<u32>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetItemInput {
    /// Pass `id`, or `space` + `external_key`.
    pub id: Option<String>,
    pub space: Option<String>,
    pub external_key: Option<String>,
    pub include_archived: Option<bool>,
    /// Body char offset (default 0).
    pub body_offset: Option<u32>,
    /// 200..=40000 (default 12000).
    pub max_body_chars: Option<u32>,
    /// Historical version (`>= 1`).
    pub version: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ClearableField {
    StartsOn,
    EndsOn,
    ExternalKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum AclRole {
    Owner,
    Write,
    Read,
}

impl AclRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Write => "write",
            Self::Read => "read",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum CircleLinkAccess {
    Write,
    Read,
}

impl CircleLinkAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Read => "read",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(inline)]
pub struct SaveItemCircleLink {
    pub circle: String,
    pub access: Option<CircleLinkAccess>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveItemInput {
    /// Omit to create/upsert; pass with `expected_version` to update.
    pub id: Option<String>,
    pub expected_version: Option<i32>,
    /// Create only (default personal).
    pub space: Option<String>,
    pub title: Option<String>,
    /// Markdown (no raw secrets).
    pub body: Option<String>,
    /// Lowercase tags.
    pub tags: Option<Vec<String>>,
    /// Synonyms, translations and name variants in article and chat languages. No secrets. [] clears.
    pub search_aliases: Option<Vec<String>>,
    /// `YYYY-MM-DD` or RFC 3339.
    pub starts_on: Option<String>,
    /// `YYYY-MM-DD` or RFC 3339.
    pub ends_on: Option<String>,
    /// Upsert slug in `space`.
    pub external_key: Option<String>,
    /// Create-only circle links.
    pub circles: Option<Vec<SaveItemCircleLink>>,
    /// Create-only co-owner roles.
    pub co_owners: Option<Vec<String>>,
    /// Fields to set NULL on update.
    pub clear_fields: Option<Vec<ClearableField>>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageItemAction {
    Archive,
    Restore,
    MoveSpace,
}

impl ManageItemAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Restore => "restore",
            Self::MoveSpace => "move_space",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageItemInput {
    pub action: ManageItemAction,
    pub id: Option<String>,
    /// Bulk `archive` (1..=50 UUIDs).
    pub ids: Option<Vec<String>>,
    /// File `archive`/`restore`.
    pub file_id: Option<String>,
    pub expected_version: Option<i32>,
    /// For `move_space`.
    pub target_space: Option<String>,
    /// Confirm secret share (`move_space`).
    pub confirm_share_secret: Option<bool>,
    pub reason: String,
}

#[derive(Debug)]
pub struct MoveItemSpaceInput {
    pub id: String,
    pub expected_version: i32,
    pub target_space: String,
    pub confirm_share_secret: Option<bool>,
    pub reason: String,
}

#[derive(Debug)]
pub struct ArchiveItemInput {
    pub id: Option<String>,
    pub expected_version: Option<i32>,
    pub file_id: Option<String>,
    pub ids: Option<Vec<String>>,
    pub reason: String,
}

#[derive(Debug)]
pub struct RestoreItemInput {
    pub id: Option<String>,
    pub expected_version: Option<i32>,
    pub file_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetFileInput {
    pub file_id: String,
    /// Return MCP image block for small raster images.
    pub inline_image: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateUploadLinkInput {
    pub item_id: String,
    pub description: Option<String>,
    /// File UUID to archive on upload.
    pub replace_file_id: Option<String>,
    pub reason: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadFileInput {
    pub item_id: String,
    pub filename: String,
    /// UTF-8 text (exclusive with `content_base64`).
    pub content_text: Option<String>,
    /// Base64 binary (exclusive with `content_text`).
    pub content_base64: Option<String>,
    pub mime_type: Option<String>,
    pub description: Option<String>,
    pub replace_file_id: Option<String>,
    pub reason: String,
}

impl fmt::Debug for UploadFileInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadFileInput")
            .field("item_id", &self.item_id)
            .field("filename", &self.filename)
            .field(
                "content_text_bytes",
                &self.content_text.as_ref().map(String::len),
            )
            .field(
                "content_base64_len",
                &self.content_base64.as_ref().map(String::len),
            )
            .field("mime_type", &self.mime_type)
            .field("description", &self.description)
            .field("replace_file_id", &self.replace_file_id)
            .field("reason", &self.reason)
            .finish()
    }
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetSecretInput {
    /// Pass `id`, or `space` + `external_key`.
    pub id: Option<String>,
    pub space: Option<String>,
    pub external_key: Option<String>,
    /// Historical version (`>= 1`).
    pub version: Option<i32>,
    pub reason: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetSecretInput {
    pub id: String,
    pub expected_version: Option<i32>,
    /// Sensitive key-value JSON object.
    pub secret: serde_json::Map<String, serde_json::Value>,
    /// Merge (default true) or replace (false).
    pub merge: Option<bool>,
    pub reason: String,
}

impl fmt::Debug for SetSecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.secret.keys().map(String::as_str).collect();
        f.debug_struct("SetSecretInput")
            .field("id", &self.id)
            .field("expected_version", &self.expected_version)
            .field("secret_keys", &keys)
            .field("merge", &self.merge)
            .field("reason", &self.reason)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageCircleAction {
    List,
    Create,
    Update,
    Archive,
    Restore,
    Invite,
    SetRole,
    Remove,
    Leave,
}

impl ManageCircleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Create => "create",
            Self::Update => "update",
            Self::Archive => "archive",
            Self::Restore => "restore",
            Self::Invite => "invite",
            Self::SetRole => "set_role",
            Self::Remove => "remove",
            Self::Leave => "leave",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageCircleInput {
    pub action: ManageCircleAction,
    /// Required except `list`.
    pub circle: Option<String>,
    /// `list` only (default true).
    pub include_archived: Option<bool>,
    pub description: Option<String>,
    pub auto_co_own: Option<bool>,
    pub member: Option<String>,
    pub role: Option<AclRole>,
    /// Required except `list`.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageItemAccessAction {
    AddMember,
    SetMemberRole,
    RemoveMember,
    Leave,
    LinkCircle,
    SetCircleAccess,
    UnlinkCircle,
}

impl ManageItemAccessAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AddMember => "add_member",
            Self::SetMemberRole => "set_member_role",
            Self::RemoveMember => "remove_member",
            Self::Leave => "leave",
            Self::LinkCircle => "link_circle",
            Self::SetCircleAccess => "set_circle_access",
            Self::UnlinkCircle => "unlink_circle",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageItemAccessInput {
    pub id: String,
    pub action: ManageItemAccessAction,
    pub member: Option<String>,
    pub role: Option<AclRole>,
    pub circle: Option<String>,
    pub access: Option<CircleLinkAccess>,
    pub confirm_share_secret: Option<bool>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageItemLinksAction {
    Link,
    Unlink,
}

impl ManageItemLinksAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Link => "link",
            Self::Unlink => "unlink",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageItemLinksInput {
    pub action: ManageItemLinksAction,
    pub from_id: String,
    pub to_id: String,
    /// `part_of`, `evidence_for`, `supersedes`, `related_to`.
    pub relation: String,
    pub note: Option<String>,
    pub reason: String,
}

// ============================================================================
// Tool Outputs
// ============================================================================

#[derive(Debug, Serialize)]
pub struct CatalogEntry {
    pub space: String,
    pub tag: String,
    pub item_count: i64,
    pub latest_update: Option<DateTime<Utc>>,
    pub next_expiry: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct RecentItemSummary {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<DateTime<Utc>>,
    pub version: i32,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ExpiringItemSummary {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<DateTime<Utc>>,
    pub ends_on: DateTime<Utc>,
    pub days_left: i32,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct CircleMemberSummary {
    pub member: String,
    pub role: String,
}

#[derive(Debug, Serialize)]
pub struct CircleSummary {
    pub name: String,
    pub description: String,
    pub my_role: String,
    pub auto_co_own: bool,
    pub member_count: i64,
    pub item_count: i64,
    pub members: Vec<CircleMemberSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct OrientSourceSummary {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub sync_mode: String,
    pub enabled: bool,
    pub imported_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OrientOutput {
    pub db_user: String,
    pub allowed_spaces: Vec<String>,
    pub circles: Vec<CircleSummary>,
    pub effective_scopes: Vec<String>,
    pub can_read_vault: bool,
    pub can_write_vault: bool,
    pub catalog: Vec<CatalogEntry>,
    pub catalog_truncated: bool,
    pub recent_items: Vec<RecentItemSummary>,
    pub expiring_soon: Vec<ExpiringItemSummary>,
    pub expiring_has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<OrientSourceSummary>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sources_console_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SearchHit {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_left: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i32>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub match_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_access: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SearchItemsOutput {
    pub items: Vec<SearchHit>,
    pub returned: usize,
    pub has_more: bool,
}

#[derive(Debug, Serialize)]
pub struct ItemMemberInfo {
    pub member: String,
    pub role: String,
    pub from_version: i32,
}

#[derive(Debug, Serialize)]
pub struct ItemCircleInfo {
    pub circle: String,
    pub access: String,
    pub from_version: i32,
}

#[derive(Debug, Serialize)]
pub struct ItemLinkEntry {
    pub item_id: Uuid,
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
pub struct ItemLinks {
    pub outgoing: Vec<ItemLinkEntry>,
    pub incoming: Vec<ItemLinkEntry>,
}

#[derive(Debug, Serialize)]
pub struct GetItemOutput {
    pub id: Uuid,
    pub space: String,
    pub my_access: String,
    pub title: String,
    pub body: String,
    pub body_offset: u32,
    pub body_total_chars: i32,
    pub body_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_body_offset: Option<u32>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<DateTime<Utc>>,
    pub version: i32,
    pub latest_version: i32,
    pub is_historical: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_fields: Option<Vec<String>>,
    pub files: Vec<FileLinkInfo>,
    pub has_secret: Option<bool>,
    pub members: Vec<ItemMemberInfo>,
    pub circles: Vec<ItemCircleInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<ItemLinks>,
}

#[derive(Debug, Serialize)]
pub struct SaveItemOutput {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<DateTime<Utc>>,
    pub version: i32,
    pub outcome: &'static str,
    pub changed: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
}

#[derive(Debug, Serialize)]
pub struct MoveItemSpaceOutput {
    pub id: Uuid,
    pub title: String,
    pub from_space: String,
    pub to_space: String,
    pub version: i32,
    pub changed: bool,
    pub audit_redaction: &'static str,
    pub attached_file_count: Option<i32>,
    pub has_attached_secret: Option<bool>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct ArchiveItemOutput {
    pub target: &'static str,
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i32>,
    pub archived: bool,
    pub changed: bool,
    pub archived_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct BulkArchiveOutput {
    pub outcome: &'static str,
    pub archived_ids: Vec<Uuid>,
    pub already_archived_ids: Vec<Uuid>,
    pub skipped_ids: Vec<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct RestoreItemOutput {
    pub target: &'static str,
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i32>,
    pub archived: bool,
    pub changed: bool,
}

#[derive(Debug, Serialize)]
pub struct GetFileOutput {
    #[serde(flatten)]
    pub file: FileLinkInfo,
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_title: Option<String>,
    pub item_archived: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_expires_at: Option<DateTime<Utc>>,
    pub inline_image_included: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inline_image_skipped_reason: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct ReplacingFileInfo {
    pub id: Uuid,
    pub filename: String,
    pub mime_type: String,
}

#[derive(Debug, Serialize)]
pub struct CreateUploadLinkOutput {
    pub upload_url: String,
    pub raw_upload_url: String,
    pub expires_at: DateTime<Utc>,
    pub ttl_secs: u64,
    pub item_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_title: Option<String>,
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacing_file: Option<ReplacingFileInfo>,
    pub max_bytes: u64,
    pub accepted_types: &'static [&'static str],
}

#[derive(Debug, Serialize)]
pub struct UploadFileOutput {
    #[serde(flatten)]
    pub file: FileLinkInfo,
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_file_id: Option<Uuid>,
}

#[derive(Serialize)]
pub struct GetSecretOutput {
    pub item_id: Uuid,
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<DateTime<Utc>>,
    pub version: i32,
    pub latest_version: i32,
    pub versions_available: Vec<i32>,
    pub is_historical: bool,
    pub secret: serde_json::Value,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_fields: Option<Vec<String>>,
}

impl fmt::Debug for GetSecretOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetSecretOutput")
            .field("item_id", &self.item_id)
            .field("space", &self.space)
            .field("title", &self.title)
            .field("ends_on", &self.ends_on)
            .field("version", &self.version)
            .field("latest_version", &self.latest_version)
            .field("versions_available", &self.versions_available)
            .field("is_historical", &self.is_historical)
            .field("secret", &"[REDACTED]")
            .field("updated_at", &self.updated_at)
            .field("updated_by", &self.updated_by)
            .field("actor_app", &self.actor_app)
            .field("change_reason", &self.change_reason)
            .field("changed_fields", &self.changed_fields)
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct SetSecretOutput {
    pub item_id: Uuid,
    pub version: i32,
    pub outcome: &'static str,
    pub changed: bool,
    pub keys: Vec<String>,
    pub merge: bool,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
}

#[derive(Debug, Serialize)]
pub struct ManageCircleOutput {
    pub circle: String,
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_co_own: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_role: Option<String>,
    pub members: Vec<CircleMemberSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detached_item_count: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct ManageCircleListOutput {
    pub action: &'static str,
    pub circles: Vec<CircleSummary>,
    pub known_users: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ManageItemAccessOutput {
    pub item_id: Uuid,
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_access: Option<String>,
    pub members: Vec<ItemMemberInfo>,
    pub circles: Vec<ItemCircleInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_attached_secret: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct ManageItemLinksOutput {
    pub action: &'static str,
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub relation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub changed: bool,
}

// ============================================================================
// Unified External Sources MCP Tool Schemas (enabled when `[sources] enabled = true`)
// ============================================================================

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchSourcesInput {
    /// Omit to search all enabled sources.
    pub source_id: Option<String>,
    /// `imap` or `paperless`.
    pub kind: Option<String>,
    pub query: Option<String>,
    /// IMAP only.
    pub folder: Option<String>,
    /// IMAP sender filter.
    pub from: Option<String>,
    /// IMAP `YYYY-MM-DD` (inclusive).
    pub since: Option<String>,
    /// IMAP `YYYY-MM-DD` (exclusive).
    pub before: Option<String>,
    /// `new`, `imported`, `archived`, `dismissed`, `all`.
    pub status: Option<String>,
    /// 1..=30 (default 15).
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct EmailSearchThreadMember {
    pub uid: u32,
    pub uidvalidity: u32,
    pub folder: String,
    pub from: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    pub has_attachments: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    pub import_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_item_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    pub matched: bool,
}

#[derive(Debug, Serialize)]
pub struct SourceSearchHit {
    pub source_id: Uuid,
    pub source_name: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    pub import_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_item_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    // IMAP fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unseen: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_attachments: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_count: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_participants: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_messages: Vec<EmailSearchThreadMember>,
    // Paperless fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correspondent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paperless_tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_serial_number: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct SearchSourceStatus {
    pub source_id: Uuid,
    pub source_name: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub folder: String,
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub uidvalidity: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub hit_count: usize,
    pub new_count: usize,
}

#[derive(Debug, Serialize)]
pub struct SearchSourcesOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_matches: Option<usize>,
    pub returned: usize,
    pub sources: Vec<SearchSourceStatus>,
    pub items: Vec<SourceSearchHit>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetSourceItemInput {
    pub source_id: String,
    /// Paperless only.
    pub document_id: Option<u64>,
    /// IMAP only.
    pub folder: Option<String>,
    /// IMAP only.
    pub uid: Option<u32>,
    /// IMAP only.
    pub uidvalidity: Option<u32>,
    /// 100..=40000 (default 8000).
    pub max_body_chars: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct EmailAttachmentSummary {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub importable: bool,
}

#[derive(Debug, Serialize)]
pub struct GetSourceItemOutput {
    pub source_id: Uuid,
    pub source_name: String,
    pub kind: &'static str,
    pub external_key: String,
    pub body: String,
    pub body_total_chars: usize,
    pub body_truncated: bool,
    pub import_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_item_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    // IMAP fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<EmailAttachmentSummary>>,
    // Paperless fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correspondent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_serial_number: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_save_pdf: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(inline)]
pub struct ImportThreadMessageInput {
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportSourceItemInput {
    pub source_id: String,
    /// Paperless only.
    pub document_id: Option<u64>,
    /// Single IMAP email.
    pub folder: Option<String>,
    pub uid: Option<u32>,
    pub uidvalidity: Option<u32>,
    /// IMAP thread as one item.
    pub thread_messages: Option<Vec<ImportThreadMessageInput>>,
    pub space: Option<String>,
    pub title: Option<String>,
    pub tags: Option<Vec<String>>,
    /// Save attachments/PDF.
    pub save_attachments: Option<bool>,
    /// Optional target item to link.
    pub link_to_id: Option<String>,
    pub link_relation: Option<String>,
    pub link_note: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ImportSourceItemOutput {
    pub kind: &'static str,
    pub outcome: &'static str,
    pub item_id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdf_saved: Option<bool>,
    pub attachments_saved: u32,
    pub link_added: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub messages_imported: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageSourceAction {
    SetupLink,
    Sync,
    Update,
    Dismiss,
    Undismiss,
}

impl ManageSourceAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SetupLink => "setup_link",
            Self::Sync => "sync",
            Self::Update => "update",
            Self::Dismiss => "dismiss",
            Self::Undismiss => "undismiss",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageSourceInput {
    pub action: ManageSourceAction,
    /// Optional for `setup_link`; required otherwise.
    pub source_id: Option<String>,
    /// `imap` or `paperless` (`setup_link`).
    pub kind: Option<String>,
    pub name: Option<String>,
    /// IMAP host or Paperless URL (`setup_link`; no secrets).
    pub host_or_url: Option<String>,
    /// IMAP login (`setup_link`; never passwords).
    pub username: Option<String>,
    /// `manual` (default: triage in Feed) or `auto` (auto-imports all emails straight to Documents; only set if user explicitly asks).
    pub sync_mode: Option<String>,
    pub enabled: Option<bool>,
    /// Feed item key (`dismiss`/`undismiss`).
    pub external_key: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceSetupLinkOutput {
    pub action: &'static str,
    pub url: String,
    pub expires_at: String,
    pub mode: &'static str,
    pub instructions: String,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceSyncOutput {
    pub action: &'static str,
    pub source_id: Uuid,
    pub source_name: String,
    pub target_space: String,
    pub fetched_messages: u32,
    pub imported_items: u32,
    pub attached_files: u32,
    pub skipped_filtered: u32,
    pub skipped_oversized: u32,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceUpdateOutput {
    pub action: &'static str,
    pub source_id: Uuid,
    pub kind: &'static str,
    pub name: String,
    pub sync_mode: &'static str,
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceTriageOutput {
    pub action: &'static str,
    pub source_id: Uuid,
    pub external_key: String,
    pub import_status: &'static str,
}

// ============================================================================
// Validation & Normalization Helpers
// ============================================================================

/// Validate and normalize a space name (`^[a-z][a-z0-9_-]*$`, max 63 chars).
pub fn normalize_space(raw: &str) -> Result<String, AppError> {
    SpaceName::try_new(raw)
        .map(SpaceName::into_inner)
        .map_err(AppError::from)
}

/// Normalize optional space filter.
pub fn normalize_opt_space(raw: Option<&str>) -> Result<Option<String>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => Ok(Some(normalize_space(s)?)),
    }
}

/// Aliases are phrases, independent of the catalog tag syntax.
pub fn normalize_search_aliases(terms: &[String]) -> Result<Vec<String>, AppError> {
    if terms.len() > 32 {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide at most 32 search aliases.",
        ));
    }
    let mut result = Vec::with_capacity(terms.len());
    for term in terms {
        let term = term.trim().to_lowercase();
        if !term.chars().any(char::is_alphanumeric)
            || term.chars().any(char::is_control)
            || term.chars().count() > 63
            || term
                .split(|c: char| !c.is_alphanumeric())
                .any(|w| w.chars().count() > 40)
        {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Use short search aliases with letters or digits (max 63 characters, 40 per word).",
            ));
        }
        result.push(term);
    }
    result.sort();
    result.dedup();
    Ok(result)
}

/// Normalize tag list to sorted, deduplicated lowercase strings.
pub fn normalize_tags(tags: &[String], max_count: usize) -> Result<Vec<String>, AppError> {
    if tags.len() > max_count {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Too many tags: maximum is {max_count}."),
        ));
    }
    let mut out = Vec::with_capacity(tags.len());
    for raw in tags {
        if raw.trim().is_empty() {
            continue;
        }
        out.push(Tag::try_new(raw)?.into_inner());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Validate a required non-empty audit reason (`1..=200` chars).
pub fn validate_reason(raw: &str) -> Result<String, AppError> {
    McpAuditReason::try_new(raw)
        .map(McpAuditReason::into_inner)
        .map_err(AppError::from)
}

/// Validate an optional audit reason (`<= 200` chars).
pub fn validate_opt_reason(raw: Option<&str>) -> Result<String, AppError> {
    match raw {
        None => Ok(String::new()),
        Some(s) if s.trim().is_empty() => Ok(String::new()),
        Some(s) => McpAuditReason::try_new(s)
            .map(McpAuditReason::into_inner)
            .map_err(AppError::from),
    }
}

/// Parse ISO-8601 date (`YYYY-MM-DD` -> UTC midnight `00:00:00Z`) or RFC 3339 timestamp.
pub fn parse_iso_timestamp(raw: &str, field_name: &str) -> Result<DateTime<Utc>, AppError> {
    let trimmed = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let naive_midnight = date.and_hms_opt(0, 0, 0).ok_or_else(|| {
            AppError::tool(
                McpErrorCode::InvalidInput,
                format!("Invalid date for `{field_name}`."),
            )
        })?;
        return Ok(Utc.from_utc_datetime(&naive_midnight));
    }
    Err(AppError::tool(
        McpErrorCode::InvalidInput,
        format!(
            "Invalid `{field_name}`: expected ISO-8601 date (`YYYY-MM-DD`) or RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`)."
        ),
    ))
}

pub fn parse_opt_timestamp(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<DateTime<Utc>>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) => Ok(Some(parse_iso_timestamp(s, field_name)?)),
    }
}

pub fn validate_external_key(raw: &str) -> Result<String, AppError> {
    ExternalKey::try_new(raw)
        .map(ExternalKey::into_inner)
        .map_err(AppError::from)
}

pub fn parse_uuid(raw: &str, field_name: &str) -> Result<Uuid, AppError> {
    Uuid::parse_str(raw.trim()).map_err(|_| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Invalid UUID for `{field_name}`."),
        )
    })
}

pub fn parse_opt_uuid(raw: Option<&str>, field_name: &str) -> Result<Option<Uuid>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) => Ok(Some(parse_uuid(s, field_name)?)),
    }
}

/// Normalize a target member role name (reuses `Username` rules: lowercase identifier, never system or `space_*` role).
pub fn normalize_member_role(raw: &str, field_name: &str) -> Result<String, AppError> {
    Username::parse_normalized(raw)
        .map(Username::into_inner)
        .map_err(|err| {
            AppError::tool(
                McpErrorCode::InvalidInput,
                format!("Invalid `{field_name}`: {err}."),
            )
        })
}

/// Validate `get_item.body_offset` (`0..=MAX_BODY_CHARS`) and convert safely to PostgreSQL `INTEGER`.
pub fn validate_body_offset(body_offset: u32) -> Result<i32, AppError> {
    if body_offset > MAX_BODY_CHARS as u32 {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`body_offset` must be between 0 and {MAX_BODY_CHARS}."),
        ));
    }
    Ok(body_offset as i32)
}

/// Validate a non-empty upload filename (`1..=MAX_FILENAME_CHARS` chars).
pub fn validate_upload_filename(raw: &str) -> Result<String, AppError> {
    UploadFilename::try_new(raw)
        .map(UploadFilename::into_inner)
        .map_err(AppError::from)
}

/// Parse a strict `YYYY-MM-DD` date filter for IMAP `SINCE` / `BEFORE`.
pub fn parse_imap_date_filter(raw: &str, field_name: &str) -> Result<NaiveDate, AppError> {
    let trimmed = raw.trim();
    NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").map_err(|_| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Invalid `{field_name}`: expected ISO date `YYYY-MM-DD`."),
        )
    })
}

pub fn parse_opt_imap_date_filter(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<NaiveDate>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => Ok(Some(parse_imap_date_filter(s, field_name)?)),
    }
}

/// Validate an IMAP folder name (1..=200 chars, no control characters or CRLF).
pub fn validate_imap_folder(raw: &str) -> Result<String, AppError> {
    ImapFolder::try_new(raw)
        .map(ImapFolder::into_inner)
        .map_err(AppError::from)
}

/// Parse optional `search_emails.status` filter (`"all"`, `"new"`, `"imported"`, `"archived"`, `"dismissed"`).
pub fn parse_email_status_filter(
    raw: Option<&str>,
) -> Result<Option<lifecontext_sources::EmailImportStatus>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "all" => Ok(None),
        "new" => Ok(Some(lifecontext_sources::EmailImportStatus::New)),
        "imported" => Ok(Some(lifecontext_sources::EmailImportStatus::Imported)),
        "archived" => Ok(Some(lifecontext_sources::EmailImportStatus::Archived)),
        "dismissed" => Ok(Some(lifecontext_sources::EmailImportStatus::Dismissed)),
        other => Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "Invalid `status` {other:?}: expected one of `all`, `new`, `imported`, `archived`, or `dismissed`."
            ),
        )),
    }
}

/// Validate an optional IMAP search filter term (rejects CRLF/NUL/control chars and overlong inputs).
pub fn validate_imap_search_term(
    raw: Option<&str>,
    field_name: &str,
    max_chars: usize,
) -> Result<Option<String>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "Invalid `{field_name}`: control characters (including CR/LF) are not allowed."
            ),
        ));
    }
    if trimmed.chars().count() > max_chars {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`{field_name}` exceeds maximum length of {max_chars} characters."),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Normalize and validate a typed item-link relation slug (`^[a-z][a-z0-9_]{0,31}$`).
pub fn normalize_link_relation(raw: &str) -> Result<String, AppError> {
    LinkRelation::try_new(raw)
        .map(LinkRelation::into_inner)
        .map_err(AppError::from)
}

/// Decode and bound mutually exclusive `content_text` / `content_base64` for direct MCP file uploads.
/// Returns `(raw_bytes, is_text)` where `is_text` is `true` when `content_text` was supplied.
pub fn decode_upload_content(
    content_text: Option<&str>,
    content_base64: Option<&str>,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), AppError> {
    match (content_text, content_base64) {
        (Some(_), Some(_)) => Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide either `content_text` or `content_base64`, not both.",
        )),
        (None, None) => Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Provide either `content_text` or `content_base64`.",
        )),
        (Some(text), None) => {
            if text.is_empty() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`content_text` must not be empty.",
                ));
            }
            if text.len() > max_bytes {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "File content ({} bytes) exceeds direct upload limit of {max_bytes} bytes; call `create_upload_link` and stream to `raw_upload_url` instead.",
                        text.len()
                    ),
                ));
            }
            Ok((text.as_bytes().to_vec(), true))
        }
        (None, Some(b64)) => {
            let cleaned: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if cleaned.is_empty() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "`content_base64` must not be empty.",
                ));
            }
            let max_b64_len = max_bytes.div_ceil(3).saturating_mul(4).saturating_add(4);
            if cleaned.len() > max_b64_len {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "Encoded `content_base64` exceeds direct upload limit of {max_bytes} bytes; call `create_upload_link` and stream to `raw_upload_url` instead."
                    ),
                ));
            }
            let decoded = [
                &base64::engine::general_purpose::STANDARD,
                &base64::engine::general_purpose::STANDARD_NO_PAD,
                &base64::engine::general_purpose::URL_SAFE,
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            ]
            .into_iter()
            .find_map(|engine| engine.decode(&cleaned).ok())
            .ok_or_else(|| {
                AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Invalid `content_base64`: expected valid standard or URL-safe base64.",
                )
            })?;
            if decoded.is_empty() {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Decoded `content_base64` must not be empty.",
                ));
            }
            if decoded.len() > max_bytes {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!(
                        "Decoded file ({} bytes) exceeds direct upload limit of {max_bytes} bytes; call `create_upload_link` and stream to `raw_upload_url` instead.",
                        decoded.len()
                    ),
                ));
            }
            Ok((decoded, false))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use schemars::schema_for;

    #[rstest]
    #[case::date_only("2026-05-01", "starts_on", Some("2026-05-01T00:00:00+00:00"))]
    #[case::rfc3339_offset(
        "2026-05-01T14:30:00-04:00",
        "ends_on",
        Some("2026-05-01T18:30:00+00:00")
    )]
    #[case::rfc3339_utc("2026-12-13T00:00:00Z", "starts_on", Some("2026-12-13T00:00:00+00:00"))]
    #[case::rejects_us_slash_date("05/01/2026", "starts_on", None)]
    #[case::rejects_garbage("not-a-date", "ends_on", None)]
    #[case::rejects_empty("", "starts_on", None)]
    fn parse_iso_timestamp_cases(
        #[case] input: &str,
        #[case] field: &str,
        #[case] expected_rfc3339: Option<&str>,
    ) {
        let parsed = parse_iso_timestamp(input, field)
            .ok()
            .map(|d| d.to_rfc3339());
        assert_eq!(parsed.as_deref(), expected_rfc3339);
    }

    #[rstest]
    #[case::trims_and_lowercases("  Family ", Some("family"))]
    #[case::allows_underscore_and_dash("kid_1-notes", Some("kid_1-notes"))]
    #[case::rejects_leading_digit("1bad", None)]
    #[case::rejects_whitespace("bad space", None)]
    #[case::rejects_empty("", None)]
    #[case::rejects_leading_dash("-bad", None)]
    fn normalize_space_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
        assert_eq!(normalize_space(raw).ok().as_deref(), expected);
    }

    #[test]
    fn search_aliases_are_bounded_multilingual_phrases() -> anyhow::Result<()> {
        assert_eq!(
            normalize_search_aliases(&[
                " Брекеты ".into(),
                "Dental care".into(),
                "брекеты".into()
            ])?,
            ["dental care", "брекеты"]
        );
        assert!(normalize_search_aliases(&[])?.is_empty());
        for bad in ["", "?!", "a\0b", &"x".repeat(41), &"x ".repeat(33)] {
            assert!(normalize_search_aliases(&[bad.into()]).is_err());
        }
        assert!(normalize_search_aliases(&vec!["test".into(); 33]).is_err());
        Ok(())
    }

    #[test]
    fn normalize_tags_deduplicates_lowercases_and_sorts() -> anyhow::Result<()> {
        let tags = normalize_tags(
            &[
                "Travel".into(),
                " italy ".into(),
                "travel".into(),
                "  ".into(),
            ],
            MAX_TAGS_COUNT,
        )?;
        assert_eq!(tags, vec!["italy", "travel"]);
        Ok(())
    }

    #[test]
    fn reason_and_external_key_validation() -> anyhow::Result<()> {
        assert_eq!(validate_reason("  updated hotel  ")?, "updated hotel");
        assert!(validate_reason("   ").is_err());
        assert!(validate_reason(&"x".repeat(MAX_REASON_CHARS + 1)).is_err());

        assert_eq!(validate_external_key(" google_doc:123 ")?, "google_doc:123");
        assert!(validate_external_key(" ").is_err());
        Ok(())
    }

    #[rstest]
    #[case::zero(0, Ok(0))]
    #[case::max_allowed(MAX_BODY_CHARS as u32, Ok(MAX_BODY_CHARS as i32))]
    #[case::one_past_max(MAX_BODY_CHARS as u32 + 1, Err(McpErrorCode::InvalidInput))]
    #[case::i32_overflow(i32::MAX as u32 + 1, Err(McpErrorCode::InvalidInput))]
    #[case::u32_max(u32::MAX, Err(McpErrorCode::InvalidInput))]
    fn validate_body_offset_cases(
        #[case] offset: u32,
        #[case] expected: Result<i32, McpErrorCode>,
    ) -> anyhow::Result<()> {
        match expected {
            Ok(v) => assert_eq!(validate_body_offset(offset)?, v),
            Err(code) => {
                let Err(err) = validate_body_offset(offset) else {
                    anyhow::bail!("expected error for offset {offset}");
                };
                assert_eq!(err.mcp_error_payload().error.code, code);
            }
        }
        Ok(())
    }

    #[test]
    fn all_tool_input_schemas_are_flat_objects() -> anyhow::Result<()> {
        let schemas = [
            serde_json::to_value(schema_for!(OrientInput))?,
            serde_json::to_value(schema_for!(SearchItemsInput))?,
            serde_json::to_value(schema_for!(GetItemInput))?,
            serde_json::to_value(schema_for!(SaveItemInput))?,
            serde_json::to_value(schema_for!(ManageItemInput))?,
            serde_json::to_value(schema_for!(GetFileInput))?,
            serde_json::to_value(schema_for!(CreateUploadLinkInput))?,
            serde_json::to_value(schema_for!(UploadFileInput))?,
            serde_json::to_value(schema_for!(GetSecretInput))?,
            serde_json::to_value(schema_for!(SetSecretInput))?,
            serde_json::to_value(schema_for!(SearchSourcesInput))?,
            serde_json::to_value(schema_for!(GetSourceItemInput))?,
            serde_json::to_value(schema_for!(ImportSourceItemInput))?,
            serde_json::to_value(schema_for!(ManageSourceInput))?,
            serde_json::to_value(schema_for!(ManageCircleInput))?,
            serde_json::to_value(schema_for!(ManageItemAccessInput))?,
            serde_json::to_value(schema_for!(ManageItemLinksInput))?,
        ];
        assert_eq!(schemas.len(), 17);

        for schema in &schemas {
            assert_eq!(schema.get("type").and_then(|v| v.as_str()), Some("object"));
            assert!(
                schema.get("oneOf").is_none(),
                "schema must not have top-level oneOf"
            );
            assert!(
                schema.get("anyOf").is_none(),
                "schema must not have top-level anyOf"
            );
            assert!(
                schema.get("allOf").is_none(),
                "schema must not have top-level allOf"
            );
            assert_eq!(
                schema.get("additionalProperties").and_then(|v| v.as_bool()),
                Some(false),
                "schema must set additionalProperties: false"
            );
        }
        Ok(())
    }

    #[rstest]
    #[case::valid_user("  Alice ", Some("alice"))]
    #[case::valid_underscore("kid_1", Some("kid_1"))]
    #[case::rejects_system_postgres("postgres", None)]
    #[case::rejects_system_context("context", None)]
    #[case::rejects_proxy_role("lifecontext_mcp", None)]
    #[case::rejects_space_role("space_family", None)]
    #[case::rejects_empty(" ", None)]
    fn normalize_member_role_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
        assert_eq!(
            normalize_member_role(raw, "member").ok().as_deref(),
            expected
        );
    }

    #[test]
    fn manage_circle_and_item_access_inputs_reject_unknown_fields() -> anyhow::Result<()> {
        let valid_circle: ManageCircleInput = serde_json::from_value(serde_json::json!({
            "action": "create",
            "circle": "trips",
            "description": "Trip planning",
            "auto_co_own": false,
            "reason": "create trips circle"
        }))?;
        assert_eq!(valid_circle.action, ManageCircleAction::Create);
        assert_eq!(valid_circle.circle.as_deref(), Some("trips"));

        let list_circles: ManageCircleInput = serde_json::from_value(serde_json::json!({
            "action": "list",
            "include_archived": false
        }))?;
        assert_eq!(list_circles.action, ManageCircleAction::List);
        assert!(list_circles.circle.is_none());
        assert!(list_circles.reason.is_none());
        assert_eq!(list_circles.include_archived, Some(false));

        assert!(
            serde_json::from_value::<ManageCircleInput>(serde_json::json!({
                "action": "create",
                "circle": "trips",
                "reason": "test",
                "unexpected": true
            }))
            .is_err()
        );

        let valid_acl: ManageItemAccessInput = serde_json::from_value(serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "action": "link_circle",
            "circle": "family",
            "access": "read",
            "confirm_share_secret": true,
            "reason": "share itinerary"
        }))?;
        assert_eq!(valid_acl.action, ManageItemAccessAction::LinkCircle);
        assert_eq!(valid_acl.access, Some(CircleLinkAccess::Read));

        assert!(
            serde_json::from_value::<ManageItemAccessInput>(serde_json::json!({
                "id": "00000000-0000-0000-0000-000000000001",
                "action": "leave",
                "reason": "test",
                "extra_field": 1
            }))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn upload_file_input_rejects_unknown_fields_and_redacts_debug() -> anyhow::Result<()> {
        let valid: UploadFileInput = serde_json::from_value(serde_json::json!({
            "item_id": "00000000-0000-0000-0000-000000000001",
            "filename": "notes.txt",
            "content_text": "super-secret-body",
            "mime_type": "text/plain",
            "description": "Trip notes",
            "reason": "attach notes"
        }))?;
        let dbg = format!("{valid:?}");
        assert!(!dbg.contains("super-secret-body"));
        assert!(dbg.contains("content_text_bytes: Some(17)"));

        assert!(
            serde_json::from_value::<UploadFileInput>(serde_json::json!({
                "item_id": "00000000-0000-0000-0000-000000000001",
                "filename": "notes.txt",
                "content_text": "hi",
                "reason": "test",
                "unknown": true
            }))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn decode_upload_content_validates_exclusivity_base64_variants_and_bounds() -> anyhow::Result<()>
    {
        // Text
        let (bytes, is_text) = decode_upload_content(Some("hello"), None, 16)?;
        assert_eq!(bytes, b"hello");
        assert!(is_text);

        // Standard base64 with whitespace
        let (bytes, is_text) = decode_upload_content(None, Some("aGVs\nbG8="), 16)?;
        assert_eq!(bytes, b"hello");
        assert!(!is_text);

        // URL-safe base64 without padding (`[0xfb, 0xff, 0xfe]` -> `-__-`)
        let (bytes, is_text) = decode_upload_content(None, Some("-__-"), 16)?;
        assert_eq!(bytes, vec![0xfb, 0xff, 0xfe]);
        assert!(!is_text);

        // Mutually exclusive / empty / malformed / oversized rejections
        assert!(decode_upload_content(Some("a"), Some("YQ=="), 16).is_err());
        assert!(decode_upload_content(None, None, 16).is_err());
        assert!(decode_upload_content(Some(""), None, 16).is_err());
        assert!(decode_upload_content(None, Some("   "), 16).is_err());
        assert!(decode_upload_content(None, Some("not!base64!"), 16).is_err());
        assert!(decode_upload_content(Some("12345"), None, 4).is_err());
        assert!(decode_upload_content(None, Some("MTIzNDU="), 4).is_err());
        Ok(())
    }

    #[test]
    fn validate_upload_filename_rejects_empty_and_overlong() -> anyhow::Result<()> {
        assert_eq!(validate_upload_filename("  scan.pdf ")?, "scan.pdf");
        assert!(validate_upload_filename("   ").is_err());
        assert!(validate_upload_filename(&"a".repeat(MAX_FILENAME_CHARS + 1)).is_err());
        Ok(())
    }

    #[rstest]
    #[case::canonical("  Evidence_For ", Some("evidence_for"))]
    #[case::digits_and_underscore("part_of_2026", Some("part_of_2026"))]
    #[case::rejects_hyphen("part-of", None)]
    #[case::rejects_leading_digit("1part", None)]
    #[case::rejects_space("part of", None)]
    #[case::rejects_empty("  ", None)]
    fn normalize_link_relation_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
        assert_eq!(normalize_link_relation(raw).ok().as_deref(), expected);
    }

    #[test]
    fn normalize_link_relation_rejects_overlong() {
        assert!(normalize_link_relation(&"a".repeat(MAX_LINK_RELATION_CHARS)).is_ok());
        assert!(normalize_link_relation(&"a".repeat(MAX_LINK_RELATION_CHARS + 1)).is_err());
    }

    #[test]
    fn manage_item_links_input_rejects_unknown_fields() -> anyhow::Result<()> {
        let valid: ManageItemLinksInput = serde_json::from_value(serde_json::json!({
            "action": "link",
            "from_id": "00000000-0000-0000-0000-000000000001",
            "to_id": "00000000-0000-0000-0000-000000000002",
            "relation": "evidence_for",
            "note": "Lease exhibit A",
            "reason": "link lease to dossier"
        }))?;
        assert_eq!(valid.action, ManageItemLinksAction::Link);
        assert_eq!(valid.relation, "evidence_for");

        assert!(
            serde_json::from_value::<ManageItemLinksInput>(serde_json::json!({
                "action": "unlink",
                "from_id": "00000000-0000-0000-0000-000000000001",
                "to_id": "00000000-0000-0000-0000-000000000002",
                "relation": "evidence_for",
                "reason": "unlink",
                "extra": 1
            }))
            .is_err()
        );
        Ok(())
    }

    #[rstest]
    #[case::valid("2026-12-13", true)]
    #[case::trims_spaces(" 2025-01-05 ", true)]
    #[case::rejects_rfc3339("2026-12-13T00:00:00Z", false)]
    #[case::rejects_slash("12/13/2026", false)]
    #[case::rejects_invalid_month("2026-13-01", false)]
    #[case::rejects_empty("", false)]
    fn parse_imap_date_filter_cases(#[case] raw: &str, #[case] ok: bool) {
        assert_eq!(
            parse_imap_date_filter(raw, "since").is_ok(),
            ok,
            "raw={raw:?}"
        );
    }

    #[rstest]
    #[case::valid_inbox("INBOX", true)]
    #[case::valid_nested("[Gmail]/All Mail", true)]
    #[case::rejects_empty("  ", false)]
    #[case::rejects_crlf("INBOX\r\nLOGOUT", false)]
    #[case::rejects_nul("INBOX\0", false)]
    fn validate_imap_folder_cases(#[case] raw: &str, #[case] ok: bool) {
        assert_eq!(validate_imap_folder(raw).is_ok(), ok, "raw={raw:?}");
    }

    #[test]
    fn unified_source_tool_inputs_reject_unknown_fields_and_control_chars() -> anyhow::Result<()> {
        let search: SearchSourcesInput = serde_json::from_value(serde_json::json!({
            "source_id": "00000000-0000-0000-0000-000000000001",
            "kind": "imap",
            "folder": "INBOX",
            "query": "invoice",
            "from": "billing@example.com",
            "since": "2026-01-01",
            "before": "2026-12-31",
            "status": "new",
            "limit": 10
        }))?;
        assert_eq!(search.limit, Some(10));
        assert_eq!(search.status.as_deref(), Some("new"));
        assert_eq!(search.kind.as_deref(), Some("imap"));

        // Unified cross-source search omits `source_id`
        let unified_search: SearchSourcesInput = serde_json::from_value(serde_json::json!({
            "kind": "paperless",
            "query": "passport",
            "status": "new",
            "limit": 15
        }))?;
        assert!(unified_search.source_id.is_none());
        assert_eq!(unified_search.kind.as_deref(), Some("paperless"));

        assert_eq!(parse_email_status_filter(None)?, None);
        assert_eq!(parse_email_status_filter(Some("all"))?, None);
        assert_eq!(
            parse_email_status_filter(Some(" NEW "))?,
            Some(lifecontext_sources::EmailImportStatus::New)
        );
        assert_eq!(
            parse_email_status_filter(Some("imported"))?,
            Some(lifecontext_sources::EmailImportStatus::Imported)
        );
        assert_eq!(
            parse_email_status_filter(Some("archived"))?,
            Some(lifecontext_sources::EmailImportStatus::Archived)
        );
        assert_eq!(
            parse_email_status_filter(Some("dismissed"))?,
            Some(lifecontext_sources::EmailImportStatus::Dismissed)
        );
        assert!(matches!(
            parse_email_status_filter(Some("bogus")),
            Err(err) if err.mcp_error_payload().error.code == McpErrorCode::InvalidInput
        ));
        assert!(
            serde_json::from_value::<SearchSourcesInput>(serde_json::json!({
                "source_id": "00000000-0000-0000-0000-000000000001",
                "extra": true
            }))
            .is_err()
        );

        let get_imap: GetSourceItemInput = serde_json::from_value(serde_json::json!({
            "source_id": "00000000-0000-0000-0000-000000000001",
            "folder": "INBOX",
            "uid": 42,
            "uidvalidity": 1001,
            "max_body_chars": 8000
        }))?;
        assert_eq!(get_imap.uid, Some(42));
        let get_pl: GetSourceItemInput = serde_json::from_value(serde_json::json!({
            "source_id": "00000000-0000-0000-0000-000000000001",
            "document_id": 77
        }))?;
        assert_eq!(get_pl.document_id, Some(77));
        assert!(
            serde_json::from_value::<GetSourceItemInput>(serde_json::json!({
                "source_id": "00000000-0000-0000-0000-000000000001",
                "document_id": 77,
                "unknown": 1
            }))
            .is_err()
        );

        let imp_thread: ImportSourceItemInput = serde_json::from_value(serde_json::json!({
            "source_id": "00000000-0000-0000-0000-000000000001",
            "thread_messages": [
                { "folder": "INBOX", "uid": 10, "uidvalidity": 1001 },
                { "folder": "INBOX", "uid": 11, "uidvalidity": 1001 }
            ],
            "space": "home",
            "tags": ["tax", "2026"],
            "save_attachments": true,
            "link_to_id": "00000000-0000-0000-0000-000000000002",
            "link_relation": "evidence_for",
            "link_note": "Exhibit B",
            "reason": "import tax receipt thread"
        }))?;
        assert_eq!(imp_thread.thread_messages.as_ref().map(Vec::len), Some(2));
        assert_eq!(imp_thread.link_relation.as_deref(), Some("evidence_for"));
        assert!(
            serde_json::from_value::<ImportSourceItemInput>(serde_json::json!({
                "source_id": "00000000-0000-0000-0000-000000000001",
                "document_id": 42,
                "reason": "test",
                "bogus": "nope"
            }))
            .is_err()
        );

        let ms_setup: ManageSourceInput = serde_json::from_value(serde_json::json!({
            "action": "setup_link",
            "kind": "paperless",
            "name": "Home Paperless",
            "host_or_url": "https://paperless.example.com"
        }))?;
        assert_eq!(ms_setup.action, ManageSourceAction::SetupLink);
        let ms_dismiss: ManageSourceInput = serde_json::from_value(serde_json::json!({
            "action": "dismiss",
            "source_id": "00000000-0000-0000-0000-000000000001",
            "external_key": "paperless:00000000000000000000000000000001:42"
        }))?;
        assert_eq!(ms_dismiss.action, ManageSourceAction::Dismiss);
        assert!(
            serde_json::from_value::<ManageSourceInput>(serde_json::json!({
                "action": "sync",
                "source_id": "00000000-0000-0000-0000-000000000001",
                "password": "never"
            }))
            .is_err()
        );

        assert!(validate_imap_search_term(Some("ok query"), "query", 100)?.is_some());
        assert!(validate_imap_search_term(Some("  "), "query", 100)?.is_none());
        assert!(validate_imap_search_term(Some("bad\r\nINJECT"), "query", 100).is_err());
        assert!(validate_imap_search_term(Some(&"x".repeat(101)), "query", 100).is_err());
        Ok(())
    }

    #[test]
    fn manage_item_input_accepts_all_actions_and_rejects_unknown_fields() -> anyhow::Result<()> {
        let bulk: ManageItemInput = serde_json::from_value(serde_json::json!({
            "action": "archive",
            "ids": [
                "00000000-0000-0000-0000-000000000001",
                "00000000-0000-0000-0000-000000000002"
            ],
            "reason": "clean up duplicates"
        }))?;
        assert_eq!(bulk.action, ManageItemAction::Archive);
        assert_eq!(bulk.ids.as_ref().map(Vec::len), Some(2));
        assert!(bulk.id.is_none());

        let restore_item: ManageItemInput = serde_json::from_value(serde_json::json!({
            "action": "restore",
            "id": "00000000-0000-0000-0000-000000000001",
            "expected_version": 3,
            "reason": "restore mistakenly archived note"
        }))?;
        assert_eq!(restore_item.action, ManageItemAction::Restore);
        assert_eq!(restore_item.expected_version, Some(3));

        let move_space: ManageItemInput = serde_json::from_value(serde_json::json!({
            "action": "move_space",
            "id": "00000000-0000-0000-0000-000000000001",
            "expected_version": 2,
            "target_space": "family",
            "confirm_share_secret": true,
            "reason": "promote to family"
        }))?;
        assert_eq!(move_space.action, ManageItemAction::MoveSpace);
        assert_eq!(move_space.target_space.as_deref(), Some("family"));

        assert!(
            serde_json::from_value::<ManageItemInput>(serde_json::json!({
                "action": "restore",
                "id": "00000000-0000-0000-0000-000000000001",
                "expected_version": 1,
                "reason": "test",
                "extra": true
            }))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn source_search_hit_serializes_imap_threaded_and_paperless_variants() -> anyhow::Result<()> {
        let src_id = Uuid::now_v7();
        let standalone = SourceSearchHit {
            source_id: src_id,
            source_name: "Gmail".to_string(),
            kind: "imap",
            external_key: Some(format!(
                "email:{}:000000000000000000000001",
                src_id.simple()
            )),
            import_status: "new",
            existing_item_id: None,
            existing_space: None,
            date: Some("2026-12-12T10:00:00Z".to_string()),
            folder: Some("INBOX".to_string()),
            uidvalidity: Some(9001),
            uid: Some(10),
            from: Some("Alice <alice@example.com>".to_string()),
            subject: Some("Standalone".to_string()),
            message_id: Some("m1@example.com".to_string()),
            size_bytes: Some(512),
            unseen: Some(true),
            has_attachments: Some(false),
            thread_id: None,
            thread_count: Some(1),
            thread_participants: Vec::new(),
            thread_messages: Vec::new(),
            document_id: None,
            title: None,
            correspondent: None,
            document_type: None,
            paperless_tags: None,
            original_file_name: None,
            external_uri: None,
            archive_serial_number: None,
        };
        let standalone_json = serde_json::to_value(&standalone)?;
        assert_eq!(standalone_json["kind"], "imap");
        assert_eq!(standalone_json["thread_count"], 1);
        assert!(standalone_json.get("thread_id").is_none());
        assert!(standalone_json.get("document_id").is_none());

        let chain = SourceSearchHit {
            thread_id: Some(format!(
                "thread:{}:0123456789abcdef01234567",
                src_id.simple()
            )),
            thread_count: Some(2),
            thread_participants: vec!["Dr. Elena Rossi".to_string(), "Yuri".to_string()],
            thread_messages: vec![
                EmailSearchThreadMember {
                    uid: 9,
                    uidvalidity: 9001,
                    folder: "INBOX".to_string(),
                    from: "Dr. Elena Rossi <elena@clinic.example>".to_string(),
                    subject: "Well-Visit".to_string(),
                    date: Some("2026-12-10T09:00:00Z".to_string()),
                    has_attachments: true,
                    external_key: Some(format!(
                        "email:{}:000000000000000000000001",
                        src_id.simple()
                    )),
                    import_status: "imported",
                    existing_item_id: Some(Uuid::now_v7()),
                    existing_space: Some("family".to_string()),
                    matched: false,
                },
                EmailSearchThreadMember {
                    uid: 10,
                    uidvalidity: 9001,
                    folder: "INBOX".to_string(),
                    from: "Yuri <yuri@example.com>".to_string(),
                    subject: "Re: Well-Visit".to_string(),
                    date: Some("2026-12-12T10:00:00Z".to_string()),
                    has_attachments: false,
                    external_key: Some(format!(
                        "email:{}:000000000000000000000002",
                        src_id.simple()
                    )),
                    import_status: "new",
                    existing_item_id: None,
                    existing_space: None,
                    matched: true,
                },
            ],
            ..standalone
        };
        let chain_json = serde_json::to_value(&chain)?;
        assert_eq!(chain_json["thread_count"], 2);
        assert_eq!(
            chain_json["thread_messages"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(chain_json["thread_messages"][0]["matched"], false);
        assert_eq!(chain_json["thread_messages"][1]["matched"], true);
        Ok(())
    }

    #[test]
    fn validated_newtype_schemas_delegate_to_flat_primitives() -> anyhow::Result<()> {
        use lifecontext_core::validated::{
            AuditReason, BootstrapTtlMinutes, CircleName, DisplayName, ExternalKey, ImapFolder,
            InviteTtlHours, InviteTtlSeconds, LinkRelation, McpAuditReason, OidcIssuer,
            OidcSubject, Sha256Hex, ShortDescription, SourceName, SpaceName, StoredOidcIssuer, Tag,
            UploadFilename, Username,
        };

        let string_schemas = [
            serde_json::to_value(schema_for!(Username))?,
            serde_json::to_value(schema_for!(DisplayName))?,
            serde_json::to_value(schema_for!(OidcIssuer))?,
            serde_json::to_value(schema_for!(StoredOidcIssuer))?,
            serde_json::to_value(schema_for!(OidcSubject))?,
            serde_json::to_value(schema_for!(CircleName))?,
            serde_json::to_value(schema_for!(SpaceName))?,
            serde_json::to_value(schema_for!(Tag))?,
            serde_json::to_value(schema_for!(ExternalKey))?,
            serde_json::to_value(schema_for!(AuditReason))?,
            serde_json::to_value(schema_for!(McpAuditReason))?,
            serde_json::to_value(schema_for!(LinkRelation))?,
            serde_json::to_value(schema_for!(ImapFolder))?,
            serde_json::to_value(schema_for!(SourceName))?,
            serde_json::to_value(schema_for!(UploadFilename))?,
            serde_json::to_value(schema_for!(ShortDescription))?,
            serde_json::to_value(schema_for!(Sha256Hex))?,
        ];
        let expected_string = serde_json::to_value(schema_for!(String))?;
        for schema in &string_schemas {
            assert_eq!(schema, &expected_string);
            assert!(schema.get("$defs").is_none());
            assert!(schema.get("oneOf").is_none());
            assert!(schema.get("anyOf").is_none());
        }

        let expected_u32 = serde_json::to_value(schema_for!(u32))?;
        let expected_i32 = serde_json::to_value(schema_for!(i32))?;
        assert_eq!(
            serde_json::to_value(schema_for!(InviteTtlHours))?,
            expected_u32
        );
        assert_eq!(
            serde_json::to_value(schema_for!(BootstrapTtlMinutes))?,
            expected_u32
        );
        assert_eq!(
            serde_json::to_value(schema_for!(InviteTtlSeconds))?,
            expected_i32
        );
        Ok(())
    }
}
