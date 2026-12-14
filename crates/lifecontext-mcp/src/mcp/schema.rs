use std::fmt;

use base64::Engine as _;
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::DbRole;
use crate::error::{AppError, McpErrorCode};
use crate::types::FileLinkInfo;

pub use lifecontext_core::types::MAX_QUERY_CHARS;
pub const MAX_TITLE_CHARS: usize = 300;
pub const MAX_BODY_CHARS: usize = 250_000;
pub const MAX_REASON_CHARS: usize = 200;
pub const MAX_DESCRIPTION_CHARS: usize = 500;
pub const MAX_EXTERNAL_KEY_CHARS: usize = 200;
pub const MAX_TAGS_COUNT: usize = 50;
pub const MAX_SEARCH_TAGS_COUNT: usize = 20;
pub const MAX_TAG_CHARS: usize = 64;
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
pub const MAX_CREATE_CIRCLES: usize = 10;
pub const MAX_CREATE_CO_OWNERS: usize = 20;
pub const MAX_FILENAME_CHARS: usize = 255;
pub const MAX_LINK_RELATION_CHARS: usize = 32;
pub const MAX_LINK_NOTE_CHARS: usize = 500;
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
    /// Optional space name to filter catalog, recent items, and expiring summary.
    pub space: Option<String>,
    /// Number of recently updated active items to return (0..=20, default 10).
    pub recent_limit: Option<u32>,
    /// Maximum number of (space, tag) catalog entries to return (1..=200, default 100).
    pub catalog_limit: Option<u32>,
    /// Lookahead window in days for expiring items summary (1..=365, default 90).
    pub expiring_days: Option<i32>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchItemsInput {
    /// Search query (EN/RU stemming, "exact phrase", OR, -exclude, typo fuzzy). Omit to browse by space/tags.
    pub query: Option<String>,
    /// Restrict results to a single space (e.g. "family" or your personal space).
    pub space: Option<String>,
    /// Require ALL listed lowercase tags (max 20).
    pub tags: Option<Vec<String>>,
    /// Filter to items expiring within N days (1..=3650). When set without `query`, queries `context.expiring_soon` ordered by soonest expiry.
    pub expiring_within_days: Option<i32>,
    /// Include already-overdue items (`days_left < 0`) when `expiring_within_days` is set (default true).
    pub include_overdue: Option<bool>,
    /// Include soft-archived items (default false; ignored in `expiring_soon` browse mode).
    pub include_archived: Option<bool>,
    /// Maximum results to return (1..=30, default 10).
    pub limit: Option<u32>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetItemInput {
    /// Item UUID (provide either `id`, or both `space` and `external_key`).
    pub id: Option<String>,
    /// Space name when looking up an active item by `external_key`.
    pub space: Option<String>,
    /// Stable external key when looking up an active item in `space`.
    pub external_key: Option<String>,
    /// Allow reading soft-archived items when looking up by `id` (default false).
    pub include_archived: Option<bool>,
    /// Character offset into `body` for chunked reading of long documents (default 0).
    pub body_offset: Option<u32>,
    /// Maximum body characters to return (200..=40000, default 12000).
    pub max_body_chars: Option<u32>,
    /// Optional historical version number (`>= 1`) to read from `context.item_versions` instead of the current revision.
    pub version: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClearableField {
    StartsOn,
    EndsOn,
    ExternalKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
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
pub struct SaveItemCircleLink {
    /// Active circle name to link on create.
    pub circle: String,
    /// Optional per-document access ceiling (`write` or `read`; defaults to `write`).
    pub access: Option<CircleLinkAccess>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveItemInput {
    /// Existing item UUID for partial update mode. Omit to create a new item (or upsert by `external_key`).
    pub id: Option<String>,
    /// Current item `version` (required when updating an existing `id` for optimistic locking).
    pub expected_version: Option<i32>,
    /// Target space or circle when creating a new item (defaults to your personal space if omitted). Forbidden on update (use `move_item_space`).
    pub space: Option<String>,
    /// Document title (required on create; max 300 chars).
    pub title: Option<String>,
    /// Markdown body (lead with 1-2 line summary + EN/RU aliases; NEVER include raw secrets; max 250000 chars).
    pub body: Option<String>,
    /// Lowercase tags for people & topics (replaces full tag list on update; max 50).
    pub tags: Option<Vec<String>>,
    /// Start date (`YYYY-MM-DD` normalized to UTC midnight) or RFC 3339 timestamp.
    pub starts_on: Option<String>,
    /// Expiry/end date (`YYYY-MM-DD` normalized to UTC midnight) or RFC 3339 timestamp.
    pub ends_on: Option<String>,
    /// Optional stable key for idempotent upsert on `(space, external_key)` (max 200 chars).
    pub external_key: Option<String>,
    /// Optional additional circles to link ONLY when creating a new item (forbidden on `id` updates; ignored on existing `external_key` upserts).
    pub circles: Option<Vec<SaveItemCircleLink>>,
    /// Optional additional direct co-owners (DB role names) ONLY when creating a new item (forbidden on `id` updates; ignored on existing `external_key` upserts).
    pub co_owners: Option<Vec<String>>,
    /// Nullable fields to explicitly set to NULL during an update (`starts_on`, `ends_on`, `external_key`).
    pub clear_fields: Option<Vec<ClearableField>>,
    /// Short audit reason recorded in `context.audit_log` (1..=200 chars).
    pub reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MoveItemSpaceInput {
    /// Item UUID to move across spaces.
    pub id: String,
    /// Current item `version` for optimistic locking.
    pub expected_version: i32,
    /// Destination space (must be in your `allowed_spaces`).
    pub target_space: String,
    /// Must be set to `true` after user confirmation if the item has an attached `vault.secrets` row.
    pub confirm_share_secret: Option<bool>,
    /// Short audit reason recorded in `context.audit_log` (1..=200 chars).
    pub reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ArchiveItemInput {
    /// Item UUID to soft-archive (required with `expected_version` when `file_id` and `ids` are omitted; optional item check when `file_id` is set).
    pub id: Option<String>,
    /// Current item `version` for optimistic locking (required for single item archive; omit when archiving `file_id` or bulk `ids`).
    pub expected_version: Option<i32>,
    /// Active file UUID in `vault.files` to soft-archive (omit `expected_version` and `ids`).
    pub file_id: Option<String>,
    /// Optional list of 1..=50 item UUIDs to bulk soft-archive atomically (mutually exclusive with `id`, `file_id`, and `expected_version`).
    pub ids: Option<Vec<String>>,
    /// Short audit reason recorded in `context.audit_log` (1..=200 chars).
    pub reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RestoreItemInput {
    /// Archived item UUID to restore (required with `expected_version`; mutually exclusive with `file_id`).
    pub id: Option<String>,
    /// Current item `version` for optimistic locking (required when restoring an item by `id`; omit when restoring `file_id`).
    pub expected_version: Option<i32>,
    /// Archived file UUID in `vault.files` to restore (mutually exclusive with `id` and `expected_version`).
    pub file_id: Option<String>,
    /// Short audit reason recorded in `context.audit_log` (1..=200 chars).
    pub reason: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetFileInput {
    /// Active file UUID from `get_item`.
    pub file_id: String,
    /// If true and file is a safe raster image (`jpeg`/`png`/`gif`/`webp`) within the inline size cap, include an MCP image block for visual inspection.
    pub inline_image: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateUploadLinkInput {
    /// Active item UUID to attach the uploaded scan/photo to.
    pub item_id: String,
    /// Optional description pre-filled on the mobile upload page (max 500 chars).
    pub description: Option<String>,
    /// Optional existing active file UUID on this item to soft-archive atomically when the replacement uploads.
    pub replace_file_id: Option<String>,
    /// Optional audit reason recorded when the upload commits (max 200 chars).
    pub reason: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UploadFileInput {
    /// Active item UUID to attach the uploaded file to.
    pub item_id: String,
    /// Filename including extension (e.g. "receipt.pdf", "notes.txt", "data.json"; max 255 chars).
    pub filename: String,
    /// UTF-8 text file content (provide exactly one of `content_text` or `content_base64`).
    pub content_text: Option<String>,
    /// Base64-encoded binary file content - standard or URL-safe base64 (provide exactly one of `content_text` or `content_base64`).
    pub content_base64: Option<String>,
    /// Optional MIME type (e.g. "application/pdf", "text/plain", "image/jpeg"); sniffed automatically if omitted.
    pub mime_type: Option<String>,
    /// Optional description for this attachment (max 500 chars).
    pub description: Option<String>,
    /// Optional existing active file UUID on this item to soft-archive atomically when uploading the replacement.
    pub replace_file_id: Option<String>,
    /// Short audit reason recorded in `context.audit_log` (1..=200 chars).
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
    /// Item UUID (provide either `id`, or both `space` and `external_key`).
    pub id: Option<String>,
    /// Space name when looking up an active item's vault secret by `external_key`.
    pub space: Option<String>,
    /// Stable external key when looking up an active item's vault secret in `space`.
    pub external_key: Option<String>,
    /// Optional historical secret version number (`>= 1`) to read from `vault.secret_versions`.
    pub version: Option<i32>,
    /// Optional audit reason recorded in `context.audit_log` for this secret read (max 200 chars; default `"mcp get_secret"`).
    pub reason: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetSecretInput {
    /// Active item UUID to attach or update the vault secret on.
    pub id: String,
    /// Optional current secret `version` (`>= 1`) for optimistic locking (returns `VERSION_CONFLICT` on mismatch).
    pub expected_version: Option<i32>,
    /// Non-empty JSON object of raw sensitive key-value pairs (max 64 KiB serialized).
    pub secret: serde_json::Map<String, serde_json::Value>,
    /// When true (default), merges keys into existing secret data; when false, replaces the full object.
    pub merge: Option<bool>,
    /// Short audit reason recorded in `context.audit_log` (1..=200 chars; never include secret values).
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
    /// Circle or membership operation to perform (`list` discovers active & archived circles plus `known_users`).
    pub action: ManageCircleAction,
    /// Circle slug (`^[a-z][a-z0-9_-]*$`, max 63 chars; required for all actions except `list`).
    pub circle: Option<String>,
    /// Include soft-archived circles (for `action: "list"` only; defaults to `true`).
    pub include_archived: Option<bool>,
    /// Circle description (for `create` or `update`; max 500 chars).
    pub description: Option<String>,
    /// If true, current circle owners are automatically stamped as joint document owners on write links (for `create` or `update`).
    pub auto_co_own: Option<bool>,
    /// Target user DB role name (for `invite`, `set_role`, `remove`).
    pub member: Option<String>,
    /// Role (`owner`, `write`, or `read`; for `invite` or `set_role`, including voluntary owner self-demote).
    pub role: Option<AclRole>,
    /// Short audit reason recorded in `context.audit_log` (1..=200 chars; required for all actions except `list`).
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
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
    /// Target item UUID.
    pub id: String,
    /// Access control operation to perform on the item.
    pub action: ManageItemAccessAction,
    /// Target user DB role name (for `add_member`, `set_member_role`, `remove_member`).
    pub member: Option<String>,
    /// Role (`owner`, `write`, or `read`; for `add_member` or `set_member_role`).
    pub role: Option<AclRole>,
    /// Target circle name (for `link_circle`, `set_circle_access`, `unlink_circle`).
    pub circle: Option<String>,
    /// Circle link access cap (`write` or `read`; for `link_circle` [default `write`] or `set_circle_access`).
    pub access: Option<CircleLinkAccess>,
    /// Must be `true` after user confirmation when sharing (`add_member` or `link_circle`) an item that has an attached `vault.secrets` row.
    pub confirm_share_secret: Option<bool>,
    /// Short audit reason recorded in `context.audit_log` (1..=200 chars).
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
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
    /// Link operation to perform (`link` upserts a directional link; `unlink` removes it).
    pub action: ManageItemLinksAction,
    /// Source item UUID (requires `write` or `owner` access on this item).
    pub from_id: String,
    /// Target item UUID (requires at least `read` access on this item; must differ from `from_id`).
    pub to_id: String,
    /// Lowercase snake_case relation slug (`^[a-z][a-z0-9_]{0,31}$`). Canonical values: `part_of`, `evidence_for`, `supersedes`, `related_to`.
    pub relation: String,
    /// Optional short annotation on the link (max 500 chars; only valid for `action: "link"`).
    pub note: Option<String>,
    /// Short audit reason recorded in `context.audit_log` (1..=200 chars).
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
pub struct OrientOutput {
    pub db_user: String,
    pub allowed_spaces: Vec<String>,
    pub circles: Vec<CircleSummary>,
    pub can_access_vault: bool,
    pub catalog: Vec<CatalogEntry>,
    pub catalog_truncated: bool,
    pub recent_items: Vec<RecentItemSummary>,
    pub expiring_soon: Vec<ExpiringItemSummary>,
    pub expiring_has_more: bool,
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
    pub item_title: String,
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
    pub item_title: String,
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
    pub title: String,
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
// Data Sources MCP Tool Schemas (enabled when `[sources] enabled = true`)
// ============================================================================

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListSourcesInput {}

#[derive(Debug, Clone, Serialize)]
pub struct ImportedEmailSummary {
    pub id: Uuid,
    pub title: String,
    pub space: String,
    pub updated_at: DateTime<Utc>,
    pub link_count: i64,
}

#[derive(Debug, Serialize)]
pub struct SourceSummaryOutput {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub tls_mode: String,
    pub username: String,
    pub folders: Vec<String>,
    pub default_tags: Vec<String>,
    pub sender_rules_text: String,
    pub only_matching_rules: bool,
    pub save_attachments: bool,
    pub max_initial_messages: u32,
    pub poll_interval_secs: u64,
    pub sync_mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_pdf: Option<bool>,
    pub enabled: bool,
    pub last_sync_at: Option<String>,
    pub last_success_at: Option<String>,
    pub next_sync_at: Option<String>,
    pub last_sync_count: i32,
    pub consecutive_errors: i16,
    pub last_error: Option<String>,
    pub imported_count: i64,
    pub recent_imported: Vec<ImportedEmailSummary>,
}

#[derive(Debug, Serialize)]
pub struct ListSourcesOutput {
    pub target_space: String,
    pub console_url: String,
    pub sources: Vec<SourceSummaryOutput>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSourceSetupLinkInput {
    /// Optional existing source UUID to pre-fill for editing (must belong to the calling user).
    #[serde(default)]
    pub source_id: Option<String>,
    /// Connector kind: `"imap"` (default) or `"paperless"`.
    #[serde(default)]
    pub kind: Option<String>,
    /// Human-friendly source name (e.g. "Personal Gmail" or "Home Paperless").
    #[serde(default)]
    pub name: Option<String>,
    /// Paperless-ngx server URL (e.g. "https://paperless.example.com"). Only for `kind = "paperless"`.
    #[serde(default)]
    pub base_url: Option<String>,
    /// Optional Paperless-ngx tag filter (only show documents matching any of these tags).
    #[serde(default)]
    pub include_tags: Option<Vec<String>>,
    /// Whether to save an inline PDF copy into `vault.files` by default for Paperless imports (default false: zero-copy `paperless:doc/<id>` reference).
    #[serde(default)]
    pub save_pdf: Option<bool>,
    /// IMAP hostname (e.g. "imap.gmail.com", "imap.fastmail.com", "imap.mail.me.com").
    #[serde(default)]
    pub host: Option<String>,
    /// IMAP port (1..=65535; default 993 for implicit TLS, 143 for STARTTLS).
    #[serde(default)]
    pub port: Option<u16>,
    /// TLS mode: "implicit" (default) or "starttls".
    #[serde(default)]
    pub tls_mode: Option<String>,
    /// IMAP login username or email address (never ask for or pass passwords here).
    #[serde(default)]
    pub username: Option<String>,
    /// IMAP folders to monitor (e.g. ["INBOX", "School"]).
    #[serde(default)]
    pub folders: Option<Vec<String>>,
    /// Default lowercase tags applied to imported items (e.g. ["email", "personal"]).
    #[serde(default)]
    pub default_tags: Option<Vec<String>>,
    /// Optional sender/subject tagging rules, one per line (`from_contains[|subject]=tag1,tag2`).
    #[serde(default)]
    pub sender_rules_text: Option<String>,
    /// When true, only import emails matching at least one rule in `sender_rules_text`.
    #[serde(default)]
    pub only_matching_rules: Option<bool>,
    /// Whether to save safe PDF & image attachments into vault.files (default true).
    #[serde(default)]
    pub save_attachments: Option<bool>,
    /// Maximum messages imported on initial sync of a new folder.
    #[serde(default)]
    pub max_initial_messages: Option<u32>,
    /// Background sync interval in seconds (60..=86400).
    #[serde(default)]
    pub poll_interval_secs: Option<u64>,
    /// Sync mode: `"manual"` (default - on-demand search/read/import only, no background polling) or `"auto"` (periodic background sync).
    #[serde(default)]
    pub sync_mode: Option<String>,
    /// Whether this source is enabled (default true).
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct CreateSourceSetupLinkOutput {
    pub url: String,
    pub expires_at: String,
    pub mode: &'static str,
    pub instructions: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SyncSourceInput {
    /// UUID of an `auto`-mode connected source to sync (from `list_sources`). Refuses `manual` (on-demand) sources.
    pub source_id: String,
}

#[derive(Debug, Serialize)]
pub struct SyncSourceOutput {
    pub source_id: Uuid,
    pub source_name: String,
    pub target_space: String,
    pub fetched_messages: u32,
    pub imported_items: u32,
    pub attached_files: u32,
    pub skipped_filtered: u32,
    pub skipped_oversized: u32,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchEmailsInput {
    /// Optional UUID of a specific email source to search (from `list_sources`). Omit to search across ALL connected enabled mailboxes concurrently.
    #[serde(default)]
    pub source_id: Option<String>,
    /// Optional IMAP folder to search (defaults to each source's configured primary folder, typically `"INBOX"`).
    #[serde(default)]
    pub folder: Option<String>,
    /// Search term across message headers and body (`IMAP TEXT`; max 500 chars).
    #[serde(default)]
    pub query: Option<String>,
    /// Filter by sender address or display name (`IMAP FROM`; max 254 chars).
    #[serde(default)]
    pub from: Option<String>,
    /// Filter by subject substring (`IMAP SUBJECT`; max 300 chars).
    #[serde(default)]
    pub subject: Option<String>,
    /// Return messages on or after this date (`YYYY-MM-DD`, inclusive; `IMAP SINCE`).
    #[serde(default)]
    pub since: Option<String>,
    /// Return messages before this date (`YYYY-MM-DD`, exclusive; `IMAP BEFORE`).
    #[serde(default)]
    pub before: Option<String>,
    /// Only return unread messages (`IMAP UNSEEN`; default false).
    #[serde(default)]
    pub unseen_only: Option<bool>,
    /// Filter returned messages by import status: `"new"`, `"imported"`, `"archived"`, `"dismissed"`, or `"all"` (default `"all"`).
    #[serde(default)]
    pub status: Option<String>,
    /// Maximum newest matching messages to return (1..=30, default 15).
    #[serde(default)]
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
pub struct EmailSearchHit {
    pub source_id: Uuid,
    pub source_name: String,
    pub folder: String,
    pub uidvalidity: u32,
    pub uid: u32,
    pub from: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub size_bytes: u32,
    pub unseen: bool,
    pub has_attachments: bool,
    pub import_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_item_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub thread_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_participants: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_messages: Vec<EmailSearchThreadMember>,
}

#[derive(Debug, Serialize)]
pub struct SearchEmailSourceStatus {
    pub source_id: Uuid,
    pub source_name: String,
    pub folder: String,
    pub uidvalidity: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub hit_count: usize,
    pub new_count: usize,
}

#[derive(Debug, Serialize)]
pub struct SearchEmailsOutput {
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
    pub sources: Vec<SearchEmailSourceStatus>,
    pub messages: Vec<EmailSearchHit>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetEmailInput {
    /// UUID of the connected email source (from `list_sources`).
    pub source_id: String,
    /// IMAP folder containing the message (e.g. `"INBOX"`).
    pub folder: String,
    /// IMAP message UID returned by `search_emails`.
    pub uid: u32,
    /// Mailbox `uidvalidity` returned by `search_emails` (guards against UID reassignment).
    pub uidvalidity: u32,
    /// Maximum body characters to return (200..=40000, default 12000).
    #[serde(default)]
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
pub struct GetEmailOutput {
    pub source_id: Uuid,
    pub source_name: String,
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
    pub from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub external_key: String,
    pub body: String,
    pub body_total_chars: usize,
    pub body_truncated: bool,
    pub attachments: Vec<EmailAttachmentSummary>,
    pub import_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_item_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportEmailInput {
    /// UUID of the connected email source (from `list_sources`).
    pub source_id: String,
    /// IMAP folder containing the message (e.g. `"INBOX"`).
    pub folder: String,
    /// IMAP message UID returned by `search_emails`.
    pub uid: u32,
    /// Mailbox `uidvalidity` returned by `search_emails` (guards against UID reassignment).
    pub uidvalidity: u32,
    /// Target space or active circle (defaults to your personal space if omitted).
    #[serde(default)]
    pub space: Option<String>,
    /// Optional title override for the imported item (defaults to the email subject; max 300 chars).
    #[serde(default)]
    pub title: Option<String>,
    /// Optional extra lowercase tags merged with `email` and source defaults (max 50).
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// Whether to save safe PDF & image attachments into `vault.files` (default true).
    #[serde(default)]
    pub save_attachments: Option<bool>,
    /// Optional existing item UUID to link this email to via `context.item_links` (`from_id = imported_item`, `to_id = link_to_id`).
    #[serde(default)]
    pub link_to_id: Option<String>,
    /// Optional link relation slug when `link_to_id` is set (default `"related_to"`; canonical: `part_of`, `evidence_for`, `supersedes`, `related_to`).
    #[serde(default)]
    pub link_relation: Option<String>,
    /// Optional short note on the created link when `link_to_id` is set (max 500 chars).
    #[serde(default)]
    pub link_note: Option<String>,
    /// Short audit reason recorded in `context.audit_log` (1..=200 chars).
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ImportEmailOutput {
    pub outcome: &'static str,
    pub item_id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: String,
    pub attachments_saved: u32,
    pub link_added: bool,
}

// ============================================================================
// Validation & Normalization Helpers
// ============================================================================

/// Validate and normalize a space name (`^[a-z][a-z0-9_-]*$`, max 63 chars).
pub fn normalize_space(raw: &str) -> Result<String, AppError> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 63 {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid `space`: must be 1..=63 characters matching `^[a-z][a-z0-9_-]*$`.",
        ));
    }
    let mut chars = norm.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    let rest_ok =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'));
    if !first_ok || !rest_ok {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid `space`: must start with a lowercase letter and contain only a-z, 0-9, `_`, or `-`.",
        ));
    }
    Ok(norm)
}

/// Normalize optional space filter.
pub fn normalize_opt_space(raw: Option<&str>) -> Result<Option<String>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => Ok(Some(normalize_space(s)?)),
    }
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
        let trimmed = raw.trim().to_lowercase();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.chars().count() > MAX_TAG_CHARS {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                format!("Tag exceeds maximum length of {MAX_TAG_CHARS} characters."),
            ));
        }
        out.push(trimmed);
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Validate a required non-empty audit reason (`1..=200` chars).
pub fn validate_reason(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_REASON_CHARS {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`reason` must be 1..={MAX_REASON_CHARS} non-whitespace characters."),
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate an optional audit reason (`<= 200` chars).
pub fn validate_opt_reason(raw: Option<&str>) -> Result<String, AppError> {
    match raw {
        None => Ok(String::new()),
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.chars().count() > MAX_REASON_CHARS {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    format!("`reason` exceeds maximum length of {MAX_REASON_CHARS} characters."),
                ));
            }
            Ok(trimmed.to_string())
        }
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
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_EXTERNAL_KEY_CHARS {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "`external_key` must be 1..={MAX_EXTERNAL_KEY_CHARS} non-whitespace characters."
            ),
        ));
    }
    Ok(trimmed.to_string())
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

/// Normalize a target member role name (reuses `DbRole` rules: lowercase identifier, never system or `space_*` role).
pub fn normalize_member_role(raw: &str, field_name: &str) -> Result<String, AppError> {
    let norm = raw.trim().to_ascii_lowercase();
    DbRole::parse(&norm)
        .map(|r| r.as_str().to_string())
        .map_err(|_| {
            AppError::tool(
                McpErrorCode::InvalidInput,
                format!("Invalid `{field_name}`: expected a valid user role name."),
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
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_FILENAME_CHARS {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`filename` must be 1..={MAX_FILENAME_CHARS} non-whitespace characters."),
        ));
    }
    Ok(trimmed.to_string())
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
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 200 || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid `folder`: must be 1..=200 printable characters without control characters.",
        ));
    }
    Ok(trimmed.to_string())
}

/// Parse optional `search_emails.status` filter (`"all"`, `"new"`, `"imported"`, `"archived"`, `"dismissed"`).
pub fn parse_email_status_filter(
    raw: Option<&str>,
) -> Result<Option<crate::sources::EmailImportStatus>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "all" => Ok(None),
        "new" => Ok(Some(crate::sources::EmailImportStatus::New)),
        "imported" => Ok(Some(crate::sources::EmailImportStatus::Imported)),
        "archived" => Ok(Some(crate::sources::EmailImportStatus::Archived)),
        "dismissed" => Ok(Some(crate::sources::EmailImportStatus::Dismissed)),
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
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.len() > MAX_LINK_RELATION_CHARS {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "Invalid `relation`: must be 1..={MAX_LINK_RELATION_CHARS} characters matching `^[a-z][a-z0-9_]*$` (e.g. `part_of`, `evidence_for`, `supersedes`, `related_to`)."
            ),
        ));
    }
    let mut chars = norm.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !first_ok || !rest_ok {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid `relation`: must start with a lowercase letter and contain only a-z, 0-9, or `_` (e.g. `part_of`, `evidence_for`, `supersedes`, `related_to`).",
        ));
    }
    Ok(norm)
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
            serde_json::to_value(schema_for!(MoveItemSpaceInput))?,
            serde_json::to_value(schema_for!(ArchiveItemInput))?,
            serde_json::to_value(schema_for!(RestoreItemInput))?,
            serde_json::to_value(schema_for!(GetFileInput))?,
            serde_json::to_value(schema_for!(CreateUploadLinkInput))?,
            serde_json::to_value(schema_for!(UploadFileInput))?,
            serde_json::to_value(schema_for!(GetSecretInput))?,
            serde_json::to_value(schema_for!(SetSecretInput))?,
            serde_json::to_value(schema_for!(ListSourcesInput))?,
            serde_json::to_value(schema_for!(CreateSourceSetupLinkInput))?,
            serde_json::to_value(schema_for!(SyncSourceInput))?,
            serde_json::to_value(schema_for!(SearchEmailsInput))?,
            serde_json::to_value(schema_for!(GetEmailInput))?,
            serde_json::to_value(schema_for!(ImportEmailInput))?,
            serde_json::to_value(schema_for!(ManageCircleInput))?,
            serde_json::to_value(schema_for!(ManageItemAccessInput))?,
            serde_json::to_value(schema_for!(ManageItemLinksInput))?,
        ];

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
    fn email_tool_inputs_reject_unknown_fields_and_control_chars() -> anyhow::Result<()> {
        let search: SearchEmailsInput = serde_json::from_value(serde_json::json!({
            "source_id": "00000000-0000-0000-0000-000000000001",
            "folder": "INBOX",
            "query": "invoice",
            "from": "billing@example.com",
            "since": "2026-01-01",
            "before": "2026-12-31",
            "unseen_only": true,
            "status": "new",
            "limit": 10
        }))?;
        assert_eq!(search.limit, Some(10));
        assert_eq!(search.status.as_deref(), Some("new"));

        // Unified cross-mailbox search omits `source_id`
        let unified_search: SearchEmailsInput = serde_json::from_value(serde_json::json!({
            "status": "new",
            "limit": 15
        }))?;
        assert!(unified_search.source_id.is_none());
        assert_eq!(unified_search.status.as_deref(), Some("new"));

        assert_eq!(parse_email_status_filter(None)?, None);
        assert_eq!(parse_email_status_filter(Some("all"))?, None);
        assert_eq!(
            parse_email_status_filter(Some(" NEW "))?,
            Some(crate::sources::EmailImportStatus::New)
        );
        assert_eq!(
            parse_email_status_filter(Some("imported"))?,
            Some(crate::sources::EmailImportStatus::Imported)
        );
        assert_eq!(
            parse_email_status_filter(Some("archived"))?,
            Some(crate::sources::EmailImportStatus::Archived)
        );
        assert_eq!(
            parse_email_status_filter(Some("dismissed"))?,
            Some(crate::sources::EmailImportStatus::Dismissed)
        );
        assert!(matches!(
            parse_email_status_filter(Some("bogus")),
            Err(err) if err.mcp_error_payload().error.code == McpErrorCode::InvalidInput
        ));
        assert!(
            serde_json::from_value::<SearchEmailsInput>(serde_json::json!({
                "source_id": "00000000-0000-0000-0000-000000000001",
                "extra": true
            }))
            .is_err()
        );

        let get: GetEmailInput = serde_json::from_value(serde_json::json!({
            "source_id": "00000000-0000-0000-0000-000000000001",
            "folder": "INBOX",
            "uid": 42,
            "uidvalidity": 1001,
            "max_body_chars": 8000
        }))?;
        assert_eq!(get.uid, 42);
        assert!(
            serde_json::from_value::<GetEmailInput>(serde_json::json!({
                "source_id": "00000000-0000-0000-0000-000000000001",
                "folder": "INBOX",
                "uid": 42,
                "uidvalidity": 1001,
                "unknown": 1
            }))
            .is_err()
        );

        let imp: ImportEmailInput = serde_json::from_value(serde_json::json!({
            "source_id": "00000000-0000-0000-0000-000000000001",
            "folder": "INBOX",
            "uid": 42,
            "uidvalidity": 1001,
            "space": "home",
            "tags": ["tax", "2026"],
            "save_attachments": true,
            "link_to_id": "00000000-0000-0000-0000-000000000002",
            "link_relation": "evidence_for",
            "link_note": "Exhibit B",
            "reason": "import tax receipt"
        }))?;
        assert_eq!(imp.link_relation.as_deref(), Some("evidence_for"));
        assert!(
            serde_json::from_value::<ImportEmailInput>(serde_json::json!({
                "source_id": "00000000-0000-0000-0000-000000000001",
                "folder": "INBOX",
                "uid": 42,
                "uidvalidity": 1001,
                "reason": "test",
                "bogus": "nope"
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
    fn bulk_archive_and_restore_item_inputs_reject_unknown_fields() -> anyhow::Result<()> {
        let bulk: ArchiveItemInput = serde_json::from_value(serde_json::json!({
            "ids": [
                "00000000-0000-0000-0000-000000000001",
                "00000000-0000-0000-0000-000000000002"
            ],
            "reason": "clean up duplicates"
        }))?;
        assert_eq!(bulk.ids.as_ref().map(Vec::len), Some(2));
        assert!(bulk.id.is_none());

        let restore_item: RestoreItemInput = serde_json::from_value(serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "expected_version": 3,
            "reason": "restore mistakenly archived note"
        }))?;
        assert_eq!(restore_item.expected_version, Some(3));

        let restore_file: RestoreItemInput = serde_json::from_value(serde_json::json!({
            "file_id": "00000000-0000-0000-0000-000000000009",
            "reason": "restore scan"
        }))?;
        assert!(restore_file.file_id.is_some());

        assert!(
            serde_json::from_value::<RestoreItemInput>(serde_json::json!({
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
    fn email_search_hit_serializes_standalone_and_threaded_chains() -> anyhow::Result<()> {
        let src_id = Uuid::now_v7();
        let standalone = EmailSearchHit {
            source_id: src_id,
            source_name: "Gmail".to_string(),
            folder: "INBOX".to_string(),
            uidvalidity: 9001,
            uid: 10,
            from: "Alice <alice@example.com>".to_string(),
            subject: "Standalone".to_string(),
            date: Some("2026-12-12T10:00:00Z".to_string()),
            message_id: Some("m1@example.com".to_string()),
            size_bytes: 512,
            unseen: true,
            has_attachments: false,
            import_status: "new",
            existing_item_id: None,
            existing_space: None,
            thread_id: None,
            thread_count: 1,
            thread_participants: Vec::new(),
            thread_messages: Vec::new(),
        };
        let standalone_json = serde_json::to_value(&standalone)?;
        assert_eq!(standalone_json["thread_count"], 1);
        assert!(standalone_json.get("thread_id").is_none());
        assert!(standalone_json.get("thread_participants").is_none());
        assert!(standalone_json.get("thread_messages").is_none());

        let chain = EmailSearchHit {
            thread_id: Some(format!(
                "thread:{}:0123456789abcdef01234567",
                src_id.simple()
            )),
            thread_count: 2,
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
            chain_json["thread_participants"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(
            chain_json["thread_messages"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(chain_json["thread_messages"][0]["matched"], false);
        assert_eq!(chain_json["thread_messages"][1]["matched"], true);
        Ok(())
    }
}
