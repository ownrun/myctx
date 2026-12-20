use chrono::{DateTime, Utc};
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::FileLinkInfo;
use myctx_core::validated::MAX_TAG_CHARS as CORE_MAX_TAG_CHARS;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::sharing::{CircleLinkAccess, CircleSummary, DocumentCircleInfo, DocumentMemberInfo};

pub const MAX_TITLE_CHARS: usize = 300;
pub const MAX_BODY_CHARS: usize = 250_000;
pub const MAX_TAGS_COUNT: usize = 50;
pub const MAX_SEARCH_TAGS_COUNT: usize = 20;
pub const MAX_TAG_CHARS: usize = CORE_MAX_TAG_CHARS;
pub const MAX_CREATE_CIRCLES: usize = 10;
pub const MAX_CREATE_CO_OWNERS: usize = 20;
pub const MAX_BULK_ARCHIVE_IDS: usize = 50;

pub const DEFAULT_GET_BODY_CHARS: u32 = 12_000;
pub const MIN_GET_BODY_CHARS: u32 = 200;
pub const MAX_GET_BODY_CHARS: u32 = 40_000;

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
pub struct SearchDocumentsInput {
    /// Document text, filename, indexed page text or secret field words. Omit to browse.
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
pub struct GetDocumentInput {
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

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(inline)]
pub struct SaveDocumentCircleLink {
    pub circle: String,
    pub access: Option<CircleLinkAccess>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveDocumentInput {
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
    /// Synonyms, translations and name variants in document and chat languages. No secrets. [] clears.
    pub search_aliases: Option<Vec<String>>,
    /// `YYYY-MM-DD` or RFC 3339.
    pub starts_on: Option<String>,
    /// `YYYY-MM-DD` or RFC 3339.
    pub ends_on: Option<String>,
    /// Upsert slug in `space`.
    pub external_key: Option<String>,
    /// Create-only circle links.
    pub circles: Option<Vec<SaveDocumentCircleLink>>,
    /// Create-only co-owner roles.
    pub co_owners: Option<Vec<String>>,
    /// Fields to set NULL on update.
    pub clear_fields: Option<Vec<ClearableField>>,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageDocumentAction {
    Archive,
    Restore,
    MoveSpace,
}

impl ManageDocumentAction {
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
pub struct ManageDocumentInput {
    pub action: ManageDocumentAction,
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
pub struct MoveDocumentSpaceInput {
    pub id: String,
    pub expected_version: i32,
    pub target_space: String,
    pub confirm_share_secret: Option<bool>,
    pub reason: String,
}

#[derive(Debug)]
pub struct ArchiveDocumentInput {
    pub id: Option<String>,
    pub expected_version: Option<i32>,
    pub file_id: Option<String>,
    pub ids: Option<Vec<String>>,
    pub reason: String,
}

#[derive(Debug)]
pub struct RestoreDocumentInput {
    pub id: Option<String>,
    pub expected_version: Option<i32>,
    pub file_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct CatalogEntry {
    pub space: String,
    pub tag: String,
    pub document_count: i64,
    pub latest_update: Option<DateTime<Utc>>,
    pub next_expiry: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub struct RecentDocumentSummary {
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
pub struct ExpiringDocumentSummary {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matches: Option<serde_json::Value>,
    pub match_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub my_access: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SearchDocumentsOutput {
    pub documents: Vec<SearchHit>,
    pub returned: usize,
    pub has_more: bool,
}

#[derive(Debug, Serialize)]
pub struct DocumentLinkEntry {
    pub document_id: Uuid,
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
pub struct DocumentLinks {
    pub outgoing: Vec<DocumentLinkEntry>,
    pub incoming: Vec<DocumentLinkEntry>,
}

#[derive(Debug, Serialize)]
pub struct GetDocumentOutput {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_files: Option<serde_json::Value>,
    pub members: Vec<DocumentMemberInfo>,
    pub circles: Vec<DocumentCircleInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<DocumentLinks>,
}

#[derive(Debug, Serialize)]
pub struct SaveDocumentOutput {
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
pub struct MoveDocumentSpaceOutput {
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
pub struct ArchiveDocumentOutput {
    pub target: &'static str,
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_id: Option<Uuid>,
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
pub struct RestoreDocumentOutput {
    pub target: &'static str,
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_id: Option<Uuid>,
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

/// Validate `get_document.body_offset` (`0..=MAX_BODY_CHARS`) and convert safely to PostgreSQL `INTEGER`.
pub fn validate_body_offset(body_offset: u32) -> Result<i32, AppError> {
    if body_offset > MAX_BODY_CHARS as u32 {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`body_offset` must be between 0 and {MAX_BODY_CHARS}."),
        ));
    }
    Ok(body_offset as i32)
}
