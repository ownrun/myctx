use jiff::Timestamp;
use myctx_core::error::{AppError, ErrorCode};
use myctx_store::{DocumentCircleRow, DocumentMemberRow};
use myctx_types::{
    AclRole, DocumentBody, PageNumber, RecordKind, RecordLevel, RecordPrefix, RecordUuid,
    SourceKind, SourceUuid, SyncMode,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::files::FileLinkInfo;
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
    /// 1..=200 (default 100).
    pub catalog_limit: Option<u32>,
    /// 1..=365 (default 90).
    pub expiring_days: Option<i32>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchDocumentsInput {
    /// Words from titles, names, tags or readable text. Omit to browse.
    pub query: Option<String>,
    pub space: Option<String>,
    /// This prefix and below.
    pub prefix: Option<String>,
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

#[derive(Debug, Serialize)]
pub struct CatalogEntry {
    pub space: String,
    pub tag: String,
    pub document_count: i64,
    pub latest_update: Option<Timestamp>,
    pub next_expiry: Option<Timestamp>,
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
    pub sync_mode: SyncMode,
    pub enabled: bool,
    pub imported_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct OrientOutput {
    pub db_user: String,
    pub allowed_spaces: Vec<String>,
    pub circles: Vec<CircleSummary>,
    pub effective_scopes: Vec<String>,
    /// What the assistant may do without asking.
    pub documents: Option<RecordLevel>,
    pub files: Option<RecordLevel>,
    pub prefixes: Vec<PrefixEntry>,
    pub prefixes_truncated: bool,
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
pub struct SearchDocumentsOutput {
    pub documents: Vec<SearchHit>,
    pub returned: usize,
    pub has_more: bool,
}

#[derive(Debug, Serialize)]
pub struct DocumentLinkEntry {
    pub document_id: RecordUuid,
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
pub struct DocumentLinks {
    pub outgoing: Vec<DocumentLinkEntry>,
    pub incoming: Vec<DocumentLinkEntry>,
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
    pub latest_version: i32,
    pub is_historical: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_fields: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
pub struct GetDocumentOutput {
    pub id: RecordUuid,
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
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub links: Option<DocumentLinks>,
}

/// Validate `get_document.body_offset` (`0..=DocumentBody::MAX_CHARS`) and convert safely to PostgreSQL `INTEGER`.
pub fn validate_body_offset(body_offset: u32) -> Result<i32, AppError> {
    if body_offset > DocumentBody::MAX_CHARS as u32 {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            format!(
                "`body_offset` must be between 0 and {}.",
                DocumentBody::MAX_CHARS
            ),
        ));
    }
    Ok(body_offset as i32)
}
