use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, SecondsFormat, Utc};
use lifecontext_core::db::TxContext;
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::MAX_QUERY_CHARS;
use lifecontext_core::types::parse_blob_sha256_uri;
use lifecontext_files::routes::{DOWNLOAD_CHUNK_BYTES, PermitStream};
use lifecontext_files::security::{
    ParsedRange, build_content_disposition, is_inline_preview_allowed, parse_byte_range, sniff_mime,
};
use lifecontext_sources::store::AUDIT_ACTOR_UI;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::io::AsyncReadExt as _;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use crate::routes::{
    SourcesState, api_error, api_error_with_code, api_json, app_error_response, check_api_guards,
    current_session,
};

const DEFAULT_ITEMS_LIMIT: i64 = 30;
const MIN_ITEMS_LIMIT: i64 = 1;
const MAX_ITEMS_LIMIT: i64 = 50;
const MAX_ITEMS_OFFSET: i64 = 5_000;
const MAX_SEARCH_SQL_LIMIT: i64 = 100;
const MAX_FILTER_TAGS_COUNT: usize = 10;
const RELATED_TAGS_SLICE_LIMIT: i64 = 500;
const RELATED_TAGS_LIMIT: i64 = 20;

const MIN_EXPIRING_DAYS: i32 = 1;
const MAX_EXPIRING_DAYS: i32 = 3_650;
const OVERVIEW_EXPIRING_DAYS: i32 = 90;
const OVERVIEW_TAGS_LIMIT: i64 = 200;

const DEFAULT_BODY_CHARS: i32 = 50_000;
const MIN_BODY_CHARS: i32 = 1_000;
const MAX_BODY_CHARS: i32 = 100_000;
const MAX_DETAIL_FILES: i64 = 50;

const MAX_TEXT_PREVIEW_BYTES: usize = 65_536;
const MAX_VERSIONS_LIST_LIMIT: i64 = 100;
const MAX_ITEM_LINKS_PER_DIR: i64 = 50;
const MAX_ITEM_LINK_RELATION_CHARS: usize = 32;
const MAX_ITEM_LINK_NOTE_CHARS: usize = 500;
const MAX_RELATED_ITEMS: usize = 12;
const MAX_PREDECESSOR_LIMIT: i64 = 5;
const MAX_REFERENCE_LIMIT: i64 = 5;
const MAX_SHARED_TAGS_CANDIDATES: i64 = 24;
const MAX_MUTATION_REASON_CHARS: usize = 500;
const MAX_BULK_ARCHIVE_IDS: usize = 100;
const MAX_SECRET_VERSIONS_LIST_LIMIT: i64 = 50;
const MAX_SECRET_KEYS: usize = 64;
const MAX_SECRET_KEY_CHARS: usize = 128;
const MAX_SECRET_DATA_BYTES: usize = 65_536;

const HEADER_CORP: &str = "cross-origin-resource-policy";
const CSP_ATTACHMENT_SANDBOX: &str = "default-src 'none'; sandbox; frame-ancestors 'none'";
const CSP_INLINE_PDF: &str = "default-src 'none'; script-src 'none'; object-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'";

/// Strict allowlist for bounded JSON text attachment previews (`GET /api/content/files/{id}/text`).
const TEXT_PREVIEW_MIMES: &[&str] = &[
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
pub(crate) struct OverviewQuery {
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    tags: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct ItemsQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    tags: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    source_prefix: Option<String>,
    #[serde(default)]
    expiring_days: Option<String>,
    #[serde(default)]
    include_archived: Option<String>,
    #[serde(default)]
    sort: Option<String>,
    #[serde(default)]
    limit: Option<String>,
    #[serde(default)]
    offset: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct ItemDetailQuery {
    #[serde(default)]
    body_offset: Option<String>,
    #[serde(default)]
    max_body_chars: Option<String>,
    #[serde(default)]
    include_archived: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct FileDownloadQuery {
    #[serde(default)]
    inline: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct VersionDetailQuery {
    #[serde(default)]
    body_offset: Option<String>,
    #[serde(default)]
    max_body_chars: Option<String>,
}

// ============================================================================
// JSON response schemas
// ============================================================================

#[derive(Debug, Serialize)]
pub(crate) struct ContentOverviewResponse {
    allowed_spaces: Vec<String>,
    can_access_vault: bool,
    total_items: i64,
    email_count: i64,
    archived_count: i64,
    expiring_soon_count: i64,
    circles: Vec<CircleSummary>,
    spaces: Vec<SpaceSummary>,
    tags: Vec<TagSummary>,
}

#[derive(Debug, Serialize)]
struct CircleSummary {
    circle: String,
    role: String,
    auto_co_own: bool,
    description: String,
    member_count: i64,
    item_count: i64,
}

#[derive(Debug, Serialize)]
struct SpaceSummary {
    space: String,
    item_count: i64,
    latest_updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct TagSummary {
    tag: String,
    item_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct SnippetSegment {
    pub text: String,
    pub highlight: bool,
}

#[derive(Debug, Serialize)]
struct ContentItemsResponse {
    mode: &'static str,
    sort: String,
    items: Vec<ContentItemSummary>,
    related_tags: Vec<TagSummary>,
    has_more: bool,
    next_offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ContentItemSummary {
    id: Uuid,
    space: String,
    title: String,
    snippet: String,
    snippet_segments: Option<Vec<SnippetSegment>>,
    tags: Vec<String>,
    external_key: Option<String>,
    starts_on: Option<String>,
    ends_on: Option<String>,
    days_left: Option<i32>,
    version: i32,
    updated_at: String,
    archived_at: Option<String>,
    file_count: i64,
    has_secret: bool,
    my_access: &'static str,
    score: Option<f64>,
    match_type: Option<String>,
}

#[derive(Debug, Serialize)]
struct ContentItemDetailResponse {
    id: Uuid,
    space: String,
    title: String,
    body: String,
    body_total_chars: i64,
    body_offset: i64,
    body_truncated: bool,
    next_body_offset: Option<i64>,
    tags: Vec<String>,
    external_key: Option<String>,
    starts_on: Option<String>,
    ends_on: Option<String>,
    days_left: Option<i32>,
    version: i32,
    created_at: String,
    updated_at: String,
    archived_at: Option<String>,
    has_secret: bool,
    secret_version: Option<i32>,
    can_reveal_secret: bool,
    can_manage_secret: bool,
    my_access: &'static str,
    members: Vec<ItemMemberAccess>,
    circles: Vec<ItemCircleAccess>,
    files: Vec<ContentFileView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContentItemMutationRequest {
    pub expected_version: i32,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct ContentItemMutationResponse {
    id: Uuid,
    version: i32,
    archived_at: Option<String>,
    changed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContentBulkArchiveRequest {
    pub ids: Vec<Uuid>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct ContentBulkArchiveResponse {
    archived_ids: Vec<Uuid>,
    already_archived_ids: Vec<Uuid>,
    skipped_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateItemLinkRequest {
    pub to_id: Uuid,
    pub relation: String,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct ContentItemLinkMutationResponse {
    from_id: Uuid,
    to_id: Uuid,
    relation: String,
    note: String,
    created_by: String,
    created_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteItemLinkRequest {
    pub to_id: Uuid,
    pub relation: String,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct DeleteItemLinkResponse {
    deleted: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretRevealRequest {
    #[serde(default)]
    pub version: Option<i32>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Serialize)]
struct SecretRevealResponse {
    item_id: Uuid,
    space: String,
    version: i32,
    latest_version: i32,
    is_historical: bool,
    updated_by: String,
    updated_at: String,
    data: serde_json::Value,
}

impl fmt::Debug for SecretRevealResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRevealResponse")
            .field("item_id", &self.item_id)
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
struct SecretVersionSummary {
    version: i32,
    changed_by: String,
    changed_at: String,
}

#[derive(Debug, Serialize)]
struct SecretVersionsResponse {
    item_id: Uuid,
    latest_version: Option<i32>,
    versions: Vec<SecretVersionSummary>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PutSecretRequest {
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
struct PutSecretResponse {
    item_id: Uuid,
    version: i32,
    updated_by: String,
    updated_at: String,
}

#[derive(Debug, Serialize)]
struct ContentFileView {
    id: Uuid,
    filename: String,
    description: String,
    mime_type: String,
    external_uri: Option<String>,
    size_bytes: Option<u64>,
    downloadable: bool,
    preview_kind: Option<&'static str>,
    created_at: String,
}

#[derive(Debug, Serialize)]
struct ContentFileTextResponse {
    id: Uuid,
    filename: String,
    mime_type: String,
    text: String,
    truncated: bool,
    total_bytes: u64,
}

#[derive(Debug, Serialize)]
struct ContentItemVersionsResponse {
    item_id: Uuid,
    current_version: i32,
    hidden_earlier_versions: bool,
    versions: Vec<ContentVersionSummary>,
}

#[derive(Debug, Serialize)]
struct ContentVersionSummary {
    version: i32,
    changed_at: String,
    changed_by: String,
    actor_app: Option<String>,
    change_reason: Option<String>,
    changed_fields: Vec<String>,
    space: String,
    title: String,
    tags: Vec<String>,
    starts_on: Option<String>,
    ends_on: Option<String>,
    archived_at: Option<String>,
    body_chars: i32,
}

#[derive(Debug, Serialize)]
struct ContentVersionDetailResponse {
    item_id: Uuid,
    version: i32,
    changed_at: String,
    changed_by: String,
    actor_app: Option<String>,
    change_reason: Option<String>,
    changed_fields: Vec<String>,
    space: String,
    title: String,
    body: String,
    body_total_chars: i64,
    body_offset: i64,
    body_truncated: bool,
    next_body_offset: Option<i64>,
    tags: Vec<String>,
    starts_on: Option<String>,
    ends_on: Option<String>,
    archived_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct ContentItemRelationsResponse {
    item_id: Uuid,
    access: ItemAccessSummary,
    links: Vec<ContentItemLinkView>,
    related: Vec<RelatedItemView>,
}

#[derive(Debug, Serialize)]
struct ContentItemLinkView {
    direction: &'static str,
    relation: String,
    note: String,
    created_by: String,
    created_at: String,
    item: ContentItemLinkTarget,
}

#[derive(Debug, Serialize)]
struct ContentItemLinkTarget {
    id: Uuid,
    space: String,
    title: String,
    external_key: Option<String>,
    version: i32,
    updated_at: String,
    archived_at: Option<String>,
}

#[derive(Debug, Serialize)]
struct ItemAccessSummary {
    members: Vec<ItemMemberAccess>,
    circles: Vec<ItemCircleAccess>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ItemMemberAccess {
    pub(crate) member: String,
    pub(crate) role: String,
    pub(crate) from_version: i32,
}

#[derive(Debug, Serialize)]
pub(crate) struct ItemCircleAccess {
    pub(crate) circle: String,
    pub(crate) access: String,
    pub(crate) from_version: i32,
}

#[derive(Debug, Serialize)]
struct RelatedItemView {
    id: Uuid,
    space: String,
    title: String,
    tags: Vec<String>,
    external_key: Option<String>,
    version: i32,
    updated_at: String,
    archived_at: Option<String>,
    relation_kind: &'static str,
    direction: Option<&'static str>,
    shared_tags: Vec<String>,
}

// ============================================================================
// Internal parsed parameters & DB row holders
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OriginFilter {
    Email,
    Note,
}

impl OriginFilter {
    fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Note => "note",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentFileDisposition {
    /// Default download, disallowed MIME, or failed magic-byte sniff.
    Attachment,
    /// Verified raster image (`?inline=1` + magic-byte match).
    InlineImage(&'static str),
    /// Verified PDF (`?inline=1` + `%PDF-` magic-byte match).
    InlinePdf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortOrder {
    Updated,
    Created,
    Title,
    Expiring,
    Version,
    Relevance,
}

impl SortOrder {
    fn as_str(self) -> &'static str {
        match self {
            Self::Updated => "updated",
            Self::Created => "created",
            Self::Title => "title",
            Self::Expiring => "expiring",
            Self::Version => "version",
            Self::Relevance => "relevance",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedItemsParams {
    query: Option<String>,
    space: Option<String>,
    tags: Vec<String>,
    origin: Option<OriginFilter>,
    source_prefix: Option<String>,
    expiring_days: Option<i32>,
    include_archived: bool,
    sort: Option<SortOrder>,
    limit: i64,
    offset: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedDetailParams {
    body_offset: i32,
    max_body_chars: i32,
    include_archived: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedVersionDetailParams {
    body_offset: i32,
    max_body_chars: i32,
}

struct RawItemDetail {
    id: Uuid,
    space: String,
    title: String,
    body: String,
    body_total_chars: i32,
    tags: Vec<String>,
    external_key: Option<String>,
    starts_on: Option<DateTime<Utc>>,
    ends_on: Option<DateTime<Utc>>,
    days_left: Option<i32>,
    version: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    archived_at: Option<DateTime<Utc>>,
    has_secret: bool,
    secret_version: Option<i32>,
    can_access_vault: bool,
    can_select_secrets: bool,
    can_write_secrets: bool,
    my_access: i16,
    members: Vec<ItemMemberAccess>,
    circles: Vec<ItemCircleAccess>,
    files: Vec<RawFileRow>,
}

struct RawFileRow {
    id: Uuid,
    filename: String,
    description: String,
    mime_type: String,
    external_uri: Option<String>,
    has_data: bool,
    size_bytes: Option<i32>,
    created_at: DateTime<Utc>,
}

struct DownloadFileMeta {
    filename: String,
    mime_type: String,
    external_uri: Option<String>,
    has_data: bool,
}

// ============================================================================
// Parsing, clamping & formatting helpers
// ============================================================================

fn format_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn format_opt_ts(ts: Option<DateTime<Utc>>) -> Option<String> {
    ts.map(format_ts)
}

fn normalize_opt_filter(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
}

fn parse_opt_i64(raw: Option<&str>, name: &str) -> Result<Option<i64>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    s.parse::<i64>()
        .map(Some)
        .map_err(|_| format!("Invalid integer for `{name}`."))
}

fn parse_opt_bool(raw: Option<&str>, name: &str) -> Result<bool, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(format!("Invalid boolean for `{name}`.")),
    }
}

fn parse_tags_filter(
    raw_tags: Option<&str>,
    legacy_tag: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if let Some(csv) = raw_tags {
        for part in csv.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_lowercase();
            if seen.insert(lower.clone()) {
                if out.len() >= MAX_FILTER_TAGS_COUNT {
                    return Err(format!(
                        "Too many tag filters (maximum {MAX_FILTER_TAGS_COUNT})."
                    ));
                }
                out.push(lower);
            }
        }
    }

    if let Some(single) = legacy_tag {
        let trimmed = single.trim();
        if !trimmed.is_empty() {
            let lower = trimmed.to_lowercase();
            if seen.insert(lower.clone()) {
                if out.len() >= MAX_FILTER_TAGS_COUNT {
                    return Err(format!(
                        "Too many tag filters (maximum {MAX_FILTER_TAGS_COUNT})."
                    ));
                }
                out.push(lower);
            }
        }
    }

    Ok(out)
}

fn parse_origin_filter(raw: Option<&str>) -> Result<Option<OriginFilter>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match s.to_ascii_lowercase().as_str() {
        "email" => Ok(Some(OriginFilter::Email)),
        "note" => Ok(Some(OriginFilter::Note)),
        _ => Err("Invalid value for `origin`. Expected `email` or `note`.".to_string()),
    }
}

fn parse_source_prefix(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = s.to_ascii_lowercase();
    if !(8..=32).contains(&lower.len())
        || !lower
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(
            "Invalid `source_prefix`: expected 8 to 32 hexadecimal characters.".to_string(),
        );
    }
    Ok(Some(format!("email:{lower}:")))
}

fn parse_sort_param(raw: Option<&str>) -> Result<Option<SortOrder>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match s.to_ascii_lowercase().as_str() {
        "updated" => Ok(Some(SortOrder::Updated)),
        "created" => Ok(Some(SortOrder::Created)),
        "title" => Ok(Some(SortOrder::Title)),
        "expiring" => Ok(Some(SortOrder::Expiring)),
        "version" => Ok(Some(SortOrder::Version)),
        "relevance" => Ok(Some(SortOrder::Relevance)),
        _ => Err("Invalid sort parameter.".to_string()),
    }
}

fn parse_items_params(q: &ItemsQuery) -> Result<ParsedItemsParams, String> {
    let query =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    if let Some(ref text) = query
        && text.chars().count() > MAX_QUERY_CHARS
    {
        return Err(format!(
            "Search query exceeds maximum length of {MAX_QUERY_CHARS} characters."
        ));
    }

    let space = normalize_opt_filter(q.space.as_deref());
    let tags = parse_tags_filter(q.tags.as_deref(), q.tag.as_deref())?;
    let origin = parse_origin_filter(q.origin.as_deref())?;
    let source_prefix = parse_source_prefix(q.source_prefix.as_deref())?;

    let expiring_days = parse_opt_i64(q.expiring_days.as_deref(), "expiring_days")?
        .map(|v| v.clamp(i64::from(MIN_EXPIRING_DAYS), i64::from(MAX_EXPIRING_DAYS)) as i32);

    let include_archived = parse_opt_bool(q.include_archived.as_deref(), "include_archived")?;
    let sort = parse_sort_param(q.sort.as_deref())?;
    let limit = parse_opt_i64(q.limit.as_deref(), "limit")?
        .unwrap_or(DEFAULT_ITEMS_LIMIT)
        .clamp(MIN_ITEMS_LIMIT, MAX_ITEMS_LIMIT);
    let offset = parse_opt_i64(q.offset.as_deref(), "offset")?
        .unwrap_or(0)
        .clamp(0, MAX_ITEMS_OFFSET);

    Ok(ParsedItemsParams {
        query,
        space,
        tags,
        origin,
        source_prefix,
        expiring_days,
        include_archived,
        sort,
        limit,
        offset,
    })
}

fn parse_detail_params(q: &ItemDetailQuery) -> Result<ParsedDetailParams, String> {
    let body_offset = parse_opt_i64(q.body_offset.as_deref(), "body_offset")?
        .unwrap_or(0)
        .clamp(0, i64::from(i32::MAX - 1)) as i32;
    let max_body_chars = parse_opt_i64(q.max_body_chars.as_deref(), "max_body_chars")?
        .unwrap_or(i64::from(DEFAULT_BODY_CHARS))
        .clamp(i64::from(MIN_BODY_CHARS), i64::from(MAX_BODY_CHARS))
        as i32;
    let include_archived = parse_opt_bool(q.include_archived.as_deref(), "include_archived")?;

    Ok(ParsedDetailParams {
        body_offset,
        max_body_chars,
        include_archived,
    })
}

fn parse_version_detail_params(
    q: &VersionDetailQuery,
) -> Result<ParsedVersionDetailParams, String> {
    let body_offset = parse_opt_i64(q.body_offset.as_deref(), "body_offset")?
        .unwrap_or(0)
        .clamp(0, i64::from(i32::MAX - 1)) as i32;
    let max_body_chars = parse_opt_i64(q.max_body_chars.as_deref(), "max_body_chars")?
        .unwrap_or(i64::from(DEFAULT_BODY_CHARS))
        .clamp(i64::from(MIN_BODY_CHARS), i64::from(MAX_BODY_CHARS))
        as i32;

    Ok(ParsedVersionDetailParams {
        body_offset,
        max_body_chars,
    })
}

fn normalize_mime_essence(mime_type: &str) -> String {
    mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn is_text_preview_allowed(mime_type: &str) -> bool {
    let essence = normalize_mime_essence(mime_type);
    TEXT_PREVIEW_MIMES.contains(&essence.as_str())
}

pub(crate) fn classify_preview_kind(downloadable: bool, mime_type: &str) -> Option<&'static str> {
    if !downloadable {
        return None;
    }
    if is_inline_preview_allowed(mime_type) {
        if mime_type.trim().eq_ignore_ascii_case("application/pdf") {
            return Some("pdf");
        }
        return Some("image");
    }
    if is_text_preview_allowed(mime_type) {
        return Some("text");
    }
    None
}

/// Resolve response disposition & Content-Type for `GET /api/content/files/{id}`.
/// When `inline_requested` is true, magic bytes MUST match the declared safe allowlisted MIME;
/// any disallowed MIME or magic-byte mismatch fails closed to `attachment` + `application/octet-stream`.
fn resolve_content_file_mode(
    inline_requested: bool,
    declared_mime: &str,
    head: Option<&[u8]>,
) -> (ContentFileDisposition, String) {
    if !inline_requested {
        return (
            ContentFileDisposition::Attachment,
            declared_mime.to_string(),
        );
    }
    let normalized = declared_mime.trim().to_ascii_lowercase();
    if is_inline_preview_allowed(&normalized)
        && let Some(bytes) = head
        && let Some(sniffed) = sniff_mime(bytes)
        && sniffed.mime == normalized
    {
        if sniffed.mime == "application/pdf" {
            return (
                ContentFileDisposition::InlinePdf,
                "application/pdf".to_string(),
            );
        }
        return (
            ContentFileDisposition::InlineImage(sniffed.mime),
            sniffed.mime.to_string(),
        );
    }
    (
        ContentFileDisposition::Attachment,
        "application/octet-stream".to_string(),
    )
}

/// Apply strict security & framing headers for `GET /api/content/files/{id}`.
fn apply_content_file_headers(
    headers: &mut HeaderMap,
    filename: &str,
    mime_type: &str,
    disposition: ContentFileDisposition,
    content_length: u64,
    accept_ranges: bool,
) {
    let (inline, effective_mime, csp, xfo) = match disposition {
        ContentFileDisposition::Attachment => (false, mime_type, CSP_ATTACHMENT_SANDBOX, "DENY"),
        ContentFileDisposition::InlineImage(sniffed) => {
            (true, sniffed, CSP_ATTACHMENT_SANDBOX, "DENY")
        }
        ContentFileDisposition::InlinePdf => {
            (true, "application/pdf", CSP_INLINE_PDF, "SAMEORIGIN")
        }
    };

    let ct = HeaderValue::from_str(effective_mime)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, ct);

    let cd = build_content_disposition(filename, inline);
    if let Ok(cd_val) = HeaderValue::from_str(&cd) {
        headers.insert(header::CONTENT_DISPOSITION, cd_val);
    }

    if let Ok(len_val) = HeaderValue::from_str(&content_length.to_string()) {
        headers.insert(header::CONTENT_LENGTH, len_val);
    }

    if accept_ranges {
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    }

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(HEADER_CORP, HeaderValue::from_static("same-origin"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static(xfo));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
}

/// Linear-time scanner extracting up to `max_count` distinct canonical hyphenated UUIDs
/// (`8-4-4-4-12` hex) from a document body, excluding `exclude`.
fn extract_body_uuids(body: &str, exclude: Uuid, max_count: usize) -> Vec<Uuid> {
    let bytes = body.as_bytes();
    if bytes.len() < 36 || max_count == 0 {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    seen.insert(exclude);

    let mut i = 8usize;
    while i + 28 <= bytes.len() {
        if bytes[i] == b'-' {
            let start = i - 8;
            let end = start + 36;
            if end <= bytes.len()
                && bytes[start + 13] == b'-'
                && bytes[start + 18] == b'-'
                && bytes[start + 23] == b'-'
            {
                let left_ok = start == 0 || !bytes[start - 1].is_ascii_hexdigit();
                let right_ok = end == bytes.len() || !bytes[end].is_ascii_hexdigit();
                if left_ok
                    && right_ok
                    && let Ok(uuid) = Uuid::try_parse_ascii(&bytes[start..end])
                {
                    if seen.insert(uuid) {
                        found.push(uuid);
                        if found.len() >= max_count {
                            break;
                        }
                    }
                    i = end + 8;
                    continue;
                }
            }
        }
        i += 1;
    }

    found
}

/// Parse `context.search`'s `ts_headline` highlight markers (`StartSel=**`, `StopSel=**`)
/// into structured segments and a stripped plain-text snippet (never emitting raw HTML).
pub(crate) fn parse_search_snippet(raw: &str) -> (String, Vec<SnippetSegment>) {
    fn push_seg(segments: &mut Vec<SnippetSegment>, text: &str, highlight: bool) {
        if text.is_empty() {
            return;
        }
        if let Some(last) = segments.last_mut()
            && last.highlight == highlight
        {
            last.text.push_str(text);
            return;
        }
        segments.push(SnippetSegment {
            text: text.to_string(),
            highlight,
        });
    }

    let mut segments = Vec::new();
    let mut rest = raw;

    while let Some(open_idx) = rest.find("**") {
        push_seg(&mut segments, &rest[..open_idx], false);
        let after_open = &rest[open_idx + 2..];
        if let Some(close_idx) = after_open.find("**") {
            push_seg(&mut segments, &after_open[..close_idx], true);
            rest = &after_open[close_idx + 2..];
        } else {
            // Unmatched trailing `**` (e.g. truncated by `left(..., 260)`): strip marker cleanly.
            push_seg(&mut segments, after_open, false);
            rest = "";
            break;
        }
    }
    push_seg(&mut segments, rest, false);

    let plain: String = segments.iter().map(|s| s.text.as_str()).collect();
    (plain, segments)
}

/// Strip Markdown table pipe/divider noise and heading `#` markers from browse/expiring
/// plain-text snippets so list previews read like clean prose.
pub(crate) fn clean_browse_snippet(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for token in raw.split_whitespace() {
        let stripped = token.trim_matches(|c| matches!(c, '|' | '#' | '*'));
        if stripped.is_empty()
            || stripped
                .chars()
                .all(|c| matches!(c, '-' | ':' | '=' | '_' | '|'))
        {
            continue;
        }
        if !prev_space {
            out.push(' ');
        }
        out.push_str(stripped);
        prev_space = false;
    }
    out
}

/// Classify a file attachment for JSON presentation:
/// - `downloadable = has_data || external_uri.starts_with("blob:sha256/<64-hex>")`
/// - Hide server-internal `blob:sha256/*` URIs from JSON (`external_uri: None`),
///   keeping external references like `paperless:doc/142` or `immich:asset/...`.
fn classify_file_for_ui(
    has_data: bool,
    external_uri: Option<&str>,
) -> (bool, Option<&str>, Option<String>) {
    if let Some(sha256_hex) = external_uri.and_then(parse_blob_sha256_uri) {
        (true, Some(sha256_hex), None)
    } else {
        (has_data, None, external_uri.map(str::to_string))
    }
}

fn compute_body_pagination(
    body_offset: i32,
    body_total_chars: i32,
    returned_chars: usize,
) -> (i64, i64, bool, Option<i64>) {
    let total = i64::from(body_total_chars.max(0));
    let offset = i64::from(body_offset.max(0));
    let next_pos = offset.saturating_add(i64::try_from(returned_chars).unwrap_or(i64::MAX));
    let truncated = next_pos < total;
    let next_offset = if truncated { Some(next_pos) } else { None };
    (total, offset, truncated, next_offset)
}

// ============================================================================
// 1. GET /api/content/overview?space=&tags=a,b
// ============================================================================

pub(crate) async fn get_api_content_overview(
    State(state): State<Arc<SourcesState>>,
    query: Result<Query<OverviewQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    let Ok(Query(query)) = query else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid query parameters.");
    };
    let space_filter = normalize_opt_filter(query.space.as_deref());
    let tags_filter = match parse_tags_filter(query.tags.as_deref(), None) {
        Ok(t) => t,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_only(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let who = sqlx::query(
                    "SELECT allowed_spaces, can_access_vault FROM context.whoami()",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let allowed_spaces: Vec<String> = who.get("allowed_spaces");
                let can_access_vault: bool = who.get("can_access_vault");

                let circle_rows = sqlx::query(
                    "SELECT circle, role, auto_co_own, description, member_count, item_count
                     FROM context.my_circles()",
                )
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let circles: Vec<CircleSummary> = circle_rows
                    .into_iter()
                    .map(|r| CircleSummary {
                        circle: r.get("circle"),
                        role: r.get("role"),
                        auto_co_own: r.get("auto_co_own"),
                        description: r.get("description"),
                        member_count: r.get("member_count"),
                        item_count: r.get("item_count"),
                    })
                    .collect();

                let counts_row = sqlx::query(
                    "SELECT
                       COUNT(*) FILTER (WHERE archived_at IS NULL)::bigint AS total_items,
                       COUNT(*) FILTER (
                         WHERE archived_at IS NULL
                           AND external_key IS NOT NULL
                           AND starts_with(external_key, 'email:')
                       )::bigint AS email_count,
                       COUNT(*) FILTER (WHERE archived_at IS NOT NULL)::bigint AS archived_count
                     FROM context.items",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let total_items: i64 = counts_row.get("total_items");
                let email_count: i64 = counts_row.get("email_count");
                let archived_count: i64 = counts_row.get("archived_count");

                // Circle-aware space counts covering primary `i.space` and `context.item_circles`.
                let space_rows = sqlx::query(
                    "WITH memberships AS (
                       SELECT i.id, i.space AS sp, i.updated_at, TRUE AS is_primary
                       FROM context.active_items i
                       UNION ALL
                       SELECT i.id, ic.circle AS sp, i.updated_at, FALSE AS is_primary
                       FROM context.active_items i
                       JOIN context.item_circles ic ON ic.item_id = i.id
                     ),
                     dedup AS (
                       SELECT id, sp, MAX(updated_at) AS updated_at, BOOL_OR(is_primary) AS has_primary
                       FROM memberships
                       GROUP BY id, sp
                     )
                     SELECT sp AS space,
                            COUNT(*)::bigint AS item_count,
                            MAX(updated_at) AS latest_updated_at,
                            BOOL_OR(has_primary) AS has_primary
                     FROM dedup
                     GROUP BY sp",
                )
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut space_stats: HashMap<String, (i64, Option<DateTime<Utc>>)> =
                    HashMap::with_capacity(space_rows.len());
                let mut candidate_spaces: HashSet<String> = HashSet::new();
                for sp in &allowed_spaces {
                    candidate_spaces.insert(sp.clone());
                }
                for c in &circles {
                    candidate_spaces.insert(c.circle.clone());
                }
                for r in space_rows {
                    let sp: String = r.get("space");
                    let cnt: i64 = r.get("item_count");
                    let latest: Option<DateTime<Utc>> = r.get("latest_updated_at");
                    let has_primary: bool = r.get("has_primary");
                    if has_primary {
                        candidate_spaces.insert(sp.clone());
                    }
                    space_stats.insert(sp, (cnt, latest));
                }

                let mut spaces: Vec<SpaceSummary> = candidate_spaces
                    .into_iter()
                    .map(|sp| {
                        let (item_count, latest) = space_stats.get(&sp).copied().unwrap_or((0, None));
                        SpaceSummary {
                            space: sp,
                            item_count,
                            latest_updated_at: format_opt_ts(latest),
                        }
                    })
                    .collect();
                spaces.sort_by(|a, b| {
                    b.item_count
                        .cmp(&a.item_count)
                        .then_with(|| a.space.cmp(&b.space))
                });

                let tags_arr: Option<Vec<String>> = if tags_filter.is_empty() {
                    None
                } else {
                    Some(tags_filter)
                };

                let tag_rows = sqlx::query(
                    "SELECT t.tag, COUNT(*)::bigint AS item_count
                     FROM context.active_items i
                     CROSS JOIN LATERAL unnest(i.tags) AS t(tag)
                     WHERE ($1::text IS NULL OR i.space = $1 OR EXISTS (
                             SELECT 1 FROM context.item_circles ic
                             WHERE ic.item_id = i.id AND ic.circle = $1
                           ))
                       AND ($2::text[] IS NULL OR i.tags @> $2::text[])
                       AND t.tag <> '(untagged)'
                     GROUP BY t.tag
                     ORDER BY item_count DESC, t.tag ASC
                     LIMIT $3",
                )
                .bind(space_filter.as_deref())
                .bind(tags_arr.as_deref())
                .bind(OVERVIEW_TAGS_LIMIT)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let tags: Vec<TagSummary> = tag_rows
                    .into_iter()
                    .map(|r| TagSummary {
                        tag: r.get("tag"),
                        item_count: r.get("item_count"),
                    })
                    .collect();

                let expiring_soon_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::bigint
                     FROM context.expiring_soon e
                     WHERE e.days_left <= $1
                       AND ($2::text IS NULL OR e.space = $2 OR EXISTS (
                             SELECT 1 FROM context.item_circles ic
                             WHERE ic.item_id = e.id AND ic.circle = $2
                           ))
                       AND ($3::text[] IS NULL OR e.tags @> $3::text[])",
                )
                .bind(OVERVIEW_EXPIRING_DAYS)
                .bind(space_filter.as_deref())
                .bind(tags_arr.as_deref())
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(ContentOverviewResponse {
                    allowed_spaces,
                    can_access_vault,
                    total_items,
                    email_count,
                    archived_count,
                    expiring_soon_count,
                    circles,
                    spaces,
                    tags,
                })
            })
        })
        .await;

    match res {
        Ok(overview) => api_json(StatusCode::OK, &overview),
        Err(err) => app_error_response(err),
    }
}

// ============================================================================
// 2. GET /api/content/items
// ============================================================================

pub(crate) async fn get_api_content_items(
    State(state): State<Arc<SourcesState>>,
    query: Result<Query<ItemsQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    let Ok(Query(query)) = query else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid query parameters.");
    };
    let params = match parse_items_params(&query) {
        Ok(p) => p,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_only(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let tags_arr: Option<Vec<String>> = if params.tags.is_empty() {
                    None
                } else {
                    Some(params.tags.clone())
                };
                let origin_str: Option<&'static str> = params.origin.map(OriginFilter::as_str);
                let source_prefix_str: Option<&str> = params.source_prefix.as_deref();
                let limit_usize = params.limit as usize;

                macro_rules! search_items_sql {
                    ($order:literal) => {
                        concat!(
                            "SELECT
                               s.id, s.space, s.title, s.snippet, s.tags, s.external_key,
                               s.starts_on, s.ends_on,
                               CASE WHEN s.ends_on IS NOT NULL
                                 THEN FLOOR(EXTRACT(EPOCH FROM (s.ends_on - now())) / 86400)::integer
                                 ELSE NULL
                               END AS days_left,
                               s.version, s.updated_at, i.archived_at,
                               context.my_item_access(i.id) AS my_access,
                               s.score, s.match_type
                             FROM context.search(
                               p_query            => $1::text,
                               p_space            => $2::text,
                               p_tags             => $3::text[],
                               p_include_archived => $4::boolean,
                               p_limit            => $5::integer
                             ) WITH ORDINALITY AS s
                             JOIN context.items i ON i.id = s.id
                             WHERE ($6::integer IS NULL OR (
                               s.ends_on IS NOT NULL
                               AND FLOOR(EXTRACT(EPOCH FROM (s.ends_on - now())) / 86400)::integer <= $6
                               AND NOT ('travel' = ANY(s.tags) AND s.ends_on < now())
                             ))
                             AND (
                               $7::text IS NULL
                               OR ($7 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
                               OR ($7 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
                             )
                             AND (
                               $8::text IS NULL
                               OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $8))
                             )
                             ORDER BY ",
                            $order
                        )
                    };
                }

                macro_rules! expiring_items_sql {
                    ($order:literal) => {
                        concat!(
                            "SELECT
                               e.id, e.space, e.title,
                               left(regexp_replace(i.body, E'[\\r\\n\\t ]+', ' ', 'g'), 240) AS snippet,
                               e.tags, i.external_key, e.starts_on, e.ends_on, e.days_left,
                               i.version, e.updated_at, i.archived_at,
                               context.my_item_access(i.id) AS my_access
                             FROM context.expiring_soon e
                             JOIN context.items i ON i.id = e.id
                             WHERE e.days_left <= $1
                               AND ($2::text IS NULL OR e.space = $2 OR EXISTS (
                                     SELECT 1 FROM context.item_circles ic
                                     WHERE ic.item_id = e.id AND ic.circle = $2
                                   ))
                               AND ($3::text[] IS NULL OR e.tags @> $3::text[])
                               AND (
                                 $4::text IS NULL
                                 OR ($4 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
                                 OR ($4 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
                               )
                               AND (
                                 $5::text IS NULL
                                 OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $5))
                               )
                             ORDER BY ",
                            $order,
                            " LIMIT $6 OFFSET $7"
                        )
                    };
                }

                macro_rules! browse_items_sql {
                    ($order:literal) => {
                        concat!(
                            "SELECT
                               i.id, i.space, i.title,
                               left(regexp_replace(i.body, E'[\\r\\n\\t ]+', ' ', 'g'), 240) AS snippet,
                               i.tags, i.external_key, i.starts_on, i.ends_on,
                               CASE WHEN i.ends_on IS NOT NULL
                                 THEN FLOOR(EXTRACT(EPOCH FROM (i.ends_on - now())) / 86400)::integer
                                 ELSE NULL
                               END AS days_left,
                               i.version, i.updated_at, i.archived_at,
                               context.my_item_access(i.id) AS my_access
                             FROM context.items i
                             WHERE ($1::boolean OR i.archived_at IS NULL)
                               AND ($2::text IS NULL OR i.space = $2 OR EXISTS (
                                     SELECT 1 FROM context.item_circles ic
                                     WHERE ic.item_id = i.id AND ic.circle = $2
                                   ))
                               AND ($3::text[] IS NULL OR i.tags @> $3::text[])
                               AND (
                                 $4::text IS NULL
                                 OR ($4 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
                                 OR ($4 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
                               )
                               AND (
                                 $5::text IS NULL
                                 OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $5))
                               )
                             ORDER BY ",
                            $order,
                            " LIMIT $6 OFFSET $7"
                        )
                    };
                }

                let (mode, effective_sort, mut items, related_tags, has_more) = if let Some(ref q_text) =
                    params.query
                {
                    let effective_sort = params.sort.unwrap_or(SortOrder::Relevance);
                    let search_sql: &'static str = match effective_sort {
                        SortOrder::Relevance => search_items_sql!("s.ordinality ASC"),
                        SortOrder::Updated => search_items_sql!("i.updated_at DESC, i.id DESC"),
                        SortOrder::Created => search_items_sql!("i.created_at DESC, i.id DESC"),
                        SortOrder::Title => search_items_sql!("lower(i.title) ASC, i.id ASC"),
                        SortOrder::Expiring => {
                            search_items_sql!("i.ends_on ASC NULLS LAST, i.updated_at DESC, i.id DESC")
                        }
                        SortOrder::Version => {
                            search_items_sql!("i.version DESC, i.updated_at DESC, i.id DESC")
                        }
                    };
                    let rows = sqlx::query(search_sql)
                    .bind(q_text)
                    .bind(params.space.as_deref())
                    .bind(tags_arr.as_deref())
                    .bind(params.include_archived)
                    .bind(MAX_SEARCH_SQL_LIMIT as i32)
                    .bind(params.expiring_days)
                    .bind(origin_str)
                    .bind(source_prefix_str)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let selected_set: HashSet<&str> =
                        params.tags.iter().map(String::as_str).collect();
                    let mut tag_counts: HashMap<String, i64> = HashMap::new();
                    for r in &rows {
                        let row_tags: Vec<String> = r.get("tags");
                        for t in row_tags {
                            if t != "(untagged)" && !selected_set.contains(t.as_str()) {
                                *tag_counts.entry(t).or_insert(0) += 1;
                            }
                        }
                    }
                    let mut related: Vec<TagSummary> = tag_counts
                        .into_iter()
                        .map(|(tag, item_count)| TagSummary { tag, item_count })
                        .collect();
                    related.sort_by(|a, b| {
                        b.item_count
                            .cmp(&a.item_count)
                            .then_with(|| a.tag.cmp(&b.tag))
                    });
                    related.truncate(RELATED_TAGS_LIMIT as usize);

                    let sliced: Vec<_> = rows.into_iter().skip(params.offset as usize).collect();
                    let has_more = sliced.len() > limit_usize;
                    let page: Vec<ContentItemSummary> = sliced
                        .into_iter()
                        .take(limit_usize)
                        .map(|r| {
                            let raw_snippet: String = r.get("snippet");
                            let (plain, segments) = parse_search_snippet(&raw_snippet);
                            let snippet_segments = if segments.is_empty() {
                                None
                            } else {
                                Some(segments)
                            };
                            ContentItemSummary {
                                id: r.get("id"),
                                space: r.get("space"),
                                title: r.get("title"),
                                snippet: plain,
                                snippet_segments,
                                tags: r.get("tags"),
                                external_key: r.get("external_key"),
                                starts_on: format_opt_ts(r.get("starts_on")),
                                ends_on: format_opt_ts(r.get("ends_on")),
                                days_left: r.get("days_left"),
                                version: r.get("version"),
                                updated_at: format_ts(r.get("updated_at")),
                                archived_at: format_opt_ts(r.get("archived_at")),
                                file_count: 0,
                                has_secret: false,
                                my_access: access_level_str(r.get("my_access")),
                                score: Some(r.get("score")),
                                match_type: Some(r.get("match_type")),
                            }
                        })
                        .collect();

                    ("search", effective_sort, page, related, has_more)
                } else if let Some(days) = params.expiring_days {
                    let effective_sort = match params.sort {
                        None | Some(SortOrder::Expiring | SortOrder::Relevance) => {
                            SortOrder::Expiring
                        }
                        Some(other) => other,
                    };
                    let expiring_sql: &'static str = match effective_sort {
                        SortOrder::Expiring | SortOrder::Relevance => {
                            expiring_items_sql!("e.ends_on ASC, e.id ASC")
                        }
                        SortOrder::Updated => {
                            expiring_items_sql!("i.updated_at DESC, i.id DESC")
                        }
                        SortOrder::Created => {
                            expiring_items_sql!("i.created_at DESC, i.id DESC")
                        }
                        SortOrder::Title => {
                            expiring_items_sql!("lower(i.title) ASC, i.id ASC")
                        }
                        SortOrder::Version => {
                            expiring_items_sql!("i.version DESC, i.updated_at DESC, i.id DESC")
                        }
                    };
                    let rows = sqlx::query(expiring_sql)
                    .bind(days)
                    .bind(params.space.as_deref())
                    .bind(tags_arr.as_deref())
                    .bind(origin_str)
                    .bind(source_prefix_str)
                    .bind(params.limit + 1)
                    .bind(params.offset)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let rel_rows = sqlx::query(
                        "WITH matched AS (
                           SELECT e.tags
                           FROM context.expiring_soon e
                           JOIN context.items i ON i.id = e.id
                           WHERE e.days_left <= $1
                             AND ($2::text IS NULL OR e.space = $2 OR EXISTS (
                                   SELECT 1 FROM context.item_circles ic
                                   WHERE ic.item_id = e.id AND ic.circle = $2
                                 ))
                             AND ($3::text[] IS NULL OR e.tags @> $3::text[])
                             AND (
                               $4::text IS NULL
                               OR ($4 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
                               OR ($4 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
                             )
                             AND (
                               $5::text IS NULL
                               OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $5))
                             )
                           ORDER BY e.ends_on ASC, e.id ASC
                           LIMIT $6
                         )
                         SELECT t.tag, COUNT(*)::bigint AS item_count
                         FROM matched m
                         CROSS JOIN LATERAL unnest(m.tags) AS t(tag)
                         WHERE t.tag <> '(untagged)'
                           AND ($3::text[] IS NULL OR NOT (t.tag = ANY($3::text[])))
                         GROUP BY t.tag
                         ORDER BY item_count DESC, t.tag ASC
                         LIMIT $7",
                    )
                    .bind(days)
                    .bind(params.space.as_deref())
                    .bind(tags_arr.as_deref())
                    .bind(origin_str)
                    .bind(source_prefix_str)
                    .bind(RELATED_TAGS_SLICE_LIMIT)
                    .bind(RELATED_TAGS_LIMIT)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let related: Vec<TagSummary> = rel_rows
                        .into_iter()
                        .map(|r| TagSummary {
                            tag: r.get("tag"),
                            item_count: r.get("item_count"),
                        })
                        .collect();

                    let has_more = rows.len() > limit_usize;
                    let page: Vec<ContentItemSummary> = rows
                        .into_iter()
                        .take(limit_usize)
                        .map(|r| ContentItemSummary {
                            id: r.get("id"),
                            space: r.get("space"),
                            title: r.get("title"),
                            snippet: clean_browse_snippet(&r.get::<String, _>("snippet")),
                            snippet_segments: None,
                            tags: r.get("tags"),
                            external_key: r.get("external_key"),
                            starts_on: format_opt_ts(r.get("starts_on")),
                            ends_on: format_opt_ts(r.get("ends_on")),
                            days_left: Some(r.get("days_left")),
                            version: r.get("version"),
                            updated_at: format_ts(r.get("updated_at")),
                            archived_at: format_opt_ts(r.get("archived_at")),
                            file_count: 0,
                            has_secret: false,
                            my_access: access_level_str(r.get("my_access")),
                            score: None,
                            match_type: None,
                        })
                        .collect();

                    ("expiring", effective_sort, page, related, has_more)
                } else {
                    let effective_sort = match params.sort {
                        None | Some(SortOrder::Updated | SortOrder::Relevance) => {
                            SortOrder::Updated
                        }
                        Some(other) => other,
                    };
                    let browse_sql: &'static str = match effective_sort {
                        SortOrder::Updated | SortOrder::Relevance => {
                            browse_items_sql!("i.updated_at DESC, i.id DESC")
                        }
                        SortOrder::Created => browse_items_sql!("i.created_at DESC, i.id DESC"),
                        SortOrder::Title => browse_items_sql!("lower(i.title) ASC, i.id ASC"),
                        SortOrder::Expiring => {
                            browse_items_sql!("i.ends_on ASC NULLS LAST, i.updated_at DESC, i.id DESC")
                        }
                        SortOrder::Version => {
                            browse_items_sql!("i.version DESC, i.updated_at DESC, i.id DESC")
                        }
                    };
                    let rows = sqlx::query(browse_sql)
                    .bind(params.include_archived)
                    .bind(params.space.as_deref())
                    .bind(tags_arr.as_deref())
                    .bind(origin_str)
                    .bind(source_prefix_str)
                    .bind(params.limit + 1)
                    .bind(params.offset)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let rel_rows = sqlx::query(
                        "WITH matched AS (
                           SELECT i.tags
                           FROM context.items i
                           WHERE ($1::boolean OR i.archived_at IS NULL)
                             AND ($2::text IS NULL OR i.space = $2 OR EXISTS (
                                   SELECT 1 FROM context.item_circles ic
                                   WHERE ic.item_id = i.id AND ic.circle = $2
                                 ))
                             AND ($3::text[] IS NULL OR i.tags @> $3::text[])
                             AND (
                               $4::text IS NULL
                               OR ($4 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
                               OR ($4 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
                             )
                             AND (
                               $5::text IS NULL
                               OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $5))
                             )
                           ORDER BY i.updated_at DESC, i.id DESC
                           LIMIT $6
                         )
                         SELECT t.tag, COUNT(*)::bigint AS item_count
                         FROM matched m
                         CROSS JOIN LATERAL unnest(m.tags) AS t(tag)
                         WHERE t.tag <> '(untagged)'
                           AND ($3::text[] IS NULL OR NOT (t.tag = ANY($3::text[])))
                         GROUP BY t.tag
                         ORDER BY item_count DESC, t.tag ASC
                         LIMIT $7",
                    )
                    .bind(params.include_archived)
                    .bind(params.space.as_deref())
                    .bind(tags_arr.as_deref())
                    .bind(origin_str)
                    .bind(source_prefix_str)
                    .bind(RELATED_TAGS_SLICE_LIMIT)
                    .bind(RELATED_TAGS_LIMIT)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let related: Vec<TagSummary> = rel_rows
                        .into_iter()
                        .map(|r| TagSummary {
                            tag: r.get("tag"),
                            item_count: r.get("item_count"),
                        })
                        .collect();

                    let has_more = rows.len() > limit_usize;
                    let page: Vec<ContentItemSummary> = rows
                        .into_iter()
                        .take(limit_usize)
                        .map(|r| ContentItemSummary {
                            id: r.get("id"),
                            space: r.get("space"),
                            title: r.get("title"),
                            snippet: clean_browse_snippet(&r.get::<String, _>("snippet")),
                            snippet_segments: None,
                            tags: r.get("tags"),
                            external_key: r.get("external_key"),
                            starts_on: format_opt_ts(r.get("starts_on")),
                            ends_on: format_opt_ts(r.get("ends_on")),
                            days_left: r.get("days_left"),
                            version: r.get("version"),
                            updated_at: format_ts(r.get("updated_at")),
                            archived_at: format_opt_ts(r.get("archived_at")),
                            file_count: 0,
                            has_secret: false,
                            my_access: access_level_str(r.get("my_access")),
                            score: None,
                            match_type: None,
                        })
                        .collect();

                    ("browse", effective_sort, page, related, has_more)
                };

                // Check vault USAGE privilege inside tx BEFORE touching vault.* (avoids plan-time 42501).
                let can_access_vault: bool = sqlx::query_scalar(
                    "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if can_access_vault && !items.is_empty() {
                    let ids: Vec<Uuid> = items.iter().map(|i| i.id).collect();

                    let file_rows = sqlx::query(
                        "SELECT item_id, COUNT(*)::bigint AS cnt
                         FROM vault.active_files
                         WHERE item_id = ANY($1::uuid[])
                         GROUP BY item_id",
                    )
                    .bind(&ids)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let mut file_counts: HashMap<Uuid, i64> =
                        HashMap::with_capacity(file_rows.len());
                    for r in file_rows {
                        file_counts.insert(r.get("item_id"), r.get("cnt"));
                    }

                    // Existence-only check: NEVER select `vault.secrets.data` or key names.
                    let secret_ids: Vec<Uuid> = sqlx::query_scalar(
                        "SELECT item_id
                         FROM vault.secrets
                         WHERE item_id = ANY($1::uuid[])",
                    )
                    .bind(&ids)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let secret_set: HashSet<Uuid> = secret_ids.into_iter().collect();

                    for item in &mut items {
                        item.file_count = file_counts.get(&item.id).copied().unwrap_or(0);
                        item.has_secret = secret_set.contains(&item.id);
                    }
                }

                let has_more =
                    has_more && params.offset.saturating_add(params.limit) <= MAX_ITEMS_OFFSET;
                let next_offset = if has_more {
                    Some(params.offset.saturating_add(params.limit))
                } else {
                    None
                };

                Ok(ContentItemsResponse {
                    mode,
                    sort: effective_sort.as_str().to_string(),
                    items,
                    related_tags,
                    has_more,
                    next_offset,
                })
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

// ============================================================================
// 3. GET /sources/api/content/items/{id}?body_offset=0&max_body_chars=50000
// ============================================================================

pub(crate) async fn get_api_content_item(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    query: Result<Query<ItemDetailQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let Ok(Query(query)) = query else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid query parameters.");
    };
    let params = match parse_detail_params(&query) {
        Ok(p) => p,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_only(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let raw_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let row = sqlx::query(
                    "SELECT
                       id, space, title,
                       substring(body FROM ($2::integer + 1) FOR $3::integer) AS body,
                       char_length(body)::integer AS body_total_chars,
                       tags, external_key, starts_on, ends_on,
                       CASE WHEN ends_on IS NOT NULL
                         THEN FLOOR(EXTRACT(EPOCH FROM (ends_on - now())) / 86400)::integer
                         ELSE NULL
                       END AS days_left,
                       version, created_at, updated_at, archived_at,
                       context.my_item_access(id) AS my_access,
                       pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault
                     FROM context.items
                     WHERE id = $1::uuid
                       AND ($4::boolean OR archived_at IS NULL)",
                )
                .bind(item_id)
                .bind(params.body_offset)
                .bind(params.max_body_chars)
                .bind(params.include_archived)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(row) = row else {
                    return Ok(None);
                };

                let can_access_vault: bool = row.get("can_access_vault");
                let (can_select_secrets, can_write_secrets, secret_version, has_secret, files) =
                    if can_access_vault {
                        // Safe to check table privileges only AFTER confirming vault schema USAGE.
                        let sec_priv = sqlx::query(
                            "SELECT
                               pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'SELECT') AS can_select_secrets,
                               (
                                 pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'SELECT')
                                 AND pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'INSERT')
                                 AND pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'UPDATE')
                               ) AS can_write_secrets",
                        )
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        let can_select_sec: bool = sec_priv.get("can_select_secrets");
                        let can_write_sec: bool = sec_priv.get("can_write_secrets");

                        // Metadata-only check: NEVER select `vault.secrets.data` or key names.
                        let sec_ver: Option<i32> = if can_select_sec {
                            sqlx::query_scalar(
                                "SELECT version FROM vault.secrets WHERE item_id = $1::uuid",
                            )
                            .bind(item_id)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                        } else {
                            None
                        };

                        let file_rows = sqlx::query(
                            "SELECT id, filename, description, mime_type, external_uri,
                                    has_data, size_bytes, created_at
                             FROM vault.active_files
                             WHERE item_id = $1::uuid
                             ORDER BY created_at ASC, id ASC
                             LIMIT $2",
                        )
                        .bind(item_id)
                        .bind(MAX_DETAIL_FILES)
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .into_iter()
                        .map(|r| RawFileRow {
                            id: r.get("id"),
                            filename: r.get("filename"),
                            description: r.get("description"),
                            mime_type: r.get("mime_type"),
                            external_uri: r.get("external_uri"),
                            has_data: r.get("has_data"),
                            size_bytes: r.get("size_bytes"),
                            created_at: r.get("created_at"),
                        })
                        .collect();

                        (
                            can_select_sec,
                            can_write_sec,
                            sec_ver,
                            sec_ver.is_some(),
                            file_rows,
                        )
                    } else {
                        (false, false, None, false, Vec::new())
                    };

                let members: Vec<ItemMemberAccess> = sqlx::query(
                    "SELECT member, role, from_version
                     FROM context.item_members
                     WHERE item_id = $1::uuid
                     ORDER BY
                       CASE role WHEN 'owner' THEN 1 WHEN 'write' THEN 2 ELSE 3 END,
                       member ASC",
                )
                .bind(item_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|r| ItemMemberAccess {
                    member: r.get("member"),
                    role: r.get("role"),
                    from_version: r.get("from_version"),
                })
                .collect();

                let circles: Vec<ItemCircleAccess> = sqlx::query(
                    "SELECT circle, access, from_version
                     FROM context.item_circles
                     WHERE item_id = $1::uuid
                     ORDER BY circle ASC",
                )
                .bind(item_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|r| ItemCircleAccess {
                    circle: r.get("circle"),
                    access: r.get("access"),
                    from_version: r.get("from_version"),
                })
                .collect();

                Ok(Some(RawItemDetail {
                    id: row.get("id"),
                    space: row.get("space"),
                    title: row.get("title"),
                    body: row.get("body"),
                    body_total_chars: row.get("body_total_chars"),
                    tags: row.get("tags"),
                    external_key: row.get("external_key"),
                    starts_on: row.get("starts_on"),
                    ends_on: row.get("ends_on"),
                    days_left: row.get("days_left"),
                    version: row.get("version"),
                    created_at: row.get("created_at"),
                    updated_at: row.get("updated_at"),
                    archived_at: row.get("archived_at"),
                    has_secret,
                    secret_version,
                    can_access_vault,
                    can_select_secrets,
                    can_write_secrets,
                    my_access: row.get("my_access"),
                    members,
                    circles,
                    files,
                }))
            })
        })
        .await;

    let raw = match raw_res {
        Ok(Some(item)) => item,
        // Uniform 404 across nonexistent IDs, archived rows, and other users' private spaces.
        Ok(None) | Err(AppError::Tool { .. }) => {
            return api_error(StatusCode::NOT_FOUND, "Item not found.");
        }
        Err(err) => return app_error_response(err),
    };

    // Resolve `blob:sha256/*` sizes via BlobStore::stat outside the DB transaction.
    let mut files = Vec::with_capacity(raw.files.len());
    for f in raw.files {
        let (downloadable, blob_sha256, public_uri) =
            classify_file_for_ui(f.has_data, f.external_uri.as_deref());
        let size_bytes = if let Some(sz) = f.size_bytes
            && sz >= 0
        {
            Some(sz as u64)
        } else if let Some(sha256_hex) = blob_sha256 {
            state
                .blobs
                .stat(sha256_hex)
                .await
                .ok()
                .flatten()
                .map(|m| m.size_bytes)
        } else {
            None
        };

        let preview_kind = classify_preview_kind(downloadable, &f.mime_type);
        files.push(ContentFileView {
            id: f.id,
            filename: f.filename,
            description: f.description,
            mime_type: f.mime_type,
            external_uri: public_uri,
            size_bytes,
            downloadable,
            preview_kind,
            created_at: format_ts(f.created_at),
        });
    }

    let returned_chars = raw.body.chars().count();
    let (body_total_chars, body_offset, body_truncated, next_body_offset) =
        compute_body_pagination(params.body_offset, raw.body_total_chars, returned_chars);
    let (can_reveal_secret, can_manage_secret) = compute_secret_capabilities(
        state.config.server.allow_secrets,
        raw.can_access_vault,
        raw.can_select_secrets,
        raw.can_write_secrets,
        raw.has_secret,
        raw.my_access,
        raw.archived_at.is_some(),
    );

    let detail = ContentItemDetailResponse {
        id: raw.id,
        space: raw.space,
        title: raw.title,
        body: raw.body,
        body_total_chars,
        body_offset,
        body_truncated,
        next_body_offset,
        tags: raw.tags,
        external_key: raw.external_key,
        starts_on: format_opt_ts(raw.starts_on),
        ends_on: format_opt_ts(raw.ends_on),
        days_left: raw.days_left,
        version: raw.version,
        created_at: format_ts(raw.created_at),
        updated_at: format_ts(raw.updated_at),
        archived_at: format_opt_ts(raw.archived_at),
        has_secret: raw.has_secret,
        secret_version: raw.secret_version,
        can_reveal_secret,
        can_manage_secret,
        my_access: access_level_str(raw.my_access),
        members: raw.members,
        circles: raw.circles,
        files,
    };

    api_json(StatusCode::OK, &detail)
}

// ============================================================================
// 4. GET /api/content/files/{id}?inline=1
// ============================================================================

pub(crate) async fn get_api_content_file(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    query: Result<Query<FileDownloadQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    let Ok(file_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid file ID.");
    };
    let Ok(Query(query)) = query else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid query parameters.");
    };
    let inline_requested = match parse_opt_bool(query.inline.as_deref(), "inline") {
        Ok(v) => v,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_only(
        session.db_role.clone(),
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let meta_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let can_access_vault: bool = sqlx::query_scalar(
                    "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if !can_access_vault {
                    return Ok(None);
                }

                let row = sqlx::query(
                    "SELECT filename, mime_type, external_uri, has_data
                     FROM vault.active_files
                     WHERE id = $1::uuid",
                )
                .bind(file_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(row.map(|r| DownloadFileMeta {
                    filename: r.get("filename"),
                    mime_type: r.get("mime_type"),
                    external_uri: r.get("external_uri"),
                    has_data: r.get("has_data"),
                }))
            })
        })
        .await;

    let file_meta = match meta_res {
        Ok(Some(m)) => m,
        // Uniform 404 across nonexistent files, non-vault roles, and other users' spaces.
        Ok(None) | Err(AppError::Tool { .. }) => {
            return api_error(StatusCode::NOT_FOUND, "File not found.");
        }
        Err(err) => return app_error_response(err),
    };

    // Path 1: Server-owned content-addressed blob_dir (`blob:sha256/<64-hex>`)
    if let Some(uri) = file_meta.external_uri.as_deref()
        && let Some(sha256_hex) = parse_blob_sha256_uri(uri)
    {
        let Ok(permit) = state.transfer_semaphore.clone().acquire_owned().await else {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "Server shutting down.");
        };

        let blob_meta = match state.blobs.stat(sha256_hex).await {
            Ok(Some(m)) => m,
            Ok(None) => return api_error(StatusCode::NOT_FOUND, "File not found."),
            Err(err) => return app_error_response(err),
        };
        let total_size = blob_meta.size_bytes;

        // Mandatory magic-byte defense-in-depth before ANY inline response.
        let head_bytes = if inline_requested && is_inline_preview_allowed(&file_meta.mime_type) {
            if total_size == 0 {
                Some(Vec::new())
            } else {
                match state.blobs.open_range(sha256_hex, 0, Some(15)).await {
                    Ok(head_stream) => {
                        let mut buf = Vec::with_capacity(16);
                        match head_stream.reader.take(16).read_to_end(&mut buf).await {
                            Ok(_) => Some(buf),
                            Err(err) => return app_error_response(AppError::Io(err)),
                        }
                    }
                    Err(err) => return app_error_response(err),
                }
            }
        } else {
            None
        };
        let (disposition, effective_mime) = resolve_content_file_mode(
            inline_requested,
            &file_meta.mime_type,
            head_bytes.as_deref(),
        );

        match parse_byte_range(&headers, total_size) {
            ParsedRange::Unsatisfiable => {
                let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{total_size}")) {
                    resp.headers_mut().insert(header::CONTENT_RANGE, cr);
                }
                resp.headers_mut()
                    .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                resp.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                );
                resp.headers_mut()
                    .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
                resp.headers_mut().insert(
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                );
                resp.headers_mut().insert(
                    header::REFERRER_POLICY,
                    HeaderValue::from_static("no-referrer"),
                );
                resp.headers_mut()
                    .insert(HEADER_CORP, HeaderValue::from_static("same-origin"));
                return resp;
            }
            ParsedRange::Satisfiable {
                start,
                end_inclusive,
            } => {
                let content_len = end_inclusive - start + 1;
                let stream = match state
                    .blobs
                    .open_range(sha256_hex, start, Some(end_inclusive))
                    .await
                {
                    Ok(s) => s,
                    Err(err) => return app_error_response(err),
                };
                let body_stream = PermitStream {
                    inner: ReaderStream::with_capacity(stream.reader, DOWNLOAD_CHUNK_BYTES),
                    _permit: permit,
                };
                let mut resp =
                    (StatusCode::PARTIAL_CONTENT, Body::from_stream(body_stream)).into_response();
                apply_content_file_headers(
                    resp.headers_mut(),
                    &file_meta.filename,
                    &effective_mime,
                    disposition,
                    content_len,
                    true,
                );
                if let Ok(cr) =
                    HeaderValue::from_str(&format!("bytes {start}-{end_inclusive}/{total_size}"))
                {
                    resp.headers_mut().insert(header::CONTENT_RANGE, cr);
                }
                tracing::info!(
                    file_id = %file_id,
                    db_role = %session.db_role,
                    mime_type = %effective_mime,
                    inline_requested,
                    size_bytes = content_len,
                    storage = "blob",
                    status = 206,
                    "served content preview file range"
                );
                return resp;
            }
            ParsedRange::None => {
                let stream = match state.blobs.open_range(sha256_hex, 0, None).await {
                    Ok(s) => s,
                    Err(err) => return app_error_response(err),
                };
                let body_stream = PermitStream {
                    inner: ReaderStream::with_capacity(stream.reader, DOWNLOAD_CHUNK_BYTES),
                    _permit: permit,
                };
                let mut resp = (StatusCode::OK, Body::from_stream(body_stream)).into_response();
                apply_content_file_headers(
                    resp.headers_mut(),
                    &file_meta.filename,
                    &effective_mime,
                    disposition,
                    total_size,
                    true,
                );
                tracing::info!(
                    file_id = %file_id,
                    db_role = %session.db_role,
                    mime_type = %effective_mime,
                    inline_requested,
                    size_bytes = total_size,
                    storage = "blob",
                    status = 200,
                    "served content preview file"
                );
                return resp;
            }
        }
    }

    // Path 2: Legacy inline `vault.files.data` (BYTEA <= 25 MiB) via dedicated `file` pool.
    if file_meta.has_data {
        let Ok(permit) = state.transfer_semaphore.clone().acquire_owned().await else {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "Server shutting down.");
        };

        let file_tx_ctx = TxContext::read_only(
            session.db_role.clone(),
            AUDIT_ACTOR_UI.to_string(),
            state.pools.file_statement_timeout_ms(),
        );
        let bytes_res = state
            .pools
            .with_file_user_tx(&file_tx_ctx, move |tx| {
                Box::pin(async move {
                    let data: Option<Vec<u8>> = sqlx::query_scalar(
                        "SELECT data
                         FROM vault.files
                         WHERE id = $1::uuid AND archived_at IS NULL AND data IS NOT NULL",
                    )
                    .bind(file_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    Ok(data)
                })
            })
            .await;

        drop(permit);

        let data = match bytes_res {
            Ok(Some(b)) => b,
            Ok(None) | Err(AppError::Tool { .. }) => {
                return api_error(StatusCode::NOT_FOUND, "File not found.");
            }
            Err(err) => return app_error_response(err),
        };
        let head = &data[..data.len().min(16)];
        let (disposition, effective_mime) =
            resolve_content_file_mode(inline_requested, &file_meta.mime_type, Some(head));
        let len = data.len() as u64;
        let mut resp = (StatusCode::OK, Body::from(data)).into_response();
        apply_content_file_headers(
            resp.headers_mut(),
            &file_meta.filename,
            &effective_mime,
            disposition,
            len,
            false,
        );
        tracing::info!(
            file_id = %file_id,
            db_role = %session.db_role,
            mime_type = %effective_mime,
            inline_requested,
            size_bytes = len,
            storage = "inline",
            status = 200,
            "served content preview legacy inline file"
        );
        return resp;
    }

    // Path 3: External non-blob references (`paperless:*`, `immich:*`) are metadata-only.
    api_error(StatusCode::NOT_FOUND, "File not found.")
}

// ============================================================================
// 5. GET /api/content/files/{id}/text
// ============================================================================

pub(crate) async fn get_api_content_file_text(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    let Ok(file_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid file ID.");
    };

    let tx_ctx = TxContext::read_only(
        session.db_role.clone(),
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let meta_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let can_access_vault: bool = sqlx::query_scalar(
                    "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if !can_access_vault {
                    return Ok(None);
                }

                let row = sqlx::query(
                    "SELECT filename, mime_type, external_uri, has_data
                     FROM vault.active_files
                     WHERE id = $1::uuid",
                )
                .bind(file_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(row.map(|r| DownloadFileMeta {
                    filename: r.get("filename"),
                    mime_type: r.get("mime_type"),
                    external_uri: r.get("external_uri"),
                    has_data: r.get("has_data"),
                }))
            })
        })
        .await;

    let file_meta = match meta_res {
        Ok(Some(m)) => m,
        Ok(None) | Err(AppError::Tool { .. }) => {
            return api_error(StatusCode::NOT_FOUND, "File not found.");
        }
        Err(err) => return app_error_response(err),
    };

    let blob_sha = file_meta
        .external_uri
        .as_deref()
        .and_then(parse_blob_sha256_uri);
    if blob_sha.is_none() && !file_meta.has_data {
        return api_error(StatusCode::NOT_FOUND, "File not found.");
    }

    if !is_text_preview_allowed(&file_meta.mime_type) {
        return api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Text preview is not supported for this file type.",
        );
    }

    let Ok(permit) = state.transfer_semaphore.clone().acquire_owned().await else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "Server shutting down.");
    };

    let (raw_bytes, total_bytes) = if let Some(sha256_hex) = blob_sha {
        let blob_meta = match state.blobs.stat(sha256_hex).await {
            Ok(Some(m)) => m,
            Ok(None) => return api_error(StatusCode::NOT_FOUND, "File not found."),
            Err(err) => return app_error_response(err),
        };
        let total = blob_meta.size_bytes;
        if total == 0 {
            (Vec::new(), 0)
        } else {
            let cap_end = (MAX_TEXT_PREVIEW_BYTES as u64) - 1;
            let stream = match state.blobs.open_range(sha256_hex, 0, Some(cap_end)).await {
                Ok(s) => s,
                Err(err) => return app_error_response(err),
            };
            let mut buf = Vec::with_capacity(
                usize::try_from(total.min(MAX_TEXT_PREVIEW_BYTES as u64)).unwrap_or(0),
            );
            if let Err(err) = stream
                .reader
                .take(MAX_TEXT_PREVIEW_BYTES as u64)
                .read_to_end(&mut buf)
                .await
            {
                return app_error_response(AppError::Io(err));
            }
            (buf, total)
        }
    } else {
        let file_tx_ctx = TxContext::read_only(
            session.db_role.clone(),
            AUDIT_ACTOR_UI.to_string(),
            state.pools.file_statement_timeout_ms(),
        );
        let chunk_res = state
            .pools
            .with_file_user_tx(&file_tx_ctx, move |tx| {
                Box::pin(async move {
                    let row = sqlx::query(
                        "SELECT substring(data FROM 1 FOR $2::integer) AS chunk,
                                octet_length(data)::bigint AS total_bytes
                         FROM vault.files
                         WHERE id = $1::uuid AND archived_at IS NULL AND data IS NOT NULL",
                    )
                    .bind(file_id)
                    .bind(MAX_TEXT_PREVIEW_BYTES as i32)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    Ok(row.map(|r| {
                        let chunk: Vec<u8> = r.get("chunk");
                        let total: i64 = r.get("total_bytes");
                        (chunk, total.max(0) as u64)
                    }))
                })
            })
            .await;

        match chunk_res {
            Ok(Some(pair)) => pair,
            Ok(None) | Err(AppError::Tool { .. }) => {
                return api_error(StatusCode::NOT_FOUND, "File not found.");
            }
            Err(err) => return app_error_response(err),
        }
    };

    drop(permit);

    if raw_bytes.contains(&0) {
        return api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Binary file cannot be previewed as text.",
        );
    }

    let truncated = total_bytes > (raw_bytes.len() as u64);
    let text = String::from_utf8_lossy(&raw_bytes).into_owned();

    api_json(
        StatusCode::OK,
        &ContentFileTextResponse {
            id: file_id,
            filename: file_meta.filename,
            mime_type: file_meta.mime_type,
            text,
            truncated,
            total_bytes,
        },
    )
}

// ============================================================================
// 6. GET /api/content/items/{id}/versions
// ============================================================================

pub(crate) async fn get_api_content_item_versions(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };

    let tx_ctx = TxContext::read_only(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let current_version: Option<i32> =
                    sqlx::query_scalar("SELECT version FROM context.items WHERE id = $1::uuid")
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                let Some(current_version) = current_version else {
                    return Ok(None);
                };

                // Strictly omit `body` and `changed_from` (`old_data`) from the list query.
                let rows = sqlx::query(
                    "SELECT
                       version,
                       changed_at,
                       changed_by,
                       actor_app,
                       change_reason,
                       changed_fields,
                       COALESCE(space, '') AS space,
                       COALESCE(title, '') AS title,
                       COALESCE(tags, '{}'::text[]) AS tags,
                       starts_on,
                       ends_on,
                       archived_at,
                       char_length(COALESCE(body, ''))::integer AS body_chars
                     FROM context.item_versions
                     WHERE item_id = $1::uuid
                       AND version IS NOT NULL
                     ORDER BY version DESC, changed_at DESC
                     LIMIT $2",
                )
                .bind(item_id)
                .bind(MAX_VERSIONS_LIST_LIMIT)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let versions: Vec<ContentVersionSummary> = rows
                    .into_iter()
                    .map(|r| ContentVersionSummary {
                        version: r.get("version"),
                        changed_at: format_ts(r.get("changed_at")),
                        changed_by: r.get("changed_by"),
                        actor_app: r.get("actor_app"),
                        change_reason: r.get("change_reason"),
                        changed_fields: r.get("changed_fields"),
                        space: r.get("space"),
                        title: r.get("title"),
                        tags: r.get("tags"),
                        starts_on: format_opt_ts(r.get("starts_on")),
                        ends_on: format_opt_ts(r.get("ends_on")),
                        archived_at: format_opt_ts(r.get("archived_at")),
                        body_chars: r.get("body_chars"),
                    })
                    .collect();

                let hidden_earlier_versions = versions
                    .last()
                    .map(|v| v.version > 1)
                    .unwrap_or(current_version >= 1);

                Ok(Some(ContentItemVersionsResponse {
                    item_id,
                    current_version,
                    hidden_earlier_versions,
                    versions,
                }))
            })
        })
        .await;

    match res {
        Ok(Some(payload)) => api_json(StatusCode::OK, &payload),
        Ok(None) | Err(AppError::Tool { .. }) => {
            api_error(StatusCode::NOT_FOUND, "Item not found.")
        }
        Err(err) => app_error_response(err),
    }
}

// ============================================================================
// 7. GET /api/content/items/{id}/versions/{version}
// ============================================================================

pub(crate) async fn get_api_content_item_version(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_version)): Path<(String, String)>,
    query: Result<Query<VersionDetailQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let Ok(version) = raw_version.parse::<i32>() else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid version number.");
    };
    if version < 1 {
        return api_error(StatusCode::BAD_REQUEST, "Invalid version number.");
    }
    let Ok(Query(query)) = query else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid query parameters.");
    };
    let params = match parse_version_detail_params(&query) {
        Ok(p) => p,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_only(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let exists: Option<i32> =
                    sqlx::query_scalar("SELECT 1 FROM context.items WHERE id = $1::uuid")
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                if exists.is_none() {
                    return Ok(None);
                }

                // Strictly omit `changed_from` (`old_data`); rely on RLS + `from_version` redaction.
                let row = sqlx::query(
                    "SELECT
                       version,
                       changed_at,
                       changed_by,
                       actor_app,
                       change_reason,
                       changed_fields,
                       COALESCE(space, '') AS space,
                       COALESCE(title, '') AS title,
                       substring(COALESCE(body, '') FROM ($3::integer + 1) FOR $4::integer) AS body,
                       char_length(COALESCE(body, ''))::integer AS body_total_chars,
                       COALESCE(tags, '{}'::text[]) AS tags,
                       starts_on,
                       ends_on,
                       archived_at
                     FROM context.item_versions
                     WHERE item_id = $1::uuid
                       AND version = $2::integer
                     ORDER BY changed_at DESC
                     LIMIT 1",
                )
                .bind(item_id)
                .bind(version)
                .bind(params.body_offset)
                .bind(params.max_body_chars)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(row) = row else {
                    return Ok(None);
                };

                let body: String = row.get("body");
                let body_total_raw: i32 = row.get("body_total_chars");
                let returned_chars = body.chars().count();
                let (body_total_chars, body_offset, body_truncated, next_body_offset) =
                    compute_body_pagination(params.body_offset, body_total_raw, returned_chars);

                Ok(Some(ContentVersionDetailResponse {
                    item_id,
                    version: row.get("version"),
                    changed_at: format_ts(row.get("changed_at")),
                    changed_by: row.get("changed_by"),
                    actor_app: row.get("actor_app"),
                    change_reason: row.get("change_reason"),
                    changed_fields: row.get("changed_fields"),
                    space: row.get("space"),
                    title: row.get("title"),
                    body,
                    body_total_chars,
                    body_offset,
                    body_truncated,
                    next_body_offset,
                    tags: row.get("tags"),
                    starts_on: format_opt_ts(row.get("starts_on")),
                    ends_on: format_opt_ts(row.get("ends_on")),
                    archived_at: format_opt_ts(row.get("archived_at")),
                }))
            })
        })
        .await;

    match res {
        Ok(Some(payload)) => api_json(StatusCode::OK, &payload),
        // Uniform 404 whether the item is forbidden, version doesn't exist, or is hidden by from_version.
        Ok(None) | Err(AppError::Tool { .. }) => {
            api_error(StatusCode::NOT_FOUND, "Version not found.")
        }
        Err(err) => app_error_response(err),
    }
}

// ============================================================================
// 8. GET /api/content/items/{id}/relations
// ============================================================================

pub(crate) async fn get_api_content_item_relations(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };

    let tx_ctx = TxContext::read_only(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let target = sqlx::query(
                    "SELECT id, space, body, tags, external_key
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(target) = target else {
                    return Ok(None);
                };

                let target_space: String = target.get("space");
                let target_body: String = target.get("body");
                let target_tags: Vec<String> = target.get("tags");
                let target_external_key: Option<String> = target.get("external_key");

                // Strictly omit `from_secret_version` from ACL queries.
                let member_rows = sqlx::query(
                    "SELECT member, role, from_version
                     FROM context.item_members
                     WHERE item_id = $1::uuid
                     ORDER BY role, member",
                )
                .bind(item_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let members: Vec<ItemMemberAccess> = member_rows
                    .into_iter()
                    .map(|r| ItemMemberAccess {
                        member: r.get("member"),
                        role: r.get("role"),
                        from_version: r.get("from_version"),
                    })
                    .collect();

                // Do NOT inner-join `context.circles` so linked circles the viewer isn't a member of remain visible.
                let circle_rows = sqlx::query(
                    "SELECT circle, access, from_version
                     FROM context.item_circles
                     WHERE item_id = $1::uuid
                     ORDER BY circle",
                )
                .bind(item_id)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let circles: Vec<ItemCircleAccess> = circle_rows
                    .into_iter()
                    .map(|r| ItemCircleAccess {
                        circle: r.get("circle"),
                        access: r.get("access"),
                        from_version: r.get("from_version"),
                    })
                    .collect();

                // Explicit typed directional links (`context.item_links` two-sided RLS hides links
                // automatically whenever the caller cannot read the other endpoint).
                let outgoing_link_rows = sqlx::query(
                    "SELECT l.relation, l.note, l.created_by, l.created_at,
                            i.id, i.space, i.title, i.external_key, i.version, i.updated_at, i.archived_at
                     FROM context.item_links l
                     JOIN context.items i ON i.id = l.to_id
                     WHERE l.from_id = $1::uuid
                     ORDER BY l.relation ASC, l.created_at DESC, i.id ASC
                     LIMIT $2",
                )
                .bind(item_id)
                .bind(MAX_ITEM_LINKS_PER_DIR)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let incoming_link_rows = sqlx::query(
                    "SELECT l.relation, l.note, l.created_by, l.created_at,
                            i.id, i.space, i.title, i.external_key, i.version, i.updated_at, i.archived_at
                     FROM context.item_links l
                     JOIN context.items i ON i.id = l.from_id
                     WHERE l.to_id = $1::uuid
                     ORDER BY l.relation ASC, l.created_at DESC, i.id ASC
                     LIMIT $2",
                )
                .bind(item_id)
                .bind(MAX_ITEM_LINKS_PER_DIR)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut links: Vec<ContentItemLinkView> =
                    Vec::with_capacity(outgoing_link_rows.len() + incoming_link_rows.len());
                for (direction, rows) in [
                    ("outgoing", outgoing_link_rows),
                    ("incoming", incoming_link_rows),
                ] {
                    for r in rows {
                        links.push(ContentItemLinkView {
                            direction,
                            relation: r.get("relation"),
                            note: r.get("note"),
                            created_by: r.get("created_by"),
                            created_at: format_ts(r.get("created_at")),
                            item: ContentItemLinkTarget {
                                id: r.get("id"),
                                space: r.get("space"),
                                title: r.get("title"),
                                external_key: r.get("external_key"),
                                version: r.get("version"),
                                updated_at: format_ts(r.get("updated_at")),
                                archived_at: format_opt_ts(r.get("archived_at")),
                            },
                        });
                    }
                }

                let mut seen: HashSet<Uuid> = HashSet::new();
                seen.insert(item_id);
                let mut related: Vec<RelatedItemView> = Vec::with_capacity(MAX_RELATED_ITEMS);

                // Priority 1: Predecessor / replacement siblings sharing `external_key` (active + archived).
                if let Some(ref ext_key) = target_external_key
                    && !ext_key.is_empty()
                {
                    let pred_rows = sqlx::query(
                        "SELECT id, space, title, tags, external_key, version, updated_at, archived_at
                         FROM context.items
                         WHERE id <> $1::uuid
                           AND external_key = $2::text
                         ORDER BY archived_at NULLS FIRST, updated_at DESC, id DESC
                         LIMIT $3",
                    )
                    .bind(item_id)
                    .bind(ext_key)
                    .bind(MAX_PREDECESSOR_LIMIT)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    for r in pred_rows {
                        let id: Uuid = r.get("id");
                        if related.len() >= MAX_RELATED_ITEMS {
                            break;
                        }
                        if seen.insert(id) {
                            related.push(RelatedItemView {
                                id,
                                space: r.get("space"),
                                title: r.get("title"),
                                tags: r.get("tags"),
                                external_key: r.get("external_key"),
                                version: r.get("version"),
                                updated_at: format_ts(r.get("updated_at")),
                                archived_at: format_opt_ts(r.get("archived_at")),
                                relation_kind: "predecessor",
                                direction: None,
                                shared_tags: Vec::new(),
                            });
                        }
                    }
                }

                // Priority 2a: Outgoing UUID references extracted from target body (PK lookup).
                if related.len() < MAX_RELATED_ITEMS {
                    let outgoing_uuids =
                        extract_body_uuids(&target_body, item_id, MAX_REFERENCE_LIMIT as usize);
                    if !outgoing_uuids.is_empty() {
                        let out_rows = sqlx::query(
                            "SELECT id, space, title, tags, external_key, version, updated_at, archived_at
                             FROM context.items
                             WHERE id = ANY($1::uuid[])
                               AND id <> $2::uuid
                             ORDER BY updated_at DESC, id DESC
                             LIMIT $3",
                        )
                        .bind(&outgoing_uuids)
                        .bind(item_id)
                        .bind(MAX_REFERENCE_LIMIT)
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        for r in out_rows {
                            let id: Uuid = r.get("id");
                            if related.len() >= MAX_RELATED_ITEMS {
                                break;
                            }
                            if seen.insert(id) {
                                related.push(RelatedItemView {
                                    id,
                                    space: r.get("space"),
                                    title: r.get("title"),
                                    tags: r.get("tags"),
                                    external_key: r.get("external_key"),
                                    version: r.get("version"),
                                    updated_at: format_ts(r.get("updated_at")),
                                    archived_at: format_opt_ts(r.get("archived_at")),
                                    relation_kind: "reference",
                                    direction: Some("outgoing"),
                                    shared_tags: Vec::new(),
                                });
                            }
                        }
                    }
                }

                // Priority 2b: Incoming UUID references via GIN-indexed `search_tsv`.
                if related.len() < MAX_RELATED_ITEMS {
                    let item_id_str = item_id.to_string();
                    let in_rows = sqlx::query(
                        "SELECT id, space, title, tags, external_key, version, updated_at, archived_at
                         FROM context.items
                         WHERE id <> $1::uuid
                           AND archived_at IS NULL
                           AND search_tsv @@ phraseto_tsquery('simple', $2::text)
                         ORDER BY updated_at DESC, id DESC
                         LIMIT $3",
                    )
                    .bind(item_id)
                    .bind(&item_id_str)
                    .bind(MAX_REFERENCE_LIMIT)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    for r in in_rows {
                        let id: Uuid = r.get("id");
                        if related.len() >= MAX_RELATED_ITEMS {
                            break;
                        }
                        if seen.insert(id) {
                            related.push(RelatedItemView {
                                id,
                                space: r.get("space"),
                                title: r.get("title"),
                                tags: r.get("tags"),
                                external_key: r.get("external_key"),
                                version: r.get("version"),
                                updated_at: format_ts(r.get("updated_at")),
                                archived_at: format_opt_ts(r.get("archived_at")),
                                relation_kind: "reference",
                                direction: Some("incoming"),
                                shared_tags: Vec::new(),
                            });
                        }
                    }
                }

                // Priority 3: Shared meaningful tags (excluding generic `"email"`).
                if related.len() < MAX_RELATED_ITEMS {
                    let meaningful_tags: Vec<String> = target_tags
                        .into_iter()
                        .filter(|t| t != "email" && t != "(untagged)")
                        .collect();
                    if !meaningful_tags.is_empty() {
                        let tag_rows = sqlx::query(
                            "SELECT
                               i.id, i.space, i.title, i.tags, i.external_key,
                               i.version, i.updated_at, i.archived_at,
                               ARRAY(
                                 SELECT t FROM unnest(i.tags) AS t
                                 WHERE t = ANY($2::text[])
                                 ORDER BY t
                               ) AS shared_tags
                             FROM context.items i
                             WHERE i.id <> $1::uuid
                               AND i.archived_at IS NULL
                               AND i.tags && $2::text[]
                             ORDER BY
                               (SELECT COUNT(*) FROM unnest(i.tags) AS t WHERE t = ANY($2::text[])) DESC,
                               (i.space = $3::text) DESC,
                               i.updated_at DESC,
                               i.id DESC
                             LIMIT $4",
                        )
                        .bind(item_id)
                        .bind(&meaningful_tags)
                        .bind(&target_space)
                        .bind(MAX_SHARED_TAGS_CANDIDATES)
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        for r in tag_rows {
                            let id: Uuid = r.get("id");
                            if related.len() >= MAX_RELATED_ITEMS {
                                break;
                            }
                            if seen.insert(id) {
                                related.push(RelatedItemView {
                                    id,
                                    space: r.get("space"),
                                    title: r.get("title"),
                                    tags: r.get("tags"),
                                    external_key: r.get("external_key"),
                                    version: r.get("version"),
                                    updated_at: format_ts(r.get("updated_at")),
                                    archived_at: format_opt_ts(r.get("archived_at")),
                                    relation_kind: "shared_tags",
                                    direction: None,
                                    shared_tags: r.get("shared_tags"),
                                });
                            }
                        }
                    }
                }

                Ok(Some(ContentItemRelationsResponse {
                    item_id,
                    access: ItemAccessSummary { members, circles },
                    links,
                    related,
                }))
            })
        })
        .await;

    match res {
        Ok(Some(payload)) => api_json(StatusCode::OK, &payload),
        Ok(None) | Err(AppError::Tool { .. }) => {
            api_error(StatusCode::NOT_FOUND, "Item not found.")
        }
        Err(err) => app_error_response(err),
    }
}

// ============================================================================
// 8. POST /api/content/items/{id}/archive
// 9. POST /api/content/items/{id}/restore
// 10. POST /api/content/items/bulk-archive
// ============================================================================

fn access_level_str(level: i16) -> &'static str {
    match level {
        3 => "owner",
        2 => "write",
        _ => "read",
    }
}

fn validate_mutation_reason(raw: Option<&str>, default: &'static str) -> Result<String, String> {
    let Some(s) = raw else {
        return Ok(default.to_string());
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(default.to_string());
    }
    if trimmed.chars().count() > MAX_MUTATION_REASON_CHARS {
        return Err(format!(
            "Reason exceeds maximum length of {MAX_MUTATION_REASON_CHARS} characters."
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Reason must not contain control characters.".to_string());
    }
    Ok(trimmed.to_string())
}

fn validate_bulk_archive_ids(ids: &[Uuid]) -> Result<Vec<Uuid>, String> {
    if ids.is_empty() {
        return Err("At least one item ID is required.".to_string());
    }
    if ids.len() > MAX_BULK_ARCHIVE_IDS {
        return Err(format!(
            "At most {MAX_BULK_ARCHIVE_IDS} item IDs may be archived in one request."
        ));
    }
    let mut seen = HashSet::with_capacity(ids.len());
    let mut out = Vec::with_capacity(ids.len());
    for &id in ids {
        if seen.insert(id) {
            out.push(id);
        }
    }
    Ok(out)
}

pub(crate) async fn post_api_content_item_archive(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ContentItemMutationRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    if req.expected_version < 1 {
        return api_error(StatusCode::BAD_REQUEST, "expected_version must be >= 1.");
    }
    let reason = match validate_mutation_reason(req.reason.as_deref(), "Archived from web console")
    {
        Ok(r) => r,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );
    let expected_version = req.expected_version;

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT (no FOR UPDATE) so PostgreSQL evaluates only SELECT RLS and
                // read-only members (`my_access = 1`) reach the explicit 403 Forbidden check
                // instead of being filtered out to 404 by UPDATE RLS.
                let row = sqlx::query(
                    "SELECT id, version, archived_at, context.my_item_access(id) AS my_access
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(row) = row else {
                    return Err(AppError::NotFound("Item not found.".to_string()));
                };

                let version: i32 = row.get("version");
                let archived_at: Option<DateTime<Utc>> = row.get("archived_at");
                let my_access: i16 = row.get("my_access");

                if my_access < 3 {
                    return Err(AppError::Forbidden(
                        "Only an owner can archive this item.".to_string(),
                    ));
                }

                // Idempotent when already archived (even if caller had an older version).
                if archived_at.is_some() {
                    return Ok(ContentItemMutationResponse {
                        id: item_id,
                        version,
                        archived_at: format_opt_ts(archived_at),
                        changed: false,
                    });
                }

                if version != expected_version {
                    return Err(AppError::Conflict(format!(
                        "Version conflict: item is at version {version}, expected {expected_version}. Reload and try again."
                    )));
                }

                let updated = sqlx::query(
                    "UPDATE context.items
                     SET archived_at = now()
                     WHERE id = $1::uuid
                       AND version = $2
                       AND archived_at IS NULL
                     RETURNING id, version, archived_at",
                )
                .bind(item_id)
                .bind(expected_version)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(updated) = updated else {
                    return Err(AppError::Conflict(
                        "Item was concurrently modified. Reload and try again.".to_string(),
                    ));
                };

                Ok(ContentItemMutationResponse {
                    id: updated.get("id"),
                    version: updated.get("version"),
                    archived_at: format_opt_ts(updated.get("archived_at")),
                    changed: true,
                })
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn post_api_content_item_restore(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ContentItemMutationRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    if req.expected_version < 1 {
        return api_error(StatusCode::BAD_REQUEST, "expected_version must be >= 1.");
    }
    let reason = match validate_mutation_reason(req.reason.as_deref(), "Restored from web console")
    {
        Ok(r) => r,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );
    let expected_version = req.expected_version;

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT (no FOR UPDATE) so PostgreSQL evaluates only SELECT RLS and
                // read-only members (`my_access = 1`) reach the explicit 403 Forbidden check
                // instead of being filtered out to 404 by UPDATE RLS.
                let row = sqlx::query(
                    "SELECT id, version, archived_at, context.my_item_access(id) AS my_access
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(row) = row else {
                    return Err(AppError::NotFound("Item not found.".to_string()));
                };

                let version: i32 = row.get("version");
                let archived_at: Option<DateTime<Utc>> = row.get("archived_at");
                let my_access: i16 = row.get("my_access");

                if my_access < 3 {
                    return Err(AppError::Forbidden(
                        "Only an owner can restore this item.".to_string(),
                    ));
                }

                // Idempotent when already active.
                if archived_at.is_none() {
                    return Ok(ContentItemMutationResponse {
                        id: item_id,
                        version,
                        archived_at: None,
                        changed: false,
                    });
                }

                if version != expected_version {
                    return Err(AppError::Conflict(format!(
                        "Version conflict: item is at version {version}, expected {expected_version}. Reload and try again."
                    )));
                }

                let updated = sqlx::query(
                    "UPDATE context.items
                     SET archived_at = NULL
                     WHERE id = $1::uuid
                       AND version = $2
                       AND archived_at IS NOT NULL
                     RETURNING id, version, archived_at",
                )
                .bind(item_id)
                .bind(expected_version)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| {
                    if let sqlx::Error::Database(ref db_err) = e
                        && db_err.code().as_deref() == Some("23505")
                    {
                        return AppError::Conflict(
                            "Cannot restore: another active item in this space already uses the same external_key."
                                .to_string(),
                        );
                    }
                    AppError::from_sqlx(e)
                })?;

                let Some(updated) = updated else {
                    return Err(AppError::Conflict(
                        "Item was concurrently modified. Reload and try again.".to_string(),
                    ));
                };

                Ok(ContentItemMutationResponse {
                    id: updated.get("id"),
                    version: updated.get("version"),
                    archived_at: format_opt_ts(updated.get("archived_at")),
                    changed: true,
                })
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn post_api_content_bulk_archive(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<ContentBulkArchiveRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let dedup_ids = match validate_bulk_archive_ids(&req.ids) {
        Ok(ids) => ids,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };
    let reason =
        match validate_mutation_reason(req.reason.as_deref(), "Bulk archived from web console") {
            Ok(r) => r,
            Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
        };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // Lock ONLY caller-owned rows in deterministic `id ASC` order (prevents deadlocks
                // and avoids leaking existence of non-visible or non-owned items).
                let owned_rows = sqlx::query(
                    "SELECT id, archived_at
                     FROM context.items
                     WHERE id = ANY($1::uuid[])
                       AND context.my_item_access(id) = 3
                     ORDER BY id ASC
                     FOR UPDATE",
                )
                .bind(&dedup_ids)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut to_archive: Vec<Uuid> = Vec::with_capacity(owned_rows.len());
                let mut already_archived_set: HashSet<Uuid> = HashSet::new();
                for row in owned_rows {
                    let id: Uuid = row.get("id");
                    let archived_at: Option<DateTime<Utc>> = row.get("archived_at");
                    if archived_at.is_some() {
                        already_archived_set.insert(id);
                    } else {
                        to_archive.push(id);
                    }
                }

                let archived_set: HashSet<Uuid> = if !to_archive.is_empty() {
                    sqlx::query_scalar::<_, Uuid>(
                        "UPDATE context.items
                         SET archived_at = now()
                         WHERE id = ANY($1::uuid[])
                           AND archived_at IS NULL
                         RETURNING id",
                    )
                    .bind(&to_archive)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .into_iter()
                    .collect()
                } else {
                    HashSet::new()
                };

                let mut archived_ids = Vec::with_capacity(archived_set.len());
                let mut already_archived_ids = Vec::with_capacity(already_archived_set.len());
                let mut skipped_ids = Vec::new();
                for id in dedup_ids {
                    if archived_set.contains(&id) {
                        archived_ids.push(id);
                    } else if already_archived_set.contains(&id) {
                        already_archived_ids.push(id);
                    } else {
                        skipped_ids.push(id);
                    }
                }

                Ok(ContentBulkArchiveResponse {
                    archived_ids,
                    already_archived_ids,
                    skipped_ids,
                })
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

// ============================================================================
// 11. POST /api/content/items/{id}/secret/reveal (audited vault read)
// ============================================================================

fn parse_secret_reveal_body(body: &Bytes) -> Result<(Option<i32>, String), String> {
    let req = if body.iter().all(u8::is_ascii_whitespace) {
        SecretRevealRequest::default()
    } else {
        serde_json::from_slice::<SecretRevealRequest>(body)
            .map_err(|e| format!("Invalid JSON request body: {e}"))?
    };
    if let Some(v) = req.version
        && v < 1
    {
        return Err("version must be >= 1.".to_string());
    }
    let reason = validate_mutation_reason(req.reason.as_deref(), "Revealed secret in web console")?;
    Ok((req.version, reason))
}

pub(crate) async fn post_api_content_item_secret_reveal(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    if !state.config.server.allow_secrets {
        return api_error_with_code(
            StatusCode::FORBIDDEN,
            "secrets_disabled",
            "Vault secret reveal is disabled on this server.",
        );
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let (requested_version, reason) = match parse_secret_reveal_body(&body) {
        Ok(parsed) => parsed,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // Q1: Check schema USAGE first (never call has_table_privilege before USAGE!).
                let has_vault_usage: bool = sqlx::query_scalar(
                    "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if !has_vault_usage {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account does not have vault access.",
                    ));
                }

                // Q2: Verify SELECT privilege on vault.secrets (and vault.secret_versions if needed).
                let priv_row = sqlx::query(
                    "SELECT
                       pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'SELECT') AS can_select_secrets,
                       pg_catalog.has_table_privilege(current_user, 'vault.secret_versions', 'SELECT') AS can_select_versions",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                let can_select_secrets: bool = priv_row.get("can_select_secrets");
                let can_select_versions: bool = priv_row.get("can_select_versions");
                if !can_select_secrets || (requested_version.is_some() && !can_select_versions) {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account lacks vault secret read privilege.",
                    ));
                }

                // Q3: Fetch current secret joined to context.items (enforces item & vault RLS).
                let current_row = sqlx::query(
                    "SELECT i.id, i.space, s.version, s.data, s.updated_by, s.updated_at
                     FROM context.items i
                     JOIN vault.secrets s ON s.item_id = i.id
                     WHERE i.id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| {
                    AppError::tool(McpErrorCode::NotFound, "Secret not found for this item.")
                })?;

                let latest_version: i32 = current_row.get("version");

                let revealed = if let Some(req_ver) = requested_version {
                    let ver_row = sqlx::query(
                        "SELECT version, space, data, changed_by, changed_at
                         FROM vault.secret_versions
                         WHERE item_id = $1::uuid AND version = $2::integer",
                    )
                    .bind(item_id)
                    .bind(req_ver)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| {
                        AppError::tool(
                            McpErrorCode::NotFound,
                            "Requested secret version not found.",
                        )
                    })?;

                    SecretRevealResponse {
                        item_id,
                        space: ver_row.get("space"),
                        version: ver_row.get("version"),
                        latest_version,
                        is_historical: true,
                        updated_by: ver_row.get("changed_by"),
                        updated_at: format_ts(ver_row.get("changed_at")),
                        data: ver_row.get("data"),
                    }
                } else {
                    SecretRevealResponse {
                        item_id,
                        space: current_row.get("space"),
                        version: latest_version,
                        latest_version,
                        is_historical: false,
                        updated_by: current_row.get("updated_by"),
                        updated_at: format_ts(current_row.get("updated_at")),
                        data: current_row.get("data"),
                    }
                };

                // Q4: Fail-closed atomic read audit inside the exact same transaction (key names ONLY!).
                let mut audit_keys: Vec<String> = revealed
                    .data
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                audit_keys.sort();

                sqlx::query(
                    "SELECT vault.log_secret_read($1::uuid, $2::int4, $3::text, $4::text[])",
                )
                .bind(revealed.item_id)
                .bind(revealed.version)
                .bind(&revealed.space)
                .bind(&audit_keys)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(revealed)
            })
        })
        .await;

    match res {
        Ok(secret_resp) => {
            let mut resp = api_json(StatusCode::OK, &secret_resp);
            resp.headers_mut()
                .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            resp
        }
        Err(err) => app_error_response(err),
    }
}

// ============================================================================
// 12. GET /api/content/items/{id}/secret/versions (metadata-only version list)
// 13. PUT /api/content/items/{id}/secret (create/update secret)
// ============================================================================

fn compute_secret_capabilities(
    allow_secrets: bool,
    can_access_vault: bool,
    can_select_secrets: bool,
    can_write_secrets: bool,
    has_secret: bool,
    my_access: i16,
    is_archived: bool,
) -> (bool, bool) {
    let can_reveal_secret = allow_secrets && can_access_vault && can_select_secrets && has_secret;
    let can_manage_secret = allow_secrets
        && can_access_vault
        && can_select_secrets
        && can_write_secrets
        && my_access >= 2
        && !is_archived;
    (can_reveal_secret, can_manage_secret)
}

fn json_contains_nul(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::String(s) => s.contains('\0'),
        serde_json::Value::Array(items) => items.iter().any(json_contains_nul),
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains('\0') || json_contains_nul(v)),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            false
        }
    }
}

fn validate_put_secret_payload(
    req: &PutSecretRequest,
) -> Result<(serde_json::Value, Option<i32>, String), String> {
    if let Some(exp) = req.expected_version
        && exp < 0
    {
        return Err("expected_version must be >= 0.".to_string());
    }
    let reason = validate_mutation_reason(req.reason.as_deref(), "Updated secret in web console")?;

    let Some(map) = req.data.as_object() else {
        return Err("`data` must be a JSON object.".to_string());
    };
    if map.is_empty() {
        return Err("`data` must contain at least one field.".to_string());
    }
    if map.len() > MAX_SECRET_KEYS {
        return Err(format!(
            "`data` cannot contain more than {MAX_SECRET_KEYS} fields."
        ));
    }

    let mut normalized = serde_json::Map::with_capacity(map.len());
    for (raw_key, val) in map {
        let key = raw_key.trim();
        if key.is_empty() {
            return Err("Secret field keys must not be empty.".to_string());
        }
        if key.chars().count() > MAX_SECRET_KEY_CHARS {
            return Err(format!(
                "Secret field key exceeds maximum length of {MAX_SECRET_KEY_CHARS} characters."
            ));
        }
        if key.chars().any(char::is_control) {
            return Err("Secret field keys must not contain control characters.".to_string());
        }
        if normalized.contains_key(key) {
            return Err("Duplicate secret field key after trimming.".to_string());
        }
        if json_contains_nul(val) {
            return Err("Secret values must not contain NUL bytes.".to_string());
        }
        normalized.insert(key.to_string(), val.clone());
    }

    let normalized_value = serde_json::Value::Object(normalized);
    let serialized_len = serde_json::to_vec(&normalized_value)
        .map_err(|_| "Secret payload could not be serialized.".to_string())?
        .len();
    if serialized_len > MAX_SECRET_DATA_BYTES {
        return Err(format!(
            "`data` exceeds maximum serialized size of {MAX_SECRET_DATA_BYTES} bytes."
        ));
    }

    Ok((normalized_value, req.expected_version, reason))
}

pub(crate) async fn get_api_content_item_secret_versions(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if !state.config.server.allow_secrets {
        return api_error_with_code(
            StatusCode::FORBIDDEN,
            "secrets_disabled",
            "Vault secrets are disabled on this server.",
        );
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };

    let tx_ctx = TxContext::read_only(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // Q1: Check schema USAGE first (never call has_table_privilege before USAGE!).
                let has_vault_usage: bool = sqlx::query_scalar(
                    "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if !has_vault_usage {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account does not have vault access.",
                    ));
                }

                // Q2: Verify SELECT privilege on vault.secret_versions and vault.secrets.
                let priv_row = sqlx::query(
                    "SELECT
                       pg_catalog.has_table_privilege(current_user, 'vault.secret_versions', 'SELECT') AS can_select_versions,
                       pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'SELECT') AS can_select_secrets",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                let can_select_versions: bool = priv_row.get("can_select_versions");
                let can_select_secrets: bool = priv_row.get("can_select_secrets");
                if !can_select_versions || !can_select_secrets {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account lacks vault secret read privilege.",
                    ));
                }

                // Q3: Verify item visibility in context.items (uniform 404 if hidden/nonexistent).
                let exists: Option<i32> =
                    sqlx::query_scalar("SELECT 1 FROM context.items WHERE id = $1::uuid")
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                if exists.is_none() {
                    return Err(AppError::tool(McpErrorCode::NotFound, "Item not found."));
                }

                // Q4: Current secret version metadata ONLY (NEVER select `data`!).
                let latest_version: Option<i32> = sqlx::query_scalar(
                    "SELECT version FROM vault.secrets WHERE item_id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                // Q5: Metadata-only version history (NEVER select `data` or `changed_fields`!).
                let rows = sqlx::query(
                    "SELECT version, changed_by, changed_at
                     FROM vault.secret_versions
                     WHERE item_id = $1::uuid
                     ORDER BY version DESC
                     LIMIT $2",
                )
                .bind(item_id)
                .bind(MAX_SECRET_VERSIONS_LIST_LIMIT)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let versions = rows
                    .into_iter()
                    .map(|r| SecretVersionSummary {
                        version: r.get("version"),
                        changed_by: r.get("changed_by"),
                        changed_at: format_ts(r.get("changed_at")),
                    })
                    .collect();

                Ok(SecretVersionsResponse {
                    item_id,
                    latest_version,
                    versions,
                })
            })
        })
        .await;

    match res {
        Ok(payload) => {
            let mut resp = api_json(StatusCode::OK, &payload);
            resp.headers_mut()
                .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            resp
        }
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn put_api_content_item_secret(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PutSecretRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    if !state.config.server.allow_secrets {
        return api_error_with_code(
            StatusCode::FORBIDDEN,
            "secrets_disabled",
            "Vault secrets are disabled on this server.",
        );
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let (secret_value, expected_version, reason) = match validate_put_secret_payload(&req) {
        Ok(validated) => validated,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(reason),
        state.pools.default_statement_timeout_ms(),
    );

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // Q1: Check schema USAGE first (never call has_table_privilege before USAGE!).
                let has_vault_usage: bool = sqlx::query_scalar(
                    "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if !has_vault_usage {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account does not have vault access.",
                    ));
                }

                // Q2: Verify SELECT + INSERT + UPDATE privileges on vault.secrets.
                let priv_row = sqlx::query(
                    "SELECT
                       pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'SELECT') AS can_select,
                       pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'INSERT') AS can_insert,
                       pg_catalog.has_table_privilege(current_user, 'vault.secrets', 'UPDATE') AS can_update",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                let can_select: bool = priv_row.get("can_select");
                let can_insert: bool = priv_row.get("can_insert");
                let can_update: bool = priv_row.get("can_update");
                if !can_select || !can_insert || !can_update {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account lacks required `vault.secrets` write privileges.",
                    ));
                }

                // Q3a: Plain SELECT first so read-only members receive 403 instead of 404 from FOR SHARE RLS.
                let item_row = sqlx::query(
                    "SELECT
                       archived_at IS NOT NULL AS is_archived,
                       context.my_item_access(id) AS my_access
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let my_access: i16 = item_row.get("my_access");
                if my_access < 2 {
                    return Err(AppError::tool(
                        McpErrorCode::WriteAccessDenied,
                        "You only have read access to this item and cannot modify its vault secret.",
                    ));
                }
                let is_archived: bool = item_row.get("is_archived");
                if is_archived {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        "Cannot modify secrets on an archived item.",
                    ));
                }

                // Q3b: Lock parent item FOR SHARE against concurrent archive or space move.
                let locked_active: Option<bool> = sqlx::query_scalar(
                    "SELECT archived_at IS NULL
                     FROM context.items
                     WHERE id = $1::uuid
                     FOR SHARE",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                match locked_active {
                    Some(true) => {}
                    Some(false) => {
                        return Err(AppError::tool(
                            McpErrorCode::ItemArchived,
                            "Cannot modify secrets on an archived item.",
                        ));
                    }
                    None => {
                        return Err(AppError::tool(
                            McpErrorCode::WriteAccessDenied,
                            "Write access to this item is no longer available.",
                        ));
                    }
                }

                // Q4: Lock existing secret row (if any) and enforce optional optimistic lock.
                let existing_version: Option<i32> = sqlx::query_scalar(
                    "SELECT version
                     FROM vault.secrets
                     WHERE item_id = $1::uuid
                     FOR UPDATE",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let current_version = existing_version.unwrap_or(0);
                if let Some(exp) = expected_version
                    && current_version != exp
                {
                    return Err(AppError::tool(
                        McpErrorCode::VersionConflict,
                        "Secret was modified concurrently; refresh and try again.",
                    ));
                }

                // Q5: Upsert vault.secrets; return metadata ONLY (NEVER return `data`!).
                let saved = if expected_version == Some(0) {
                    sqlx::query(
                        "INSERT INTO vault.secrets (item_id, data)
                         VALUES ($1::uuid, $2::jsonb)
                         RETURNING version, updated_by, updated_at",
                    )
                    .bind(item_id)
                    .bind(secret_value)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(|e| {
                        if let sqlx::Error::Database(ref db_err) = e
                            && db_err.code().as_deref() == Some("23505")
                        {
                            return AppError::tool(
                                McpErrorCode::VersionConflict,
                                "Secret was modified concurrently; refresh and try again.",
                            );
                        }
                        AppError::from_sqlx(e)
                    })?
                } else {
                    sqlx::query(
                        "INSERT INTO vault.secrets (item_id, data)
                         VALUES ($1::uuid, $2::jsonb)
                         ON CONFLICT (item_id) DO UPDATE
                           SET data = EXCLUDED.data
                         RETURNING version, updated_by, updated_at",
                    )
                    .bind(item_id)
                    .bind(secret_value)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                };

                Ok(PutSecretResponse {
                    item_id,
                    version: saved.get("version"),
                    updated_by: saved.get("updated_by"),
                    updated_at: format_ts(saved.get("updated_at")),
                })
            })
        })
        .await;

    match res {
        Ok(resp_body) => {
            let mut resp = api_json(StatusCode::OK, &resp_body);
            resp.headers_mut()
                .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
            resp
        }
        Err(err) => app_error_response(err),
    }
}

// ============================================================================
// 13. POST /api/content/items/{id}/links
// 14. DELETE /api/content/items/{id}/links
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemLinkDirection {
    Outgoing,
    Incoming,
}

fn normalize_item_link_relation(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.len() > MAX_ITEM_LINK_RELATION_CHARS {
        return Err(format!(
            "Invalid `relation`: must be 1..={MAX_ITEM_LINK_RELATION_CHARS} characters matching `^[a-z][a-z0-9_]*$` (e.g. `part_of`, `evidence_for`, `supersedes`, `related_to`)."
        ));
    }
    let mut chars = norm.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !first_ok || !rest_ok {
        return Err(
            "Invalid `relation`: must start with a lowercase letter and contain only a-z, 0-9, or `_` (e.g. `part_of`, `evidence_for`, `supersedes`, `related_to`)."
                .to_string(),
        );
    }
    Ok(norm)
}

fn validate_item_link_note(raw: Option<&str>) -> Result<String, String> {
    let Some(s) = raw else {
        return Ok(String::new());
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.chars().count() > MAX_ITEM_LINK_NOTE_CHARS {
        return Err(format!(
            "Link note exceeds maximum length of {MAX_ITEM_LINK_NOTE_CHARS} characters."
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Link note must not contain control characters.".to_string());
    }
    Ok(trimmed.to_string())
}

fn parse_item_link_direction(raw: Option<&str>) -> Result<ItemLinkDirection, String> {
    let Some(s) = raw else {
        return Ok(ItemLinkDirection::Outgoing);
    };
    match s.trim().to_ascii_lowercase().as_str() {
        "outgoing" => Ok(ItemLinkDirection::Outgoing),
        "incoming" => Ok(ItemLinkDirection::Incoming),
        _ => Err("Invalid `direction`: expected \"outgoing\" or \"incoming\".".to_string()),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ValidatedCreateItemLink {
    from_id: Uuid,
    to_id: Uuid,
    relation: String,
    note: String,
    reason: String,
}

fn validate_create_item_link(
    from_id: Uuid,
    req: &CreateItemLinkRequest,
) -> Result<ValidatedCreateItemLink, String> {
    if req.to_id == from_id {
        return Err("Cannot link a document to itself.".to_string());
    }
    let relation = normalize_item_link_relation(&req.relation)?;
    let note = validate_item_link_note(req.note.as_deref())?;
    let reason = validate_mutation_reason(req.reason.as_deref(), "Linked document in web console")?;
    Ok(ValidatedCreateItemLink {
        from_id,
        to_id: req.to_id,
        relation,
        note,
        reason,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct ValidatedDeleteItemLink {
    from_id: Uuid,
    to_id: Uuid,
    direction: ItemLinkDirection,
    relation: String,
    reason: String,
}

fn validate_delete_item_link(
    item_id: Uuid,
    req: &DeleteItemLinkRequest,
) -> Result<ValidatedDeleteItemLink, String> {
    if req.to_id == item_id {
        return Err("Cannot unlink a document from itself.".to_string());
    }
    let direction = parse_item_link_direction(req.direction.as_deref())?;
    let relation = normalize_item_link_relation(&req.relation)?;
    let reason = validate_mutation_reason(
        req.reason.as_deref(),
        "Removed document link in web console",
    )?;
    let (from_id, to_id) = match direction {
        ItemLinkDirection::Outgoing => (item_id, req.to_id),
        ItemLinkDirection::Incoming => (req.to_id, item_id),
    };
    Ok(ValidatedDeleteItemLink {
        from_id,
        to_id,
        direction,
        relation,
        reason,
    })
}

pub(crate) async fn post_api_content_item_link(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateItemLinkRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(from_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let validated = match validate_create_item_link(from_id, &req) {
        Ok(v) => v,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(validated.reason),
        state.pools.default_statement_timeout_ms(),
    );
    let from_id = validated.from_id;
    let to_id = validated.to_id;
    let relation = validated.relation;
    let note = validated.note;

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT first so read-only members receive 403 instead of 404 from FOR SHARE RLS.
                let from_row = sqlx::query(
                    "SELECT
                       archived_at IS NOT NULL AS is_archived,
                       context.my_item_access(id) AS my_access
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(from_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let my_access: i16 = from_row.get("my_access");
                if my_access < 2 {
                    return Err(AppError::tool(
                        McpErrorCode::WriteAccessDenied,
                        "You need write or owner access on this item to add links.",
                    ));
                }
                let is_archived: bool = from_row.get("is_archived");
                if is_archived {
                    return Err(AppError::tool(
                        McpErrorCode::ItemArchived,
                        "Cannot add links on an archived item.",
                    ));
                }

                // Lock source item FOR SHARE against concurrent archive or write-access revocation.
                let locked_active: Option<bool> = sqlx::query_scalar(
                    "SELECT archived_at IS NULL
                     FROM context.items
                     WHERE id = $1::uuid
                     FOR SHARE",
                )
                .bind(from_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                match locked_active {
                    Some(true) => {}
                    Some(false) => {
                        return Err(AppError::tool(
                            McpErrorCode::ItemArchived,
                            "Cannot add links on an archived item.",
                        ));
                    }
                    None => {
                        return Err(AppError::tool(
                            McpErrorCode::WriteAccessDenied,
                            "Write access to this item is no longer available.",
                        ));
                    }
                }

                // Verify target item exists and is readable (active or archived; plain SELECT so read-only targets succeed).
                let to_exists: Option<i32> = sqlx::query_scalar(
                    "SELECT 1
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(to_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if to_exists.is_none() {
                    return Err(AppError::tool(
                        McpErrorCode::NotFound,
                        "Target item not found.",
                    ));
                }

                let row = sqlx::query(
                    "INSERT INTO context.item_links (from_id, to_id, relation, note)
                     VALUES ($1::uuid, $2::uuid, $3, $4)
                     ON CONFLICT (from_id, to_id, relation) DO UPDATE
                       SET note = EXCLUDED.note
                     RETURNING from_id, to_id, relation, note, created_by, created_at",
                )
                .bind(from_id)
                .bind(to_id)
                .bind(&relation)
                .bind(&note)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(ContentItemLinkMutationResponse {
                    from_id: row.get("from_id"),
                    to_id: row.get("to_id"),
                    relation: row.get("relation"),
                    note: row.get("note"),
                    created_by: row.get("created_by"),
                    created_at: format_ts(row.get("created_at")),
                })
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

pub(crate) async fn delete_api_content_item_link(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<DeleteItemLinkRequest>, JsonRejection>,
) -> Response {
    let Some(session) = current_session(&state, &headers).await else {
        return api_error(StatusCode::UNAUTHORIZED, "Please sign in first.");
    };
    if let Err(resp) = check_api_guards(&state, &headers, &session) {
        return resp;
    }
    let Ok(item_id) = Uuid::parse_str(&raw_id) else {
        return api_error(StatusCode::BAD_REQUEST, "Invalid item ID.");
    };
    let Json(req) = match payload {
        Ok(p) => p,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON request body: {}", err.body_text()),
            );
        }
    };
    let validated = match validate_delete_item_link(item_id, &req) {
        Ok(v) => v,
        Err(msg) => return api_error(StatusCode::BAD_REQUEST, msg),
    };

    let tx_ctx = TxContext::read_write(
        session.db_role,
        AUDIT_ACTOR_UI.to_string(),
        Some(validated.reason),
        state.pools.default_statement_timeout_ms(),
    );
    let from_id = validated.from_id;
    let to_id = validated.to_id;
    let direction = validated.direction;
    let relation = validated.relation;

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                // For incoming direction, ensure the path item (`to_id`) is visible before checking `from_id`.
                if direction == ItemLinkDirection::Incoming {
                    let path_item_exists: Option<i32> = sqlx::query_scalar(
                        "SELECT 1
                         FROM context.items
                         WHERE id = $1::uuid",
                    )
                    .bind(to_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    if path_item_exists.is_none() {
                        return Err(AppError::tool(McpErrorCode::NotFound, "Item not found."));
                    }
                }

                // Plain SELECT so read-only members receive 403 instead of 404.
                let from_access: Option<i16> = sqlx::query_scalar(
                    "SELECT context.my_item_access(id)
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(from_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match from_access {
                    None => {
                        return Err(AppError::tool(McpErrorCode::NotFound, "Item not found."));
                    }
                    Some(acc) if acc < 2 => {
                        return Err(AppError::tool(
                            McpErrorCode::WriteAccessDenied,
                            "You need write or owner access on the source item to remove this link.",
                        ));
                    }
                    Some(_) => {}
                }

                let deleted: Option<Uuid> = sqlx::query_scalar(
                    "DELETE FROM context.item_links
                     WHERE from_id = $1::uuid
                       AND to_id = $2::uuid
                       AND relation = $3
                     RETURNING from_id",
                )
                .bind(from_id)
                .bind(to_id)
                .bind(&relation)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if deleted.is_none() {
                    return Err(AppError::tool(McpErrorCode::NotFound, "Link not found."));
                }

                Ok(DeleteItemLinkResponse { deleted: true })
            })
        })
        .await;

    match res {
        Ok(resp) => api_json(StatusCode::OK, &resp),
        Err(err) => app_error_response(err),
    }
}

// ============================================================================
// Unit tests
// ============================================================================

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use rstest::rstest;

    use super::*;

    fn seg(text: &str, highlight: bool) -> SnippetSegment {
        SnippetSegment {
            text: text.to_string(),
            highlight,
        }
    }

    #[rstest]
    #[case::empty("", "", vec![])]
    #[case::plain_only("Plain summary text", "Plain summary text", vec![seg("Plain summary text", false)])]
    #[case::single_match("Renew **passport** soon", "Renew passport soon", vec![seg("Renew ", false), seg("passport", true), seg(" soon", false)])]
    #[case::multiple_matches("**Alice** renewed **passport** in **2026**", "Alice renewed passport in 2026", vec![seg("Alice", true), seg(" renewed ", false), seg("passport", true), seg(" in ", false), seg("2026", true)])]
    #[case::unterminated_trailing("Truncated **passpor", "Truncated passpor", vec![seg("Truncated passpor", false)])]
    #[case::empty_markers("Before **** after", "Before  after", vec![seg("Before  after", false)])]
    #[case::bilingual_ru("Нужно продлить **паспорт** до **весны**", "Нужно продлить паспорт до весны", vec![seg("Нужно продлить ", false), seg("паспорт", true), seg(" до ", false), seg("весны", true)])]
    #[case::literal_html_untouched("Check <b>tag</b> and **match**", "Check <b>tag</b> and match", vec![seg("Check <b>tag</b> and ", false), seg("match", true)])]
    fn parse_search_snippet_cases(
        #[case] raw: &str,
        #[case] expected_plain: &str,
        #[case] expected_segments: Vec<SnippetSegment>,
    ) {
        let (plain, segments) = parse_search_snippet(raw);
        assert_eq!(plain, expected_plain);
        assert_eq!(segments, expected_segments);
    }

    #[rstest]
    #[case::plain("Hello world 2026.", "Hello world 2026.")]
    #[case::markdown_table(
        "## Italy 2026 | City | Dates | |---|---| | Rome | Jun 1 |",
        "Italy 2026 City Dates Rome Jun 1"
    )]
    #[case::only_dividers("| --- | :---: | --- |", "")]
    fn clean_browse_snippet_cases(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(clean_browse_snippet(raw), expected);
    }

    #[test]
    fn items_query_clamping_and_defaults() -> anyhow::Result<()> {
        let defaults =
            parse_items_params(&ItemsQuery::default()).map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(defaults.query, None);
        assert_eq!(defaults.space, None);
        assert!(defaults.tags.is_empty());
        assert_eq!(defaults.origin, None);
        assert_eq!(defaults.source_prefix, None);
        assert_eq!(defaults.expiring_days, None);
        assert!(!defaults.include_archived);
        assert_eq!(defaults.sort, None);
        assert_eq!(defaults.limit, 30);
        assert_eq!(defaults.offset, 0);

        // Empty strings treated cleanly as omitted
        let empties = parse_items_params(&ItemsQuery {
            q: Some("   ".into()),
            space: Some("".into()),
            tag: Some("  ".into()),
            tags: Some(" , , ".into()),
            origin: Some("  ".into()),
            source_prefix: Some(" ".into()),
            expiring_days: Some("".into()),
            include_archived: Some("".into()),
            sort: Some("  ".into()),
            limit: Some("".into()),
            offset: Some("".into()),
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(empties, defaults);

        // Out-of-range values clamp cleanly; multi-tag merges legacy `tag` + `tags` with Unicode folding & dedup
        let clamped_hi = parse_items_params(&ItemsQuery {
            q: Some("  Passport  ".into()),
            space: Some(" Family ".into()),
            tag: Some(" Travel ".into()),
            tags: Some("Школа, travel , Kid1 ".into()),
            origin: Some("EMAIL".into()),
            source_prefix: Some("019A2B3C4D5E".into()),
            expiring_days: Some("99999".into()),
            include_archived: Some("true".into()),
            sort: Some(" TITLE ".into()),
            limit: Some("999".into()),
            offset: Some("99999".into()),
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(clamped_hi.query.as_deref(), Some("Passport"));
        assert_eq!(clamped_hi.space.as_deref(), Some("family"));
        assert_eq!(clamped_hi.tags, vec!["школа", "travel", "kid1"]);
        assert_eq!(clamped_hi.origin, Some(OriginFilter::Email));
        assert_eq!(
            clamped_hi.source_prefix.as_deref(),
            Some("email:019a2b3c4d5e:")
        );
        assert_eq!(clamped_hi.expiring_days, Some(3650));
        assert!(clamped_hi.include_archived);
        assert_eq!(clamped_hi.sort, Some(SortOrder::Title));
        assert_eq!(clamped_hi.limit, 50);
        assert_eq!(clamped_hi.offset, 5000);

        let clamped_lo = parse_items_params(&ItemsQuery {
            origin: Some("note".into()),
            expiring_days: Some("-10".into()),
            limit: Some("0".into()),
            offset: Some("-5".into()),
            ..Default::default()
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(clamped_lo.origin, Some(OriginFilter::Note));
        assert_eq!(clamped_lo.expiring_days, Some(1));
        assert_eq!(clamped_lo.limit, 1);
        assert_eq!(clamped_lo.offset, 0);
        Ok(())
    }

    #[test]
    fn items_query_rejects_invalid_tags_origin_and_source_prefix() -> anyhow::Result<()> {
        // >10 distinct tags rejected
        let eleven_tags = (0..=MAX_FILTER_TAGS_COUNT)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            parse_items_params(&ItemsQuery {
                tags: Some(eleven_tags),
                ..Default::default()
            })
            .is_err()
        );
        // Exactly 10 tags accepted
        let ten_tags = (0..MAX_FILTER_TAGS_COUNT)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse_items_params(&ItemsQuery {
                tags: Some(ten_tags),
                ..Default::default()
            })
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .tags
            .len(),
            MAX_FILTER_TAGS_COUNT
        );

        // Invalid origin allowlist
        assert!(
            parse_items_params(&ItemsQuery {
                origin: Some("sms".into()),
                ..Default::default()
            })
            .is_err()
        );

        // Invalid source_prefix: too short, too long, non-hex
        for bad in ["1234567", &"a".repeat(33), "zzzzzzzz", "1234-5678"] {
            assert!(
                parse_items_params(&ItemsQuery {
                    source_prefix: Some(bad.into()),
                    ..Default::default()
                })
                .is_err(),
                "expected source_prefix `{bad}` to be rejected"
            );
        }
        // Valid 8-char and 32-char hex prefixes accepted
        assert_eq!(
            parse_source_prefix(Some("deadbeef"))
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .as_deref(),
            Some("email:deadbeef:")
        );
        let hex32 = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_source_prefix(Some(hex32))
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .as_deref(),
            Some(format!("email:{hex32}:").as_str())
        );
        Ok(())
    }

    #[test]
    fn items_query_rejects_oversized_q_and_malformed_numbers() -> anyhow::Result<()> {
        let too_long = "a".repeat(MAX_QUERY_CHARS + 1);
        let Err(err) = parse_items_params(&ItemsQuery {
            q: Some(too_long),
            ..Default::default()
        }) else {
            anyhow::bail!("expected error for oversized query");
        };
        assert!(err.contains("maximum length"));

        let at_limit = "a".repeat(MAX_QUERY_CHARS);
        assert!(
            parse_items_params(&ItemsQuery {
                q: Some(at_limit),
                ..Default::default()
            })
            .is_ok()
        );

        assert!(
            parse_items_params(&ItemsQuery {
                limit: Some("abc".into()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            parse_items_params(&ItemsQuery {
                include_archived: Some("maybe".into()),
                ..Default::default()
            })
            .is_err()
        );
        Ok(())
    }

    #[rstest]
    #[case::omitted(None, Ok(None))]
    #[case::empty(Some(""), Ok(None))]
    #[case::whitespace(Some("   "), Ok(None))]
    #[case::updated(Some("updated"), Ok(Some(SortOrder::Updated)))]
    #[case::created(Some("  CREATED "), Ok(Some(SortOrder::Created)))]
    #[case::title(Some("Title"), Ok(Some(SortOrder::Title)))]
    #[case::expiring(Some("expiring"), Ok(Some(SortOrder::Expiring)))]
    #[case::version(Some("VERSION"), Ok(Some(SortOrder::Version)))]
    #[case::relevance(Some("relevance"), Ok(Some(SortOrder::Relevance)))]
    #[case::rejects_unknown(Some("drop_table"), Err("Invalid sort parameter."))]
    #[case::rejects_sql_injection(
        Some("updated; DROP TABLE context.items"),
        Err("Invalid sort parameter.")
    )]
    #[case::rejects_desc_suffix(Some("updated_desc"), Err("Invalid sort parameter."))]
    fn parse_sort_param_cases(
        #[case] raw: Option<&str>,
        #[case] expected: Result<Option<SortOrder>, &str>,
    ) {
        assert_eq!(parse_sort_param(raw), expected.map_err(str::to_string));
    }

    #[test]
    fn detail_query_clamping_and_pagination() -> anyhow::Result<()> {
        let defaults =
            parse_detail_params(&ItemDetailQuery::default()).map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(defaults.body_offset, 0);
        assert_eq!(defaults.max_body_chars, 50_000);
        assert!(!defaults.include_archived);

        let clamped = parse_detail_params(&ItemDetailQuery {
            body_offset: Some("-50".into()),
            max_body_chars: Some("500".into()),
            include_archived: Some("1".into()),
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(clamped.body_offset, 0);
        assert_eq!(clamped.max_body_chars, 1_000);
        assert!(clamped.include_archived);

        let clamped_hi = parse_detail_params(&ItemDetailQuery {
            body_offset: Some("1000".into()),
            max_body_chars: Some("999999".into()),
            include_archived: None,
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(clamped_hi.body_offset, 1000);

        let max_offset = parse_detail_params(&ItemDetailQuery {
            body_offset: Some(i32::MAX.to_string()),
            max_body_chars: None,
            include_archived: None,
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(max_offset.body_offset, i32::MAX - 1);
        assert_eq!(
            normalize_opt_filter(Some("  Школа ")).as_deref(),
            Some("школа")
        );
        assert_eq!(clamped_hi.max_body_chars, 100_000);

        // Body pagination math
        assert_eq!(
            compute_body_pagination(0, 120_000, 50_000),
            (120_000, 0, true, Some(50_000))
        );
        assert_eq!(
            compute_body_pagination(100_000, 120_000, 20_000),
            (120_000, 100_000, false, None)
        );
        assert_eq!(
            compute_body_pagination(200_000, 120_000, 0),
            (120_000, 200_000, false, None)
        );
        Ok(())
    }

    #[test]
    fn classify_file_for_ui_hides_blob_uri_and_keeps_external_refs() {
        let hex = "a".repeat(64);
        let blob_uri = format!("blob:sha256/{hex}");
        let (dl, sha, pub_uri) = classify_file_for_ui(false, Some(&blob_uri));
        assert!(dl);
        assert_eq!(sha, Some(hex.as_str()));
        assert_eq!(pub_uri, None);

        let (dl, sha, pub_uri) = classify_file_for_ui(true, None);
        assert!(dl);
        assert_eq!(sha, None);
        assert_eq!(pub_uri, None);

        let (dl, sha, pub_uri) = classify_file_for_ui(false, Some("paperless:doc/142"));
        assert!(!dl);
        assert_eq!(sha, None);
        assert_eq!(pub_uri.as_deref(), Some("paperless:doc/142"));

        let (dl, sha, pub_uri) = classify_file_for_ui(false, Some("immich:asset/1234"));
        assert!(!dl);
        assert_eq!(sha, None);
        assert_eq!(pub_uri.as_deref(), Some("immich:asset/1234"));
    }

    #[rstest]
    #[case::pdf(true, "application/pdf", Some("pdf"))]
    #[case::png(true, "image/png", Some("image"))]
    #[case::jpeg_upper(true, "IMAGE/JPEG", Some("image"))]
    #[case::heic(true, "image/heic", Some("image"))]
    #[case::text_plain(true, "text/plain; charset=utf-8", Some("text"))]
    #[case::markdown(true, "text/markdown", Some("text"))]
    #[case::json(true, "application/json", Some("text"))]
    #[case::yaml(true, "application/x-yaml", Some("text"))]
    #[case::rejects_svg(true, "image/svg+xml", None)]
    #[case::rejects_html(true, "text/html", None)]
    #[case::rejects_octet(true, "application/octet-stream", None)]
    #[case::not_downloadable(false, "application/pdf", None)]
    fn classify_preview_kind_cases(
        #[case] downloadable: bool,
        #[case] mime: &str,
        #[case] expected: Option<&'static str>,
    ) {
        assert_eq!(classify_preview_kind(downloadable, mime), expected);
    }

    #[test]
    fn content_download_headers_force_attachment_and_sandbox() -> anyhow::Result<()> {
        let mut headers = HeaderMap::new();
        apply_content_file_headers(
            &mut headers,
            "паспорт scan.pdf",
            "application/pdf",
            ContentFileDisposition::Attachment,
            1234,
            true,
        );
        let cd = headers
            .get(header::CONTENT_DISPOSITION)
            .context("missing content-disposition")?
            .to_str()?;
        assert!(cd.starts_with("attachment; "));
        assert!(cd.contains("filename*=UTF-8''"));
        assert_eq!(
            headers
                .get(header::CONTENT_TYPE)
                .context("missing content-type")?,
            "application/pdf"
        );
        assert_eq!(
            headers
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .context("missing x-content-type-options")?,
            "nosniff"
        );
        assert_eq!(
            headers
                .get(header::CONTENT_SECURITY_POLICY)
                .context("missing content-security-policy")?,
            CSP_ATTACHMENT_SANDBOX
        );
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .context("missing cache-control")?,
            "private, no-store"
        );
        assert_eq!(
            headers.get(header::PRAGMA).context("missing pragma")?,
            "no-cache"
        );
        assert_eq!(
            headers
                .get(header::REFERRER_POLICY)
                .context("missing referrer-policy")?,
            "no-referrer"
        );
        assert_eq!(
            headers.get(HEADER_CORP).context("missing corp header")?,
            "same-origin"
        );
        assert_eq!(
            headers
                .get(header::X_FRAME_OPTIONS)
                .context("missing x-frame-options")?,
            "DENY"
        );
        assert_eq!(
            headers
                .get(header::ACCEPT_RANGES)
                .context("missing accept-ranges")?,
            "bytes"
        );
        Ok(())
    }

    #[test]
    fn content_inline_headers_and_magic_byte_fail_closed() -> anyhow::Result<()> {
        // 1. HTML disguised as application/pdf -> fails closed to attachment + octet-stream + sandbox + DENY
        let (disp, mime) = resolve_content_file_mode(
            true,
            "application/pdf",
            Some(b"<!DOCTYPE html><script>alert(1)</script>"),
        );
        assert_eq!(disp, ContentFileDisposition::Attachment);
        assert_eq!(mime, "application/octet-stream");
        let mut h_spoof = HeaderMap::new();
        apply_content_file_headers(&mut h_spoof, "fake.pdf", &mime, disp, 40, false);
        assert!(
            h_spoof
                .get(header::CONTENT_DISPOSITION)
                .context("missing content-disposition")?
                .to_str()?
                .starts_with("attachment; ")
        );
        assert_eq!(
            h_spoof
                .get(header::CONTENT_TYPE)
                .context("missing content-type")?,
            "application/octet-stream"
        );
        assert_eq!(
            h_spoof
                .get(header::CONTENT_SECURITY_POLICY)
                .context("missing content-security-policy")?,
            CSP_ATTACHMENT_SANDBOX
        );
        assert_eq!(
            h_spoof
                .get(header::X_FRAME_OPTIONS)
                .context("missing x-frame-options")?,
            "DENY"
        );
        assert_eq!(
            h_spoof.get(HEADER_CORP).context("missing corp header")?,
            "same-origin"
        );

        // 2. Valid PNG disguised as application/pdf -> fails closed
        let png_head = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let (disp_mismatch, mime_mismatch) =
            resolve_content_file_mode(true, "application/pdf", Some(png_head));
        assert_eq!(disp_mismatch, ContentFileDisposition::Attachment);
        assert_eq!(mime_mismatch, "application/octet-stream");

        // 3. Disallowed SVG / text/html -> fails closed
        let (disp_svg, mime_svg) =
            resolve_content_file_mode(true, "image/svg+xml", Some(b"<svg></svg>"));
        assert_eq!(disp_svg, ContentFileDisposition::Attachment);
        assert_eq!(mime_svg, "application/octet-stream");

        // 4. Verified PDF -> inline + application/pdf + object-src 'self' + frame-ancestors 'self' + SAMEORIGIN
        let (disp_pdf, mime_pdf) =
            resolve_content_file_mode(true, "application/pdf", Some(b"%PDF-1.7\n..."));
        assert_eq!(disp_pdf, ContentFileDisposition::InlinePdf);
        assert_eq!(mime_pdf, "application/pdf");
        let mut h_pdf = HeaderMap::new();
        apply_content_file_headers(&mut h_pdf, "scan.pdf", &mime_pdf, disp_pdf, 100, true);
        assert!(
            h_pdf
                .get(header::CONTENT_DISPOSITION)
                .context("missing content-disposition")?
                .to_str()?
                .starts_with("inline; ")
        );
        assert_eq!(
            h_pdf
                .get(header::CONTENT_TYPE)
                .context("missing content-type")?,
            "application/pdf"
        );
        assert_eq!(
            h_pdf
                .get(header::CONTENT_SECURITY_POLICY)
                .context("missing content-security-policy")?,
            CSP_INLINE_PDF
        );
        assert_eq!(
            h_pdf
                .get(header::X_FRAME_OPTIONS)
                .context("missing x-frame-options")?,
            "SAMEORIGIN"
        );
        assert_eq!(
            h_pdf.get(HEADER_CORP).context("missing corp header")?,
            "same-origin"
        );

        // 5. Verified PNG -> inline + image/png + sandbox CSP + DENY
        let (disp_png, mime_png) = resolve_content_file_mode(true, "IMAGE/PNG", Some(png_head));
        assert_eq!(disp_png, ContentFileDisposition::InlineImage("image/png"));
        assert_eq!(mime_png, "image/png");
        let mut h_png = HeaderMap::new();
        apply_content_file_headers(&mut h_png, "photo.png", &mime_png, disp_png, 100, true);
        assert!(
            h_png
                .get(header::CONTENT_DISPOSITION)
                .context("missing content-disposition")?
                .to_str()?
                .starts_with("inline; ")
        );
        assert_eq!(
            h_png
                .get(header::CONTENT_TYPE)
                .context("missing content-type")?,
            "image/png"
        );
        assert_eq!(
            h_png
                .get(header::CONTENT_SECURITY_POLICY)
                .context("missing content-security-policy")?,
            CSP_ATTACHMENT_SANDBOX
        );
        assert_eq!(
            h_png
                .get(header::X_FRAME_OPTIONS)
                .context("missing x-frame-options")?,
            "DENY"
        );
        assert_eq!(
            h_png.get(HEADER_CORP).context("missing corp header")?,
            "same-origin"
        );
        Ok(())
    }

    #[test]
    fn extract_body_uuids_handles_dedup_self_exclusion_and_boundaries() -> anyhow::Result<()> {
        let self_id = Uuid::parse_str("019450a1-0000-7000-8000-000000000001")?;
        let ref_a = Uuid::parse_str("019450a1-0000-7000-8000-000000000002")?;
        let ref_b = Uuid::parse_str("019450a1-0000-7000-8000-000000000003")?;
        let ref_c = Uuid::parse_str("019450a1-0000-7000-8000-000000000004")?;

        let body = format!(
            "Self: {self_id}\nSee also [{ref_a}](items/{ref_a}) and ({ref_b}).\n\
             Invalid hex boundary: f{ref_c} or {ref_c}a.\n\
             Valid third: {ref_c}"
        );
        assert_eq!(
            extract_body_uuids(&body, self_id, 5),
            vec![ref_a, ref_b, ref_c]
        );
        assert_eq!(extract_body_uuids(&body, self_id, 2), vec![ref_a, ref_b]);
        assert!(extract_body_uuids("no uuids here", self_id, 5).is_empty());
        Ok(())
    }

    #[test]
    fn version_detail_query_clamping() -> anyhow::Result<()> {
        let defaults = parse_version_detail_params(&VersionDetailQuery::default())
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(defaults.body_offset, 0);
        assert_eq!(defaults.max_body_chars, 50_000);

        let clamped = parse_version_detail_params(&VersionDetailQuery {
            body_offset: Some(i32::MAX.to_string()),
            max_body_chars: Some("500".into()),
        })
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(clamped.body_offset, i32::MAX - 1);
        assert_eq!(clamped.max_body_chars, 1_000);
        Ok(())
    }

    #[test]
    fn content_mutation_validation_and_access_level_mapping() -> anyhow::Result<()> {
        assert_eq!(access_level_str(3), "owner");
        assert_eq!(access_level_str(2), "write");
        assert_eq!(access_level_str(1), "read");
        assert_eq!(access_level_str(0), "read");

        // Reason defaults, trims, enforces 500-char limit and blocks control chars
        assert_eq!(
            validate_mutation_reason(None, "Archived from web console")
                .map_err(|e| anyhow::anyhow!("{e}"))?,
            "Archived from web console"
        );
        assert_eq!(
            validate_mutation_reason(Some("   "), "Restored from web console")
                .map_err(|e| anyhow::anyhow!("{e}"))?,
            "Restored from web console"
        );
        assert_eq!(
            validate_mutation_reason(Some("  Superseded by 2026 scan  "), "default")
                .map_err(|e| anyhow::anyhow!("{e}"))?,
            "Superseded by 2026 scan"
        );
        assert!(validate_mutation_reason(Some(&"a".repeat(500)), "d").is_ok());
        assert!(validate_mutation_reason(Some(&"a".repeat(501)), "d").is_err());
        assert!(validate_mutation_reason(Some("bad\nnewline"), "d").is_err());
        assert!(validate_mutation_reason(Some("bad\0nul"), "d").is_err());

        // Bulk archive IDs validation: 1..=100, deduplicates preserving order
        assert!(validate_bulk_archive_ids(&[]).is_err());
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        let c = Uuid::now_v7();
        assert_eq!(
            validate_bulk_archive_ids(&[a, b, a, c, b]).map_err(|e| anyhow::anyhow!("{e}"))?,
            vec![a, b, c]
        );
        let over_limit: Vec<Uuid> = (0..101).map(|_| Uuid::now_v7()).collect();
        assert!(validate_bulk_archive_ids(&over_limit).is_err());
        let at_limit: Vec<Uuid> = (0..100).map(|_| Uuid::now_v7()).collect();
        assert_eq!(
            validate_bulk_archive_ids(&at_limit)
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .len(),
            100
        );

        // Request payloads reject unknown fields
        let ok_mut: ContentItemMutationRequest =
            serde_json::from_str(r#"{"expected_version": 3}"#)?;
        assert_eq!(ok_mut.expected_version, 3);
        assert!(ok_mut.reason.is_none());
        assert!(
            serde_json::from_str::<ContentItemMutationRequest>(
                r#"{"expected_version": 3, "extra": true}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ContentBulkArchiveRequest>(r#"{"ids": [], "unknown": 1}"#)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn secret_reveal_validation_and_debug_redaction() -> Result<(), Box<dyn std::error::Error>> {
        let (ver, reason) = parse_secret_reveal_body(&Bytes::new())?;
        assert_eq!(ver, None);
        assert_eq!(reason, "Revealed secret in web console");

        let (ver2, reason2) = parse_secret_reveal_body(&Bytes::from_static(b"{}"))?;
        assert_eq!(ver2, None);
        assert_eq!(reason2, "Revealed secret in web console");

        let (ver3, reason3) = parse_secret_reveal_body(&Bytes::from_static(
            br#"{"version": 2, "reason": "Check passport number"}"#,
        ))?;
        assert_eq!(ver3, Some(2));
        assert_eq!(reason3, "Check passport number");

        assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"version": 0}"#)).is_err());
        assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"version": -1}"#)).is_err());
        assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"extra": true}"#)).is_err());
        assert!(
            parse_secret_reveal_body(&Bytes::from_static(br#"{"reason": "bad\nline"}"#)).is_err()
        );

        let sample = SecretRevealResponse {
            item_id: Uuid::now_v7(),
            space: "alice".to_string(),
            version: 1,
            latest_version: 1,
            is_historical: false,
            updated_by: "alice".to_string(),
            updated_at: "2026-12-14T00:00:00Z".to_string(),
            data: serde_json::json!({"ssn": "123-45-6789"}),
        };
        let dbg = format!("{sample:?}");
        assert!(!dbg.contains("123-45-6789"));
        assert!(!dbg.contains("ssn"));
        assert!(dbg.contains("[REDACTED]"));
        Ok(())
    }

    #[rstest]
    #[case::disabled_server((false, true, true, true), true, 3, false, (false, false))]
    #[case::no_vault_usage((true, false, true, true), true, 3, false, (false, false))]
    #[case::no_select_priv((true, true, false, true), true, 3, false, (false, false))]
    #[case::no_write_priv((true, true, true, false), true, 3, false, (true, false))]
    #[case::no_secret_writable((true, true, true, true), false, 2, false, (false, true))]
    #[case::read_only_member((true, true, true, true), true, 1, false, (true, false))]
    #[case::archived_owner((true, true, true, true), true, 3, true, (true, false))]
    #[case::active_owner_with_secret((true, true, true, true), true, 3, false, (true, true))]
    fn compute_secret_capabilities_cases(
        #[case] flags: (bool, bool, bool, bool),
        #[case] has_secret: bool,
        #[case] my_access: i16,
        #[case] is_archived: bool,
        #[case] expected: (bool, bool),
    ) {
        let (allow_secrets, can_access_vault, can_select_secrets, can_write_secrets) = flags;
        assert_eq!(
            compute_secret_capabilities(
                allow_secrets,
                can_access_vault,
                can_select_secrets,
                can_write_secrets,
                has_secret,
                my_access,
                is_archived,
            ),
            expected
        );
    }

    #[test]
    fn put_secret_request_validation_and_debug_redaction() -> anyhow::Result<()> {
        let req = PutSecretRequest {
            data: serde_json::json!({
                "  passport_number  ": "AB1234567",
                "pin": 9876,
                "active": true,
                "note": null,
            }),
            expected_version: Some(0),
            reason: None,
        };

        // Custom Debug must NEVER leak secret keys or values.
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("AB1234567"));
        assert!(!dbg.contains("passport_number"));
        assert!(!dbg.contains("9876"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("expected_version: Some(0)"));

        // Valid normalization & default reason.
        let (normalized, exp_ver, reason) =
            validate_put_secret_payload(&req).map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(exp_ver, Some(0));
        assert_eq!(reason, "Updated secret in web console");
        assert_eq!(normalized["passport_number"], "AB1234567");
        assert_eq!(normalized["pin"], 9876);
        assert_eq!(normalized["active"], true);
        assert!(normalized["note"].is_null());

        // Reject unknown fields via deny_unknown_fields.
        assert!(
            serde_json::from_str::<PutSecretRequest>(
                r#"{"data":{"a":"b"},"expected_version":1,"extra":true}"#
            )
            .is_err()
        );

        // Reject non-object data and empty object.
        for bad_data in [
            serde_json::json!([]),
            serde_json::json!("secret"),
            serde_json::json!(123),
            serde_json::json!(null),
            serde_json::json!({}),
        ] {
            let bad = PutSecretRequest {
                data: bad_data,
                expected_version: None,
                reason: None,
            };
            assert!(validate_put_secret_payload(&bad).is_err());
        }

        // Key count boundary: 64 accepted, 65 rejected.
        let mut map_64 = serde_json::Map::new();
        for i in 0..MAX_SECRET_KEYS {
            map_64.insert(format!("k{i}"), serde_json::json!("v"));
        }
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::Value::Object(map_64.clone()),
                expected_version: None,
                reason: None,
            })
            .is_ok()
        );
        map_64.insert("k_extra".to_string(), serde_json::json!("v"));
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::Value::Object(map_64),
                expected_version: None,
                reason: None,
            })
            .is_err()
        );

        // Key length & char checks: 128 accepted, 129 rejected, blank/control/duplicate rejected.
        let ok_key = "a".repeat(MAX_SECRET_KEY_CHARS);
        let mut m_ok = serde_json::Map::new();
        m_ok.insert(ok_key, serde_json::json!("ok"));
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::Value::Object(m_ok),
                expected_version: None,
                reason: None,
            })
            .is_ok()
        );

        for bad_key in [
            "   ".to_string(),
            "a".repeat(MAX_SECRET_KEY_CHARS + 1),
            "bad\nkey".to_string(),
            "bad\0key".to_string(),
            "bad\tkey".to_string(),
        ] {
            let mut m = serde_json::Map::new();
            m.insert(bad_key, serde_json::json!("val"));
            assert!(
                validate_put_secret_payload(&PutSecretRequest {
                    data: serde_json::Value::Object(m),
                    expected_version: None,
                    reason: None,
                })
                .is_err()
            );
        }

        // Duplicate key after trimming rejected.
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::json!({"ssn": "1", " ssn ": "2"}),
                expected_version: None,
                reason: None,
            })
            .is_err()
        );

        // NUL byte inside value rejected.
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::json!({"ssn": "123\x00456"}),
                expected_version: None,
                reason: None,
            })
            .is_err()
        );

        // Serialized payload size boundary: <= 65_536 bytes ok, > 65_536 rejected.
        let overhead = r#"{"k":""}"#.len();
        let at_limit = "x".repeat(MAX_SECRET_DATA_BYTES - overhead);
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::json!({"k": at_limit}),
                expected_version: None,
                reason: None,
            })
            .is_ok()
        );
        let over_limit = "x".repeat(MAX_SECRET_DATA_BYTES - overhead + 1);
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::json!({"k": over_limit}),
                expected_version: None,
                reason: None,
            })
            .is_err()
        );

        // Negative expected_version and control-char reason rejected.
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::json!({"k": "v"}),
                expected_version: Some(-1),
                reason: None,
            })
            .is_err()
        );
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::json!({"k": "v"}),
                expected_version: Some(1),
                reason: Some("bad\nreason".to_string()),
            })
            .is_err()
        );

        Ok(())
    }

    #[rstest]
    #[case::part_of("part_of", Some("part_of"))]
    #[case::evidence_for("  Evidence_For  ", Some("evidence_for"))]
    #[case::supersedes("supersedes", Some("supersedes"))]
    #[case::related_to("related_to", Some("related_to"))]
    #[case::custom_slug("exhibit_2a", Some("exhibit_2a"))]
    #[case::empty("", None)]
    #[case::whitespace("   ", None)]
    #[case::leading_digit("1part_of", None)]
    #[case::leading_underscore("_part_of", None)]
    #[case::dash("part-of", None)]
    #[case::space_inside("part of", None)]
    #[case::non_ascii("связь", None)]
    fn item_link_relation_validation_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
        assert_eq!(normalize_item_link_relation(raw).ok().as_deref(), expected);
    }

    #[test]
    fn item_link_create_and_delete_validation() -> anyhow::Result<()> {
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();

        // Relation max length boundary: 32 accepted, 33 rejected.
        assert!(normalize_item_link_relation(&"a".repeat(MAX_ITEM_LINK_RELATION_CHARS)).is_ok());
        assert!(
            normalize_item_link_relation(&"a".repeat(MAX_ITEM_LINK_RELATION_CHARS + 1)).is_err()
        );

        // Note validation: omitted/blank -> "", trims, enforces 500-char limit and rejects control chars.
        assert_eq!(
            validate_item_link_note(None).map_err(|e| anyhow::anyhow!("{e}"))?,
            ""
        );
        assert_eq!(
            validate_item_link_note(Some("   ")).map_err(|e| anyhow::anyhow!("{e}"))?,
            ""
        );
        assert_eq!(
            validate_item_link_note(Some("  Joint lease exhibit A  "))
                .map_err(|e| anyhow::anyhow!("{e}"))?,
            "Joint lease exhibit A"
        );
        assert!(validate_item_link_note(Some(&"n".repeat(MAX_ITEM_LINK_NOTE_CHARS))).is_ok());
        assert!(validate_item_link_note(Some(&"n".repeat(MAX_ITEM_LINK_NOTE_CHARS + 1))).is_err());
        assert!(validate_item_link_note(Some("bad\nnewline")).is_err());
        assert!(validate_item_link_note(Some("bad\0nul")).is_err());
        assert!(validate_item_link_note(Some("bad\ttab")).is_err());

        // Direction parsing: None defaults to Outgoing, case-insensitive, rejects unknown values.
        assert_eq!(
            parse_item_link_direction(None).map_err(|e| anyhow::anyhow!("{e}"))?,
            ItemLinkDirection::Outgoing
        );
        assert_eq!(
            parse_item_link_direction(Some(" outgoing ")).map_err(|e| anyhow::anyhow!("{e}"))?,
            ItemLinkDirection::Outgoing
        );
        assert_eq!(
            parse_item_link_direction(Some("INCOMING")).map_err(|e| anyhow::anyhow!("{e}"))?,
            ItemLinkDirection::Incoming
        );
        assert!(parse_item_link_direction(Some("")).is_err());
        assert!(parse_item_link_direction(Some("both")).is_err());

        // Create validation: valid + self-link rejection + unknown fields rejection.
        let created = validate_create_item_link(
            a,
            &CreateItemLinkRequest {
                to_id: b,
                relation: " Evidence_For ".to_string(),
                note: Some("  Exhibit A ".to_string()),
                reason: None,
            },
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(created.from_id, a);
        assert_eq!(created.to_id, b);
        assert_eq!(created.relation, "evidence_for");
        assert_eq!(created.note, "Exhibit A");
        assert_eq!(created.reason, "Linked document in web console");

        assert!(
            validate_create_item_link(
                a,
                &CreateItemLinkRequest {
                    to_id: a,
                    relation: "related_to".to_string(),
                    note: None,
                    reason: None,
                },
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<CreateItemLinkRequest>(&format!(
                r#"{{"to_id":"{b}","relation":"part_of","extra":1}}"#
            ))
            .is_err()
        );

        // Delete validation: outgoing vs incoming endpoint mapping, self-link & unknown field rejection.
        let del_out = validate_delete_item_link(
            a,
            &DeleteItemLinkRequest {
                to_id: b,
                relation: "Part_Of".to_string(),
                direction: None,
                reason: None,
            },
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(del_out.from_id, a);
        assert_eq!(del_out.to_id, b);
        assert_eq!(del_out.direction, ItemLinkDirection::Outgoing);
        assert_eq!(del_out.relation, "part_of");
        assert_eq!(del_out.reason, "Removed document link in web console");

        let del_in = validate_delete_item_link(
            a,
            &DeleteItemLinkRequest {
                to_id: b,
                relation: "evidence_for".to_string(),
                direction: Some("incoming".to_string()),
                reason: Some("  Cleanup duplicate link ".to_string()),
            },
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        assert_eq!(del_in.from_id, b);
        assert_eq!(del_in.to_id, a);
        assert_eq!(del_in.direction, ItemLinkDirection::Incoming);
        assert_eq!(del_in.relation, "evidence_for");
        assert_eq!(del_in.reason, "Cleanup duplicate link");

        assert!(
            validate_delete_item_link(
                a,
                &DeleteItemLinkRequest {
                    to_id: a,
                    relation: "part_of".to_string(),
                    direction: None,
                    reason: None,
                },
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<DeleteItemLinkRequest>(&format!(
                r#"{{"to_id":"{b}","relation":"part_of","extra":true}}"#
            ))
            .is_err()
        );

        Ok(())
    }
}
