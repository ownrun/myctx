use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::multipart::MultipartRejection;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::AppError;
use lifecontext_core::types::{BlobRef, MAX_QUERY_CHARS, is_valid_sha256_hex};
use lifecontext_core::validated::{AuditReason, EffectiveScopes, LinkRelation, ShortDescription};
use lifecontext_files::BlobStore;
use lifecontext_files::multipart::{MultipartCaller, MultipartInitInput, multipart_error_response};
use lifecontext_files::registry::StoreRegistry;
use lifecontext_files::routes::{DOWNLOAD_CHUNK_BYTES, PermitStream};
use lifecontext_files::safe_fs::StoreLockGuard;
use lifecontext_files::security::{
    ParsedRange, build_content_disposition, extract_and_validate_filename,
    is_inline_preview_allowed, parse_byte_range, resolve_and_enforce_upload_policy, sniff_mime,
};
use lifecontext_files::upload::{
    CommitUploadParams, MAX_DESCRIPTION_BYTES, MAX_DESCRIPTION_CHARS, ReplaceMissingBehavior,
    StagedUpload, UploadedFileResult, commit_staged_upload, map_multipart_error,
    map_multipart_rejection, read_bounded_multipart_text_field, read_multipart_file_prefix,
    resolve_file_size, stage_multipart_file_field, verify_upload_preflight,
};
use lifecontext_oauth::WebSessionUser;
use lifecontext_sources::store::AUDIT_ACTOR_UI;
use lifecontext_store::items::{
    self as items_domain, BrowseItemsQuery, ExpiringItemsQuery, ExpiringSearchFilter,
    GetItemParams, ItemListRow, ItemLookup, ItemSortOrder as SortOrder, SearchItemsQuery,
    load_item_links_by_dir, load_item_version_detail, load_items_vault_counts,
};
use lifecontext_store::secrets::{self as secrets_domain, SecretLookup, UpsertSecretParams};
use lifecontext_store::{
    MemberOrder, access_level_str, can_read_vault, compute_body_pagination, format_opt_ts,
    format_ts, load_active_file_meta, load_item_acl_rows, load_my_circles, load_whoami,
};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::io::AsyncReadExt as _;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use crate::circles::{
    ApiErr, ApiResult, bad_request, map_item_circles, map_item_members, parse_item_id, parse_json,
    parse_query, require_session, require_write_session, ui_ro_tx, ui_rw_tx,
};
use crate::routes::{SourcesState, api_error, api_error_with_code, api_json};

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
#[cfg(test)]
const MAX_ITEM_LINK_RELATION_CHARS: usize = lifecontext_core::validated::MAX_LINK_RELATION_CHARS;
#[cfg(test)]
const MAX_ITEM_LINK_NOTE_CHARS: usize = lifecontext_core::validated::MAX_SHORT_DESCRIPTION_CHARS;
const MAX_RELATED_ITEMS: usize = 12;
const MAX_PREDECESSOR_LIMIT: i64 = 5;
const MAX_REFERENCE_LIMIT: i64 = 5;
const MAX_SHARED_TAGS_CANDIDATES: i64 = 24;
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

// ============================================================================
// Parsing, clamping & formatting helpers
// ============================================================================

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
    let iter = raw_tags
        .into_iter()
        .flat_map(|csv| csv.split(','))
        .chain(legacy_tag);
    for part in iter {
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

/// Build a strong ETag for `GET /api/content/files/{id}` bound to the immutable plaintext
/// SHA-256 checksum and requested disposition mode (`inline` vs `dl`).
fn build_content_file_etag(checksum: &str, inline_requested: bool) -> Option<String> {
    let trimmed = checksum.trim();
    if !is_valid_sha256_hex(trimmed) {
        return None;
    }
    let mode = if inline_requested { "inline" } else { "dl" };
    Some(format!("\"sha256:{trimmed}-{mode}\""))
}

/// Evaluate RFC 9110 Section 13.1.2 `If-None-Match` against a strong `etag` using weak comparison.
fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers.get_all(header::IF_NONE_MATCH).iter().any(|val| {
        let Ok(raw) = val.to_str() else {
            return false;
        };
        raw.split(',').any(|candidate| {
            let trimmed = candidate.trim();
            if trimmed == "*" {
                return true;
            }
            let normalized = trimmed
                .strip_prefix("W/")
                .or_else(|| trimmed.strip_prefix("w/"))
                .unwrap_or(trimmed);
            normalized == etag
        })
    })
}

/// Apply RFC 9110 Section 15.4.5 headers for `304 Not Modified` on `GET /api/content/files/{id}`.
fn apply_content_file_not_modified_headers(headers: &mut HeaderMap, etag: &str) {
    if let Ok(val) = HeaderValue::from_str(etag) {
        headers.insert(header::ETAG, val);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-cache"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Cookie"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(HEADER_CORP, HeaderValue::from_static("same-origin"));
}

/// Read up to 16 leading plaintext bytes for magic-byte sniffing without failing on shorter files.
async fn read_sniff_prefix<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(16);
    let mut tmp = [0u8; 16];
    while buf.len() < 16 {
        let n = reader.read(&mut tmp[..16 - buf.len()]).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(buf)
}

/// Apply strict security & framing headers for `GET /api/content/files/{id}`.
fn apply_content_file_headers(
    headers: &mut HeaderMap,
    filename: &str,
    mime_type: &str,
    disposition: ContentFileDisposition,
    content_length: u64,
    accept_ranges: bool,
    etag: Option<&str>,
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
    if let Some(tag) = etag
        && let Ok(val) = HeaderValue::from_str(tag)
    {
        headers.insert(header::ETAG, val);
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-cache"),
        );
        headers.insert(header::VARY, HeaderValue::from_static("Cookie"));
    } else {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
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
/// - `downloadable = has_data || is_managed_blob_uri(external_uri)`
/// - Hide server-internal `blob:sha256/*` and `store:<name>/v1/<uuidv7>` URIs from JSON
///   (`external_uri: None`), keeping external references like `paperless:doc/142` or `immich:asset/...`.
fn classify_file_for_ui(
    has_data: bool,
    external_uri: Option<&str>,
) -> (bool, Option<BlobRef>, Option<String>) {
    if let Some(blob_ref) = external_uri.and_then(BlobRef::parse) {
        (true, Some(blob_ref), None)
    } else if let Some(uri) = external_uri
        && (uri.starts_with("blob:") || uri.starts_with("store:"))
    {
        // Defensively hide even malformed internal `blob:` / `store:` URIs from Console JSON.
        (has_data, None, None)
    } else {
        (has_data, None, external_uri.map(str::to_string))
    }
}

fn parse_file_id(raw: &str) -> Result<Uuid, ApiErr> {
    Uuid::parse_str(raw).map_err(|_| bad_request("Invalid file ID."))
}

fn no_cache_json<T: Serialize>(body: &T) -> Response {
    let mut resp = api_json(StatusCode::OK, body);
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

fn require_secrets_enabled(state: &SourcesState, msg: &'static str) -> Result<(), ApiErr> {
    if state.config.server.allow_secrets {
        Ok(())
    } else {
        Err(ApiErr::from(api_error_with_code(
            StatusCode::FORBIDDEN,
            "secrets_disabled",
            msg,
        )))
    }
}

async fn load_related_tags(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    expiring_days: Option<i32>,
    include_archived: bool,
    space: Option<&str>,
    tags: Option<&[String]>,
    origin: Option<&str>,
    source_prefix: Option<&str>,
) -> Result<Vec<TagSummary>, AppError> {
    let sql = if expiring_days.is_some() {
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
         LIMIT $7"
    } else {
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
         LIMIT $7"
    };

    let q = sqlx::query(sql);
    let q = if let Some(days) = expiring_days {
        q.bind(days)
    } else {
        q.bind(include_archived)
    };
    let rows = q
        .bind(space)
        .bind(tags)
        .bind(origin)
        .bind(source_prefix)
        .bind(RELATED_TAGS_SLICE_LIMIT)
        .bind(RELATED_TAGS_LIMIT)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

    Ok(rows
        .into_iter()
        .map(|r| TagSummary {
            tag: r.get("tag"),
            item_count: r.get("item_count"),
        })
        .collect())
}

// ============================================================================
// 1. GET /api/content/overview?space=&tags=a,b
// ============================================================================

pub(crate) async fn get_api_content_overview(
    State(state): State<Arc<SourcesState>>,
    query: Result<Query<OverviewQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let query = parse_query(query)?;
    let space_filter = normalize_opt_filter(query.space.as_deref());
    let tags_filter = parse_tags_filter(query.tags.as_deref(), None).map_err(bad_request)?;

    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let overview = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let who = load_whoami(tx).await?;
                let allowed_spaces = who.allowed_spaces;
                let can_access_vault = can_read_vault(tx).await?;

                let circles: Vec<CircleSummary> = load_my_circles(tx)
                    .await?
                    .into_iter()
                    .map(|c| CircleSummary {
                        circle: c.circle,
                        role: c.role,
                        auto_co_own: c.auto_co_own,
                        description: c.description,
                        member_count: c.member_count,
                        item_count: c.item_count,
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

                let tags_arr: Option<Vec<String>> = (!tags_filter.is_empty()).then_some(tags_filter);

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
        .await?;

    Ok(api_json(StatusCode::OK, &overview))
}

// ============================================================================
// 2. GET /api/content/items
// ============================================================================

fn item_list_row_to_summary(row: ItemListRow, is_search: bool) -> ContentItemSummary {
    let raw_snippet = row.snippet.as_deref().unwrap_or_default();
    let (snippet, snippet_segments) = if is_search {
        let (plain, segments) = parse_search_snippet(raw_snippet);
        (plain, (!segments.is_empty()).then_some(segments))
    } else {
        (clean_browse_snippet(raw_snippet), None)
    };
    ContentItemSummary {
        id: row.id,
        space: row.space,
        title: row.title,
        snippet,
        snippet_segments,
        tags: row.tags,
        external_key: row.external_key,
        starts_on: format_opt_ts(row.starts_on),
        ends_on: format_opt_ts(row.ends_on),
        days_left: row.days_left,
        version: row.version,
        updated_at: format_ts(row.updated_at),
        archived_at: format_opt_ts(row.archived_at),
        file_count: 0,
        has_secret: false,
        my_access: access_level_str(row.my_access_level),
        score: row.score,
        match_type: row.match_type,
    }
}

pub(crate) async fn get_api_content_items(
    State(state): State<Arc<SourcesState>>,
    query: Result<Query<ItemsQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let query = parse_query(query)?;
    let params = parse_items_params(&query).map_err(bad_request)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let resp = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let tags_arr: Option<Vec<String>> =
                    (!params.tags.is_empty()).then(|| params.tags.clone());
                let origin_str: Option<&'static str> = params.origin.map(OriginFilter::as_str);
                let source_prefix_str: Option<&str> = params.source_prefix.as_deref();
                let limit_usize = params.limit as usize;

                let (mode, effective_sort, mut items, related_tags, has_more) =
                    if let Some(ref q_text) = params.query {
                        let effective_sort = params.sort.unwrap_or(SortOrder::Relevance);
                        let rows = items_domain::query_search_items(
                            tx,
                            &SearchItemsQuery {
                                query: Some(q_text),
                                space: params.space.as_deref(),
                                tags: tags_arr.as_deref(),
                                include_archived: params.include_archived,
                                include_archived_at: true,
                                sql_limit: MAX_SEARCH_SQL_LIMIT as i32,
                                expiring: params
                                    .expiring_days
                                    .map(|days| ExpiringSearchFilter::ConsoleWindow { days }),
                                origin: origin_str,
                                source_prefix: source_prefix_str,
                                sort: effective_sort,
                                row_limit: None,
                            },
                        )
                        .await?;

                        let selected_set: HashSet<&str> =
                            params.tags.iter().map(String::as_str).collect();
                        let mut tag_counts: HashMap<String, i64> = HashMap::new();
                        for r in &rows {
                            for t in &r.tags {
                                if t != "(untagged)" && !selected_set.contains(t.as_str()) {
                                    *tag_counts.entry(t.clone()).or_insert(0) += 1;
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

                        let sliced: Vec<_> =
                            rows.into_iter().skip(params.offset as usize).collect();
                        let has_more = sliced.len() > limit_usize;
                        let page: Vec<ContentItemSummary> = sliced
                            .into_iter()
                            .take(limit_usize)
                            .map(|r| item_list_row_to_summary(r, true))
                            .collect();

                        ("search", effective_sort, page, related, has_more)
                    } else if let Some(days) = params.expiring_days {
                        let effective_sort = match params.sort {
                            None | Some(SortOrder::Expiring | SortOrder::Relevance) => {
                                SortOrder::Expiring
                            }
                            Some(other) => other,
                        };
                        let rows = items_domain::query_expiring_items(
                            tx,
                            &ExpiringItemsQuery {
                                days,
                                include_overdue: true,
                                include_snippet: true,
                                space: params.space.as_deref(),
                                tags: tags_arr.as_deref(),
                                origin: origin_str,
                                source_prefix: source_prefix_str,
                                sort: effective_sort,
                                limit: params.limit + 1,
                                offset: params.offset,
                            },
                        )
                        .await?;

                        let related = load_related_tags(
                            tx,
                            Some(days),
                            false,
                            params.space.as_deref(),
                            tags_arr.as_deref(),
                            origin_str,
                            source_prefix_str,
                        )
                        .await?;
                        let has_more = rows.len() > limit_usize;
                        let page = rows
                            .into_iter()
                            .take(limit_usize)
                            .map(|r| item_list_row_to_summary(r, false))
                            .collect();

                        ("expiring", effective_sort, page, related, has_more)
                    } else {
                        let effective_sort = match params.sort {
                            None | Some(SortOrder::Updated | SortOrder::Relevance) => {
                                SortOrder::Updated
                            }
                            Some(other) => other,
                        };
                        let rows = items_domain::query_browse_items(
                            tx,
                            &BrowseItemsQuery {
                                include_archived: params.include_archived,
                                space: params.space.as_deref(),
                                tags: tags_arr.as_deref(),
                                origin: origin_str,
                                source_prefix: source_prefix_str,
                                sort: effective_sort,
                                limit: params.limit + 1,
                                offset: params.offset,
                            },
                        )
                        .await?;

                        let related = load_related_tags(
                            tx,
                            None,
                            params.include_archived,
                            params.space.as_deref(),
                            tags_arr.as_deref(),
                            origin_str,
                            source_prefix_str,
                        )
                        .await?;
                        let has_more = rows.len() > limit_usize;
                        let page = rows
                            .into_iter()
                            .take(limit_usize)
                            .map(|r| item_list_row_to_summary(r, false))
                            .collect();

                        ("browse", effective_sort, page, related, has_more)
                    };

                if !items.is_empty() {
                    let ids: Vec<Uuid> = items.iter().map(|i| i.id).collect();
                    let counts = load_items_vault_counts(tx, &ids).await?;
                    for item in &mut items {
                        item.file_count = counts.file_counts.get(&item.id).copied().unwrap_or(0);
                        item.has_secret = counts.secret_ids.contains(&item.id);
                    }
                }

                let has_more =
                    has_more && params.offset.saturating_add(params.limit) <= MAX_ITEMS_OFFSET;
                let next_offset = has_more.then(|| params.offset.saturating_add(params.limit));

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
        .await?;

    Ok(api_json(StatusCode::OK, &resp))
}

// ============================================================================
// 3. GET /sources/api/content/items/{id}?body_offset=0&max_body_chars=50000
// ============================================================================

pub(crate) async fn get_api_content_item(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    query: Result<Query<ItemDetailQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let query = parse_query(query)?;
    let params = parse_detail_params(&query).map_err(bad_request)?;

    let tx_ctx = ui_ro_tx(&state, session.user_id);
    let raw = match items_domain::get_item_detail(
        &state.pools,
        &tx_ctx,
        GetItemParams {
            lookup: ItemLookup::ById {
                id: item_id,
                include_archived: params.include_archived,
            },
            body_offset: params.body_offset,
            max_body_chars: params.max_body_chars,
            requested_version: None,
            member_order: MemberOrder::RoleThenUsername,
            include_links: false,
            links_limit: 0,
            files_newest_first: false,
            files_limit: MAX_DETAIL_FILES,
            include_secret_privileges: true,
        },
    )
    .await
    {
        Ok(item) => item,
        // Uniform 404 across nonexistent IDs, archived rows, and other users' private spaces.
        Err(AppError::Tool { .. }) => {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "Item not found.",
            )));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };

    // Resolve persisted sizes first (zero S3 calls); fall back to BlobStore::stat only for legacy rows.
    let mut files = Vec::with_capacity(raw.files.len());
    for f in raw.files {
        let (downloadable, _, public_uri) =
            classify_file_for_ui(f.has_data, f.external_uri.as_deref());
        let size_bytes = resolve_file_size(
            state.blobs.as_ref(),
            f.size_bytes,
            f.external_size_bytes,
            f.external_uri.as_deref(),
        )
        .await;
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
    let has_secret = raw.has_secret.unwrap_or(false);
    let (can_reveal_secret, can_manage_secret) = compute_secret_capabilities(
        state.config.server.allow_secrets,
        raw.can_access_vault,
        raw.secret_privileges.can_select_secrets,
        raw.secret_privileges.can_write_secrets,
        has_secret,
        raw.my_access_level,
        raw.archived_at.is_some(),
    );

    Ok(api_json(
        StatusCode::OK,
        &ContentItemDetailResponse {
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
            has_secret,
            secret_version: raw.secret_version,
            can_reveal_secret,
            can_manage_secret,
            my_access: access_level_str(raw.my_access_level),
            members: map_item_members(raw.members),
            circles: map_item_circles(raw.circles),
            files,
        },
    ))
}

// ============================================================================
// 4. GET /api/content/files/{id}?inline=1
// ============================================================================

pub(crate) async fn get_api_content_file(
    State(state): State<Arc<SourcesState>>,
    method: Method,
    Path(raw_id): Path<String>,
    query: Result<Query<FileDownloadQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let is_head = method == Method::HEAD;
    let session = require_session(&state, &headers).await?;
    let file_id = parse_file_id(&raw_id)?;
    let query = parse_query(query)?;
    let inline_requested =
        parse_opt_bool(query.inline.as_deref(), "inline").map_err(bad_request)?;

    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let meta_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move { load_active_file_meta(tx, file_id, None).await })
        })
        .await;

    let file_meta = match meta_res {
        Ok(Some(m)) => m.raw,
        // Uniform 404 across nonexistent files, non-vault roles, and other users' spaces.
        Ok(None) | Err(AppError::Tool { .. }) => {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "File not found.",
            )));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };

    let managed_blob_ref = file_meta.external_uri.as_deref().and_then(BlobRef::parse);
    let etag = if managed_blob_ref.is_some() || file_meta.has_data {
        build_content_file_etag(&file_meta.checksum, inline_requested)
    } else {
        None
    };

    // Fast 304 Not Modified after PostgreSQL RLS authorization (0 S3 calls, 0 decryption).
    if !headers.contains_key(header::RANGE)
        && let Some(ref tag) = etag
        && if_none_match_matches(&headers, tag)
    {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        apply_content_file_not_modified_headers(resp.headers_mut(), tag);
        tracing::info!(
            file_id = %file_id,
            db_role = %session.db_role,
            inline_requested,
            status = 304,
            "served content preview file not modified"
        );
        return Ok(resp);
    }

    // Path 1: Server-owned managed blob (`blob:sha256/<64-hex>` or `store:<name>/v1/<uuidv7>`)
    if let Some(blob_ref) = managed_blob_ref {
        let persisted_size = file_meta
            .external_size_bytes
            .and_then(|v| u64::try_from(v).ok());
        let expected_sha256 = if file_meta.checksum.trim().is_empty() {
            None
        } else {
            Some(file_meta.checksum.as_str())
        };

        // Explicit metadata-only HEAD branch BEFORE `stat` + magic sniffing:
        // - Makes 0 S3 calls whenever `external_size_bytes` is persisted in PostgreSQL.
        // - Ignores `Range` per RFC 9110 Section 14.2 and returns 200 OK with full Content-Length.
        // - Uses conservative `attachment` disposition since magic bytes are not sniffed on HEAD.
        if is_head {
            let total_size = match persisted_size {
                Some(size) => size,
                None => match state.blobs.stat(&blob_ref).await? {
                    Some(m) => m.size_bytes,
                    None => {
                        return Err(ApiErr::from(api_error(
                            StatusCode::NOT_FOUND,
                            "File not found.",
                        )));
                    }
                },
            };
            let mut resp = StatusCode::OK.into_response();
            apply_content_file_headers(
                resp.headers_mut(),
                &file_meta.filename,
                &file_meta.mime_type,
                ContentFileDisposition::Attachment,
                total_size,
                true,
                etag.as_deref(),
            );
            tracing::info!(
                file_id = %file_id,
                db_role = %session.db_role,
                mime_type = %file_meta.mime_type,
                inline_requested,
                size_bytes = total_size,
                storage = "blob",
                status = 200,
                "served content preview file head"
            );
            return Ok(resp);
        }

        let Ok(permit) = state.transfer_semaphore.clone().acquire_owned().await else {
            return Err(ApiErr::from(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Server shutting down.",
            )));
        };

        let total_size = match persisted_size {
            Some(size) => size,
            None => match state.blobs.stat(&blob_ref).await? {
                Some(m) => m.size_bytes,
                None => {
                    return Err(ApiErr::from(api_error(
                        StatusCode::NOT_FOUND,
                        "File not found.",
                    )));
                }
            },
        };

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
                return Ok(resp);
            }
            ParsedRange::Satisfiable {
                start,
                end_inclusive,
            } => {
                // Mandatory magic-byte defense-in-depth before ANY inline range response.
                let head_bytes =
                    if inline_requested && is_inline_preview_allowed(&file_meta.mime_type) {
                        if total_size == 0 {
                            Some(Vec::new())
                        } else {
                            let sniff_end = 15u64.min(total_size - 1);
                            let head_stream = state
                                .blobs
                                .open_range(
                                    &blob_ref,
                                    0,
                                    Some(sniff_end),
                                    persisted_size,
                                    expected_sha256,
                                )
                                .await?;
                            let mut buf = Vec::with_capacity(16);
                            head_stream
                                .reader
                                .take(16)
                                .read_to_end(&mut buf)
                                .await
                                .map_err(AppError::Io)?;
                            Some(buf)
                        }
                    } else {
                        None
                    };
                let (disposition, effective_mime) = resolve_content_file_mode(
                    inline_requested,
                    &file_meta.mime_type,
                    head_bytes.as_deref(),
                );
                let content_len = end_inclusive - start + 1;
                let stream = state
                    .blobs
                    .open_range(
                        &blob_ref,
                        start,
                        Some(end_inclusive),
                        persisted_size,
                        expected_sha256,
                    )
                    .await?;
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
                    etag.as_deref(),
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
                return Ok(resp);
            }
            ParsedRange::None => {
                // Single-pass verified full stream: sniff leading 16 bytes directly from the open
                // stream instead of issuing a separate range fetch before the full download.
                let mut stream = state
                    .blobs
                    .open_verified_full(&blob_ref, persisted_size, expected_sha256)
                    .await?;
                let head_bytes =
                    if inline_requested && is_inline_preview_allowed(&file_meta.mime_type) {
                        Some(
                            read_sniff_prefix(&mut stream.reader)
                                .await
                                .map_err(AppError::Io)?,
                        )
                    } else {
                        None
                    };
                let (disposition, effective_mime) = resolve_content_file_mode(
                    inline_requested,
                    &file_meta.mime_type,
                    head_bytes.as_deref(),
                );
                let combined_reader =
                    Cursor::new(head_bytes.unwrap_or_default()).chain(stream.reader);
                let body_stream = PermitStream {
                    inner: ReaderStream::with_capacity(combined_reader, DOWNLOAD_CHUNK_BYTES),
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
                    etag.as_deref(),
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
                return Ok(resp);
            }
        }
    }

    // Path 2: Legacy inline `vault.files.data` (BYTEA <= 25 MiB) via dedicated `file` pool.
    if file_meta.has_data {
        if is_head {
            let len = file_meta.size_bytes.unwrap_or(0).max(0) as u64;
            let mut resp = StatusCode::OK.into_response();
            apply_content_file_headers(
                resp.headers_mut(),
                &file_meta.filename,
                &file_meta.mime_type,
                ContentFileDisposition::Attachment,
                len,
                false,
                etag.as_deref(),
            );
            return Ok(resp);
        }
        let Ok(permit) = state.transfer_semaphore.clone().acquire_owned().await else {
            return Err(ApiErr::from(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Server shutting down.",
            )));
        };

        let file_tx_ctx = TxContext::read_only(
            session.user_id,
            EffectiveScopes::console_full(),
            AUDIT_ACTOR_UI.to_string(),
            state.pools.file_statement_timeout_ms(),
        );
        let bytes_res = state
            .pools
            .with_file_user_tx(&file_tx_ctx, move |tx| {
                Box::pin(async move {
                    sqlx::query_scalar::<_, Vec<u8>>(
                        "SELECT data
                         FROM vault.files
                         WHERE id = $1::uuid AND archived_at IS NULL AND data IS NOT NULL",
                    )
                    .bind(file_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
                })
            })
            .await;

        drop(permit);

        let data = match bytes_res {
            Ok(Some(b)) => b,
            Ok(None) | Err(AppError::Tool { .. }) => {
                return Err(ApiErr::from(api_error(
                    StatusCode::NOT_FOUND,
                    "File not found.",
                )));
            }
            Err(err) => return Err(ApiErr::from(err)),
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
            etag.as_deref(),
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
        return Ok(resp);
    }

    // Path 3: External non-blob references (`paperless:*`, `immich:*`) are metadata-only.
    Err(ApiErr::from(api_error(
        StatusCode::NOT_FOUND,
        "File not found.",
    )))
}

// ============================================================================
// 5. GET /api/content/files/{id}/text
// ============================================================================

pub(crate) async fn get_api_content_file_text(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let file_id = parse_file_id(&raw_id)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let meta_res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move { load_active_file_meta(tx, file_id, None).await })
        })
        .await;

    let file_meta = match meta_res {
        Ok(Some(m)) => m.raw,
        Ok(None) | Err(AppError::Tool { .. }) => {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "File not found.",
            )));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };

    let blob_ref = file_meta.external_uri.as_deref().and_then(BlobRef::parse);
    if blob_ref.is_none() && !file_meta.has_data {
        return Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "File not found.",
        )));
    }
    if !is_text_preview_allowed(&file_meta.mime_type) {
        return Err(ApiErr::from(api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Text preview is not supported for this file type.",
        )));
    }

    let Ok(permit) = state.transfer_semaphore.clone().acquire_owned().await else {
        return Err(ApiErr::from(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Server shutting down.",
        )));
    };

    let (raw_bytes, total_bytes) = if let Some(blob_ref) = blob_ref {
        let persisted_size = file_meta
            .external_size_bytes
            .and_then(|v| u64::try_from(v).ok());
        let expected_sha256 = if file_meta.checksum.trim().is_empty() {
            None
        } else {
            Some(file_meta.checksum.as_str())
        };
        let total = match persisted_size {
            Some(size) => size,
            None => match state.blobs.stat(&blob_ref).await? {
                Some(m) => m.size_bytes,
                None => {
                    return Err(ApiErr::from(api_error(
                        StatusCode::NOT_FOUND,
                        "File not found.",
                    )));
                }
            },
        };
        if total == 0 {
            (Vec::new(), 0)
        } else {
            let cap_end = ((MAX_TEXT_PREVIEW_BYTES as u64) - 1).min(total - 1);
            let stream = state
                .blobs
                .open_range(&blob_ref, 0, Some(cap_end), persisted_size, expected_sha256)
                .await?;
            let mut buf = Vec::with_capacity(
                usize::try_from(total.min(MAX_TEXT_PREVIEW_BYTES as u64)).unwrap_or(0),
            );
            stream
                .reader
                .take(MAX_TEXT_PREVIEW_BYTES as u64)
                .read_to_end(&mut buf)
                .await
                .map_err(AppError::Io)?;
            (buf, total)
        }
    } else {
        let file_tx_ctx = TxContext::read_only(
            session.user_id,
            EffectiveScopes::console_full(),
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
                return Err(ApiErr::from(api_error(
                    StatusCode::NOT_FOUND,
                    "File not found.",
                )));
            }
            Err(err) => return Err(ApiErr::from(err)),
        }
    };

    drop(permit);

    if raw_bytes.contains(&0) {
        return Err(ApiErr::from(api_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Binary file cannot be previewed as text.",
        )));
    }

    let truncated = total_bytes > (raw_bytes.len() as u64);
    let text = String::from_utf8_lossy(&raw_bytes).into_owned();

    Ok(api_json(
        StatusCode::OK,
        &ContentFileTextResponse {
            id: file_id,
            filename: file_meta.filename,
            mime_type: file_meta.mime_type,
            text,
            truncated,
            total_bytes,
        },
    ))
}

// ============================================================================
// 6. GET /api/content/items/{id}/versions
// ============================================================================

pub(crate) async fn get_api_content_item_versions(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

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
        Ok(Some(payload)) => Ok(api_json(StatusCode::OK, &payload)),
        Ok(None) | Err(AppError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Item not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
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
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let version = raw_version
        .parse::<i32>()
        .ok()
        .filter(|&v| v >= 1)
        .ok_or_else(|| bad_request("Invalid version number."))?;
    let query = parse_query(query)?;
    let params = parse_version_detail_params(&query).map_err(bad_request)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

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
                let Some(ver) = load_item_version_detail(
                    tx,
                    item_id,
                    version,
                    params.body_offset,
                    params.max_body_chars,
                )
                .await?
                else {
                    return Ok(None);
                };

                let returned_chars = ver.body.chars().count();
                let (body_total_chars, body_offset, body_truncated, next_body_offset) =
                    compute_body_pagination(
                        params.body_offset,
                        ver.body_total_chars,
                        returned_chars,
                    );

                Ok(Some(ContentVersionDetailResponse {
                    item_id,
                    version: ver.version,
                    changed_at: format_ts(ver.changed_at),
                    changed_by: ver.changed_by,
                    actor_app: ver.actor_app,
                    change_reason: ver.change_reason,
                    changed_fields: ver.changed_fields,
                    space: ver.space,
                    title: ver.title,
                    body: ver.body,
                    body_total_chars,
                    body_offset,
                    body_truncated,
                    next_body_offset,
                    tags: ver.tags,
                    starts_on: format_opt_ts(ver.starts_on),
                    ends_on: format_opt_ts(ver.ends_on),
                    archived_at: format_opt_ts(ver.archived_at),
                }))
            })
        })
        .await;

    match res {
        Ok(Some(payload)) => Ok(api_json(StatusCode::OK, &payload)),
        // Uniform 404 whether the item is forbidden, version doesn't exist, or is hidden by from_version.
        Ok(None) | Err(AppError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Version not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}

// ============================================================================
// 8. GET /api/content/items/{id}/relations
// ============================================================================

pub(crate) async fn get_api_content_item_relations(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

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

                let (member_rows, circle_rows) =
                    load_item_acl_rows(tx, item_id, MemberOrder::RoleAlphaThenUsername).await?;
                let members = map_item_members(member_rows);
                let circles = map_item_circles(circle_rows);

                // Explicit typed directional links (`context.item_links` two-sided RLS).
                let (outgoing_links, incoming_links) =
                    load_item_links_by_dir(tx, item_id, true, MAX_ITEM_LINKS_PER_DIR).await?;
                let mut links: Vec<ContentItemLinkView> =
                    Vec::with_capacity(outgoing_links.len() + incoming_links.len());
                for (direction, rows) in [
                    ("outgoing", outgoing_links),
                    ("incoming", incoming_links),
                ] {
                    for l in rows {
                        links.push(ContentItemLinkView {
                            direction,
                            relation: l.relation,
                            note: l.note,
                            created_by: l.created_by,
                            created_at: format_ts(l.created_at),
                            item: ContentItemLinkTarget {
                                id: l.item_id,
                                space: l.space,
                                title: l.title,
                                external_key: l.external_key,
                                version: l.version,
                                updated_at: format_ts(l.updated_at),
                                archived_at: format_opt_ts(l.archived_at),
                            },
                        });
                    }
                }

                let mut seen: HashSet<Uuid> = HashSet::new();
                seen.insert(item_id);
                let mut related: Vec<RelatedItemView> = Vec::with_capacity(MAX_RELATED_ITEMS);

                let push_related = |rows: Vec<sqlx::postgres::PgRow>,
                                    related: &mut Vec<RelatedItemView>,
                                    seen: &mut HashSet<Uuid>,
                                    relation_kind: &'static str,
                                    direction: Option<&'static str>,
                                    has_shared_tags: bool| {
                    for r in rows {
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
                                relation_kind,
                                direction,
                                shared_tags: if has_shared_tags {
                                    r.get("shared_tags")
                                } else {
                                    Vec::new()
                                },
                            });
                        }
                    }
                };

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
                    push_related(pred_rows, &mut related, &mut seen, "predecessor", None, false);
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
                        push_related(
                            out_rows,
                            &mut related,
                            &mut seen,
                            "reference",
                            Some("outgoing"),
                            false,
                        );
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
                           AND search_tsv @@ phraseto_tsquery('simple', context.search_norm($2::text))
                         ORDER BY updated_at DESC, id DESC
                         LIMIT $3",
                    )
                    .bind(item_id)
                    .bind(&item_id_str)
                    .bind(MAX_REFERENCE_LIMIT)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    push_related(
                        in_rows,
                        &mut related,
                        &mut seen,
                        "reference",
                        Some("incoming"),
                        false,
                    );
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
                        push_related(tag_rows, &mut related, &mut seen, "shared_tags", None, true);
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
        Ok(Some(payload)) => Ok(api_json(StatusCode::OK, &payload)),
        Ok(None) | Err(AppError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Item not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}

// ============================================================================
// 8. POST /api/content/items/{id}/archive
// 9. POST /api/content/items/{id}/restore
// 10. POST /api/content/items/bulk-archive
// ============================================================================

fn validate_mutation_reason(raw: Option<&str>, default: &'static str) -> Result<String, String> {
    AuditReason::parse_or_default(raw, default)
        .map(AuditReason::into_inner)
        .map_err(|e| e.to_string())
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
) -> ApiResult {
    mutate_item_archive_state(state, raw_id, headers, payload, true).await
}

pub(crate) async fn post_api_content_item_restore(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ContentItemMutationRequest>, JsonRejection>,
) -> ApiResult {
    mutate_item_archive_state(state, raw_id, headers, payload, false).await
}

async fn mutate_item_archive_state(
    state: Arc<SourcesState>,
    raw_id: String,
    headers: HeaderMap,
    payload: Result<Json<ContentItemMutationRequest>, JsonRejection>,
    archive: bool,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let req = parse_json(payload)?;
    if req.expected_version < 1 {
        return Err(bad_request("expected_version must be >= 1."));
    }
    let default_reason = if archive {
        "Archived from web console"
    } else {
        "Restored from web console"
    };
    let reason =
        validate_mutation_reason(req.reason.as_deref(), default_reason).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

    let res = items_domain::set_item_archived(
        &state.pools,
        &tx_ctx,
        item_id,
        req.expected_version,
        archive,
    )
    .await
    .map_err(|e| e.into_app_error("Reload and try again."))?;
    Ok(api_json(
        StatusCode::OK,
        &ContentItemMutationResponse {
            id: res.id,
            version: res.version,
            archived_at: format_opt_ts(res.archived_at),
            changed: res.changed,
        },
    ))
}

pub(crate) async fn post_api_content_bulk_archive(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<ContentBulkArchiveRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let req = parse_json(payload)?;
    let dedup_ids = validate_bulk_archive_ids(&req.ids).map_err(bad_request)?;
    let reason = validate_mutation_reason(req.reason.as_deref(), "Bulk archived from web console")
        .map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

    let res = items_domain::bulk_archive_items(&state.pools, &tx_ctx, dedup_ids, false).await?;
    Ok(api_json(
        StatusCode::OK,
        &ContentBulkArchiveResponse {
            archived_ids: res.archived_ids,
            already_archived_ids: res.already_archived_ids,
            skipped_ids: res.skipped_ids,
        },
    ))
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
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Vault secret reveal is disabled on this server.")?;
    let item_id = parse_item_id(&raw_id)?;
    let (requested_version, reason) = parse_secret_reveal_body(&body).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

    let revealed = secrets_domain::reveal_secret(
        &state.pools,
        &tx_ctx,
        SecretLookup::ById(item_id),
        requested_version,
        false,
    )
    .await?;
    Ok(no_cache_json(&SecretRevealResponse {
        item_id: revealed.item_id,
        space: revealed.space,
        version: revealed.version,
        latest_version: revealed.latest_version,
        is_historical: revealed.is_historical,
        updated_by: revealed.updated_by,
        updated_at: format_ts(revealed.updated_at),
        data: revealed.data,
    }))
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
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Vault secrets are disabled on this server.")?;
    let item_id = parse_item_id(&raw_id)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let list = secrets_domain::list_secret_versions(
        &state.pools,
        &tx_ctx,
        item_id,
        MAX_SECRET_VERSIONS_LIST_LIMIT,
    )
    .await?;
    Ok(no_cache_json(&SecretVersionsResponse {
        item_id: list.item_id,
        latest_version: list.latest_version,
        versions: list
            .versions
            .into_iter()
            .map(|v| SecretVersionSummary {
                version: v.version,
                changed_by: v.changed_by,
                changed_at: format_ts(v.changed_at),
            })
            .collect(),
    }))
}

pub(crate) async fn put_api_content_item_secret(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PutSecretRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Vault secrets are disabled on this server.")?;
    let item_id = parse_item_id(&raw_id)?;
    let req = parse_json(payload)?;
    let (secret_value, expected_version, reason) =
        validate_put_secret_payload(&req).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

    let saved = secrets_domain::upsert_secret(
        &state.pools,
        &tx_ctx,
        UpsertSecretParams {
            item_id,
            secret_value,
            merge: false,
            expected_version,
        },
    )
    .await?;
    Ok(no_cache_json(&PutSecretResponse {
        item_id: saved.item_id,
        version: saved.version,
        updated_by: saved.updated_by,
        updated_at: format_ts(saved.updated_at),
    }))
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
    LinkRelation::try_new(raw)
        .map(LinkRelation::into_inner)
        .map_err(|e| e.to_string())
}

fn validate_item_link_note(raw: Option<&str>) -> Result<String, String> {
    match raw {
        None => Ok(String::new()),
        Some(s) => ShortDescription::try_new(s)
            .map(ShortDescription::into_inner)
            .map_err(|e| e.to_string()),
    }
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
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let from_id = parse_item_id(&raw_id)?;
    let req = parse_json(payload)?;
    let validated = validate_create_item_link(from_id, &req).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, validated.reason);

    let saved = items_domain::upsert_item_link(
        &state.pools,
        &tx_ctx,
        validated.from_id,
        validated.to_id,
        validated.relation,
        validated.note,
        true,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &ContentItemLinkMutationResponse {
            from_id: saved.from_id,
            to_id: saved.to_id,
            relation: saved.relation,
            note: saved.note,
            created_by: saved.created_by,
            created_at: format_ts(saved.created_at),
        },
    ))
}

pub(crate) async fn delete_api_content_item_link(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<DeleteItemLinkRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let req = parse_json(payload)?;
    let validated = validate_delete_item_link(item_id, &req).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, validated.reason);

    items_domain::delete_item_link(
        &state.pools,
        &tx_ctx,
        validated.from_id,
        validated.to_id,
        validated.relation,
        validated.direction == ItemLinkDirection::Incoming,
        false,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &DeleteItemLinkResponse { deleted: true },
    ))
}

// ============================================================================
// Resumable Multipart File Upload Routes: /api/content/items/{id}/files/multipart/*
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConsoleMultipartInitRequest {
    filename: String,
    total_size_bytes: u64,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
    #[serde(default)]
    expected_sha256: Option<String>,
    #[serde(default)]
    replace_file_id: Option<Uuid>,
    #[serde(default)]
    reason: Option<String>,
}

fn console_multipart_caller(session: &WebSessionUser) -> MultipartCaller {
    MultipartCaller {
        user_id: session.user_id,
        username: session.db_role.clone(),
        actor: AUDIT_ACTOR_UI.to_string(),
        scopes: EffectiveScopes::console_full(),
        capability_token_hash: None,
    }
}

fn parse_upload_id(raw: &str) -> Result<Uuid, ApiErr> {
    Uuid::parse_str(raw)
        .map_err(|_| ApiErr::from(api_error(StatusCode::BAD_REQUEST, "Invalid upload ID.")))
}

fn apply_console_security_headers(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

fn console_multipart_err(err: AppError) -> Response {
    let mut resp = multipart_error_response(err);
    apply_console_security_headers(resp.headers_mut());
    resp
}

/// `POST /api/content/items/{id}/files/multipart/init`:
/// Initialize a durable resumable S3 multipart upload session for the target item.
pub(crate) async fn post_api_content_item_file_multipart_init(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ConsoleMultipartInitRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let req = parse_json(payload)?;

    let caller = console_multipart_caller(&session);
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Multipart file upload via web console")
        .to_string();

    match state
        .multipart
        .init_upload(
            &caller,
            MultipartInitInput {
                item_id,
                filename: req.filename,
                description: req.description.unwrap_or_default(),
                declared_mime_type: req.mime_type,
                total_size_bytes: req.total_size_bytes,
                expected_sha256: req.expected_sha256,
                replace_file_id: req.replace_file_id,
                reason,
            },
        )
        .await
    {
        Ok(init_resp) => Ok(api_json(StatusCode::CREATED, &init_resp)),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

/// `PUT /api/content/items/{id}/files/multipart/{upload_id}/parts/{part_number}`:
/// Stream-encrypt and upload one R2-compliant sequential part for the scoped item upload.
pub(crate) async fn put_api_content_item_file_multipart_part(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_upload_id, part_number)): Path<(String, String, u32)>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let upload_id = parse_upload_id(&raw_upload_id)?;
    let caller = console_multipart_caller(&session);

    if let Err(err) = state
        .multipart
        .assert_upload_belongs_to_item(&caller, upload_id, item_id)
        .await
    {
        return Ok(console_multipart_err(err));
    }

    match state
        .multipart
        .upload_part(&caller, upload_id, part_number, body)
        .await
    {
        Ok(part_resp) => Ok(api_json(StatusCode::OK, &part_resp)),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

/// `GET /api/content/items/{id}/files/multipart/{upload_id}/status`:
/// Return the durable upload progress cursor and status for reload/resume recovery.
pub(crate) async fn get_api_content_item_file_multipart_status(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_upload_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let upload_id = parse_upload_id(&raw_upload_id)?;
    let caller = console_multipart_caller(&session);

    if let Err(err) = state
        .multipart
        .assert_upload_belongs_to_item(&caller, upload_id, item_id)
        .await
    {
        return Ok(console_multipart_err(err));
    }

    match state.multipart.get_status(&caller, upload_id).await {
        Ok(status_resp) => Ok(api_json(StatusCode::OK, &status_resp)),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

/// `POST /api/content/items/{id}/files/multipart/{upload_id}/complete`:
/// Finalize the S3 multipart upload and publish the encrypted attachment row into `vault.files`.
pub(crate) async fn post_api_content_item_file_multipart_complete(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_upload_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let upload_id = parse_upload_id(&raw_upload_id)?;
    let caller = console_multipart_caller(&session);

    if let Err(err) = state
        .multipart
        .assert_upload_belongs_to_item(&caller, upload_id, item_id)
        .await
    {
        return Ok(console_multipart_err(err));
    }

    match state.multipart.complete_upload(&caller, upload_id).await {
        Ok((status, result)) => Ok(api_json(status, &result)),
        Err(err) => Ok(console_multipart_err(err)),
    }
}

/// `DELETE /api/content/items/{id}/files/multipart/{upload_id}`:
/// Abort an in-progress multipart upload session for the scoped item.
pub(crate) async fn delete_api_content_item_file_multipart_abort(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_upload_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let upload_id = parse_upload_id(&raw_upload_id)?;
    let caller = console_multipart_caller(&session);

    if let Err(err) = state
        .multipart
        .assert_upload_belongs_to_item(&caller, upload_id, item_id)
        .await
    {
        return Ok(console_multipart_err(err));
    }

    match state.multipart.abort_upload(&caller, upload_id).await {
        Ok(status) => {
            let mut resp = status.into_response();
            apply_console_security_headers(resp.headers_mut());
            Ok(resp)
        }
        Err(err) => Ok(console_multipart_err(err)),
    }
}

// ============================================================================
// Single-Shot Attachment Upload Route: POST /api/content/items/{id}/files
// ============================================================================

const TRANSFER_SEMAPHORE_WAIT: Duration = Duration::from_secs(5);
const SINGLE_SHOT_MULTIPART_OVERHEAD_BYTES: u64 = 256 * 1024;
const MAX_SINGLE_SHOT_FIELDS: usize = 4;
const MAX_SINGLE_SHOT_TEXT_FIELD_BYTES: usize = MAX_DESCRIPTION_BYTES;
const MAX_SINGLE_SHOT_REASON_CHARS: usize = 500;
const DEFAULT_SINGLE_SHOT_UPLOAD_REASON: &str = "File upload via web console";

/// Bounded route-scoped body limit (`max_blob_bytes + 256 KiB` framing headroom) for
/// `POST /api/content/items/{id}/files` (RFC 0008 Section 6.4).
pub(crate) fn single_shot_body_limit(max_blob_bytes: u64) -> usize {
    max_blob_bytes
        .checked_add(SINGLE_SHOT_MULTIPART_OVERHEAD_BYTES)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(usize::MAX)
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct SingleShotUploadQuery {
    #[serde(default)]
    replace_file_id: Option<String>,
}

fn parse_single_shot_replace_file_id(
    query: &SingleShotUploadQuery,
) -> Result<Option<Uuid>, AppError> {
    let Some(raw) = query.replace_file_id.as_deref() else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "Invalid `replace_file_id` query parameter.".to_string(),
        ));
    }
    Uuid::parse_str(trimmed)
        .map(Some)
        .map_err(|_| AppError::BadRequest("Invalid `replace_file_id` query parameter.".to_string()))
}

struct StagedSingleShotFile {
    filename: String,
    mime_type: String,
    staged: StagedUpload,
    _write_lock: Option<StoreLockGuard>,
}

struct ParsedSingleShotUpload {
    filename: String,
    mime_type: String,
    description: String,
    reason: String,
    staged: StagedUpload,
    _write_lock: Option<StoreLockGuard>,
}

async fn cleanup_uncommitted_encrypted_blob(blobs: &Arc<dyn BlobStore>, staged: &StagedUpload) {
    if let StagedUpload::Blob {
        blob_ref: blob_ref @ BlobRef::StoreV1 { .. },
        ..
    } = staged
    {
        let _ = blobs.delete(blob_ref).await;
    }
}

async fn parse_and_stage_single_shot_multipart(
    blobs: &Arc<dyn BlobStore>,
    registry: Option<&Arc<StoreRegistry>>,
    strict_mime_allowlist: bool,
    mut multipart: Multipart,
    max_bytes: u64,
) -> Result<ParsedSingleShotUpload, AppError> {
    let mut field_count: usize = 0;
    let mut description_opt: Option<String> = None;
    let mut reason_opt: Option<String> = None;
    let mut staged_file: Option<StagedSingleShotFile> = None;

    let loop_res: Result<(), AppError> = async {
        loop {
            let next_field = match multipart.next_field().await {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(err) => return Err(map_multipart_error(err, max_bytes)),
            };

            field_count += 1;
            if field_count > MAX_SINGLE_SHOT_FIELDS {
                return Err(AppError::BadRequest(format!(
                    "Too many multipart fields in upload (maximum {MAX_SINGLE_SHOT_FIELDS})."
                )));
            }

            let Some(field_name) = next_field
                .name()
                .filter(|n| !n.is_empty())
                .map(str::to_string)
            else {
                return Err(AppError::BadRequest(
                    "Malformed multipart field: missing field name.".to_string(),
                ));
            };

            match field_name.as_str() {
                "description" => {
                    if description_opt.is_some() {
                        return Err(AppError::BadRequest(
                            "Duplicate description field in upload.".to_string(),
                        ));
                    }
                    let text = read_bounded_multipart_text_field(
                        next_field,
                        "description",
                        MAX_SINGLE_SHOT_TEXT_FIELD_BYTES,
                        max_bytes,
                    )
                    .await?;
                    let trimmed: String = text.trim().chars().take(MAX_DESCRIPTION_CHARS).collect();
                    description_opt = Some(trimmed);
                }
                "reason" => {
                    if reason_opt.is_some() {
                        return Err(AppError::BadRequest(
                            "Duplicate reason field in upload.".to_string(),
                        ));
                    }
                    let text = read_bounded_multipart_text_field(
                        next_field,
                        "reason",
                        MAX_SINGLE_SHOT_TEXT_FIELD_BYTES,
                        max_bytes,
                    )
                    .await?;
                    let trimmed: String = text
                        .trim()
                        .chars()
                        .take(MAX_SINGLE_SHOT_REASON_CHARS)
                        .collect();
                    reason_opt = Some(trimmed);
                }
                "file" => {
                    if staged_file.is_some() {
                        return Err(AppError::BadRequest(
                            "Only one file may be uploaded per request.".to_string(),
                        ));
                    }

                    let raw_filename = next_field.file_name().unwrap_or("").to_string();
                    let _ = extract_and_validate_filename(&raw_filename)?;
                    let declared_mime = next_field.content_type().map(str::to_string);
                    let mut field = next_field;

                    // Accumulate >= 12 bytes across fragmented chunks to sniff magic bytes
                    // and enforce the exact `max_bytes` cap before staging.
                    let (prefix, hit_eof) =
                        read_multipart_file_prefix(&mut field, 12, max_bytes).await?;

                    if prefix.is_empty() {
                        return Err(AppError::BadRequest("Uploaded file is empty.".to_string()));
                    }

                    let (filename, mime_type) = resolve_and_enforce_upload_policy(
                        &raw_filename,
                        declared_mime.as_deref(),
                        &prefix,
                        strict_mime_allowlist,
                    )?;

                    let write_lock = match registry {
                        Some(reg) => reg.acquire_default_write_lock().await?,
                        None => None,
                    };

                    // Always pass `inline_threshold = None` so Console single-shot uploads
                    // bypass `inline_threshold_bytes` (RFC 0008 Section 6.4).
                    let staged =
                        stage_multipart_file_field(blobs, prefix, hit_eof, field, None, max_bytes)
                            .await?;

                    staged_file = Some(StagedSingleShotFile {
                        filename,
                        mime_type,
                        staged,
                        _write_lock: write_lock,
                    });
                }
                _ => {
                    return Err(AppError::BadRequest(
                        "Unexpected form field in upload.".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
    .await;

    if let Err(err) = loop_res {
        if let Some(ref staged) = staged_file {
            cleanup_uncommitted_encrypted_blob(blobs, &staged.staged).await;
        }
        return Err(err);
    }

    let Some(file) = staged_file else {
        return Err(AppError::BadRequest(
            "No file was included in the upload.".to_string(),
        ));
    };

    let description = description_opt.unwrap_or_default();
    let reason = reason_opt
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_SINGLE_SHOT_UPLOAD_REASON.to_string());

    Ok(ParsedSingleShotUpload {
        filename: file.filename,
        mime_type: file.mime_type,
        description,
        reason,
        staged: file.staged,
        _write_lock: file._write_lock,
    })
}

async fn run_commit_holding_write_lock<F, T>(
    write_lock: Option<StoreLockGuard>,
    commit_fut: F,
) -> Result<T, AppError>
where
    F: std::future::Future<Output = Result<T, AppError>> + Send + 'static,
    T: Send + 'static,
{
    // Spawn the commit future together with the shared `.maintenance.lock` guard onto an
    // independent Tokio task. If the outer HTTP handler future is dropped mid-COMMIT (for
    // example by `single_shot_timeout_middleware` or a client disconnect), dropping the
    // `JoinHandle` detaches the task instead of cancelling it, so the shared write lock stays
    // held until PostgreSQL finishes committing or rolling back and is released cleanly once
    // the inner future returns.
    tokio::spawn(async move {
        let _write_lock = write_lock;
        let result = commit_fut.await;
        drop(_write_lock);
        result
    })
    .await
    .map_err(|err| AppError::Internal(err.into()))?
}

async fn commit_single_shot_upload(
    pools: DbPools,
    write_ctx: TxContext,
    item_id: Uuid,
    replace_file_id: Option<Uuid>,
    parsed: ParsedSingleShotUpload,
) -> Result<UploadedFileResult, AppError> {
    // Intentionally do NOT delete `parsed.staged` on `commit_staged_upload` errors:
    // a lost PostgreSQL commit acknowledgement returns through the same error path
    // as a rollback, so eager deletion could destroy live ciphertext referenced by a
    // committed `vault.files` row. Reference-aware GC reclaims genuinely uncommitted
    // blobs (matching `lifecontext-files/src/routes.rs`).
    let ParsedSingleShotUpload {
        filename,
        mime_type,
        description,
        reason: _,
        staged,
        _write_lock,
    } = parsed;

    run_commit_holding_write_lock(_write_lock, async move {
        commit_staged_upload(
            &pools,
            &write_ctx,
            CommitUploadParams {
                item_id,
                filename,
                description,
                mime_type,
                allow_db_mime_autodetect: false,
                replace_file_id,
            },
            staged,
        )
        .await
    })
    .await
}

/// `POST /api/content/items/{id}/files`:
/// Single-shot streaming attachment upload fallback for writable stores (RFC 0008 Section 6.4).
pub(crate) async fn post_api_content_item_file_upload(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    query: Result<Query<SingleShotUploadQuery>, QueryRejection>,
    headers: HeaderMap,
    multipart: Result<Multipart, MultipartRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let query = parse_query(query)?;
    let replace_file_id = match parse_single_shot_replace_file_id(&query) {
        Ok(id) => id,
        Err(err) => return Ok(console_multipart_err(err)),
    };

    if !state
        .config
        .files
        .default_store_config()
        .is_some_and(|s| s.is_writable())
    {
        return Ok(console_multipart_err(AppError::Forbidden(
            "Attachment uploads are disabled because the default blob store is read-only."
                .to_string(),
        )));
    }

    // Run item write authorization (`my_item_access >= 2`, vault privilege, not archived)
    // AND replacement preflight (`ReplaceMissingBehavior::Conflict`) BEFORE reading any body bytes.
    let preflight_ctx = ui_ro_tx(&state, session.user_id);
    if let Err(err) = state
        .pools
        .with_user_tx(&preflight_ctx, move |tx| {
            Box::pin(async move {
                let _ = verify_upload_preflight(
                    tx,
                    item_id,
                    replace_file_id,
                    ReplaceMissingBehavior::Conflict,
                )
                .await?;
                Ok(())
            })
        })
        .await
    {
        return Ok(console_multipart_err(err));
    }

    let max_bytes = state.config.files.max_blob_bytes;
    let multipart = match multipart {
        Ok(mp) => mp,
        Err(rej) => {
            return Ok(console_multipart_err(map_multipart_rejection(
                rej, max_bytes,
            )));
        }
    };

    let _permit = match tokio::time::timeout(
        TRANSFER_SEMAPHORE_WAIT,
        state.transfer_semaphore.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(permit)) => permit,
        Ok(Err(_)) => {
            return Ok(console_multipart_err(AppError::ServiceUnavailable(
                "Server is shutting down.".to_string(),
            )));
        }
        Err(_) => {
            return Ok(console_multipart_err(AppError::ServiceUnavailable(
                "Too many concurrent file transfers; please retry shortly.".to_string(),
            )));
        }
    };

    let parsed = match parse_and_stage_single_shot_multipart(
        &state.blobs,
        state.multipart.registry(),
        state.config.files.multipart_strict_mime_allowlist,
        multipart,
        max_bytes,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return Ok(console_multipart_err(err)),
    };

    let write_ctx = TxContext::read_write(
        session.user_id,
        EffectiveScopes::console_full(),
        AUDIT_ACTOR_UI.to_string(),
        Some(parsed.reason.clone()),
        state.pools.file_statement_timeout_ms(),
    );

    let result = match commit_single_shot_upload(
        state.pools.clone(),
        write_ctx,
        item_id,
        replace_file_id,
        parsed,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => return Ok(console_multipart_err(err)),
    };

    tracing::info!(
        file_id = %result.file_id,
        item_id = %result.item_id,
        db_role = %session.db_role,
        mime_type = %result.mime_type,
        size_bytes = result.size_bytes,
        storage = ?result.storage,
        "uploaded single-shot attachment via web console"
    );

    Ok(api_json(StatusCode::CREATED, &result))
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
        let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some(&blob_uri));
        assert!(dl);
        assert_eq!(blob_ref.as_ref().map(BlobRef::to_uri), Some(blob_uri));
        assert_eq!(pub_uri, None);

        let store_uri = format!("store:myb2/v1/{}", Uuid::now_v7());
        let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some(&store_uri));
        assert!(dl);
        assert_eq!(blob_ref.as_ref().map(BlobRef::to_uri), Some(store_uri));
        assert_eq!(pub_uri, None);

        let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some("store:malformed/bad"));
        assert!(!dl);
        assert_eq!(blob_ref, None);
        assert_eq!(pub_uri, None);

        let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some("blob:sha256/nothex"));
        assert!(!dl);
        assert_eq!(blob_ref, None);
        assert_eq!(pub_uri, None);

        let (dl, blob_ref, pub_uri) = classify_file_for_ui(true, None);
        assert!(dl);
        assert_eq!(blob_ref, None);
        assert_eq!(pub_uri, None);

        let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some("paperless:doc/142"));
        assert!(!dl);
        assert_eq!(blob_ref, None);
        assert_eq!(pub_uri.as_deref(), Some("paperless:doc/142"));

        let (dl, blob_ref, pub_uri) = classify_file_for_ui(false, Some("immich:asset/1234"));
        assert!(!dl);
        assert_eq!(blob_ref, None);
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
            None,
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
        apply_content_file_headers(&mut h_spoof, "fake.pdf", &mime, disp, 40, false, None);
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
        apply_content_file_headers(&mut h_pdf, "scan.pdf", &mime_pdf, disp_pdf, 100, true, None);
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
        apply_content_file_headers(
            &mut h_png,
            "photo.png",
            &mime_png,
            disp_png,
            100,
            true,
            None,
        );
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
    fn content_file_etag_revalidation_and_headers() -> anyhow::Result<()> {
        let sha = "a".repeat(64);
        let etag_inline = build_content_file_etag(&sha, true).context("expected inline etag")?;
        let etag_dl = build_content_file_etag(&sha, false).context("expected dl etag")?;
        assert_eq!(etag_inline, format!("\"sha256:{sha}-inline\""));
        assert_eq!(etag_dl, format!("\"sha256:{sha}-dl\""));
        assert_ne!(etag_inline, etag_dl);
        assert!(build_content_file_etag("", true).is_none());
        assert!(build_content_file_etag("not-a-sha256", true).is_none());

        // If-None-Match matching: exact, weak prefix, comma list, wildcard, mismatch.
        for (hdr, expected) in [
            (etag_inline.as_str(), true),
            (&format!("W/{etag_inline}"), true),
            (&format!("\"other\", {etag_inline}, \"third\""), true),
            ("*", true),
            (etag_dl.as_str(), false),
            ("\"different\"", false),
        ] {
            let mut req_h = HeaderMap::new();
            req_h.insert(header::IF_NONE_MATCH, HeaderValue::from_str(hdr)?);
            assert_eq!(
                if_none_match_matches(&req_h, &etag_inline),
                expected,
                "If-None-Match={hdr}"
            );
        }

        // 200 headers with ETag use `private, no-cache` + `Vary: Cookie`.
        let mut ok_h = HeaderMap::new();
        apply_content_file_headers(
            &mut ok_h,
            "passport.jpg",
            "image/jpeg",
            ContentFileDisposition::InlineImage("image/jpeg"),
            4096,
            true,
            Some(&etag_inline),
        );
        assert_eq!(
            ok_h.get(header::ETAG).context("missing etag")?,
            etag_inline.as_str()
        );
        assert_eq!(
            ok_h.get(header::CACHE_CONTROL)
                .context("missing cache-control")?,
            "private, no-cache"
        );
        assert_eq!(ok_h.get(header::VARY).context("missing vary")?, "Cookie");
        assert!(ok_h.get(header::PRAGMA).is_none());

        // 304 headers preserve ETag, Cache-Control, Vary, and security headers.
        let mut nm_h = HeaderMap::new();
        apply_content_file_not_modified_headers(&mut nm_h, &etag_inline);
        assert_eq!(
            nm_h.get(header::ETAG).context("missing 304 etag")?,
            etag_inline.as_str()
        );
        assert_eq!(
            nm_h.get(header::CACHE_CONTROL)
                .context("missing 304 cache-control")?,
            "private, no-cache"
        );
        assert_eq!(
            nm_h.get(header::VARY).context("missing 304 vary")?,
            "Cookie"
        );
        assert_eq!(
            nm_h.get(header::X_CONTENT_TYPE_OPTIONS)
                .context("missing nosniff")?,
            "nosniff"
        );
        assert_eq!(
            nm_h.get(HEADER_CORP).context("missing corp")?,
            "same-origin"
        );
        Ok(())
    }

    #[tokio::test]
    async fn read_sniff_prefix_preserves_exact_stream_bytes_for_all_lengths() -> anyhow::Result<()>
    {
        for payload in [
            Vec::new(),
            b"short".to_vec(),
            b"0123456789abcdef".to_vec(),
            b"%PDF-1.7\nfull payload longer than sixteen bytes!".to_vec(),
        ] {
            let mut reader = Cursor::new(payload.clone());
            let prefix = read_sniff_prefix(&mut reader).await?;
            assert_eq!(prefix.len(), payload.len().min(16));
            let mut combined = Cursor::new(prefix).chain(reader);
            let mut reconstructed = Vec::new();
            combined.read_to_end(&mut reconstructed).await?;
            assert_eq!(reconstructed, payload);
        }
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

    #[test]
    fn single_shot_body_limit_and_query_parsing() -> anyhow::Result<()> {
        assert_eq!(single_shot_body_limit(1024), 1024 + 256 * 1024);
        assert_eq!(single_shot_body_limit(0), 256 * 1024);
        assert_eq!(single_shot_body_limit(u64::MAX), usize::MAX);

        let empty_q = SingleShotUploadQuery::default();
        assert_eq!(parse_single_shot_replace_file_id(&empty_q)?, None);

        let target = Uuid::now_v7();
        let valid_q = SingleShotUploadQuery {
            replace_file_id: Some(format!("  {target}  ")),
        };
        assert_eq!(parse_single_shot_replace_file_id(&valid_q)?, Some(target));

        for bad in ["", "   ", "not-a-uuid"] {
            let Err(err) = parse_single_shot_replace_file_id(&SingleShotUploadQuery {
                replace_file_id: Some(bad.to_string()),
            }) else {
                anyhow::bail!("invalid replace_file_id `{bad}` must fail");
            };
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        }

        // Unknown query parameter rejected by deny_unknown_fields.
        let unknown_res: Result<SingleShotUploadQuery, _> =
            serde_json::from_str(r#"{"replace_file_id":null,"extra":"nope"}"#);
        assert!(unknown_res.is_err());

        Ok(())
    }

    #[test]
    fn single_shot_mime_and_filename_policy_matches_multipart_contract() -> anyhow::Result<()> {
        let pdf_prefix = b"%PDF-1.4\n1 0 obj\n";
        let png_prefix: &[u8] = &[
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
        ];
        let text_prefix = b"hello plain text attachment";

        // Empty / traversal-only filenames fail closed with 400.
        for bad in ["", "   ", "../..", "..."] {
            let Err(err) = resolve_and_enforce_upload_policy(bad, None, pdf_prefix, false) else {
                anyhow::bail!("bad filename `{bad}` must fail");
            };
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        }

        // Non-strict mode: upgrades octet-stream PDF and enforces safe extension.
        let (name, mime) = resolve_and_enforce_upload_policy(
            "../../evil.html",
            Some("application/octet-stream"),
            pdf_prefix,
            false,
        )?;
        assert_eq!(mime, "application/pdf");
        assert_eq!(name, "evil.html.pdf");

        // Non-strict mode: allows text/plain and arbitrary valid MIME types.
        let (txt_name, txt_mime) =
            resolve_and_enforce_upload_policy("notes.txt", Some("text/plain"), text_prefix, false)?;
        assert_eq!(txt_name, "notes.txt");
        assert_eq!(txt_mime, "text/plain");

        // Malformed declared MIME fails with 400.
        let Err(bad_mime) =
            resolve_and_enforce_upload_policy("notes.txt", Some("not a mime"), text_prefix, false)
        else {
            anyhow::bail!("malformed MIME must fail");
        };
        assert_eq!(bad_mime.status_code(), StatusCode::BAD_REQUEST);

        // Strict mode: accepts real PDF / PNG when sniffed matches resolved.
        let (strict_pdf_name, strict_pdf_mime) = resolve_and_enforce_upload_policy(
            "scan.pdf",
            Some("application/pdf"),
            pdf_prefix,
            true,
        )?;
        assert_eq!(strict_pdf_name, "scan.pdf");
        assert_eq!(strict_pdf_mime, "application/pdf");

        let (strict_png_name, strict_png_mime) =
            resolve_and_enforce_upload_policy("photo.png", None, png_prefix, true)?;
        assert_eq!(strict_png_name, "photo.png");
        assert_eq!(strict_png_mime, "image/png");

        // Strict mode: rejects text/plain, spoofed PDF header, and declared/sniffed mismatch with 415.
        for (raw_name, declared, bytes) in [
            ("notes.txt", Some("text/plain"), text_prefix.as_slice()),
            ("fake.pdf", Some("application/pdf"), text_prefix.as_slice()),
            ("mismatch.png", Some("image/png"), pdf_prefix.as_slice()),
        ] {
            let Err(err) = resolve_and_enforce_upload_policy(raw_name, declared, bytes, true)
            else {
                anyhow::bail!("strict MIME mismatch `{raw_name}` must fail");
            };
            assert_eq!(err.status_code(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }

        Ok(())
    }

    type MultipartPartSpec<'a> = (&'a str, Option<&'a str>, Option<&'a str>, &'a [u8]);

    fn build_multipart_body(boundary: &str, parts: &[MultipartPartSpec<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, filename, content_type, data) in parts {
            out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            match filename {
                Some(fname) => out.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"{name}\"; filename=\"{fname}\"\r\n"
                    )
                    .as_bytes(),
                ),
                None => out.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n").as_bytes(),
                ),
            }
            if let Some(ct) = content_type {
                out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
            }
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(data);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        out
    }

    #[derive(Clone)]
    struct SingleShotTestHarness {
        blobs: Arc<dyn BlobStore>,
        registry: Option<Arc<StoreRegistry>>,
        max_bytes: u64,
        strict_mime: bool,
        captured: Option<Arc<tokio::sync::Mutex<Option<ParsedSingleShotUpload>>>>,
    }

    fn single_shot_test_router(harness: SingleShotTestHarness) -> axum::Router {
        use axum::Router;
        use axum::extract::DefaultBodyLimit;
        use axum::routing::post;

        async fn upload_handler(
            State(st): State<SingleShotTestHarness>,
            multipart: Result<Multipart, MultipartRejection>,
        ) -> Response {
            let multipart = match multipart {
                Ok(mp) => mp,
                Err(rej) => {
                    return console_multipart_err(map_multipart_rejection(rej, st.max_bytes));
                }
            };
            match parse_and_stage_single_shot_multipart(
                &st.blobs,
                st.registry.as_ref(),
                st.strict_mime,
                multipart,
                st.max_bytes,
            )
            .await
            {
                Ok(parsed) => {
                    if let Some(slot) = &st.captured {
                        *slot.lock().await = Some(parsed);
                        return StatusCode::CREATED.into_response();
                    }
                    let (blob_ref_uri, sha256, size_bytes) = match parsed.staged {
                        StagedUpload::Blob {
                            blob_ref,
                            sha256_hex,
                            size_bytes,
                        } => (blob_ref.to_uri(), sha256_hex, size_bytes),
                        StagedUpload::Inline { .. } => {
                            return console_multipart_err(AppError::Internal(anyhow::anyhow!(
                                "single-shot upload must never stage inline"
                            )));
                        }
                    };
                    api_json(
                        StatusCode::CREATED,
                        &serde_json::json!({
                            "filename": parsed.filename,
                            "mime_type": parsed.mime_type,
                            "description": parsed.description,
                            "reason": parsed.reason,
                            "uri": blob_ref_uri,
                            "sha256": sha256,
                            "size_bytes": size_bytes,
                        }),
                    )
                }
                Err(err) => console_multipart_err(err),
            }
        }

        let limit = single_shot_body_limit(harness.max_bytes);
        Router::new()
            .route("/upload", post(upload_handler))
            .layer(DefaultBodyLimit::max(limit))
            .with_state(harness)
    }

    async fn post_multipart(
        app: &axum::Router,
        content_type: &str,
        body: Body,
    ) -> anyhow::Result<Response> {
        use tower::ServiceExt as _;

        Ok(app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(Method::POST)
                    .uri("/upload")
                    .header(header::CONTENT_TYPE, content_type)
                    .body(body)?,
            )
            .await?)
    }

    #[tokio::test]
    async fn single_shot_multipart_hygiene_limits_and_fragmented_prefix_replay()
    -> anyhow::Result<()> {
        use axum::body::to_bytes;
        use lifecontext_files::LocalFsBlobStore;
        use lifecontext_files::test_helpers::TestTempDir;
        use tokio::io::AsyncWriteExt as _;

        let tmp_dir = TestTempDir::new("console-ss")?;
        let blobs: Arc<dyn BlobStore> =
            Arc::new(LocalFsBlobStore::open(tmp_dir.path().to_path_buf())?);
        let max_bytes: u64 = 256;
        let app = single_shot_test_router(SingleShotTestHarness {
            blobs: blobs.clone(),
            registry: None,
            max_bytes,
            strict_mime: false,
            captured: None,
        });

        let boundary = "----lc-test-boundary";
        let ct = format!("multipart/form-data; boundary={boundary}");

        // 1. Fragmented 2-byte chunks across the 12-byte sniffing boundary replay prefix exactly once.
        let pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n".to_vec();
        let valid_body = build_multipart_body(
            boundary,
            &[
                ("description", None, None, b"  Passport scan  "),
                (
                    "file",
                    Some("passport.html"),
                    Some("application/octet-stream"),
                    &pdf_bytes,
                ),
                ("reason", None, None, b"Upload from console"),
            ],
        );
        let (mut writer, reader) = tokio::io::duplex(64);
        let body_clone = valid_body.clone();
        tokio::spawn(async move {
            for chunk in body_clone.chunks(2) {
                if writer.write_all(chunk).await.is_err() {
                    break;
                }
            }
        });
        let frag_resp = post_multipart(
            &app,
            &ct,
            Body::from_stream(ReaderStream::with_capacity(reader, 2)),
        )
        .await?;
        assert_eq!(frag_resp.status(), StatusCode::CREATED);
        crate::routes::assert_no_store_headers(frag_resp.headers());
        let frag_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(frag_resp.into_body(), 8192).await?)?;
        assert_eq!(frag_json["filename"], "passport.html.pdf");
        assert_eq!(frag_json["mime_type"], "application/pdf");
        assert_eq!(frag_json["description"], "Passport scan");
        assert_eq!(frag_json["reason"], "Upload from console");
        assert_eq!(frag_json["size_bytes"], pdf_bytes.len() as u64);

        let uri = frag_json["uri"]
            .as_str()
            .context("uri string must be present")?;
        let blob_ref = BlobRef::parse_uri(uri).context("valid blob ref")?;
        let mut opened = blobs.open_range(&blob_ref, 0, None, None, None).await?;
        let mut read_back = Vec::new();
        opened.reader.read_to_end(&mut read_back).await?;
        assert_eq!(read_back, pdf_bytes);

        // 2. Non-multipart Content-Type (MultipartRejection) returns 400 Console JSON error payload.
        let rej_resp = post_multipart(&app, "application/json", Body::from("{}")).await?;
        assert_eq!(rej_resp.status(), StatusCode::BAD_REQUEST);
        crate::routes::assert_no_store_headers(rej_resp.headers());
        let rej_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(rej_resp.into_body(), 4096).await?)?;
        assert!(rej_json["error"]["message"].as_str().is_some());
        assert!(rej_json["error"]["code"].as_str().is_some());

        // 3. Stream overflow (max_bytes + 1 = 257 bytes, well under DefaultBodyLimit) -> 413.
        let mut over_file = b"%PDF-1.4\n".to_vec();
        over_file.resize((max_bytes + 1) as usize, b'A');
        let over_stream_body = build_multipart_body(
            boundary,
            &[("file", Some("big.pdf"), Some("application/pdf"), &over_file)],
        );
        let over_stream_resp = post_multipart(&app, &ct, Body::from(over_stream_body)).await?;
        assert_eq!(over_stream_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let over_stream_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(over_stream_resp.into_body(), 4096).await?)?;
        assert!(over_stream_json["error"]["message"].as_str().is_some());
        assert!(over_stream_json["error"]["code"].as_str().is_some());

        // 4. Bounded DefaultBodyLimit overflow (body > max_bytes + 256 KiB via framing/preamble) -> 413.
        let mut huge_framing = vec![b'P'; single_shot_body_limit(max_bytes) + 1024];
        huge_framing.extend_from_slice(b"\r\n");
        huge_framing.extend_from_slice(&valid_body);
        let over_limit_resp = post_multipart(&app, &ct, Body::from(huge_framing)).await?;
        assert_eq!(over_limit_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let over_limit_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(over_limit_resp.into_body(), 4096).await?)?;
        assert!(over_limit_json["error"]["message"].as_str().is_some());
        assert!(over_limit_json["error"]["code"].as_str().is_some());

        // 5. Strict field hygiene rejections (400 Bad Request, or 413 for oversized text fields).
        let oversize_text = vec![b'x'; MAX_SINGLE_SHOT_TEXT_FIELD_BYTES + 1];
        let bad_cases: Vec<(&str, StatusCode, Vec<u8>)> = vec![
            (
                "0-byte file",
                StatusCode::BAD_REQUEST,
                build_multipart_body(boundary, &[("file", Some("empty.pdf"), None, b"")]),
            ),
            (
                "missing file field",
                StatusCode::BAD_REQUEST,
                build_multipart_body(boundary, &[("description", None, None, b"only desc")]),
            ),
            (
                "unknown field before file",
                StatusCode::BAD_REQUEST,
                build_multipart_body(
                    boundary,
                    &[
                        ("extra", None, None, b"nope"),
                        ("file", Some("a.pdf"), None, &pdf_bytes),
                    ],
                ),
            ),
            (
                "unknown field after file",
                StatusCode::BAD_REQUEST,
                build_multipart_body(
                    boundary,
                    &[
                        ("file", Some("a.pdf"), None, &pdf_bytes),
                        ("extra", None, None, b"nope"),
                    ],
                ),
            ),
            (
                "duplicate file",
                StatusCode::BAD_REQUEST,
                build_multipart_body(
                    boundary,
                    &[
                        ("file", Some("a.pdf"), None, &pdf_bytes),
                        ("file", Some("b.pdf"), None, &pdf_bytes),
                    ],
                ),
            ),
            (
                "duplicate description",
                StatusCode::BAD_REQUEST,
                build_multipart_body(
                    boundary,
                    &[
                        ("description", None, None, b"one"),
                        ("description", None, None, b"two"),
                        ("file", Some("a.pdf"), None, &pdf_bytes),
                    ],
                ),
            ),
            (
                "duplicate reason",
                StatusCode::BAD_REQUEST,
                build_multipart_body(
                    boundary,
                    &[
                        ("reason", None, None, b"one"),
                        ("reason", None, None, b"two"),
                        ("file", Some("a.pdf"), None, &pdf_bytes),
                    ],
                ),
            ),
            (
                "description > 4 KiB",
                StatusCode::PAYLOAD_TOO_LARGE,
                build_multipart_body(
                    boundary,
                    &[
                        ("description", None, None, &oversize_text),
                        ("file", Some("a.pdf"), None, &pdf_bytes),
                    ],
                ),
            ),
            (
                "reason > 4 KiB",
                StatusCode::PAYLOAD_TOO_LARGE,
                build_multipart_body(
                    boundary,
                    &[
                        ("reason", None, None, &oversize_text),
                        ("file", Some("a.pdf"), None, &pdf_bytes),
                    ],
                ),
            ),
            (
                "description as file upload",
                StatusCode::BAD_REQUEST,
                build_multipart_body(
                    boundary,
                    &[
                        ("description", Some("d.txt"), None, b"hello"),
                        ("file", Some("a.pdf"), None, &pdf_bytes),
                    ],
                ),
            ),
            (
                "missing field name",
                StatusCode::BAD_REQUEST,
                build_multipart_body(
                    boundary,
                    &[
                        ("", None, None, b"bad"),
                        ("file", Some("a.pdf"), None, &pdf_bytes),
                    ],
                ),
            ),
            (
                "> 4 fields",
                StatusCode::BAD_REQUEST,
                build_multipart_body(
                    boundary,
                    &[
                        ("description", None, None, b"a"),
                        ("reason", None, None, b"b"),
                        ("file", Some("a.pdf"), None, &pdf_bytes),
                        ("x1", None, None, b"1"),
                        ("x2", None, None, b"2"),
                    ],
                ),
            ),
            (
                "missing filename on file field",
                StatusCode::BAD_REQUEST,
                build_multipart_body(boundary, &[("file", None, None, &pdf_bytes)]),
            ),
        ];

        for (label, expected_status, body) in bad_cases {
            let resp = post_multipart(&app, &ct, Body::from(body)).await?;
            assert_eq!(
                resp.status(),
                expected_status,
                "case `{label}` must return {expected_status}"
            );
            let json: serde_json::Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?;
            assert!(
                json["error"]["message"].as_str().is_some(),
                "case `{label}` must emit error.message"
            );
        }

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn single_shot_encrypted_local_store_write_lock_and_inline_bypass() -> anyhow::Result<()>
    {
        use std::collections::BTreeMap;

        use lifecontext_core::config::{Config, RecipientPolicy};
        use lifecontext_files::test_helpers::TestLocalEncFixture;
        use lifecontext_files::{LocalEncryptedBlobStore, MAINTENANCE_LOCK_FILE, StoreRegistry};

        let fix =
            TestLocalEncFixture::open_new("console-enc", "local_enc", RecipientPolicy::PqRequired)
                .await?;
        let files_toml = format!(
            "[files]\n\
             default_store = \"local_enc\"\n\
             inline_threshold_bytes = 65536\n\
             max_blob_bytes = 1048576\n\
             multipart_strict_mime_allowlist = true\n\n\
             {}",
            fix.toml_block()
        );
        let files_cfg = Config::from_toml_files_only(&files_toml)?;
        assert_eq!(files_cfg.inline_threshold_bytes, 65_536);

        let store = Arc::new(
            LocalEncryptedBlobStore::open(
                fix.store_name.clone(),
                fix.config.clone(),
                &files_cfg,
                &fix.identities_raw,
            )
            .await?,
        );
        let mut local_enc_map = BTreeMap::new();
        local_enc_map.insert(fix.store_name.clone(), store);
        let registry = Arc::new(StoreRegistry::from_all_parts(
            fix.store_name.clone(),
            None,
            local_enc_map,
            BTreeMap::new(),
        )?);
        let blobs: Arc<dyn BlobStore> = registry.clone();

        let captured: Arc<tokio::sync::Mutex<Option<ParsedSingleShotUpload>>> =
            Arc::new(tokio::sync::Mutex::new(None));
        let app = single_shot_test_router(SingleShotTestHarness {
            blobs: blobs.clone(),
            registry: Some(registry),
            max_bytes: 1024 * 1024,
            strict_mime: true,
            captured: Some(captured.clone()),
        });

        let boundary = "----lc-enc-boundary";
        let ct = format!("multipart/form-data; boundary={boundary}");
        let secret_marker = b"TOP-SECRET-PASSPORT-PLAINTEXT-MARKER";
        let mut pdf_bytes = b"%PDF-1.4\n%".to_vec();
        pdf_bytes.extend_from_slice(secret_marker);
        pdf_bytes.extend_from_slice(b"\n%%EOF\n");

        // 1. Valid encrypted upload succeeds, bypasses inline_threshold_bytes, holds shared lock,
        //    writes ciphertext (never plaintext) to disk, and decrypts back identically.
        let body = build_multipart_body(
            boundary,
            &[(
                "file",
                Some("secret-doc.pdf"),
                Some("application/pdf"),
                &pdf_bytes,
            )],
        );
        let resp = post_multipart(&app, &ct, Body::from(body)).await?;
        assert_eq!(resp.status(), StatusCode::CREATED);

        let parsed = captured
            .lock()
            .await
            .take()
            .context("expected parsed encrypted upload")?;
        assert_eq!(parsed.filename, "secret-doc.pdf");
        assert_eq!(parsed.mime_type, "application/pdf");

        // Shared write lock MUST currently be held until dropped (exclusive try_lock fails).
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(fix.root.join(MAINTENANCE_LOCK_FILE))?;
        assert!(
            lock_file.try_lock().is_err(),
            "exclusive lock must be blocked while single-shot shared write lock is held"
        );

        let (blob_ref, blob_id) = match &parsed.staged {
            StagedUpload::Blob {
                blob_ref: br @ BlobRef::StoreV1 { store, blob_id },
                size_bytes,
                ..
            } => {
                assert_eq!(store.as_str(), "local_enc");
                assert_eq!(*size_bytes, pdf_bytes.len() as u64);
                (br.clone(), *blob_id)
            }
            other => anyhow::bail!(
                "expected encrypted StoreV1 blob bypassing inline_threshold_bytes, got {}",
                match other {
                    StagedUpload::Inline { .. } => "Inline",
                    StagedUpload::Blob { .. } => "non-StoreV1 Blob",
                }
            ),
        };

        // Ciphertext on disk must NOT contain plaintext marker.
        let (hh, jj) = blob_id.shard_components();
        let disk_path = fix
            .root
            .join("blobs")
            .join(hh)
            .join(jj)
            .join(blob_id.to_string());
        let raw_on_disk = std::fs::read(&disk_path)?;
        assert!(
            !raw_on_disk
                .windows(secret_marker.len())
                .any(|w| w == secret_marker),
            "on-disk encrypted blob must never contain plaintext"
        );

        // Authenticated readback decrypts to exact original plaintext.
        let mut opened = blobs.open_range(&blob_ref, 0, None, None, None).await?;
        let mut decrypted = Vec::new();
        opened.reader.read_to_end(&mut decrypted).await?;
        assert_eq!(decrypted, pdf_bytes);

        // Dropping parsed releases the shared write lock so exclusive maintenance lock succeeds.
        drop(parsed);
        lock_file
            .try_lock()
            .context("exclusive lock must succeed once shared write lock drops")?;
        drop(lock_file);

        // 2. Trailing unknown field after file must fail with 400 AND clean up the uncommitted
        //    encrypted blob so no orphan ciphertext remains in blobs/.
        let bad_trailing = build_multipart_body(
            boundary,
            &[
                (
                    "file",
                    Some("orphan-check.pdf"),
                    Some("application/pdf"),
                    &pdf_bytes,
                ),
                ("unexpected", None, None, b"boom"),
            ],
        );
        let bad_resp = post_multipart(&app, &ct, Body::from(bad_trailing)).await?;
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // Only the 1 committed test blob from step 1 should exist under blobs/.
        let mut blob_files = 0usize;
        for hh in std::fs::read_dir(fix.root.join("blobs"))? {
            let hh = hh?;
            if hh.file_type()?.is_dir() {
                for jj in std::fs::read_dir(hh.path())? {
                    let jj = jj?;
                    if jj.file_type()?.is_dir() {
                        for entry in std::fs::read_dir(jj.path())? {
                            if entry?.file_type()?.is_file() {
                                blob_files += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(
            blob_files, 1,
            "uncommitted encrypted blob must be cleaned up"
        );

        // 3. Failed `commit_staged_upload` (e.g. lost PG commit ACK or DB error) MUST NOT
        //    delete the staged `StoreV1` ciphertext blob, while still releasing the shared lock.
        let commit_err_body = build_multipart_body(
            boundary,
            &[(
                "file",
                Some("commit-ack-loss.pdf"),
                Some("application/pdf"),
                &pdf_bytes,
            )],
        );
        let commit_stage_resp = post_multipart(&app, &ct, Body::from(commit_err_body)).await?;
        assert_eq!(commit_stage_resp.status(), StatusCode::CREATED);

        let parsed_for_commit_err = captured
            .lock()
            .await
            .take()
            .context("expected staged encrypted upload for commit-error test")?;
        let commit_err_blob_ref = match &parsed_for_commit_err.staged {
            StagedUpload::Blob {
                blob_ref: br @ BlobRef::StoreV1 { .. },
                ..
            } => br.clone(),
            _ => anyhow::bail!("expected StoreV1 staged blob"),
        };

        let unreachable_pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://lifecontext_mcp:pw@127.0.0.1:1/context")?;
        let failing_pools =
            DbPools::from_pools(unreachable_pool.clone(), unreachable_pool, 5_000, 30_000);
        let write_ctx = TxContext::read_write(
            lifecontext_core::validated::UserId::from_non_nil(Uuid::now_v7())?,
            EffectiveScopes::console_full(),
            AUDIT_ACTOR_UI.to_string(),
            Some(parsed_for_commit_err.reason.clone()),
            30_000,
        );

        let commit_err = commit_single_shot_upload(
            failing_pools,
            write_ctx,
            Uuid::now_v7(),
            None,
            parsed_for_commit_err,
        )
        .await;
        assert!(
            commit_err.is_err(),
            "commit against unreachable pool must fail"
        );

        // The StoreV1 ciphertext MUST remain intact and decryptable after a commit error.
        let mut preserved_opened = blobs
            .open_range(&commit_err_blob_ref, 0, None, None, None)
            .await
            .context("StoreV1 blob must NOT be deleted when commit_staged_upload fails")?;
        let mut preserved_plaintext = Vec::new();
        preserved_opened
            .reader
            .read_to_end(&mut preserved_plaintext)
            .await?;
        assert_eq!(preserved_plaintext, pdf_bytes);

        // Shared write lock must be released once `commit_single_shot_upload` returns.
        let lock_file_after_err = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(fix.root.join(MAINTENANCE_LOCK_FILE))?;
        lock_file_after_err
            .try_lock()
            .context("exclusive lock must succeed after commit_single_shot_upload error")?;

        Ok(())
    }

    #[tokio::test]
    async fn single_shot_streaming_pump_aborts_immediately_when_blob_store_fails()
    -> anyhow::Result<()> {
        use std::pin::Pin;

        use axum::body::to_bytes;
        use lifecontext_core::types::{BlobError, BlobMeta, BlobPutResult};
        use lifecontext_files::BlobRangeStream;
        use tokio::io::{AsyncRead, AsyncWriteExt as _};

        struct FailAfterPrefixBlobStore {
            read_before_fail: bool,
        }

        impl BlobStore for FailAfterPrefixBlobStore {
            fn put<'a>(
                &'a self,
                mut reader: Pin<Box<dyn AsyncRead + Send + 'a>>,
                _max_bytes: u64,
            ) -> Pin<
                Box<dyn std::future::Future<Output = Result<BlobPutResult, BlobError>> + Send + 'a>,
            > {
                let read_before_fail = self.read_before_fail;
                Box::pin(async move {
                    if read_before_fail {
                        let mut buf = [0u8; 64];
                        let _ = reader.read(&mut buf).await;
                    }
                    drop(reader);
                    Err(BlobError::Internal(anyhow::anyhow!(
                        "simulated storage write failure (ENOSPC)"
                    )))
                })
            }

            fn open_range(
                &self,
                _blob_ref: &BlobRef,
                _offset: u64,
                _length: Option<u64>,
                _expected_size: Option<u64>,
                _expected_sha256: Option<&str>,
            ) -> Pin<
                Box<
                    dyn std::future::Future<Output = Result<BlobRangeStream, BlobError>>
                        + Send
                        + '_,
                >,
            > {
                Box::pin(async { Err(BlobError::NotFound("noop".into())) })
            }

            fn delete(
                &self,
                _blob_ref: &BlobRef,
            ) -> Pin<Box<dyn std::future::Future<Output = Result<bool, BlobError>> + Send + '_>>
            {
                Box::pin(async { Ok(false) })
            }

            fn stat(
                &self,
                _blob_ref: &BlobRef,
            ) -> Pin<
                Box<
                    dyn std::future::Future<Output = Result<Option<BlobMeta>, BlobError>>
                        + Send
                        + '_,
                >,
            > {
                Box::pin(async { Ok(None) })
            }
        }

        let boundary = "----lc-stalled-boundary";
        let ct = format!("multipart/form-data; boundary={boundary}");
        // Headers + 24 bytes of PDF data, WITHOUT closing boundary so `field.chunk()` stalls forever.
        let initial_part = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"stalled.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.4\n1 0 obj\n<< >>\n"
        );

        for read_before_fail in [false, true] {
            let blobs: Arc<dyn BlobStore> = Arc::new(FailAfterPrefixBlobStore { read_before_fail });
            let app = single_shot_test_router(SingleShotTestHarness {
                blobs,
                registry: None,
                max_bytes: 1024 * 1024,
                strict_mime: false,
                captured: None,
            });

            let (mut writer, reader) = tokio::io::duplex(1024);
            writer.write_all(initial_part.as_bytes()).await?;
            // Keep `writer` alive so the body stream never reaches EOF while awaiting the handler.
            let _keep_stream_open = writer;

            let resp = tokio::time::timeout(
                Duration::from_secs(2),
                post_multipart(
                    &app,
                    &ct,
                    Body::from_stream(ReaderStream::with_capacity(reader, 64)),
                ),
            )
            .await
            .context(
                "streaming pump must stop immediately when blob store fails instead of hanging",
            )??;
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let err_json: serde_json::Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await?)?;
            assert!(err_json["error"]["message"].as_str().is_some());
        }

        Ok(())
    }

    #[tokio::test]
    async fn single_shot_error_payload_contracts() -> anyhow::Result<()> {
        use axum::body::to_bytes;

        // Error responses match parseMultipartErrorPayload (`error.message` + `error.code`)
        // and carry strict security headers (plus Retry-After on 503).
        for (err, expected_status) in [
            (
                AppError::BadRequest("bad field".into()),
                StatusCode::BAD_REQUEST,
            ),
            (
                AppError::Forbidden("no write".into()),
                StatusCode::FORBIDDEN,
            ),
            (AppError::NotFound("no item".into()), StatusCode::NOT_FOUND),
            (
                AppError::Conflict("replace gone".into()),
                StatusCode::CONFLICT,
            ),
            (
                AppError::PayloadTooLarge("too big".into()),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                AppError::UnsupportedMediaType("bad mime".into()),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                AppError::ServiceUnavailable("busy".into()),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ] {
            let err_resp = console_multipart_err(err);
            assert_eq!(err_resp.status(), expected_status);
            crate::routes::assert_no_store_headers(err_resp.headers());
            if expected_status == StatusCode::SERVICE_UNAVAILABLE {
                assert_eq!(
                    err_resp
                        .headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok()),
                    Some("5")
                );
            }
            let err_json: serde_json::Value =
                serde_json::from_slice(&to_bytes(err_resp.into_body(), 4096).await?)?;
            assert!(err_json["error"]["message"].as_str().is_some());
            assert!(err_json["error"]["code"].as_str().is_some());
        }

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn single_shot_commit_timeout_retains_write_lock_until_inner_commit_completes()
    -> anyhow::Result<()> {
        use std::collections::BTreeMap;

        use axum::Router;
        use axum::middleware;
        use axum::routing::post;
        use lifecontext_core::config::{Config, RecipientPolicy};
        use lifecontext_files::test_helpers::TestLocalEncFixture;
        use lifecontext_files::{LocalEncryptedBlobStore, MAINTENANCE_LOCK_FILE, StoreRegistry};
        use tower::ServiceExt as _;

        let fix = TestLocalEncFixture::open_new(
            "console-lock-handoff",
            "local_enc",
            RecipientPolicy::PqRequired,
        )
        .await?;
        let files_toml = format!(
            "[files]\n\
             default_store = \"local_enc\"\n\
             inline_threshold_bytes = 0\n\
             max_blob_bytes = 1048576\n\n\
             {}",
            fix.toml_block()
        );
        let files_cfg = Config::from_toml_files_only(&files_toml)?;
        let store = Arc::new(
            LocalEncryptedBlobStore::open(
                fix.store_name.clone(),
                fix.config.clone(),
                &files_cfg,
                &fix.identities_raw,
            )
            .await?,
        );
        let mut local_enc_map = BTreeMap::new();
        local_enc_map.insert(fix.store_name.clone(), store);
        let registry = Arc::new(StoreRegistry::from_all_parts(
            fix.store_name.clone(),
            None,
            local_enc_map,
            BTreeMap::new(),
        )?);

        let (commit_started_tx, commit_started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_commit_tx, release_commit_rx) = tokio::sync::oneshot::channel::<()>();
        let (commit_done_tx, commit_done_rx) = tokio::sync::oneshot::channel::<()>();

        let channels = Arc::new(tokio::sync::Mutex::new(Some((
            commit_started_tx,
            release_commit_rx,
            commit_done_tx,
        ))));

        let app = Router::new()
            .route(
                "/commit",
                post(move || {
                    let registry = registry.clone();
                    let channels = channels.clone();
                    async move {
                        let Ok(write_lock) = registry.acquire_default_write_lock().await else {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                        };
                        let Some((started_tx, release_rx, done_tx)) = channels.lock().await.take()
                        else {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                        };
                        let _ = run_commit_holding_write_lock(write_lock, async move {
                            let _ = started_tx.send(());
                            let _ = release_rx.await;
                            let _ = done_tx.send(());
                            Ok(())
                        })
                        .await;
                        StatusCode::CREATED.into_response()
                    }
                }),
            )
            .layer(middleware::from_fn_with_state(
                Duration::from_millis(30),
                crate::routes::single_shot_timeout_middleware,
            ));

        let resp_fut = app.oneshot(
            axum::http::Request::builder()
                .method(Method::POST)
                .uri("/commit")
                .body(Body::empty())?,
        );

        // Drive both the timed-out HTTP request and the inner commit-started signal together.
        let (resp, started_res) = tokio::join!(resp_fut, commit_started_rx);
        started_res.context("inner commit task must start before timeout")?;
        let resp = resp?;
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);

        // Even after the outer HTTP future was dropped by `single_shot_timeout_middleware`,
        // the spawned commit task MUST still hold the shared `.maintenance.lock`.
        tokio::task::yield_now().await;
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(fix.root.join(MAINTENANCE_LOCK_FILE))?;
        assert!(
            lock_file.try_lock().is_err(),
            "exclusive lock must remain blocked while detached commit task is unresolved"
        );

        // Allow the inner commit to finish; once it returns, `_write_lock` must be dropped.
        release_commit_tx
            .send(())
            .map_err(|()| anyhow::anyhow!("release_commit_rx dropped unexpectedly"))?;
        commit_done_rx
            .await
            .context("inner commit task must run to completion")?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if lock_file.try_lock().is_ok() {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                anyhow::bail!(
                    "exclusive lock must succeed once detached commit task completes and drops _write_lock"
                );
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        Ok(())
    }
}
