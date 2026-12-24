use std::collections::HashSet;

use myctx_core::types::{BlobRef, MAX_QUERY_CHARS};
use myctx_files::security::is_inline_preview_allowed;
use myctx_store::documents::catalog::{ListingParams, OriginFilter};
use myctx_store::documents::{DocumentSortOrder as SortOrder, MAX_EXPIRING_FILTER_DAYS};
use uuid::Uuid;

use super::dto::{
    DocumentDetailQuery, DocumentsQuery, ParsedDetailParams, ParsedVersionDetailParams,
    SnippetSegment, VersionDetailQuery,
};
use crate::http::{ApiErr, bad_request, parse_opt_bool};

pub const DEFAULT_PAGE_SIZE: i64 = 30;
const MAX_DOCUMENTS_PAGE_SIZE: i64 = 50;
pub const MAX_DOCUMENTS_OFFSET: i64 = 5_000;
const MAX_FILTER_TAGS_COUNT: usize = 10;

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
// Parsing, clamping & formatting helpers
// ============================================================================

pub fn normalize_opt_filter(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum QueryError {
    #[error(transparent)]
    Boolean(#[from] crate::http::InvalidBoolean),
    #[error("Invalid integer for `{name}`.")]
    Integer {
        name: &'static str,
        #[source]
        source: std::num::ParseIntError,
    },
    #[error("Too many tag filters (maximum {MAX_FILTER_TAGS_COUNT}).")]
    TooManyTags,
    #[error("Invalid value for `origin`. Expected `email` or `note`.")]
    Origin,
    #[error("Invalid `source_prefix`: expected 8 to 32 hexadecimal characters.")]
    SourcePrefix,
    #[error("Invalid sort parameter.")]
    Sort,
    #[error("Search query exceeds maximum length of {MAX_QUERY_CHARS} characters.")]
    TooLong,
}

fn parse_opt_i64(raw: Option<&str>, name: &'static str) -> Result<Option<i64>, QueryError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    s.parse::<i64>()
        .map(Some)
        .map_err(|source| QueryError::Integer { name, source })
}

pub fn parse_tags_filter(
    raw_tags: Option<&str>,
    legacy_tag: Option<&str>,
) -> Result<Vec<String>, QueryError> {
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
                return Err(QueryError::TooManyTags);
            }
            out.push(lower);
        }
    }
    Ok(out)
}

fn parse_origin_filter(raw: Option<&str>) -> Result<Option<OriginFilter>, QueryError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match s.to_ascii_lowercase().as_str() {
        "email" => Ok(Some(OriginFilter::Email)),
        "note" => Ok(Some(OriginFilter::Note)),
        _ => Err(QueryError::Origin),
    }
}

fn parse_source_prefix(raw: Option<&str>) -> Result<Option<String>, QueryError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = s.to_ascii_lowercase();
    if !(8..=32).contains(&lower.len())
        || !lower
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(QueryError::SourcePrefix);
    }
    Ok(Some(format!("email:{lower}:")))
}

fn parse_sort_param(raw: Option<&str>) -> Result<Option<SortOrder>, QueryError> {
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
        _ => Err(QueryError::Sort),
    }
}

pub fn parse_documents_params(q: &DocumentsQuery) -> Result<ListingParams, QueryError> {
    let query =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    if let Some(ref text) = query
        && text.chars().count() > MAX_QUERY_CHARS
    {
        return Err(QueryError::TooLong);
    }

    let space = normalize_opt_filter(q.space.as_deref());
    let tags = parse_tags_filter(q.tags.as_deref(), q.tag.as_deref())?;
    let origin = parse_origin_filter(q.origin.as_deref())?;
    let source_prefix = parse_source_prefix(q.source_prefix.as_deref())?;

    let expiring_days = parse_opt_i64(q.expiring_days.as_deref(), "expiring_days")?
        .map(|v| v.clamp(1, i64::from(MAX_EXPIRING_FILTER_DAYS)) as i32);

    let include_archived = parse_opt_bool(q.include_archived.as_deref(), "include_archived")?;
    let sort = parse_sort_param(q.sort.as_deref())?;
    let limit = parse_opt_i64(q.limit.as_deref(), "limit")?
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(1, MAX_DOCUMENTS_PAGE_SIZE);
    let offset = parse_opt_i64(q.offset.as_deref(), "offset")?
        .unwrap_or(0)
        .clamp(0, MAX_DOCUMENTS_OFFSET);

    Ok(ListingParams {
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

fn parse_body_page(offset: Option<&str>, size: Option<&str>) -> Result<(i32, i32), QueryError> {
    let offset = parse_opt_i64(offset, "body_offset")?
        .unwrap_or(0)
        .clamp(0, i64::from(i32::MAX - 1));
    let size = parse_opt_i64(size, "max_body_chars")?
        .unwrap_or(50_000)
        .clamp(1_000, 100_000);
    Ok((offset as i32, size as i32))
}

pub fn parse_detail_params(q: &DocumentDetailQuery) -> Result<ParsedDetailParams, QueryError> {
    let (body_offset, max_body_chars) =
        parse_body_page(q.body_offset.as_deref(), q.max_body_chars.as_deref())?;
    let include_archived = parse_opt_bool(q.include_archived.as_deref(), "include_archived")?;

    Ok(ParsedDetailParams {
        body_offset,
        max_body_chars,
        include_archived,
    })
}

pub fn parse_version_detail_params(
    q: &VersionDetailQuery,
) -> Result<ParsedVersionDetailParams, QueryError> {
    let (body_offset, max_body_chars) =
        parse_body_page(q.body_offset.as_deref(), q.max_body_chars.as_deref())?;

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

pub fn is_text_preview_allowed(mime_type: &str) -> bool {
    let essence = normalize_mime_essence(mime_type);
    TEXT_PREVIEW_MIMES.contains(&essence.as_str())
}

pub fn classify_preview_kind(downloadable: bool, mime_type: &str) -> Option<&'static str> {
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

/// Parse `context.search`'s `ts_headline` highlight markers (`StartSel=**`, `StopSel=**`)
/// into structured segments and a stripped plain-text snippet (never emitting raw HTML).
pub fn parse_search_snippet(raw: &str) -> (String, Vec<SnippetSegment>) {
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
pub fn clean_browse_snippet(raw: &str) -> String {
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
pub fn classify_file_for_ui(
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

pub fn parse_file_id(raw: &str) -> Result<Uuid, ApiErr> {
    Uuid::parse_str(raw).map_err(|_| bad_request("Invalid file ID."))
}

#[cfg(test)]
mod tests;
