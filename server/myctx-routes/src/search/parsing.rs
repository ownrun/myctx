use std::collections::HashSet;

use myctx_console_api::content::SnippetSegment;
use myctx_search::documents::catalog::{ListingParams, OriginFilter};
use myctx_search::documents::{DocumentSortOrder as SortOrder, MAX_EXPIRING_FILTER_DAYS};
use myctx_types::{MAX_QUERY_CHARS, RecordKind, RecordPrefix, SourcePrefix, Tag};
use serde::Deserialize;

use crate::http::parse_opt_bool;

/// Raw query extractor for `GET /api/content/documents` so semantic validation preserves exact
/// field-specific `QueryError` messages (such as `"Invalid sort parameter."`) and permissive
/// space filtering.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct RawDocumentsQuery {
    #[serde(default)]
    pub q: Option<String>,
    /// Only read by the search.
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub space: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub source_prefix: Option<String>,
    #[serde(default)]
    pub expiring_days: Option<String>,
    #[serde(default)]
    pub include_archived: Option<String>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
    #[serde(default)]
    pub offset: Option<String>,
}

pub const DEFAULT_PAGE_SIZE: i64 = 30;

pub const MAX_DOCUMENTS_PAGE_SIZE: i64 = 50;

pub const MAX_DOCUMENTS_OFFSET: i64 = 5_000;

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
    #[error("Too many tag filters (maximum {}).", Tag::MAX_PER_DOCUMENT)]
    TooManyTags,
    #[error("Invalid value for `origin`. Expected `email` or `note`.")]
    Origin,
    #[error("Invalid `source_prefix`: expected 8 to 32 hexadecimal characters.")]
    SourcePrefix,
    #[error("Invalid `prefix`.")]
    Prefix(#[source] <RecordPrefix as std::str::FromStr>::Err),
    #[error("Invalid sort parameter.")]
    Sort,
    #[error("Invalid value for `kind`. Expected `document` or `file`.")]
    Kind,
    #[error("Missing search words in `q`.")]
    NoWords,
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
    let mut seen = HashSet::new();
    let tags: Vec<_> = raw_tags
        .into_iter()
        .flat_map(|csv| csv.split(','))
        .chain(legacy_tag)
        .map(|part| part.trim().to_lowercase())
        .filter(|tag| !tag.is_empty() && seen.insert(tag.clone()))
        .take(Tag::MAX_PER_DOCUMENT + 1)
        .collect();
    if tags.len() > Tag::MAX_PER_DOCUMENT {
        return Err(QueryError::TooManyTags);
    }
    Ok(tags)
}

fn parse_origin_filter(raw: Option<&str>) -> Result<Option<OriginFilter>, QueryError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    OriginFilter::parse_case_insensitive(s)
        .map(Some)
        .ok_or(QueryError::Origin)
}

fn parse_source_prefix(raw: Option<&str>) -> Result<Option<SourcePrefix>, QueryError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    SourcePrefix::try_new(s)
        .map(Some)
        .map_err(|_invalid| QueryError::SourcePrefix)
}

fn parse_sort_param(raw: Option<&str>) -> Result<Option<SortOrder>, QueryError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    SortOrder::parse_case_insensitive(s)
        .map(Some)
        .ok_or(QueryError::Sort)
}

pub fn parse_documents_params(q: &RawDocumentsQuery) -> Result<ListingParams, QueryError> {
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
    let prefix = q
        .prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse::<RecordPrefix>)
        .transpose()
        .map_err(QueryError::Prefix)?;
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
        kind: Some(RecordKind::Document),
        space,
        prefix,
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

/// Documents and files together, or only one kind.
pub fn parse_search_params(q: &RawDocumentsQuery) -> Result<ListingParams, QueryError> {
    let params = parse_documents_params(q)?;
    if params.query.is_none() {
        return Err(QueryError::NoWords);
    }
    let kind = q
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse)
        .transpose()
        .map_err(|_unknown| QueryError::Kind)?
        // A file comes from no mailbox, so these filters are only about documents.
        .or((params.origin.is_some() || params.source_prefix.is_some())
            .then_some(RecordKind::Document));
    Ok(ListingParams { kind, ..params })
}

/// The console shows previews without Markdown bold.
pub fn strip_bold(segments: Vec<SnippetSegment>) -> Vec<SnippetSegment> {
    segments
        .into_iter()
        .map(|segment| SnippetSegment {
            text: segment.text.replace("**", ""),
            ..segment
        })
        .filter(|segment| !segment.text.is_empty())
        .collect()
}

/// Strip Markdown table pipe/divider noise and heading `#` markers from browse/expiring
/// plain-text snippets so list previews read like clean prose.
pub fn clean_browse_snippet(raw: &str) -> String {
    raw.split_whitespace()
        .map(|token| token.trim_matches(|c| matches!(c, '|' | '#' | '*')))
        .filter(|token| {
            !token
                .chars()
                .all(|c| matches!(c, '-' | ':' | '=' | '_' | '|'))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests;
