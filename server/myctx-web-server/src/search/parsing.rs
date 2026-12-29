use std::collections::HashSet;

use myctx_console_api::search::{RecordsQuery, SnippetSegment};
use myctx_search::lists::{ListQuery, RecordFilter, SharedWith};
use myctx_types::{SpaceName, Tag, Username};

const DEFAULT_PAGE_SIZE: i64 = 30;

const MAX_PAGE_SIZE: i64 = 50;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("Too many tag filters (maximum {}).", Tag::MAX_PER_DOCUMENT)]
pub struct TooManyTags;

pub fn parse_tags_filter(raw_tags: Option<&str>) -> Result<Vec<String>, TooManyTags> {
    let mut seen = HashSet::new();
    let tags: Vec<_> = raw_tags
        .into_iter()
        .flat_map(str::lines)
        .map(|part| part.trim().to_lowercase())
        .filter(|tag| !tag.is_empty() && seen.insert(tag.clone()))
        .take(Tag::MAX_PER_DOCUMENT + 1)
        .collect();
    if tags.len() > Tag::MAX_PER_DOCUMENT {
        return Err(TooManyTags);
    }
    Ok(tags)
}

pub fn list_query(query: RecordsQuery, caller: &Username) -> Result<ListQuery, TooManyTags> {
    let tags = parse_tags_filter(query.tags.as_deref())?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(1, MAX_PAGE_SIZE);
    Ok(ListQuery {
        query: query.query,
        filter: RecordFilter {
            kind: query.kind,
            space: query.space.map(SpaceName::into_inner),
            prefix: query.prefix,
            tags: (!tags.is_empty()).then_some(tags),
            archived: query.archived,
            // The list refuses a number that is out of range.
            expiring_within_days: query
                .expiring_within_days
                .map(|days| i32::try_from(days).unwrap_or(i32::MAX)),
            file_type: query.file_type,
            document_id: query.document_id,
            attached: query.attached,
            sensitive: query.sensitive,
            origin: query.origin,
            plugin_prefix: query.plugin_prefix,
            shared_with: query.shared_with.map(|name| SharedWith::new(name, caller)),
        },
        sort: query.sort,
        cursor: query.cursor,
        limit: usize::try_from(limit).unwrap_or_default(),
    })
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
