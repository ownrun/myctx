pub(crate) mod documents;
pub(crate) mod files;
pub(crate) mod secrets;
pub(crate) mod sharing;
pub(crate) mod sources;
#[cfg(test)]
mod tests;

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::validated::{ExternalKey, LinkRelation, McpAuditReason, SpaceName, Tag, Username};
use uuid::Uuid;

// ============================================================================
// Shared Validation & Normalization Helpers
// ============================================================================

/// Validate and normalize a space name (`^[a-z][a-z0-9_-]*$`, max 63 chars).
pub fn normalize_space(raw: &str) -> Result<String, AppError> {
    SpaceName::try_new(raw)
        .map(SpaceName::into_inner)
        .map_err(AppError::from)
}

/// Normalize optional space filter.
pub fn normalize_opt_space(raw: Option<&str>) -> Result<Option<String>, AppError> {
    Ok(SpaceName::try_optional(raw)?.map(SpaceName::into_inner))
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

/// Normalize and validate a typed document-link relation slug (`^[a-z][a-z0-9_]{0,31}$`).
pub fn normalize_link_relation(raw: &str) -> Result<String, AppError> {
    LinkRelation::try_new(raw)
        .map(LinkRelation::into_inner)
        .map_err(AppError::from)
}
