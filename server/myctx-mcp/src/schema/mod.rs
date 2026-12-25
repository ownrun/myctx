pub mod documents;
pub mod files;
pub mod secrets;
pub mod sharing;
pub mod sources;
#[cfg(test)]
mod tests;

use jiff::Timestamp;
use jiff::civil::{Date, Time};
use jiff::tz::TimeZone;
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::validated::Username;

// ============================================================================
// Shared Validation & Normalization Helpers
// ============================================================================

/// Parse ISO-8601 date (`YYYY-MM-DD` -> UTC midnight `00:00:00Z`) or RFC 3339 timestamp.
pub fn parse_iso_timestamp(raw: &str, field_name: &str) -> Result<Timestamp, AppError> {
    let trimmed = raw.trim();
    if let Ok(ts) = trimmed.parse() {
        return Ok(ts);
    }
    if let Ok(ts) = Date::strptime("%Y-%m-%d", trimmed)
        .and_then(|date| TimeZone::UTC.to_timestamp(date.to_datetime(Time::midnight())))
    {
        return Ok(ts);
    }
    Err(AppError::tool(
        McpErrorCode::InvalidInput,
        format!(
            "Invalid `{field_name}`: expected ISO-8601 date (`YYYY-MM-DD`) or RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) before 9999-12-31. Leave it out for no date."
        ),
    ))
}

pub fn parse_opt_timestamp(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<Timestamp>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) => Ok(Some(parse_iso_timestamp(s, field_name)?)),
    }
}

pub fn parse_uuid<T: std::str::FromStr>(raw: &str, field_name: &str) -> Result<T, AppError> {
    raw.trim().parse::<T>().map_err(|_not_a_uuid| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Invalid UUID for `{field_name}`."),
        )
    })
}

pub fn parse_opt_uuid<T: std::str::FromStr>(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<T>, AppError> {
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
