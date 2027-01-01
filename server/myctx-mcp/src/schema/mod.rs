pub mod access;
pub mod connected_accounts;
pub mod passwords;
pub mod records;
pub mod search;
#[cfg(test)]
mod tests;
pub mod transfers;

use jiff::Timestamp;
use jiff::civil::{Date, Time};
use jiff::tz::TimeZone;
use myctx_database::{ErrorCode, ServiceError};
use myctx_types::{MAX_BULK_ARCHIVE_IDS, RecordUuid, Username};

// ============================================================================
// Shared Validation & Normalization Helpers
// ============================================================================

/// Parse ISO-8601 date (`YYYY-MM-DD` -> UTC midnight `00:00:00Z`) or RFC 3339 timestamp.
pub fn parse_iso_timestamp(raw: &str, field_name: &str) -> Result<Timestamp, ServiceError> {
    let trimmed = raw.trim();
    if let Ok(ts) = trimmed.parse() {
        return Ok(ts);
    }
    if let Ok(ts) = Date::strptime("%Y-%m-%d", trimmed)
        .and_then(|date| TimeZone::UTC.to_timestamp(date.to_datetime(Time::midnight())))
    {
        return Ok(ts);
    }
    Err(ServiceError::tool(
        ErrorCode::InvalidInput,
        format!(
            "Invalid `{field_name}`: expected ISO-8601 date (`YYYY-MM-DD`) or RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) before 9999-12-31. Leave it out for no date."
        ),
    ))
}

pub fn parse_opt_timestamp(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<Timestamp>, ServiceError> {
    match raw {
        None => Ok(None),
        Some(s) => Ok(Some(parse_iso_timestamp(s, field_name)?)),
    }
}

pub fn parse_uuid<T: std::str::FromStr>(raw: &str, field_name: &str) -> Result<T, ServiceError> {
    raw.trim().parse::<T>().map_err(|_not_a_uuid| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("Invalid UUID for `{field_name}`."),
        )
    })
}

/// The list of a bulk call, sorted and without repeats.
pub fn parse_ids(raw: &[String], field_name: &str) -> Result<Vec<RecordUuid>, ServiceError> {
    if raw.is_empty() || raw.len() > MAX_BULK_ARCHIVE_IDS {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "`{field_name}` must contain between 1 and {MAX_BULK_ARCHIVE_IDS} UUIDs, not {}.",
                raw.len()
            ),
        ));
    }
    let mut ids = raw
        .iter()
        .map(|id| parse_uuid(id, field_name))
        .collect::<Result<Vec<_>, _>>()?;
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

pub fn parse_opt_uuid<T: std::str::FromStr>(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<T>, ServiceError> {
    match raw {
        None => Ok(None),
        Some(s) => Ok(Some(parse_uuid(s, field_name)?)),
    }
}

/// Normalize a target member role name (reuses `Username` rules: lowercase identifier, never system or `space_*` role).
pub fn normalize_member_role(raw: &str, field_name: &str) -> Result<Username, ServiceError> {
    Username::parse_normalized(raw).map_err(|err| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("Invalid `{field_name}`: {err}."),
        )
    })
}
