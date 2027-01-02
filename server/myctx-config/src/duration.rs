use std::time::Duration;

use anyhow::{Context, Result};
use jiff::{Span, SpanRelativeTo};
use serde::{Deserialize, Deserializer};

/// Parse a human-friendly or ISO 8601 non-negative config duration string
/// (e.g. `"500ms"`, `"30s"`, `"5m"`, `"1h 30m"`, `"7d"`, `"PT5M"`, `"P7D"`).
///
/// Days are treated as fixed 24-hour periods (`1d = 24h`, `1w = 7d`); variable
/// calendar units (`months`, `years`) and negative durations are rejected.
pub fn parse_config_duration(raw: &str) -> Result<Duration> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("duration must not be empty");
    }
    let span: Span = trimmed.parse().map_err(|_quotes_the_entry| {
        anyhow::anyhow!(
            "invalid duration (expected e.g. \"500ms\", \"30s\", \"5m\", \"24h\", \"7d\", or ISO 8601 \"PT5M\")"
        )
    })?;
    if span.is_negative() {
        anyhow::bail!("duration {raw:?} must not be negative");
    }
    let signed = span
        .to_duration(SpanRelativeTo::days_are_24_hours())
        .with_context(|| {
            format!(
                "duration {raw:?} uses unsupported calendar units (use fixed units up to days or weeks, e.g. \"30d\")"
            )
        })?;
    Duration::try_from(signed).with_context(|| format!("duration {raw:?} must not be negative"))
}

/// Serde deserializer for TOML duration string fields.
pub fn deserialize_duration<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    parse_config_duration(&raw).map_err(serde::de::Error::custom)
}
