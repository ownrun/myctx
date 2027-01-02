use std::time::Duration;

use anyhow::{Context, Result};
use jiff::{Span, SpanRelativeTo};
use serde::{Deserialize, Deserializer};

/// Parse a human-friendly or ISO 8601 non-negative config duration string
/// (e.g. `"500ms"`, `"30s"`, `"5m"`, `"1h 30m"`, `"7d"`, `"PT5M"`, `"P7D"`).
///
/// Days are treated as fixed 24-hour periods (`1d = 24h`, `1w = 7d`); variable
/// calendar units (`months`, `years`) and negative durations are rejected.
fn parse_config_duration(raw: &str) -> Result<Duration> {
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
        anyhow::bail!("a duration must not be negative");
    }
    let signed = span
        .to_duration(SpanRelativeTo::days_are_24_hours())
        .context("a duration has unsupported calendar units (use fixed units up to days or weeks, e.g. \"30d\")")?;
    Duration::try_from(signed).context("a duration must not be negative")
}

/// Serde deserializer for TOML duration string fields.
pub(crate) fn deserialize_duration<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    parse_config_duration(&raw).map_err(serde::de::Error::custom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_strings_parse_friendly_and_iso8601_and_reject_invalid() -> Result<()> {
        assert_eq!(parse_config_duration("500ms")?, Duration::from_millis(500));
        assert_eq!(parse_config_duration("30s")?, Duration::from_secs(30));
        assert_eq!(parse_config_duration("5m")?, Duration::from_secs(300));
        assert_eq!(parse_config_duration("1h 30m")?, Duration::from_secs(5_400));
        assert_eq!(parse_config_duration("24h")?, Duration::from_secs(86_400));
        assert_eq!(parse_config_duration("7d")?, Duration::from_secs(604_800));
        assert_eq!(parse_config_duration("1w")?, Duration::from_secs(604_800));
        assert_eq!(
            parse_config_duration("30d")?,
            Duration::from_secs(2_592_000)
        );
        assert_eq!(parse_config_duration("PT5M")?, Duration::from_secs(300));
        assert_eq!(parse_config_duration("P7D")?, Duration::from_secs(604_800));

        [
            "",
            "   ",
            "-5s",
            "-1d",
            "1mo",
            "1y",
            "P1M",
            "P1Y",
            "notaduration",
        ]
        .into_iter()
        .for_each(|bad| {
            assert!(
                parse_config_duration(bad).is_err(),
                "expected error for duration {bad:?}"
            );
        });
        Ok(())
    }
}
