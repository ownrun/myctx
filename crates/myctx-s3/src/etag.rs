//! The ETag of an object, and writing only if the object has not changed.

use crate::error::S3Error;

/// Normalize an opaque S3 ETag string: trim whitespace, reject empty, weak (`W/`), or ASCII
/// control chars, and wrap consistently in outer double quotes (`"..."`).
pub fn normalize_etag(raw: &str) -> Result<String, S3Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(S3Error::Protocol("S3 ETag is empty".to_string()));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(S3Error::Protocol(
            "S3 ETag contains ASCII control characters".to_string(),
        ));
    }
    if trimmed.starts_with("W/") || trimmed.starts_with("w/") {
        return Err(S3Error::Protocol(
            "weak S3 ETags (W/...) are not supported".to_string(),
        ));
    }
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    if inner.is_empty() {
        return Err(S3Error::Protocol("S3 ETag is empty".to_string()));
    }
    Ok(format!("\"{inner}\""))
}

/// When a new object may be written. A server may also refuse the condition with 501 or
/// ignore it without an error, so the caller has to be ready for both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutCondition {
    None,
    /// Sends `If-None-Match: *` (atomic create-if-absent; fails with `412` if object exists).
    IfNoneMatchStar,
    /// Sends `If-Match: "<etag>"` (atomic compare-and-swap; fails with `412` on mismatch).
    IfMatch(String),
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[test]
    fn a_weak_etag_is_refused() {
        assert!(normalize_etag("W/\"abc123\"").is_err());
        assert!(normalize_etag("w/\"abc123\"").is_err());
        assert_eq!(
            normalize_etag("\"abc123\"").ok().as_deref(),
            Some("\"abc123\"")
        );
    }

    #[rstest]
    #[case::without_quotes("abc", Some("\"abc\""))]
    #[case::empty("", None)]
    #[case::empty_in_quotes("\"\"", None)]
    #[case::control_character("a\tb", None)]
    fn an_etag_gets_quotes_or_is_refused(#[case] raw: &str, #[case] expected: Option<&str>) {
        assert_eq!(normalize_etag(raw).ok().as_deref(), expected);
    }
}
