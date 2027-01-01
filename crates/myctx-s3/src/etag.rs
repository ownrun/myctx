//! The ETag of an object, and writing only if the object has not changed.

use nutype::nutype;

/// What S3 calls the current contents of an object, in the quotes that a request needs. It always names the exact
/// bytes, so a weak one is refused.
#[nutype(
    sanitize(with = in_quotes),
    validate(with = check, error = ETagError),
    derive(Debug, Clone, PartialEq, Eq, AsRef, Display, FromStr)
)]
pub struct ETag(String);

#[derive(Debug, thiserror::Error)]
pub enum ETagError {
    #[error("the ETag is empty")]
    Empty,
    #[error("the ETag has a control character")]
    ControlCharacter,
    #[error("the ETag is weak (W/...)")]
    Weak,
}

fn is_weak(etag: &str) -> bool {
    etag.starts_with("W/") || etag.starts_with("w/")
}

fn in_quotes(raw: String) -> String {
    let etag = raw.trim();
    if is_weak(etag) {
        return etag.to_string();
    }
    let inner = etag.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
    format!("\"{}\"", inner.unwrap_or(etag))
}

fn check(etag: &str) -> Result<(), ETagError> {
    if is_weak(etag) {
        return Err(ETagError::Weak);
    }
    if etag.chars().any(|c| c.is_ascii_control()) {
        return Err(ETagError::ControlCharacter);
    }
    if etag == "\"\"" {
        return Err(ETagError::Empty);
    }
    Ok(())
}

/// When an object may be written. A server may also refuse the condition with 501 or
/// ignore it without an error, so the caller has to be ready for both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutCondition {
    /// Replaces an object that is there.
    Always,
    /// Sends `If-None-Match: *`. Fails with `412` if the object exists.
    IfAbsent,
    /// Sends `If-Match`. Fails with `412` if the object has another ETag by now.
    IfUnchanged(ETag),
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::in_quotes("\"abc\"", Some("\"abc\""))]
    #[case::without_quotes("abc", Some("\"abc\""))]
    #[case::spaces(" abc ", Some("\"abc\""))]
    #[case::weak("W/\"abc\"", None)]
    #[case::weak_in_small("w/\"abc\"", None)]
    #[case::empty("", None)]
    #[case::empty_in_quotes("\"\"", None)]
    #[case::control_character("a\tb", None)]
    fn an_etag_gets_quotes_or_is_refused(#[case] raw: &str, #[case] expected: Option<&str>) {
        let etag = ETag::try_new(raw).ok().map(ETag::into_inner);
        assert_eq!(etag.as_deref(), expected);
    }
}
