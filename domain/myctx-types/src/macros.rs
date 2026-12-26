// Shared macro and sanitization helpers for semantic domain modules.

pub(crate) fn to_ascii_lowercase_string(s: String) -> String {
    s.to_ascii_lowercase()
}

/// Trim and shorten single-line text to `max_chars`. Returns `None` if a truncated suffix
/// contained control characters so callers still reject them.
pub(crate) fn truncate_single_line(raw: &str, max_chars: usize) -> Option<&str> {
    let text = raw.trim();
    let Some((end, _)) = text.char_indices().nth(max_chars) else {
        return Some(text);
    };
    // Check before cutting: a control character could also become trailing
    // whitespace and be trimmed away by the constructor.
    if text.chars().any(char::is_control) {
        return None;
    }
    Some(&text[..end])
}

// Keep field-specific errors and sanitizers while sharing the single-line text rules.
macro_rules! single_line_validator {
    ($ty:ident, $error:ident, $label:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
        pub enum $error {
            #[error("{} must not be empty", $label)]
            Empty,
            #[error("{} exceeds maximum length of {max} characters (got {actual})", $label)]
            TooLong { max: usize, actual: usize },
            #[error("{} must not contain control characters", $label)]
            ControlCharacters,
        }

        impl $ty {
            fn validate(s: &str) -> Result<(), $error> {
                if s.is_empty() {
                    return Err($error::Empty);
                }
                let actual = s.chars().count();
                if actual > Self::MAX_CHARS {
                    return Err($error::TooLong {
                        max: Self::MAX_CHARS,
                        actual,
                    });
                }
                if s.chars().any(char::is_control) {
                    return Err($error::ControlCharacters);
                }
                Ok(())
            }
        }
    };
}

macro_rules! impl_str_partial_eq {
    ($($ty:ty),* $(,)?) => {
        $(
            impl PartialEq<str> for $ty {
                fn eq(&self, other: &str) -> bool {
                    self.as_str() == other
                }
            }

            impl PartialEq<&str> for $ty {
                fn eq(&self, other: &&str) -> bool {
                    self.as_str() == *other
                }
            }

            impl PartialEq<String> for $ty {
                fn eq(&self, other: &String) -> bool {
                    self.as_str() == other.as_str()
                }
            }

            impl PartialEq<$ty> for str {
                fn eq(&self, other: &$ty) -> bool {
                    self == other.as_str()
                }
            }

            impl PartialEq<$ty> for &str {
                fn eq(&self, other: &$ty) -> bool {
                    *self == other.as_str()
                }
            }

            impl PartialEq<$ty> for String {
                fn eq(&self, other: &$ty) -> bool {
                    self.as_str() == other.as_str()
                }
            }
        )*
    };
}

#[cfg(feature = "schemars")]
macro_rules! impl_json_schema_delegate {
    ($($ty:ty => $inner:ty),* $(,)?) => {
        $(
            impl schemars::JsonSchema for $ty {
                fn inline_schema() -> bool {
                    <$inner as schemars::JsonSchema>::inline_schema()
                }

                fn schema_name() -> std::borrow::Cow<'static, str> {
                    <$inner as schemars::JsonSchema>::schema_name()
                }

                fn schema_id() -> std::borrow::Cow<'static, str> {
                    <$inner as schemars::JsonSchema>::schema_id()
                }

                fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
                    <$inner as schemars::JsonSchema>::json_schema(generator)
                }
            }
        )*
    };
}

#[cfg(test)]
pub(crate) fn assert_enum_roundtrip<T>(variants: &[T]) -> anyhow::Result<()>
where
    T: Copy
        + Eq
        + std::fmt::Debug
        + std::fmt::Display
        + std::str::FromStr
        + serde::Serialize
        + for<'de> serde::Deserialize<'de>,
    T::Err: std::fmt::Display,
{
    variants.iter().try_for_each(|&variant| {
        let text = variant.to_string();
        let parsed = text
            .parse::<T>()
            .map_err(|err| anyhow::anyhow!("failed parsing {text:?}: {err}"))?;
        assert_eq!(parsed, variant);
        let json = serde_json::to_string(&variant)?;
        assert_eq!(json, format!("\"{text}\""));
        let back: T = serde_json::from_str(&json)?;
        assert_eq!(back, variant);
        anyhow::Ok(())
    })
}
