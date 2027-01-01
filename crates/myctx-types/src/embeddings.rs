use nutype::nutype;
use serde::{Deserialize, Serialize};
use strum::{Display, EnumString, IntoStaticStr};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmbeddingProfileError {
    #[error("embedding profile must not be empty")]
    Empty,
    #[error("embedding profile exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("embedding profile must match ^[a-z][a-z0-9_]*$")]
    InvalidCharacters,
}

/// Name of a configured embedding model (`^[a-z][a-z0-9_]{0,62}$`).
#[nutype(
    sanitize(trim),
    validate(with = EmbeddingProfile::validate, error = EmbeddingProfileError),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Display,
        AsRef,
        Borrow,
        Deref,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct EmbeddingProfile(String);

impl EmbeddingProfile {
    const MAX_CHARS: usize = 63;

    fn validate(s: &str) -> Result<(), EmbeddingProfileError> {
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err(EmbeddingProfileError::Empty);
        };
        if !first.is_ascii_lowercase()
            || !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        {
            return Err(EmbeddingProfileError::InvalidCharacters);
        }
        let actual = s.chars().count();
        if actual > Self::MAX_CHARS {
            return Err(EmbeddingProfileError::TooLong {
                max: Self::MAX_CHARS,
                actual,
            });
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

single_line_validator!(
    EmbeddingModelKey,
    EmbeddingModelKeyError,
    "embedding model key"
);

/// The model and the layout of its input. Vectors with the same key can be compared.
#[nutype(
    sanitize(trim),
    validate(with = EmbeddingModelKey::validate, error = EmbeddingModelKeyError),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Display,
        AsRef,
        Deref,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct EmbeddingModelKey(String);

impl EmbeddingModelKey {
    const MAX_CHARS: usize = 128;

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

/// Lifecycle of a registered embedding model.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, IntoStaticStr, Display, EnumString,
)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum EmbeddingModelState {
    Indexing,
    Active,
    Standby,
    Retired,
}

impl EmbeddingModelState {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}
