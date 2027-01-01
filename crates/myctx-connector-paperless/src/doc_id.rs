//! The number of one document in Paperless-ngx.
use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

/// One document of a Paperless-ngx server, as the web addresses and tools name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessDocumentRef {
    pub doc_id: PaperlessDocId,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PaperlessDocIdError {
    #[error("paperless doc_id must be between {min} and {max} (got {actual})")]
    OutOfRange { min: u64, max: u64, actual: u64 },
    #[error("paperless doc_id must be between {min} and {max} (got {actual})")]
    Negative { min: u64, max: u64, actual: i64 },
    #[error("paperless doc_id must be an integer between {min} and {max}")]
    InvalidFormat { min: u64, max: u64 },
}

/// Validated Paperless-ngx document ID (`1..=999_999_999_999`, matching SQL `[0-9]{1,12}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[repr(transparent)]
pub struct PaperlessDocId(NonZeroU64);

impl PaperlessDocId {
    pub const MIN: u64 = 1;
    pub const MAX: u64 = 999_999_999_999;

    /// Construct from a `u64`, returning `None` when outside `1..=999_999_999_999`.
    #[must_use]
    pub const fn new(raw: u64) -> Option<Self> {
        if raw > Self::MAX {
            return None;
        }
        match NonZeroU64::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Validate and construct from a `u64`, rejecting `0` and values above `999_999_999_999`.
    pub fn try_new(raw: u64) -> Result<Self, PaperlessDocIdError> {
        Self::new(raw).ok_or(PaperlessDocIdError::OutOfRange {
            min: Self::MIN,
            max: Self::MAX,
            actual: raw,
        })
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0.get()
    }

    #[must_use]
    pub const fn into_inner(self) -> u64 {
        self.0.get()
    }

    #[must_use]
    pub const fn as_non_zero(self) -> NonZeroU64 {
        self.0
    }
}

impl fmt::Display for PaperlessDocId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for PaperlessDocId {
    type Err = PaperlessDocIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PaperlessDocIdError::InvalidFormat {
                min: Self::MIN,
                max: Self::MAX,
            });
        }
        let raw = s
            .parse::<u64>()
            .map_err(|_overflow| PaperlessDocIdError::InvalidFormat {
                min: Self::MIN,
                max: Self::MAX,
            })?;
        Self::try_new(raw)
    }
}

impl From<PaperlessDocId> for NonZeroU64 {
    fn from(value: PaperlessDocId) -> Self {
        value.0
    }
}

impl From<PaperlessDocId> for u64 {
    fn from(value: PaperlessDocId) -> Self {
        value.0.get()
    }
}

impl From<PaperlessDocId> for i64 {
    fn from(value: PaperlessDocId) -> Self {
        // Guaranteed lossless because `Self::MAX` (999_999_999_999) < `i64::MAX`.
        value.0.get() as i64
    }
}

impl TryFrom<u64> for PaperlessDocId {
    type Error = PaperlessDocIdError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<i64> for PaperlessDocId {
    type Error = PaperlessDocIdError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        let Ok(raw) = u64::try_from(value) else {
            return Err(PaperlessDocIdError::Negative {
                min: Self::MIN,
                max: Self::MAX,
                actual: value,
            });
        };
        Self::try_new(raw)
    }
}

impl<'de> Deserialize<'de> for PaperlessDocId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u64::deserialize(deserializer)?;
        Self::try_new(raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paperless_doc_id_validates_boundaries_and_serde() -> anyhow::Result<()> {
        assert_eq!(PaperlessDocId::new(0), None);
        assert_eq!(
            PaperlessDocId::try_new(0),
            Err(PaperlessDocIdError::OutOfRange {
                min: 1,
                max: 999_999_999_999,
                actual: 0,
            })
        );
        assert_eq!(
            PaperlessDocId::try_new(1_000_000_000_000),
            Err(PaperlessDocIdError::OutOfRange {
                min: 1,
                max: 999_999_999_999,
                actual: 1_000_000_000_000,
            })
        );
        assert_eq!(
            PaperlessDocId::try_from(-1i64),
            Err(PaperlessDocIdError::Negative {
                min: 1,
                max: 999_999_999_999,
                actual: -1,
            })
        );
        assert_eq!(
            "0".parse::<PaperlessDocId>(),
            Err(PaperlessDocIdError::OutOfRange {
                min: 1,
                max: 999_999_999_999,
                actual: 0,
            })
        );
        assert_eq!(
            "1000000000000".parse::<PaperlessDocId>(),
            Err(PaperlessDocIdError::OutOfRange {
                min: 1,
                max: 999_999_999_999,
                actual: 1_000_000_000_000,
            })
        );
        assert!(matches!(
            "".parse::<PaperlessDocId>(),
            Err(PaperlessDocIdError::InvalidFormat { .. })
        ));
        assert!(matches!(
            "+42".parse::<PaperlessDocId>(),
            Err(PaperlessDocIdError::InvalidFormat { .. })
        ));

        let min_id = PaperlessDocId::try_new(1)?;
        let max_id = PaperlessDocId::try_new(999_999_999_999)?;
        assert_eq!(min_id.get(), 1);
        assert_eq!(min_id.as_u64(), 1);
        assert_eq!(min_id.into_inner(), 1);
        assert_eq!(u64::from(min_id), 1);
        assert_eq!(i64::from(max_id), 999_999_999_999);
        assert_eq!(PaperlessDocId::try_from(999_999_999_999i64), Ok(max_id));
        assert_eq!(max_id.to_string(), "999999999999");
        assert_eq!("1".parse::<PaperlessDocId>(), Ok(min_id));
        assert_eq!("999999999999".parse::<PaperlessDocId>(), Ok(max_id));
        assert!(min_id < max_id);

        let json = serde_json::to_string(&max_id)?;
        assert_eq!(json, "999999999999");
        assert_eq!(serde_json::from_str::<PaperlessDocId>(&json)?, max_id);
        assert!(serde_json::from_str::<PaperlessDocId>("0").is_err());
        assert!(serde_json::from_str::<PaperlessDocId>("1000000000000").is_err());
        assert!(serde_json::from_str::<PaperlessDocId>("-1").is_err());

        let set: std::collections::HashSet<PaperlessDocId> = [min_id, max_id].into_iter().collect();
        assert_eq!(set.len(), 2);
        Ok(())
    }
}
