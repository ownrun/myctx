//! The number of one document in Paperless-ngx.
use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Deserializer, Serialize};

/// One document of a Paperless-ngx server, as the web addresses and tools name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessDocumentRef {
    pub doc_id: PaperlessDocId,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "paperless doc_id must be between 1 and {} (got {actual})",
    PaperlessDocId::MAX
)]
pub struct PaperlessDocIdError {
    actual: u64,
}

/// Validated Paperless-ngx document ID (`1..=999_999_999_999`, matching SQL `[0-9]{1,12}`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[repr(transparent)]
pub struct PaperlessDocId(NonZeroU64);

impl PaperlessDocId {
    const MAX: u64 = 999_999_999_999;

    pub fn try_new(raw: u64) -> Result<Self, PaperlessDocIdError> {
        NonZeroU64::new(raw)
            .filter(|id| id.get() <= Self::MAX)
            .map(Self)
            .ok_or(PaperlessDocIdError { actual: raw })
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl fmt::Display for PaperlessDocId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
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
    fn a_document_id_has_1_to_12_digits() -> anyhow::Result<()> {
        [0, 1_000_000_000_000].into_iter().for_each(|actual| {
            assert_eq!(
                PaperlessDocId::try_new(actual),
                Err(PaperlessDocIdError { actual })
            );
            assert!(serde_json::from_str::<PaperlessDocId>(&actual.to_string()).is_err());
        });
        assert!(serde_json::from_str::<PaperlessDocId>("-1").is_err());
        assert_eq!(PaperlessDocId::try_new(1)?.get(), 1);
        assert_eq!(
            PaperlessDocId::try_new(999_999_999_999)?.to_string(),
            "999999999999"
        );
        Ok(())
    }

    /// An assistant sends this back to name a document.
    #[test]
    fn a_document_keeps_its_json() -> anyhow::Result<()> {
        let json = serde_json::json!({ "doc_id": 418 });
        let document = serde_json::from_value::<PaperlessDocumentRef>(json.clone())?;
        assert_eq!(document.doc_id.get(), 418);
        assert_eq!(serde_json::to_value(document)?, json);
        Ok(())
    }
}
