use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

fn parse_ascii_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

// ============================================================================
// ImapUid
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImapUidError {
    #[error("IMAP UID must be at least 1 (got 0)")]
    Zero,
    #[error("IMAP UID must be between 1 and {} (got {actual})", u32::MAX)]
    OutOfRange { actual: i64 },
    #[error("IMAP UID must be a positive 32-bit integer (1..={})", u32::MAX)]
    InvalidFormat,
}

/// Validated RFC 3501 IMAP message UID (`>= 1`).
/// Distinct from [`ImapUidValidity`] so message UIDs and mailbox generations cannot be swapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[repr(transparent)]
pub struct ImapUid(NonZeroU32);

impl ImapUid {
    pub const MIN: u32 = 1;

    /// Construct from a `u32`, returning `None` for `0`.
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        match NonZeroU32::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Construct from a `NonZeroU32`.
    #[must_use]
    pub const fn from_non_zero(value: NonZeroU32) -> Self {
        Self(value)
    }

    /// Validate and construct from a `u32`, rejecting `0`.
    pub fn try_new(raw: u32) -> Result<Self, ImapUidError> {
        Self::new(raw).ok_or(ImapUidError::Zero)
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0.get()
    }

    #[must_use]
    pub const fn into_inner(self) -> u32 {
        self.0.get()
    }

    #[must_use]
    pub const fn as_non_zero(self) -> NonZeroU32 {
        self.0
    }
}

impl fmt::Display for ImapUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for ImapUid {
    type Err = ImapUidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = parse_ascii_u32(s).ok_or(ImapUidError::InvalidFormat)?;
        Self::try_new(raw)
    }
}

impl From<NonZeroU32> for ImapUid {
    fn from(value: NonZeroU32) -> Self {
        Self(value)
    }
}

impl From<ImapUid> for NonZeroU32 {
    fn from(value: ImapUid) -> Self {
        value.0
    }
}

impl From<ImapUid> for u32 {
    fn from(value: ImapUid) -> Self {
        value.0.get()
    }
}

impl From<ImapUid> for i64 {
    fn from(value: ImapUid) -> Self {
        i64::from(value.0.get())
    }
}

impl TryFrom<u32> for ImapUid {
    type Error = ImapUidError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<i64> for ImapUid {
    type Error = ImapUidError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        if value == 0 {
            return Err(ImapUidError::Zero);
        }
        let raw = u32::try_from(value)
            .map_err(|_out_of_range| ImapUidError::OutOfRange { actual: value })?;
        Self::try_new(raw)
    }
}

impl<'de> Deserialize<'de> for ImapUid {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u32::deserialize(deserializer)?;
        Self::try_new(raw).map_err(serde::de::Error::custom)
    }
}

// ============================================================================
// ImapUidValidity
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImapUidValidityError {
    #[error("IMAP UIDVALIDITY must be at least 1 (got 0)")]
    Zero,
    #[error("IMAP UIDVALIDITY must be between 1 and {} (got {actual})", u32::MAX)]
    OutOfRange { actual: i64 },
    #[error(
        "IMAP UIDVALIDITY must be a positive 32-bit integer (1..={})",
        u32::MAX
    )]
    InvalidFormat,
}

/// Validated RFC 3501 IMAP mailbox UIDVALIDITY (`>= 1`).
/// Distinct from [`ImapUid`] so mailbox generations and message UIDs cannot be swapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[repr(transparent)]
pub struct ImapUidValidity(NonZeroU32);

impl ImapUidValidity {
    pub const MIN: u32 = 1;

    /// Construct from a `u32`, returning `None` for `0`.
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        match NonZeroU32::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Construct from a `NonZeroU32`.
    #[must_use]
    pub const fn from_non_zero(value: NonZeroU32) -> Self {
        Self(value)
    }

    /// Validate and construct from a `u32`, rejecting `0`.
    pub fn try_new(raw: u32) -> Result<Self, ImapUidValidityError> {
        Self::new(raw).ok_or(ImapUidValidityError::Zero)
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0.get()
    }

    #[must_use]
    pub const fn into_inner(self) -> u32 {
        self.0.get()
    }

    #[must_use]
    pub const fn as_non_zero(self) -> NonZeroU32 {
        self.0
    }
}

impl fmt::Display for ImapUidValidity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for ImapUidValidity {
    type Err = ImapUidValidityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = parse_ascii_u32(s).ok_or(ImapUidValidityError::InvalidFormat)?;
        Self::try_new(raw)
    }
}

impl From<NonZeroU32> for ImapUidValidity {
    fn from(value: NonZeroU32) -> Self {
        Self(value)
    }
}

impl From<ImapUidValidity> for NonZeroU32 {
    fn from(value: ImapUidValidity) -> Self {
        value.0
    }
}

impl From<ImapUidValidity> for u32 {
    fn from(value: ImapUidValidity) -> Self {
        value.0.get()
    }
}

impl From<ImapUidValidity> for i64 {
    fn from(value: ImapUidValidity) -> Self {
        i64::from(value.0.get())
    }
}

impl TryFrom<u32> for ImapUidValidity {
    type Error = ImapUidValidityError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<i64> for ImapUidValidity {
    type Error = ImapUidValidityError;

    fn try_from(value: i64) -> Result<Self, Self::Error> {
        if value == 0 {
            return Err(ImapUidValidityError::Zero);
        }
        let raw = u32::try_from(value)
            .map_err(|_out_of_range| ImapUidValidityError::OutOfRange { actual: value })?;
        Self::try_new(raw)
    }
}

impl<'de> Deserialize<'de> for ImapUidValidity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = u32::deserialize(deserializer)?;
        Self::try_new(raw).map_err(serde::de::Error::custom)
    }
}

// ============================================================================
// PaperlessDocId
// ============================================================================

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

#[cfg(feature = "schemars")]
impl_json_schema_delegate! {
    ImapUid => u32,
    ImapUidValidity => u32,
    PaperlessDocId => u64,
}
