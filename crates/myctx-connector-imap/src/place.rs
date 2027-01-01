//! The place of one message: its folder, its number there, and the number of the folder itself.
use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

use myctx_types::ImapFolder;
use serde::{Deserialize, Deserializer, Serialize};

/// One message of a mailbox, as the web addresses and tools name it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImapMessageFetchRef {
    pub folder: ImapFolder,
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
}

impl ImapMessageFetchRef {
    #[cfg(test)]
    pub(crate) fn try_new(folder: &str, uid: u32, uidvalidity: u32) -> anyhow::Result<Self> {
        Ok(Self {
            folder: ImapFolder::try_new(folder)?,
            uid: ImapUid::try_new(uid)?,
            uidvalidity: ImapUidValidity::try_new(uidvalidity)?,
        })
    }
}

fn parse_ascii_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imap_uid_and_uidvalidity_validate_boundaries_serde_and_distinctness() -> anyhow::Result<()> {
        assert_eq!(ImapUid::new(0), None);
        assert_eq!(ImapUid::try_new(0), Err(ImapUidError::Zero));
        assert_eq!(ImapUid::try_from(0u32), Err(ImapUidError::Zero));
        assert_eq!(ImapUid::try_from(0i64), Err(ImapUidError::Zero));
        assert_eq!(
            ImapUid::try_from(-1i64),
            Err(ImapUidError::OutOfRange { actual: -1 })
        );
        assert_eq!(
            ImapUid::try_from(i64::from(u32::MAX) + 1),
            Err(ImapUidError::OutOfRange {
                actual: i64::from(u32::MAX) + 1
            })
        );
        assert_eq!("0".parse::<ImapUid>(), Err(ImapUidError::Zero));
        assert_eq!("".parse::<ImapUid>(), Err(ImapUidError::InvalidFormat));
        assert_eq!("+1".parse::<ImapUid>(), Err(ImapUidError::InvalidFormat));
        assert_eq!(" 1 ".parse::<ImapUid>(), Err(ImapUidError::InvalidFormat));
        assert_eq!(
            "4294967296".parse::<ImapUid>(),
            Err(ImapUidError::InvalidFormat)
        );

        let uid_min = ImapUid::try_new(1)?;
        let uid_max = ImapUid::try_new(u32::MAX)?;
        assert_eq!(uid_min.get(), 1);
        assert_eq!(uid_min.as_u32(), 1);
        assert_eq!(uid_min.into_inner(), 1);
        assert_eq!(u32::from(uid_min), 1);
        assert_eq!(i64::from(uid_min), 1);
        assert_eq!(uid_min.to_string(), "1");
        assert_eq!("1".parse::<ImapUid>(), Ok(uid_min));
        assert_eq!(ImapUid::try_from(i64::from(u32::MAX)), Ok(uid_max));
        assert!(uid_min < uid_max);

        let json = serde_json::to_string(&uid_min)?;
        assert_eq!(json, "1");
        assert_eq!(serde_json::from_str::<ImapUid>(&json)?, uid_min);
        assert!(serde_json::from_str::<ImapUid>("0").is_err());
        assert!(serde_json::from_str::<ImapUid>("-1").is_err());
        assert!(serde_json::from_str::<ImapUid>("4294967296").is_err());

        assert_eq!(ImapUidValidity::new(0), None);
        assert_eq!(ImapUidValidity::try_new(0), Err(ImapUidValidityError::Zero));
        assert_eq!(
            ImapUidValidity::try_from(-5i64),
            Err(ImapUidValidityError::OutOfRange { actual: -5 })
        );
        let validity = ImapUidValidity::try_new(9001)?;
        assert_eq!(validity.get(), 9001);
        assert_eq!(validity.to_string(), "9001");
        assert_eq!("9001".parse::<ImapUidValidity>(), Ok(validity));
        let validity_json = serde_json::to_string(&validity)?;
        assert_eq!(validity_json, "9001");
        assert_eq!(
            serde_json::from_str::<ImapUidValidity>(&validity_json)?,
            validity
        );
        assert!(serde_json::from_str::<ImapUidValidity>("0").is_err());

        assert_ne!(
            std::any::TypeId::of::<ImapUid>(),
            std::any::TypeId::of::<ImapUidValidity>()
        );
        fn accept_imap_pair(uid: ImapUid, validity: ImapUidValidity) -> (u32, u32) {
            (uid.get(), validity.get())
        }
        assert_eq!(accept_imap_pair(uid_min, validity), (1, 9001));

        let uid_set: std::collections::HashSet<ImapUid> =
            [uid_min, uid_min, uid_max].into_iter().collect();
        assert_eq!(uid_set.len(), 2);
        let validity_set: std::collections::BTreeSet<ImapUidValidity> =
            [validity, ImapUidValidity::try_new(1)?]
                .into_iter()
                .collect();
        assert_eq!(validity_set.len(), 2);
        Ok(())
    }
}
