//! The place of one message: its folder, its number there, and the number of the folder itself.
use std::fmt;
use std::num::NonZeroU32;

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

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("IMAP UID must be at least 1 (got 0)")]
pub struct ImapUidError;

/// Validated RFC 3501 IMAP message UID (`>= 1`).
/// Distinct from [`ImapUidValidity`] so message UIDs and mailbox generations cannot be swapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[repr(transparent)]
pub struct ImapUid(NonZeroU32);

impl ImapUid {
    /// Construct from a `u32`, returning `None` for `0`.
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        match NonZeroU32::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Validate and construct from a `u32`, rejecting `0`.
    pub fn try_new(raw: u32) -> Result<Self, ImapUidError> {
        Self::new(raw).ok_or(ImapUidError)
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for ImapUid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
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

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("IMAP UIDVALIDITY must be at least 1 (got 0)")]
pub struct ImapUidValidityError;

/// Validated RFC 3501 IMAP mailbox UIDVALIDITY (`>= 1`).
/// Distinct from [`ImapUid`] so mailbox generations and message UIDs cannot be swapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
#[repr(transparent)]
pub struct ImapUidValidity(NonZeroU32);

impl ImapUidValidity {
    /// Construct from a `u32`, returning `None` for `0`.
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        match NonZeroU32::new(raw) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Validate and construct from a `u32`, rejecting `0`.
    pub fn try_new(raw: u32) -> Result<Self, ImapUidValidityError> {
        Self::new(raw).ok_or(ImapUidValidityError)
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for ImapUidValidity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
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
    fn a_number_of_a_mail_or_a_folder_is_never_zero() -> anyhow::Result<()> {
        assert_eq!(ImapUid::new(0), None);
        assert_eq!(ImapUid::try_new(0), Err(ImapUidError));
        assert!(serde_json::from_str::<ImapUid>("0").is_err());
        assert!(serde_json::from_str::<ImapUid>("-1").is_err());
        assert!(serde_json::from_str::<ImapUid>("4294967296").is_err());
        assert_eq!(ImapUidValidity::new(0), None);
        assert_eq!(ImapUidValidity::try_new(0), Err(ImapUidValidityError));
        assert!(serde_json::from_str::<ImapUidValidity>("0").is_err());

        let [first, last] = [ImapUid::try_new(1)?, ImapUid::try_new(u32::MAX)?];
        assert!(first < last);
        assert_eq!(last.to_string(), "4294967295");
        Ok(())
    }

    /// An assistant sends this back to name a mail.
    #[test]
    fn the_place_of_a_mail_keeps_its_json() -> anyhow::Result<()> {
        let place = ImapMessageFetchRef::try_new("INBOX", 7, 9001)?;
        let json = serde_json::json!({ "folder": "INBOX", "uid": 7, "uidvalidity": 9001 });
        assert_eq!(serde_json::to_value(&place)?, json);
        assert_eq!(serde_json::from_value::<ImapMessageFetchRef>(json)?, place);
        Ok(())
    }
}
