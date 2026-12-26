use std::fmt;
use std::str::FromStr;

use nutype::nutype;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use crate::macros::to_ascii_lowercase_string;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreNameError {
    #[error("store name must not be empty")]
    Empty,
    #[error("store name exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("store name must start with a lowercase ASCII letter (a-z)")]
    InvalidStart,
    #[error("store name must match ^[a-z][a-z0-9_]*$ (hyphens are forbidden)")]
    InvalidCharacters,
    #[error("store name {0:?} is reserved and not allowed")]
    Reserved(String),
}

/// Validated named blob store identifier (`^[a-z][a-z0-9_]{0,31}$`, trimmed and ASCII-lowercased,
/// hyphens banned to keep `MYCTX_STORE_<UPPER_NAME>_*` injective).
#[dbtype::dbtype("mcp.blob_uploads.store_name")]
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = StoreName::validate, error = StoreNameError),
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
pub struct StoreName(String);

impl StoreName {
    pub(super) const MAX_CHARS: usize = 32;

    fn validate(s: &str) -> Result<(), StoreNameError> {
        if s.is_empty() {
            return Err(StoreNameError::Empty);
        }
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err(StoreNameError::Empty);
        };
        if !first.is_ascii_lowercase() {
            return Err(StoreNameError::InvalidStart);
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return Err(StoreNameError::InvalidCharacters);
        }
        let len = s.chars().count();
        if len > Self::MAX_CHARS {
            return Err(StoreNameError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        if Self::RESERVED.contains(&s) {
            return Err(StoreNameError::Reserved(s.to_string()));
        }
        Ok(())
    }

    /// Reserved store names forbidden in `[files.stores.<name>]` and `store:<name>/v1/<uuidv7>`.
    pub(super) const RESERVED: &[&str] = &["sha256", "inline"];

    /// Strictly validate a canonical lowercase store name without trimming or lowercasing.
    pub fn parse_strict(raw: &str) -> Result<Self, StoreNameError> {
        Self::validate(raw)?;
        Self::try_new(raw)
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Injective uppercase environment-variable suffix (`my_r2` -> `MY_R2`).
    pub fn env_suffix(&self) -> String {
        self.as_str().to_ascii_uppercase()
    }
}

fn validate_uuid_v7(id: Uuid) -> Result<(), bool> {
    if id.is_nil() {
        return Err(true);
    }
    if id.get_version() != Some(uuid::Version::SortRand)
        || id.get_variant() != uuid::Variant::RFC4122
    {
        return Err(false);
    }
    Ok(())
}

fn is_canonical_lowercase_hyphenated_uuid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(idx, &b)| match idx {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

fn shard_components_from_bytes(bytes: &[u8; 16]) -> (String, String) {
    (format!("{:02x}", bytes[14]), format!("{:02x}", bytes[15]))
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlobIdError {
    #[error("blob_id must not be empty")]
    Empty,
    #[error("blob_id must be a valid UUID")]
    InvalidUuid,
    #[error("blob_id must not be the nil UUID")]
    NilUuid,
    #[error("blob_id must be an RFC 9562 UUIDv7")]
    NotUuidV7,
}

/// Validated non-nil RFC 9562 UUIDv7 identifying an immutable object inside a named blob store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BlobId(Uuid);

impl BlobId {
    /// Mint a fresh RFC 9562 UUIDv7 `BlobId`.
    pub fn now_v7() -> Self {
        Self(Uuid::now_v7())
    }

    /// Parse a trimmed UUID string into a validated UUIDv7 `BlobId`.
    pub fn try_new(raw: impl AsRef<str>) -> Result<Self, BlobIdError> {
        Self::parse(raw.as_ref())
    }

    /// Parse a trimmed UUID string into a validated UUIDv7 `BlobId`.
    pub fn parse(raw: &str) -> Result<Self, BlobIdError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(BlobIdError::Empty);
        }
        let parsed = Uuid::parse_str(trimmed).map_err(|_not_a_uuid| BlobIdError::InvalidUuid)?;
        Self::from_uuid(parsed)
    }

    /// Strictly parse a canonical 36-char lowercase hyphenated UUIDv7 string (no trimming or uppercase).
    pub fn parse_canonical(raw: &str) -> Result<Self, BlobIdError> {
        if raw.is_empty() {
            return Err(BlobIdError::Empty);
        }
        if !is_canonical_lowercase_hyphenated_uuid(raw) {
            return Err(BlobIdError::InvalidUuid);
        }
        let parsed = Uuid::parse_str(raw).map_err(|_not_a_uuid| BlobIdError::InvalidUuid)?;
        Self::from_uuid(parsed)
    }

    /// Construct a `BlobId` from a `uuid::Uuid`, rejecting nil and non-UUIDv7 values.
    pub fn from_uuid(id: Uuid) -> Result<Self, BlobIdError> {
        match validate_uuid_v7(id) {
            Ok(()) => Ok(Self(id)),
            Err(true) => Err(BlobIdError::NilUuid),
            Err(false) => Err(BlobIdError::NotUuidV7),
        }
    }

    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }

    pub const fn into_uuid(self) -> Uuid {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Two-level hex shard directory components derived from the random tail bytes `[14..16]`.
    pub fn shard_components(&self) -> (String, String) {
        shard_components_from_bytes(self.as_bytes())
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for BlobId {
    type Err = BlobIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<Uuid> for BlobId {
    type Error = BlobIdError;

    fn try_from(value: Uuid) -> Result<Self, Self::Error> {
        Self::from_uuid(value)
    }
}

impl TryFrom<&str> for BlobId {
    type Error = BlobIdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for BlobId {
    type Error = BlobIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<BlobId> for Uuid {
    fn from(value: BlobId) -> Self {
        value.0
    }
}

impl AsRef<Uuid> for BlobId {
    fn as_ref(&self) -> &Uuid {
        &self.0
    }
}

impl<'de> Deserialize<'de> for BlobId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreIdError {
    #[error("store_id must not be empty")]
    Empty,
    #[error("store_id must be a valid UUID")]
    InvalidUuid,
    #[error("store_id must not be the nil UUID")]
    NilUuid,
    #[error("store_id must be an RFC 9562 UUIDv7")]
    NotUuidV7,
}

/// Validated non-nil RFC 9562 UUIDv7 uniquely identifying an encrypted store's cryptographic domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct StoreId(Uuid);

impl StoreId {
    /// Mint a fresh immutable RFC 9562 UUIDv7 `StoreId`.
    pub fn now_v7() -> Self {
        Self(Uuid::now_v7())
    }

    /// Parse a trimmed UUID string into a validated UUIDv7 `StoreId`.
    pub fn try_new(raw: impl AsRef<str>) -> Result<Self, StoreIdError> {
        Self::parse(raw.as_ref())
    }

    /// Parse a trimmed UUID string into a validated UUIDv7 `StoreId`.
    pub fn parse(raw: &str) -> Result<Self, StoreIdError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(StoreIdError::Empty);
        }
        let parsed = Uuid::parse_str(trimmed).map_err(|_not_a_uuid| StoreIdError::InvalidUuid)?;
        Self::from_uuid(parsed)
    }

    /// Construct a `StoreId` from a `uuid::Uuid`, rejecting nil and non-UUIDv7 values.
    pub fn from_uuid(id: Uuid) -> Result<Self, StoreIdError> {
        match validate_uuid_v7(id) {
            Ok(()) => Ok(Self(id)),
            Err(true) => Err(StoreIdError::NilUuid),
            Err(false) => Err(StoreIdError::NotUuidV7),
        }
    }

    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }

    pub const fn into_uuid(self) -> Uuid {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Two-level hex shard directory components derived from the random tail bytes `[14..16]`.
    pub fn shard_components(&self) -> (String, String) {
        shard_components_from_bytes(self.as_bytes())
    }
}

impl fmt::Display for StoreId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for StoreId {
    type Err = StoreIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<Uuid> for StoreId {
    type Error = StoreIdError;

    fn try_from(value: Uuid) -> Result<Self, Self::Error> {
        Self::from_uuid(value)
    }
}

impl TryFrom<&str> for StoreId {
    type Error = StoreIdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for StoreId {
    type Error = StoreIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<StoreId> for Uuid {
    fn from(value: StoreId) -> Self {
        value.0
    }
}

impl AsRef<Uuid> for StoreId {
    fn as_ref(&self) -> &Uuid {
        &self.0
    }
}

impl<'de> Deserialize<'de> for StoreId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreBlobUriError {
    #[error("store blob URI must match \"store:<store_name>/v1/<uuidv7>\"")]
    InvalidPrefix,
    #[error("invalid store name in store blob URI: {0}")]
    InvalidStoreName(#[source] StoreNameError),
    #[error("invalid blob_id in store blob URI: {0}")]
    InvalidBlobId(#[source] BlobIdError),
}

/// Strictly validated named-store blob URI of exact canonical form `store:<store_name>/v1/<uuidv7>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreBlobUri {
    store_name: StoreName,
    blob_id: BlobId,
}

impl StoreBlobUri {
    pub fn new(store_name: StoreName, blob_id: BlobId) -> Self {
        Self {
            store_name,
            blob_id,
        }
    }

    pub fn try_new(raw: impl AsRef<str>) -> Result<Self, StoreBlobUriError> {
        Self::parse(raw.as_ref())
    }

    /// Strictly parse `store:<store_name>/v1/<uuidv7>` (rejects whitespace, uppercase, traversal,
    /// extra slashes, and non-UUIDv7 identifiers).
    pub fn parse(raw: &str) -> Result<Self, StoreBlobUriError> {
        let Some(rest) = raw.strip_prefix("store:") else {
            return Err(StoreBlobUriError::InvalidPrefix);
        };
        let Some((raw_store, raw_blob_id)) = rest.split_once("/v1/") else {
            return Err(StoreBlobUriError::InvalidPrefix);
        };
        let store_name =
            StoreName::parse_strict(raw_store).map_err(StoreBlobUriError::InvalidStoreName)?;
        let blob_id =
            BlobId::parse_canonical(raw_blob_id).map_err(StoreBlobUriError::InvalidBlobId)?;
        Ok(Self {
            store_name,
            blob_id,
        })
    }

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub const fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    pub fn to_uri(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for StoreBlobUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "store:{}/v1/{}", self.store_name, self.blob_id)
    }
}

impl FromStr for StoreBlobUri {
    type Err = StoreBlobUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for StoreBlobUri {
    type Error = StoreBlobUriError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for StoreBlobUri {
    type Error = StoreBlobUriError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl Serialize for StoreBlobUri {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for StoreBlobUri {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl_str_partial_eq! {
    StoreName,
}

#[cfg(feature = "schemars")]
impl_json_schema_delegate! {
    StoreName => String,
    BlobId => String,
    StoreId => String,
    StoreBlobUri => String,
}
