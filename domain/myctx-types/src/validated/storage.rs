use std::fmt;
use std::str::FromStr;

use bech32::primitives::decode::CheckedHrpstring;
use nutype::nutype;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

use super::{Sha256Hex, Sha256HexError, to_ascii_lowercase_string};

// ============================================================================
// 16. S3 Blob Store & Encryption Primitives (RFC 0006)
// ============================================================================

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
    const MAX_CHARS: usize = 32;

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
    const RESERVED: &[&str] = &["sha256", "inline"];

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
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_hyphen_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_hyphen_pos {
            if b != b'-' {
                return false;
            }
        } else if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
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
        let parsed = Uuid::parse_str(trimmed).map_err(|_| BlobIdError::InvalidUuid)?;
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
        let parsed = Uuid::parse_str(raw).map_err(|_| BlobIdError::InvalidUuid)?;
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
        let bytes = self.as_bytes();
        (format!("{:02x}", bytes[14]), format!("{:02x}", bytes[15]))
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
        let parsed = Uuid::parse_str(trimmed).map_err(|_| StoreIdError::InvalidUuid)?;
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
        let bytes = self.as_bytes();
        (format!("{:02x}", bytes[14]), format!("{:02x}", bytes[15]))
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

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum S3BucketError {
    #[error("S3 bucket name must not be empty")]
    Empty,
    #[error("S3 bucket name length must be between {min} and {max} characters (got {actual})")]
    InvalidLength {
        min: usize,
        max: usize,
        actual: usize,
    },
    #[error("S3 bucket name must contain only lowercase ASCII letters, digits, '.', and '-'")]
    InvalidCharacters,
    #[error(
        "S3 bucket name must start and end with [a-z0-9], must not contain '..', '.-', or '-.', and must not be an IPv4 literal"
    )]
    DisallowedPattern,
}

/// Validated S3 bucket name (`3..=63` chars, `^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`, no `..` or IPv4).
#[nutype(
    sanitize(trim),
    validate(with = S3Bucket::validate, error = S3BucketError),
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
pub struct S3Bucket(String);

impl S3Bucket {
    const MAX_CHARS: usize = 63;

    const MIN_CHARS: usize = 3;

    fn validate(s: &str) -> Result<(), S3BucketError> {
        if s.is_empty() {
            return Err(S3BucketError::Empty);
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
        {
            return Err(S3BucketError::InvalidCharacters);
        }
        let len = s.len();
        if !(Self::MIN_CHARS..=Self::MAX_CHARS).contains(&len) {
            return Err(S3BucketError::InvalidLength {
                min: Self::MIN_CHARS,
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        let bytes = s.as_bytes();
        let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !valid_edge(bytes[0]) || !valid_edge(bytes[len - 1]) {
            return Err(S3BucketError::DisallowedPattern);
        }
        if s.contains("..")
            || s.contains(".-")
            || s.contains("-.")
            || s.parse::<std::net::Ipv4Addr>().is_ok()
        {
            return Err(S3BucketError::DisallowedPattern);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum S3PrefixError {
    #[error("S3 key prefix exceeds maximum length of {max} UTF-8 bytes (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("S3 key prefix must not contain '//', '\\\\', control characters, '?', or '#'")]
    InvalidCharacters,
    #[error("S3 key prefix must not contain '..' or '.' path segments")]
    PathTraversal,
}

/// Validated S3 key prefix (`0..=256` UTF-8 bytes, leading/trailing `/` stripped, no traversal or control chars).
#[nutype(
    sanitize(with = S3Prefix::sanitize),
    validate(with = S3Prefix::validate, error = S3PrefixError),
    default = "",
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Default,
        Display,
        AsRef,
        Deref,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct S3Prefix(String);

impl S3Prefix {
    const MAX_BYTES: usize = 256;

    fn validate(s: &str) -> Result<(), S3PrefixError> {
        if s.len() > Self::MAX_BYTES {
            return Err(S3PrefixError::TooLong {
                max: Self::MAX_BYTES,
                actual: s.len(),
            });
        }
        if s.chars().any(char::is_control) || s.contains(['\\', '?', '#']) || s.contains("//") {
            return Err(S3PrefixError::InvalidCharacters);
        }
        if s.contains("..") || s.split('/').any(|seg| seg == ".") {
            return Err(S3PrefixError::PathTraversal);
        }
        Ok(())
    }

    fn sanitize(s: String) -> String {
        let mut trimmed = s.trim();
        if !trimmed.starts_with("//") {
            trimmed = trimmed.strip_prefix('/').unwrap_or(trimmed);
        }
        if !trimmed.ends_with("//") {
            trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
        }
        trimmed.to_string()
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    pub fn is_empty(&self) -> bool {
        self.as_str().is_empty()
    }

    /// Join a relative object key suffix (e.g. `keys/gen-1.age` or `blobs/ab/cd/<uuid>`) under this prefix.
    pub fn join_key(&self, suffix: &str) -> String {
        let suffix = suffix.trim_start_matches('/');
        if self.is_empty() {
            suffix.to_string()
        } else {
            format!("{}/{suffix}", self.as_str())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum S3RegionError {
    #[error("S3 region must not be empty")]
    Empty,
    #[error("S3 region exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("S3 region must match ^[a-z0-9][a-z0-9-]*$")]
    InvalidCharacters,
}

/// Validated S3 signing region (`^[a-z0-9][a-z0-9-]{0,63}$`, e.g. `auto`, `us-west-004`, `us-east-1`).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = S3Region::validate, error = S3RegionError),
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
pub struct S3Region(String);

impl S3Region {
    const MAX_CHARS: usize = 64;

    fn validate(s: &str) -> Result<(), S3RegionError> {
        if s.is_empty() {
            return Err(S3RegionError::Empty);
        }
        let len = s.chars().count();
        if len > Self::MAX_CHARS {
            return Err(S3RegionError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        let bytes = s.as_bytes();
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
            return Err(S3RegionError::InvalidCharacters);
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(S3RegionError::InvalidCharacters);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GenerationCommitmentError {
    #[error("generation commitment must be exactly {expected} hex characters (got {actual})")]
    InvalidLength { expected: usize, actual: usize },
    #[error("generation commitment must contain only lowercase ASCII hex digits (0-9, a-f)")]
    InvalidHex,
}

/// Trusted 64-character lowercase hex SHA-256 KEK commitment pinned in `mcp.toml` (`[0-9a-f]{64}`).
#[nutype(
    validate(with = GenerationCommitment::validate, error = GenerationCommitmentError),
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
pub struct GenerationCommitment(String);

impl GenerationCommitment {
    fn validate(s: &str) -> Result<(), GenerationCommitmentError> {
        Sha256Hex::validate(s).map_err(|err| match err {
            Sha256HexError::InvalidHexCharacters => GenerationCommitmentError::InvalidHex,
            Sha256HexError::InvalidLength { expected, actual } => {
                GenerationCommitmentError::InvalidLength { expected, actual }
            }
        })
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    pub fn as_hex(&self) -> &str {
        self.as_ref()
    }

    /// Decode the validated 64-char lowercase hex commitment into its 32 raw digest bytes.
    pub fn as_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        if hex::decode_to_slice(self.as_str(), &mut out).is_err() {
            unreachable!("validated GenerationCommitment is always 64 lowercase hex digits");
        }
        out
    }

    /// Construct a `GenerationCommitment` from a 32-byte SHA-256 digest.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        // 32 bytes always encode to 64 lowercase ASCII hex digits.
        match Self::try_new(hex::encode(bytes)) {
            Ok(c) => c,
            Err(_) => unreachable!("32 bytes always produce valid 64-char lowercase hex"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgeRecipientError {
    #[error("age recipient must not be empty")]
    Empty,
    #[error(
        "age secret identity (AGE-SECRET-KEY-...) is forbidden in config; use an owner-only identities file instead"
    )]
    SecretKeyInConfig,
    #[error(
        "classical X25519 age recipient is disallowed under recipient_policy = \"pq-required\""
    )]
    ClassicalDisallowed,
    #[error("invalid age recipient (expected valid Bech32 age1pq1... or age1... public key)")]
    InvalidRecipient,
}

/// BIP-173 Bech32 checksum without the 90/1023-char Bitcoin cap, matching `age` v1 & `age 0.13` PQ.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32Long {}

impl bech32::Checksum for Bech32Long {
    type MidstateRepr = u32;
    type CorrectionField = <bech32::Bech32 as bech32::Checksum>::CorrectionField;
    const ROOT_GENERATOR: Self::CorrectionField = bech32::Bech32::ROOT_GENERATOR;
    const ROOT_EXPONENTS: std::ops::RangeInclusive<usize> = bech32::Bech32::ROOT_EXPONENTS;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = bech32::Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = bech32::Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = bech32::Bech32::TARGET_RESIDUE;
}

/// Validated `age` public recipient (`age1pq1...` hybrid ML-KEM-768+X25519 or classical `age1...`),
/// strictly rejecting `AGE-SECRET-KEY-...` private identities so secret keys can never enter TOML.
#[nutype(
    sanitize(trim),
    validate(with = AgeRecipient::validate, error = AgeRecipientError),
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
pub struct AgeRecipient(String);

impl AgeRecipient {
    fn validate(s: &str) -> Result<(), AgeRecipientError> {
        if s.is_empty() {
            return Err(AgeRecipientError::Empty);
        }
        if s.as_bytes()
            .get(..15)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"AGE-SECRET-KEY-"))
        {
            return Err(AgeRecipientError::SecretKeyInConfig);
        }
        match Self::decode_len(s) {
            Some((hrp, len))
                if (hrp.as_str() == "age1pq" && len == AgeRecipient::PQ_PUBLIC_KEY_BYTES)
                    || (hrp.as_str() == "age" && len == AgeRecipient::X25519_PUBLIC_KEY_BYTES) =>
            {
                Ok(())
            }
            _ => Err(AgeRecipientError::InvalidRecipient),
        }
    }

    const X25519_PUBLIC_KEY_BYTES: usize = 32;

    const PQ_PUBLIC_KEY_BYTES: usize = 1216;

    /// Validates a strictly lowercase BIP-173 Bech32 `age` recipient string and returns `(hrp, payload_bytes)`.
    fn decode_len(s: &str) -> Option<(bech32::Hrp, usize)> {
        if s.bytes()
            .any(|b| b.is_ascii_uppercase() || b <= 0x20 || b >= 0x7f)
        {
            return None;
        }
        let parsed = CheckedHrpstring::new::<Bech32Long>(s).ok()?;
        parsed.validate_segwit_padding().ok()?;
        Some((parsed.hrp(), parsed.byte_iter().count()))
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Returns `true` for hybrid post-quantum recipients (`age1pq1...`, `mlkem768x25519`).
    pub fn is_post_quantum(&self) -> bool {
        self.as_str().starts_with("age1pq1")
    }

    /// Returns `true` for legacy classical X25519 recipients (`age1...`).
    pub fn is_classical(&self) -> bool {
        !self.is_post_quantum()
    }

    /// Enforce `recipient_policy = "pq-required"`, rejecting classical X25519 recipients.
    pub fn require_post_quantum(&self) -> Result<(), AgeRecipientError> {
        if self.is_post_quantum() {
            Ok(())
        } else {
            Err(AgeRecipientError::ClassicalDisallowed)
        }
    }

    /// Parse and require a hybrid post-quantum (`age1pq1...`) recipient.
    pub fn try_new_pq(raw: impl Into<String>) -> Result<Self, AgeRecipientError> {
        let recipient = Self::try_new(raw)?;
        recipient.require_post_quantum()?;
        Ok(recipient)
    }
}

#[cfg(any(test, feature = "test-util"))]
#[expect(
    clippy::panic,
    reason = "invalid fixture input must fail the calling test"
)]
pub fn test_encode_bech32(hrp: &str, payload: &[u8]) -> String {
    let hrp = match bech32::Hrp::parse(hrp) {
        Ok(h) => h,
        Err(err) => panic!("invalid test bech32 HRP {hrp:?}: {err}"),
    };
    match bech32::encode_lower::<Bech32Long>(hrp, payload) {
        Ok(s) => s,
        Err(err) => panic!("failed to encode test bech32 payload: {err}"),
    }
}

#[cfg(any(test, feature = "test-util"))]
pub fn test_pq_age_recipient(seed: u8) -> String {
    let mut payload = [0u8; AgeRecipient::PQ_PUBLIC_KEY_BYTES];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = seed.wrapping_add((i % 251) as u8);
    }
    test_encode_bech32("age1pq", &payload)
}

#[cfg(any(test, feature = "test-util"))]
pub fn test_classical_age_recipient(seed: u8) -> String {
    let mut payload = [0u8; AgeRecipient::X25519_PUBLIC_KEY_BYTES];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    test_encode_bech32("age", &payload)
}

#[cfg(test)]
mod tests;
