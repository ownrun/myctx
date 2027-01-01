use std::num::NonZeroU32;
use std::str::FromStr;

use nutype::nutype;

use crate::macros::to_ascii_lowercase_string;
use crate::storage::{Sha256Hex, Sha256HexError};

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
    pub(super) const MAX_BYTES: usize = 256;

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
    pub(super) const MAX_CHARS: usize = 64;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the number of a generation must be a whole number from 1 to {max}", max = u32::MAX)]
pub struct GenerationIdError;

/// The number of a key of an encrypted store. It starts at 1, and no number is used again.
#[nutype(
    const_fn,
    derive(
        Debug,
        Clone,
        Copy,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Display,
        Serialize,
        Deserialize,
    )
)]
pub struct GenerationId(NonZeroU32);

impl GenerationId {
    pub const FIRST: Self = Self::new(NonZeroU32::MIN);

    pub fn get(self) -> u32 {
        self.into_inner().get()
    }

    /// `None` after the last number.
    pub fn next(self) -> Option<Self> {
        self.into_inner().checked_add(1).map(Self::new)
    }

    /// `gen-<N>.age`, in the folder `keys/` of the store.
    pub fn file_name(self) -> String {
        format!("gen-{self}.age")
    }

    /// `None` for each other name, also for one with zeros in front of the number.
    pub fn from_file_name(name: &str) -> Option<Self> {
        let id: Self = name
            .strip_prefix("gen-")?
            .strip_suffix(".age")?
            .parse()
            .ok()?;
        (id.file_name() == name).then_some(id)
    }
}

impl TryFrom<u32> for GenerationId {
    type Error = GenerationIdError;

    fn try_from(raw: u32) -> Result<Self, Self::Error> {
        NonZeroU32::new(raw).map(Self::new).ok_or(GenerationIdError)
    }
}

impl FromStr for GenerationId {
    type Err = GenerationIdError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        raw.parse()
            .map(Self::new)
            .map_err(|_not_a_number| GenerationIdError)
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
    pub fn try_as_bytes(&self) -> Result<[u8; 32], GenerationCommitmentError> {
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(self.as_str(), &mut bytes)
            .map_err(|_invalid_hex| GenerationCommitmentError::InvalidHex)?;
        Ok(bytes)
    }

    /// Construct a generation commitment from a 32-byte SHA-256 digest.
    pub fn try_from_bytes(bytes: [u8; 32]) -> Result<Self, GenerationCommitmentError> {
        Self::try_new(hex::encode(bytes))
    }
}

impl_str_partial_eq! {
    S3Bucket,
    S3Prefix,
    S3Region,
    GenerationCommitment,
}

impl_json_schema_delegate! {
    S3Bucket => String,
    S3Prefix => String,
    S3Region => String,
    GenerationCommitment => String,
}
