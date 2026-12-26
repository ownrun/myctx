use bech32::primitives::decode::CheckedHrpstring;
use nutype::nutype;

use super::{Sha256Hex, Sha256HexError};
use crate::macros::to_ascii_lowercase_string;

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

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GenerationCommitmentError {
    #[error("generation commitment must be exactly {expected} hex characters (got {actual})")]
    InvalidLength { expected: usize, actual: usize },
    #[error("generation commitment must contain only lowercase ASCII hex digits (0-9, a-f)")]
    InvalidHex,
}

/// Trusted 64-character lowercase hex SHA-256 KEK commitment pinned in `mcp.toml` (`[0-9a-f]{64}`).
#[dbtype::dbtype("mcp.blob_uploads.gen_commitment")]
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
    const X25519_PUBLIC_KEY_BYTES: usize = 32;
    const PQ_PUBLIC_KEY_BYTES: usize = 1216;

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
pub fn test_encode_bech32(hrp: &str, payload: &[u8]) -> anyhow::Result<String> {
    use anyhow::Context as _;

    let hrp = bech32::Hrp::parse(hrp)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("invalid test bech32 HRP {hrp:?}"))?;
    bech32::encode_lower::<Bech32Long>(hrp, payload)
        .map_err(anyhow::Error::msg)
        .context("failed to encode test bech32 payload")
}

#[cfg(any(test, feature = "test-util"))]
pub fn test_pq_age_recipient(seed: u8) -> anyhow::Result<String> {
    let payload: [u8; AgeRecipient::PQ_PUBLIC_KEY_BYTES] =
        std::array::from_fn(|i| seed.wrapping_add((i % 251) as u8));
    test_encode_bech32("age1pq", &payload)
}

#[cfg(any(test, feature = "test-util"))]
pub fn test_classical_age_recipient(seed: u8) -> anyhow::Result<String> {
    let payload: [u8; AgeRecipient::X25519_PUBLIC_KEY_BYTES] =
        std::array::from_fn(|i| seed.wrapping_add(i as u8));
    test_encode_bech32("age", &payload)
}

impl_str_partial_eq! {
    S3Bucket,
    S3Prefix,
    S3Region,
    GenerationCommitment,
    AgeRecipient,
}

#[cfg(feature = "schemars")]
impl_json_schema_delegate! {
    S3Bucket => String,
    S3Prefix => String,
    S3Region => String,
    GenerationCommitment => String,
    AgeRecipient => String,
}
