use nutype::nutype;
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};

// ============================================================================
// File & Storage Enums
// ============================================================================

// File type filter for vault attachment listings (`pdf`, `image`, `text`, `other`).
// Kept as a non-doc comment so `schemars` does not repeat descriptions in MCP tool schemas.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRefStr,
    IntoStaticStr,
    Display,
    EnumString,
    VariantArray,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema), schemars(inline))]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase", ascii_case_insensitive)]
pub enum FileKind {
    Pdf,
    Image,
    Text,
    Other,
}

impl FileKind {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub fn parse_case_insensitive(raw: &str) -> Option<Self> {
        raw.trim().parse().ok()
    }
}

/// Inline preview category for a downloadable attachment in the Web Console.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRefStr,
    IntoStaticStr,
    Display,
    EnumString,
    VariantArray,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase", ascii_case_insensitive)]
pub enum PreviewKind {
    Pdf,
    Image,
    Text,
}

impl PreviewKind {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Persisted lifecycle state of a resumable multipart upload in `mcp.blob_uploads`.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRefStr,
    IntoStaticStr,
    Display,
    EnumString,
    VariantArray,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum MultipartUploadStatus {
    Initializing,
    Open,
    Completing,
    ObjectCommitted,
    Published,
    AbortRequested,
    Aborted,
}

impl MultipartUploadStatus {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Published | Self::Aborted)
    }
}

/// Storage backend kind reported by maintenance and garbage-collection reports.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    AsRefStr,
    IntoStaticStr,
    Display,
    EnumString,
    VariantArray,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum StoreKind {
    Local,
    LocalEncrypted,
    S3,
}

impl StoreKind {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

// ============================================================================
// UploadFilename & Sha256Hex
// ============================================================================

single_line_validator!(UploadFilename, UploadFilenameError, "filename");

/// Validated attachment filename (trimmed, nonempty, no control characters).
#[nutype(
    sanitize(trim),
    validate(with = UploadFilename::validate, error = UploadFilenameError),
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
pub struct UploadFilename(String);

impl UploadFilename {
    pub const MAX_CHARS: usize = 200;

    /// Discard the client-side path, then validate the entire submitted basename.
    pub fn try_from_path(raw: &str) -> Result<Self, UploadFilenameError> {
        Self::try_new(Self::basename(raw))
    }

    fn basename(raw: &str) -> &str {
        raw.rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .trim()
            .trim_start_matches('.')
            .trim()
    }

    /// Best-effort basename for external metadata. Callers choose a fallback for empty names.
    pub fn sanitize_truncated(raw: &str) -> Option<String> {
        let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
        let mut name: String = Self::basename(&cleaned)
            .chars()
            .take(Self::MAX_CHARS)
            .collect();
        name.truncate(name.trim_end().len());
        (!name.is_empty()).then_some(name)
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Sha256HexError {
    #[error("SHA-256 hex digest must be exactly {expected} characters (got {actual})")]
    InvalidLength { expected: usize, actual: usize },
    #[error("SHA-256 hex digest must contain only lowercase ASCII hex digits (0-9, a-f)")]
    InvalidHexCharacters,
}

/// Strictly validated 64-character lowercase SHA-256 hex digest (`[0-9a-f]{64}`).
#[nutype(
    validate(with = Sha256Hex::validate, error = Sha256HexError),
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
pub struct Sha256Hex(String);

impl Sha256Hex {
    const LEN: usize = 64;

    /// Check a borrowed digest without allocating an owned string.
    pub fn validate(s: &str) -> Result<(), Sha256HexError> {
        if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(Sha256HexError::InvalidHexCharacters);
        }
        let len = s.len();
        if len != Self::LEN {
            return Err(Sha256HexError::InvalidLength {
                expected: Self::LEN,
                actual: len,
            });
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

impl_str_partial_eq! {
    UploadFilename,
    Sha256Hex,
}

#[cfg(feature = "schemars")]
impl_json_schema_delegate! {
    UploadFilename => String,
    Sha256Hex => String,
}
