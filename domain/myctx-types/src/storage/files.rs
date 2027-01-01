use std::iter;

use myctx_hidden_text::{mark_hidden, without_noise};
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
    schemars::JsonSchema,
)]
#[schemars(inline)]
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
    schemars::JsonSchema,
)]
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
    schemars::JsonSchema,
)]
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

/// What a link lets its holder do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, IntoStaticStr)]
#[strum(serialize_all = "lowercase")]
pub enum FileLinkKind {
    Download,
    Upload,
}

/// How an upload link was used up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumString)]
#[strum(serialize_all = "lowercase")]
pub enum UploadOutcome {
    Published,
    Multipart,
    Exhausted,
}

/// What a quota limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, IntoStaticStr, EnumString)]
#[strum(serialize_all = "snake_case")]
pub enum QuotaResource {
    Documents,
    ContentBytes,
    FileBytes,
    EmbeddingBytes,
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
    schemars::JsonSchema,
)]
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

name_validator!(UploadFilename, UploadFilenameError, "filename");

/// Validated attachment filename (trimmed, nonempty, no control characters).
#[nutype(
    sanitize(with = without_noise, trim),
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
    pub const MAX_CHARS: usize = 1024;
    /// Common file systems allow no longer names.
    const MAX_DOWNLOAD_BYTES: usize = 255;
    const MAX_EXTENSION_CHARS: usize = 16;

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

    /// Best-effort basename for external metadata. A long name keeps its extension.
    /// Callers choose a fallback for empty names.
    pub fn sanitize_truncated(raw: &str) -> Option<String> {
        Self::shorten(raw, Self::MAX_CHARS, |_| 1)
    }

    /// A basename that common file systems can save. A long name keeps its extension.
    pub fn for_download(raw: &str) -> Option<String> {
        Self::shorten(raw, Self::MAX_DOWNLOAD_BYTES, char::len_utf8)
    }

    fn shorten(raw: &str, max: usize, width: fn(char) -> usize) -> Option<String> {
        let size = |text: &str| text.chars().map(width).sum::<usize>();
        let name = Self::without_hidden(raw);
        if size(&name) <= max {
            return (!name.is_empty()).then_some(name);
        }
        let (stem, extension) = name
            .rsplit_once('.')
            .filter(|(_, extension)| {
                (1..=Self::MAX_EXTENSION_CHARS).contains(&extension.chars().count())
                    && extension.chars().all(char::is_alphanumeric)
            })
            .map_or((name.as_str(), String::new()), |(stem, extension)| {
                (stem, format!(".{extension}"))
            });
        let room = max - size(&extension);
        let short: String = stem
            .chars()
            .scan(0, |used, c| {
                *used += width(c);
                (*used <= room).then_some(c)
            })
            .collect();
        // The cut can go through a flag.
        Some(Self::without_hidden(&format!(
            "{}{extension}",
            short.trim_end()
        )))
    }

    /// A hidden character can make a program look like `exe.pdf`. Without the folder or a character beside it, another
    /// one can lose its use, so this looks again until nothing changes.
    fn without_hidden(raw: &str) -> String {
        let clean = |name: &str| -> String {
            let shown: String = mark_hidden(name)
                .chars()
                .filter(|c| !c.is_control() && *c != char::REPLACEMENT_CHARACTER)
                .collect();
            Self::basename(&shown).to_owned()
        };
        iter::successors(Some(clean(raw)), |name| {
            Some(clean(name)).filter(|next| next != name)
        })
        .last()
        .unwrap_or_default()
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

    pub fn try_from_bytes(digest: [u8; 32]) -> Result<Self, Sha256HexError> {
        Self::try_new(hex::encode(digest))
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

impl_str_partial_eq! {
    UploadFilename,
    Sha256Hex,
}

impl_json_schema_delegate! {
    UploadFilename => String,
    Sha256Hex => String,
}

/// The size of a file as a person reads it.
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MB {
        format!("{:.1} KB", bytes as f64 / KB)
    } else if (bytes as f64) < GB {
        format!("{:.1} MB", bytes as f64 / MB)
    } else {
        format!("{:.1} GB", bytes as f64 / GB)
    }
}
