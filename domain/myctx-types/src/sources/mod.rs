mod connectors;
#[cfg(test)]
mod tests;

pub use connectors::*;
use nutype::nutype;
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};

use crate::macros::to_ascii_lowercase_string;

/// Most messages that one thread import takes.
pub const MAX_THREAD_IMPORT_MESSAGES: usize = 25;

// ============================================================================
// Source & Sync Enums
// ============================================================================

// External source connector kind (`imap` or `paperless`).
// Kept as a non-doc comment so `schemars` does not repeat descriptions in MCP tool schemas.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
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
pub enum SourceKind {
    #[default]
    Imap,
    Paperless,
}

impl SourceKind {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Supported TLS transport modes for IMAP (plaintext IMAP is intentionally disallowed).
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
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
pub enum ImapTlsMode {
    #[default]
    Implicit,
    StartTls,
}

impl ImapTlsMode {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

// Background polling mode for external sources (`manual` or `auto`).
// Kept as a non-doc comment so `schemars` does not repeat descriptions in MCP tool schemas.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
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
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case", ascii_case_insensitive)]
pub enum SyncMode {
    Manual,
    #[default]
    Auto,
}

impl SyncMode {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Import triage status of an external source item (`new`, `imported`, `archived`, `dismissed`).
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
#[strum(serialize_all = "snake_case", ascii_case_insensitive)]
pub enum EmailImportStatus {
    New,
    Imported,
    Archived,
    Dismissed,
}

impl EmailImportStatus {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

// Filter for external source search results (`all`, `new`, `imported`, `archived`, `dismissed`).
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
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case", ascii_case_insensitive)]
pub enum SourceStatusFilter {
    All,
    New,
    Imported,
    Archived,
    Dismissed,
}

impl SourceStatusFilter {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub const fn into_status(self) -> Option<EmailImportStatus> {
        match self {
            Self::All => None,
            Self::New => Some(EmailImportStatus::New),
            Self::Imported => Some(EmailImportStatus::Imported),
            Self::Archived => Some(EmailImportStatus::Archived),
            Self::Dismissed => Some(EmailImportStatus::Dismissed),
        }
    }
}

/// Outcome of importing a single source record (`created`, `existing`, `archived_skip`).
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
#[strum(serialize_all = "snake_case", ascii_case_insensitive)]
pub enum ImportEmailStatus {
    Created,
    Existing,
    ArchivedSkip,
}

impl ImportEmailStatus {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

// ============================================================================
// SourceName, SourcePrefix & ImapFolder
// ============================================================================

single_line_validator!(ImapFolder, ImapFolderError, "IMAP folder name");

/// Validated IMAP folder name (`1..=200` printable chars, trimmed, RFC 3501 `INBOX` canonicalized).
#[nutype(
    sanitize(with = ImapFolder::sanitize),
    validate(with = ImapFolder::validate, error = ImapFolderError),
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
pub struct ImapFolder(String);

impl ImapFolder {
    const MAX_CHARS: usize = 200;

    /// Treat blank input as omitted. Apply normal validation to all other values.
    pub fn try_optional(raw: Option<&str>) -> Result<Option<Self>, ImapFolderError> {
        raw.filter(|s| !s.trim().is_empty())
            .map(Self::try_new)
            .transpose()
    }

    fn sanitize(s: String) -> String {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("INBOX") {
            "INBOX".to_string()
        } else {
            trimmed.to_string()
        }
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Parse an optional or blank IMAP folder name, defaulting empty inputs to `"INBOX"`.
    pub fn parse_or_inbox(raw: &str) -> Result<Self, ImapFolderError> {
        if raw.trim().is_empty() {
            Self::try_new("INBOX")
        } else {
            Self::try_new(raw)
        }
    }
}

/// One message of a mailbox, as the web addresses and tools name it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImapMessageFetchRef {
    pub folder: ImapFolder,
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
}

impl ImapMessageFetchRef {
    pub fn try_new(
        folder: &str,
        uid: u32,
        uidvalidity: u32,
    ) -> Result<Self, crate::ValidationError> {
        Ok(Self {
            folder: ImapFolder::try_new(folder)?,
            uid: ImapUid::try_new(uid)?,
            uidvalidity: ImapUidValidity::try_new(uidvalidity)?,
        })
    }
}

/// One document of a Paperless-ngx server, as the web addresses and tools name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessDocumentRef {
    pub doc_id: PaperlessDocId,
}

single_line_validator!(SyncPart, SyncPartError, "part of a source");

/// A part of a source that syncs on its own, such as a folder of a mailbox.
#[nutype(
    sanitize(trim),
    validate(with = SyncPart::validate, error = SyncPartError),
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
pub struct SyncPart(String);

impl SyncPart {
    const MAX_CHARS: usize = 200;

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

single_line_validator!(SourceName, SourceNameError, "source name");

/// Validated ingestion source display name (`1..=120` chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = SourceName::validate, error = SourceNameError),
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
pub struct SourceName(String);

impl SourceName {
    const MAX_CHARS: usize = 120;

    /// Treat blank input as omitted. Apply normal validation to all other values.
    pub fn try_optional(raw: Option<&str>) -> Result<Option<Self>, SourceNameError> {
        raw.filter(|s| !s.trim().is_empty())
            .map(Self::try_new)
            .transpose()
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourcePrefixError {
    #[error("Invalid `source_prefix`: expected 8 to 32 hexadecimal characters.")]
    InvalidFormat,
}

/// Strictly validated 8..=32-character lowercase hexadecimal source UUID prefix used to filter
/// synced email documents (`/?src=<hex>` / `?source_prefix=<hex>`).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = SourcePrefix::validate, error = SourcePrefixError),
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
pub struct SourcePrefix(String);

impl SourcePrefix {
    pub const MIN_LEN: usize = 8;
    pub const MAX_LEN: usize = 32;

    fn validate(s: &str) -> Result<(), SourcePrefixError> {
        if !(Self::MIN_LEN..=Self::MAX_LEN).contains(&s.len())
            || !s.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(SourcePrefixError::InvalidFormat);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Extract a validated `SourcePrefix` from an `email:<hex>:<rest>` external key.
    pub fn from_email_external_key(key: &str) -> Option<Self> {
        let rest = key.trim().strip_prefix("email:")?;
        let (prefix, _) = rest.split_once(':')?;
        Self::try_new(prefix).ok()
    }

    /// Format as the `email:<hex>:` external-key prefix used by server-side document filtering.
    pub fn email_external_key_prefix(&self) -> String {
        format!("email:{}:", self.as_str())
    }
}

impl_str_partial_eq! {
    ImapFolder,
    SourceName,
    SourcePrefix,
}

#[cfg(feature = "schemars")]
impl_json_schema_delegate! {
    ImapFolder => String,
    SourceName => String,
    SourcePrefix => String,
}
