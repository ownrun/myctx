mod bitwarden;
mod ids;
mod mail;
mod paperless;
#[cfg(test)]
mod tests;

pub use bitwarden::*;
pub use ids::*;
pub use mail::*;
use nutype::nutype;
pub use paperless::*;
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};

use crate::ExternalKey;
use crate::macros::to_ascii_lowercase_string;

/// Most mails of one conversation that one import takes.
pub const MAX_THREAD_IMPORT_MESSAGES: usize = 25;

// ============================================================================
// Plugin & Sync Enums
// ============================================================================

// Kind of a plugin (`imap`, `paperless` or `bitwarden`).
// Assistants cannot use a password manager yet, so the schemas of their tools do not name it.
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
    schemars::JsonSchema,
)]
#[schemars(inline, extend("enum" = ["imap", "paperless"]))]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase", ascii_case_insensitive)]
pub enum PluginKind {
    #[default]
    Imap,
    Paperless,
    Bitwarden,
}

impl PluginKind {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// The tag of everything that a plugin of this kind imports.
    pub fn own_tag(self) -> Option<&'static str> {
        match self {
            Self::Imap => Some("email"),
            Self::Paperless => Some("paperless"),
            Self::Bitwarden => None,
        }
    }
}

/// The settings of one connection, as its system has them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginSettings {
    Imap(MailSettings),
    Paperless(PaperlessSettings),
    Bitwarden(BitwardenSettings),
}

impl PluginSettings {
    pub fn kind(&self) -> PluginKind {
        match self {
            Self::Imap(_) => PluginKind::Imap,
            Self::Paperless(_) => PluginKind::Paperless,
            Self::Bitwarden(_) => PluginKind::Bitwarden,
        }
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
    schemars::JsonSchema,
)]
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

// Background polling mode for external plugins (`manual` or `auto`).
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
    schemars::JsonSchema,
)]
#[schemars(inline)]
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

/// Import triage status of an external plugin item (`new`, `imported`, `archived`, `dismissed`).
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

// Filter for external plugin search results (`all`, `new`, `imported`, `archived`, `dismissed`).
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
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case", ascii_case_insensitive)]
pub enum PluginStatusFilter {
    All,
    New,
    Imported,
    Archived,
    Dismissed,
}

impl PluginStatusFilter {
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

/// Outcome of importing a single plugin record (`created`, `existing`, `archived_skip`).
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
// PluginName, PluginPrefix & ImapFolder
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

    /// The same folder for code that does not know mail.
    pub fn as_part(&self) -> Result<SyncPart, SyncPartError> {
        SyncPart::try_new(self.as_str())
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

single_line_validator!(SyncPart, SyncPartError, "part of a plugin");

/// A part of a plugin that syncs on its own, such as a folder of a mailbox.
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

single_line_validator!(PluginName, PluginNameError, "plugin name");

/// Validated ingestion plugin display name (`1..=120` chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = PluginName::validate, error = PluginNameError),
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
pub struct PluginName(String);

impl PluginName {
    const MAX_CHARS: usize = 120;

    /// Treat blank input as omitted. Apply normal validation to all other values.
    pub fn try_optional(raw: Option<&str>) -> Result<Option<Self>, PluginNameError> {
        raw.filter(|s| !s.trim().is_empty())
            .map(Self::try_new)
            .transpose()
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("This is not the `item` of a mail or Paperless document. Copy it from a search.")]
pub struct PluginItemError;

/// Names one mail or Paperless document with its plugin. Who gets it copies it and does not take it apart. It is not
/// signed, so the server checks each time that the plugin belongs to the person.
#[nutype(
    sanitize(trim),
    validate(with = PluginItem::validate, error = PluginItemError),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        Hash,
        Display,
        AsRef,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct PluginItem(String);

impl PluginItem {
    /// Longer than the longest name of a folder needs.
    const MAX_CHARS: usize = 4000;

    fn validate(s: &str) -> Result<(), PluginItemError> {
        let is_base64url = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
        if (1..=Self::MAX_CHARS).contains(&s.len()) && s.bytes().all(is_base64url) {
            Ok(())
        } else {
            Err(PluginItemError)
        }
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PluginPrefixError {
    #[error("Invalid `plugin_prefix`: expected 8 to 32 hexadecimal characters.")]
    InvalidFormat,
}

/// Strictly validated 8..=32-character lowercase hexadecimal plugin UUID prefix used to filter
/// what a plugin imported (`/?src=<hex>` / `?plugin_prefix=<hex>`).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = PluginPrefix::validate, error = PluginPrefixError),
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
pub struct PluginPrefix(String);

impl PluginPrefix {
    pub const MIN_LEN: usize = 8;
    pub const MAX_LEN: usize = 32;

    fn validate(s: &str) -> Result<(), PluginPrefixError> {
        if !(Self::MIN_LEN..=Self::MAX_LEN).contains(&s.len())
            || !s.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(PluginPrefixError::InvalidFormat);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// The plugin that an import key names. A key of a person names none.
    pub fn from_import_key(key: &str) -> Option<Self> {
        let key = ExternalKey::try_new(key).ok()?;
        let plugin = key.is_import().then(|| key.as_str().split(':').nth(1))??;
        Self::try_new(plugin).ok()
    }
}

impl_str_partial_eq! {
    ImapFolder,
    PluginName,
    PluginPrefix,
}

impl_json_schema_delegate! {
    ImapFolder => String,
    PluginName => String,
    PluginPrefix => String,
}
