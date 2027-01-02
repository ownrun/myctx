mod bitwarden;
mod mail;
mod paperless;
#[cfg(test)]
mod tests;

use std::fmt;

pub use bitwarden::*;
pub use mail::*;
use myctx_hidden_text::without_noise;
use nutype::nutype;
pub use paperless::*;
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};

use crate::content::MAX_QUERY_CHARS;
use crate::macros::to_ascii_lowercase_string;

/// Most mails of one conversation that one import takes.
pub const MAX_THREAD_IMPORT_MESSAGES: usize = 25;

// ============================================================================
// Connected account & Sync Enums
// ============================================================================

// Kind of a connected account (`imap`, `paperless` or `bitwarden`).
// The tools for assistants that have a kind are for mail and Paperless. A password manager has tools of its own, so the
// schemas do not name it.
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
pub enum ConnectorKind {
    #[default]
    Imap,
    Paperless,
    Bitwarden,
}

impl ConnectorKind {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// What assistants may do with a connected account. The person sets it for the account, and can set it for one assistant.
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
#[strum(serialize_all = "snake_case")]
pub enum AccountAccess {
    /// Use it without asking.
    Allow,
    /// Ask the person first. One click sets the assistant to [`Self::Allow`].
    Ask,
    /// Only know that it is there.
    Deny,
}

impl AccountAccess {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// For a new account, if the person does not choose. The names of all logins say a lot about a person.
    pub fn default_of(kind: ConnectorKind) -> Self {
        match kind {
            ConnectorKind::Imap | ConnectorKind::Paperless => Self::Allow,
            ConnectorKind::Bitwarden => Self::Ask,
        }
    }

    /// What [`Self::Allow`] means, for the page of the account and for the page of a request.
    pub fn allows(kind: ConnectorKind) -> &'static str {
        match kind {
            ConnectorKind::Imap => {
                "An assistant can search and read everything in this mailbox. It can import from it, move mails to the archive and back, and save drafts, only as far as its level and sign-in allow. Moving mail to the trash needs your click each time. Allow does not turn on sending. Mail can hold login codes, and anybody can send you one."
            }
            ConnectorKind::Paperless => {
                "An assistant can search and read everything on this Paperless server. It can import from it and upload documents and files from myctx only as far as its level and sign-in allow. Moving a document and all its versions to the trash needs your click each time."
            }
            ConnectorKind::Bitwarden => {
                "An assistant can find logins, cards, notes and personal details in the list of this password manager: names, web addresses, apps, usernames, folders, collections, the names of your own fields and which secrets there are. It can ask you for a secret, and you allow each one here and on your phone."
            }
        }
    }
}

/// The server that gets the login of a connected account, such as `imap:imap.example.com:993:implicit`. Every saved login
/// names it and opens only with the same text. It starts with a kind, so different connectors never have the same one.
/// Nothing checks that a connector gives its own kind.
#[nutype(derive(Debug, Clone, PartialEq, Eq, Display), constructor(visibility = private))]
pub struct ConnectedAccountEndpoint(String);

impl ConnectedAccountEndpoint {
    /// `server` must stay the same text as long as it is the same server.
    pub fn of(kind: ConnectorKind, server: impl std::fmt::Display) -> Self {
        Self::new(format!("{kind}:{server}"))
    }
}

/// The settings of one connection, as its system has them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectorSettings {
    Imap(MailSettings),
    Paperless(PaperlessSettings),
    Bitwarden(BitwardenSettings),
}

impl ConnectorSettings {
    pub fn kind(&self) -> ConnectorKind {
        match self {
            Self::Imap(_) => ConnectorKind::Imap,
            Self::Paperless(_) => ConnectorKind::Paperless,
            Self::Bitwarden(_) => ConnectorKind::Bitwarden,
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

// Background polling mode for connected accounts (`manual` or `auto`).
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

/// Import triage status of a connected account item (`new`, `imported`, `archived`, `dismissed`).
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

// Filter for connected account search results (`all`, `new`, `imported`, `archived`, `dismissed`).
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
pub enum ConnectedAccountStatusFilter {
    All,
    New,
    Imported,
    Archived,
    Dismissed,
}

impl ConnectedAccountStatusFilter {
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

/// Outcome of importing a single connected account record (`created`, `existing`, `archived_skip`).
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
// Search
// ============================================================================

single_line_validator!(SearchTerm, SearchTermError, "search term");

/// A search has several fields with such a text, so the error names the one that is wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{field}`: {source}")]
pub struct SearchFieldError {
    field: &'static str,
    source: SearchTermError,
}

/// What a search looks for in a connected account: words, or a sender. It becomes a part of a command for the other
/// system, so it has no control characters.
#[nutype(
    sanitize(trim),
    validate(with = SearchTerm::validate, error = SearchTermError),
    derive(Clone, PartialEq, Eq, Hash, AsRef, Deref)
)]
pub struct SearchTerm(String);

/// It can be private, so it hides itself.
impl fmt::Debug for SearchTerm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl SearchTerm {
    const MAX_CHARS: usize = MAX_QUERY_CHARS;

    /// What a caller sent in `field`. Blank means that nobody entered it.
    pub fn of_field(
        field: &'static str,
        raw: Option<&str>,
    ) -> Result<Option<Self>, SearchFieldError> {
        raw.filter(|raw| !raw.trim().is_empty())
            .map(Self::try_new)
            .transpose()
            .map_err(|source| SearchFieldError { field, source })
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// ConnectedAccountName, ConnectedAccountPrefix & ImapFolder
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

// How an assistant can move a mail. A doc comment here would go into the list of tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[schemars(inline)]
#[serde(rename_all = "snake_case")]
pub enum MoveAction {
    Archive,
    // Back to where it was.
    Unarchive,
    // To the trash, after the person agrees.
    Delete,
}

impl From<MoveAction> for MailAction {
    fn from(action: MoveAction) -> Self {
        match action {
            MoveAction::Archive => Self::Archive,
            MoveAction::Unarchive => Self::Unarchive,
            MoveAction::Delete => Self::Delete,
        }
    }
}

/// What an assistant can change in a mailbox.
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
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum MailAction {
    Archive,
    Unarchive,
    /// Move to the mailbox trash after the person chose the mails.
    Delete,
    /// Send the exact message that the person approved.
    Send,
    /// Save a new mail that nobody has sent.
    Draft,
}

impl MailAction {
    /// Whether the person allows it with a click, each time.
    pub fn asks_first(self) -> bool {
        match self {
            Self::Archive | Self::Unarchive | Self::Draft => false,
            Self::Delete | Self::Send => true,
        }
    }
}

/// What came of a change in a mailbox.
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
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum MailChangeState {
    Done,
    /// Nothing changed.
    Failed,
    /// Nobody knows if the mail server did it.
    Unknown,
}

/// What an assistant can change in a connected file account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectedFileAction {
    Upload,
    Delete,
}

impl ConnectedFileAction {
    pub fn asks_first(self) -> bool {
        match self {
            Self::Upload => false,
            Self::Delete => true,
        }
    }
}

/// The result of changing one file in another system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, AsRefStr, EnumString)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum FileChangeState {
    Done,
    Failed,
    /// Includes an upload whose processing has not finished.
    Unknown,
}

single_line_validator!(SyncPart, SyncPartError, "part of a connected account");

/// A part of a connected account that syncs on its own, such as a folder of a mailbox.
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

name_validator!(
    ConnectedAccountName,
    ConnectedAccountNameError,
    "connected account name"
);

/// Validated ingestion connected account display name (`1..=120` chars, trimmed, no control chars).
#[nutype(
    sanitize(with = without_noise, trim),
    validate(with = ConnectedAccountName::validate, error = ConnectedAccountNameError),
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
pub struct ConnectedAccountName(String);

impl ConnectedAccountName {
    const MAX_CHARS: usize = 120;

    /// Treat blank input as omitted. Apply normal validation to all other values.
    pub fn try_optional(raw: Option<&str>) -> Result<Option<Self>, ConnectedAccountNameError> {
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
pub struct ConnectedAccountItemError;

/// Names one mail or Paperless document with its connected account. Who gets it copies it and does not take it apart. It is not
/// signed, so the server checks each time that the connected account belongs to the person.
#[nutype(
    sanitize(trim),
    validate(with = ConnectedAccountItem::validate, error = ConnectedAccountItemError),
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
pub struct ConnectedAccountItem(String);

impl ConnectedAccountItem {
    /// Longer than the longest name of a folder needs.
    const MAX_CHARS: usize = 4000;

    fn validate(s: &str) -> Result<(), ConnectedAccountItemError> {
        let is_base64url = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
        if (1..=Self::MAX_CHARS).contains(&s.len()) && s.bytes().all(is_base64url) {
            Ok(())
        } else {
            Err(ConnectedAccountItemError)
        }
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectedAccountPrefixError {
    #[error("Invalid `connected_account_prefix`: expected 8 to 32 hexadecimal characters.")]
    InvalidFormat,
}

/// Strictly validated 8..=32-character lowercase hexadecimal connected account UUID prefix used to filter
/// synced email documents (`/?src=<hex>` / `?connected_account_prefix=<hex>`).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = ConnectedAccountPrefix::validate, error = ConnectedAccountPrefixError),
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
pub struct ConnectedAccountPrefix(String);

impl ConnectedAccountPrefix {
    pub const MIN_LEN: usize = 8;
    pub const MAX_LEN: usize = 32;

    fn validate(s: &str) -> Result<(), ConnectedAccountPrefixError> {
        if !(Self::MIN_LEN..=Self::MAX_LEN).contains(&s.len())
            || !s.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ConnectedAccountPrefixError::InvalidFormat);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Extract a validated `ConnectedAccountPrefix` from an `email:<hex>:<rest>` external key.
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
    ConnectedAccountName,
    ConnectedAccountPrefix,
}

impl_json_schema_delegate! {
    ImapFolder => String,
    ConnectedAccountName => String,
    ConnectedAccountPrefix => String,
}
