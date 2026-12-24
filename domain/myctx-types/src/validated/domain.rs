use std::collections::BTreeSet;

use nutype::nutype;

use super::{ValidationError, to_ascii_lowercase_string};

macro_rules! optional_text {
    ($error:ty) => {
        /// Treat blank input as omitted. Apply normal validation to all other values.
        pub fn try_optional(raw: Option<&str>) -> Result<Option<Self>, $error> {
            raw.filter(|s| !s.trim().is_empty())
                .map(Self::try_new)
                .transpose()
        }
    };
}

// ============================================================================
// 5. CircleName & SpaceName
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CircleNameError {
    #[error("circle name must not be empty")]
    Empty,
    #[error("circle name exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("circle name must start with a lowercase ASCII letter (a-z)")]
    InvalidStart,
    #[error("circle name must match ^[a-z][a-z0-9_-]*$")]
    InvalidCharacters,
}

/// Validated circle slug (`^[a-z][a-z0-9_-]{0,62}$`, trimmed and ASCII-lowercased).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = CircleName::validate, error = CircleNameError),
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
pub struct CircleName(String);

impl CircleName {
    fn validate(s: &str) -> Result<(), CircleNameError> {
        // Every circle also names a space.
        SpaceName::validate(s).map_err(|err| match err {
            SpaceNameError::Empty => CircleNameError::Empty,
            SpaceNameError::InvalidStart => CircleNameError::InvalidStart,
            SpaceNameError::InvalidCharacters => CircleNameError::InvalidCharacters,
            SpaceNameError::TooLong { max, actual } => CircleNameError::TooLong { max, actual },
        })
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpaceNameError {
    #[error("space name must not be empty")]
    Empty,
    #[error("space name exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("space name must start with a lowercase ASCII letter (a-z)")]
    InvalidStart,
    #[error("space name must match ^[a-z][a-z0-9_-]*$")]
    InvalidCharacters,
}

/// Validated space slug (`^[a-z][a-z0-9_-]{0,62}$`, trimmed and ASCII-lowercased).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = SpaceName::validate, error = SpaceNameError),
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
pub struct SpaceName(String);

impl SpaceName {
    const MAX_CHARS: usize = 63;

    fn validate(s: &str) -> Result<(), SpaceNameError> {
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err(SpaceNameError::Empty);
        };
        if !first.is_ascii_lowercase() {
            return Err(SpaceNameError::InvalidStart);
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-')) {
            return Err(SpaceNameError::InvalidCharacters);
        }
        let len = s.chars().count();
        if len > Self::MAX_CHARS {
            return Err(SpaceNameError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        Ok(())
    }

    optional_text!(SpaceNameError);

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 6. Tag
// ============================================================================

single_line_validator!(Tag, TagError, "tag");

/// Normalized lowercase tag (`1..=64` Unicode scalar chars, trimmed, Unicode-lowercased, no control chars).
#[nutype(
    sanitize(trim, lowercase),
    validate(with = Tag::validate, error = TagError),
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
pub struct Tag(String);

impl Tag {
    pub const MAX_CHARS: usize = 64;

    pub const MAX_PER_DOCUMENT: usize = 50;

    /// Normalize document tags using the same limit for all writers.
    pub fn normalize_document_tags(tags: &[String]) -> Result<Vec<String>, ValidationError> {
        Self::normalize_list(tags, Self::MAX_PER_DOCUMENT)
    }

    /// Count submitted entries before discarding blank and duplicate tags.
    pub fn normalize_list(
        tags: &[String],
        max_count: usize,
    ) -> Result<Vec<String>, ValidationError> {
        if tags.len() > max_count {
            return Err(ValidationError::TooManyTags { max_count });
        }
        Self::merge_list(tags, max_count)
    }

    /// Merge independent tag sources. Only distinct normalized names count toward the limit.
    pub fn merge_list(
        tags: impl IntoIterator<Item = impl AsRef<str>>,
        max_count: usize,
    ) -> Result<Vec<String>, ValidationError> {
        let unique = tags
            .into_iter()
            .filter(|tag| !tag.as_ref().trim().is_empty())
            .try_fold(BTreeSet::new(), |mut unique, tag| {
                unique.insert(Self::try_new(tag.as_ref())?.into_inner());
                if unique.len() > max_count {
                    return Err(ValidationError::TooManyTags { max_count });
                }
                Ok(unique)
            })?;
        Ok(unique.into_iter().collect())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 7. ExternalKey
// ============================================================================

single_line_validator!(ExternalKey, ExternalKeyError, "external_key");

/// Stable idempotent document key (`1..=200` chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = ExternalKey::validate, error = ExternalKeyError),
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
pub struct ExternalKey(String);

impl ExternalKey {
    const MAX_CHARS: usize = 200;

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// `email|thread|paperless:<source id>:...` names a source record. Any other key is a
    /// person's own. Keep in step with `documents_external_key_check`.
    pub fn is_import(&self) -> bool {
        let mut parts = self.as_str().splitn(3, ':');
        matches!(parts.next(), Some("email" | "thread" | "paperless"))
            && parts.next().is_some_and(|id| {
                id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
            && parts.next().is_some()
    }
}

// ============================================================================
// 8. AuditReason & McpAuditReason
// ============================================================================

single_line_validator!(AuditReason, AuditReasonError, "audit reason");

/// Audit reason for console/admin/circle/content mutations (`1..=500` chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = AuditReason::validate, error = AuditReasonError),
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
pub struct AuditReason(String);

impl AuditReason {
    const MAX_CHARS: usize = 500;

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    optional_text!(AuditReasonError);

    /// Parse an optional user-supplied reason, falling back to the operation's default.
    pub fn parse_or_default(
        raw: Option<&str>,
        default: &'static str,
    ) -> Result<Self, AuditReasonError> {
        Self::try_optional(raw)?.map_or_else(|| Self::try_new(default), Ok)
    }
}

single_line_validator!(McpAuditReason, McpAuditReasonError, "reason");

/// Audit reason for MCP tool mutations (`1..=200` chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = McpAuditReason::validate, error = McpAuditReasonError),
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
pub struct McpAuditReason(String);

impl McpAuditReason {
    const MAX_CHARS: usize = 200;

    optional_text!(McpAuditReasonError);

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 9. LinkRelation
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkRelationError {
    #[error("link relation must not be empty")]
    Empty,
    #[error("link relation exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("link relation must start with a lowercase ASCII letter (a-z)")]
    InvalidStart,
    #[error("link relation must match ^[a-z][a-z0-9_]*$")]
    InvalidCharacters,
}

/// Typed document-link relation slug (`^[a-z][a-z0-9_]{0,31}$`, trimmed and ASCII-lowercased).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = LinkRelation::validate, error = LinkRelationError),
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
pub struct LinkRelation(String);

impl LinkRelation {
    const MAX_CHARS: usize = 32;

    fn validate(s: &str) -> Result<(), LinkRelationError> {
        if s.is_empty() {
            return Err(LinkRelationError::Empty);
        }
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err(LinkRelationError::Empty);
        };
        if !first.is_ascii_lowercase() {
            return Err(LinkRelationError::InvalidStart);
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return Err(LinkRelationError::InvalidCharacters);
        }
        let len = s.chars().count();
        if len > Self::MAX_CHARS {
            return Err(LinkRelationError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 10. ImapFolder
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

    optional_text!(ImapFolderError);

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

// ============================================================================
// 11. SourceName
// ============================================================================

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

    optional_text!(SourceNameError);

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 12. UploadFilename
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

// ============================================================================
// 13. ShortDescription (circle and file descriptions, document link notes)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShortDescriptionError {
    #[error("description exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("description must not contain control characters")]
    ControlCharacters,
}

/// Validated short text annotation such as a circle description or link note.
#[nutype(
    sanitize(trim),
    validate(with = ShortDescription::validate, error = ShortDescriptionError),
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
pub struct ShortDescription(String);

impl ShortDescription {
    pub const MAX_CHARS: usize = 500;

    fn validate(s: &str) -> Result<(), ShortDescriptionError> {
        let len = s.chars().count();
        if len > Self::MAX_CHARS {
            return Err(ShortDescriptionError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        if s.chars().any(char::is_control) {
            return Err(ShortDescriptionError::ControlCharacters);
        }
        Ok(())
    }

    truncated_text!(ShortDescriptionError);

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 14. Sha256Hex
// ============================================================================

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

single_line_validator!(DocumentTitle, DocumentTitleError, "Document title");

/// A user-supplied title for a document or import override.
#[nutype(
    sanitize(trim),
    validate(with = DocumentTitle::validate, error = DocumentTitleError),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        Display,
        AsRef,
        Deref,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct DocumentTitle(String);

impl DocumentTitle {
    pub const MAX_CHARS: usize = 300;

    optional_text!(DocumentTitleError);

    truncated_text!(DocumentTitleError);

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

single_line_validator!(AgentName, AgentNameError, "agent name");

/// User-visible MCP agent display name (`1..=80` single-line Unicode chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = AgentName::validate, error = AgentNameError),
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
pub struct AgentName(String);

impl AgentName {
    pub const MAX_CHARS: usize = 80;

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

/// Strictly validated 64-character lowercase SHA-256 hex digest identifying an MCP agent.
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
pub struct AgentId(String);

impl AgentId {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

/// Strictly validated 64-character lowercase SHA-256 hex digest identifying a secret field or file target.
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
pub struct SecretFieldId(String);

impl SecretFieldId {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

/// Strictly validated 64-character lowercase SHA-256 hex digest identifying an agent token connection.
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
pub struct ConnectionId(String);

impl ConnectionId {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretFieldKeyError {
    #[error("Secret field keys must not be empty.")]
    Empty,
    #[error(
        "Secret field key exceeds maximum length of {} characters.",
        SecretFieldKey::MAX_CHARS
    )]
    TooLong,
    #[error("Secret field keys must not contain control characters.")]
    ControlCharacters,
}

/// Exact JSON key. Trimming here could redirect a read or approval to another field.
#[nutype(
    validate(with = SecretFieldKey::validate, error = SecretFieldKeyError),
    derive(Debug, Clone, PartialEq, Eq, AsRef, Deref, TryFrom, Serialize, Deserialize)
)]
pub struct SecretFieldKey(String);

impl SecretFieldKey {
    const MAX_CHARS: usize = 128;

    fn validate(key: &str) -> Result<(), SecretFieldKeyError> {
        if key.trim().is_empty() {
            return Err(SecretFieldKeyError::Empty);
        }
        if key.chars().count() > Self::MAX_CHARS {
            return Err(SecretFieldKeyError::TooLong);
        }
        if key.chars().any(char::is_control) {
            return Err(SecretFieldKeyError::ControlCharacters);
        }
        Ok(())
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

#[cfg(test)]
mod tests;
