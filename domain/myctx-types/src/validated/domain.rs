use nutype::nutype;

use super::{ValidationError, to_ascii_lowercase_string};

pub const MAX_SPACE_NAME_LEN: usize = 63;
pub const MAX_DOCUMENT_TITLE_CHARS: usize = 300;
pub const MAX_SECRET_KEY_CHARS: usize = 128;
pub const MAX_DOCUMENT_TAGS: usize = 50;
pub const MAX_TAG_CHARS: usize = 64;
pub const MAX_EXTERNAL_KEY_CHARS: usize = 200;
pub const MAX_AUDIT_REASON_CHARS: usize = 500;
pub const MAX_MCP_AUDIT_REASON_CHARS: usize = 200;
pub const MAX_LINK_RELATION_CHARS: usize = 32;
pub const MAX_IMAP_FOLDER_CHARS: usize = 200;
pub const MAX_SOURCE_NAME_CHARS: usize = 120;
pub const MAX_UPLOAD_FILENAME_CHARS: usize = 255;
pub const SHA256_HEX_LEN: usize = 64;

fn sanitize_imap_folder(s: String) -> String {
    let trimmed = s.trim();
    if trimmed.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_string()
    } else {
        trimmed.to_string()
    }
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

fn validate_circle_name(s: &str) -> Result<(), CircleNameError> {
    // Every circle also names a space.
    validate_space_name(s).map_err(|err| match err {
        SpaceNameError::Empty => CircleNameError::Empty,
        SpaceNameError::InvalidStart => CircleNameError::InvalidStart,
        SpaceNameError::InvalidCharacters => CircleNameError::InvalidCharacters,
        SpaceNameError::TooLong { max, actual } => CircleNameError::TooLong { max, actual },
    })
}

/// Validated circle slug (`^[a-z][a-z0-9_-]{0,62}$`, trimmed and ASCII-lowercased).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = validate_circle_name, error = CircleNameError),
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

fn validate_space_name(s: &str) -> Result<(), SpaceNameError> {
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
    if len > MAX_SPACE_NAME_LEN {
        return Err(SpaceNameError::TooLong {
            max: MAX_SPACE_NAME_LEN,
            actual: len,
        });
    }
    Ok(())
}

/// Validated space slug (`^[a-z][a-z0-9_-]{0,62}$`, trimmed and ASCII-lowercased).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = validate_space_name, error = SpaceNameError),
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
    /// Blank form fields and omitted filters both mean no explicit space.
    pub fn try_optional(raw: Option<&str>) -> Result<Option<Self>, SpaceNameError> {
        raw.filter(|s| !s.trim().is_empty())
            .map(Self::try_new)
            .transpose()
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 6. Tag
// ============================================================================

single_line_validator!(validate_tag, TagError, "tag", MAX_TAG_CHARS);

/// Normalized lowercase tag (`1..=64` Unicode scalar chars, trimmed, Unicode-lowercased, no control chars).
#[nutype(
    sanitize(trim, lowercase),
    validate(with = validate_tag, error = TagError),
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
    /// Count submitted entries before discarding blank and duplicate tags.
    pub fn normalize_list(
        tags: &[String],
        max_count: usize,
    ) -> Result<Vec<String>, ValidationError> {
        if tags.len() > max_count {
            return Err(ValidationError::TooManyTags { max_count });
        }
        let mut normalized = Vec::with_capacity(tags.len());
        for tag in tags {
            if !tag.trim().is_empty() {
                normalized.push(Self::try_new(tag)?.into_inner());
            }
        }
        normalized.sort_unstable();
        normalized.dedup();
        Ok(normalized)
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 7. ExternalKey
// ============================================================================

single_line_validator!(
    validate_external_key,
    ExternalKeyError,
    "external_key",
    MAX_EXTERNAL_KEY_CHARS
);

/// Stable idempotent document key (`1..=200` chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = validate_external_key, error = ExternalKeyError),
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
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 8. AuditReason & McpAuditReason
// ============================================================================

single_line_validator!(
    validate_audit_reason,
    AuditReasonError,
    "audit reason",
    MAX_AUDIT_REASON_CHARS
);

/// Audit reason for console/admin/circle/content mutations (`1..=500` chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = validate_audit_reason, error = AuditReasonError),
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
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Treat omitted and blank reasons alike. Validate supplied text without truncating it.
    pub fn parse_optional(raw: Option<&str>) -> Result<Option<Self>, AuditReasonError> {
        raw.filter(|s| !s.trim().is_empty())
            .map(Self::try_new)
            .transpose()
    }

    /// Parse an optional user-supplied reason, falling back to the operation's default.
    pub fn parse_or_default(
        raw: Option<&str>,
        default: &'static str,
    ) -> Result<Self, AuditReasonError> {
        Self::parse_optional(raw)?.map_or_else(|| Self::try_new(default), Ok)
    }
}

single_line_validator!(
    validate_mcp_audit_reason,
    McpAuditReasonError,
    "reason",
    MAX_MCP_AUDIT_REASON_CHARS
);

/// Audit reason for MCP tool mutations (`1..=200` chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = validate_mcp_audit_reason, error = McpAuditReasonError),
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

fn validate_link_relation(s: &str) -> Result<(), LinkRelationError> {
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
    if len > MAX_LINK_RELATION_CHARS {
        return Err(LinkRelationError::TooLong {
            max: MAX_LINK_RELATION_CHARS,
            actual: len,
        });
    }
    Ok(())
}

/// Typed document-link relation slug (`^[a-z][a-z0-9_]{0,31}$`, trimmed and ASCII-lowercased).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = validate_link_relation, error = LinkRelationError),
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
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 10. ImapFolder
// ============================================================================

single_line_validator!(
    validate_imap_folder,
    ImapFolderError,
    "IMAP folder name",
    MAX_IMAP_FOLDER_CHARS
);

/// Validated IMAP folder name (`1..=200` printable chars, trimmed, RFC 3501 `INBOX` canonicalized).
#[nutype(
    sanitize(with = sanitize_imap_folder),
    validate(with = validate_imap_folder, error = ImapFolderError),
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

single_line_validator!(
    validate_source_name,
    SourceNameError,
    "source name",
    MAX_SOURCE_NAME_CHARS
);

/// Validated ingestion source display name (`1..=120` chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = validate_source_name, error = SourceNameError),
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
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 12. UploadFilename
// ============================================================================

single_line_validator!(
    validate_upload_filename,
    UploadFilenameError,
    "filename",
    MAX_UPLOAD_FILENAME_CHARS
);

/// Validated attachment filename (`1..=255` chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = validate_upload_filename, error = UploadFilenameError),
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

fn validate_short_description(s: &str) -> Result<(), ShortDescriptionError> {
    let len = s.chars().count();
    if len > ShortDescription::MAX_CHARS {
        return Err(ShortDescriptionError::TooLong {
            max: ShortDescription::MAX_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(ShortDescriptionError::ControlCharacters);
    }
    Ok(())
}

/// Validated short text annotation such as a circle description or link note.
#[nutype(
    sanitize(trim),
    validate(with = validate_short_description, error = ShortDescriptionError),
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

    /// Bound free-form upload metadata without imposing single-line validation.
    /// Use `try_new` for fields that must reject long or multiline input.
    pub fn truncate(raw: &str) -> String {
        raw.trim().chars().take(Self::MAX_CHARS).collect()
    }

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

fn validate_sha256_hex(s: &str) -> Result<(), Sha256HexError> {
    if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Sha256HexError::InvalidHexCharacters);
    }
    let len = s.chars().count();
    if len != SHA256_HEX_LEN {
        return Err(Sha256HexError::InvalidLength {
            expected: SHA256_HEX_LEN,
            actual: len,
        });
    }
    Ok(())
}

/// Strictly validated 64-character lowercase SHA-256 hex digest (`[0-9a-f]{64}`).
#[nutype(
    validate(with = validate_sha256_hex, error = Sha256HexError),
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
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

single_line_validator!(
    validate_document_title,
    DocumentTitleError,
    "Document title",
    MAX_DOCUMENT_TITLE_CHARS
);

/// A user-supplied title for a document or import override.
#[nutype(
    sanitize(trim),
    validate(with = validate_document_title, error = DocumentTitleError),
    derive(Debug, Clone, PartialEq, Eq, AsRef, Deref, TryFrom, Serialize, Deserialize)
)]
pub struct DocumentTitle(String);

impl DocumentTitle {
    /// Clean a title supplied by an external source. Callers choose a fallback
    /// for empty titles. Explicit user overrides always use strict validation.
    pub fn from_import(raw: &str) -> Option<Self> {
        let cleaned: String = raw
            .chars()
            .filter(|c| !c.is_control())
            .skip_while(|c| c.is_whitespace())
            .take(MAX_DOCUMENT_TITLE_CHARS)
            .collect();
        Self::try_new(cleaned).ok()
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretFieldKeyError {
    #[error("Secret field keys must not be empty.")]
    Empty,
    #[error("Secret field key exceeds maximum length of {MAX_SECRET_KEY_CHARS} characters.")]
    TooLong,
    #[error("Secret field keys must not contain control characters.")]
    ControlCharacters,
}

fn validate_secret_field_key(key: &str) -> Result<(), SecretFieldKeyError> {
    if key.trim().is_empty() {
        return Err(SecretFieldKeyError::Empty);
    }
    if key.chars().count() > MAX_SECRET_KEY_CHARS {
        return Err(SecretFieldKeyError::TooLong);
    }
    if key.chars().any(char::is_control) {
        return Err(SecretFieldKeyError::ControlCharacters);
    }
    Ok(())
}

/// Exact JSON key. Trimming here could redirect a read or approval to another field.
#[nutype(
    validate(with = validate_secret_field_key, error = SecretFieldKeyError),
    derive(Debug, Clone, PartialEq, Eq, AsRef, Deref, TryFrom, Serialize, Deserialize)
)]
pub struct SecretFieldKey(String);

impl SecretFieldKey {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[cfg(test)]
mod tests;
