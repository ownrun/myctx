use nutype::nutype;

use super::to_ascii_lowercase_string;

pub const MAX_CIRCLE_NAME_LEN: usize = 63;
pub const MAX_SPACE_NAME_LEN: usize = 63;
pub const MAX_TAG_CHARS: usize = 64;
pub const MAX_EXTERNAL_KEY_CHARS: usize = 200;
pub const MAX_AUDIT_REASON_CHARS: usize = 500;
pub const MAX_MCP_AUDIT_REASON_CHARS: usize = 200;
pub const MAX_LINK_RELATION_CHARS: usize = 32;
pub const MAX_IMAP_FOLDER_CHARS: usize = 200;
pub const MAX_SOURCE_NAME_CHARS: usize = 120;
pub const MAX_UPLOAD_FILENAME_CHARS: usize = 255;
pub const MAX_SHORT_DESCRIPTION_CHARS: usize = 500;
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
    if s.is_empty() {
        return Err(CircleNameError::Empty);
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return Err(CircleNameError::Empty);
    };
    if !first.is_ascii_lowercase() {
        return Err(CircleNameError::InvalidStart);
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-')) {
        return Err(CircleNameError::InvalidCharacters);
    }
    let len = s.chars().count();
    if len > MAX_CIRCLE_NAME_LEN {
        return Err(CircleNameError::TooLong {
            max: MAX_CIRCLE_NAME_LEN,
            actual: len,
        });
    }
    Ok(())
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
    if s.is_empty() {
        return Err(SpaceNameError::Empty);
    }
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
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 6. Tag
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TagError {
    #[error("tag must not be empty")]
    Empty,
    #[error("tag exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("tag must not contain control characters")]
    ControlCharacters,
}

fn validate_tag(s: &str) -> Result<(), TagError> {
    if s.is_empty() {
        return Err(TagError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_TAG_CHARS {
        return Err(TagError::TooLong {
            max: MAX_TAG_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(TagError::ControlCharacters);
    }
    Ok(())
}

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
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 7. ExternalKey
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExternalKeyError {
    #[error("external_key must not be empty")]
    Empty,
    #[error("external_key exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("external_key must not contain control characters")]
    ControlCharacters,
}

fn validate_external_key(s: &str) -> Result<(), ExternalKeyError> {
    if s.is_empty() {
        return Err(ExternalKeyError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_EXTERNAL_KEY_CHARS {
        return Err(ExternalKeyError::TooLong {
            max: MAX_EXTERNAL_KEY_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(ExternalKeyError::ControlCharacters);
    }
    Ok(())
}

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

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditReasonError {
    #[error("audit reason must not be empty")]
    Empty,
    #[error("audit reason exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("audit reason must not contain control characters")]
    ControlCharacters,
}

fn validate_audit_reason(s: &str) -> Result<(), AuditReasonError> {
    if s.is_empty() {
        return Err(AuditReasonError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_AUDIT_REASON_CHARS {
        return Err(AuditReasonError::TooLong {
            max: MAX_AUDIT_REASON_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(AuditReasonError::ControlCharacters);
    }
    Ok(())
}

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

    /// Parse an optional user-supplied reason, falling back to `default` when absent or blank.
    pub fn parse_or_default(
        raw: Option<&str>,
        default: &'static str,
    ) -> Result<Self, AuditReasonError> {
        match raw.map(str::trim) {
            None | Some("") => Self::try_new(default),
            Some(trimmed) => Self::try_new(trimmed),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum McpAuditReasonError {
    #[error("reason must not be empty")]
    Empty,
    #[error("reason exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("reason must not contain control characters")]
    ControlCharacters,
}

fn validate_mcp_audit_reason(s: &str) -> Result<(), McpAuditReasonError> {
    if s.is_empty() {
        return Err(McpAuditReasonError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_MCP_AUDIT_REASON_CHARS {
        return Err(McpAuditReasonError::TooLong {
            max: MAX_MCP_AUDIT_REASON_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(McpAuditReasonError::ControlCharacters);
    }
    Ok(())
}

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

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImapFolderError {
    #[error("IMAP folder name must not be empty")]
    Empty,
    #[error("IMAP folder name exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("IMAP folder name must not contain control characters")]
    ControlCharacters,
}

fn validate_imap_folder(s: &str) -> Result<(), ImapFolderError> {
    if s.is_empty() {
        return Err(ImapFolderError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_IMAP_FOLDER_CHARS {
        return Err(ImapFolderError::TooLong {
            max: MAX_IMAP_FOLDER_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(ImapFolderError::ControlCharacters);
    }
    Ok(())
}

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

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceNameError {
    #[error("source name must not be empty")]
    Empty,
    #[error("source name exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("source name must not contain control characters")]
    ControlCharacters,
}

fn validate_source_name(s: &str) -> Result<(), SourceNameError> {
    if s.is_empty() {
        return Err(SourceNameError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_SOURCE_NAME_CHARS {
        return Err(SourceNameError::TooLong {
            max: MAX_SOURCE_NAME_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(SourceNameError::ControlCharacters);
    }
    Ok(())
}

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

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UploadFilenameError {
    #[error("filename must not be empty")]
    Empty,
    #[error("filename exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("filename must not contain control characters")]
    ControlCharacters,
}

fn validate_upload_filename(s: &str) -> Result<(), UploadFilenameError> {
    if s.is_empty() {
        return Err(UploadFilenameError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_UPLOAD_FILENAME_CHARS {
        return Err(UploadFilenameError::TooLong {
            max: MAX_UPLOAD_FILENAME_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(UploadFilenameError::ControlCharacters);
    }
    Ok(())
}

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
// 13. ShortDescription (Circle description & Document link note)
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
    if len > MAX_SHORT_DESCRIPTION_CHARS {
        return Err(ShortDescriptionError::TooLong {
            max: MAX_SHORT_DESCRIPTION_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(ShortDescriptionError::ControlCharacters);
    }
    Ok(())
}

/// Validated short text annotation such as a circle description or link note (`0..=500` chars, trimmed, no control chars).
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
