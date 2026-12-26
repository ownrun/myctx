use std::collections::BTreeSet;

use nutype::nutype;

use crate::error::ValidationError;
use crate::macros::{to_ascii_lowercase_string, truncate_single_line};

single_line_validator!(DocumentTitle, DocumentTitleError, "Document title");

/// A user-supplied title for a document or import override.
#[dbtype::dbtype("context.documents.title")]
#[nutype(
    sanitize(trim),
    validate(with = DocumentTitle::validate, error = DocumentTitleError),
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
pub struct DocumentTitle(String);

impl DocumentTitle {
    pub const MAX_CHARS: usize = 300;

    /// Treat blank input as omitted. Apply normal validation to all other values.
    pub fn try_optional(raw: Option<&str>) -> Result<Option<Self>, DocumentTitleError> {
        raw.filter(|s| !s.trim().is_empty())
            .map(Self::try_new)
            .transpose()
    }

    /// Trim and shorten to the character limit, then apply normal validation.
    /// Invalid characters in the discarded suffix still cause an error.
    pub fn try_truncated(raw: impl AsRef<str>) -> Result<Self, DocumentTitleError> {
        match truncate_single_line(raw.as_ref(), Self::MAX_CHARS) {
            Some(slice) => Self::try_new(slice),
            None => Err(DocumentTitleError::ControlCharacters),
        }
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

single_line_validator!(Tag, TagError, "tag");

/// Normalized lowercase tag (`1..=64` Unicode scalar chars, trimmed, Unicode-lowercased, no control chars).
#[dbtype::dbtype("context.documents.tags")]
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

single_line_validator!(ExternalKey, ExternalKeyError, "external_key");

/// Stable idempotent document key (`1..=200` chars, trimmed, no control chars).
#[dbtype::dbtype(
    "context.documents.external_key",
    "context.document_keys.key",
    "ingest.email_triage.external_key"
)]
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
    pub(super) const MAX_CHARS: usize = 200;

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
#[dbtype::dbtype("context.document_links.relation")]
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
    pub(super) const MAX_CHARS: usize = 32;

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

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShortDescriptionError {
    #[error("description exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("description must not contain control characters")]
    ControlCharacters,
}

/// Validated short text annotation such as a circle description or link note.
#[dbtype::dbtype(
    "context.circles.description",
    "context.document_links.note",
    "vault.files.description",
    "mcp.blob_uploads.description"
)]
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

    /// Trim and shorten to the character limit, then apply normal validation.
    /// Invalid characters in the discarded suffix still cause an error.
    pub fn try_truncated(raw: impl AsRef<str>) -> Result<Self, ShortDescriptionError> {
        match truncate_single_line(raw.as_ref(), Self::MAX_CHARS) {
            Some(slice) => Self::try_new(slice),
            None => Err(ShortDescriptionError::ControlCharacters),
        }
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

single_line_validator!(AuditReason, AuditReasonError, "audit reason");

/// Audit reason for console/admin/circle/content mutations (`1..=500` chars, trimmed, no control chars).
#[dbtype::dbtype(
    "context.audit_log.change_reason",
    "vault.secret_versions.change_reason",
    "mcp.blob_uploads.reason"
)]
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
    pub(super) const MAX_CHARS: usize = 500;

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Treat blank input as omitted. Apply normal validation to all other values.
    pub fn try_optional(raw: Option<&str>) -> Result<Option<Self>, AuditReasonError> {
        raw.filter(|s| !s.trim().is_empty())
            .map(Self::try_new)
            .transpose()
    }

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
    pub(super) const MAX_CHARS: usize = 200;

    /// Treat blank input as omitted. Apply normal validation to all other values.
    pub fn try_optional(raw: Option<&str>) -> Result<Option<Self>, McpAuditReasonError> {
        raw.filter(|s| !s.trim().is_empty())
            .map(Self::try_new)
            .transpose()
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

impl_str_partial_eq! {
    DocumentTitle,
    Tag,
    ExternalKey,
    LinkRelation,
    ShortDescription,
    AuditReason,
    McpAuditReason,
}

#[cfg(feature = "schemars")]
impl_json_schema_delegate! {
    DocumentTitle => String,
    Tag => String,
    ExternalKey => String,
    LinkRelation => String,
    ShortDescription => String,
    AuditReason => String,
    McpAuditReason => String,
}
