use std::collections::BTreeSet;
use std::ops::Range;
use std::str::FromStr;

use myctx_hidden_text::{first_hidden, mark_hidden, without_noise};
use myctx_secret::SecretText;
use nutype::nutype;

use crate::error::ValidationError;
use crate::macros::{to_ascii_lowercase_string, truncate_single_line};

/// Most documents that one request can archive.
pub const MAX_BULK_ARCHIVE_IDS: usize = 100;

name_validator!(DocumentTitle, DocumentTitleError, "Document title");

/// A user-supplied title for a document or import override.
#[nutype(
    sanitize(with = without_noise, trim),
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

    /// Trim and shorten the text of another system, and mark what hides text in it. A control character still causes an
    /// error, also behind the cut.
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

name_validator!(RecordTitle, RecordTitleError, "Title");

/// The title of a document or the name of a file. For a document, use [`DocumentTitle`], which is shorter.
#[nutype(
    sanitize(with = without_noise, trim),
    validate(with = RecordTitle::validate, error = RecordTitleError),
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
pub struct RecordTitle(String);

impl RecordTitle {
    pub const MAX_CHARS: usize = 1024;

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordPrefixError {
    #[error("prefix exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("prefix must not contain control characters")]
    ControlCharacters,
    #[error("prefix must not contain characters that hide text")]
    HidesText,
    #[error("prefix must not have an empty part or a space beside a slash")]
    EmptyPart,
}

/// The place of a record in its space, such as `Travel/2026`. Empty if it has none.
#[nutype(
    sanitize(with = without_empty_parts, trim),
    validate(with = RecordPrefix::validate, error = RecordPrefixError),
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
pub struct RecordPrefix(String);

fn without_empty_parts(raw: String) -> String {
    without_noise(raw)
        .split('/')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

impl RecordPrefix {
    pub const MAX_CHARS: usize = 500;

    fn validate(s: &str) -> Result<(), RecordPrefixError> {
        let actual = s.chars().count();
        if actual > Self::MAX_CHARS {
            return Err(RecordPrefixError::TooLong {
                max: Self::MAX_CHARS,
                actual,
            });
        }
        if s.chars().any(char::is_control) {
            return Err(RecordPrefixError::ControlCharacters);
        }
        if first_hidden(s).is_some() {
            return Err(RecordPrefixError::HidesText);
        }
        // Never true after the clean-up. It tells dbtype-lint what the clean-up leaves.
        if s.starts_with('/')
            || s.ends_with('/')
            || s.contains("//")
            || s.contains(" /")
            || s.contains("/ ")
        {
            return Err(RecordPrefixError::EmptyPart);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordTextError {
    #[error("`text` must not contain NUL bytes.")]
    NulByte,
    #[error(
        "`text` must not contain characters that hide text or turn it around. The first is character {place}, U+{:04X}.",
        u32::from(*.character)
    )]
    HidesText { place: usize, character: char },
}

/// A text of a record: the text of a document, the description of a file, what a text file says or who sent a mail. It
/// has any length and is kept as written, all of it or one page. PostgreSQL cannot keep a NUL byte, and nobody else
/// looks for one in a text that is encrypted. It can be sensitive, so it hides itself, also if it is not: the program
/// cannot tell them apart everywhere.
#[nutype(
    validate(with = RecordText::validate, error = RecordTextError),
    default = SecretText::from(""),
    derive(Debug, Clone, PartialEq, Eq, Default, AsRef, TryFrom, Deserialize)
)]
pub struct RecordText(SecretText);

impl RecordText {
    fn validate(text: &SecretText) -> Result<(), RecordTextError> {
        if text.expose().contains('\0') {
            return Err(RecordTextError::NulByte);
        }
        Ok(())
    }

    /// What somebody enters. It loses its noise, and is refused if it hides something. A saved text can be older than
    /// this rule or come from another system, so `try_new` reads it as it is.
    pub fn try_entered(text: impl Into<String>) -> Result<Self, RecordTextError> {
        let text = Self::try_new(without_noise(text.into()).into())?;
        match first_hidden(text.as_ref().expose()) {
            Some((place, character)) => Err(RecordTextError::HidesText { place, character }),
            None => Ok(text),
        }
    }

    /// The characters in this range, and how many the text has in all.
    pub fn page(&self, range: Range<usize>) -> (Self, i32) {
        let text = self.as_ref().expose();
        let at = |character| {
            text.char_indices()
                .nth(character)
                .map_or(text.len(), |(at, _)| at)
        };
        // Cut in one piece. A `String` that grows would leave unwiped parts of the text behind.
        let page = text.get(at(range.start)..at(range.end)).unwrap_or_default();
        let total = i32::try_from(text.chars().count()).unwrap_or(i32::MAX);
        // Never the default: a part of a text without NUL has none either.
        (Self::try_new(page.into()).unwrap_or_default(), total)
    }
}

impl FromStr for RecordText {
    type Err = RecordTextError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::try_new(text.into())
    }
}

name_validator!(Tag, TagError, "tag");

/// Normalized lowercase tag (`1..=64` Unicode scalar chars, trimmed, Unicode-lowercased, no control chars).
#[nutype(
    sanitize(with = without_noise, trim, lowercase),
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

    /// Count submitted entries before discarding blank and duplicate tags.
    pub fn normalize_document_tags(tags: &[String]) -> Result<Vec<String>, ValidationError> {
        let max_count = Self::MAX_PER_DOCUMENT;
        if tags.len() > max_count {
            return Err(ValidationError::TooManyTags { max_count });
        }
        Self::merge_list(tags, max_count)
    }

    /// Merge independent sources of tags. Only distinct normalized names count toward the limit.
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

name_validator!(ExternalKey, ExternalKeyError, "external_key");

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
    pub(super) const MAX_CHARS: usize = 200;

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// `email|thread|paperless:<connected_account id>:...` names a connected account record. Any other key is a
    /// person's own. Keep in step with `records_import_key`.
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
    #[error("description must not contain characters that hide text")]
    HidesText,
}

/// Validated short text annotation such as a circle description or link note.
#[nutype(
    sanitize(with = without_noise, trim),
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
        if first_hidden(s).is_some() {
            return Err(ShortDescriptionError::HidesText);
        }
        Ok(())
    }

    /// Shorten the text of another system, which can have any characters and any length.
    pub fn try_shortened(raw: &str) -> Result<Self, ShortDescriptionError> {
        let printable = raw.chars().filter(|c| !c.is_control());
        let short: String = printable.take(Self::MAX_CHARS).collect();
        Self::try_new(mark_hidden(&short))
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

name_validator!(AuditReason, AuditReasonError, "audit reason");

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`expected_revision` must be >= 1, not {0}.")]
pub struct ExpectedRevisionError(i32);

/// The revision of a record that the caller saw. A change is refused if the record has another one now.
#[nutype(
    validate(with = ExpectedRevision::validate, error = ExpectedRevisionError),
    derive(Debug, Clone, Copy, PartialEq, Eq)
)]
pub struct ExpectedRevision(i32);

impl ExpectedRevision {
    fn validate(revision: &i32) -> Result<(), ExpectedRevisionError> {
        if *revision < 1 {
            return Err(ExpectedRevisionError(*revision));
        }
        Ok(())
    }
}

/// Reason for a change, kept in the audit log (`1..=500` chars, trimmed, no control chars).
#[nutype(
    sanitize(with = without_noise, trim),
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
    pub const MAX_CHARS: usize = 500;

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

impl_str_partial_eq! {
    DocumentTitle,
    RecordTitle,
    RecordPrefix,
    Tag,
    ExternalKey,
    LinkRelation,
    ShortDescription,
    AuditReason,
}

impl_json_schema_delegate! {
    DocumentTitle => String,
    RecordTitle => String,
    RecordPrefix => String,
    Tag => String,
    ExternalKey => String,
    LinkRelation => String,
    ShortDescription => String,
    AuditReason => String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_document_limit_counts_blank_and_repeated_tags() -> anyhow::Result<()> {
        assert!(Tag::normalize_document_tags(&[])?.is_empty());
        let mut tags = vec![" Work ".into(), "work".into(), " ".into(), "HOME".into()];
        tags.resize(Tag::MAX_PER_DOCUMENT, String::new());
        assert_eq!(Tag::normalize_document_tags(&tags)?, ["home", "work"]);

        tags.push("work".into());
        assert_eq!(
            Tag::normalize_document_tags(&tags),
            Err(ValidationError::TooManyTags {
                max_count: Tag::MAX_PER_DOCUMENT
            })
        );
        assert_eq!(
            Tag::normalize_document_tags(&["bad\ntag".into()]),
            Err(ValidationError::Tag(TagError::ControlCharacters))
        );
        Ok(())
    }

    #[test]
    fn merging_counts_only_distinct_normalized_tags() -> anyhow::Result<()> {
        let tags = [" Work ", "work", " ", "HOME"];
        assert_eq!(Tag::merge_list(tags, 2)?, ["home", "work"]);
        assert_eq!(
            Tag::merge_list(tags, 1),
            Err(ValidationError::TooManyTags { max_count: 1 })
        );
        assert_eq!(
            Tag::merge_list(["home", "bad\ntag"], 1),
            Err(ValidationError::Tag(TagError::ControlCharacters))
        );
        Ok(())
    }
}
