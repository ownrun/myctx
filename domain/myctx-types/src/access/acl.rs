use nutype::nutype;
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};

use crate::macros::to_ascii_lowercase_string;

// Access role on a document or circle (`read < write < owner`).
// Note: kept as a non-doc comment so `schemars` does not repeat a description string
// on every inlined MCP tool parameter.
#[dbtype::dbtype("context.circle_members.role", "context.document_members.role")]
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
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
pub enum AclRole {
    Read,
    Write,
    Owner,
}

impl AclRole {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// Numeric access rank matching SQL `context.my_document_access` / `my_circle_access` (`1..=3`).
    pub const fn level(self) -> i16 {
        match self {
            Self::Read => 1,
            Self::Write => 2,
            Self::Owner => 3,
        }
    }

    /// Decode a SQL numeric access rank (`1 = read`, `2 = write`, `3 = owner`).
    pub const fn from_level(level: i16) -> Option<Self> {
        match level {
            1 => Some(Self::Read),
            2 => Some(Self::Write),
            3 => Some(Self::Owner),
            _ => None,
        }
    }

    pub const fn is_owner(self) -> bool {
        matches!(self, Self::Owner)
    }

    pub const fn can_write(self) -> bool {
        matches!(self, Self::Write | Self::Owner)
    }

    pub fn parse_case_insensitive(raw: &str) -> Option<Self> {
        raw.trim().parse().ok()
    }
}

// Access level granted when linking a document to a circle (`read < write`).
// Note: kept as a non-doc comment so `schemars` does not repeat a description string
// on every inlined MCP tool parameter.
#[dbtype::dbtype("context.document_circles.access")]
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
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
pub enum CircleAccess {
    Read,
    Write,
}

impl CircleAccess {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub fn parse_case_insensitive(raw: &str) -> Option<Self> {
        raw.trim().parse().ok()
    }
}

/// Persisted decision state of a secret approval row (`pending`, `once`, `always`).
#[dbtype::dbtype("vault.secret_approvals.decision")]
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
pub enum ApprovalDecision {
    Pending,
    Once,
    Always,
}

impl ApprovalDecision {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub const fn is_pending(self) -> bool {
        matches!(self, Self::Pending)
    }
}

/// Action submitted by the Console to decide or revoke secret approval rows.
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
pub enum ApprovalAction {
    Once,
    Always,
    Deny,
    Revoke,
    RevokeAgent,
    RevokeConnection,
    RevokeField,
}

impl ApprovalAction {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub fn parse_exact(raw: &str) -> Option<Self> {
        raw.parse().ok()
    }
}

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
#[dbtype::dbtype("context.circles.name", "mcp.user_invites.starter_circles")]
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
#[dbtype::dbtype(
    "context.documents.space",
    "context.document_keys.space",
    "context.audit_log.space",
    "vault.secret_versions.space"
)]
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
    pub(super) const MAX_CHARS: usize = 63;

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

    /// Treat blank input as omitted. Apply normal validation to all other values.
    pub fn try_optional(raw: Option<&str>) -> Result<Option<Self>, SpaceNameError> {
        raw.filter(|s| !s.trim().is_empty())
            .map(Self::try_new)
            .transpose()
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

impl_str_partial_eq! {
    CircleName,
    SpaceName,
}

#[cfg(feature = "schemars")]
impl_json_schema_delegate! {
    CircleName => String,
    SpaceName => String,
}
