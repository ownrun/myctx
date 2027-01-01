use myctx_hidden_text::{first_hidden, without_noise};
use nutype::nutype;

use crate::macros::truncate_single_line;

/// The actor that the logs of records and connected accounts name when a person uses the console.
pub const AUDIT_ACTOR_UI: &str = "sources-ui";

/// The same in the log of sign-ins. Old entries have both names, so neither can change.
pub const AUTH_ACTOR_UI: &str = "console-ui";

/// The actors that are no assistant: the console, the sync, the worker for files and the administrator. No app that signs
/// in may have one of these names.
pub const SERVER_ACTORS: [&str; 7] = [
    AUDIT_ACTOR_UI,
    AUTH_ACTOR_UI,
    "email-sync",
    "sync-scheduler",
    "sync-cli",
    "file-worker",
    "myctx-cli",
];

// ============================================================================
// Username (DbRole)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UsernameError {
    #[error("username must not be empty")]
    Empty,
    #[error("username exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("username must start with a lowercase ASCII letter (a-z)")]
    InvalidStart,
    #[error("username must match ^[a-z][a-z0-9_]*$")]
    InvalidCharacters,
}

/// Validated renameable unique SQL username / logical actor slug (`^[a-z][a-z0-9_]{0,62}$`).
#[nutype(
    sanitize(trim),
    validate(with = Username::validate, error = UsernameError),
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
pub struct Username(String);

/// Backwards-compatible alias reflecting SQL-managed usernames in `context.users`.
pub type DbRole = Username;

impl Username {
    pub(super) const MAX_CHARS: usize = 63;

    fn validate(s: &str) -> Result<(), UsernameError> {
        if s.is_empty() {
            return Err(UsernameError::Empty);
        }
        let mut chars = s.chars();
        let Some(first) = chars.next() else {
            return Err(UsernameError::Empty);
        };
        if !first.is_ascii_lowercase() {
            return Err(UsernameError::InvalidStart);
        }
        if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return Err(UsernameError::InvalidCharacters);
        }
        let len = s.chars().count();
        if len > Self::MAX_CHARS {
            return Err(UsernameError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        Ok(())
    }

    fn sanitize_fragment(raw: &str) -> String {
        let words: Vec<_> = raw
            .split(|ch: char| !ch.is_ascii_alphanumeric())
            .filter(|word| !word.is_empty())
            .collect();
        words.join("_").to_ascii_lowercase()
    }

    /// Derive a valid candidate SQL username slug from OIDC profile claims.
    /// Prefers `preferred_username` (local part if email-shaped), then `email` local part,
    /// then `name`, falling back to `"u_user"`. Always satisfies `Username::parse`.
    pub fn derive_candidate(
        preferred_username: Option<&str>,
        email: Option<&str>,
        name: Option<&str>,
    ) -> String {
        let pref_part = preferred_username.map(|raw| {
            let trimmed = raw.trim();
            match trimmed.split_once('@') {
                Some((local, _)) if !local.trim().is_empty() => local.trim(),
                _ => trimmed,
            }
        });
        let email_part = email.map(|raw| {
            let trimmed = raw.trim();
            match trimmed.split_once('@') {
                Some((local, _)) => local.trim(),
                None => trimmed,
            }
        });
        let name_part = name.map(str::trim);

        let mut slug = [pref_part, email_part, name_part]
            .into_iter()
            .flatten()
            .map(Self::sanitize_fragment)
            .find(|s| !s.is_empty())
            .unwrap_or_else(|| "u_user".to_string());

        let starts_with_lower = slug.chars().next().is_some_and(|c| c.is_ascii_lowercase());
        if !starts_with_lower {
            slug = format!("u_{slug}");
        }

        if slug.len() > Self::MAX_CHARS {
            slug.truncate(Self::MAX_CHARS);
        }
        slug
    }

    /// Strictly validate a trimmed username without altering case (rejects uppercase).
    pub fn parse(raw: &str) -> Result<Self, UsernameError> {
        Self::try_new(raw)
    }

    /// Normalize case-insensitively (`trim` + ASCII lowercase) before validating.
    pub fn parse_normalized(raw: &str) -> Result<Self, UsernameError> {
        Self::try_new(raw.trim().to_ascii_lowercase())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// DisplayName
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DisplayNameError {
    #[error("display name exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("display name must not contain control characters")]
    ControlCharacters,
    #[error("display name must not contain characters that hide text")]
    HidesText,
}

/// Human-friendly display name (`0..=120` Unicode scalar chars, trimmed, no control chars).
#[nutype(
    sanitize(with = without_noise, trim),
    validate(with = DisplayName::validate, error = DisplayNameError),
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
pub struct DisplayName(String);

impl DisplayName {
    pub(super) const MAX_CHARS: usize = 120;

    fn validate(s: &str) -> Result<(), DisplayNameError> {
        let len = s.chars().count();
        if len > Self::MAX_CHARS {
            return Err(DisplayNameError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        if s.chars().any(char::is_control) {
            return Err(DisplayNameError::ControlCharacters);
        }
        if first_hidden(s).is_some() {
            return Err(DisplayNameError::HidesText);
        }
        Ok(())
    }

    /// Trim and shorten the text of another system, and mark what hides text in it. A control character still causes an
    /// error, also behind the cut.
    pub fn try_truncated(raw: impl AsRef<str>) -> Result<Self, DisplayNameError> {
        match truncate_single_line(raw.as_ref(), Self::MAX_CHARS) {
            Some(slice) => Self::try_new(slice),
            None => Err(DisplayNameError::ControlCharacters),
        }
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// InviteTtlHours
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InviteTtlHoursError {
    #[error("invite ttl_hours must be between {min} and {max} (got {actual})")]
    OutOfRange { min: u32, max: u32, actual: u32 },
}

/// Invite token lifetime in hours (`1..=168`, default `24`).
#[nutype(
    validate(with = InviteTtlHours::validate, error = InviteTtlHoursError),
    default = 24,
    derive(
        Debug,
        Clone,
        Copy,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Default,
        Display,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct InviteTtlHours(u32);

impl InviteTtlHours {
    pub(super) const MAX: u32 = 168;
    const MIN: u32 = 1;

    fn validate(v: &u32) -> Result<(), InviteTtlHoursError> {
        if !(Self::MIN..=Self::MAX).contains(v) {
            return Err(InviteTtlHoursError::OutOfRange {
                min: Self::MIN,
                max: Self::MAX,
                actual: *v,
            });
        }
        Ok(())
    }

    pub fn as_secs_i32(self) -> i32 {
        (self.into_inner() as i32) * 3600
    }
}

impl_str_partial_eq! {
    Username,
    DisplayName,
}

impl_json_schema_delegate! {
    Username => String,
    DisplayName => String,
    InviteTtlHours => u32,
}
