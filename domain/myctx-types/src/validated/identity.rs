use std::fmt;
use std::str::FromStr;

use nutype::nutype;
use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

// ============================================================================
// 0. UserId (immutable non-nil UUIDv7 primary key in context.users.id)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UserIdError {
    #[error("user_id must not be empty")]
    Empty,
    #[error("user_id must be a valid UUID")]
    InvalidUuid,
    #[error("user_id must not be the nil UUID")]
    NilUuid,
}

/// Validated immutable non-nil user UUID (`context.users.id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct UserId(Uuid);

impl UserId {
    /// Parse a trimmed UUID string into a non-nil `UserId`.
    pub fn try_new(raw: impl AsRef<str>) -> Result<Self, UserIdError> {
        Self::parse(raw.as_ref())
    }

    /// Parse a trimmed UUID string into a non-nil `UserId`.
    pub fn parse(raw: &str) -> Result<Self, UserIdError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(UserIdError::Empty);
        }
        let parsed = Uuid::parse_str(trimmed).map_err(|_| UserIdError::InvalidUuid)?;
        Self::from_non_nil(parsed)
    }

    /// Construct a `UserId` from a `uuid::Uuid`, rejecting `Uuid::nil()`.
    pub fn from_non_nil(id: Uuid) -> Result<Self, UserIdError> {
        if id.is_nil() {
            return Err(UserIdError::NilUuid);
        }
        Ok(Self(id))
    }

    /// Return the underlying `uuid::Uuid`.
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }

    /// Consume and return the underlying `uuid::Uuid`.
    pub const fn into_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for UserId {
    type Err = UserIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<Uuid> for UserId {
    type Error = UserIdError;

    fn try_from(value: Uuid) -> Result<Self, Self::Error> {
        Self::from_non_nil(value)
    }
}

impl TryFrom<&str> for UserId {
    type Error = UserIdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for UserId {
    type Error = UserIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<UserId> for Uuid {
    fn from(value: UserId) -> Self {
        value.0
    }
}

impl AsRef<Uuid> for UserId {
    fn as_ref(&self) -> &Uuid {
        &self.0
    }
}

impl<'de> Deserialize<'de> for UserId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

// ============================================================================
// 1. Username (DbRole)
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
    #[error("username {0:?} is reserved and not allowed")]
    Reserved(String),
}

/// Validated renameable unique SQL username / logical actor slug (`^[a-z][a-z0-9_]{0,62}$`, never reserved).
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
    const MAX_CHARS: usize = 63;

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
        if Self::is_reserved(s) {
            return Err(UsernameError::Reserved(s.to_string()));
        }
        Ok(())
    }

    /// Reserved PostgreSQL and myctx static/system role names forbidden as usernames.
    const RESERVED: &[&str] = &[
        "postgres",
        "context",
        "myctx_mcp",
        "myctx_user",
        "myctx_vault",
        "myctx_app",
        "public",
    ];

    fn is_reserved(s: &str) -> bool {
        Self::RESERVED.contains(&s) || s.starts_with("space_") || s.starts_with("pg_")
    }

    fn sanitize_fragment(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let mut prev_underscore = false;
        for ch in raw.chars() {
            let mapped = if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                '_'
            };
            if mapped == '_' {
                if !prev_underscore && !out.is_empty() {
                    out.push('_');
                    prev_underscore = true;
                }
            } else {
                out.push(mapped);
                prev_underscore = false;
            }
        }
        while out.ends_with('_') {
            out.pop();
        }
        out
    }

    /// Derive a valid, non-reserved candidate SQL username slug from OIDC profile claims.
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
        if !starts_with_lower || Self::is_reserved(&slug) {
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
// 2. DisplayName
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DisplayNameError {
    #[error("display name exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("display name must not contain control characters")]
    ControlCharacters,
}

/// Human-friendly display name (`0..=120` Unicode scalar chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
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
    const MAX_CHARS: usize = 120;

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
        Ok(())
    }

    fn clean_candidate(raw: &str) -> Option<String> {
        let mut out = String::with_capacity(raw.len().min(Self::MAX_CHARS));
        let mut prev_space = true;
        for ch in raw.chars() {
            if ch.is_control() {
                if matches!(ch, '\n' | '\r' | '\t') && !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
                continue;
            }
            if ch.is_whitespace() {
                if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                out.push(ch);
                prev_space = false;
            }
        }
        let trimmed = out.trim();
        if trimmed.is_empty() {
            return None;
        }
        let bounded: String = trimmed.chars().take(Self::MAX_CHARS).collect();
        let final_str = bounded.trim().to_string();
        if final_str.is_empty() {
            None
        } else {
            Some(final_str)
        }
    }

    /// Sanitize OIDC `name` (falling back to `preferred_username`) into a valid `DisplayName`
    /// (`<= 120` chars, trimmed, control characters stripped).
    pub fn from_claims(name: Option<&str>, preferred_username: Option<&str>) -> DisplayName {
        let cleaned = name
            .and_then(Self::clean_candidate)
            .or_else(|| preferred_username.and_then(Self::clean_candidate));
        match cleaned {
            Some(s) => DisplayName::try_new(s).unwrap_or_default(),
            None => DisplayName::default(),
        }
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[cfg(test)]
mod tests;
