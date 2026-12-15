use std::fmt;
use std::str::FromStr;

use nutype::nutype;
use serde::{Deserialize, Deserializer, Serialize};
use url::Url;
use uuid::Uuid;

pub const MAX_USERNAME_LEN: usize = 63;
pub const MAX_DISPLAY_NAME_CHARS: usize = 120;
pub const MAX_OIDC_ISSUER_CHARS: usize = 1024;
pub const MAX_OIDC_SUBJECT_CHARS: usize = 512;
pub const MAX_OIDC_PROVIDER_ID_LEN: usize = 32;
pub const MAX_EMAIL_DOMAIN_CHARS: usize = 253;
pub const MAX_ALLOWED_EMAIL_CHARS: usize = 320;
pub const MIN_INVITE_TTL_HOURS: u32 = 1;
pub const MAX_INVITE_TTL_HOURS: u32 = 168;
pub const DEFAULT_INVITE_TTL_HOURS: u32 = 24;
pub const MIN_INVITE_TTL_SECS: i32 = 60;
pub const MAX_INVITE_TTL_SECS: i32 = 604_800;
pub const DEFAULT_INVITE_TTL_SECS: i32 = 86_400;
pub const MIN_BOOTSTRAP_TTL_MINUTES: u32 = 1;
pub const MAX_BOOTSTRAP_TTL_MINUTES: u32 = 1440;
pub const DEFAULT_BOOTSTRAP_TTL_MINUTES: u32 = 15;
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

/// Legacy issuer sentinel persisted in `mcp.user_identities` during schema upgrades before
/// OIDC Discovery binds the canonical issuer URL.
pub const LEGACY_OIDC_ISSUER: &str = "__legacy__";

/// Reserved PostgreSQL and lifecontext static/system role names forbidden as usernames.
pub const FORBIDDEN_USERNAMES: &[&str] = &[
    "postgres",
    "context",
    "lifecontext_mcp",
    "lifecontext_user",
    "lifecontext_vault",
    "lifecontext_app",
    "public",
];

fn to_ascii_lowercase_string(s: String) -> String {
    s.to_ascii_lowercase()
}

fn sanitize_oidc_issuer(s: String) -> String {
    s.trim().trim_end_matches('/').to_string()
}

fn sanitize_imap_folder(s: String) -> String {
    let trimmed = s.trim();
    if trimmed.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Returns true when `url` targets a loopback host (`localhost`, `127.0.0.0/8`, or `::1`).
pub fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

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

fn validate_username(s: &str) -> Result<(), UsernameError> {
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
    if len > MAX_USERNAME_LEN {
        return Err(UsernameError::TooLong {
            max: MAX_USERNAME_LEN,
            actual: len,
        });
    }
    if FORBIDDEN_USERNAMES.contains(&s) || s.starts_with("space_") || s.starts_with("pg_") {
        return Err(UsernameError::Reserved(s.to_string()));
    }
    Ok(())
}

/// Validated renameable unique SQL username / logical actor slug (`^[a-z][a-z0-9_]{0,62}$`, never reserved).
#[nutype(
    sanitize(trim),
    validate(with = validate_username, error = UsernameError),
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

fn validate_display_name(s: &str) -> Result<(), DisplayNameError> {
    let len = s.chars().count();
    if len > MAX_DISPLAY_NAME_CHARS {
        return Err(DisplayNameError::TooLong {
            max: MAX_DISPLAY_NAME_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(DisplayNameError::ControlCharacters);
    }
    Ok(())
}

/// Human-friendly display name (`0..=120` Unicode scalar chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
    validate(with = validate_display_name, error = DisplayNameError),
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
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 3. OidcIssuer & OidcSubject
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcIssuerError {
    #[error("OIDC issuer must not be empty")]
    Empty,
    #[error("OIDC issuer exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("OIDC issuer must not contain control characters")]
    ControlCharacters,
    #[error("OIDC issuer must be a valid URL")]
    InvalidUrl,
    #[error("OIDC issuer must use http or https scheme with a host")]
    InvalidScheme,
    #[error("OIDC issuer must not contain userinfo, query, or fragment")]
    DisallowedComponents,
    #[error("OIDC issuer must use https:// for non-loopback hosts")]
    InsecureScheme,
}

fn validate_oidc_issuer(s: &str) -> Result<(), OidcIssuerError> {
    if s.is_empty() {
        return Err(OidcIssuerError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_OIDC_ISSUER_CHARS {
        return Err(OidcIssuerError::TooLong {
            max: MAX_OIDC_ISSUER_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(OidcIssuerError::ControlCharacters);
    }
    let parsed = Url::parse(s).map_err(|_| OidcIssuerError::InvalidUrl)?;
    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
        return Err(OidcIssuerError::InvalidScheme);
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(OidcIssuerError::DisallowedComponents);
    }
    if parsed.scheme() == "http" && !is_loopback_url(&parsed) {
        return Err(OidcIssuerError::InsecureScheme);
    }
    Ok(())
}

/// Canonical OIDC issuer URL (trimmed, trailing `/` stripped, HTTPS or loopback HTTP, no userinfo/query/fragment).
#[nutype(
    sanitize(with = sanitize_oidc_issuer),
    validate(with = validate_oidc_issuer, error = OidcIssuerError),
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
pub struct OidcIssuer(String);

impl OidcIssuer {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoredOidcIssuerError {
    #[error("OIDC issuer must not be empty")]
    Empty,
    #[error("OIDC issuer exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("OIDC issuer must not contain control characters")]
    ControlCharacters,
}

fn validate_stored_oidc_issuer(s: &str) -> Result<(), StoredOidcIssuerError> {
    if s.is_empty() {
        return Err(StoredOidcIssuerError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_OIDC_ISSUER_CHARS {
        return Err(StoredOidcIssuerError::TooLong {
            max: MAX_OIDC_ISSUER_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(StoredOidcIssuerError::ControlCharacters);
    }
    Ok(())
}

/// Stored OIDC issuer lookup key (`1..=1024` printable chars, trimmed verbatim without stripping trailing `/`).
/// Used when unlinking pre-existing rows in `mcp.user_identities` (including `__legacy__` or non-canonical rows).
#[nutype(
    sanitize(trim),
    validate(with = validate_stored_oidc_issuer, error = StoredOidcIssuerError),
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
pub struct StoredOidcIssuer(String);

impl StoredOidcIssuer {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcSubjectError {
    #[error("OIDC subject must not be empty")]
    Empty,
    #[error("OIDC subject exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("OIDC subject must not contain control characters")]
    ControlCharacters,
}

fn validate_oidc_subject(s: &str) -> Result<(), OidcSubjectError> {
    if s.is_empty() {
        return Err(OidcSubjectError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_OIDC_SUBJECT_CHARS {
        return Err(OidcSubjectError::TooLong {
            max: MAX_OIDC_SUBJECT_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_control) {
        return Err(OidcSubjectError::ControlCharacters);
    }
    Ok(())
}

/// Non-empty OIDC `sub` identifier (`1..=512` chars, trimmed, no control characters).
#[nutype(
    sanitize(trim),
    validate(with = validate_oidc_subject, error = OidcSubjectError),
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
pub struct OidcSubject(String);

impl OidcSubject {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// 4. Invite & Bootstrap TTL Bounds
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InviteTtlHoursError {
    #[error("invite ttl_hours must be between {min} and {max} (got {actual})")]
    OutOfRange { min: u32, max: u32, actual: u32 },
}

fn validate_invite_ttl_hours(v: &u32) -> Result<(), InviteTtlHoursError> {
    if !(MIN_INVITE_TTL_HOURS..=MAX_INVITE_TTL_HOURS).contains(v) {
        return Err(InviteTtlHoursError::OutOfRange {
            min: MIN_INVITE_TTL_HOURS,
            max: MAX_INVITE_TTL_HOURS,
            actual: *v,
        });
    }
    Ok(())
}

/// Invite token lifetime in hours (`1..=168`, default `24`).
#[nutype(
    validate(with = validate_invite_ttl_hours, error = InviteTtlHoursError),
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
    pub fn as_secs_i32(self) -> i32 {
        (self.into_inner() as i32) * 3600
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InviteTtlSecondsError {
    #[error("invite ttl_seconds must be between {min} and {max} (got {actual})")]
    OutOfRange { min: i32, max: i32, actual: i32 },
    #[error("invite ttl_seconds exceeds maximum of {max} (got {actual})")]
    Overflow { max: i32, actual: u32 },
}

fn validate_invite_ttl_seconds(v: &i32) -> Result<(), InviteTtlSecondsError> {
    if !(MIN_INVITE_TTL_SECS..=MAX_INVITE_TTL_SECS).contains(v) {
        return Err(InviteTtlSecondsError::OutOfRange {
            min: MIN_INVITE_TTL_SECS,
            max: MAX_INVITE_TTL_SECS,
            actual: *v,
        });
    }
    Ok(())
}

/// Invite token lifetime in seconds matching SQL `context.admin_create_invite` (`60..=604_800`, default `86_400`).
#[nutype(
    validate(with = validate_invite_ttl_seconds, error = InviteTtlSecondsError),
    default = 86_400,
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
pub struct InviteTtlSeconds(i32);

impl InviteTtlSeconds {
    pub fn from_u32(raw: u32) -> Result<Self, InviteTtlSecondsError> {
        let secs_i32 = i32::try_from(raw).map_err(|_| InviteTtlSecondsError::Overflow {
            max: MAX_INVITE_TTL_SECS,
            actual: raw,
        })?;
        Self::try_new(secs_i32)
    }

    pub fn from_hours(hours: InviteTtlHours) -> Self {
        // InviteTtlHours (1..=168) * 3600 = 3600..=604800 is always inside 60..=604800.
        Self::try_new(hours.as_secs_i32()).unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BootstrapTtlMinutesError {
    #[error("bootstrap ttl_minutes must be between {min} and {max} (got {actual})")]
    OutOfRange { min: u32, max: u32, actual: u32 },
}

fn validate_bootstrap_ttl_minutes(v: &u32) -> Result<(), BootstrapTtlMinutesError> {
    if !(MIN_BOOTSTRAP_TTL_MINUTES..=MAX_BOOTSTRAP_TTL_MINUTES).contains(v) {
        return Err(BootstrapTtlMinutesError::OutOfRange {
            min: MIN_BOOTSTRAP_TTL_MINUTES,
            max: MAX_BOOTSTRAP_TTL_MINUTES,
            actual: *v,
        });
    }
    Ok(())
}

/// Bootstrap invite token lifetime in minutes (`1..=1440`, default `15`).
#[nutype(
    validate(with = validate_bootstrap_ttl_minutes, error = BootstrapTtlMinutesError),
    default = 15,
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
pub struct BootstrapTtlMinutes(u32);

impl BootstrapTtlMinutes {
    pub fn as_secs_i32(self) -> i32 {
        (self.into_inner() as i32) * 60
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

/// Stable idempotent item key (`1..=200` chars, trimmed, no control chars).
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

/// Typed item-link relation slug (`^[a-z][a-z0-9_]{0,31}$`, trimmed and ASCII-lowercased).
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
// 13. ShortDescription (Circle description & Item link note)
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

// ============================================================================
// 15. OidcProviderId, EmailDomain & AllowedEmail
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcProviderIdError {
    #[error("OIDC provider id must not be empty")]
    Empty,
    #[error("OIDC provider id exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("OIDC provider id must start with a lowercase ASCII letter or digit (a-z, 0-9)")]
    InvalidStart,
    #[error("OIDC provider id must match ^[a-z0-9][a-z0-9_-]*$")]
    InvalidCharacters,
}

fn validate_oidc_provider_id(s: &str) -> Result<(), OidcProviderIdError> {
    if s.is_empty() {
        return Err(OidcProviderIdError::Empty);
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return Err(OidcProviderIdError::Empty);
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(OidcProviderIdError::InvalidStart);
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-')) {
        return Err(OidcProviderIdError::InvalidCharacters);
    }
    let len = s.chars().count();
    if len > MAX_OIDC_PROVIDER_ID_LEN {
        return Err(OidcProviderIdError::TooLong {
            max: MAX_OIDC_PROVIDER_ID_LEN,
            actual: len,
        });
    }
    Ok(())
}

/// Stable OIDC provider identifier (`^[a-z0-9][a-z0-9_-]{0,31}$`, trimmed and lowercased).
#[nutype(
    sanitize(trim, lowercase),
    validate(with = validate_oidc_provider_id, error = OidcProviderIdError),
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
pub struct OidcProviderId(String);

impl OidcProviderId {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Environment variable suffix derived from this provider ID (uppercase, `-` replaced with `_`).
    pub fn env_suffix(&self) -> String {
        self.as_str()
            .chars()
            .map(|c| {
                if c == '-' {
                    '_'
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmailDomainError {
    #[error("email domain must not be empty")]
    Empty,
    #[error("email domain exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("email domain must not contain control characters")]
    ControlCharacters,
    #[error("email domain must be a valid bare domain name without @, whitespace, or scheme")]
    InvalidDomain,
}

fn validate_email_domain(s: &str) -> Result<(), EmailDomainError> {
    if s.is_empty() {
        return Err(EmailDomainError::Empty);
    }
    if s.chars().any(char::is_control) {
        return Err(EmailDomainError::ControlCharacters);
    }
    let len = s.chars().count();
    if len > MAX_EMAIL_DOMAIN_CHARS {
        return Err(EmailDomainError::TooLong {
            max: MAX_EMAIL_DOMAIN_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_whitespace) || s.contains(['@', '/', ':', '?', '#']) {
        return Err(EmailDomainError::InvalidDomain);
    }
    if !s.contains('.') || s.starts_with('.') || s.ends_with('.') {
        return Err(EmailDomainError::InvalidDomain);
    }
    for label in s.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(EmailDomainError::InvalidDomain);
        }
    }
    let Ok(parsed) = Url::parse(&format!("https://{s}")) else {
        return Err(EmailDomainError::InvalidDomain);
    };
    match parsed.host() {
        Some(url::Host::Domain(domain)) if domain.contains('.') => Ok(()),
        _ => Err(EmailDomainError::InvalidDomain),
    }
}

/// Validated lowercase email domain (`example.com`, `1..=253` chars, no `@`, whitespace, or scheme).
#[nutype(
    sanitize(trim, lowercase),
    validate(with = validate_email_domain, error = EmailDomainError),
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
pub struct EmailDomain(String);

impl EmailDomain {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AllowedEmailError {
    #[error("email address must not be empty")]
    Empty,
    #[error("email address exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("email address must not contain control characters")]
    ControlCharacters,
    #[error("email address must contain a single '@' with non-empty local and valid domain parts")]
    InvalidFormat,
}

fn validate_allowed_email(s: &str) -> Result<(), AllowedEmailError> {
    if s.is_empty() {
        return Err(AllowedEmailError::Empty);
    }
    if s.chars().any(char::is_control) {
        return Err(AllowedEmailError::ControlCharacters);
    }
    let len = s.chars().count();
    if len > MAX_ALLOWED_EMAIL_CHARS {
        return Err(AllowedEmailError::TooLong {
            max: MAX_ALLOWED_EMAIL_CHARS,
            actual: len,
        });
    }
    if s.chars().any(char::is_whitespace) {
        return Err(AllowedEmailError::InvalidFormat);
    }
    let Some((local, domain)) = s.split_once('@') else {
        return Err(AllowedEmailError::InvalidFormat);
    };
    if local.is_empty() || domain.contains('@') {
        return Err(AllowedEmailError::InvalidFormat);
    }
    if validate_email_domain(domain).is_err() {
        return Err(AllowedEmailError::InvalidFormat);
    }
    Ok(())
}

/// Validated lowercase email address (`local@domain`, `<= 320` chars, single `@`, no whitespace/control chars).
#[nutype(
    sanitize(trim, lowercase),
    validate(with = validate_allowed_email, error = AllowedEmailError),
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
pub struct AllowedEmail(String);

impl AllowedEmail {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    pub fn domain(&self) -> &str {
        self.as_str()
            .split_once('@')
            .map_or("", |(_, domain)| domain)
    }
}

// ============================================================================
// OIDC JIT Provisioning Candidate Helpers
// ============================================================================

fn sanitize_username_fragment(raw: &str) -> String {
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
pub fn derive_username_candidate(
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
        .map(sanitize_username_fragment)
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "u_user".to_string());

    let starts_with_lower = slug.chars().next().is_some_and(|c| c.is_ascii_lowercase());
    let is_reserved = FORBIDDEN_USERNAMES.contains(&slug.as_str())
        || slug.starts_with("space_")
        || slug.starts_with("pg_");

    if !starts_with_lower || is_reserved {
        slug = format!("u_{slug}");
    }

    if slug.len() > MAX_USERNAME_LEN {
        slug.truncate(MAX_USERNAME_LEN);
    }
    slug
}

fn clean_display_candidate(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(MAX_DISPLAY_NAME_CHARS));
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
    let bounded: String = trimmed.chars().take(MAX_DISPLAY_NAME_CHARS).collect();
    let final_str = bounded.trim().to_string();
    if final_str.is_empty() {
        None
    } else {
        Some(final_str)
    }
}

/// Sanitize OIDC `name` (falling back to `preferred_username`) into a valid `DisplayName`
/// (`<= 120` chars, trimmed, control characters stripped).
pub fn sanitize_display_name(name: Option<&str>, preferred_username: Option<&str>) -> DisplayName {
    let cleaned = name
        .and_then(clean_display_candidate)
        .or_else(|| preferred_username.and_then(clean_display_candidate));
    match cleaned {
        Some(s) => DisplayName::try_new(s).unwrap_or_default(),
        None => DisplayName::default(),
    }
}

// ============================================================================
// Unified ValidationError
// ============================================================================

/// Unified typed validation error across all validated domain primitives.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    #[error(transparent)]
    UserId(#[from] UserIdError),
    #[error(transparent)]
    Username(#[from] UsernameError),
    #[error(transparent)]
    DisplayName(#[from] DisplayNameError),
    #[error(transparent)]
    OidcIssuer(#[from] OidcIssuerError),
    #[error(transparent)]
    StoredOidcIssuer(#[from] StoredOidcIssuerError),
    #[error(transparent)]
    OidcSubject(#[from] OidcSubjectError),
    #[error(transparent)]
    InviteTtlHours(#[from] InviteTtlHoursError),
    #[error(transparent)]
    InviteTtlSeconds(#[from] InviteTtlSecondsError),
    #[error(transparent)]
    BootstrapTtlMinutes(#[from] BootstrapTtlMinutesError),
    #[error(transparent)]
    CircleName(#[from] CircleNameError),
    #[error(transparent)]
    SpaceName(#[from] SpaceNameError),
    #[error(transparent)]
    Tag(#[from] TagError),
    #[error(transparent)]
    ExternalKey(#[from] ExternalKeyError),
    #[error(transparent)]
    AuditReason(#[from] AuditReasonError),
    #[error(transparent)]
    McpAuditReason(#[from] McpAuditReasonError),
    #[error(transparent)]
    LinkRelation(#[from] LinkRelationError),
    #[error(transparent)]
    ImapFolder(#[from] ImapFolderError),
    #[error(transparent)]
    SourceName(#[from] SourceNameError),
    #[error(transparent)]
    UploadFilename(#[from] UploadFilenameError),
    #[error(transparent)]
    ShortDescription(#[from] ShortDescriptionError),
    #[error(transparent)]
    Sha256Hex(#[from] Sha256HexError),
    #[error(transparent)]
    OidcProviderId(#[from] OidcProviderIdError),
    #[error(transparent)]
    EmailDomain(#[from] EmailDomainError),
    #[error(transparent)]
    AllowedEmail(#[from] AllowedEmailError),
}

// ============================================================================
// Optional schemars 1.x delegation (preserves flat primitive MCP JSON schemas)
// ============================================================================

#[cfg(feature = "schemars")]
macro_rules! impl_json_schema_delegate {
    ($($ty:ty => $inner:ty),* $(,)?) => {
        $(
            impl schemars::JsonSchema for $ty {
                fn inline_schema() -> bool {
                    <$inner as schemars::JsonSchema>::inline_schema()
                }

                fn schema_name() -> std::borrow::Cow<'static, str> {
                    <$inner as schemars::JsonSchema>::schema_name()
                }

                fn schema_id() -> std::borrow::Cow<'static, str> {
                    <$inner as schemars::JsonSchema>::schema_id()
                }

                fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
                    <$inner as schemars::JsonSchema>::json_schema(generator)
                }
            }
        )*
    };
}

#[cfg(feature = "schemars")]
impl_json_schema_delegate! {
    UserId => String,
    Username => String,
    DisplayName => String,
    OidcIssuer => String,
    StoredOidcIssuer => String,
    OidcSubject => String,
    InviteTtlHours => u32,
    InviteTtlSeconds => i32,
    BootstrapTtlMinutes => u32,
    CircleName => String,
    SpaceName => String,
    Tag => String,
    ExternalKey => String,
    AuditReason => String,
    McpAuditReason => String,
    LinkRelation => String,
    ImapFolder => String,
    SourceName => String,
    UploadFilename => String,
    ShortDescription => String,
    Sha256Hex => String,
    OidcProviderId => String,
    EmailDomain => String,
    AllowedEmail => String,
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[test]
    fn username_covers_all_variants_sanitization_and_serde()
    -> Result<(), Box<dyn std::error::Error>> {
        let u = Username::try_new("  alice_1  ")?;
        assert_eq!(u.as_str(), "alice_1");
        assert_eq!(u.to_string(), "alice_1");
        assert_eq!(
            Username::parse_normalized("  Alice_2 ")?.as_str(),
            "alice_2"
        );

        let max_len = "a".repeat(MAX_USERNAME_LEN);
        assert_eq!(Username::try_new(&max_len)?.as_str(), max_len);

        assert_eq!(Username::try_new("   "), Err(UsernameError::Empty));
        assert_eq!(
            Username::try_new("a".repeat(MAX_USERNAME_LEN + 1)),
            Err(UsernameError::TooLong {
                max: MAX_USERNAME_LEN,
                actual: MAX_USERNAME_LEN + 1
            })
        );
        assert_eq!(Username::try_new("Alice"), Err(UsernameError::InvalidStart));
        assert_eq!(Username::try_new("1bob"), Err(UsernameError::InvalidStart));
        assert_eq!(
            Username::try_new("alice-1"),
            Err(UsernameError::InvalidCharacters)
        );
        assert_eq!(
            Username::try_new("alice_B"),
            Err(UsernameError::InvalidCharacters)
        );

        for reserved in [
            "postgres",
            "context",
            "lifecontext_mcp",
            "lifecontext_user",
            "lifecontext_vault",
            "lifecontext_app",
            "public",
            "space_family",
            "pg_monitor",
        ] {
            let err = Username::try_new(reserved);
            assert_eq!(err, Err(UsernameError::Reserved(reserved.to_string())));
        }

        // Serde roundtrip + rejection
        let json = serde_json::to_string(&u)?;
        assert_eq!(json, "\"alice_1\"");
        let back: Username = serde_json::from_str(&json)?;
        assert_eq!(back, u);
        assert!(serde_json::from_str::<Username>("\"postgres\"").is_err());

        // Unified ValidationError conversion
        let ve: ValidationError = UsernameError::Empty.into();
        assert_eq!(ve.to_string(), "username must not be empty");
        Ok(())
    }

    #[test]
    fn display_name_covers_all_variants_and_serde() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(DisplayName::default().as_str(), "");
        let dn = DisplayName::try_new("  Alice Smith  ")?;
        assert_eq!(dn.as_str(), "Alice Smith");
        assert_eq!(dn.to_string(), "Alice Smith");
        assert_eq!(
            DisplayName::try_new("a".repeat(MAX_DISPLAY_NAME_CHARS))?.len(),
            MAX_DISPLAY_NAME_CHARS
        );

        assert_eq!(
            DisplayName::try_new("a".repeat(MAX_DISPLAY_NAME_CHARS + 1)),
            Err(DisplayNameError::TooLong {
                max: MAX_DISPLAY_NAME_CHARS,
                actual: MAX_DISPLAY_NAME_CHARS + 1
            })
        );
        assert_eq!(
            DisplayName::try_new("Alice\nBob"),
            Err(DisplayNameError::ControlCharacters)
        );
        assert_eq!(
            DisplayName::try_new("Alice\0"),
            Err(DisplayNameError::ControlCharacters)
        );
        assert_eq!(
            DisplayName::try_new("Alice\x1b[31m"),
            Err(DisplayNameError::ControlCharacters)
        );

        let json = serde_json::to_string(&dn)?;
        let back: DisplayName = serde_json::from_str(&json)?;
        assert_eq!(back, dn);
        assert!(serde_json::from_str::<DisplayName>("\"bad\\nname\"").is_err());

        let ve: ValidationError = DisplayNameError::ControlCharacters.into();
        assert!(ve.to_string().contains("control characters"));
        Ok(())
    }

    #[test]
    fn oidc_issuer_covers_all_variants_and_serde() -> Result<(), Box<dyn std::error::Error>> {
        let iss = OidcIssuer::try_new("  https://id.example.com/auth/v1///  ")?;
        assert_eq!(iss.as_str(), "https://id.example.com/auth/v1");
        assert_eq!(iss.to_string(), "https://id.example.com/auth/v1");

        let loopback = OidcIssuer::try_new("http://127.0.0.1:8085/auth/v1/")?;
        assert_eq!(loopback.as_str(), "http://127.0.0.1:8085/auth/v1");
        assert_eq!(
            OidcIssuer::try_new("http://localhost:8080")?.as_str(),
            "http://localhost:8080"
        );
        assert_eq!(
            OidcIssuer::try_new("http://[::1]:8080")?.as_str(),
            "http://[::1]:8080"
        );

        assert_eq!(OidcIssuer::try_new("   "), Err(OidcIssuerError::Empty));
        assert_eq!(
            OidcIssuer::try_new(format!("https://id.example.com/{}", "a".repeat(1024))),
            Err(OidcIssuerError::TooLong {
                max: MAX_OIDC_ISSUER_CHARS,
                actual: "https://id.example.com/".len() + 1024,
            })
        );
        assert_eq!(
            OidcIssuer::try_new("https://id.example.com/\x07bad"),
            Err(OidcIssuerError::ControlCharacters)
        );
        assert_eq!(
            OidcIssuer::try_new("not-a-url"),
            Err(OidcIssuerError::InvalidUrl)
        );
        assert_eq!(
            OidcIssuer::try_new("ftp://id.example.com"),
            Err(OidcIssuerError::InvalidScheme)
        );
        assert_eq!(
            OidcIssuer::try_new("https://user:pass@id.example.com"),
            Err(OidcIssuerError::DisallowedComponents)
        );
        assert_eq!(
            OidcIssuer::try_new("https://id.example.com?foo=bar"),
            Err(OidcIssuerError::DisallowedComponents)
        );
        assert_eq!(
            OidcIssuer::try_new("https://id.example.com#frag"),
            Err(OidcIssuerError::DisallowedComponents)
        );
        assert_eq!(
            OidcIssuer::try_new("http://id.example.com"),
            Err(OidcIssuerError::InsecureScheme)
        );

        let json = serde_json::to_string(&iss)?;
        let back: OidcIssuer = serde_json::from_str(&json)?;
        assert_eq!(back, iss);
        assert!(serde_json::from_str::<OidcIssuer>("\"http://example.com\"").is_err());

        let ve: ValidationError = OidcIssuerError::InsecureScheme.into();
        assert!(ve.to_string().contains("https://"));

        // StoredOidcIssuer preserves exact trimmed DB lookup keys (including __legacy__,
        // trailing slashes, and legacy non-loopback http:// issuers) for unlinking.
        assert_eq!(
            StoredOidcIssuer::try_new("  __legacy__  ")?.as_str(),
            LEGACY_OIDC_ISSUER
        );
        assert_eq!(
            StoredOidcIssuer::try_new(" https://id.example.com/ ")?.as_str(),
            "https://id.example.com/"
        );
        assert_eq!(
            StoredOidcIssuer::try_new("http://pocket-id:1411")?.as_str(),
            "http://pocket-id:1411"
        );
        assert_eq!(
            StoredOidcIssuer::try_new("   "),
            Err(StoredOidcIssuerError::Empty)
        );
        assert_eq!(
            StoredOidcIssuer::try_new("a".repeat(MAX_OIDC_ISSUER_CHARS + 1)),
            Err(StoredOidcIssuerError::TooLong {
                max: MAX_OIDC_ISSUER_CHARS,
                actual: MAX_OIDC_ISSUER_CHARS + 1,
            })
        );
        assert_eq!(
            StoredOidcIssuer::try_new("https://id.example.com/\nfoo"),
            Err(StoredOidcIssuerError::ControlCharacters)
        );
        Ok(())
    }

    #[test]
    fn oidc_subject_covers_all_variants_and_serde() -> Result<(), Box<dyn std::error::Error>> {
        let sub = OidcSubject::try_new("  sub-12345  ")?;
        assert_eq!(sub.as_str(), "sub-12345");
        assert_eq!(sub.to_string(), "sub-12345");

        assert_eq!(OidcSubject::try_new("  "), Err(OidcSubjectError::Empty));
        assert_eq!(
            OidcSubject::try_new("s".repeat(MAX_OIDC_SUBJECT_CHARS + 1)),
            Err(OidcSubjectError::TooLong {
                max: MAX_OIDC_SUBJECT_CHARS,
                actual: MAX_OIDC_SUBJECT_CHARS + 1
            })
        );
        assert_eq!(
            OidcSubject::try_new("sub\n1"),
            Err(OidcSubjectError::ControlCharacters)
        );

        let json = serde_json::to_string(&sub)?;
        let back: OidcSubject = serde_json::from_str(&json)?;
        assert_eq!(back, sub);
        assert!(serde_json::from_str::<OidcSubject>("\"\"").is_err());
        Ok(())
    }

    #[test]
    fn invite_and_bootstrap_ttls_cover_bounds_and_serde() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(InviteTtlHours::default().into_inner(), 24);
        let h1 = InviteTtlHours::try_new(1)?;
        assert_eq!(h1.as_secs_i32(), 3600);
        assert_eq!(h1.to_string(), "1");
        let hmax = InviteTtlHours::try_new(MAX_INVITE_TTL_HOURS)?;
        assert_eq!(hmax.as_secs_i32(), MAX_INVITE_TTL_SECS);
        assert_eq!(
            InviteTtlSeconds::from_hours(hmax).into_inner(),
            MAX_INVITE_TTL_SECS
        );

        assert_eq!(
            InviteTtlHours::try_new(0),
            Err(InviteTtlHoursError::OutOfRange {
                min: 1,
                max: 168,
                actual: 0
            })
        );
        assert_eq!(
            InviteTtlHours::try_new(169),
            Err(InviteTtlHoursError::OutOfRange {
                min: 1,
                max: 168,
                actual: 169
            })
        );
        assert_eq!(
            serde_json::from_str::<InviteTtlHours>("24")?,
            InviteTtlHours::default()
        );
        assert!(serde_json::from_str::<InviteTtlHours>("0").is_err());

        assert_eq!(InviteTtlSeconds::default().into_inner(), 86_400);
        assert_eq!(InviteTtlSeconds::from_u32(60)?.into_inner(), 60);
        assert_eq!(InviteTtlSeconds::from_u32(604_800)?.into_inner(), 604_800);
        assert_eq!(
            InviteTtlSeconds::from_u32(59),
            Err(InviteTtlSecondsError::OutOfRange {
                min: 60,
                max: 604_800,
                actual: 59
            })
        );
        assert_eq!(
            InviteTtlSeconds::from_u32(604_801),
            Err(InviteTtlSecondsError::OutOfRange {
                min: 60,
                max: 604_800,
                actual: 604_801
            })
        );
        assert_eq!(
            InviteTtlSeconds::from_u32(u32::MAX),
            Err(InviteTtlSecondsError::Overflow {
                max: 604_800,
                actual: u32::MAX
            })
        );

        assert_eq!(BootstrapTtlMinutes::default().into_inner(), 15);
        assert_eq!(BootstrapTtlMinutes::try_new(1)?.as_secs_i32(), 60);
        assert_eq!(BootstrapTtlMinutes::try_new(1440)?.as_secs_i32(), 86_400);
        assert_eq!(
            BootstrapTtlMinutes::try_new(0),
            Err(BootstrapTtlMinutesError::OutOfRange {
                min: 1,
                max: 1440,
                actual: 0
            })
        );
        assert_eq!(
            BootstrapTtlMinutes::try_new(1441),
            Err(BootstrapTtlMinutesError::OutOfRange {
                min: 1,
                max: 1440,
                actual: 1441
            })
        );
        Ok(())
    }

    #[test]
    fn circle_name_and_space_name_cover_all_variants() -> Result<(), Box<dyn std::error::Error>> {
        let c = CircleName::try_new("  Family-2026_a  ")?;
        assert_eq!(c.as_str(), "family-2026_a");
        assert_eq!(c.to_string(), "family-2026_a");
        assert_eq!(CircleName::try_new("   "), Err(CircleNameError::Empty));
        assert_eq!(
            CircleName::try_new("a".repeat(MAX_CIRCLE_NAME_LEN + 1)),
            Err(CircleNameError::TooLong {
                max: MAX_CIRCLE_NAME_LEN,
                actual: MAX_CIRCLE_NAME_LEN + 1
            })
        );
        assert_eq!(
            CircleName::try_new("1circle"),
            Err(CircleNameError::InvalidStart)
        );
        assert_eq!(
            CircleName::try_new("-circle"),
            Err(CircleNameError::InvalidStart)
        );
        assert_eq!(
            CircleName::try_new("bad circle"),
            Err(CircleNameError::InvalidCharacters)
        );

        let s = SpaceName::try_new("  Home_1-Notes ")?;
        assert_eq!(s.as_str(), "home_1-notes");
        assert_eq!(SpaceName::try_new(""), Err(SpaceNameError::Empty));
        assert_eq!(
            SpaceName::try_new("a".repeat(MAX_SPACE_NAME_LEN + 1)),
            Err(SpaceNameError::TooLong {
                max: MAX_SPACE_NAME_LEN,
                actual: MAX_SPACE_NAME_LEN + 1
            })
        );
        assert_eq!(
            SpaceName::try_new("9space"),
            Err(SpaceNameError::InvalidStart)
        );
        assert_eq!(
            SpaceName::try_new("bad.space"),
            Err(SpaceNameError::InvalidCharacters)
        );

        let json = serde_json::to_string(&s)?;
        assert_eq!(serde_json::from_str::<SpaceName>(&json)?, s);
        Ok(())
    }

    #[test]
    fn tag_external_key_and_reasons_cover_all_variants() -> Result<(), Box<dyn std::error::Error>> {
        let t = Tag::try_new("  Travel  ")?;
        assert_eq!(t.as_str(), "travel");
        let ru = Tag::try_new("  Паспорт ")?;
        assert_eq!(ru.as_str(), "паспорт");
        assert_eq!(Tag::try_new("   "), Err(TagError::Empty));
        assert_eq!(
            Tag::try_new("t".repeat(MAX_TAG_CHARS + 1)),
            Err(TagError::TooLong {
                max: MAX_TAG_CHARS,
                actual: MAX_TAG_CHARS + 1
            })
        );
        assert_eq!(Tag::try_new("bad\ntag"), Err(TagError::ControlCharacters));

        let k = ExternalKey::try_new("  google_doc:123  ")?;
        assert_eq!(k.as_str(), "google_doc:123");
        assert_eq!(ExternalKey::try_new(" "), Err(ExternalKeyError::Empty));
        assert_eq!(
            ExternalKey::try_new("k".repeat(MAX_EXTERNAL_KEY_CHARS + 1)),
            Err(ExternalKeyError::TooLong {
                max: MAX_EXTERNAL_KEY_CHARS,
                actual: MAX_EXTERNAL_KEY_CHARS + 1
            })
        );
        assert_eq!(
            ExternalKey::try_new("bad\0key"),
            Err(ExternalKeyError::ControlCharacters)
        );

        let r = AuditReason::parse_or_default(None, "Default reason")?;
        assert_eq!(r.as_str(), "Default reason");
        assert_eq!(
            AuditReason::parse_or_default(Some("   "), "Fallback")?.as_str(),
            "Fallback"
        );
        assert_eq!(AuditReason::try_new("   "), Err(AuditReasonError::Empty));
        assert_eq!(
            AuditReason::try_new("a".repeat(MAX_AUDIT_REASON_CHARS + 1)),
            Err(AuditReasonError::TooLong {
                max: MAX_AUDIT_REASON_CHARS,
                actual: MAX_AUDIT_REASON_CHARS + 1
            })
        );
        assert_eq!(
            AuditReason::try_new("bad\nreason"),
            Err(AuditReasonError::ControlCharacters)
        );

        let mr = McpAuditReason::try_new("  updated hotel  ")?;
        assert_eq!(mr.as_str(), "updated hotel");
        assert_eq!(
            McpAuditReason::try_new("   "),
            Err(McpAuditReasonError::Empty)
        );
        assert_eq!(
            McpAuditReason::try_new("x".repeat(MAX_MCP_AUDIT_REASON_CHARS + 1)),
            Err(McpAuditReasonError::TooLong {
                max: MAX_MCP_AUDIT_REASON_CHARS,
                actual: MAX_MCP_AUDIT_REASON_CHARS + 1
            })
        );
        assert_eq!(
            McpAuditReason::try_new("bad\rreason"),
            Err(McpAuditReasonError::ControlCharacters)
        );
        Ok(())
    }

    #[test]
    fn link_relation_imap_folder_source_filename_description_sha256_cover_all_variants()
    -> Result<(), Box<dyn std::error::Error>> {
        let rel = LinkRelation::try_new("  Evidence_For ")?;
        assert_eq!(rel.as_str(), "evidence_for");
        assert_eq!(LinkRelation::try_new("  "), Err(LinkRelationError::Empty));
        assert_eq!(
            LinkRelation::try_new("a".repeat(MAX_LINK_RELATION_CHARS + 1)),
            Err(LinkRelationError::TooLong {
                max: MAX_LINK_RELATION_CHARS,
                actual: MAX_LINK_RELATION_CHARS + 1
            })
        );
        assert_eq!(
            LinkRelation::try_new("1part"),
            Err(LinkRelationError::InvalidStart)
        );
        assert_eq!(
            LinkRelation::try_new("part-of"),
            Err(LinkRelationError::InvalidCharacters)
        );

        assert_eq!(ImapFolder::try_new("  inbox  ")?.as_str(), "INBOX");
        assert_eq!(ImapFolder::parse_or_inbox("  ")?.as_str(), "INBOX");
        assert_eq!(
            ImapFolder::try_new("  [Gmail]/All Mail ")?.as_str(),
            "[Gmail]/All Mail"
        );
        assert_eq!(ImapFolder::try_new("   "), Err(ImapFolderError::Empty));
        assert_eq!(
            ImapFolder::try_new("f".repeat(MAX_IMAP_FOLDER_CHARS + 1)),
            Err(ImapFolderError::TooLong {
                max: MAX_IMAP_FOLDER_CHARS,
                actual: MAX_IMAP_FOLDER_CHARS + 1
            })
        );
        assert_eq!(
            ImapFolder::try_new("INBOX\r\nLOGOUT"),
            Err(ImapFolderError::ControlCharacters)
        );

        let src = SourceName::try_new("  Personal Gmail  ")?;
        assert_eq!(src.as_str(), "Personal Gmail");
        assert_eq!(SourceName::try_new("  "), Err(SourceNameError::Empty));
        assert_eq!(
            SourceName::try_new("s".repeat(MAX_SOURCE_NAME_CHARS + 1)),
            Err(SourceNameError::TooLong {
                max: MAX_SOURCE_NAME_CHARS,
                actual: MAX_SOURCE_NAME_CHARS + 1
            })
        );
        assert_eq!(
            SourceName::try_new("bad\tname"),
            Err(SourceNameError::ControlCharacters)
        );

        let fname = UploadFilename::try_new("  scan.pdf ")?;
        assert_eq!(fname.as_str(), "scan.pdf");
        assert_eq!(
            UploadFilename::try_new("   "),
            Err(UploadFilenameError::Empty)
        );
        assert_eq!(
            UploadFilename::try_new("a".repeat(MAX_UPLOAD_FILENAME_CHARS + 1)),
            Err(UploadFilenameError::TooLong {
                max: MAX_UPLOAD_FILENAME_CHARS,
                actual: MAX_UPLOAD_FILENAME_CHARS + 1
            })
        );
        assert_eq!(
            UploadFilename::try_new("bad\0.pdf"),
            Err(UploadFilenameError::ControlCharacters)
        );

        assert_eq!(ShortDescription::default().as_str(), "");
        let desc = ShortDescription::try_new("  Lease exhibit A  ")?;
        assert_eq!(desc.as_str(), "Lease exhibit A");
        assert_eq!(
            ShortDescription::try_new("d".repeat(MAX_SHORT_DESCRIPTION_CHARS + 1)),
            Err(ShortDescriptionError::TooLong {
                max: MAX_SHORT_DESCRIPTION_CHARS,
                actual: MAX_SHORT_DESCRIPTION_CHARS + 1
            })
        );
        assert_eq!(
            ShortDescription::try_new("bad\ndesc"),
            Err(ShortDescriptionError::ControlCharacters)
        );

        let valid_hex = "0123456789abcdef".repeat(4);
        let hex = Sha256Hex::try_new(&valid_hex)?;
        assert_eq!(hex.as_str(), valid_hex);
        assert_eq!(
            Sha256Hex::try_new("a".repeat(63)),
            Err(Sha256HexError::InvalidLength {
                expected: 64,
                actual: 63
            })
        );
        assert_eq!(
            Sha256Hex::try_new("A".repeat(64)),
            Err(Sha256HexError::InvalidHexCharacters)
        );
        assert_eq!(
            Sha256Hex::try_new(format!("{}g", "a".repeat(63))),
            Err(Sha256HexError::InvalidHexCharacters)
        );
        Ok(())
    }

    #[test]
    fn multibyte_utf8_ascii_slug_inputs_report_char_errors_not_byte_length() {
        let cyrillic_40 = "а".repeat(40); // 40 chars, 80 UTF-8 bytes
        let prefixed_cyrillic = format!("a{}", "а".repeat(40));

        assert_eq!(
            Username::try_new(&cyrillic_40),
            Err(UsernameError::InvalidStart)
        );
        assert_eq!(
            Username::try_new(&prefixed_cyrillic),
            Err(UsernameError::InvalidCharacters)
        );

        assert_eq!(
            CircleName::try_new(&cyrillic_40),
            Err(CircleNameError::InvalidStart)
        );
        assert_eq!(
            CircleName::try_new(&prefixed_cyrillic),
            Err(CircleNameError::InvalidCharacters)
        );

        assert_eq!(
            SpaceName::try_new(&cyrillic_40),
            Err(SpaceNameError::InvalidStart)
        );
        assert_eq!(
            SpaceName::try_new(&prefixed_cyrillic),
            Err(SpaceNameError::InvalidCharacters)
        );

        assert_eq!(
            LinkRelation::try_new(&cyrillic_40),
            Err(LinkRelationError::InvalidStart)
        );
        assert_eq!(
            LinkRelation::try_new(&prefixed_cyrillic),
            Err(LinkRelationError::InvalidCharacters)
        );

        let cyrillic_32 = "а".repeat(32); // 32 chars, 64 UTF-8 bytes
        assert_eq!(
            Sha256Hex::try_new(&cyrillic_32),
            Err(Sha256HexError::InvalidHexCharacters)
        );
    }

    #[rstest]
    #[case::username(ValidationError::from(UsernameError::Empty))]
    #[case::display_name(ValidationError::from(DisplayNameError::ControlCharacters))]
    #[case::oidc_issuer(ValidationError::from(OidcIssuerError::InvalidUrl))]
    #[case::stored_oidc_issuer(ValidationError::from(StoredOidcIssuerError::Empty))]
    #[case::oidc_subject(ValidationError::from(OidcSubjectError::Empty))]
    #[case::invite_ttl_hours(ValidationError::from(InviteTtlHoursError::OutOfRange { min: 1, max: 168, actual: 0 }))]
    #[case::invite_ttl_seconds(ValidationError::from(InviteTtlSecondsError::OutOfRange { min: 60, max: 604_800, actual: 1 }))]
    #[case::bootstrap_ttl_minutes(ValidationError::from(BootstrapTtlMinutesError::OutOfRange { min: 1, max: 1440, actual: 0 }))]
    #[case::circle_name(ValidationError::from(CircleNameError::Empty))]
    #[case::space_name(ValidationError::from(SpaceNameError::Empty))]
    #[case::tag(ValidationError::from(TagError::Empty))]
    #[case::external_key(ValidationError::from(ExternalKeyError::Empty))]
    #[case::audit_reason(ValidationError::from(AuditReasonError::Empty))]
    #[case::mcp_audit_reason(ValidationError::from(McpAuditReasonError::Empty))]
    #[case::link_relation(ValidationError::from(LinkRelationError::Empty))]
    #[case::imap_folder(ValidationError::from(ImapFolderError::Empty))]
    #[case::source_name(ValidationError::from(SourceNameError::Empty))]
    #[case::upload_filename(ValidationError::from(UploadFilenameError::Empty))]
    #[case::short_description(ValidationError::from(ShortDescriptionError::ControlCharacters))]
    #[case::sha256_hex(ValidationError::from(Sha256HexError::InvalidHexCharacters))]
    #[case::oidc_provider_id(ValidationError::from(OidcProviderIdError::Empty))]
    #[case::email_domain(ValidationError::from(EmailDomainError::InvalidDomain))]
    #[case::allowed_email(ValidationError::from(AllowedEmailError::InvalidFormat))]
    fn validation_error_display_is_non_empty(#[case] err: ValidationError) {
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn oidc_provider_id_email_domain_and_allowed_email_cover_all_variants()
    -> Result<(), Box<dyn std::error::Error>> {
        let pid = OidcProviderId::try_new("  Google-Work_1  ")?;
        assert_eq!(pid.as_str(), "google-work_1");
        assert_eq!(pid.env_suffix(), "GOOGLE_WORK_1");
        assert_eq!(OidcProviderId::try_new("0auth")?.as_str(), "0auth");
        assert_eq!(
            OidcProviderId::try_new("   "),
            Err(OidcProviderIdError::Empty)
        );
        assert_eq!(
            OidcProviderId::try_new("-google"),
            Err(OidcProviderIdError::InvalidStart)
        );
        assert_eq!(
            OidcProviderId::try_new("bad.id"),
            Err(OidcProviderIdError::InvalidCharacters)
        );
        assert_eq!(
            OidcProviderId::try_new("a".repeat(MAX_OIDC_PROVIDER_ID_LEN + 1)),
            Err(OidcProviderIdError::TooLong {
                max: MAX_OIDC_PROVIDER_ID_LEN,
                actual: MAX_OIDC_PROVIDER_ID_LEN + 1,
            })
        );

        let dom = EmailDomain::try_new("  Sub.Example-Corp.COM  ")?;
        assert_eq!(dom.as_str(), "sub.example-corp.com");
        assert_eq!(EmailDomain::try_new("   "), Err(EmailDomainError::Empty));
        assert_eq!(
            EmailDomain::try_new("bad\ndomain.com"),
            Err(EmailDomainError::ControlCharacters)
        );
        assert_eq!(
            EmailDomain::try_new("@example.com"),
            Err(EmailDomainError::InvalidDomain)
        );
        assert_eq!(
            EmailDomain::try_new("https://example.com"),
            Err(EmailDomainError::InvalidDomain)
        );
        assert_eq!(
            EmailDomain::try_new("bad domain.com"),
            Err(EmailDomainError::InvalidDomain)
        );
        assert_eq!(
            EmailDomain::try_new("localhost"),
            Err(EmailDomainError::InvalidDomain)
        );
        assert_eq!(
            EmailDomain::try_new("127.0.0.1"),
            Err(EmailDomainError::InvalidDomain)
        );
        assert_eq!(
            EmailDomain::try_new(".example.com"),
            Err(EmailDomainError::InvalidDomain)
        );
        assert_eq!(
            EmailDomain::try_new(format!("{}.com", "a".repeat(250))),
            Err(EmailDomainError::TooLong {
                max: MAX_EMAIL_DOMAIN_CHARS,
                actual: 254,
            })
        );

        let mail = AllowedEmail::try_new("  Alice.Smith+tag@Example.COM ")?;
        assert_eq!(mail.as_str(), "alice.smith+tag@example.com");
        assert_eq!(mail.domain(), "example.com");
        assert_eq!(AllowedEmail::try_new("  "), Err(AllowedEmailError::Empty));
        assert_eq!(
            AllowedEmail::try_new("alice\n@example.com"),
            Err(AllowedEmailError::ControlCharacters)
        );
        assert_eq!(
            AllowedEmail::try_new("no-at-sign"),
            Err(AllowedEmailError::InvalidFormat)
        );
        assert_eq!(
            AllowedEmail::try_new("@example.com"),
            Err(AllowedEmailError::InvalidFormat)
        );
        assert_eq!(
            AllowedEmail::try_new("alice@"),
            Err(AllowedEmailError::InvalidFormat)
        );
        assert_eq!(
            AllowedEmail::try_new("a@b@example.com"),
            Err(AllowedEmailError::InvalidFormat)
        );
        assert_eq!(
            AllowedEmail::try_new("alice @example.com"),
            Err(AllowedEmailError::InvalidFormat)
        );
        assert_eq!(
            AllowedEmail::try_new(format!("{}@example.com", "a".repeat(310))),
            Err(AllowedEmailError::TooLong {
                max: MAX_ALLOWED_EMAIL_CHARS,
                actual: 322,
            })
        );
        Ok(())
    }

    #[test]
    fn derive_username_and_sanitize_display_name_handle_edge_cases() {
        assert_eq!(
            derive_username_candidate(Some("Alice.Smith"), Some("other@example.com"), Some("A")),
            "alice_smith"
        );
        assert_eq!(
            derive_username_candidate(Some("alice@corp.example.com"), None, None),
            "alice"
        );
        assert_eq!(
            derive_username_candidate(None, Some("Bob.Jones+1@Example.com"), Some("Bob")),
            "bob_jones_1"
        );
        assert_eq!(
            derive_username_candidate(Some("   "), None, Some("Jane Doe!")),
            "jane_doe"
        );
        assert_eq!(
            derive_username_candidate(Some("postgres"), None, None),
            "u_postgres"
        );
        assert_eq!(
            derive_username_candidate(Some("space_home"), None, None),
            "u_space_home"
        );
        assert_eq!(
            derive_username_candidate(Some("pg_stat"), None, None),
            "u_pg_stat"
        );
        assert_eq!(
            derive_username_candidate(Some("12345"), None, None),
            "u_12345"
        );
        assert_eq!(derive_username_candidate(None, None, None), "u_user");
        assert_eq!(
            derive_username_candidate(Some("!!!"), Some("@@@"), Some("---")),
            "u_user"
        );

        let long = "a".repeat(100);
        let derived_long = derive_username_candidate(Some(&long), None, None);
        assert_eq!(derived_long.len(), MAX_USERNAME_LEN);
        assert!(Username::parse(&derived_long).is_ok());

        for (p, e, n) in [
            (Some("postgres"), None, None),
            (Some("12345"), None, None),
            (None, Some("lifecontext_mcp@example.com"), None),
            (None, None, Some("___")),
        ] {
            let candidate = derive_username_candidate(p, e, n);
            assert!(
                Username::parse(&candidate).is_ok(),
                "invalid derived candidate: {candidate:?}"
            );
        }

        assert_eq!(
            sanitize_display_name(Some("  Alice\n\tSmith\x07 "), Some("alice")).as_str(),
            "Alice Smith"
        );
        assert_eq!(
            sanitize_display_name(Some("   "), Some("alice_smith")).as_str(),
            "alice_smith"
        );
        assert_eq!(sanitize_display_name(None, None).as_str(), "");
        let long_name = "É".repeat(150);
        assert_eq!(
            sanitize_display_name(Some(&long_name), None)
                .as_str()
                .chars()
                .count(),
            MAX_DISPLAY_NAME_CHARS
        );
    }

    #[test]
    fn user_id_covers_all_variants_conversions_and_serde() -> Result<(), Box<dyn std::error::Error>>
    {
        let raw = Uuid::now_v7();
        let uid = UserId::from_non_nil(raw)?;
        assert_eq!(uid.as_uuid(), raw);
        assert_eq!(uid.into_uuid(), raw);
        assert_eq!(Uuid::from(uid), raw);
        assert_eq!(*uid.as_ref(), raw);
        assert_eq!(uid.to_string(), raw.to_string());

        let padded = format!("  {raw}  ");
        assert_eq!(UserId::try_new(&padded)?, uid);
        assert_eq!(UserId::parse(&padded)?, uid);
        assert_eq!(padded.parse::<UserId>()?, uid);
        assert_eq!(UserId::try_from(raw)?, uid);
        assert_eq!(UserId::try_from(padded.as_str())?, uid);
        assert_eq!(UserId::try_from(padded)?, uid);

        assert_eq!(UserId::try_new(""), Err(UserIdError::Empty));
        assert_eq!(UserId::try_new("   "), Err(UserIdError::Empty));
        assert_eq!(UserId::try_new("not-a-uuid"), Err(UserIdError::InvalidUuid));
        assert_eq!(
            UserId::try_new("00000000-0000-0000-0000-000000000000"),
            Err(UserIdError::NilUuid)
        );
        assert_eq!(UserId::from_non_nil(Uuid::nil()), Err(UserIdError::NilUuid));
        assert_eq!(UserId::try_from(Uuid::nil()), Err(UserIdError::NilUuid));

        let json = serde_json::to_string(&uid)?;
        assert_eq!(json, format!("\"{raw}\""));
        let back: UserId = serde_json::from_str(&json)?;
        assert_eq!(back, uid);
        assert!(
            serde_json::from_str::<UserId>("\"00000000-0000-0000-0000-000000000000\"").is_err()
        );
        assert!(serde_json::from_str::<UserId>("\"not-a-uuid\"").is_err());
        assert!(serde_json::from_str::<UserId>("\"\"").is_err());

        let ve: ValidationError = UserIdError::NilUuid.into();
        assert_eq!(ve.to_string(), "user_id must not be the nil UUID");
        Ok(())
    }
}
