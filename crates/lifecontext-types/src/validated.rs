use std::collections::BTreeSet;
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
pub const MAX_STORE_NAME_LEN: usize = 32;
pub const MIN_S3_BUCKET_LEN: usize = 3;
pub const MAX_S3_BUCKET_LEN: usize = 63;
pub const MAX_S3_PREFIX_BYTES: usize = 256;
pub const MAX_S3_REGION_LEN: usize = 64;

/// Reserved store names forbidden in `[files.stores.<name>]` and `store:<name>/v1/<uuidv7>`.
pub const RESERVED_STORE_NAMES: &[&str] = &["sha256", "inline"];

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
// 16. S3 Blob Store & Encryption Primitives (RFC 0006)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreNameError {
    #[error("store name must not be empty")]
    Empty,
    #[error("store name exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("store name must start with a lowercase ASCII letter (a-z)")]
    InvalidStart,
    #[error("store name must match ^[a-z][a-z0-9_]*$ (hyphens are forbidden)")]
    InvalidCharacters,
    #[error("store name {0:?} is reserved and not allowed")]
    Reserved(String),
}

fn validate_store_name(s: &str) -> Result<(), StoreNameError> {
    if s.is_empty() {
        return Err(StoreNameError::Empty);
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return Err(StoreNameError::Empty);
    };
    if !first.is_ascii_lowercase() {
        return Err(StoreNameError::InvalidStart);
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
        return Err(StoreNameError::InvalidCharacters);
    }
    let len = s.chars().count();
    if len > MAX_STORE_NAME_LEN {
        return Err(StoreNameError::TooLong {
            max: MAX_STORE_NAME_LEN,
            actual: len,
        });
    }
    if RESERVED_STORE_NAMES.contains(&s) {
        return Err(StoreNameError::Reserved(s.to_string()));
    }
    Ok(())
}

/// Validated named blob store identifier (`^[a-z][a-z0-9_]{0,31}$`, trimmed and ASCII-lowercased,
/// hyphens banned to keep `LIFECONTEXT_STORE_<UPPER_NAME>_*` injective).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = validate_store_name, error = StoreNameError),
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
pub struct StoreName(String);

impl StoreName {
    /// Strictly validate a canonical lowercase store name without trimming or lowercasing.
    pub fn parse_strict(raw: &str) -> Result<Self, StoreNameError> {
        validate_store_name(raw)?;
        Self::try_new(raw)
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Injective uppercase environment-variable suffix (`my_r2` -> `MY_R2`).
    pub fn env_suffix(&self) -> String {
        self.as_str().to_ascii_uppercase()
    }
}

fn validate_uuid_v7(id: Uuid) -> Result<(), bool> {
    if id.is_nil() {
        return Err(true);
    }
    if id.get_version() != Some(uuid::Version::SortRand)
        || id.get_variant() != uuid::Variant::RFC4122
    {
        return Err(false);
    }
    Ok(())
}

fn is_canonical_lowercase_hyphenated_uuid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_hyphen_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_hyphen_pos {
            if b != b'-' {
                return false;
            }
        } else if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlobIdError {
    #[error("blob_id must not be empty")]
    Empty,
    #[error("blob_id must be a valid UUID")]
    InvalidUuid,
    #[error("blob_id must not be the nil UUID")]
    NilUuid,
    #[error("blob_id must be an RFC 9562 UUIDv7")]
    NotUuidV7,
}

/// Validated non-nil RFC 9562 UUIDv7 identifying an immutable object inside a named blob store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct BlobId(Uuid);

impl BlobId {
    /// Mint a fresh RFC 9562 UUIDv7 `BlobId`.
    pub fn now_v7() -> Self {
        Self(Uuid::now_v7())
    }

    /// Parse a trimmed UUID string into a validated UUIDv7 `BlobId`.
    pub fn try_new(raw: impl AsRef<str>) -> Result<Self, BlobIdError> {
        Self::parse(raw.as_ref())
    }

    /// Parse a trimmed UUID string into a validated UUIDv7 `BlobId`.
    pub fn parse(raw: &str) -> Result<Self, BlobIdError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(BlobIdError::Empty);
        }
        let parsed = Uuid::parse_str(trimmed).map_err(|_| BlobIdError::InvalidUuid)?;
        Self::from_uuid(parsed)
    }

    /// Strictly parse a canonical 36-char lowercase hyphenated UUIDv7 string (no trimming or uppercase).
    pub fn parse_canonical(raw: &str) -> Result<Self, BlobIdError> {
        if raw.is_empty() {
            return Err(BlobIdError::Empty);
        }
        if !is_canonical_lowercase_hyphenated_uuid(raw) {
            return Err(BlobIdError::InvalidUuid);
        }
        let parsed = Uuid::parse_str(raw).map_err(|_| BlobIdError::InvalidUuid)?;
        Self::from_uuid(parsed)
    }

    /// Construct a `BlobId` from a `uuid::Uuid`, rejecting nil and non-UUIDv7 values.
    pub fn from_uuid(id: Uuid) -> Result<Self, BlobIdError> {
        match validate_uuid_v7(id) {
            Ok(()) => Ok(Self(id)),
            Err(true) => Err(BlobIdError::NilUuid),
            Err(false) => Err(BlobIdError::NotUuidV7),
        }
    }

    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }

    pub const fn into_uuid(self) -> Uuid {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Two-level hex shard directory components derived from the random tail bytes `[14..16]`.
    pub fn shard_components(&self) -> (String, String) {
        let bytes = self.as_bytes();
        (format!("{:02x}", bytes[14]), format!("{:02x}", bytes[15]))
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for BlobId {
    type Err = BlobIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

// ============================================================================
// Scoped Authorization Lattice (RFC 0007; --no-default-features safe)
// ============================================================================

/// Canonical OAuth / RLS capability scopes enforced across Rust handlers and PostgreSQL 18
/// `AS RESTRICTIVE` policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AuthScope {
    #[serde(rename = "context:read")]
    ContextRead,
    #[serde(rename = "context:write")]
    ContextWrite,
    #[serde(rename = "sharing:write")]
    SharingWrite,
    #[serde(rename = "vault:read")]
    VaultRead,
    #[serde(rename = "vault:write")]
    VaultWrite,
    #[serde(rename = "sources:read")]
    SourcesRead,
    #[serde(rename = "sources:write")]
    SourcesWrite,
    /// Internal-only scope minted exclusively for authenticated Web Console BFF sessions.
    /// NEVER accepted from external OAuth 2.1 JWTs or TOML `external_as` scope lists.
    #[serde(rename = "console:full")]
    ConsoleFull,
}

impl AuthScope {
    /// Canonical lowercase scope string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContextRead => "context:read",
            Self::ContextWrite => "context:write",
            Self::SharingWrite => "sharing:write",
            Self::VaultRead => "vault:read",
            Self::VaultWrite => "vault:write",
            Self::SourcesRead => "sources:read",
            Self::SourcesWrite => "sources:write",
            Self::ConsoleFull => "console:full",
        }
    }

    /// Parse a canonical external OAuth 2.1 scope token. NEVER accepts `"console:full"`.
    pub fn parse_external(raw: &str) -> Option<Self> {
        match raw.trim() {
            "context:read" => Some(Self::ContextRead),
            "context:write" => Some(Self::ContextWrite),
            "sharing:write" => Some(Self::SharingWrite),
            "vault:read" => Some(Self::VaultRead),
            "vault:write" => Some(Self::VaultWrite),
            "sources:read" => Some(Self::SourcesRead),
            "sources:write" => Some(Self::SourcesWrite),
            _ => None,
        }
    }

    /// Returns `true` for standard OIDC / OAuth protocol scopes permitted in `external_as`
    /// metadata alongside canonical `AuthScope` values.
    pub fn is_oidc_protocol_scope(raw: &str) -> bool {
        matches!(
            raw.trim(),
            "openid" | "profile" | "email" | "groups" | "offline_access"
        )
    }
}

impl fmt::Display for AuthScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validation failure when constructing an `EffectiveScopes` set.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidScopeCombination {
    #[error("console:full is an internal-only scope and cannot be requested externally")]
    InternalScopeForbidden,
    #[error("scope {write_scope:?} requires {read_scope:?}")]
    WriteRequiresRead {
        write_scope: &'static str,
        read_scope: &'static str,
    },
}

/// Validated, canonical set of active scopes enforcing the write-requires-read lattice
/// (`context:write -> context:read`, `sharing:write -> context:read`,
/// `vault:write -> vault:read`, `sources:write -> sources:read`, with `context:*` and
/// `vault:*` remaining strictly independent).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectiveScopes(BTreeSet<AuthScope>);

impl EffectiveScopes {
    /// Full internal scope set for authenticated Web Console BFF sessions (`{ console:full }`).
    pub fn console_full() -> Self {
        let mut set = BTreeSet::new();
        set.insert(AuthScope::ConsoleFull);
        Self(set)
    }

    /// Construct and validate a scope set from any iterable of `AuthScope` values.
    pub fn from_scopes(
        iter: impl IntoIterator<Item = AuthScope>,
    ) -> Result<Self, InvalidScopeCombination> {
        let set: BTreeSet<AuthScope> = iter.into_iter().collect();
        if set.contains(&AuthScope::ConsoleFull) {
            return Ok(Self::console_full());
        }
        Self::validate_lattice(&set)?;
        Ok(Self(set))
    }

    /// Parse a whitespace-delimited external OAuth 2.1 `scope` string.
    /// Rejects `"console:full"` and bare write-only scope combinations; ignores standard OIDC
    /// protocol scopes (`openid`, `profile`, `email`, `groups`, `offline_access`) and unknown
    /// non-internal vendor scopes.
    pub fn from_external_scope_str(scope_str: &str) -> Result<Self, InvalidScopeCombination> {
        let mut set = BTreeSet::new();
        for tok in scope_str.split_ascii_whitespace() {
            if tok == AuthScope::ConsoleFull.as_str() {
                return Err(InvalidScopeCombination::InternalScopeForbidden);
            }
            if let Some(scope) = AuthScope::parse_external(tok) {
                set.insert(scope);
            }
        }
        Self::validate_lattice(&set)?;
        Ok(Self(set))
    }

    fn validate_lattice(set: &BTreeSet<AuthScope>) -> Result<(), InvalidScopeCombination> {
        for (write_scope, read_scope) in [
            (AuthScope::ContextWrite, AuthScope::ContextRead),
            (AuthScope::SharingWrite, AuthScope::ContextRead),
            (AuthScope::VaultWrite, AuthScope::VaultRead),
            (AuthScope::SourcesWrite, AuthScope::SourcesRead),
        ] {
            if set.contains(&write_scope) && !set.contains(&read_scope) {
                return Err(InvalidScopeCombination::WriteRequiresRead {
                    write_scope: write_scope.as_str(),
                    read_scope: read_scope.as_str(),
                });
            }
        }
        Ok(())
    }

    /// Returns `true` when no scopes are held.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns `true` when this scope set grants `scope` (`console:full` grants all scopes).
    pub fn has(&self, scope: AuthScope) -> bool {
        self.0.contains(&AuthScope::ConsoleFull) || self.0.contains(&scope)
    }

    /// Returns `true` when this scope set is an internal Console BFF session (`console:full`).
    pub fn is_console_full(&self) -> bool {
        self.0.contains(&AuthScope::ConsoleFull)
    }

    /// Returns `true` when database transactions need `lifecontext_vault` (`vault:read`,
    /// `vault:write`, or `console:full`).
    pub fn needs_vault_role(&self) -> bool {
        self.0.contains(&AuthScope::ConsoleFull)
            || self.0.contains(&AuthScope::VaultRead)
            || self.0.contains(&AuthScope::VaultWrite)
    }

    /// Alias for `needs_vault_role()` checking whether scopes intersect vault capabilities.
    pub fn intersects_vault(&self) -> bool {
        self.needs_vault_role()
    }

    /// Comma-separated GUC value written into `lifecontext.scopes`.
    pub fn to_guc_value(&self) -> String {
        let mut out = String::new();
        for (idx, scope) in self.0.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(scope.as_str());
        }
        out
    }

    /// Canonical sorted list of scope strings (for `orient` and API responses).
    pub fn to_strings(&self) -> Vec<String> {
        self.0.iter().map(|s| s.as_str().to_string()).collect()
    }

    /// Iterate over canonical active scopes in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = AuthScope> + '_ {
        self.0.iter().copied()
    }
}

impl TryFrom<Uuid> for BlobId {
    type Error = BlobIdError;

    fn try_from(value: Uuid) -> Result<Self, Self::Error> {
        Self::from_uuid(value)
    }
}

impl TryFrom<&str> for BlobId {
    type Error = BlobIdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for BlobId {
    type Error = BlobIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<BlobId> for Uuid {
    fn from(value: BlobId) -> Self {
        value.0
    }
}

impl AsRef<Uuid> for BlobId {
    fn as_ref(&self) -> &Uuid {
        &self.0
    }
}

impl<'de> Deserialize<'de> for BlobId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreIdError {
    #[error("store_id must not be empty")]
    Empty,
    #[error("store_id must be a valid UUID")]
    InvalidUuid,
    #[error("store_id must not be the nil UUID")]
    NilUuid,
    #[error("store_id must be an RFC 9562 UUIDv7")]
    NotUuidV7,
}

/// Validated non-nil RFC 9562 UUIDv7 uniquely identifying an encrypted store's cryptographic domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct StoreId(Uuid);

impl StoreId {
    /// Mint a fresh immutable RFC 9562 UUIDv7 `StoreId`.
    pub fn now_v7() -> Self {
        Self(Uuid::now_v7())
    }

    /// Parse a trimmed UUID string into a validated UUIDv7 `StoreId`.
    pub fn try_new(raw: impl AsRef<str>) -> Result<Self, StoreIdError> {
        Self::parse(raw.as_ref())
    }

    /// Parse a trimmed UUID string into a validated UUIDv7 `StoreId`.
    pub fn parse(raw: &str) -> Result<Self, StoreIdError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(StoreIdError::Empty);
        }
        let parsed = Uuid::parse_str(trimmed).map_err(|_| StoreIdError::InvalidUuid)?;
        Self::from_uuid(parsed)
    }

    /// Construct a `StoreId` from a `uuid::Uuid`, rejecting nil and non-UUIDv7 values.
    pub fn from_uuid(id: Uuid) -> Result<Self, StoreIdError> {
        match validate_uuid_v7(id) {
            Ok(()) => Ok(Self(id)),
            Err(true) => Err(StoreIdError::NilUuid),
            Err(false) => Err(StoreIdError::NotUuidV7),
        }
    }

    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }

    pub const fn into_uuid(self) -> Uuid {
        self.0
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Two-level hex shard directory components derived from the random tail bytes `[14..16]`.
    pub fn shard_components(&self) -> (String, String) {
        let bytes = self.as_bytes();
        (format!("{:02x}", bytes[14]), format!("{:02x}", bytes[15]))
    }
}

impl fmt::Display for StoreId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for StoreId {
    type Err = StoreIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<Uuid> for StoreId {
    type Error = StoreIdError;

    fn try_from(value: Uuid) -> Result<Self, Self::Error> {
        Self::from_uuid(value)
    }
}

impl TryFrom<&str> for StoreId {
    type Error = StoreIdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for StoreId {
    type Error = StoreIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<StoreId> for Uuid {
    fn from(value: StoreId) -> Self {
        value.0
    }
}

impl AsRef<Uuid> for StoreId {
    fn as_ref(&self) -> &Uuid {
        &self.0
    }
}

impl<'de> Deserialize<'de> for StoreId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreBlobUriError {
    #[error("store blob URI must match \"store:<store_name>/v1/<uuidv7>\"")]
    InvalidPrefix,
    #[error("invalid store name in store blob URI: {0}")]
    InvalidStoreName(#[source] StoreNameError),
    #[error("invalid blob_id in store blob URI: {0}")]
    InvalidBlobId(#[source] BlobIdError),
}

/// Strictly validated named-store blob URI of exact canonical form `store:<store_name>/v1/<uuidv7>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreBlobUri {
    store_name: StoreName,
    blob_id: BlobId,
}

impl StoreBlobUri {
    pub fn new(store_name: StoreName, blob_id: BlobId) -> Self {
        Self {
            store_name,
            blob_id,
        }
    }

    pub fn try_new(raw: impl AsRef<str>) -> Result<Self, StoreBlobUriError> {
        Self::parse(raw.as_ref())
    }

    /// Strictly parse `store:<store_name>/v1/<uuidv7>` (rejects whitespace, uppercase, traversal,
    /// extra slashes, and non-UUIDv7 identifiers).
    pub fn parse(raw: &str) -> Result<Self, StoreBlobUriError> {
        let Some(rest) = raw.strip_prefix("store:") else {
            return Err(StoreBlobUriError::InvalidPrefix);
        };
        let Some((raw_store, raw_blob_id)) = rest.split_once("/v1/") else {
            return Err(StoreBlobUriError::InvalidPrefix);
        };
        let store_name =
            StoreName::parse_strict(raw_store).map_err(StoreBlobUriError::InvalidStoreName)?;
        let blob_id =
            BlobId::parse_canonical(raw_blob_id).map_err(StoreBlobUriError::InvalidBlobId)?;
        Ok(Self {
            store_name,
            blob_id,
        })
    }

    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub const fn blob_id(&self) -> BlobId {
        self.blob_id
    }

    pub fn to_uri(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for StoreBlobUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "store:{}/v1/{}", self.store_name, self.blob_id)
    }
}

impl FromStr for StoreBlobUri {
    type Err = StoreBlobUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for StoreBlobUri {
    type Error = StoreBlobUriError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<String> for StoreBlobUri {
    type Error = StoreBlobUriError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl Serialize for StoreBlobUri {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for StoreBlobUri {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum S3BucketError {
    #[error("S3 bucket name must not be empty")]
    Empty,
    #[error("S3 bucket name length must be between {min} and {max} characters (got {actual})")]
    InvalidLength {
        min: usize,
        max: usize,
        actual: usize,
    },
    #[error("S3 bucket name must contain only lowercase ASCII letters, digits, '.', and '-'")]
    InvalidCharacters,
    #[error(
        "S3 bucket name must start and end with [a-z0-9], must not contain '..', '.-', or '-.', and must not be an IPv4 literal"
    )]
    DisallowedPattern,
}

fn validate_s3_bucket(s: &str) -> Result<(), S3BucketError> {
    if s.is_empty() {
        return Err(S3BucketError::Empty);
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
    {
        return Err(S3BucketError::InvalidCharacters);
    }
    let len = s.len();
    if !(MIN_S3_BUCKET_LEN..=MAX_S3_BUCKET_LEN).contains(&len) {
        return Err(S3BucketError::InvalidLength {
            min: MIN_S3_BUCKET_LEN,
            max: MAX_S3_BUCKET_LEN,
            actual: len,
        });
    }
    let bytes = s.as_bytes();
    let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !valid_edge(bytes[0]) || !valid_edge(bytes[len - 1]) {
        return Err(S3BucketError::DisallowedPattern);
    }
    if s.contains("..")
        || s.contains(".-")
        || s.contains("-.")
        || s.parse::<std::net::Ipv4Addr>().is_ok()
    {
        return Err(S3BucketError::DisallowedPattern);
    }
    Ok(())
}

/// Validated S3 bucket name (`3..=63` chars, `^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`, no `..` or IPv4).
#[nutype(
    sanitize(trim),
    validate(with = validate_s3_bucket, error = S3BucketError),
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
pub struct S3Bucket(String);

impl S3Bucket {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum S3PrefixError {
    #[error("S3 key prefix exceeds maximum length of {max} UTF-8 bytes (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("S3 key prefix must not contain '//', '\\\\', control characters, '?', or '#'")]
    InvalidCharacters,
    #[error("S3 key prefix must not contain '..' or '.' path segments")]
    PathTraversal,
}

fn sanitize_s3_prefix(s: String) -> String {
    let mut trimmed = s.trim();
    if !trimmed.starts_with("//") {
        trimmed = trimmed.strip_prefix('/').unwrap_or(trimmed);
    }
    if !trimmed.ends_with("//") {
        trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    }
    trimmed.to_string()
}

fn validate_s3_prefix(s: &str) -> Result<(), S3PrefixError> {
    if s.len() > MAX_S3_PREFIX_BYTES {
        return Err(S3PrefixError::TooLong {
            max: MAX_S3_PREFIX_BYTES,
            actual: s.len(),
        });
    }
    if s.chars().any(char::is_control) || s.contains(['\\', '?', '#']) || s.contains("//") {
        return Err(S3PrefixError::InvalidCharacters);
    }
    if s.contains("..") || s.split('/').any(|seg| seg == ".") {
        return Err(S3PrefixError::PathTraversal);
    }
    Ok(())
}

/// Validated S3 key prefix (`0..=256` UTF-8 bytes, leading/trailing `/` stripped, no traversal or control chars).
#[nutype(
    sanitize(with = sanitize_s3_prefix),
    validate(with = validate_s3_prefix, error = S3PrefixError),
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
pub struct S3Prefix(String);

impl S3Prefix {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    pub fn is_empty(&self) -> bool {
        self.as_str().is_empty()
    }

    /// Join a relative object key suffix (e.g. `keys/gen-1.age` or `blobs/ab/cd/<uuid>`) under this prefix.
    pub fn join_key(&self, suffix: &str) -> String {
        let suffix = suffix.trim_start_matches('/');
        if self.is_empty() {
            suffix.to_string()
        } else {
            format!("{}/{suffix}", self.as_str())
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum S3RegionError {
    #[error("S3 region must not be empty")]
    Empty,
    #[error("S3 region exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("S3 region must match ^[a-z0-9][a-z0-9-]*$")]
    InvalidCharacters,
}

fn validate_s3_region(s: &str) -> Result<(), S3RegionError> {
    if s.is_empty() {
        return Err(S3RegionError::Empty);
    }
    let len = s.chars().count();
    if len > MAX_S3_REGION_LEN {
        return Err(S3RegionError::TooLong {
            max: MAX_S3_REGION_LEN,
            actual: len,
        });
    }
    let bytes = s.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(S3RegionError::InvalidCharacters);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(S3RegionError::InvalidCharacters);
    }
    Ok(())
}

/// Validated S3 signing region (`^[a-z0-9][a-z0-9-]{0,63}$`, e.g. `auto`, `us-west-004`, `us-east-1`).
#[nutype(
    sanitize(trim, with = to_ascii_lowercase_string),
    validate(with = validate_s3_region, error = S3RegionError),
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
pub struct S3Region(String);

impl S3Region {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GenerationCommitmentError {
    #[error("generation commitment must be exactly {expected} hex characters (got {actual})")]
    InvalidLength { expected: usize, actual: usize },
    #[error("generation commitment must contain only lowercase ASCII hex digits (0-9, a-f)")]
    InvalidHex,
}

fn validate_generation_commitment(s: &str) -> Result<(), GenerationCommitmentError> {
    if !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(GenerationCommitmentError::InvalidHex);
    }
    let len = s.len();
    if len != SHA256_HEX_LEN {
        return Err(GenerationCommitmentError::InvalidLength {
            expected: SHA256_HEX_LEN,
            actual: len,
        });
    }
    Ok(())
}

/// Trusted 64-character lowercase hex SHA-256 KEK commitment pinned in `mcp.toml` (`[0-9a-f]{64}`).
#[nutype(
    validate(with = validate_generation_commitment, error = GenerationCommitmentError),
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
pub struct GenerationCommitment(String);

impl GenerationCommitment {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    pub fn as_hex(&self) -> &str {
        self.as_ref()
    }

    /// Decode the validated 64-char lowercase hex commitment into its 32 raw digest bytes.
    pub fn as_bytes(&self) -> [u8; 32] {
        fn hex_nibble(b: u8) -> u8 {
            match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => 0,
            }
        }
        let mut out = [0u8; 32];
        let src = self.as_str().as_bytes();
        for (dst, pair) in out.iter_mut().zip(src.as_chunks::<2>().0) {
            *dst = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
        }
        out
    }

    /// Construct a `GenerationCommitment` from a 32-byte SHA-256 digest.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut hex = String::with_capacity(SHA256_HEX_LEN);
        for b in bytes {
            hex.push(HEX[(b >> 4) as usize] as char);
            hex.push(HEX[(b & 0x0f) as usize] as char);
        }
        // 32 bytes always encode to 64 lowercase ASCII hex digits.
        match Self::try_new(hex) {
            Ok(c) => c,
            Err(_) => unreachable!("32 bytes always produce valid 64-char lowercase hex"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgeRecipientError {
    #[error("age recipient must not be empty")]
    Empty,
    #[error(
        "age secret identity (AGE-SECRET-KEY-...) is forbidden in config; use an owner-only identities file instead"
    )]
    SecretKeyInConfig,
    #[error(
        "classical X25519 age recipient is disallowed under recipient_policy = \"pq-required\""
    )]
    ClassicalDisallowed,
    #[error("invalid age recipient (expected valid Bech32 age1pq1... or age1... public key)")]
    InvalidRecipient,
}

const AGE_PQ_PUBLIC_KEY_BYTES: usize = 1216;
const AGE_X25519_PUBLIC_KEY_BYTES: usize = 32;

/// Pure-Rust BIP-173 Bech32 validator (without the 90/1023-char Bitcoin cap, matching `age` v1 & `age 0.13` PQ).
/// Returns `Some((hrp, decoded_payload_len))` when the string is strictly lowercase, has a valid
/// BIP-173 checksum (`polymod == 1`), and converts cleanly from 5-bit groups to 8-bit bytes with zero padding.
fn decode_age_bech32_len(s: &str) -> Option<(&str, usize)> {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    const CHARSET_REV: [i8; 128] = {
        let mut table = [-1i8; 128];
        let charset = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let mut i = 0;
        while i < charset.len() {
            table[charset[i] as usize] = i as i8;
            i += 1;
        }
        table
    };

    if !s.is_ascii()
        || s.bytes()
            .any(|b| b.is_ascii_uppercase() || b <= 0x20 || b >= 0x7f)
    {
        return None;
    }
    let sep = s.rfind('1')?;
    if sep == 0 || sep + 7 > s.len() {
        return None;
    }
    let hrp = &s[..sep];
    let data_str = &s[sep + 1..];

    let mut chk: u32 = 1;
    let mut polymod_step = |v: u32| {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v;
        for (i, &g) in GEN.iter().enumerate() {
            if (b >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    };

    for b in hrp.bytes() {
        polymod_step(u32::from(b >> 5));
    }
    polymod_step(0);
    for b in hrp.bytes() {
        polymod_step(u32::from(b & 31));
    }

    let data_len = data_str.len();
    let payload_groups = data_len - 6;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut payload_bytes: usize = 0;

    for (idx, b) in data_str.bytes().enumerate() {
        let val = *CHARSET_REV.get(b as usize)?;
        if val < 0 {
            return None;
        }
        let v = val as u32;
        polymod_step(v);

        if idx < payload_groups {
            acc = (acc << 5) | v;
            bits += 5;
            while bits >= 8 {
                bits -= 8;
                payload_bytes += 1;
            }
        }
    }

    // BIP-173 Bech32 checksum constant is 1; remaining padding bits must be < 5 and all zero.
    if chk != 1 || bits >= 5 || (bits > 0 && ((acc << (8 - bits)) & 0xff) != 0) {
        return None;
    }
    Some((hrp, payload_bytes))
}

fn validate_age_recipient(s: &str) -> Result<(), AgeRecipientError> {
    if s.is_empty() {
        return Err(AgeRecipientError::Empty);
    }
    if s.as_bytes()
        .get(..15)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"AGE-SECRET-KEY-"))
    {
        return Err(AgeRecipientError::SecretKeyInConfig);
    }
    match decode_age_bech32_len(s) {
        Some(("age1pq", AGE_PQ_PUBLIC_KEY_BYTES) | ("age", AGE_X25519_PUBLIC_KEY_BYTES)) => Ok(()),
        _ => Err(AgeRecipientError::InvalidRecipient),
    }
}

/// Validated `age` public recipient (`age1pq1...` hybrid ML-KEM-768+X25519 or classical `age1...`),
/// strictly rejecting `AGE-SECRET-KEY-...` private identities so secret keys can never enter TOML.
#[nutype(
    sanitize(trim),
    validate(with = validate_age_recipient, error = AgeRecipientError),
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
pub struct AgeRecipient(String);

impl AgeRecipient {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Returns `true` for hybrid post-quantum recipients (`age1pq1...`, `mlkem768x25519`).
    pub fn is_post_quantum(&self) -> bool {
        self.as_str().starts_with("age1pq1")
    }

    /// Returns `true` for legacy classical X25519 recipients (`age1...`).
    pub fn is_classical(&self) -> bool {
        !self.is_post_quantum()
    }

    /// Enforce `recipient_policy = "pq-required"`, rejecting classical X25519 recipients.
    pub fn require_post_quantum(&self) -> Result<(), AgeRecipientError> {
        if self.is_post_quantum() {
            Ok(())
        } else {
            Err(AgeRecipientError::ClassicalDisallowed)
        }
    }

    /// Parse and require a hybrid post-quantum (`age1pq1...`) recipient.
    pub fn try_new_pq(raw: impl Into<String>) -> Result<Self, AgeRecipientError> {
        let recipient = Self::try_new(raw)?;
        recipient.require_post_quantum()?;
        Ok(recipient)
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
    #[error(transparent)]
    StoreName(#[from] StoreNameError),
    #[error(transparent)]
    BlobId(#[from] BlobIdError),
    #[error(transparent)]
    StoreId(#[from] StoreIdError),
    #[error(transparent)]
    StoreBlobUri(#[from] StoreBlobUriError),
    #[error(transparent)]
    S3Bucket(#[from] S3BucketError),
    #[error(transparent)]
    S3Prefix(#[from] S3PrefixError),
    #[error(transparent)]
    S3Region(#[from] S3RegionError),
    #[error(transparent)]
    GenerationCommitment(#[from] GenerationCommitmentError),
    #[error(transparent)]
    AgeRecipient(#[from] AgeRecipientError),
    #[error(transparent)]
    Scope(#[from] InvalidScopeCombination),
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
    StoreName => String,
    BlobId => String,
    StoreId => String,
    StoreBlobUri => String,
    S3Bucket => String,
    S3Prefix => String,
    S3Region => String,
    GenerationCommitment => String,
    AgeRecipient => String,
}

#[cfg(any(test, feature = "test-util"))]
pub fn test_encode_bech32(hrp: &str, payload: &[u8]) -> String {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];

    let mut data5 = Vec::with_capacity((payload.len() * 8).div_ceil(5) + 6);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in payload {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data5.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data5.push(((acc << (5 - bits)) & 31) as u8);
    }

    let mut chk: u32 = 1;
    let mut step = |v: u32| {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v;
        for (i, &g) in GEN.iter().enumerate() {
            if (b >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    };
    for b in hrp.bytes() {
        step(u32::from(b >> 5));
    }
    step(0);
    for b in hrp.bytes() {
        step(u32::from(b & 31));
    }
    for &v in &data5 {
        step(u32::from(v));
    }
    for _ in 0..6 {
        step(0);
    }
    chk ^= 1;

    let mut out = String::with_capacity(hrp.len() + 1 + data5.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for v in data5 {
        out.push(CHARSET[v as usize] as char);
    }
    for i in 0..6 {
        let v = ((chk >> (5 * (5 - i))) & 31) as usize;
        out.push(CHARSET[v] as char);
    }
    out
}

#[cfg(any(test, feature = "test-util"))]
pub fn test_pq_age_recipient(seed: u8) -> String {
    let mut payload = [0u8; AGE_PQ_PUBLIC_KEY_BYTES];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = seed.wrapping_add((i % 251) as u8);
    }
    test_encode_bech32("age1pq", &payload)
}

#[cfg(any(test, feature = "test-util"))]
pub fn test_classical_age_recipient(seed: u8) -> String {
    let mut payload = [0u8; AGE_X25519_PUBLIC_KEY_BYTES];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    test_encode_bech32("age", &payload)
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
    #[case::store_name(ValidationError::from(StoreNameError::Empty))]
    #[case::blob_id(ValidationError::from(BlobIdError::NotUuidV7))]
    #[case::store_id(ValidationError::from(StoreIdError::NilUuid))]
    #[case::store_blob_uri(ValidationError::from(StoreBlobUriError::InvalidPrefix))]
    #[case::s3_bucket(ValidationError::from(S3BucketError::DisallowedPattern))]
    #[case::s3_prefix(ValidationError::from(S3PrefixError::PathTraversal))]
    #[case::s3_region(ValidationError::from(S3RegionError::Empty))]
    #[case::generation_commitment(ValidationError::from(GenerationCommitmentError::InvalidHex))]
    #[case::age_recipient(ValidationError::from(AgeRecipientError::SecretKeyInConfig))]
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

    #[test]
    fn store_name_covers_all_variants_sanitization_and_serde()
    -> Result<(), Box<dyn std::error::Error>> {
        let name = StoreName::try_new("  My_R2  ")?;
        assert_eq!(name.as_str(), "my_r2");
        assert_eq!(name.env_suffix(), "MY_R2");
        assert_eq!(StoreName::parse_strict("myb2")?.as_str(), "myb2");
        assert_eq!(
            StoreName::try_new("a".repeat(MAX_STORE_NAME_LEN))?.len(),
            MAX_STORE_NAME_LEN
        );

        assert_eq!(StoreName::try_new("   "), Err(StoreNameError::Empty));
        assert_eq!(
            StoreName::try_new("a".repeat(MAX_STORE_NAME_LEN + 1)),
            Err(StoreNameError::TooLong {
                max: MAX_STORE_NAME_LEN,
                actual: MAX_STORE_NAME_LEN + 1,
            })
        );
        assert_eq!(StoreName::try_new("1b2"), Err(StoreNameError::InvalidStart));
        assert_eq!(StoreName::try_new("_b2"), Err(StoreNameError::InvalidStart));
        // Hyphens are strictly forbidden to avoid env-var collisions.
        assert_eq!(
            StoreName::try_new("my-r2"),
            Err(StoreNameError::InvalidCharacters)
        );
        assert_eq!(
            StoreName::parse_strict("MyB2"),
            Err(StoreNameError::InvalidStart)
        );
        assert_eq!(
            StoreName::parse_strict(" myb2 "),
            Err(StoreNameError::InvalidStart)
        );
        for reserved in RESERVED_STORE_NAMES {
            assert_eq!(
                StoreName::try_new(*reserved),
                Err(StoreNameError::Reserved((*reserved).to_string()))
            );
        }

        let json = serde_json::to_string(&name)?;
        assert_eq!(json, "\"my_r2\"");
        assert_eq!(serde_json::from_str::<StoreName>(&json)?, name);
        assert!(serde_json::from_str::<StoreName>("\"my-r2\"").is_err());
        assert!(serde_json::from_str::<StoreName>("\"sha256\"").is_err());
        Ok(())
    }

    #[test]
    fn blob_id_and_store_id_enforce_rfc9562_uuidv7() -> Result<(), Box<dyn std::error::Error>> {
        let v7 = Uuid::now_v7();
        let v4 = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000")?;

        let bid = BlobId::from_uuid(v7)?;
        assert_eq!(bid.as_uuid(), v7);
        assert_eq!(bid.into_uuid(), v7);
        assert_eq!(bid.as_bytes(), v7.as_bytes());
        let fixed = BlobId::parse_canonical("01950a1b-0000-7000-8000-00000000abef")?;
        assert_eq!(
            fixed.shard_components(),
            ("ab".to_string(), "ef".to_string())
        );
        assert_eq!(BlobId::try_new(format!("  {v7}  "))?, bid);
        assert_eq!(BlobId::parse_canonical(&v7.to_string())?, bid);
        assert_eq!(BlobId::try_new("  "), Err(BlobIdError::Empty));
        assert_eq!(BlobId::try_new("not-a-uuid"), Err(BlobIdError::InvalidUuid));
        assert_eq!(BlobId::from_uuid(Uuid::nil()), Err(BlobIdError::NilUuid));
        assert_eq!(BlobId::from_uuid(v4), Err(BlobIdError::NotUuidV7));
        assert_eq!(
            BlobId::parse_canonical(&v7.to_string().to_ascii_uppercase()),
            Err(BlobIdError::InvalidUuid)
        );
        assert_eq!(
            BlobId::parse_canonical(&format!(" {v7}")),
            Err(BlobIdError::InvalidUuid)
        );
        let bjson = serde_json::to_string(&bid)?;
        assert_eq!(serde_json::from_str::<BlobId>(&bjson)?, bid);
        assert!(serde_json::from_str::<BlobId>(&format!("\"{v4}\"")).is_err());

        let sid = StoreId::from_uuid(v7)?;
        assert_eq!(sid.as_uuid(), v7);
        assert_eq!(sid.into_uuid(), v7);
        assert_eq!(sid.as_bytes(), v7.as_bytes());
        assert_eq!(StoreId::try_new(format!(" {v7} "))?, sid);
        assert_eq!(StoreId::try_new(""), Err(StoreIdError::Empty));
        assert_eq!(StoreId::try_new("nope"), Err(StoreIdError::InvalidUuid));
        assert_eq!(StoreId::from_uuid(Uuid::nil()), Err(StoreIdError::NilUuid));
        assert_eq!(StoreId::from_uuid(v4), Err(StoreIdError::NotUuidV7));
        let sjson = serde_json::to_string(&sid)?;
        assert_eq!(serde_json::from_str::<StoreId>(&sjson)?, sid);
        Ok(())
    }

    #[test]
    fn store_blob_uri_strictly_validates_canonical_format() -> Result<(), Box<dyn std::error::Error>>
    {
        let bid = BlobId::now_v7();
        let store = StoreName::try_new("my_r2")?;
        let uri = StoreBlobUri::new(store.clone(), bid);
        let rendered = uri.to_uri();
        assert_eq!(rendered, format!("store:my_r2/v1/{bid}"));

        let parsed = StoreBlobUri::parse(&rendered)?;
        assert_eq!(parsed, uri);
        assert_eq!(parsed.store_name(), &store);
        assert_eq!(parsed.blob_id(), bid);

        assert_eq!(
            StoreBlobUri::parse(&format!("blob:sha256/{}", "a".repeat(64))),
            Err(StoreBlobUriError::InvalidPrefix)
        );
        assert_eq!(
            StoreBlobUri::parse(&format!("store:my_r2/v2/{bid}")),
            Err(StoreBlobUriError::InvalidPrefix)
        );
        assert!(matches!(
            StoreBlobUri::parse(&format!("store:My_R2/v1/{bid}")),
            Err(StoreBlobUriError::InvalidStoreName(
                StoreNameError::InvalidStart
            ))
        ));
        assert!(matches!(
            StoreBlobUri::parse(&format!("store:my-r2/v1/{bid}")),
            Err(StoreBlobUriError::InvalidStoreName(
                StoreNameError::InvalidCharacters
            ))
        ));
        assert!(matches!(
            StoreBlobUri::parse(&format!("store:../v1/{bid}")),
            Err(StoreBlobUriError::InvalidStoreName(
                StoreNameError::InvalidStart
            ))
        ));
        assert!(matches!(
            StoreBlobUri::parse(&format!(
                "store:my_r2/v1/{}",
                bid.to_string().to_ascii_uppercase()
            )),
            Err(StoreBlobUriError::InvalidBlobId(BlobIdError::InvalidUuid))
        ));
        assert!(matches!(
            StoreBlobUri::parse(&format!("store:my_r2/v1/{bid}/extra")),
            Err(StoreBlobUriError::InvalidBlobId(BlobIdError::InvalidUuid))
        ));
        assert!(matches!(
            StoreBlobUri::parse("store:my_r2/v1/550e8400-e29b-41d4-a716-446655440000"),
            Err(StoreBlobUriError::InvalidBlobId(BlobIdError::NotUuidV7))
        ));

        let json = serde_json::to_string(&uri)?;
        assert_eq!(serde_json::from_str::<StoreBlobUri>(&json)?, uri);
        Ok(())
    }

    #[test]
    fn s3_bucket_prefix_and_region_cover_all_variants() -> Result<(), Box<dyn std::error::Error>> {
        let bucket = S3Bucket::try_new("  lifecontext-blobs.01  ")?;
        assert_eq!(bucket.as_str(), "lifecontext-blobs.01");
        assert_eq!(S3Bucket::try_new("   "), Err(S3BucketError::Empty));
        assert_eq!(
            S3Bucket::try_new("ab"),
            Err(S3BucketError::InvalidLength {
                min: 3,
                max: 63,
                actual: 2,
            })
        );
        assert_eq!(
            S3Bucket::try_new("a".repeat(64)),
            Err(S3BucketError::InvalidLength {
                min: 3,
                max: 63,
                actual: 64,
            })
        );
        assert_eq!(
            S3Bucket::try_new("MyBucket"),
            Err(S3BucketError::InvalidCharacters)
        );
        assert_eq!(
            S3Bucket::try_new("bad_bucket"),
            Err(S3BucketError::InvalidCharacters)
        );
        assert_eq!(
            S3Bucket::try_new("my..bucket"),
            Err(S3BucketError::DisallowedPattern)
        );
        assert_eq!(
            S3Bucket::try_new("192.168.5.4"),
            Err(S3BucketError::DisallowedPattern)
        );
        assert_eq!(
            S3Bucket::try_new("-bucket"),
            Err(S3BucketError::DisallowedPattern)
        );
        assert_eq!(
            S3Bucket::try_new("bucket-"),
            Err(S3BucketError::DisallowedPattern)
        );

        let p = S3Prefix::try_new("  /prod/vault/  ")?;
        assert_eq!(p.as_str(), "prod/vault");
        assert_eq!(p.join_key("keys/gen-1.age"), "prod/vault/keys/gen-1.age");
        let empty_p = S3Prefix::try_new(" / ")?;
        assert!(empty_p.is_empty());
        assert_eq!(empty_p.join_key("keys/gen-1.age"), "keys/gen-1.age");
        assert_eq!(S3Prefix::default().as_str(), "");
        assert_eq!(
            S3Prefix::try_new("a".repeat(MAX_S3_PREFIX_BYTES + 1)),
            Err(S3PrefixError::TooLong {
                max: MAX_S3_PREFIX_BYTES,
                actual: MAX_S3_PREFIX_BYTES + 1,
            })
        );
        assert_eq!(
            S3Prefix::try_new("prod//v1"),
            Err(S3PrefixError::InvalidCharacters)
        );
        assert_eq!(
            S3Prefix::try_new("//prod"),
            Err(S3PrefixError::InvalidCharacters)
        );
        assert_eq!(
            S3Prefix::try_new("prod\\v1"),
            Err(S3PrefixError::InvalidCharacters)
        );
        assert_eq!(
            S3Prefix::try_new("prod?foo=1"),
            Err(S3PrefixError::InvalidCharacters)
        );
        assert_eq!(
            S3Prefix::try_new("prod#frag"),
            Err(S3PrefixError::InvalidCharacters)
        );
        assert_eq!(
            S3Prefix::try_new("prod\nv1"),
            Err(S3PrefixError::InvalidCharacters)
        );
        assert_eq!(
            S3Prefix::try_new("prod/../secret"),
            Err(S3PrefixError::PathTraversal)
        );
        assert_eq!(S3Prefix::try_new("."), Err(S3PrefixError::PathTraversal));
        assert_eq!(
            S3Prefix::try_new("prod/./v1"),
            Err(S3PrefixError::PathTraversal)
        );

        let r = S3Region::try_new("  US-West-004  ")?;
        assert_eq!(r.as_str(), "us-west-004");
        assert_eq!(S3Region::try_new("auto")?.as_str(), "auto");
        assert_eq!(S3Region::try_new("  "), Err(S3RegionError::Empty));
        assert_eq!(
            S3Region::try_new("a".repeat(MAX_S3_REGION_LEN + 1)),
            Err(S3RegionError::TooLong {
                max: MAX_S3_REGION_LEN,
                actual: MAX_S3_REGION_LEN + 1,
            })
        );
        assert_eq!(
            S3Region::try_new("-us-east-1"),
            Err(S3RegionError::InvalidCharacters)
        );
        assert_eq!(
            S3Region::try_new("us_east_1"),
            Err(S3RegionError::InvalidCharacters)
        );
        Ok(())
    }

    #[test]
    fn generation_commitment_roundtrips_hex_and_bytes() -> Result<(), Box<dyn std::error::Error>> {
        let raw_hex = "0123456789abcdef".repeat(4);
        let c = GenerationCommitment::try_new(&raw_hex)?;
        assert_eq!(c.as_hex(), raw_hex);
        let bytes = c.as_bytes();
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[7], 0xef);
        assert_eq!(GenerationCommitment::from_bytes(bytes), c);

        assert_eq!(
            GenerationCommitment::try_new("a".repeat(63)),
            Err(GenerationCommitmentError::InvalidLength {
                expected: 64,
                actual: 63,
            })
        );
        assert_eq!(
            GenerationCommitment::try_new("A".repeat(64)),
            Err(GenerationCommitmentError::InvalidHex)
        );
        assert_eq!(
            GenerationCommitment::try_new(format!("sha256:{raw_hex}")),
            Err(GenerationCommitmentError::InvalidHex)
        );
        Ok(())
    }

    #[test]
    fn age_recipient_validates_pq_classical_and_rejects_secret_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        // Real `age-keygen` classical recipient
        let real_classical = "age1pyhcel9ehjhzuztkfgh0aepk8ld627m2403x2qfts9s3dad5gqjscvjkxu";
        let classical = AgeRecipient::try_new(format!("  {real_classical}  "))?;
        assert_eq!(classical.as_str(), real_classical);
        assert!(!classical.is_post_quantum());
        assert!(classical.is_classical());
        assert_eq!(
            classical.require_post_quantum(),
            Err(AgeRecipientError::ClassicalDisallowed)
        );
        assert_eq!(
            AgeRecipient::try_new_pq(real_classical),
            Err(AgeRecipientError::ClassicalDisallowed)
        );

        // Deterministic valid 1216-byte hybrid PQ recipient (`age1pq1...`, 1959 chars)
        let pq_str = test_pq_age_recipient(0x42);
        assert_eq!(pq_str.len(), 1959);
        let pq = AgeRecipient::try_new_pq(&pq_str)?;
        assert!(pq.is_post_quantum());
        assert!(!pq.is_classical());
        assert!(pq.require_post_quantum().is_ok());

        // Corrupt checksum by flipping one character in the PQ recipient
        let mut bad_pq = pq_str.clone();
        bad_pq.pop();
        bad_pq.push(if pq_str.ends_with('q') { 'p' } else { 'q' });
        assert_eq!(
            AgeRecipient::try_new(&bad_pq),
            Err(AgeRecipientError::InvalidRecipient)
        );

        // Reject secret keys (both PQ and classical, any casing)
        assert_eq!(
            AgeRecipient::try_new("AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQ"),
            Err(AgeRecipientError::SecretKeyInConfig)
        );
        assert_eq!(
            AgeRecipient::try_new("age-secret-key-1qqqqqqqqqqqq"),
            Err(AgeRecipientError::SecretKeyInConfig)
        );
        assert_eq!(AgeRecipient::try_new("   "), Err(AgeRecipientError::Empty));
        assert_eq!(
            AgeRecipient::try_new("Паспорт1234567890"),
            Err(AgeRecipientError::InvalidRecipient)
        );
        assert_eq!(
            AgeRecipient::try_new(real_classical.to_ascii_uppercase()),
            Err(AgeRecipientError::InvalidRecipient)
        );
        // Wrong payload length for HRP
        let bad_len_pq = test_encode_bech32("age1pq", &[0u8; 32]);
        assert_eq!(
            AgeRecipient::try_new(&bad_len_pq),
            Err(AgeRecipientError::InvalidRecipient)
        );
        Ok(())
    }

    #[test]
    fn auth_scope_and_effective_scopes_enforce_lattice_and_forbid_console_full()
    -> Result<(), InvalidScopeCombination> {
        // External parsing accepts canonical scopes and ignores OIDC protocol scopes.
        let ctx_rw = EffectiveScopes::from_external_scope_str(
            "openid profile email groups context:read context:write offline_access",
        )?;
        assert!(ctx_rw.has(AuthScope::ContextRead));
        assert!(ctx_rw.has(AuthScope::ContextWrite));
        assert!(!ctx_rw.has(AuthScope::VaultRead));
        assert!(!ctx_rw.needs_vault_role());
        assert!(!ctx_rw.intersects_vault());
        assert_eq!(ctx_rw.to_guc_value(), "context:read,context:write");
        assert_eq!(ctx_rw.to_strings(), vec!["context:read", "context:write"]);

        // Vault-only scope is independent from context:* and selects lifecontext_vault.
        let vault_ro = EffectiveScopes::from_external_scope_str("vault:read")?;
        assert!(vault_ro.has(AuthScope::VaultRead));
        assert!(!vault_ro.has(AuthScope::ContextRead));
        assert!(vault_ro.needs_vault_role());
        assert!(vault_ro.intersects_vault());
        assert_eq!(vault_ro.to_guc_value(), "vault:read");

        // ConsoleFull grants all scopes and vault role, but can NEVER be parsed externally.
        let full = EffectiveScopes::console_full();
        assert!(full.is_console_full());
        assert!(full.has(AuthScope::ContextRead));
        assert!(full.has(AuthScope::SharingWrite));
        assert!(full.has(AuthScope::VaultWrite));
        assert!(full.has(AuthScope::SourcesWrite));
        assert!(full.needs_vault_role());
        assert_eq!(full.to_guc_value(), "console:full");
        assert!(AuthScope::parse_external("console:full").is_none());
        assert_eq!(
            EffectiveScopes::from_external_scope_str("context:read console:full"),
            Err(InvalidScopeCombination::InternalScopeForbidden)
        );

        // Bare write-only combinations MUST be rejected.
        for (raw, write_scope, read_scope) in [
            ("context:write", "context:write", "context:read"),
            ("sharing:write", "sharing:write", "context:read"),
            ("vault:write", "vault:write", "vault:read"),
            ("sources:write", "sources:write", "sources:read"),
            ("context:read vault:write", "vault:write", "vault:read"),
        ] {
            assert_eq!(
                EffectiveScopes::from_external_scope_str(raw),
                Err(InvalidScopeCombination::WriteRequiresRead {
                    write_scope,
                    read_scope
                }),
                "raw={raw}"
            );
        }

        // Valid write+read combinations succeed.
        let all_ext = EffectiveScopes::from_scopes([
            AuthScope::ContextRead,
            AuthScope::ContextWrite,
            AuthScope::SharingWrite,
            AuthScope::VaultRead,
            AuthScope::VaultWrite,
            AuthScope::SourcesRead,
            AuthScope::SourcesWrite,
        ])?;
        assert!(all_ext.needs_vault_role());
        assert!(!all_ext.is_console_full());
        assert_eq!(all_ext.to_strings().len(), 7);
        Ok(())
    }
}
