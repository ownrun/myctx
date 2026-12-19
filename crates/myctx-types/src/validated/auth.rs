use std::collections::BTreeSet;
use std::fmt;

use nutype::nutype;
use serde::{Deserialize, Serialize};
use url::Url;

pub const MAX_OIDC_ISSUER_CHARS: usize = 1024;
pub const MAX_OIDC_SUBJECT_CHARS: usize = 512;
pub const MAX_OIDC_PROVIDER_ID_LEN: usize = 32;
pub const MAX_EMAIL_DOMAIN_CHARS: usize = 253;
pub const MAX_ALLOWED_EMAIL_CHARS: usize = 320;
pub const MIN_INVITE_TTL_HOURS: u32 = 1;
pub const MAX_INVITE_TTL_HOURS: u32 = 168;
pub const MIN_INVITE_TTL_SECS: i32 = 60;
pub const MAX_INVITE_TTL_SECS: i32 = 604_800;
pub const MIN_BOOTSTRAP_TTL_MINUTES: u32 = 1;
pub const MAX_BOOTSTRAP_TTL_MINUTES: u32 = 1440;

fn sanitize_oidc_issuer(s: String) -> String {
    s.trim().trim_end_matches('/').to_string()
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
pub struct EffectiveScopes {
    grants: BTreeSet<AuthScope>,
    // Preserve the verified registration when narrowing scopes for a file link.
    agent_id: Option<String>,
}

impl EffectiveScopes {
    pub fn with_agent(mut self, id: Option<String>) -> Self {
        self.agent_id = id;
        self
    }

    pub fn agent_id(&self) -> Option<&str> {
        self.agent_id.as_deref()
    }

    /// Readers may ask. Only an approved, audited request returns a field.
    /// Preserve access by ID for vault-only clients.
    pub fn can_request_secrets(&self) -> bool {
        self.has(AuthScope::ContextRead) || self.has(AuthScope::VaultRead)
    }

    /// Full internal scope set for authenticated Web Console BFF sessions (`{ console:full }`).
    pub fn console_full() -> Self {
        let mut set = BTreeSet::new();
        set.insert(AuthScope::ConsoleFull);
        Self {
            grants: set,
            agent_id: None,
        }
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
        Ok(Self {
            grants: set,
            agent_id: None,
        })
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
        Ok(Self {
            grants: set,
            agent_id: None,
        })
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
        self.grants.is_empty()
    }

    /// Returns `true` when this scope set grants `scope` (`console:full` grants all scopes).
    pub fn has(&self, scope: AuthScope) -> bool {
        self.grants.contains(&AuthScope::ConsoleFull) || self.grants.contains(&scope)
    }

    /// Returns `true` when this scope set is an internal Console BFF session (`console:full`).
    pub fn is_console_full(&self) -> bool {
        self.grants.contains(&AuthScope::ConsoleFull)
    }

    /// Returns `true` when database transactions need `myctx_vault` (`vault:read`,
    /// `vault:write`, or `console:full`).
    pub fn needs_vault_role(&self) -> bool {
        self.grants.contains(&AuthScope::ConsoleFull)
            || self.grants.contains(&AuthScope::VaultRead)
            || self.grants.contains(&AuthScope::VaultWrite)
    }

    /// Alias for `needs_vault_role()` checking whether scopes intersect vault capabilities.
    pub fn intersects_vault(&self) -> bool {
        self.needs_vault_role()
    }

    /// Comma-separated GUC value written into `myctx.scopes`.
    pub fn to_guc_value(&self) -> String {
        let mut out = String::new();
        for (idx, scope) in self.grants.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(scope.as_str());
        }
        out
    }

    /// Canonical sorted list of scope strings (for `orient` and API responses).
    pub fn to_strings(&self) -> Vec<String> {
        self.grants.iter().map(|s| s.as_str().to_string()).collect()
    }

    /// Iterate over canonical active scopes in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = AuthScope> + '_ {
        self.grants.iter().copied()
    }
}
