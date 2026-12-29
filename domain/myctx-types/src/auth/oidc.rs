use nutype::nutype;
use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString, IntoStaticStr, VariantArray};
use url::Url;

/// Returns true when `url` targets a loopback host (`localhost`, `127.0.0.0/8`, or `::1`).
pub fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Purpose of a durable OIDC browser transaction in `mcp.auth_transactions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, IntoStaticStr, EnumString)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum AuthTransactionPurpose {
    Login,
    Invite,
    Link,
    Reauth,
}

impl AuthTransactionPurpose {
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub fn parse(raw: &str) -> Option<Self> {
        raw.parse().ok()
    }
}

/// Explicit provider-level registration policy for unknown OIDC / external-AS identities.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Default,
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
pub enum ProviderRegistrationMode {
    /// Reject unknown identities unless linked via an explicit invite or CLI binding (default).
    #[default]
    InviteOnly,
    /// Require live group membership (`groups_claim` intersecting `allowed_groups`) on every login
    /// and `/mcp` call, and JIT auto-provision unknown eligible identities as flat peer users.
    Group,
    /// Allow any authenticated user from this provider to JIT auto-provision as a flat peer user.
    /// Rejected at startup for well-known public consumer issuers.
    Anyone,
}

impl ProviderRegistrationMode {
    pub const VARIANTS: &'static [Self] = <Self as VariantArray>::VARIANTS;

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// Whether the first sign-in of an unknown person makes an account.
    pub const fn allows_jit_provisioning(self) -> bool {
        matches!(self, Self::Group | Self::Anyone)
    }
}

// ============================================================================
// OidcIssuer, StoredOidcIssuer & OidcSubject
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

/// Canonical OIDC issuer URL (trimmed, trailing `/` stripped, HTTPS or loopback HTTP, no userinfo/query/fragment).
#[nutype(
    sanitize(with = OidcIssuer::sanitize),
    validate(with = OidcIssuer::validate, error = OidcIssuerError),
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
    pub(super) const MAX_CHARS: usize = 1024;

    fn validate(s: &str) -> Result<(), OidcIssuerError> {
        if s.is_empty() {
            return Err(OidcIssuerError::Empty);
        }
        let len = s.chars().count();
        if len > Self::MAX_CHARS {
            return Err(OidcIssuerError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        if s.chars().any(char::is_control) {
            return Err(OidcIssuerError::ControlCharacters);
        }
        let parsed = Url::parse(s).map_err(|_not_a_url| OidcIssuerError::InvalidUrl)?;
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

    fn sanitize(s: String) -> String {
        s.trim().trim_end_matches('/').to_string()
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

single_line_validator!(StoredOidcIssuer, StoredOidcIssuerError, "OIDC issuer");

/// Stored OIDC issuer lookup key (`1..=1024` printable chars, trimmed verbatim without stripping trailing `/`).
/// Used when unlinking pre-existing rows in `mcp.user_identities` (including `__legacy__` or non-canonical rows).
#[nutype(
    sanitize(trim),
    validate(with = StoredOidcIssuer::validate, error = StoredOidcIssuerError),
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
    const MAX_CHARS: usize = OidcIssuer::MAX_CHARS;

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
    #[error("OIDC subject must not have leading or trailing whitespace")]
    SurroundingWhitespace,
}

/// Non-empty OIDC `sub` identifier (`1..=512` chars, exact match with no leading/trailing whitespace or control characters).
#[nutype(
    validate(with = OidcSubject::validate, error = OidcSubjectError),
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
    pub(super) const MAX_CHARS: usize = 512;

    fn validate(s: &str) -> Result<(), OidcSubjectError> {
        if s.is_empty() {
            return Err(OidcSubjectError::Empty);
        }
        let actual = s.chars().count();
        if actual > Self::MAX_CHARS {
            return Err(OidcSubjectError::TooLong {
                max: Self::MAX_CHARS,
                actual,
            });
        }
        if s.chars().any(char::is_control) {
            return Err(OidcSubjectError::ControlCharacters);
        }
        if s != s.trim() {
            return Err(OidcSubjectError::SurroundingWhitespace);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

// ============================================================================
// OidcProviderId, EmailDomain, OidcEmail & AllowedEmail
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

/// Stable OIDC provider identifier (`^[a-z0-9][a-z0-9_-]{0,31}$`, trimmed and lowercased).
#[nutype(
    sanitize(trim, lowercase),
    validate(with = OidcProviderId::validate, error = OidcProviderIdError),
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
    pub(super) const MAX_CHARS: usize = 32;

    fn validate(s: &str) -> Result<(), OidcProviderIdError> {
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
        if len > Self::MAX_CHARS {
            return Err(OidcProviderIdError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        Ok(())
    }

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

impl_str_partial_eq! {
    OidcIssuer,
    StoredOidcIssuer,
    OidcSubject,
    OidcProviderId,
}

#[cfg(feature = "schemars")]
impl_json_schema_delegate! {
    OidcIssuer => String,
    StoredOidcIssuer => String,
    OidcSubject => String,
    OidcProviderId => String,
}
