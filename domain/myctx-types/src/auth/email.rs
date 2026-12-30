use myctx_hidden_text::first_hidden;
use nutype::nutype;
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmailDomainError {
    #[error("email domain must not be empty")]
    Empty,
    #[error("email domain exceeds maximum length of {max} characters (got {actual})")]
    TooLong { max: usize, actual: usize },
    #[error("email domain must not contain control characters")]
    ControlCharacters,
    #[error("email domain must not contain characters that hide text")]
    HidesText,
    #[error("email domain must be a valid bare domain name without @, whitespace, or scheme")]
    InvalidDomain,
}

/// Validated lowercase email domain (`example.com`, `1..=253` chars, no `@`, whitespace, or scheme).
#[nutype(
    sanitize(trim, lowercase),
    validate(with = EmailDomain::validate, error = EmailDomainError),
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
    pub(super) const MAX_CHARS: usize = 253;

    fn validate(s: &str) -> Result<(), EmailDomainError> {
        if s.is_empty() {
            return Err(EmailDomainError::Empty);
        }
        if s.chars().any(char::is_control) {
            return Err(EmailDomainError::ControlCharacters);
        }
        if first_hidden(s).is_some() {
            return Err(EmailDomainError::HidesText);
        }
        let len = s.chars().count();
        if len > Self::MAX_CHARS {
            return Err(EmailDomainError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        if s.chars().any(char::is_whitespace) || s.contains(['@', '/', ':', '?', '#']) {
            return Err(EmailDomainError::InvalidDomain);
        }
        if !s.contains('.') || s.starts_with('.') || s.ends_with('.') {
            return Err(EmailDomainError::InvalidDomain);
        }
        let is_valid_label = |label: &str| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        if !s.split('.').all(is_valid_label) {
            return Err(EmailDomainError::InvalidDomain);
        }
        let Ok(parsed) = Url::parse(&format!("https://{s}")) else {
            return Err(EmailDomainError::InvalidDomain);
        };
        match parsed.host() {
            Some(url::Host::Domain(domain)) if domain.contains('.') => Ok(()),
            _ => Err(EmailDomainError::InvalidDomain),
        }
    }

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
    #[error("email address must not contain characters that hide text")]
    HidesText,
    #[error("email address must contain a single '@' with non-empty local and valid domain parts")]
    InvalidFormat,
}

/// A complete OIDC address. Preserve the provider's spelling and support local providers.
#[nutype(
    sanitize(trim),
    validate(with = OidcEmail::validate, error = AllowedEmailError),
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
pub struct OidcEmail(String);

impl OidcEmail {
    fn validate(s: &str) -> Result<(), AllowedEmailError> {
        let domain = AllowedEmail::checked_domain(s)?;
        if domain.eq_ignore_ascii_case("localhost") {
            return Ok(());
        }
        EmailDomain::validate(&domain.to_ascii_lowercase())
            .map_err(|_invalid| AllowedEmailError::InvalidFormat)
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

/// Validated lowercase email address (`local@domain`, `<= 320` chars, single `@`, no whitespace/control chars).
#[nutype(
    sanitize(trim, lowercase),
    validate(with = AllowedEmail::validate, error = AllowedEmailError),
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
    pub(super) const MAX_CHARS: usize = 320;

    fn validate(s: &str) -> Result<(), AllowedEmailError> {
        let domain = Self::checked_domain(s)?;
        EmailDomain::validate(domain).map_err(|_invalid| AllowedEmailError::InvalidFormat)
    }

    fn checked_domain(s: &str) -> Result<&str, AllowedEmailError> {
        if s.is_empty() {
            return Err(AllowedEmailError::Empty);
        }
        if s.chars().any(char::is_control) {
            return Err(AllowedEmailError::ControlCharacters);
        }
        if first_hidden(s).is_some() {
            return Err(AllowedEmailError::HidesText);
        }
        let len = s.chars().count();
        if len > Self::MAX_CHARS {
            return Err(AllowedEmailError::TooLong {
                max: Self::MAX_CHARS,
                actual: len,
            });
        }
        if s.chars().any(char::is_whitespace) {
            return Err(AllowedEmailError::InvalidFormat);
        }
        let Some((local, domain)) = s.split_once('@') else {
            return Err(AllowedEmailError::InvalidFormat);
        };
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            return Err(AllowedEmailError::InvalidFormat);
        }
        Ok(domain)
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    pub fn domain(&self) -> &str {
        self.as_str()
            .split_once('@')
            .map_or("", |(_, domain)| domain)
    }
}

impl_str_partial_eq! {
    EmailDomain,
    OidcEmail,
    AllowedEmail,
}

impl_json_schema_delegate! {
    EmailDomain => String,
    OidcEmail => String,
    AllowedEmail => String,
}
