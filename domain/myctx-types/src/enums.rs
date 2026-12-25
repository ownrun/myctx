use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind} value: {raw:?}")]
pub struct EnumParseError {
    kind: &'static str,
    raw: String,
}

impl EnumParseError {
    fn new(kind: &'static str, raw: &str) -> Self {
        Self {
            kind,
            raw: raw.to_string(),
        }
    }
}

// Access role on a document or circle (`read < write < owner`).
// Note: kept as a non-doc comment so `schemars` does not repeat a description string
// on every inlined MCP tool parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema), schemars(inline))]
#[serde(rename_all = "lowercase")]
pub enum AclRole {
    Read,
    Write,
    Owner,
}

impl AclRole {
    pub const VARIANTS: &'static [Self] = &[Self::Read, Self::Write, Self::Owner];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Owner => "owner",
        }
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

impl AsRef<str> for AclRole {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<AclRole> for &'static str {
    fn from(value: AclRole) -> Self {
        value.as_str()
    }
}

impl fmt::Display for AclRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AclRole {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "owner" => Ok(Self::Owner),
            _ => Err(EnumParseError::new("acl role", s)),
        }
    }
}

// Access level granted when linking a document to a circle (`read < write`).
// Note: kept as a non-doc comment so `schemars` does not repeat a description string
// on every inlined MCP tool parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema), schemars(inline))]
#[serde(rename_all = "lowercase")]
pub enum CircleAccess {
    Read,
    Write,
}

impl CircleAccess {
    pub const VARIANTS: &'static [Self] = &[Self::Read, Self::Write];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }

    pub fn parse_case_insensitive(raw: &str) -> Option<Self> {
        raw.trim().parse().ok()
    }
}

impl AsRef<str> for CircleAccess {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<CircleAccess> for &'static str {
    fn from(value: CircleAccess) -> Self {
        value.as_str()
    }
}

impl fmt::Display for CircleAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CircleAccess {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            _ => Err(EnumParseError::new("circle access", s)),
        }
    }
}

/// Persisted lifecycle state of a resumable multipart upload in `mcp.blob_uploads`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum MultipartUploadStatus {
    Initializing,
    Open,
    Completing,
    ObjectCommitted,
    Published,
    AbortRequested,
    Aborted,
}

impl MultipartUploadStatus {
    pub const VARIANTS: &'static [Self] = &[
        Self::Initializing,
        Self::Open,
        Self::Completing,
        Self::ObjectCommitted,
        Self::Published,
        Self::AbortRequested,
        Self::Aborted,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initializing => "initializing",
            Self::Open => "open",
            Self::Completing => "completing",
            Self::ObjectCommitted => "object_committed",
            Self::Published => "published",
            Self::AbortRequested => "abort_requested",
            Self::Aborted => "aborted",
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Published | Self::Aborted)
    }
}

impl AsRef<str> for MultipartUploadStatus {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<MultipartUploadStatus> for &'static str {
    fn from(value: MultipartUploadStatus) -> Self {
        value.as_str()
    }
}

impl fmt::Display for MultipartUploadStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MultipartUploadStatus {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "initializing" => Ok(Self::Initializing),
            "open" => Ok(Self::Open),
            "completing" => Ok(Self::Completing),
            "object_committed" => Ok(Self::ObjectCommitted),
            "published" => Ok(Self::Published),
            "abort_requested" => Ok(Self::AbortRequested),
            "aborted" => Ok(Self::Aborted),
            _ => Err(EnumParseError::new("multipart upload status", s)),
        }
    }
}

/// Explicit provider-level registration policy for unknown OIDC / external-AS identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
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
    pub const VARIANTS: &'static [Self] = &[Self::InviteOnly, Self::Group, Self::Anyone];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InviteOnly => "invite_only",
            Self::Group => "group",
            Self::Anyone => "anyone",
        }
    }
}

impl AsRef<str> for ProviderRegistrationMode {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<ProviderRegistrationMode> for &'static str {
    fn from(value: ProviderRegistrationMode) -> Self {
        value.as_str()
    }
}

impl fmt::Display for ProviderRegistrationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProviderRegistrationMode {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "invite_only" => Ok(Self::InviteOnly),
            "group" => Ok(Self::Group),
            "anyone" => Ok(Self::Anyone),
            _ => Err(EnumParseError::new("provider registration mode", s)),
        }
    }
}

/// Storage backend kind reported by maintenance and garbage-collection reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    Local,
    LocalEncrypted,
    S3,
}

impl StoreKind {
    pub const VARIANTS: &'static [Self] = &[Self::Local, Self::LocalEncrypted, Self::S3];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::LocalEncrypted => "local_encrypted",
            Self::S3 => "s3",
        }
    }
}

impl AsRef<str> for StoreKind {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<StoreKind> for &'static str {
    fn from(value: StoreKind) -> Self {
        value.as_str()
    }
}

impl fmt::Display for StoreKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StoreKind {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "local" => Ok(Self::Local),
            "local_encrypted" => Ok(Self::LocalEncrypted),
            "s3" => Ok(Self::S3),
            _ => Err(EnumParseError::new("store kind", s)),
        }
    }
}

/// Origin filter for document list and search queries (`email` vs `note`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum OriginFilter {
    Email,
    Note,
}

impl OriginFilter {
    pub const VARIANTS: &'static [Self] = &[Self::Email, Self::Note];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Note => "note",
        }
    }

    pub fn parse_case_insensitive(raw: &str) -> Option<Self> {
        raw.trim().parse().ok()
    }
}

impl AsRef<str> for OriginFilter {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<OriginFilter> for &'static str {
    fn from(value: OriginFilter) -> Self {
        value.as_str()
    }
}

impl fmt::Display for OriginFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OriginFilter {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "email" => Ok(Self::Email),
            "note" => Ok(Self::Note),
            _ => Err(EnumParseError::new("origin filter", s)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_roundtrip<T>(variants: &[T]) -> anyhow::Result<()>
    where
        T: Copy + Eq + fmt::Debug + fmt::Display + FromStr + Serialize + for<'de> Deserialize<'de>,
        T::Err: fmt::Display,
    {
        variants.iter().try_for_each(|&variant| {
            let text = variant.to_string();
            let parsed = text
                .parse::<T>()
                .map_err(|err| anyhow::anyhow!("failed parsing {text:?}: {err}"))?;
            assert_eq!(parsed, variant);
            let json = serde_json::to_string(&variant)?;
            assert_eq!(json, format!("\"{text}\""));
            let back: T = serde_json::from_str(&json)?;
            assert_eq!(back, variant);
            anyhow::Ok(())
        })
    }

    #[test]
    fn acl_role_levels_ordering_and_roundtrip() -> anyhow::Result<()> {
        assert_roundtrip(AclRole::VARIANTS)?;
        assert!(AclRole::Read < AclRole::Write);
        assert!(AclRole::Write < AclRole::Owner);

        assert_eq!(AclRole::from_level(1), Some(AclRole::Read));
        assert_eq!(AclRole::from_level(2), Some(AclRole::Write));
        assert_eq!(AclRole::from_level(3), Some(AclRole::Owner));
        assert_eq!(AclRole::from_level(0), None);
        assert_eq!(AclRole::from_level(4), None);
        assert_eq!(AclRole::from_level(-1), None);

        assert!(!AclRole::Read.can_write());
        assert!(AclRole::Write.can_write());
        assert!(AclRole::Owner.can_write());
        assert!(!AclRole::Read.is_owner());
        assert!(!AclRole::Write.is_owner());
        assert!(AclRole::Owner.is_owner());

        assert_eq!(
            AclRole::parse_case_insensitive(" OWNER "),
            Some(AclRole::Owner)
        );
        assert_eq!(
            AclRole::parse_case_insensitive("Write"),
            Some(AclRole::Write)
        );
        assert_eq!(AclRole::parse_case_insensitive("unknown"), None);
        assert!("invalid".parse::<AclRole>().is_err());
        Ok(())
    }

    #[test]
    fn circle_access_roundtrip_and_case_insensitivity() -> anyhow::Result<()> {
        assert_roundtrip(CircleAccess::VARIANTS)?;
        assert!(CircleAccess::Read < CircleAccess::Write);
        assert_eq!(
            CircleAccess::parse_case_insensitive(" READ "),
            Some(CircleAccess::Read)
        );
        assert_eq!(
            CircleAccess::parse_case_insensitive("Write"),
            Some(CircleAccess::Write)
        );
        assert_eq!(CircleAccess::parse_case_insensitive("owner"), None);
        assert!("owner".parse::<CircleAccess>().is_err());
        Ok(())
    }

    #[test]
    fn multipart_upload_status_roundtrip_and_terminal_flags() -> anyhow::Result<()> {
        assert_roundtrip(MultipartUploadStatus::VARIANTS)?;
        assert!(!MultipartUploadStatus::Initializing.is_terminal());
        assert!(!MultipartUploadStatus::Open.is_terminal());
        assert!(!MultipartUploadStatus::Completing.is_terminal());
        assert!(!MultipartUploadStatus::ObjectCommitted.is_terminal());
        assert!(!MultipartUploadStatus::AbortRequested.is_terminal());
        assert!(MultipartUploadStatus::Published.is_terminal());
        assert!(MultipartUploadStatus::Aborted.is_terminal());
        assert!("unknown".parse::<MultipartUploadStatus>().is_err());
        Ok(())
    }

    #[test]
    fn provider_registration_mode_and_store_kind_roundtrip() -> anyhow::Result<()> {
        assert_roundtrip(ProviderRegistrationMode::VARIANTS)?;
        assert_eq!(
            ProviderRegistrationMode::default(),
            ProviderRegistrationMode::InviteOnly
        );
        assert!("invalid".parse::<ProviderRegistrationMode>().is_err());

        assert_roundtrip(StoreKind::VARIANTS)?;
        assert!("gcs".parse::<StoreKind>().is_err());

        assert_roundtrip(OriginFilter::VARIANTS)?;
        assert_eq!(
            OriginFilter::parse_case_insensitive(" EMAIL "),
            Some(OriginFilter::Email)
        );
        assert_eq!(
            OriginFilter::parse_case_insensitive("Note"),
            Some(OriginFilter::Note)
        );
        assert_eq!(OriginFilter::parse_case_insensitive("sms"), None);
        assert!("sms".parse::<OriginFilter>().is_err());
        Ok(())
    }
}
