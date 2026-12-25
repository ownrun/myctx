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

// File type filter for vault attachment listings (`pdf`, `image`, `text`, `other`).
// Kept as a non-doc comment so `schemars` does not repeat descriptions in MCP tool schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema), schemars(inline))]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    Pdf,
    Image,
    Text,
    Other,
}

impl FileKind {
    pub const VARIANTS: &'static [Self] = &[Self::Pdf, Self::Image, Self::Text, Self::Other];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Image => "image",
            Self::Text => "text",
            Self::Other => "other",
        }
    }

    pub fn parse_case_insensitive(raw: &str) -> Option<Self> {
        raw.trim().parse().ok()
    }
}

impl AsRef<str> for FileKind {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<FileKind> for &'static str {
    fn from(value: FileKind) -> Self {
        value.as_str()
    }
}

impl fmt::Display for FileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for FileKind {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pdf" => Ok(Self::Pdf),
            "image" => Ok(Self::Image),
            "text" => Ok(Self::Text),
            "other" => Ok(Self::Other),
            _ => Err(EnumParseError::new("file kind", s)),
        }
    }
}

/// Inline preview category for a downloadable attachment in the Web Console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum PreviewKind {
    Pdf,
    Image,
    Text,
}

impl PreviewKind {
    pub const VARIANTS: &'static [Self] = &[Self::Pdf, Self::Image, Self::Text];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pdf => "pdf",
            Self::Image => "image",
            Self::Text => "text",
        }
    }
}

impl AsRef<str> for PreviewKind {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<PreviewKind> for &'static str {
    fn from(value: PreviewKind) -> Self {
        value.as_str()
    }
}

impl fmt::Display for PreviewKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PreviewKind {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pdf" => Ok(Self::Pdf),
            "image" => Ok(Self::Image),
            "text" => Ok(Self::Text),
            _ => Err(EnumParseError::new("preview kind", s)),
        }
    }
}

/// Sort order for document list, expiring, and search queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum DocumentSortOrder {
    Updated,
    Created,
    Title,
    Expiring,
    Version,
    Relevance,
}

impl DocumentSortOrder {
    pub const VARIANTS: &'static [Self] = &[
        Self::Updated,
        Self::Created,
        Self::Title,
        Self::Expiring,
        Self::Version,
        Self::Relevance,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Updated => "updated",
            Self::Created => "created",
            Self::Title => "title",
            Self::Expiring => "expiring",
            Self::Version => "version",
            Self::Relevance => "relevance",
        }
    }

    pub fn parse_case_insensitive(raw: &str) -> Option<Self> {
        raw.trim().parse().ok()
    }
}

impl AsRef<str> for DocumentSortOrder {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<DocumentSortOrder> for &'static str {
    fn from(value: DocumentSortOrder) -> Self {
        value.as_str()
    }
}

impl fmt::Display for DocumentSortOrder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DocumentSortOrder {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "updated" => Ok(Self::Updated),
            "created" => Ok(Self::Created),
            "title" => Ok(Self::Title),
            "expiring" => Ok(Self::Expiring),
            "version" => Ok(Self::Version),
            "relevance" => Ok(Self::Relevance),
            _ => Err(EnumParseError::new("document sort order", s)),
        }
    }
}

/// Direction of a document link or body reference relative to the viewed document.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum DocumentLinkDirection {
    #[default]
    Outgoing,
    Incoming,
}

impl DocumentLinkDirection {
    pub const VARIANTS: &'static [Self] = &[Self::Outgoing, Self::Incoming];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outgoing => "outgoing",
            Self::Incoming => "incoming",
        }
    }
}

impl AsRef<str> for DocumentLinkDirection {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<DocumentLinkDirection> for &'static str {
    fn from(value: DocumentLinkDirection) -> Self {
        value.as_str()
    }
}

impl fmt::Display for DocumentLinkDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DocumentLinkDirection {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "outgoing" => Ok(Self::Outgoing),
            "incoming" => Ok(Self::Incoming),
            _ => Err(EnumParseError::new("document link direction", s)),
        }
    }
}

impl<'de> Deserialize<'de> for DocumentLinkDirection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.trim().parse::<Self>().map_err(|_invalid| {
            serde::de::Error::custom("Invalid `direction`: expected \"outgoing\" or \"incoming\".")
        })
    }
}

/// Relationship category emitted for automatically discovered related documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum RelatedDocumentKind {
    Predecessor,
    Reference,
    SharedTags,
}

impl RelatedDocumentKind {
    pub const VARIANTS: &'static [Self] = &[Self::Predecessor, Self::Reference, Self::SharedTags];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Predecessor => "predecessor",
            Self::Reference => "reference",
            Self::SharedTags => "shared_tags",
        }
    }
}

impl AsRef<str> for RelatedDocumentKind {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<RelatedDocumentKind> for &'static str {
    fn from(value: RelatedDocumentKind) -> Self {
        value.as_str()
    }
}

impl fmt::Display for RelatedDocumentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RelatedDocumentKind {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "predecessor" => Ok(Self::Predecessor),
            "reference" => Ok(Self::Reference),
            "shared_tags" => Ok(Self::SharedTags),
            _ => Err(EnumParseError::new("related document kind", s)),
        }
    }
}

// External source connector kind (`imap` or `paperless`).
// Kept as a non-doc comment so `schemars` does not repeat descriptions in MCP tool schemas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema), schemars(inline))]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    #[default]
    Imap,
    Paperless,
}

impl SourceKind {
    pub const VARIANTS: &'static [Self] = &[Self::Imap, Self::Paperless];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Imap => "imap",
            Self::Paperless => "paperless",
        }
    }
}

impl AsRef<str> for SourceKind {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<SourceKind> for &'static str {
    fn from(value: SourceKind) -> Self {
        value.as_str()
    }
}

impl fmt::Display for SourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SourceKind {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "imap" => Ok(Self::Imap),
            "paperless" => Ok(Self::Paperless),
            _ => Err(EnumParseError::new("source kind", s)),
        }
    }
}

/// Supported TLS transport modes for IMAP (plaintext IMAP is intentionally disallowed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ImapTlsMode {
    #[default]
    Implicit,
    StartTls,
}

impl ImapTlsMode {
    pub const VARIANTS: &'static [Self] = &[Self::Implicit, Self::StartTls];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Implicit => "implicit",
            Self::StartTls => "starttls",
        }
    }
}

impl AsRef<str> for ImapTlsMode {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<ImapTlsMode> for &'static str {
    fn from(value: ImapTlsMode) -> Self {
        value.as_str()
    }
}

impl fmt::Display for ImapTlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ImapTlsMode {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "implicit" => Ok(Self::Implicit),
            "starttls" => Ok(Self::StartTls),
            _ => Err(EnumParseError::new("IMAP TLS mode", s)),
        }
    }
}

// Background polling mode for external sources (`manual` or `auto`).
// Kept as a non-doc comment so `schemars` does not repeat descriptions in MCP tool schemas.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema), schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    Manual,
    #[default]
    Auto,
}

impl SyncMode {
    pub const VARIANTS: &'static [Self] = &[Self::Manual, Self::Auto];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
        }
    }
}

impl AsRef<str> for SyncMode {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<SyncMode> for &'static str {
    fn from(value: SyncMode) -> Self {
        value.as_str()
    }
}

impl fmt::Display for SyncMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SyncMode {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "manual" => Ok(Self::Manual),
            "auto" => Ok(Self::Auto),
            _ => Err(EnumParseError::new("sync mode", s)),
        }
    }
}

/// Import triage status of an external source item (`new`, `imported`, `archived`, `dismissed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EmailImportStatus {
    New,
    Imported,
    Archived,
    Dismissed,
}

impl EmailImportStatus {
    pub const VARIANTS: &'static [Self] =
        &[Self::New, Self::Imported, Self::Archived, Self::Dismissed];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Imported => "imported",
            Self::Archived => "archived",
            Self::Dismissed => "dismissed",
        }
    }
}

impl AsRef<str> for EmailImportStatus {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<EmailImportStatus> for &'static str {
    fn from(value: EmailImportStatus) -> Self {
        value.as_str()
    }
}

impl fmt::Display for EmailImportStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EmailImportStatus {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "new" => Ok(Self::New),
            "imported" => Ok(Self::Imported),
            "archived" => Ok(Self::Archived),
            "dismissed" => Ok(Self::Dismissed),
            _ => Err(EnumParseError::new("email import status", s)),
        }
    }
}

// Filter for external source search results (`all`, `new`, `imported`, `archived`, `dismissed`).
// Kept as a non-doc comment so `schemars` does not repeat descriptions in MCP tool schemas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema), schemars(inline))]
#[serde(rename_all = "snake_case")]
pub enum SourceStatusFilter {
    All,
    New,
    Imported,
    Archived,
    Dismissed,
}

impl SourceStatusFilter {
    pub const VARIANTS: &'static [Self] = &[
        Self::All,
        Self::New,
        Self::Imported,
        Self::Archived,
        Self::Dismissed,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::New => "new",
            Self::Imported => "imported",
            Self::Archived => "archived",
            Self::Dismissed => "dismissed",
        }
    }

    pub const fn into_status(self) -> Option<EmailImportStatus> {
        match self {
            Self::All => None,
            Self::New => Some(EmailImportStatus::New),
            Self::Imported => Some(EmailImportStatus::Imported),
            Self::Archived => Some(EmailImportStatus::Archived),
            Self::Dismissed => Some(EmailImportStatus::Dismissed),
        }
    }
}

impl AsRef<str> for SourceStatusFilter {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<SourceStatusFilter> for &'static str {
    fn from(value: SourceStatusFilter) -> Self {
        value.as_str()
    }
}

impl fmt::Display for SourceStatusFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SourceStatusFilter {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "new" => Ok(Self::New),
            "imported" => Ok(Self::Imported),
            "archived" => Ok(Self::Archived),
            "dismissed" => Ok(Self::Dismissed),
            _ => Err(EnumParseError::new("source status filter", s)),
        }
    }
}

/// Outcome of importing a single source record (`created`, `existing`, `archived_skip`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ImportEmailStatus {
    Created,
    Existing,
    ArchivedSkip,
}

impl ImportEmailStatus {
    pub const VARIANTS: &'static [Self] = &[Self::Created, Self::Existing, Self::ArchivedSkip];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Existing => "existing",
            Self::ArchivedSkip => "archived_skip",
        }
    }
}

impl AsRef<str> for ImportEmailStatus {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<ImportEmailStatus> for &'static str {
    fn from(value: ImportEmailStatus) -> Self {
        value.as_str()
    }
}

impl fmt::Display for ImportEmailStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ImportEmailStatus {
    type Err = EnumParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "created" => Ok(Self::Created),
            "existing" => Ok(Self::Existing),
            "archived_skip" => Ok(Self::ArchivedSkip),
            _ => Err(EnumParseError::new("import email status", s)),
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

    #[test]
    fn file_document_and_source_enums_roundtrip_and_reject_unknown() -> anyhow::Result<()> {
        assert_roundtrip(FileKind::VARIANTS)?;
        assert_eq!(
            FileKind::parse_case_insensitive(" PDF "),
            Some(FileKind::Pdf)
        );
        assert_eq!(FileKind::parse_case_insensitive("audio"), None);

        assert_roundtrip(PreviewKind::VARIANTS)?;
        assert!("video".parse::<PreviewKind>().is_err());

        assert_roundtrip(DocumentSortOrder::VARIANTS)?;
        assert_eq!(
            DocumentSortOrder::parse_case_insensitive(" Relevance "),
            Some(DocumentSortOrder::Relevance)
        );
        assert_eq!(DocumentSortOrder::parse_case_insensitive("size"), None);

        assert_roundtrip(DocumentLinkDirection::VARIANTS)?;
        assert_eq!(
            serde_json::from_str::<DocumentLinkDirection>("\" INCOMING \"")?,
            DocumentLinkDirection::Incoming
        );
        assert!(serde_json::from_str::<DocumentLinkDirection>("\"both\"").is_err());

        assert_roundtrip(RelatedDocumentKind::VARIANTS)?;
        assert!("mention".parse::<RelatedDocumentKind>().is_err());

        assert_roundtrip(SourceKind::VARIANTS)?;
        assert_eq!(SourceKind::default(), SourceKind::Imap);
        assert!("dropbox".parse::<SourceKind>().is_err());

        assert_roundtrip(ImapTlsMode::VARIANTS)?;
        assert_eq!(ImapTlsMode::default(), ImapTlsMode::Implicit);
        assert!("plaintext".parse::<ImapTlsMode>().is_err());

        assert_roundtrip(SyncMode::VARIANTS)?;
        assert_eq!(SyncMode::default(), SyncMode::Auto);
        assert!("hourly".parse::<SyncMode>().is_err());

        assert_roundtrip(EmailImportStatus::VARIANTS)?;
        assert!("pending".parse::<EmailImportStatus>().is_err());

        assert_roundtrip(SourceStatusFilter::VARIANTS)?;
        assert_eq!(SourceStatusFilter::All.into_status(), None);
        assert_eq!(
            SourceStatusFilter::New.into_status(),
            Some(EmailImportStatus::New)
        );
        assert_eq!(
            SourceStatusFilter::Dismissed.into_status(),
            Some(EmailImportStatus::Dismissed)
        );

        assert_roundtrip(ImportEmailStatus::VARIANTS)?;
        assert!("deleted".parse::<ImportEmailStatus>().is_err());
        Ok(())
    }
}
