// Keep field-specific errors and sanitizers while sharing the single-line text rules.
macro_rules! single_line_validator {
    ($ty:ident, $error:ident, $label:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
        pub enum $error {
            #[error("{} must not be empty", $label)]
            Empty,
            #[error("{} exceeds maximum length of {max} characters (got {actual})", $label)]
            TooLong { max: usize, actual: usize },
            #[error("{} must not contain control characters", $label)]
            ControlCharacters,
        }

        impl $ty {
            fn validate(s: &str) -> Result<(), $error> {
                if s.is_empty() {
                    return Err($error::Empty);
                }
                let actual = s.chars().count();
                if actual > Self::MAX_CHARS {
                    return Err($error::TooLong {
                        max: Self::MAX_CHARS,
                        actual,
                    });
                }
                if s.chars().any(char::is_control) {
                    return Err($error::ControlCharacters);
                }
                Ok(())
            }
        }
    };
}

// Opt in only for fields whose callers may explicitly shorten single-line text.
macro_rules! truncated_text {
    ($error:ident) => {
        /// Trim and shorten to the character limit, then apply normal validation.
        /// Invalid characters in the discarded suffix still cause an error.
        pub fn try_truncated(raw: impl AsRef<str>) -> Result<Self, $error> {
            let text = raw.as_ref().trim();
            let Some((end, _)) = text.char_indices().nth(Self::MAX_CHARS) else {
                return Self::try_new(text);
            };
            // Check before cutting: a control character could also become trailing
            // whitespace and be trimmed away by the constructor.
            if text.chars().any(char::is_control) {
                return Err($error::ControlCharacters);
            }
            Self::try_new(&text[..end])
        }
    };
}

mod auth;
mod domain;
mod identity;
mod storage;
#[cfg(test)]
mod tests;
mod uuids;

pub use auth::*;
pub use domain::*;
pub use identity::*;
pub use storage::*;
pub use uuids::*;

fn to_ascii_lowercase_string(s: String) -> String {
    s.to_ascii_lowercase()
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
    DocumentUuid(#[from] DocumentUuidError),
    #[error(transparent)]
    FileUuid(#[from] FileUuidError),
    #[error(transparent)]
    UploadUuid(#[from] UploadUuidError),
    #[error(transparent)]
    SourceUuid(#[from] SourceUuidError),
    #[error(transparent)]
    SessionUuid(#[from] SessionUuidError),
    #[error(transparent)]
    ApprovalUuid(#[from] ApprovalUuidError),
    #[error(transparent)]
    SecretRequestUuid(#[from] SecretRequestUuidError),
    #[error(transparent)]
    AuthTxUuid(#[from] AuthTxUuidError),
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
    CircleName(#[from] CircleNameError),
    #[error(transparent)]
    SpaceName(#[from] SpaceNameError),
    #[error(transparent)]
    Tag(#[from] TagError),
    #[error("Too many tags: maximum is {max_count}.")]
    TooManyTags { max_count: usize },
    #[error(transparent)]
    DocumentTitle(#[from] DocumentTitleError),
    #[error(transparent)]
    AgentName(#[from] AgentNameError),
    #[error(transparent)]
    SecretFieldKey(#[from] SecretFieldKeyError),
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
    SourcePrefix(#[from] SourcePrefixError),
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
    DocumentUuid => String,
    FileUuid => String,
    UploadUuid => String,
    SourceUuid => String,
    SessionUuid => String,
    ApprovalUuid => String,
    SecretRequestUuid => String,
    AuthTxUuid => String,
    Username => String,
    DisplayName => String,
    OidcIssuer => String,
    StoredOidcIssuer => String,
    OidcSubject => String,
    OidcEmail => String,
    InviteTtlHours => u32,
    CircleName => String,
    SpaceName => String,
    Tag => String,
    DocumentTitle => String,
    SecretFieldKey => String,
    ExternalKey => String,
    AuditReason => String,
    McpAuditReason => String,
    LinkRelation => String,
    ImapFolder => String,
    SourceName => String,
    SourcePrefix => String,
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
