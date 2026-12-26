//! Thin compatibility re-export module for all validated domain primitives and errors.
//!
//! New code may import directly from `myctx_types::*` or the semantic submodules
//! (`auth`, `access`, `content`, `storage`, `sources`, `ids`).

pub use crate::access::{
    AgentId, AgentName, AgentNameError, CircleName, CircleNameError, ConnectionId, SecretFieldId,
    SecretFieldKey, SecretFieldKeyError, SpaceName, SpaceNameError,
};
pub use crate::auth::{
    AllowedEmail, AllowedEmailError, AuthScope, DbRole, DisplayName, DisplayNameError,
    EffectiveScopes, EmailDomain, EmailDomainError, InvalidScopeCombination, InviteTtlHours,
    InviteTtlHoursError, OidcEmail, OidcIssuer, OidcIssuerError, OidcProviderId,
    OidcProviderIdError, OidcSubject, OidcSubjectError, StoredOidcIssuer, StoredOidcIssuerError,
    Username, UsernameError, is_loopback_url,
};
pub use crate::content::{
    AuditReason, AuditReasonError, DocumentTitle, DocumentTitleError, ExternalKey,
    ExternalKeyError, LinkRelation, LinkRelationError, McpAuditReason, McpAuditReasonError,
    ShortDescription, ShortDescriptionError, Tag, TagError,
};
pub use crate::error::ValidationError;
pub use crate::ids::{
    ApprovalUuid, ApprovalUuidError, AuthTxUuid, AuthTxUuidError, DocumentUuid, DocumentUuidError,
    FileUuid, FileUuidError, SecretRequestUuid, SecretRequestUuidError, SessionUuid,
    SessionUuidError, SourceUuid, SourceUuidError, UploadUuid, UploadUuidError, UserId,
    UserIdError,
};
pub use crate::sources::{
    ImapFolder, ImapFolderError, ImapUid, ImapUidError, ImapUidValidity, ImapUidValidityError,
    PaperlessDocId, PaperlessDocIdError, SourceName, SourceNameError, SourcePrefix,
    SourcePrefixError,
};
pub use crate::storage::{
    AgeRecipient, AgeRecipientError, BlobId, BlobIdError, GenerationCommitment,
    GenerationCommitmentError, S3Bucket, S3BucketError, S3Prefix, S3PrefixError, S3Region,
    S3RegionError, Sha256Hex, Sha256HexError, StoreBlobUri, StoreBlobUriError, StoreId,
    StoreIdError, StoreName, StoreNameError, UploadFilename, UploadFilenameError,
};
#[cfg(any(test, feature = "test-util"))]
pub use crate::storage::{test_classical_age_recipient, test_encode_bech32, test_pq_age_recipient};

#[cfg(test)]
mod tests;
