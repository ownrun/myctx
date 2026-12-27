use crate::access::{AgentNameError, CircleNameError, SecretFieldKeyError, SpaceNameError};
use crate::auth::{
    AllowedEmailError, DisplayNameError, EmailDomainError, InvalidScopeCombination,
    InviteTtlHoursError, OidcIssuerError, OidcProviderIdError, OidcSubjectError,
    StoredOidcIssuerError, UsernameError,
};
use crate::content::{
    AuditActionError, AuditReasonError, DocumentBodyError, DocumentTitleError, ExternalKeyError,
    LinkRelationError, RecordPrefixError, RecordTitleError, ShortDescriptionError, TagError,
};
use crate::embeddings::EmbeddingProfileError;
use crate::ids::{
    ApprovalUuidError, AuthTxUuidError, DocumentUuidError, FieldVersionUuidError, FileUuidError,
    SecretRequestUuidError, SessionUuidError, SourceUuidError, UploadUuidError, UserIdError,
};
use crate::mime::MimeTypeError;
use crate::sources::{
    ImapFolderError, ImapUidError, ImapUidValidityError, PaperlessDocIdError, SourceNameError,
    SourcePrefixError,
};
use crate::storage::{
    AgeRecipientError, BlobIdError, GenerationCommitmentError, S3BucketError, S3PrefixError,
    S3RegionError, Sha256HexError, StoreBlobUriError, StoreIdError, StoreNameError,
    UploadFilenameError,
};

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
    FieldVersionUuid(#[from] FieldVersionUuidError),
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
    RecordTitle(#[from] RecordTitleError),
    #[error(transparent)]
    RecordPrefix(#[from] RecordPrefixError),
    #[error(transparent)]
    DocumentBody(#[from] DocumentBodyError),
    #[error(transparent)]
    AgentName(#[from] AgentNameError),
    #[error(transparent)]
    SecretFieldKey(#[from] SecretFieldKeyError),
    #[error(transparent)]
    ExternalKey(#[from] ExternalKeyError),
    #[error(transparent)]
    AuditReason(#[from] AuditReasonError),
    #[error(transparent)]
    LinkRelation(#[from] LinkRelationError),
    #[error(transparent)]
    AuditAction(#[from] AuditActionError),
    #[error(transparent)]
    EmbeddingProfile(#[from] EmbeddingProfileError),
    #[error(transparent)]
    MimeType(#[from] MimeTypeError),
    #[error(transparent)]
    ImapFolder(#[from] ImapFolderError),
    #[error(transparent)]
    ImapUid(#[from] ImapUidError),
    #[error(transparent)]
    ImapUidValidity(#[from] ImapUidValidityError),
    #[error(transparent)]
    PaperlessDocId(#[from] PaperlessDocIdError),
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
