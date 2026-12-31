use crate::access::{AgentNameError, CircleNameError, SpaceNameError};
use crate::auth::{
    AllowedEmailError, DisplayNameError, EmailDomainError, InvalidScopeCombination,
    InviteTtlHoursError, OidcIssuerError, OidcProviderIdError, OidcSubjectError,
    StoredOidcIssuerError, UsernameError,
};
use crate::connected_accounts::{
    ConnectedAccountItemError, ConnectedAccountNameError, ConnectedAccountPrefixError,
    ImapFolderError, ImapUidError, ImapUidValidityError, MailAddressError, MailSubjectError,
    PaperlessDocIdError, SyncPartError,
};
use crate::content::{
    AuditActionError, AuditReasonError, DocumentTitleError, ExternalKeyError, LinkRelationError,
    RecordPrefixError, RecordTextError, RecordTitleError, ShortDescriptionError, TagError,
};
use crate::embeddings::EmbeddingProfileError;
use crate::ids::{
    AuthTxUuidError, CallUuidError, ConnectedAccountUuidError, MailChangeUuidError,
    QuestionUuidError, RecordOrVersionUuidError, RecordUuidError, SessionUuidError,
    UploadUuidError, UserIdError, VersionUuidError,
};
use crate::mime::MimeTypeError;
use crate::storage::{
    BlobIdError, GenerationCommitmentError, S3BucketError, S3PrefixError, S3RegionError,
    Sha256HexError, StoreBlobUriError, StoreIdError, StoreNameError, UploadFilenameError,
};

/// Unified typed validation error across all validated domain primitives.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    #[error(transparent)]
    UserId(#[from] UserIdError),
    #[error(transparent)]
    RecordUuid(#[from] RecordUuidError),
    #[error(transparent)]
    VersionUuid(#[from] VersionUuidError),
    #[error(transparent)]
    RecordOrVersionUuid(#[from] RecordOrVersionUuidError),
    #[error(transparent)]
    UploadUuid(#[from] UploadUuidError),
    #[error(transparent)]
    ConnectedAccountUuid(#[from] ConnectedAccountUuidError),
    #[error(transparent)]
    MailChangeUuid(#[from] MailChangeUuidError),
    #[error(transparent)]
    SessionUuid(#[from] SessionUuidError),
    #[error(transparent)]
    QuestionUuid(#[from] QuestionUuidError),
    #[error(transparent)]
    CallUuid(#[from] CallUuidError),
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
    RecordText(#[from] RecordTextError),
    #[error(transparent)]
    AgentName(#[from] AgentNameError),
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
    SyncPart(#[from] SyncPartError),
    #[error(transparent)]
    ImapUid(#[from] ImapUidError),
    #[error(transparent)]
    ImapUidValidity(#[from] ImapUidValidityError),
    #[error(transparent)]
    MailAddress(#[from] MailAddressError),
    #[error(transparent)]
    MailSubject(#[from] MailSubjectError),
    #[error(transparent)]
    PaperlessDocId(#[from] PaperlessDocIdError),
    #[error(transparent)]
    ConnectedAccountItem(#[from] ConnectedAccountItemError),
    #[error(transparent)]
    ConnectedAccountName(#[from] ConnectedAccountNameError),
    #[error(transparent)]
    ConnectedAccountPrefix(#[from] ConnectedAccountPrefixError),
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
    Scope(#[from] InvalidScopeCombination),
}
