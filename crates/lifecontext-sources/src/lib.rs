pub mod crypto;
pub mod draft;
pub mod email;
pub mod imap;
pub mod store;
pub mod sync;

pub use crypto::{
    CredentialKeyVersion, EncryptedCredentials, EndpointBinding, ImapCredentials, SourceCipher,
};
pub use draft::{SourceDraft, SourceDraftStore};
pub use email::{
    AttachmentSelection, EmailAttachment, EmailAttachmentMeta, ParseEmailWithSelectionError,
    compute_external_key, compute_external_key_from_message_id, parse_rfc5322,
    parse_rfc5322_with_selection, parse_rfc5322_with_summary, prepare_email_item,
    prepare_email_item_for_import,
};
pub use imap::{
    FetchedMessage, FetchedSingleMessage, FolderFetchResult, ImapSearchHit, ImapSearchRequest,
    ImapSearchResult, ImapTransport, LiveImapTransport, build_imap_search_query, format_imap_date,
    normalize_imap_folder,
};
pub use store::{
    AuditLogRow, CredentialUpdate, EMAIL_EXTERNAL_KEY_LEN, ImapCursor, ImapSourceConfig,
    ImapTlsMode, SOURCE_KIND_IMAP, SenderRule, SourceAuditAction, SourceAuditActor,
    SourceAuditMeta, SourceKind, SourceRecord, SyncMode, dismiss_email, dismiss_email_with_audit,
    list_dismissed_keys, parse_sender_rules_lines, undismiss_email, undismiss_email_with_audit,
    validate_email_external_key,
};
pub use sync::{
    EmailAttachmentInfo, EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedRequest,
    EmailFeedSourceStatus, EmailImportStatus, GetEmailOutcome, ImportEmailOutcome,
    ImportEmailRequest, ImportEmailStatus, SearchEmailHit, SearchEmailsOutcome, SourceImportStats,
    SourceImportedEmailSummary, SourceSyncEngine, SyncAuditContext, SyncOutcome,
    query_source_import_stats,
};
