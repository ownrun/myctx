pub mod crypto;
pub mod draft;
pub mod email;
pub mod imap;
pub mod paperless;
pub mod store;
pub mod sync;

pub use crypto::{
    CredentialKeyVersion, EncryptedCredentials, EndpointBinding, ImapCredentials,
    PaperlessCredentials, PaperlessEndpointBinding, SourceCipher,
};
pub use draft::{SourceDraft, SourceDraftStore};
pub use email::{
    AttachmentSelection, EmailAttachment, EmailAttachmentMeta, EmailHeaderPreview,
    MAX_ATTACHMENTS_PER_THREAD, ParseEmailWithSelectionError, PreparedEmailThreadItem,
    ThreadIdMember, compute_external_key, compute_external_key_from_message_id,
    compute_thread_external_key, compute_thread_id_for_sorted_members, normalize_message_id_token,
    normalize_thread_subject, parse_rfc5322, parse_rfc5322_header_preview,
    parse_rfc5322_with_selection, parse_rfc5322_with_summary,
    parse_thread_message_keys_from_header, prepare_email_item, prepare_email_item_for_import,
    prepare_email_thread_item_for_import, short_sender_name, subject_has_reply_or_forward_prefix,
};
pub use imap::{
    FetchedMessage, FetchedSingleMessage, FolderFetchResult, ImapMessageFetchRef, ImapSearchHit,
    ImapSearchRequest, ImapSearchResult, ImapTransport, LiveImapTransport, build_imap_search_query,
    format_imap_date, normalize_imap_folder,
};
pub use paperless::{
    LivePaperlessTransport, MAX_PAPERLESS_JSON_BYTES, MAX_PAPERLESS_PDF_BYTES,
    PaperlessDocumentDetail, PaperlessDocumentSummary, PaperlessDownloadedPdf, PaperlessListResult,
    PaperlessTestResult, PaperlessTransport, PreparedPaperlessItem, parse_paperless_datetime,
    prepare_paperless_item_for_import, resolve_and_validate_paperless_addr, sanitize_pdf_filename,
    validate_and_normalize_base_url,
};
pub use store::{
    AuditLogRow, CredentialUpdate, EMAIL_EXTERNAL_KEY_LEN, ImapCursor, ImapSourceConfig,
    ImapTlsMode, MAX_PAPERLESS_DOC_ID, PaperlessSourceConfig, SOURCE_KIND_IMAP,
    SOURCE_KIND_PAPERLESS, SenderRule, SourceAuditAction, SourceAuditActor, SourceAuditMeta,
    SourceConfig, SourceKind, SourceRecord, SyncMode, dismiss_email, dismiss_email_with_audit,
    dismiss_triage_key, dismiss_triage_key_with_audit, format_paperless_external_key,
    format_paperless_external_uri, list_dismissed_keys, parse_sender_rules_lines, undismiss_email,
    undismiss_email_with_audit, undismiss_triage_key, undismiss_triage_key_with_audit,
    validate_email_external_key, validate_paperless_doc_id, validate_paperless_external_key,
    validate_triage_external_key,
};
pub use sync::{
    EmailAttachmentInfo, EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedRequest,
    EmailFeedSourceStatus, EmailImportStatus, EmailThreadMember, GetEmailOutcome,
    ImportEmailOutcome, ImportEmailRequest, ImportEmailStatus, ImportEmailThreadOutcome,
    ImportEmailThreadRequest, ImportPaperlessOutcome, ImportPaperlessRequest,
    ImportThreadMessageRef, MAX_THREAD_IMPORT_MESSAGES, PaperlessPreviewOutcome,
    PaperlessTriageOutcome, SearchEmailHit, SearchEmailsOutcome, SourceImportStats,
    SourceImportedEmailSummary, SourceSyncEngine, SourcesHandle, SyncAuditContext, SyncOutcome,
    query_source_import_stats,
};
