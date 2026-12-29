//! Which systems is a person connected to, and what comes in?
//!
//! Never knows: The web addresses and tools of the server.

pub mod crypto;
pub mod draft;
pub mod email;
pub mod imap;
mod old_login;
pub mod options;
pub mod paperless;
pub mod store;
pub mod sync;

pub use crypto::{ImapCredentials, LoginBinding, PaperlessCredentials};
pub use draft::SourceDraft;
pub use email::{
    MAX_ATTACHMENTS_PER_THREAD, PreparedEmailThreadDocument, ThreadIdMember, compute_external_key,
    compute_external_key_from_message_id, compute_thread_external_key,
    compute_thread_id_for_sorted_members, parse_thread_message_keys_from_header,
    prepare_email_document, prepare_email_document_for_import,
    prepare_email_thread_document_for_import,
};
pub use imap::{
    FetchedMessage, FetchedSingleMessage, FolderFetchResult, ImapMessageFetchRef, ImapSearchHit,
    ImapSearchRequest, ImapSearchResult, ImapTransport, LiveImapTransport, build_imap_search_query,
    format_imap_date, normalize_imap_folder,
};
use myctx_db::db::DbPools;
pub use old_login::OldLogin;
pub use paperless::{
    LivePaperlessTransport, MAX_PAPERLESS_JSON_BYTES, MAX_PAPERLESS_PDF_BYTES,
    PaperlessDocumentDetail, PaperlessDocumentSummary, PaperlessDownloadedPdf, PaperlessListResult,
    PaperlessTestResult, PaperlessTransport, PreparedPaperlessDocument, parse_paperless_datetime,
    prepare_paperless_document_for_import, sanitize_pdf_filename, validate_and_normalize_base_url,
};
pub use store::{
    CredentialUpdate, EMAIL_EXTERNAL_KEY_LEN, ImapCursor, ImapSourceConfig, ImapTlsMode,
    MAX_PAPERLESS_DOC_ID, PaperlessSourceConfig, SenderRule, SourceAuditAction, SourceAuditActor,
    SourceAuditMeta, SourceConfig, SourceKind, SourceRecord, SyncMode,
    format_paperless_external_key, format_paperless_external_uri, list_dismissed_keys,
    parse_sender_rules_lines, undismiss_triage_key, validate_email_external_key,
    validate_paperless_doc_id, validate_paperless_external_key, validate_triage_external_key,
};
pub use sync::{
    EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedRequest, EmailFeedSourceStatus,
    EmailImportStatus, EmailThreadMember, GetEmailOutcome, ImportEmailOutcome, ImportEmailRequest,
    ImportEmailStatus, ImportEmailThreadOutcome, ImportEmailThreadRequest, ImportPaperlessOutcome,
    ImportPaperlessRequest, PaperlessPreviewOutcome, SearchEmailHit, SearchEmailsOutcome,
    SourceImportStats, SourceImportedEmailSummary, SourceSyncEngine, SourcesHandle,
    SyncAuditContext, SyncOutcome, query_source_import_stats,
};

/// The connections of people to other systems. It works also while the sync is off.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct Connections {
    pools: DbPools,
}

impl Connections {
    pub fn new(pools: DbPools) -> Self {
        Self { pools }
    }
}
