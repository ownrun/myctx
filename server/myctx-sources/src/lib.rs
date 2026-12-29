//! Which systems is a person connected to, and what comes in?
//!
//! Never knows: The web addresses and tools of the server.

pub mod crypto;
pub mod draft;
mod error;
mod old_login;
pub mod options;
pub mod store;
pub mod sync;

pub use crypto::LoginBinding;
pub use draft::SourceDraft;
pub use error::service_error;
use myctx_db::db::DbPools;
pub use myctx_plugin_imap::{
    ImapCredentials, ImapMessageFetchRef, ImapSearchRequest, ImapTransport, LiveImapTransport,
};
pub use myctx_plugin_paperless::{PaperlessCredentials, validate_and_normalize_base_url};
pub use old_login::OldLogin;
pub use store::{
    CredentialUpdate, EMAIL_EXTERNAL_KEY_LEN, ImapCursor, ImapSourceConfig, ImapTlsMode,
    PaperlessSourceConfig, SenderRule, SourceAuditAction, SourceAuditActor, SourceAuditMeta,
    SourceConfig, SourceKind, SourceRecord, SyncMode, list_dismissed_keys,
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
