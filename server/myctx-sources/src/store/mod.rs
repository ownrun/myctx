mod claim;
mod crud;
#[cfg(test)]
mod tests;
mod triage;
mod types;

pub use claim::{SyncClaim, SyncTicket};
pub use crud::{
    MAX_ERROR_BACKOFF, SyncTarget, advance_imap_cursor, compute_error_backoff,
    create_source_with_limit, delete_source_with_audit, get_imap_cursor, get_user_source,
    list_sources_to_sync, list_user_sources, record_sync_error, record_sync_success,
    toggle_source_enabled_with_audit, update_source_tx,
};
pub use myctx_core::audit::{
    AUDIT_ACTOR_CLI, AUDIT_ACTOR_SCHEDULER, AUDIT_ACTOR_UI, AuditEvent, SourceAuditAction,
    SourceAuditActor, SourceAuditMeta, insert_audit_event, insert_audit_event_in_tx,
};
pub use triage::{
    EMAIL_EXTERNAL_KEY_LEN, TriageTarget, format_paperless_external_key,
    format_paperless_external_uri, list_dismissed_keys, set_triage_with_audit,
    undismiss_triage_key, validate_email_external_key, validate_paperless_doc_id,
    validate_paperless_external_key, validate_triage_external_key,
};
pub(crate) use types::serde_opt_duration_secs;
pub use types::{
    CredentialUpdate, ImapCursor, ImapSourceConfig, ImapTlsMode, MAX_PAPERLESS_DOC_ID,
    PaperlessSourceConfig, SenderRule, SourceChange, SourceConfig, SourceKind, SourceOwner,
    SourceRecord, SyncMode, parse_sender_rules_lines,
};
