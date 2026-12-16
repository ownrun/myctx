mod crud;
#[cfg(test)]
mod tests;
mod triage;
mod types;

pub use lifecontext_core::audit::{
    AUDIT_ACTOR_CLI, AUDIT_ACTOR_SCHEDULER, AUDIT_ACTOR_UI, AuditEvent, AuditLogRow,
    SourceAuditAction, SourceAuditActor, SourceAuditMeta, insert_audit_event,
    insert_audit_event_in_tx, list_user_audit_log,
};

pub use crud::{
    MAX_ERROR_BACKOFF_SECS, compute_error_backoff_secs, create_source_with_limit,
    delete_source_with_audit, get_enabled_source_for_sync, get_imap_cursor, get_user_source,
    list_all_enabled_sources, list_due_sources, list_user_sources, record_sync_error,
    record_sync_success, toggle_source_enabled_with_audit, update_source_tx,
    update_source_tx_with_options, upsert_imap_cursor,
};
pub use triage::{
    EMAIL_EXTERNAL_KEY_LEN, dismiss_email_with_audit, dismiss_triage_key,
    dismiss_triage_key_with_audit, format_paperless_external_key, format_paperless_external_uri,
    list_dismissed_keys, undismiss_email_with_audit, undismiss_triage_key,
    undismiss_triage_key_with_audit, validate_email_external_key, validate_paperless_doc_id,
    validate_paperless_external_key, validate_triage_external_key,
};
pub use types::{
    CredentialUpdate, ImapCursor, ImapSourceConfig, ImapTlsMode, MAX_PAPERLESS_DOC_ID,
    PaperlessSourceConfig, SOURCE_KIND_IMAP, SOURCE_KIND_PAPERLESS, SenderRule, SourceConfig,
    SourceKind, SourceRecord, SyncMode, normalize_tag_list, parse_sender_rules_lines,
    validate_source_name,
};
