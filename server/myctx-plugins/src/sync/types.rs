use std::sync::Arc;

use jiff::Timestamp;
use jiff::civil::Date;
use myctx_plugin_api::{Asked, Preview};
use myctx_records::imports::ImportLink;
use myctx_types::{
    AuditReason, DocumentTitle, ExternalKey, ImapFolder, ImapUid, ImapUidValidity, PaperlessDocId,
    PluginKind, PluginName, PluginUuid, RecordPrefix, RecordUuid, SpaceName, UserId, Username,
};
pub use myctx_types::{EmailImportStatus, ImportEmailStatus};
use serde::Serialize;

use super::PluginSyncEngine;
use crate::store::PluginAuditActor;

/// Runtime handle to enabled external plugin services (sync engine).
#[derive(Clone)]
pub struct PluginsHandle {
    pub sync: Arc<PluginSyncEngine>,
}

/// Caller attribution passed to `PluginSyncEngine` for `ingest.audit_log`.
#[derive(Debug, Clone, Copy)]
pub struct SyncAuditContext<'a> {
    pub actor: PluginAuditActor<'a>,
    pub auth_key_id: Option<&'a str>,
    pub session_jti: Option<&'a str>,
}

/// Summary returned after syncing one email plugin.
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub plugin_id: PluginUuid,
    pub plugin_name: PluginName,
    pub owner_user_id: UserId,
    pub owner_role: Username,
    pub fetched_messages: u32,
    pub imported_documents: u32,
    pub attached_files: u32,
    pub skipped_filtered: u32,
    pub skipped_oversized: u32,
}

/// One chronological member inside a grouped email conversation (`thread_count >= 2`).
#[derive(Debug, Clone, Serialize)]
pub struct EmailThreadMember {
    pub uid: Option<ImapUid>,
    pub uidvalidity: Option<ImapUidValidity>,
    pub folder: Option<ImapFolder>,
    pub from: String,
    pub subject: String,
    pub date: Option<Timestamp>,
    pub has_attachments: bool,
    pub external_key: Option<ExternalKey>,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<RecordUuid>,
    pub existing_space: Option<SpaceName>,
    pub matched: bool,
}

/// One page of what a person looked for in one plugin.
#[derive(Debug, Clone)]
pub struct SearchOutcome {
    pub plugin_id: PluginUuid,
    pub plugin_name: PluginName,
    pub folder: Option<ImapFolder>,
    pub uidvalidity: Option<ImapUidValidity>,
    pub total_matches: usize,
    pub messages: Vec<EmailFeedHit>,
    /// `before_uid` for the next page, if there is one.
    pub next_before_uid: Option<ImapUid>,
}

/// Request parameters for `PluginSyncEngine::fetch_email_feed` / `fetch_plugins_feed`.
#[derive(Clone, Default)]
pub struct EmailFeedRequest {
    pub plugin_id: Option<PluginUuid>,
    pub kind: Option<PluginKind>,
    pub folder: Option<ImapFolder>,
    pub query: Option<String>,
    pub from: Option<String>,
    pub subject: Option<String>,
    pub since: Option<Date>,
    pub before: Option<Date>,
    pub unseen_only: bool,
    pub limit: usize,
    pub refresh: bool,
}

impl std::fmt::Debug for EmailFeedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailFeedRequest")
            .field("plugin_id", &self.plugin_id)
            .field("kind", &self.kind)
            .field("folder", &self.folder)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .field("from", &self.from.as_ref().map(|_| "[REDACTED]"))
            .field("subject", &self.subject.as_ref().map(|_| "[REDACTED]"))
            .field("since", &self.since)
            .field("before", &self.before)
            .field("unseen_only", &self.unseen_only)
            .field("limit", &self.limit)
            .field("refresh", &self.refresh)
            .finish()
    }
}

/// Per-plugin outcome reported in `EmailFeedOutcome.plugins`.
#[derive(Debug, Clone)]
pub struct EmailFeedPluginStatus {
    pub plugin_id: PluginUuid,
    pub plugin_name: PluginName,
    pub kind: PluginKind,
    pub folder: Option<ImapFolder>,
    pub uidvalidity: Option<ImapUidValidity>,
    pub ok: bool,
    pub error: Option<String>,
    pub hit_count: usize,
    pub new_count: usize,
}

impl EmailFeedPluginStatus {
    pub fn ok(
        plugin_id: PluginUuid,
        plugin_name: PluginName,
        kind: PluginKind,
        folder: Option<ImapFolder>,
        uidvalidity: Option<ImapUidValidity>,
        hit_count: usize,
    ) -> Self {
        Self {
            plugin_id,
            plugin_name,
            kind,
            folder,
            uidvalidity,
            ok: true,
            error: None,
            hit_count,
            new_count: 0,
        }
    }

    pub fn err(
        plugin_id: PluginUuid,
        plugin_name: PluginName,
        kind: PluginKind,
        folder: Option<ImapFolder>,
        error: impl Into<String>,
    ) -> Self {
        Self {
            plugin_id,
            plugin_name,
            kind,
            folder,
            uidvalidity: None,
            ok: false,
            error: Some(error.into()),
            hit_count: 0,
            new_count: 0,
        }
    }
}

/// Status breakdown across returned `EmailFeedOutcome.messages`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmailFeedCounts {
    pub new: usize,
    pub imported: usize,
    pub dismissed: usize,
    pub archived: usize,
    pub total: usize,
}

/// One unified feed row across mailboxes and Paperless servers.
#[derive(Debug, Clone)]
pub struct EmailFeedHit {
    pub plugin_id: PluginUuid,
    pub plugin_name: PluginName,
    pub kind: PluginKind,
    pub folder: Option<ImapFolder>,
    pub uidvalidity: Option<ImapUidValidity>,
    pub uid: Option<ImapUid>,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: Option<Timestamp>,
    pub message_id: Option<String>,
    pub size_bytes: u32,
    pub unseen: bool,
    pub has_attachments: bool,
    pub external_key: Option<ExternalKey>,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<RecordUuid>,
    pub existing_space: Option<SpaceName>,
    pub doc_id: Option<PaperlessDocId>,
    pub correspondent: Option<String>,
    pub document_type: Option<String>,
    pub paperless_tags: Option<Vec<String>>,
    pub original_file_name: Option<String>,
    pub external_uri: Option<String>,
    pub archive_serial_number: Option<i64>,
    pub thread_id: Option<String>,
    pub thread_count: usize,
    pub thread_participants: Vec<String>,
    pub thread_messages: Vec<EmailThreadMember>,
}

/// Unified multi-mailbox live email feed response returned by `PluginSyncEngine::fetch_email_feed`.
#[derive(Debug, Clone)]
pub struct EmailFeedOutcome {
    pub cached: bool,
    pub plugins: Vec<EmailFeedPluginStatus>,
    pub counts: EmailFeedCounts,
    pub messages: Vec<EmailFeedHit>,
    pub next_before: Option<Date>,
    pub has_more: bool,
}

impl EmailFeedOutcome {
    pub fn empty(plugins: Vec<EmailFeedPluginStatus>) -> Self {
        Self {
            cached: false,
            plugins,
            counts: EmailFeedCounts::default(),
            messages: Vec::new(),
            next_before: None,
            has_more: false,
        }
    }
}

/// One item with its text, before anybody imports it.
#[derive(Debug, Clone)]
pub struct PreviewOutcome {
    pub plugin_id: PluginUuid,
    pub plugin_name: PluginName,
    /// `text` is cut to the length that was asked for.
    pub preview: Preview,
    pub total_chars: usize,
    pub truncated: bool,
    /// Whether an import saves files, if nobody says otherwise.
    pub saves_files: bool,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<RecordUuid>,
    pub existing_space: Option<SpaceName>,
}

/// Destination, metadata, and audit context for all on-demand imports.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Defaults to the user's personal space.
    pub space: Option<SpaceName>,
    /// Of the document and its files.
    pub prefix: RecordPrefix,
    /// Optional override for the plugin title.
    pub title: Option<DocumentTitle>,
    pub tags: Vec<String>,
    pub link: Option<ImportLink>,
    pub reason: AuditReason,
}

/// What to import as one document.
#[derive(Debug, Clone)]
pub struct ImportRequest {
    pub plugin_id: PluginUuid,
    /// Refuse a plugin of another kind.
    pub kind: PluginKind,
    pub asked: Asked,
    pub options: ImportOptions,
    /// Whether to save files, instead of what the plugin does.
    pub files: Option<bool>,
    /// Save only these files, by their place in the preview.
    pub only_files: Option<Vec<usize>>,
}

#[derive(Debug, Clone)]
pub struct ImportOutcome {
    pub outcome: ImportEmailStatus,
    pub document_id: RecordUuid,
    pub space: SpaceName,
    pub title: String,
    pub external_key: ExternalKey,
    /// The files that this import saved.
    pub file_ids: Vec<RecordUuid>,
    /// Files left out, because the caller may not add files where the document is.
    pub attachments_not_allowed: Vec<String>,
    pub link_added: bool,
    /// For a conversation. Zero if there was nothing new.
    pub messages_imported: Option<usize>,
    /// For an item that stays in its own system.
    pub original: Option<Original>,
}

#[derive(Debug, Clone)]
pub struct Original {
    pub external_uri: String,
    /// Whether this import also saved the file.
    pub file_saved: bool,
}

/// Summary of one recently imported email returned by `query_plugin_import_stats`.
#[derive(Debug, Clone, Serialize)]
pub struct PluginImportedEmailSummary {
    pub id: RecordUuid,
    pub title: String,
    pub space: SpaceName,
    pub updated_at: Timestamp,
    pub link_count: i64,
}

/// Per-plugin import counts and recent documents returned by `query_plugin_import_stats`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PluginImportStats {
    pub imported_count: i64,
    pub recent_imported: Vec<PluginImportedEmailSummary>,
}
