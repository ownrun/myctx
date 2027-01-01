use std::sync::Arc;

use jiff::Timestamp;
use jiff::civil::Date;
use myctx_connector_api::{DocumentDetails, Preview};
use myctx_database::connected_accounts::audit::ConnectedAccountAuditActor;
use myctx_database::records::imports::ImportLink;
use myctx_types::{
    AuditReason, ConnectedAccountItem, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind,
    DocumentTitle, ExternalKey, RecordPrefix, RecordUuid, SpaceName, SyncPart, UserId, Username,
};
pub use myctx_types::{EmailImportStatus, ImportEmailStatus};
use serde::Serialize;

use crate::sync::ConnectedAccountSyncEngine;

/// Runtime handle to enabled connected account services (sync engine).
#[derive(Clone)]
pub struct ConnectedAccountsHandle {
    pub sync: Arc<ConnectedAccountSyncEngine>,
}

/// Caller attribution passed to `ConnectedAccountSyncEngine` for `ingest.audit_log`.
#[derive(Debug, Clone, Copy)]
pub struct SyncAuditContext<'a> {
    pub actor: ConnectedAccountAuditActor<'a>,
    pub auth_key_id: Option<&'a str>,
    pub session_jti: Option<&'a str>,
}

/// Summary returned after syncing one connected account.
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: ConnectedAccountName,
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
    pub item: ConnectedAccountItem,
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

/// What to look for in the connected accounts of a person.
#[derive(Clone, Default)]
pub struct EmailFeedRequest {
    pub connected_account_id: Option<ConnectedAccountUuid>,
    pub kind: Option<ConnectorKind>,
    pub folder: Option<SyncPart>,
    pub query: Option<String>,
    pub from: Option<String>,
    pub since: Option<Date>,
    pub before: Option<Date>,
    pub status: Option<EmailImportStatus>,
    /// [`EmailFeedOutcome::next_cursor`] of the page before.
    pub cursor: Option<String>,
    pub limit: usize,
    pub refresh: bool,
}

impl std::fmt::Debug for EmailFeedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailFeedRequest")
            .field("connected_account_id", &self.connected_account_id)
            .field("kind", &self.kind)
            .field("folder", &self.folder)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .field("from", &self.from.as_ref().map(|_| "[REDACTED]"))
            .field("since", &self.since)
            .field("before", &self.before)
            .field("status", &self.status)
            .field("cursor", &self.cursor)
            .field("limit", &self.limit)
            .field("refresh", &self.refresh)
            .finish()
    }
}

/// Per-connected-account outcome reported in `EmailFeedOutcome.connected_accounts`.
#[derive(Debug, Clone)]
pub struct EmailFeedConnectedAccountStatus {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    pub folder: Option<SyncPart>,
    pub ok: bool,
    pub error: Option<String>,
    pub hit_count: usize,
    pub new_count: usize,
}

impl EmailFeedConnectedAccountStatus {
    pub fn ok(
        connected_account_id: ConnectedAccountUuid,
        connected_account_name: ConnectedAccountName,
        kind: ConnectorKind,
        folder: Option<SyncPart>,
        hit_count: usize,
    ) -> Self {
        Self {
            connected_account_id,
            connected_account_name,
            kind,
            folder,
            ok: true,
            error: None,
            hit_count,
            new_count: 0,
        }
    }

    pub fn err(
        connected_account_id: ConnectedAccountUuid,
        connected_account_name: ConnectedAccountName,
        kind: ConnectorKind,
        folder: Option<SyncPart>,
        error: impl Into<String>,
    ) -> Self {
        Self {
            connected_account_id,
            connected_account_name,
            kind,
            folder,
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

/// One row of the feed, from any connected account.
#[derive(Debug, Clone)]
pub struct EmailFeedHit {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    /// Of a conversation, the newest mail.
    pub item: ConnectedAccountItem,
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
    /// If the item is a document in an archive.
    pub document: Option<DocumentDetails>,
    pub thread_id: Option<String>,
    pub thread_count: usize,
    pub thread_participants: Vec<String>,
    pub thread_messages: Vec<EmailThreadMember>,
}

/// One page of what a person looked for. It has a part of each connected account.
#[derive(Debug, Clone)]
pub struct EmailFeedOutcome {
    pub cached: bool,
    pub connected_accounts: Vec<EmailFeedConnectedAccountStatus>,
    pub counts: EmailFeedCounts,
    pub messages: Vec<EmailFeedHit>,
    /// Missing at the end. There can be more, although this page is empty.
    pub next_cursor: Option<String>,
}

impl EmailFeedOutcome {
    pub fn empty(connected_accounts: Vec<EmailFeedConnectedAccountStatus>) -> Self {
        Self {
            cached: false,
            connected_accounts,
            counts: EmailFeedCounts::default(),
            messages: Vec::new(),
            next_cursor: None,
        }
    }
}

/// One item with its text, before anybody imports it.
#[derive(Debug, Clone)]
pub struct PreviewOutcome {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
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

/// A conversation with its texts, before anybody imports it.
#[derive(Debug, Clone)]
pub struct ThreadOutcome {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    /// Oldest first.
    pub messages: Vec<ThreadMail>,
    /// False if a text is missing, or a mail of the searched folders can be missing.
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct ThreadMail {
    pub item: ConnectedAccountItem,
    /// Only the newest mails have their text and files.
    pub has_text: bool,
    pub preview: Preview,
    /// Whether the text of `preview` is only the start.
    pub truncated: bool,
    pub import_status: EmailImportStatus,
}

/// Destination, metadata, and audit context for all on-demand imports.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Defaults to the user's personal space.
    pub space: Option<SpaceName>,
    /// Of the document and its files.
    pub prefix: RecordPrefix,
    /// Optional override for the connected account title.
    pub title: Option<DocumentTitle>,
    pub tags: Vec<String>,
    pub link: Option<ImportLink>,
    pub reason: AuditReason,
}

/// What to import as one document.
#[derive(Debug, Clone)]
pub struct ImportRequest {
    /// One item, or the mails of one conversation.
    pub items: Vec<ConnectedAccountItem>,
    pub options: ImportOptions,
    /// Whether to save files, instead of what the connected account does.
    pub files: Option<bool>,
    /// Save only these files, by their place in the preview.
    pub only_files: Option<Vec<usize>>,
}

#[derive(Debug, Clone)]
pub struct ImportOutcome {
    pub kind: ConnectorKind,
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

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use jiff::civil::date;

    use super::*;

    #[test]
    fn a_search_is_not_logged() -> Result<()> {
        let req = EmailFeedRequest {
            connected_account_id: None,
            kind: None,
            folder: Some(SyncPart::try_new("INBOX")?),
            query: Some("secret-passport-number".to_string()),
            from: Some("doctor@clinic.example".to_string()),
            since: Some(date(2026, 1, 1)),
            before: Some(date(2026, 12, 31)),
            status: None,
            cursor: None,
            limit: 20,
            refresh: false,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("secret-passport-number"));
        assert!(!dbg.contains("doctor@clinic.example"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("INBOX"));
        Ok(())
    }
}
