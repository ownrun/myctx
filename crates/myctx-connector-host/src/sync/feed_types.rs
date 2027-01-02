//! What a list of connected accounts takes and returns.

use jiff::Timestamp;
use jiff::civil::Date;
use myctx_connector_api::DocumentDetails;
use myctx_types::{
    ConnectedAccountItem, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind,
    EmailImportStatus, ExternalKey, RecordUuid, SearchTerm, SpaceName, SyncPart,
};
use serde::Serialize;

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
    pub query: Option<SearchTerm>,
    pub from: Option<SearchTerm>,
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
    pub(super) fn ok(
        connected_account_id: ConnectedAccountUuid,
        connected_account_name: ConnectedAccountName,
        kind: ConnectorKind,
        folder: Option<SyncPart>,
    ) -> Self {
        Self {
            connected_account_id,
            connected_account_name,
            kind,
            folder,
            ok: true,
            error: None,
            hit_count: 0,
            new_count: 0,
        }
    }

    pub(super) fn err(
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

/// How many items of the page have each status, also those that the caller did not ask for.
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

/// One page of what a person looked for. It has a part of each connected account, or of as many as fit.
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
    pub(super) fn empty(connected_accounts: Vec<EmailFeedConnectedAccountStatus>) -> Self {
        Self {
            cached: false,
            connected_accounts,
            counts: EmailFeedCounts::default(),
            messages: Vec::new(),
            next_cursor: None,
        }
    }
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
            query: Some(SearchTerm::try_new("secret-passport-number")?),
            from: Some(SearchTerm::try_new("doctor@clinic.example")?),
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
