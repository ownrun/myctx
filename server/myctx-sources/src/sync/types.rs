use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, NaiveDate, Utc};
use myctx_core::error::AppError;
use myctx_core::validated::{
    DocumentTitle, LinkRelation, McpAuditReason, ShortDescription, SpaceName, UserId,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::SourceSyncEngine;
use crate::draft::SourceDraftStore;
use crate::email::EmailAttachmentMeta;
use crate::imap::ImapMessageFetchRef;
use crate::store::{SourceAuditActor, SourceKind};

pub const MAX_THREAD_IMPORT_MESSAGES: usize = 25;

/// Runtime handle to enabled external source services (sync engine and setup draft store).
#[derive(Clone)]
pub struct SourcesHandle {
    pub sync: Arc<SourceSyncEngine>,
    pub drafts: Arc<SourceDraftStore>,
}

/// Caller attribution passed to `SourceSyncEngine` for `ingest.audit_log`.
#[derive(Debug, Clone, Copy)]
pub struct SyncAuditContext<'a> {
    pub actor: SourceAuditActor<'a>,
    pub auth_key_id: Option<&'a str>,
    pub session_jti: Option<&'a str>,
}

/// Summary returned after syncing one email source.
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub source_id: Uuid,
    pub source_name: String,
    pub owner_user_id: UserId,
    pub owner_role: String,
    pub fetched_messages: u32,
    pub imported_documents: u32,
    pub attached_files: u32,
    pub skipped_filtered: u32,
    pub skipped_oversized: u32,
}

/// Import status of an IMAP message relative to the caller's visible `context.documents`
/// and per-user `ingest.email_triage` (`Imported > Archived > Dismissed > New`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailImportStatus {
    New,
    Imported,
    Archived,
    Dismissed,
}

impl EmailImportStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Imported => "imported",
            Self::Archived => "archived",
            Self::Dismissed => "dismissed",
        }
    }
}

/// One chronological member inside a grouped email conversation (`thread_count >= 2`).
#[derive(Debug, Clone, Serialize)]
pub struct EmailThreadMember {
    pub uid: u32,
    pub uidvalidity: u32,
    pub folder: String,
    pub from: String,
    pub subject: String,
    pub date: Option<DateTime<Utc>>,
    pub has_attachments: bool,
    pub external_key: Option<String>,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<Uuid>,
    pub existing_space: Option<String>,
    pub matched: bool,
}

/// Annotated search hit returned by `SourceSyncEngine::search_source_emails`.
#[derive(Debug, Clone, Serialize)]
pub struct SearchEmailHit {
    pub uid: u32,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: Option<DateTime<Utc>>,
    pub message_id: Option<String>,
    pub size_bytes: u32,
    pub unseen: bool,
    pub has_attachments: bool,
    pub external_key: Option<String>,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<Uuid>,
    pub existing_space: Option<String>,
    pub thread_id: Option<String>,
    pub thread_count: usize,
    pub thread_participants: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_messages: Vec<EmailThreadMember>,
}

/// Result returned by `SourceSyncEngine::search_source_emails`.
#[derive(Debug, Clone, Serialize)]
pub struct SearchEmailsOutcome {
    pub source_id: Uuid,
    pub source_name: String,
    pub folder: String,
    pub uidvalidity: u32,
    pub total_matches: usize,
    pub messages: Vec<SearchEmailHit>,
}

/// Request parameters for `SourceSyncEngine::fetch_email_feed` / `fetch_sources_feed`.
#[derive(Clone, Default)]
pub struct EmailFeedRequest {
    pub source_id: Option<Uuid>,
    pub kind: Option<SourceKind>,
    pub folder: Option<String>,
    pub query: Option<String>,
    pub from: Option<String>,
    pub subject: Option<String>,
    pub since: Option<NaiveDate>,
    pub before: Option<NaiveDate>,
    pub unseen_only: bool,
    pub limit: usize,
    pub refresh: bool,
}

impl std::fmt::Debug for EmailFeedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailFeedRequest")
            .field("source_id", &self.source_id)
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

/// Per-source outcome reported in `EmailFeedOutcome.sources`.
#[derive(Debug, Clone, Serialize)]
pub struct EmailFeedSourceStatus {
    pub source_id: Uuid,
    pub source_name: String,
    pub kind: SourceKind,
    pub folder: String,
    pub uidvalidity: u32,
    pub ok: bool,
    pub error: Option<String>,
    pub hit_count: usize,
    pub new_count: usize,
}

impl EmailFeedSourceStatus {
    pub fn ok(
        source_id: Uuid,
        source_name: String,
        kind: SourceKind,
        folder: String,
        uidvalidity: u32,
        hit_count: usize,
    ) -> Self {
        Self {
            source_id,
            source_name,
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
        source_id: Uuid,
        source_name: String,
        kind: SourceKind,
        folder: String,
        error: impl Into<String>,
    ) -> Self {
        Self {
            source_id,
            source_name,
            kind,
            folder,
            uidvalidity: 0,
            ok: false,
            error: Some(error.into()),
            hit_count: 0,
            new_count: 0,
        }
    }
}

/// Status breakdown across returned `EmailFeedOutcome.messages`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EmailFeedCounts {
    pub new: usize,
    pub imported: usize,
    pub dismissed: usize,
    pub archived: usize,
    pub total: usize,
}

/// One unified feed row across IMAP email and Paperless-ngx connectors.
#[derive(Debug, Clone, Serialize)]
pub struct EmailFeedHit {
    pub source_id: Uuid,
    pub source_name: String,
    pub kind: SourceKind,
    pub folder: String,
    pub uidvalidity: u32,
    pub uid: u32,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: Option<DateTime<Utc>>,
    pub message_id: Option<String>,
    pub size_bytes: u32,
    pub unseen: bool,
    pub has_attachments: bool,
    pub external_key: Option<String>,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<Uuid>,
    pub existing_space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correspondent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paperless_tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_serial_number: Option<i64>,
    pub thread_id: Option<String>,
    pub thread_count: usize,
    pub thread_participants: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_messages: Vec<EmailThreadMember>,
}

/// Unified multi-mailbox live email feed response returned by `SourceSyncEngine::fetch_email_feed`.
#[derive(Debug, Clone, Serialize)]
pub struct EmailFeedOutcome {
    pub cached: bool,
    pub sources: Vec<EmailFeedSourceStatus>,
    pub counts: EmailFeedCounts,
    pub messages: Vec<EmailFeedHit>,
    pub next_before: Option<NaiveDate>,
    pub has_more: bool,
}

impl EmailFeedOutcome {
    pub fn empty(sources: Vec<EmailFeedSourceStatus>) -> Self {
        Self {
            cached: false,
            sources,
            counts: EmailFeedCounts::default(),
            messages: Vec::new(),
            next_before: None,
            has_more: false,
        }
    }
}

/// Full read-only preview returned by `SourceSyncEngine::get_source_email` (zero DB writes).
#[derive(Debug, Clone, Serialize)]
pub struct GetEmailOutcome {
    pub source_id: Uuid,
    pub source_name: String,
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
    pub from: String,
    pub to: Option<String>,
    pub cc: Option<String>,
    pub reply_to: Option<String>,
    pub subject: String,
    pub date: Option<DateTime<Utc>>,
    pub message_id: Option<String>,
    pub external_key: String,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<Uuid>,
    pub existing_space: Option<String>,
    pub body: String,
    pub body_total_chars: usize,
    pub body_truncated: bool,
    pub attachments: Vec<EmailAttachmentMeta>,
}

/// A link created alongside an imported document.
#[derive(Debug, Clone)]
pub struct ImportLink {
    pub to_id: Uuid,
    pub relation: LinkRelation,
    pub note: ShortDescription,
}

impl ImportLink {
    pub fn parse(
        to_id: Option<Uuid>,
        relation: Option<&str>,
        note: Option<&str>,
    ) -> Result<Option<Self>, AppError> {
        let Some(to_id) = to_id else {
            if relation.is_some() || note.is_some() {
                return Err(AppError::BadRequest(
                    "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                        .to_string(),
                ));
            }
            return Ok(None);
        };
        let relation = relation
            .filter(|r| !r.trim().is_empty())
            .unwrap_or("related_to");
        Ok(Some(Self {
            to_id,
            relation: LinkRelation::try_new(relation)?,
            note: ShortDescription::try_new(note.unwrap_or_default())?,
        }))
    }
}

/// Destination, metadata, and audit context for all on-demand imports.
#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Defaults to the user's personal space.
    pub space: Option<SpaceName>,
    /// Optional override for the source title.
    pub title: Option<DocumentTitle>,
    pub tags: Vec<String>,
    pub link: Option<ImportLink>,
    pub reason: McpAuditReason,
}

/// Input parameters for an individual email import.
#[derive(Debug, Clone)]
pub struct ImportEmailRequest {
    pub source_id: Uuid,
    pub message: ImapMessageFetchRef,
    pub options: ImportOptions,
    /// Whether to save safe PDF/image attachments into `vault.files` (defaults to `true` if `None`).
    pub save_attachments: Option<bool>,
    /// Optional 0-based attachment indices (matching `GetEmailOutcome.attachments`) to import selectively.
    /// When `Some`, imports only the attachments at those indices (`Some(vec![])` imports none);
    /// when `None`, preserves existing `save_attachments` behavior.
    pub attachment_indices: Option<Vec<usize>>,
}

/// Outcome classification returned by `SourceSyncEngine::import_source_email`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportEmailStatus {
    Created,
    Existing,
    ArchivedSkip,
}

impl ImportEmailStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Existing => "existing",
            Self::ArchivedSkip => "archived_skip",
        }
    }
}

/// Result returned by `SourceSyncEngine::import_source_email`.
#[derive(Debug, Clone, Serialize)]
pub struct ImportEmailOutcome {
    pub outcome: ImportEmailStatus,
    pub document_id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: String,
    pub attachments_saved: u32,
    pub link_added: bool,
}

/// Raw Console and MCP input. Validate after the caller's scope checks.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema), schemars(inline))]
pub struct ImportThreadMessageInput {
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
}

/// A bounded, nonempty thread in first-seen order, with no duplicate messages.
#[derive(Debug, Clone)]
pub struct ThreadMessages(Vec<ImapMessageFetchRef>);

impl ThreadMessages {
    pub fn parse(messages: &[ImportThreadMessageInput]) -> Result<Self, AppError> {
        if !(1..=MAX_THREAD_IMPORT_MESSAGES).contains(&messages.len()) {
            return Err(AppError::BadRequest(format!(
                "Provide between 1 and {MAX_THREAD_IMPORT_MESSAGES} email references."
            )));
        }
        let mut seen = HashMap::with_capacity(messages.len());
        let mut refs = Vec::with_capacity(messages.len());
        for input in messages {
            let message =
                ImapMessageFetchRef::try_new(&input.folder, input.uid, input.uidvalidity)?;
            let key = (message.folder.clone(), message.uid);
            if let Some(previous) = seen.insert(key, message.uidvalidity) {
                if previous != message.uidvalidity {
                    return Err(AppError::BadRequest(format!(
                        "Conflicting uidvalidity for folder {:?} UID {}.",
                        message.folder.as_str(),
                        message.uid
                    )));
                }
                continue;
            }
            refs.push(message);
        }
        Ok(Self(refs))
    }

    pub fn as_slice(&self) -> &[ImapMessageFetchRef] {
        &self.0
    }
}

/// Input parameters for `SourceSyncEngine::import_source_email_thread`.
#[derive(Debug, Clone)]
pub struct ImportEmailThreadRequest {
    pub source_id: Uuid,
    pub messages: ThreadMessages,
    pub options: ImportOptions,
    /// Whether to save safe PDF/image attachments into `vault.files` (defaults to `true` if `None`).
    pub save_attachments: Option<bool>,
}

/// Result returned by `SourceSyncEngine::import_source_email_thread`.
#[derive(Debug, Clone, Serialize)]
pub struct ImportEmailThreadOutcome {
    pub outcome: ImportEmailStatus,
    pub document_id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: String,
    pub attachments_saved: u32,
    pub link_added: bool,
    pub messages_imported: usize,
}

/// Read-only preview returned by `SourceSyncEngine::preview_paperless_document` (zero DB writes).
#[derive(Debug, Clone, Serialize)]
pub struct PaperlessPreviewOutcome {
    pub source_id: Uuid,
    pub source_name: String,
    pub doc_id: u64,
    pub title: String,
    pub correspondent: Option<String>,
    pub document_type: Option<String>,
    pub tags: Vec<String>,
    pub created: Option<DateTime<Utc>>,
    pub archive_serial_number: Option<i64>,
    pub original_file_name: Option<String>,
    pub external_key: String,
    pub external_uri: String,
    pub default_save_pdf: bool,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<Uuid>,
    pub existing_space: Option<String>,
    pub content: String,
    pub content_total_chars: usize,
    pub content_truncated: bool,
}

/// Input parameters for `SourceSyncEngine::import_paperless_document`.
#[derive(Debug, Clone)]
pub struct ImportPaperlessRequest {
    pub source_id: Uuid,
    pub doc_id: u64,
    pub options: ImportOptions,
    pub save_pdf: Option<bool>,
}

/// Result returned by `SourceSyncEngine::import_paperless_document`.
#[derive(Debug, Clone, Serialize)]
pub struct ImportPaperlessOutcome {
    pub outcome: ImportEmailStatus,
    pub document_id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: String,
    pub external_uri: String,
    pub pdf_saved: bool,
    pub attachments_saved: u32,
    pub link_added: bool,
}

/// Result returned by `SourceSyncEngine::dismiss_paperless_document` / `undismiss_paperless_document`.
#[derive(Debug, Clone, Serialize)]
pub struct PaperlessTriageOutcome {
    pub source_id: Uuid,
    pub doc_id: u64,
    pub external_key: String,
    pub import_status: EmailImportStatus,
}

/// Summary of one recently imported email returned by `query_source_import_stats`.
#[derive(Debug, Clone, Serialize)]
pub struct SourceImportedEmailSummary {
    pub id: Uuid,
    pub title: String,
    pub space: String,
    pub updated_at: DateTime<Utc>,
    pub link_count: i64,
}

/// Per-source import counts and recent documents returned by `query_source_import_stats`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SourceImportStats {
    pub imported_count: i64,
    pub recent_imported: Vec<SourceImportedEmailSummary>,
}
