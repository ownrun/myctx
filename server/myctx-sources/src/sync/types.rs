use std::collections::HashMap;
use std::sync::Arc;

use jiff::Timestamp;
use jiff::civil::Date;
use myctx_core::error::AppError;
pub use myctx_core::types::{EmailImportStatus, ImportEmailStatus};
use myctx_types::{
    DocumentTitle, DocumentUuid, ExternalKey, ImapFolder, ImapUid, ImapUidValidity, LinkRelation,
    McpAuditReason, PaperlessDocId, ShortDescription, SourceName, SourceUuid, SpaceName, UserId,
    Username,
};
use serde::{Serialize, Serializer};

use super::SourceSyncEngine;
use crate::email::EmailAttachmentMeta;
use crate::imap::ImapMessageFetchRef;
use crate::store::{SourceAuditActor, SourceKind};

pub const MAX_THREAD_IMPORT_MESSAGES: usize = 25;

#[expect(
    clippy::ref_option,
    reason = "serde `serialize_with` passes &Option<T>"
)]
fn serialize_opt_zero<S, T>(value: &Option<T>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    T: Copy + Into<u32>,
{
    serializer.serialize_u32(value.map_or(0, Into::into))
}

#[expect(
    clippy::ref_option,
    reason = "serde `serialize_with` passes &Option<T>"
)]
fn serialize_opt_empty_str<S, T>(value: &Option<T>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    T: AsRef<str>,
{
    serializer.serialize_str(value.as_ref().map_or("", AsRef::as_ref))
}

/// Runtime handle to enabled external source services (sync engine).
#[derive(Clone)]
pub struct SourcesHandle {
    pub sync: Arc<SourceSyncEngine>,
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
    pub source_id: SourceUuid,
    pub source_name: SourceName,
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
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
    pub folder: ImapFolder,
    pub from: String,
    pub subject: String,
    pub date: Option<Timestamp>,
    pub has_attachments: bool,
    pub external_key: Option<ExternalKey>,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<DocumentUuid>,
    pub existing_space: Option<SpaceName>,
    pub matched: bool,
}

/// Annotated search hit returned by `SourceSyncEngine::search_source_emails`.
#[derive(Debug, Clone, Serialize)]
pub struct SearchEmailHit {
    pub uid: ImapUid,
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
    pub existing_document_id: Option<DocumentUuid>,
    pub existing_space: Option<SpaceName>,
    pub thread_id: Option<String>,
    pub thread_count: usize,
    pub thread_participants: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_messages: Vec<EmailThreadMember>,
}

/// Result returned by `SourceSyncEngine::search_source_emails`.
#[derive(Debug, Clone, Serialize)]
pub struct SearchEmailsOutcome {
    pub source_id: SourceUuid,
    pub source_name: SourceName,
    pub folder: ImapFolder,
    #[serde(serialize_with = "serialize_opt_zero")]
    pub uidvalidity: Option<ImapUidValidity>,
    pub total_matches: usize,
    pub messages: Vec<SearchEmailHit>,
}

/// Request parameters for `SourceSyncEngine::fetch_email_feed` / `fetch_sources_feed`.
#[derive(Clone, Default)]
pub struct EmailFeedRequest {
    pub source_id: Option<SourceUuid>,
    pub kind: Option<SourceKind>,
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
    pub source_id: SourceUuid,
    pub source_name: SourceName,
    pub kind: SourceKind,
    #[serde(serialize_with = "serialize_opt_empty_str")]
    pub folder: Option<ImapFolder>,
    #[serde(serialize_with = "serialize_opt_zero")]
    pub uidvalidity: Option<ImapUidValidity>,
    pub ok: bool,
    pub error: Option<String>,
    pub hit_count: usize,
    pub new_count: usize,
}

impl EmailFeedSourceStatus {
    pub fn ok(
        source_id: SourceUuid,
        source_name: SourceName,
        kind: SourceKind,
        folder: Option<ImapFolder>,
        uidvalidity: Option<ImapUidValidity>,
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
        source_id: SourceUuid,
        source_name: SourceName,
        kind: SourceKind,
        folder: Option<ImapFolder>,
        error: impl Into<String>,
    ) -> Self {
        Self {
            source_id,
            source_name,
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
    pub source_id: SourceUuid,
    pub source_name: SourceName,
    pub kind: SourceKind,
    #[serde(serialize_with = "serialize_opt_empty_str")]
    pub folder: Option<ImapFolder>,
    #[serde(serialize_with = "serialize_opt_zero")]
    pub uidvalidity: Option<ImapUidValidity>,
    #[serde(serialize_with = "serialize_opt_zero")]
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
    pub existing_document_id: Option<DocumentUuid>,
    pub existing_space: Option<SpaceName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_id: Option<PaperlessDocId>,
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
    pub next_before: Option<Date>,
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
    pub source_id: SourceUuid,
    pub source_name: SourceName,
    pub folder: ImapFolder,
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
    pub from: String,
    pub to: Option<String>,
    pub cc: Option<String>,
    pub reply_to: Option<String>,
    pub subject: String,
    pub date: Option<Timestamp>,
    pub message_id: Option<String>,
    pub external_key: ExternalKey,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<DocumentUuid>,
    pub existing_space: Option<SpaceName>,
    pub body: String,
    pub body_total_chars: usize,
    pub body_truncated: bool,
    pub attachments: Vec<EmailAttachmentMeta>,
}

/// A link created alongside an imported document.
#[derive(Debug, Clone)]
pub struct ImportLink {
    pub to_id: DocumentUuid,
    pub relation: LinkRelation,
    pub note: ShortDescription,
}

impl ImportLink {
    pub fn from_parts(
        to_id: Option<DocumentUuid>,
        relation: Option<LinkRelation>,
        note: Option<ShortDescription>,
    ) -> Result<Option<Self>, AppError> {
        let note = note.filter(|n| !n.as_str().is_empty());
        let Some(to_id) = to_id else {
            if relation.is_some() || note.is_some() {
                return Err(AppError::BadRequest(
                    "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                        .to_string(),
                ));
            }
            return Ok(None);
        };
        let relation = match relation {
            Some(relation) => relation,
            None => LinkRelation::try_new("related_to")?,
        };
        Ok(Some(Self {
            to_id,
            relation,
            note: note.unwrap_or_default(),
        }))
    }

    pub fn parse(
        to_id: Option<DocumentUuid>,
        relation: Option<&str>,
        note: Option<&str>,
    ) -> Result<Option<Self>, AppError> {
        if to_id.is_none() {
            if relation.is_some() || note.is_some() {
                return Err(AppError::BadRequest(
                    "`link_relation` and `link_note` are only valid when `link_to_id` is provided."
                        .to_string(),
                ));
            }
            return Ok(None);
        }
        let relation = relation
            .filter(|r| !r.trim().is_empty())
            .map(LinkRelation::try_new)
            .transpose()?;
        let note = note.map(ShortDescription::try_new).transpose()?;
        Self::from_parts(to_id, relation, note)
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
    pub source_id: SourceUuid,
    pub message: ImapMessageFetchRef,
    pub options: ImportOptions,
    /// Whether to save safe PDF/image attachments into `vault.files` (defaults to `true` if `None`).
    pub save_attachments: Option<bool>,
    /// Optional 0-based attachment indices (matching `GetEmailOutcome.attachments`) to import selectively.
    /// When `Some`, imports only the attachments at those indices (`Some(vec![])` imports none);
    /// when `None`, preserves existing `save_attachments` behavior.
    pub attachment_indices: Option<Vec<usize>>,
}

/// Result returned by `SourceSyncEngine::import_source_email`.
#[derive(Debug, Clone, Serialize)]
pub struct ImportEmailOutcome {
    pub outcome: ImportEmailStatus,
    pub document_id: DocumentUuid,
    pub space: SpaceName,
    pub title: String,
    pub external_key: ExternalKey,
    pub attachments_saved: u32,
    pub link_added: bool,
}

/// Typed thread-message reference for `ThreadMessages::from_refs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportThreadMessageInput {
    pub folder: ImapFolder,
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
}

impl From<ImportThreadMessageInput> for ImapMessageFetchRef {
    fn from(input: ImportThreadMessageInput) -> Self {
        Self {
            folder: input.folder,
            uid: input.uid,
            uidvalidity: input.uidvalidity,
        }
    }
}

/// A bounded, nonempty thread in first-seen order, with no duplicate messages.
#[derive(Debug, Clone)]
pub struct ThreadMessages(Vec<ImapMessageFetchRef>);

impl ThreadMessages {
    pub fn from_refs(
        messages: impl IntoIterator<Item = ImapMessageFetchRef>,
    ) -> Result<Self, AppError> {
        let messages: Vec<ImapMessageFetchRef> = messages.into_iter().collect();
        if !(1..=MAX_THREAD_IMPORT_MESSAGES).contains(&messages.len()) {
            return Err(AppError::BadRequest(format!(
                "Provide between 1 and {MAX_THREAD_IMPORT_MESSAGES} email references."
            )));
        }
        let mut seen = HashMap::with_capacity(messages.len());
        let mut refs = Vec::with_capacity(messages.len());
        messages.into_iter().try_for_each(|message| {
            let key = (message.folder.clone(), message.uid);
            if let Some(previous) = seen.insert(key, message.uidvalidity) {
                if previous != message.uidvalidity {
                    return Err(AppError::BadRequest(format!(
                        "Conflicting uidvalidity for folder {:?} UID {}.",
                        message.folder.as_str(),
                        message.uid
                    )));
                }
                return Ok::<_, AppError>(());
            }
            refs.push(message);
            Ok::<_, AppError>(())
        })?;
        Ok(Self(refs))
    }

    pub fn parse(messages: &[ImportThreadMessageInput]) -> Result<Self, AppError> {
        Self::from_refs(messages.iter().cloned().map(ImapMessageFetchRef::from))
    }

    pub fn as_slice(&self) -> &[ImapMessageFetchRef] {
        &self.0
    }
}

/// Input parameters for `SourceSyncEngine::import_source_email_thread`.
#[derive(Debug, Clone)]
pub struct ImportEmailThreadRequest {
    pub source_id: SourceUuid,
    pub messages: ThreadMessages,
    pub options: ImportOptions,
    /// Whether to save safe PDF/image attachments into `vault.files` (defaults to `true` if `None`).
    pub save_attachments: Option<bool>,
}

/// Result returned by `SourceSyncEngine::import_source_email_thread`.
#[derive(Debug, Clone, Serialize)]
pub struct ImportEmailThreadOutcome {
    pub outcome: ImportEmailStatus,
    pub document_id: DocumentUuid,
    pub space: SpaceName,
    pub title: String,
    pub external_key: ExternalKey,
    pub attachments_saved: u32,
    pub link_added: bool,
    pub messages_imported: usize,
}

/// Read-only preview returned by `SourceSyncEngine::preview_paperless_document` (zero DB writes).
#[derive(Debug, Clone, Serialize)]
pub struct PaperlessPreviewOutcome {
    pub source_id: SourceUuid,
    pub source_name: SourceName,
    pub doc_id: PaperlessDocId,
    pub title: String,
    pub correspondent: Option<String>,
    pub document_type: Option<String>,
    pub tags: Vec<String>,
    pub created: Option<Timestamp>,
    pub archive_serial_number: Option<i64>,
    pub original_file_name: Option<String>,
    pub external_key: ExternalKey,
    pub external_uri: String,
    pub default_save_pdf: bool,
    pub import_status: EmailImportStatus,
    pub existing_document_id: Option<DocumentUuid>,
    pub existing_space: Option<SpaceName>,
    pub content: String,
    pub content_total_chars: usize,
    pub content_truncated: bool,
}

/// Input parameters for `SourceSyncEngine::import_paperless_document`.
#[derive(Debug, Clone)]
pub struct ImportPaperlessRequest {
    pub source_id: SourceUuid,
    pub doc_id: PaperlessDocId,
    pub options: ImportOptions,
    pub save_pdf: Option<bool>,
}

/// Result returned by `SourceSyncEngine::import_paperless_document`.
#[derive(Debug, Clone, Serialize)]
pub struct ImportPaperlessOutcome {
    pub outcome: ImportEmailStatus,
    pub document_id: DocumentUuid,
    pub space: SpaceName,
    pub title: String,
    pub external_key: ExternalKey,
    pub external_uri: String,
    pub pdf_saved: bool,
    pub attachments_saved: u32,
    pub link_added: bool,
}

/// Paperless triage response including the original document ID.
#[derive(Debug, Clone, Serialize)]
pub struct PaperlessTriageOutcome {
    pub source_id: SourceUuid,
    pub doc_id: PaperlessDocId,
    pub external_key: ExternalKey,
    pub import_status: EmailImportStatus,
}

/// Summary of one recently imported email returned by `query_source_import_stats`.
#[derive(Debug, Clone, Serialize)]
pub struct SourceImportedEmailSummary {
    pub id: DocumentUuid,
    pub title: String,
    pub space: SpaceName,
    pub updated_at: Timestamp,
    pub link_count: i64,
}

/// Per-source import counts and recent documents returned by `query_source_import_stats`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SourceImportStats {
    pub imported_count: i64,
    pub recent_imported: Vec<SourceImportedEmailSummary>,
}
