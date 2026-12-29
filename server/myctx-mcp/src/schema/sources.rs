use jiff::Timestamp;
use jiff::civil::Date;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_types::{
    EmailImportStatus, ExternalKey, ImapFolder, ImapUid, ImapUidValidity, ImportEmailStatus,
    RecordUuid, SourceKind, SourceName, SourceStatusFilter, SourceUuid, SyncMode,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use strum::IntoStaticStr;

// Raw MCP thread-message reference. Validated after caller scope checks.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(inline)]
pub struct ImportThreadMessageInput {
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchSourcesInput {
    /// Default all.
    pub source_id: Option<String>,
    pub kind: Option<SourceKind>,
    pub query: Option<String>,
    /// IMAP only.
    pub folder: Option<String>,
    pub from: Option<String>,
    /// IMAP date, inclusive.
    pub since: Option<String>,
    /// Exclusive.
    pub before: Option<String>,
    /// `next_before_uid`, with `source_id`.
    pub before_uid: Option<ImapUid>,
    pub status: Option<SourceStatusFilter>,
    /// 1..=30 (default 15).
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct EmailSearchThreadMember {
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
    pub folder: ImapFolder,
    pub from: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<Timestamp>,
    pub has_attachments: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<ExternalKey>,
    pub import_status: EmailImportStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_document_id: Option<RecordUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    pub matched: bool,
}

#[derive(Debug, Serialize)]
pub struct SourceSearchHit {
    pub source_id: SourceUuid,
    pub source_name: SourceName,
    pub kind: SourceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<ExternalKey>,
    pub import_status: EmailImportStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_document_id: Option<RecordUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<Timestamp>,
    // IMAP fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<ImapFolder>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<ImapUidValidity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<ImapUid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unseen: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_attachments: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_count: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_participants: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_messages: Vec<EmailSearchThreadMember>,
    // Paperless fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paperless_document_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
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
}

#[derive(Debug, Serialize)]
pub struct SearchSourceStatus {
    pub source_id: SourceUuid,
    pub source_name: SourceName,
    pub kind: SourceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<ImapFolder>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<ImapUidValidity>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub hit_count: usize,
    pub new_count: usize,
}

#[derive(Debug, Serialize)]
pub struct SearchSourcesOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<SourceUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_name: Option<SourceName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<ImapFolder>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<ImapUidValidity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_matches: Option<usize>,
    pub returned: usize,
    /// There is more, maybe also when `status` leaves nothing of this page.
    pub has_more: bool,
    /// Only with the `source_id` of a mailbox.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_before_uid: Option<ImapUid>,
    pub sources: Vec<SearchSourceStatus>,
    pub documents: Vec<SourceSearchHit>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetSourceDocumentInput {
    pub source_id: String,
    pub paperless_document_id: Option<u64>,
    pub folder: Option<String>,
    pub uid: Option<u32>,
    pub uidvalidity: Option<u32>,
    /// 100..=40000 (default 8000).
    pub max_body_chars: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct EmailAttachmentSummary {
    /// For `attachment_indices`.
    pub index: usize,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub importable: bool,
}

#[derive(Debug, Serialize)]
pub struct GetSourceDocumentOutput {
    pub source_id: SourceUuid,
    pub source_name: SourceName,
    pub kind: SourceKind,
    pub external_key: ExternalKey,
    pub body: String,
    pub body_total_chars: usize,
    pub body_truncated: bool,
    pub import_status: EmailImportStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_document_id: Option<RecordUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    // IMAP fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<ImapFolder>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<ImapUid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<ImapUidValidity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<EmailAttachmentSummary>>,
    // Paperless fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paperless_document_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correspondent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_serial_number: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_save_pdf: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportSourceDocumentInput {
    pub source_id: String,
    pub paperless_document_id: Option<u64>,
    pub folder: Option<String>,
    pub uid: Option<u32>,
    pub uidvalidity: Option<u32>,
    /// IMAP thread as one document.
    pub thread_messages: Option<Vec<ImportThreadMessageInput>>,
    pub space: Option<String>,
    pub prefix: Option<String>,
    pub title: Option<String>,
    pub tags: Option<Vec<String>>,
    pub save_attachments: Option<bool>,
    /// Only these, by `index`. Not with `thread_messages`.
    pub attachment_indices: Option<Vec<usize>>,
    /// Document to link.
    pub link_to_id: Option<String>,
    pub link_relation: Option<String>,
    pub link_note: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ImportSourceDocumentOutput {
    pub kind: SourceKind,
    pub outcome: ImportEmailStatus,
    pub id: RecordUuid,
    pub space: String,
    pub title: String,
    pub external_key: ExternalKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdf_saved: Option<bool>,
    pub file_ids: Vec<RecordUuid>,
    /// Names of the attachments left out, because the assistant may not add files there.
    pub attachments_not_allowed: Vec<String>,
    pub link_added: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub messages_imported: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema, IntoStaticStr)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
#[schemars(inline)]
pub enum ManageSourceAction {
    SetupLink,
    Sync,
    Test,
    Update,
    Dismiss,
    Undismiss,
}

impl ManageSourceAction {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageSourceInput {
    pub action: ManageSourceAction,
    /// Optional for `setup_link`; required otherwise.
    pub source_id: Option<String>,
    pub kind: Option<SourceKind>,
    pub name: Option<String>,
    /// No secrets.
    pub host_or_url: Option<String>,
    /// IMAP login, no passwords.
    pub username: Option<String>,
    /// Default `manual` (Feed triage); set `auto` only if user asks.
    pub sync_mode: Option<SyncMode>,
    pub enabled: Option<bool>,
    /// Feed item key.
    pub external_key: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceSetupLinkOutput {
    pub action: &'static str,
    pub url: String,
    pub expires_at: Timestamp,
    pub mode: &'static str,
    pub instructions: String,
}

/// The connection works.
#[derive(Debug, Serialize)]
pub struct ManageSourceTestOutput {
    pub action: &'static str,
    pub source_id: SourceUuid,
    /// All folders of the mailbox.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folders: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_count: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceSyncOutput {
    pub action: &'static str,
    pub source_id: SourceUuid,
    pub source_name: SourceName,
    pub target_space: String,
    pub fetched_messages: u32,
    pub imported_documents: u32,
    pub attached_files: u32,
    pub skipped_filtered: u32,
    pub skipped_oversized: u32,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceUpdateOutput {
    pub action: &'static str,
    pub source_id: SourceUuid,
    pub kind: SourceKind,
    pub name: SourceName,
    pub sync_mode: SyncMode,
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceTriageOutput {
    pub action: &'static str,
    pub source_id: SourceUuid,
    pub external_key: ExternalKey,
    pub import_status: EmailImportStatus,
}

/// Parse a strict `YYYY-MM-DD` date filter for IMAP `SINCE` / `BEFORE`.
pub fn parse_imap_date_filter(raw: &str, field_name: &str) -> Result<Date, ServiceError> {
    let trimmed = raw.trim();
    Date::strptime("%Y-%m-%d", trimmed).map_err(|_not_a_date| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("Invalid `{field_name}`: expected ISO date `YYYY-MM-DD`."),
        )
    })
}

pub fn parse_opt_imap_date_filter(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<Date>, ServiceError> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => Ok(Some(parse_imap_date_filter(s, field_name)?)),
    }
}

/// Validate an optional IMAP search filter term (rejects CRLF/NUL/control chars and overlong inputs).
pub fn validate_imap_search_term(
    raw: Option<&str>,
    field_name: &str,
    max_chars: usize,
) -> Result<Option<String>, ServiceError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!(
                "Invalid `{field_name}`: control characters (including CR/LF) are not allowed."
            ),
        ));
    }
    if trimmed.chars().count() > max_chars {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("`{field_name}` exceeds maximum length of {max_chars} characters."),
        ));
    }
    Ok(Some(trimmed.to_string()))
}
