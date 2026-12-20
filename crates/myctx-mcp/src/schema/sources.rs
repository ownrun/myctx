use chrono::NaiveDate;
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::validated::ImapFolder;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchSourcesInput {
    /// Omit to search all enabled sources.
    pub source_id: Option<String>,
    /// `imap` or `paperless`.
    pub kind: Option<String>,
    pub query: Option<String>,
    /// IMAP only.
    pub folder: Option<String>,
    /// IMAP sender filter.
    pub from: Option<String>,
    /// IMAP `YYYY-MM-DD` (inclusive).
    pub since: Option<String>,
    /// IMAP `YYYY-MM-DD` (exclusive).
    pub before: Option<String>,
    /// `new`, `imported`, `archived`, `dismissed`, `all`.
    pub status: Option<String>,
    /// 1..=30 (default 15).
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct EmailSearchThreadMember {
    pub uid: u32,
    pub uidvalidity: u32,
    pub folder: String,
    pub from: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    pub has_attachments: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    pub import_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_document_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    pub matched: bool,
}

#[derive(Debug, Serialize)]
pub struct SourceSearchHit {
    pub source_id: Uuid,
    pub source_name: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    pub import_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_document_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    // IMAP fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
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
    pub source_id: Uuid,
    pub source_name: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub folder: String,
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub uidvalidity: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub hit_count: usize,
    pub new_count: usize,
}

#[derive(Debug, Serialize)]
pub struct SearchSourcesOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_matches: Option<usize>,
    pub returned: usize,
    pub sources: Vec<SearchSourceStatus>,
    pub documents: Vec<SourceSearchHit>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetSourceDocumentInput {
    pub source_id: String,
    /// Paperless only.
    pub paperless_document_id: Option<u64>,
    /// IMAP only.
    pub folder: Option<String>,
    /// IMAP only.
    pub uid: Option<u32>,
    /// IMAP only.
    pub uidvalidity: Option<u32>,
    /// 100..=40000 (default 8000).
    pub max_body_chars: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct EmailAttachmentSummary {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub importable: bool,
}

#[derive(Debug, Serialize)]
pub struct GetSourceDocumentOutput {
    pub source_id: Uuid,
    pub source_name: String,
    pub kind: &'static str,
    pub external_key: String,
    pub body: String,
    pub body_total_chars: usize,
    pub body_truncated: bool,
    pub import_status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_document_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    // IMAP fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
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
    pub created: Option<String>,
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
#[schemars(inline)]
pub struct ImportThreadMessageInput {
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportSourceDocumentInput {
    pub source_id: String,
    /// Paperless only.
    pub paperless_document_id: Option<u64>,
    /// Single IMAP email.
    pub folder: Option<String>,
    pub uid: Option<u32>,
    pub uidvalidity: Option<u32>,
    /// IMAP thread as one document.
    pub thread_messages: Option<Vec<ImportThreadMessageInput>>,
    pub space: Option<String>,
    pub title: Option<String>,
    pub tags: Option<Vec<String>>,
    /// Save attachments/PDF.
    pub save_attachments: Option<bool>,
    /// Optional target document to link.
    pub link_to_id: Option<String>,
    pub link_relation: Option<String>,
    pub link_note: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ImportSourceDocumentOutput {
    pub kind: &'static str,
    pub outcome: &'static str,
    pub document_id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdf_saved: Option<bool>,
    pub attachments_saved: u32,
    pub link_added: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub messages_imported: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ManageSourceAction {
    SetupLink,
    Sync,
    Update,
    Dismiss,
    Undismiss,
}

impl ManageSourceAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SetupLink => "setup_link",
            Self::Sync => "sync",
            Self::Update => "update",
            Self::Dismiss => "dismiss",
            Self::Undismiss => "undismiss",
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageSourceInput {
    pub action: ManageSourceAction,
    /// Optional for `setup_link`; required otherwise.
    pub source_id: Option<String>,
    /// `imap` or `paperless` (`setup_link`).
    pub kind: Option<String>,
    pub name: Option<String>,
    /// IMAP host or Paperless URL (`setup_link`; no secrets).
    pub host_or_url: Option<String>,
    /// IMAP login (`setup_link`; never passwords).
    pub username: Option<String>,
    /// `manual` (default: triage in Feed) or `auto` (auto-imports all emails straight to Documents; only set if user explicitly asks).
    pub sync_mode: Option<String>,
    pub enabled: Option<bool>,
    /// Feed item key (`dismiss`/`undismiss`).
    pub external_key: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceSetupLinkOutput {
    pub action: &'static str,
    pub url: String,
    pub expires_at: String,
    pub mode: &'static str,
    pub instructions: String,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceSyncOutput {
    pub action: &'static str,
    pub source_id: Uuid,
    pub source_name: String,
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
    pub source_id: Uuid,
    pub kind: &'static str,
    pub name: String,
    pub sync_mode: &'static str,
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct ManageSourceTriageOutput {
    pub action: &'static str,
    pub source_id: Uuid,
    pub external_key: String,
    pub import_status: &'static str,
}

/// Parse a strict `YYYY-MM-DD` date filter for IMAP `SINCE` / `BEFORE`.
pub fn parse_imap_date_filter(raw: &str, field_name: &str) -> Result<NaiveDate, AppError> {
    let trimmed = raw.trim();
    NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").map_err(|_| {
        AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Invalid `{field_name}`: expected ISO date `YYYY-MM-DD`."),
        )
    })
}

pub fn parse_opt_imap_date_filter(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<NaiveDate>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => Ok(Some(parse_imap_date_filter(s, field_name)?)),
    }
}

/// Validate an IMAP folder name (1..=200 chars, no control characters or CRLF).
pub fn validate_imap_folder(raw: &str) -> Result<String, AppError> {
    ImapFolder::try_new(raw)
        .map(ImapFolder::into_inner)
        .map_err(AppError::from)
}

/// Parse optional `search_emails.status` filter (`"all"`, `"new"`, `"imported"`, `"archived"`, `"dismissed"`).
pub fn parse_email_status_filter(
    raw: Option<&str>,
) -> Result<Option<myctx_sources::EmailImportStatus>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "all" => Ok(None),
        "new" => Ok(Some(myctx_sources::EmailImportStatus::New)),
        "imported" => Ok(Some(myctx_sources::EmailImportStatus::Imported)),
        "archived" => Ok(Some(myctx_sources::EmailImportStatus::Archived)),
        "dismissed" => Ok(Some(myctx_sources::EmailImportStatus::Dismissed)),
        other => Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "Invalid `status` {other:?}: expected one of `all`, `new`, `imported`, `archived`, or `dismissed`."
            ),
        )),
    }
}

/// Validate an optional IMAP search filter term (rejects CRLF/NUL/control chars and overlong inputs).
pub fn validate_imap_search_term(
    raw: Option<&str>,
    field_name: &str,
    max_chars: usize,
) -> Result<Option<String>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!(
                "Invalid `{field_name}`: control characters (including CR/LF) are not allowed."
            ),
        ));
    }
    if trimmed.chars().count() > max_chars {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("`{field_name}` exceeds maximum length of {max_chars} characters."),
        ));
    }
    Ok(Some(trimmed.to_string()))
}
