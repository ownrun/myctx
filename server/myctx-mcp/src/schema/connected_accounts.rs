use jiff::Timestamp;
use jiff::civil::Date;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_secret::SecretText;
use myctx_types::{
    AccountAccess, ConnectedAccountItem, ConnectedAccountName, ConnectedAccountStatusFilter,
    ConnectedAccountUuid, ConnectorKind, EmailImportStatus, ExternalKey, ImportEmailStatus,
    RecordUuid, SyncMode, SyncPart,
};
use nutype::nutype;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use strum::IntoStaticStr;

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchAccountItemsInput {
    /// Default all.
    pub account_id: Option<String>,
    pub kind: Option<ConnectorKind>,
    pub query: Option<String>,
    /// IMAP only.
    pub folder: Option<String>,
    pub from: Option<String>,
    /// IMAP date, inclusive.
    pub since: Option<String>,
    /// Exclusive.
    pub before: Option<String>,
    pub status: Option<ConnectedAccountStatusFilter>,
    /// `next_cursor`, with the same inputs.
    pub cursor: Option<String>,
    /// 1..=30 (default 15).
    pub limit: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct EmailSearchThreadMember {
    pub item: ConnectedAccountItem,
    pub from: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<Timestamp>,
    pub has_attachments: bool,
    pub import_status: EmailImportStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_document_id: Option<RecordUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    pub matched: bool,
}

#[derive(Debug, Serialize)]
pub struct ConnectedAccountSearchHit {
    pub account_id: ConnectedAccountUuid,
    pub account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    pub item: ConnectedAccountItem,
    pub import_status: EmailImportStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_document_id: Option<RecordUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<Timestamp>,
    #[serde(flatten)]
    pub details: HitDetails,
}

/// What only a mail or only a scan has.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum HitDetails {
    Mail(MailHit),
    Scan(ScanHit),
}

#[derive(Debug, Serialize)]
pub struct MailHit {
    pub from: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub size_bytes: u32,
    pub unseen: bool,
    pub has_attachments: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub thread_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_participants: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub thread_messages: Vec<EmailSearchThreadMember>,
}

#[derive(Debug, Serialize)]
pub struct ScanHit {
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correspondent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
    pub paperless_tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    pub external_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_serial_number: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct SearchConnectedAccountStatus {
    pub account_id: ConnectedAccountUuid,
    pub account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<SyncPart>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub hit_count: usize,
    pub new_count: usize,
}

#[derive(Debug, Serialize)]
pub struct SearchAccountItemsOutput {
    pub connected_accounts: Vec<SearchConnectedAccountStatus>,
    /// Can be empty although there is a next page, because of `status`.
    pub items: Vec<ConnectedAccountSearchHit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_searched: Vec<NotSearched>,
}

/// An account of the person that a search left out, because the assistant may not use it.
#[derive(Debug, Serialize)]
pub struct NotSearched {
    pub account_id: ConnectedAccountUuid,
    pub account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    pub access: AccountAccess,
    pub message: &'static str,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetAccountItemInput {
    /// From a search.
    pub item: String,
    /// 100..=40000 (default 8000).
    pub max_text_chars: Option<u32>,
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
pub struct GetAccountItemOutput {
    pub account_id: ConnectedAccountUuid,
    pub account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    pub text: String,
    pub text_total_chars: usize,
    pub text_truncated: bool,
    pub import_status: EmailImportStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_document_id: Option<RecordUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_space: Option<String>,
    #[serde(flatten)]
    pub details: ItemDetails,
}

/// What only a mail or only a scan has.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum ItemDetails {
    Mail(MailItem),
    Scan(ScanItem),
}

#[derive(Debug, Serialize)]
pub struct MailItem {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<SyncPart>,
    pub from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub attachments: Vec<EmailAttachmentSummary>,
}

#[derive(Debug, Serialize)]
pub struct ScanItem {
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correspondent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_serial_number: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    pub external_uri: String,
    pub default_save_files: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportAccountItemsInput {
    /// One, or the mails of one thread as one document (max 25).
    pub items: Vec<String>,
    pub space: Option<String>,
    pub prefix: Option<String>,
    pub title: Option<String>,
    pub tags: Option<Vec<String>>,
    /// Attachments, or the PDF of Paperless.
    pub save_files: Option<bool>,
    /// Only these, by `index`, of one mail.
    pub attachment_indices: Option<Vec<usize>>,
    /// Document to link.
    pub link_to_id: Option<String>,
    pub link_relation: Option<String>,
    pub link_note: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ImportAccountItemsOutput {
    pub kind: ConnectorKind,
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
pub enum ManageConnectedAccountAction {
    SetupLink,
    Sync,
    Test,
    Dismiss,
    Undismiss,
}

impl ManageConnectedAccountAction {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManageConnectedAccountInput {
    pub action: ManageConnectedAccountAction,
    /// Not for `dismiss` and `undismiss`. `setup_link` takes nothing else with it.
    pub account_id: Option<String>,
    pub kind: Option<ConnectorKind>,
    pub name: Option<String>,
    /// No secrets.
    pub host_or_url: Option<String>,
    /// IMAP login, no passwords.
    pub username: Option<String>,
    /// Default `manual` (Feed triage); set `auto` only if user asks.
    pub sync_mode: Option<SyncMode>,
    pub enabled: Option<bool>,
    /// To dismiss or undismiss, of one connected account.
    pub items: Option<Vec<String>>,
}

/// It has the token of a draft.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub struct SetupUrl(SecretText);

#[derive(Debug, Serialize)]
pub struct ManageConnectedAccountSetupLinkOutput {
    pub action: &'static str,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub url: SetupUrl,
    pub expires_at: Timestamp,
    pub mode: &'static str,
    pub instructions: String,
}

/// The connection works.
#[derive(Debug, Serialize)]
pub struct ManageConnectedAccountTestOutput {
    pub action: &'static str,
    pub account_id: ConnectedAccountUuid,
    /// All folders of the mailbox.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folders: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_count: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ManageConnectedAccountSyncOutput {
    pub action: &'static str,
    pub account_id: ConnectedAccountUuid,
    pub account_name: ConnectedAccountName,
    pub target_space: String,
    pub fetched_messages: u32,
    pub imported_documents: u32,
    pub attached_files: u32,
    pub skipped_filtered: u32,
    pub skipped_oversized: u32,
}

#[derive(Debug, Serialize)]
pub struct ManageConnectedAccountTriageOutput {
    pub action: &'static str,
    /// In the order of `items`.
    pub import_statuses: Vec<EmailImportStatus>,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_answer_shows_a_setup_link() -> anyhow::Result<()> {
        let output = ManageConnectedAccountSetupLinkOutput {
            action: "create_setup_link",
            url: SetupUrl::new("https://example.com/?draft=secret".into()),
            expires_at: Timestamp::UNIX_EPOCH,
            mode: "create",
            instructions: "Share this link with the user.".to_owned(),
        };
        let text = format!("{output:?}");
        assert!(!text.contains("secret"), "{text}");
        let json = serde_json::to_value(&output)?;
        assert_eq!(json["url"], "https://example.com/?draft=secret");
        Ok(())
    }
}
