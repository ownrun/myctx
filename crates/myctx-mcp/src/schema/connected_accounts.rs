use jiff::Timestamp;
use jiff::civil::Date;
use myctx_database::{ErrorCode, ServiceError};
use myctx_secret::SecretText;
use myctx_types::{
    AccountAccess, ConnectedAccountItem, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind,
    EmailImportStatus, ExternalKey, ImportEmailStatus, MailAddress, MailChangeState, MailSubject,
    MoveAction, RecordUuid, SyncMode, SyncPart,
};
use nutype::nutype;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use strum::IntoStaticStr;

#[derive(Debug, Serialize)]
pub(crate) struct EmailSearchThreadMember {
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
pub(crate) struct ConnectedAccountSearchHit {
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
pub(crate) enum HitDetails {
    Mail(MailHit),
    Scan(ScanHit),
}

#[derive(Debug, Serialize)]
pub(crate) struct MailHit {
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
pub(crate) struct ScanHit {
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

/// An account of the person that `search_passwords` left out, because the assistant may not use it.
#[derive(Debug, Serialize)]
pub(crate) struct NotSearched {
    pub account_id: ConnectedAccountUuid,
    pub account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    pub access: AccountAccess,
    pub message: &'static str,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct GetConnectedItemInput {
    /// From a search.
    pub item: String,
    /// 100..=40000 in all (default 8000, for a thread 40000).
    pub max_text_chars: Option<u32>,
    /// Only for a mail.
    pub thread: Option<bool>,
}

#[derive(Debug, Serialize)]
pub(crate) struct EmailAttachmentSummary {
    /// For `attachment_indices`.
    pub index: usize,
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub importable: bool,
}

/// Without `Debug`, because it has the text of a mail or a scan.
#[derive(Serialize)]
pub(crate) struct GetConnectedItemOutput {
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

/// Without `Debug`, because it has the texts of mails.
#[derive(Serialize)]
pub(crate) struct GetThreadOutput {
    pub account_id: ConnectedAccountUuid,
    pub account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    /// Oldest first.
    pub messages: Vec<ThreadMessage>,
    /// Those that can only be opened one by one.
    pub without_text: Vec<ThreadMessageWithoutText>,
    pub complete: bool,
}

#[derive(Serialize)]
pub(crate) struct ThreadMessage {
    pub item: ConnectedAccountItem,
    pub text: String,
    pub text_truncated: bool,
    pub import_status: EmailImportStatus,
    #[serde(flatten)]
    pub mail: MailItem,
}

#[derive(Debug, Serialize)]
pub(crate) struct ThreadMessageWithoutText {
    pub item: ConnectedAccountItem,
    pub from: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<Timestamp>,
}

/// What only a mail or only a scan has.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum ItemDetails {
    Mail(MailItem),
    Scan(ScanItem),
}

#[derive(Debug, Serialize)]
pub(crate) struct MailItem {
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
pub(crate) struct ScanItem {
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
pub(crate) struct ImportConnectedItemsInput {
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
    pub link_to_id: Option<String>,
    pub link_relation: Option<String>,
    pub link_note: Option<String>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct ImportConnectedItemsOutput {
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
pub(crate) enum ManageConnectedAccountAction {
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
pub(crate) struct ManageConnectedAccountInput {
    pub action: ManageConnectedAccountAction,
    /// Alone for `setup_link`.
    pub account_id: Option<String>,
    pub kind: Option<ConnectorKind>,
    pub name: Option<String>,
    /// No secrets.
    pub host_or_url: Option<String>,
    /// IMAP login, no passwords.
    pub username: Option<String>,
    /// Default `manual`. `auto` only on request.
    pub sync_mode: Option<SyncMode>,
    pub enabled: Option<bool>,
    /// Of one account.
    pub items: Option<Vec<String>>,
    /// dismiss/undismiss.
    pub reason: Option<String>,
}

impl ManageConnectedAccountInput {
    /// Whether it has something that only a link for a new account takes.
    pub fn has_settings(&self) -> bool {
        self.kind.is_some()
            || self.name.is_some()
            || self.host_or_url.is_some()
            || self.username.is_some()
            || self.sync_mode.is_some()
            || self.enabled.is_some()
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManageMailInput {
    pub action: MoveAction,
    /// 1..=100, of one account.
    pub items: Vec<String>,
    pub reason: String,
    pub request_id: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MailResult {
    Kept,
    #[serde(untagged)]
    Changed(MailChangeState),
}

#[derive(Debug, Serialize)]
pub(crate) struct ManageMailOutput {
    /// In the order of `items`.
    pub results: Vec<ManageMailResult>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ManageMailResult {
    pub item: ConnectedAccountItem,
    pub result: MailResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_item: Option<ConnectedAccountItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Without `Debug`, because it has the text of a mail.
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SaveMailDraftInput {
    /// For a new mail, with `to`.
    pub account_id: Option<String>,
    /// Or the mail to answer.
    pub reply_to_item: Option<String>,
    /// Only addresses, no names.
    pub to: Option<Vec<String>>,
    pub cc: Option<Vec<String>>,
    pub subject: Option<String>,
    /// Plain text.
    pub text: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct SaveMailDraftOutput {
    pub account_name: ConnectedAccountName,
    pub folder: SyncPart,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<MailAddress>,
    pub to: Vec<MailAddress>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cc: Vec<MailAddress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<MailSubject>,
    pub result: MailChangeState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SaveConnectedFileInput {
    pub id: String,
    pub account_id: String,
    pub reason: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub(crate) enum ConnectedFileOperation {
    Delete,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManageConnectedFileInput {
    pub action: Option<ConnectedFileOperation>,
    pub items: Option<Vec<String>>,
    pub reason: Option<String>,
    pub request_id: Option<String>,
}

/// It has the token of a draft.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub(crate) struct SetupUrl(SecretText);

#[derive(Debug, Serialize)]
pub(crate) struct ManageConnectedAccountSetupLinkOutput {
    pub action: &'static str,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub url: SetupUrl,
    pub expires_at: Timestamp,
    pub mode: &'static str,
    pub instructions: String,
}

/// The connection works.
#[derive(Debug, Serialize)]
pub(crate) struct ManageConnectedAccountTestOutput {
    pub action: &'static str,
    pub account_id: ConnectedAccountUuid,
    /// All folders of the mailbox.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folders: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_count: Option<u64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct ManageConnectedAccountSyncOutput {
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
pub(crate) struct ManageConnectedAccountTriageOutput {
    pub action: &'static str,
    /// In the order of `items`.
    pub import_statuses: Vec<EmailImportStatus>,
}

/// Parse a strict `YYYY-MM-DD` date filter for IMAP `SINCE` / `BEFORE`.
pub(crate) fn parse_imap_date_filter(raw: &str, field_name: &str) -> Result<Date, ServiceError> {
    let trimmed = raw.trim();
    Date::strptime("%Y-%m-%d", trimmed).map_err(|_not_a_date| {
        ServiceError::tool(
            ErrorCode::InvalidInput,
            format!("Invalid `{field_name}`: expected ISO date `YYYY-MM-DD`."),
        )
    })
}

pub(crate) fn parse_opt_imap_date_filter(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<Date>, ServiceError> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => Ok(Some(parse_imap_date_filter(s, field_name)?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reason_for_skipping_items_is_optional() -> anyhow::Result<()> {
        let mut schema = serde_json::to_value(schemars::schema_for!(ManageConnectedAccountInput))?;
        crate::shorten_schema(&mut schema);
        assert_eq!(schema["required"], serde_json::json!(["action"]));
        assert_eq!(schema["properties"]["reason"]["type"], "string");
        Ok(())
    }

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
