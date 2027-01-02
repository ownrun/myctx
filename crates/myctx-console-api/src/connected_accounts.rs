use std::fmt;
use std::time::Duration;

use jiff::Timestamp;
use jiff::civil::Date;
use myctx_types::{
    AccountAccess, AgentId, AuditReason, BitwardenLogin, BitwardenSettings, ConnectedAccountItem,
    ConnectedAccountName, ConnectedAccountUuid, ConnectorSettings, DocumentTitle, ExternalKey,
    ImapFolder, LinkRelation, MailLogin, MailSettings, PaperlessLogin, PaperlessSettings,
    RecordPrefix, RecordUuid, ShortDescription, SpaceName, SyncPart, Username,
};
pub use myctx_types::{
    ConnectorKind as ConnectorKindWire, EmailImportStatus as EmailImportStatusWire,
    ImapTlsMode as ImapTlsModeWire, ImportEmailStatus as ImportEmailStatusWire,
    SyncMode as SyncModeWire,
};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize};

use crate::deserialize_opt_blank_as_none;

mod serde_duration_secs {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u64(value.as_secs())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        u64::deserialize(deserializer).map(Duration::from_secs)
    }
}

pub fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

/// A saved setting that is missing has a default, such as automatic sync for old mailboxes. A form has to send each one,
/// so that nothing is turned on only because it was left out.
fn every_setting<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: DeserializeOwned + Serialize,
    D: Deserializer<'de>,
{
    let sent = serde_json::Map::deserialize(deserializer)?;
    let names: Vec<String> = sent.keys().cloned().collect();
    let settings: T = serde_json::from_value(sent.into()).map_err(D::Error::custom)?;
    let all = serde_json::to_value(&settings).map_err(D::Error::custom)?;
    let complete = all.as_object().is_some_and(|all| {
        all.len() == names.len() && names.iter().all(|name| all.contains_key(name))
    });
    if !complete {
        return Err(D::Error::custom("send every setting, and no others"));
    }
    Ok(settings)
}

/// What a person entered to connect a system, or to change a connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectedAccountPayload {
    pub name: ConnectedAccountName,
    pub enabled: bool,
    /// What assistants may do with it. Only for a new account, which gets the default of its kind without a value.
    pub assistant_access: Option<AccountAccess>,
    pub system: ConnectedAccountForm,
}

/// The new setting of an account, for all assistants without one of their own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountAccessRequest {
    pub access: AccountAccess,
}

/// The new setting of one assistant for an account. Without a value the one of the account counts again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssistantAccountRequest {
    pub access: Option<AccountAccess>,
}

/// The settings and the login of one system. When a connection changes, a login without its secret keeps the saved one.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum ConnectedAccountForm {
    Imap {
        #[serde(deserialize_with = "every_setting")]
        settings: MailSettings,
        login: MailLogin,
    },
    Paperless {
        #[serde(deserialize_with = "every_setting")]
        settings: PaperlessSettings,
        login: PaperlessLogin,
    },
    Bitwarden {
        #[serde(deserialize_with = "every_setting")]
        settings: BitwardenSettings,
        login: BitwardenLogin,
    },
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemSearchPayload {
    #[serde(default)]
    pub connected_account_id: Option<ConnectedAccountUuid>,
    #[serde(default)]
    pub kind: Option<ConnectorKindWire>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub folder: Option<ImapFolder>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub since: Option<Date>,
    #[serde(default)]
    pub before: Option<Date>,
    /// The console filters what it has instead, so that it can count each status.
    #[serde(default)]
    pub status: Option<EmailImportStatusWire>,
    /// [`EmailFeedResponse::next_cursor`] of the page before.
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub refresh: bool,
}

impl fmt::Debug for ItemSearchPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemSearchPayload")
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemPreviewPayload {
    pub item: ConnectedAccountItem,
    #[serde(default)]
    pub max_body_chars: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemImportPayload {
    /// One item, or the mails of one conversation.
    pub items: Vec<ConnectedAccountItem>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub prefix: Option<RecordPrefix>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub title: Option<DocumentTitle>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
    /// The attachments of a mail, or the PDF of Paperless. Without it, the settings of the connected account count.
    #[serde(default)]
    pub save_files: Option<bool>,
    #[serde(default)]
    pub attachment_indices: Option<Vec<usize>>,
    #[serde(default)]
    pub link_to_id: Option<RecordUuid>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub link_relation: Option<LinkRelation>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub link_note: Option<ShortDescription>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

/// Items of one connected account to hide or to show again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemsPayload {
    pub items: Vec<ConnectedAccountItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemsStatusResponse {
    /// In the order of the items.
    pub import_statuses: Vec<EmailImportStatusWire>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedAccountDefaultsView {
    pub max_initial_messages: u32,
    #[serde(rename = "poll_interval_secs", with = "serde_duration_secs")]
    pub poll_interval: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedAccountView {
    pub id: ConnectedAccountUuid,
    pub name: String,
    /// The account at the other system. Empty if its login has none.
    pub username: String,
    pub settings: ConnectorSettings,
    pub enabled: bool,
    pub last_sync_at: Option<Timestamp>,
    pub last_success_at: Option<Timestamp>,
    pub next_sync_at: Option<Timestamp>,
    pub last_sync_count: i32,
    pub consecutive_errors: i16,
    pub last_error: Option<String>,
    pub assistant_access: AccountAccess,
    /// Whether the person has seen the current notice about what assistants can do.
    pub changes_explained: bool,
    /// Every assistant that can have a setting of its own. An app that cannot be identified is not here.
    pub assistants: Vec<AccountAssistantView>,
}

/// An assistant, on the page of a connected account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAssistantView {
    pub id: AgentId,
    pub name: String,
    /// Its own setting. Without one, the setting of the account counts.
    pub access: Option<AccountAccess>,
    /// While it is limited to a selection of records, it sees no account.
    pub selected: bool,
}

impl ConnectedAccountView {
    pub fn kind(&self) -> ConnectorKindWire {
        self.settings.kind()
    }

    pub fn sync_mode(&self) -> SyncModeWire {
        match &self.settings {
            ConnectorSettings::Imap(mail) => mail.sync_mode,
            ConnectorSettings::Paperless(server) => server.sync_mode,
            ConnectorSettings::Bitwarden(_) => SyncModeWire::Manual,
        }
    }

    /// The folders that a mailbox shows.
    pub fn folders(&self) -> &[ImapFolder] {
        match &self.settings {
            ConnectorSettings::Imap(mail) => &mail.folders,
            ConnectorSettings::Paperless(_) | ConnectorSettings::Bitwarden(_) => &[],
        }
    }
}

/// What an assistant filled in for the person, who finishes it. It never has a secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedAccountDraftView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_account_id: Option<ConnectedAccountUuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ConnectorKindWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<SyncModeWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedAccountsListEnvelope {
    pub connected_accounts: Vec<ConnectedAccountView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftEnvelope {
    pub draft: ConnectedAccountDraftView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedAccountEnvelope {
    pub connected_account: ConnectedAccountView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectedAccountToggleResponse {
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImapTestResponse {
    pub folders: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessTestResponse {
    pub ok: bool,
    pub document_count: u64,
    pub tags: Vec<String>,
}

/// The phone shows the same words. Only the person may see them, so there is no `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordRequestView {
    pub words: String,
    pub ends_at: Timestamp,
}

/// What the server knows of a password manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordListView {
    pub items: usize,
    /// Items of a kind that the server cannot read.
    pub unreadable: usize,
    pub read_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordListResponse {
    /// `None` before the person approved it for the first time.
    pub list: Option<PasswordListView>,
}

/// What the person answered on their phone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum PasswordAnswerView {
    Waiting,
    Updated {
        list: PasswordListView,
    },
    Denied,
    /// Nobody can answer any more. The person has to be asked again.
    Gone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOutcomeView {
    pub connected_account_name: String,
    pub owner_role: Username,
    pub fetched_messages: u32,
    pub imported_documents: u32,
    pub attached_files: u32,
    pub skipped_filtered: u32,
    pub skipped_oversized: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncResponse {
    pub outcome: SyncOutcomeView,
    pub connected_account: ConnectedAccountView,
}

/// Union response returned by `POST /api/connected-accounts/{id}/test` for a mailbox or a Paperless server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConnectedAccountTestResponse {
    Paperless(PaperlessTestResponse),
    Imap(ImapTestResponse),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailFeedConnectedAccountStatusView {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: String,
    #[serde(default)]
    pub kind: ConnectorKindWire,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_blank_as_none"
    )]
    pub folder: Option<SyncPart>,
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub hit_count: usize,
    #[serde(default)]
    pub new_count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailFeedCountsView {
    #[serde(default)]
    pub new: usize,
    #[serde(default)]
    pub imported: usize,
    #[serde(default)]
    pub dismissed: usize,
    #[serde(default)]
    pub archived: usize,
    #[serde(default)]
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailThreadMemberView {
    pub item: ConnectedAccountItem,
    pub from: String,
    pub subject: String,
    #[serde(default)]
    pub date: Option<Timestamp>,
    #[serde(default)]
    pub has_attachments: bool,
    #[serde(default)]
    pub external_key: Option<ExternalKey>,
    pub import_status: EmailImportStatusWire,
    #[serde(default)]
    pub existing_document_id: Option<RecordUuid>,
    #[serde(default)]
    pub existing_space: Option<SpaceName>,
    #[serde(default)]
    pub matched: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailFeedHitView {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: String,
    #[serde(default)]
    pub kind: ConnectorKindWire,
    pub item: ConnectedAccountItem,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub date: Option<Timestamp>,
    #[serde(default)]
    pub message_id: Option<String>,
    #[serde(default)]
    pub size_bytes: u32,
    #[serde(default)]
    pub unseen: bool,
    #[serde(default)]
    pub has_attachments: bool,
    #[serde(default)]
    pub external_key: Option<ExternalKey>,
    pub import_status: EmailImportStatusWire,
    #[serde(default)]
    pub existing_document_id: Option<RecordUuid>,
    #[serde(default)]
    pub existing_space: Option<SpaceName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correspondent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paperless_tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_serial_number: Option<i64>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub thread_count: usize,
    #[serde(default)]
    pub thread_participants: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thread_messages: Vec<EmailThreadMemberView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailFeedResponse {
    pub cached: bool,
    pub connected_accounts: Vec<EmailFeedConnectedAccountStatusView>,
    pub counts: EmailFeedCountsView,
    pub messages: Vec<EmailFeedHitView>,
    /// Missing at the end.
    #[serde(default)]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAttachmentMetaView {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub importable: bool,
    #[serde(default)]
    pub is_inline: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetEmailOutcomeView {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: String,
    #[serde(default)]
    pub folder: Option<SyncPart>,
    pub from: String,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub cc: Option<String>,
    #[serde(default)]
    pub reply_to: Option<String>,
    pub subject: String,
    #[serde(default)]
    pub date: Option<Timestamp>,
    #[serde(default)]
    pub message_id: Option<String>,
    pub external_key: ExternalKey,
    pub import_status: EmailImportStatusWire,
    #[serde(default)]
    pub existing_document_id: Option<RecordUuid>,
    #[serde(default)]
    pub existing_space: Option<SpaceName>,
    pub body: String,
    pub body_total_chars: usize,
    pub body_truncated: bool,
    #[serde(default)]
    pub attachments: Vec<EmailAttachmentMetaView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessPreviewOutcomeView {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: String,
    pub title: String,
    #[serde(default)]
    pub correspondent: Option<String>,
    #[serde(default)]
    pub document_type: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub created: Option<Timestamp>,
    #[serde(default)]
    pub archive_serial_number: Option<i64>,
    #[serde(default)]
    pub original_file_name: Option<String>,
    pub external_key: ExternalKey,
    pub external_uri: String,
    #[serde(default)]
    pub default_save_pdf: bool,
    pub import_status: EmailImportStatusWire,
    #[serde(default)]
    pub existing_document_id: Option<RecordUuid>,
    #[serde(default)]
    pub existing_space: Option<SpaceName>,
    pub content: String,
    pub content_total_chars: usize,
    pub content_truncated: bool,
}

/// One item with its text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemPreviewView {
    Imap(GetEmailOutcomeView),
    Paperless(PaperlessPreviewOutcomeView),
}

/// The document of an import, new or saved before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportEmailOutcomeView {
    pub outcome: ImportEmailStatusWire,
    pub document_id: RecordUuid,
    pub space: SpaceName,
    pub title: String,
    pub external_key: ExternalKey,
    #[serde(default)]
    pub attachments_saved: u32,
    /// The files that this import saved.
    #[serde(default)]
    pub file_ids: Vec<RecordUuid>,
    /// Names of the attachments left out, because the person may not add files where the document is.
    #[serde(default)]
    pub attachments_not_allowed: Vec<String>,
    #[serde(default)]
    pub link_added: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages_imported: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdf_saved: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
}
