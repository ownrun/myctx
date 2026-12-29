use std::fmt;
use std::time::Duration;

use jiff::Timestamp;
use jiff::civil::Date;
use myctx_types::{
    AuditReason, DocumentTitle, ExternalKey, ImapFolder, ImapUid, ImapUidValidity, LinkRelation,
    PaperlessDocId, RecordPrefix, RecordUuid, ShortDescription, SourceName, SourceUuid, SpaceName,
    Tag, Username,
};
pub use myctx_types::{
    EmailImportStatus as EmailImportStatusWire, ImapTlsMode as ImapTlsModeWire,
    ImportEmailStatus as ImportEmailStatusWire, SourceKind as SourceKindWire,
    SyncMode as SyncModeWire,
};
use serde::{Deserialize, Deserializer, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{deserialize_opt_blank_as_none, deserialize_vec_skip_blank};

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

mod serde_opt_duration_secs {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    #[expect(
        clippy::ref_option,
        reason = "serde `with` attribute passes &Option<T> to serialize"
    )]
    pub fn serialize<S>(value: &Option<Duration>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(duration) => serializer.serialize_some(&duration.as_secs()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Duration>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<u64>::deserialize(deserializer).map(|opt| opt.map(Duration::from_secs))
    }
}

mod serde_opt_zero_as_none {
    use std::fmt;

    use serde::{Deserialize, Deserializer, Serializer};

    #[expect(
        clippy::ref_option,
        reason = "serde `with` attribute passes &Option<T> to serialize"
    )]
    pub fn serialize<S, T>(value: &Option<T>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Copy + Into<u32>,
    {
        serializer.serialize_u32(value.map_or(0, Into::into))
    }

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        D: Deserializer<'de>,
        T: TryFrom<u32>,
        T::Error: fmt::Display,
    {
        let Some(raw) = Option::<u32>::deserialize(deserializer)? else {
            return Ok(None);
        };
        if raw == 0 {
            return Ok(None);
        }
        T::try_from(raw).map(Some).map_err(serde::de::Error::custom)
    }
}

mod serde_opt_blank_as_none {
    use std::fmt;
    use std::str::FromStr;

    use serde::{Deserializer, Serializer};

    #[expect(
        clippy::ref_option,
        reason = "serde `with` attribute passes &Option<T> to serialize"
    )]
    pub fn serialize<S, T>(value: &Option<T>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: AsRef<str>,
    {
        serializer.serialize_str(value.as_ref().map_or("", AsRef::as_ref))
    }

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        D: Deserializer<'de>,
        T: FromStr,
        T::Err: fmt::Display,
    {
        crate::deserialize_opt_blank_as_none(deserializer)
    }
}

pub fn default_imap_port() -> u16 {
    993
}

pub fn default_true() -> bool {
    true
}

pub fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

pub(crate) fn deserialize_opt_iso_date<'de, D>(deserializer: D) -> Result<Option<Date>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Date::strptime("%Y-%m-%d", trimmed)
        .map(Some)
        .map_err(|_not_a_date| serde::de::Error::custom("expected ISO date YYYY-MM-DD"))
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadMessageInput {
    pub folder: ImapFolder,
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SourcePayload {
    #[serde(default)]
    #[zeroize(skip)]
    pub kind: Option<SourceKindWire>,
    #[zeroize(skip)]
    pub name: SourceName,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_imap_port")]
    pub port: u16,
    #[serde(default)]
    #[zeroize(skip)]
    pub tls_mode: ImapTlsModeWire,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default, deserialize_with = "deserialize_vec_skip_blank")]
    #[zeroize(skip)]
    pub folders: Vec<ImapFolder>,
    #[serde(default, deserialize_with = "deserialize_vec_skip_blank")]
    #[zeroize(skip)]
    pub default_tags: Vec<Tag>,
    #[serde(default)]
    pub sender_rules_text: String,
    #[serde(default)]
    pub only_matching_rules: bool,
    #[serde(default = "default_true")]
    pub save_attachments: bool,
    #[serde(default)]
    pub max_initial_messages: Option<u32>,
    #[serde(
        rename = "poll_interval_secs",
        default,
        with = "serde_opt_duration_secs"
    )]
    #[zeroize(skip)]
    pub poll_interval: Option<Duration>,
    #[serde(default)]
    #[zeroize(skip)]
    pub sync_mode: Option<SyncModeWire>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_token: String,
    #[serde(default, deserialize_with = "deserialize_vec_skip_blank")]
    #[zeroize(skip)]
    pub include_tags: Vec<Tag>,
    #[serde(default)]
    pub save_pdf: bool,
}

impl SourcePayload {
    pub fn new(name: SourceName) -> Self {
        Self {
            kind: None,
            name,
            host: String::new(),
            port: default_imap_port(),
            tls_mode: ImapTlsModeWire::Implicit,
            username: String::new(),
            password: String::new(),
            folders: Vec::new(),
            default_tags: Vec::new(),
            sender_rules_text: String::new(),
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: None,
            poll_interval: None,
            sync_mode: None,
            enabled: true,
            base_url: String::new(),
            api_token: String::new(),
            include_tags: Vec::new(),
            save_pdf: false,
        }
    }
}

impl fmt::Debug for SourcePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourcePayload")
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .field("api_token", &"[REDACTED]")
            .field("include_tags", &self.include_tags)
            .field("save_pdf", &self.save_pdf)
            .field("folders", &self.folders)
            .field("default_tags", &self.default_tags)
            .field("sender_rules_text", &self.sender_rules_text)
            .field("only_matching_rules", &self.only_matching_rules)
            .field("save_attachments", &self.save_attachments)
            .field("max_initial_messages", &self.max_initial_messages)
            .field("poll_interval", &self.poll_interval)
            .field("sync_mode", &self.sync_mode)
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailSearchPayload {
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub folder: Option<ImapFolder>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_iso_date")]
    pub since: Option<Date>,
    #[serde(default, deserialize_with = "deserialize_opt_iso_date")]
    pub before: Option<Date>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub unseen_only: bool,
    #[serde(default)]
    pub limit: Option<usize>,
}

impl fmt::Debug for EmailSearchPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailSearchPayload")
            .field("folder", &self.folder)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .field("from", &self.from.as_ref().map(|_| "[REDACTED]"))
            .field("subject", &self.subject.as_ref().map(|_| "[REDACTED]"))
            .field("since", &self.since)
            .field("before", &self.before)
            .field("unseen_only", &self.unseen_only)
            .field("limit", &self.limit)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailPreviewPayload {
    pub folder: ImapFolder,
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
    #[serde(default)]
    pub max_body_chars: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailImportPayload {
    pub folder: ImapFolder,
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub prefix: Option<RecordPrefix>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub title: Option<DocumentTitle>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub save_attachments: Option<bool>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailThreadImportPayload {
    pub messages: Vec<ThreadMessageInput>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub prefix: Option<RecordPrefix>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub title: Option<DocumentTitle>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub save_attachments: Option<bool>,
    #[serde(default)]
    pub link_to_id: Option<RecordUuid>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub link_relation: Option<LinkRelation>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub link_note: Option<ShortDescription>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailFeedPayload {
    #[serde(default)]
    pub source_id: Option<SourceUuid>,
    #[serde(default)]
    pub kind: Option<SourceKindWire>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub folder: Option<ImapFolder>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_iso_date")]
    pub before: Option<Date>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub refresh: bool,
}

impl fmt::Debug for EmailFeedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailFeedPayload")
            .field("source_id", &self.source_id)
            .field("kind", &self.kind)
            .field("folder", &self.folder)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .field("before", &self.before)
            .field("limit", &self.limit)
            .field("refresh", &self.refresh)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperlessPreviewPayload {
    pub doc_id: PaperlessDocId,
    #[serde(default)]
    pub max_body_chars: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperlessImportPayload {
    pub doc_id: PaperlessDocId,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub space: Option<SpaceName>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub prefix: Option<RecordPrefix>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub title: Option<DocumentTitle>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub save_pdf: Option<bool>,
    #[serde(default)]
    pub link_to_id: Option<RecordUuid>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub link_relation: Option<LinkRelation>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub link_note: Option<ShortDescription>,
    #[serde(default, deserialize_with = "deserialize_opt_blank_as_none")]
    pub reason: Option<AuditReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperlessTriagePayload {
    pub doc_id: PaperlessDocId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailTriagePayload {
    pub external_key: ExternalKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailTriageResponse {
    pub source_id: SourceUuid,
    pub external_key: ExternalKey,
    pub import_status: EmailImportStatusWire,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceDefaultsView {
    pub max_initial_messages: u32,
    #[serde(rename = "poll_interval_secs", with = "serde_duration_secs")]
    pub poll_interval: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceView {
    pub id: SourceUuid,
    pub kind: SourceKindWire,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub tls_mode: ImapTlsModeWire,
    pub username: String,
    pub folders: Vec<String>,
    pub default_tags: Vec<String>,
    pub sender_rules_text: String,
    pub only_matching_rules: bool,
    pub save_attachments: bool,
    pub max_initial_messages: u32,
    #[serde(rename = "poll_interval_secs", with = "serde_duration_secs")]
    pub poll_interval: Duration,
    pub sync_mode: SyncModeWire,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_pdf: Option<bool>,
    pub enabled: bool,
    pub last_sync_at: Option<Timestamp>,
    pub last_success_at: Option<Timestamp>,
    pub next_sync_at: Option<Timestamp>,
    pub last_sync_count: i32,
    pub consecutive_errors: i16,
    pub last_error: Option<String>,
}

impl SourceView {
    pub const fn source_kind(&self) -> SourceKindWire {
        self.kind
    }

    pub fn is_paperless(&self) -> bool {
        self.kind == SourceKindWire::Paperless
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceDraftView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<SourceUuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<SourceKindWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_pdf: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_mode: Option<ImapTlsModeWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folders: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_tags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_rules_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only_matching_rules: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_attachments: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_initial_messages: Option<u32>,
    #[serde(
        rename = "poll_interval_secs",
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_duration_secs"
    )]
    pub poll_interval: Option<Duration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<SyncModeWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcesListEnvelope {
    pub sources: Vec<SourceView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftEnvelope {
    pub draft: SourceDraftView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceEnvelope {
    pub source: SourceView,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceToggleResponse {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncOutcomeView {
    pub source_name: String,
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
    pub source: SourceView,
}

/// Union response returned by `POST /api/sources/{id}/test` across IMAP and Paperless connectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SourceTestResponse {
    Paperless(PaperlessTestResponse),
    Imap(ImapTestResponse),
}

impl SourceTestResponse {
    pub fn folders(&self) -> Option<&[String]> {
        match self {
            Self::Imap(res) => Some(&res.folders),
            Self::Paperless(_) => None,
        }
    }

    pub fn paperless(&self) -> Option<&PaperlessTestResponse> {
        match self {
            Self::Paperless(res) => Some(res),
            Self::Imap(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailFeedSourceStatusView {
    pub source_id: SourceUuid,
    pub source_name: String,
    #[serde(default)]
    pub kind: SourceKindWire,
    #[serde(default, with = "serde_opt_blank_as_none")]
    pub folder: Option<ImapFolder>,
    #[serde(default, with = "serde_opt_zero_as_none")]
    pub uidvalidity: Option<ImapUidValidity>,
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
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
    pub folder: ImapFolder,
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
    pub source_id: SourceUuid,
    pub source_name: String,
    #[serde(default)]
    pub kind: SourceKindWire,
    #[serde(default, with = "serde_opt_blank_as_none")]
    pub folder: Option<ImapFolder>,
    #[serde(default, with = "serde_opt_zero_as_none")]
    pub uidvalidity: Option<ImapUidValidity>,
    #[serde(default, with = "serde_opt_zero_as_none")]
    pub uid: Option<ImapUid>,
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
    pub doc_id: Option<PaperlessDocId>,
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
    pub sources: Vec<EmailFeedSourceStatusView>,
    pub counts: EmailFeedCountsView,
    pub messages: Vec<EmailFeedHitView>,
    #[serde(default)]
    pub next_before: Option<Date>,
    pub has_more: bool,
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
    pub source_id: SourceUuid,
    pub source_name: String,
    pub folder: ImapFolder,
    pub uid: ImapUid,
    pub uidvalidity: ImapUidValidity,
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
    pub source_id: SourceUuid,
    pub source_name: String,
    pub doc_id: PaperlessDocId,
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

/// Unified import outcome returned by email, thread, and Paperless import endpoints.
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessTriageResponse {
    pub source_id: SourceUuid,
    pub doc_id: PaperlessDocId,
    pub external_key: ExternalKey,
    pub import_status: EmailImportStatusWire,
}
