use std::fmt;

use chrono::NaiveDate;
use myctx_core::config::Config;
use myctx_core::error::AppError;
use myctx_core::validated::{
    DocumentTitle, ImapFolder, MAX_DOCUMENT_TAGS, McpAuditReason, SpaceName, Tag,
};
use myctx_sources::ImapMessageFetchRef;
use myctx_sources::crypto::{ImapCredentials, PaperlessCredentials};
use myctx_sources::imap::ImapSearchRequest;
use myctx_sources::store::{
    ImapSourceConfig, ImapTlsMode, PaperlessSourceConfig, SourceConfig, SourceKind, SyncMode,
    parse_sender_rules_lines, validate_paperless_doc_id, validate_source_name,
};
use myctx_sources::sync::{
    EmailFeedRequest, ImportEmailRequest, ImportEmailThreadRequest, ImportLink, ImportOptions,
    ImportPaperlessRequest, ImportThreadMessageInput, ThreadMessages,
};
use serde::{Deserialize, Deserializer};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SourcePayload {
    #[serde(default)]
    kind: Option<String>,
    name: String,
    #[serde(default)]
    host: String,
    #[serde(default = "default_imap_port")]
    port: u16,
    #[serde(default)]
    tls_mode: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    folders: Vec<String>,
    #[serde(default)]
    default_tags: Vec<String>,
    #[serde(default)]
    sender_rules_text: String,
    #[serde(default)]
    only_matching_rules: bool,
    #[serde(default = "default_true")]
    save_attachments: bool,
    #[serde(default)]
    max_initial_messages: Option<u32>,
    #[serde(default)]
    poll_interval_secs: Option<u64>,
    #[serde(default)]
    pub sync_mode: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    api_token: String,
    #[serde(default)]
    include_tags: Vec<String>,
    #[serde(default)]
    save_pdf: bool,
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
            .field("poll_interval_secs", &self.poll_interval_secs)
            .field("sync_mode", &self.sync_mode)
            .field("enabled", &self.enabled)
            .finish()
    }
}

fn default_imap_port() -> u16 {
    993
}

fn default_true() -> bool {
    true
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

const MAX_EMAIL_SEARCH_TERM_CHARS: usize = 200;
const DEFAULT_EMAIL_SEARCH_LIMIT: usize = 20;
const MAX_EMAIL_SEARCH_LIMIT: usize = 50;
const DEFAULT_EMAIL_FEED_LIMIT: usize = 30;
const MAX_EMAIL_FEED_LIMIT: usize = 100;
const DEFAULT_EMAIL_PREVIEW_BODY_CHARS: usize = 20_000;
const MIN_EMAIL_PREVIEW_BODY_CHARS: usize = 100;
const MAX_EMAIL_PREVIEW_BODY_CHARS: usize = 50_000;
const MAX_EMAIL_IMPORT_ATTACHMENT_INDICES: usize = 64;
const DEFAULT_EMAIL_IMPORT_REASON: &str = "Selective email import via web console";
const DEFAULT_EMAIL_THREAD_IMPORT_REASON: &str = "Email thread import via web console";

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EmailSearchPayload {
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    before: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    unseen_only: bool,
    #[serde(default)]
    limit: Option<usize>,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailPreviewPayload {
    folder: String,
    uid: u32,
    uidvalidity: u32,
    #[serde(default)]
    max_body_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailImportPayload {
    folder: String,
    uid: u32,
    uidvalidity: u32,
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default)]
    save_attachments: Option<bool>,
    #[serde(default)]
    attachment_indices: Option<Vec<usize>>,
    #[serde(default)]
    link_to_id: Option<Uuid>,
    #[serde(default)]
    link_relation: Option<String>,
    #[serde(default)]
    link_note: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailThreadImportPayload {
    messages: Vec<ImportThreadMessageInput>,
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default)]
    save_attachments: Option<bool>,
    #[serde(default)]
    link_to_id: Option<Uuid>,
    #[serde(default)]
    link_relation: Option<String>,
    #[serde(default)]
    link_note: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct EmailFeedPayload {
    #[serde(default)]
    source_id: Option<Uuid>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    before: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    refresh: bool,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperlessPreviewPayload {
    doc_id: u64,
    #[serde(default)]
    max_body_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperlessImportPayload {
    doc_id: u64,
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default)]
    save_pdf: Option<bool>,
    #[serde(default)]
    link_to_id: Option<Uuid>,
    #[serde(default)]
    link_relation: Option<String>,
    #[serde(default)]
    link_note: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperlessTriagePayload {
    pub doc_id: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailTriagePayload {
    pub external_key: String,
}

fn validate_email_folder(raw: &str) -> Result<String, AppError> {
    ImapFolder::try_new(raw)
        .map(ImapFolder::into_inner)
        .map_err(AppError::from)
}

fn validate_email_search_term(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<String>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(AppError::BadRequest(format!(
            "Invalid `{field_name}`: control characters (including CR/LF) are not allowed."
        )));
    }
    if trimmed.chars().count() > MAX_EMAIL_SEARCH_TERM_CHARS {
        return Err(AppError::BadRequest(format!(
            "`{field_name}` exceeds maximum length of {MAX_EMAIL_SEARCH_TERM_CHARS} characters."
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_opt_iso_date(raw: Option<&str>, field_name: &str) -> Result<Option<NaiveDate>, AppError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
        .map(Some)
        .map_err(|_| {
            AppError::BadRequest(format!(
                "Invalid `{field_name}`: expected ISO date `YYYY-MM-DD`."
            ))
        })
}

pub fn parse_email_search_payload(
    payload: &EmailSearchPayload,
) -> Result<ImapSearchRequest, AppError> {
    let folder = match payload.folder.as_deref() {
        Some(raw) if !raw.trim().is_empty() => validate_email_folder(raw)?,
        _ => String::new(),
    };
    let query = validate_email_search_term(payload.query.as_deref(), "query")?;
    let from = validate_email_search_term(payload.from.as_deref(), "from")?;
    let subject = validate_email_search_term(payload.subject.as_deref(), "subject")?;
    let since = parse_opt_iso_date(payload.since.as_deref(), "since")?;
    let before = parse_opt_iso_date(payload.before.as_deref(), "before")?;
    if let (Some(s), Some(b)) = (since, before)
        && s >= b
    {
        return Err(AppError::BadRequest(
            "`since` must be earlier than `before`.".to_string(),
        ));
    }
    let limit = payload
        .limit
        .unwrap_or(DEFAULT_EMAIL_SEARCH_LIMIT)
        .clamp(1, MAX_EMAIL_SEARCH_LIMIT);

    Ok(ImapSearchRequest {
        folder,
        query,
        from,
        subject,
        since,
        before,
        unseen_only: payload.unseen_only,
        limit,
    })
}

pub fn parse_email_feed_payload(payload: &EmailFeedPayload) -> Result<EmailFeedRequest, AppError> {
    let kind = match payload
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(SourceKind::parse_user_input(raw)?),
        None => None,
    };
    let folder = match payload.folder.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_email_folder(raw)?),
        _ => None,
    };
    let query = validate_email_search_term(payload.query.as_deref(), "query")?;
    let before = parse_opt_iso_date(payload.before.as_deref(), "before")?;
    let limit = payload
        .limit
        .unwrap_or(DEFAULT_EMAIL_FEED_LIMIT)
        .clamp(1, MAX_EMAIL_FEED_LIMIT);

    Ok(EmailFeedRequest {
        source_id: payload.source_id,
        kind,
        folder,
        query,
        from: None,
        subject: None,
        since: None,
        before,
        unseen_only: false,
        limit,
        refresh: payload.refresh,
    })
}

pub fn parse_email_preview_payload(
    payload: &EmailPreviewPayload,
) -> Result<(ImapMessageFetchRef, usize), AppError> {
    let message = ImapMessageFetchRef::try_new(&payload.folder, payload.uid, payload.uidvalidity)?;
    let max_body_chars = preview_limit(payload.max_body_chars);
    Ok((message, max_body_chars))
}

fn nonblank(value: Option<&str>) -> Option<&str> {
    value.filter(|s| !s.trim().is_empty())
}

fn parse_import_options(
    space: Option<&str>,
    title: Option<&str>,
    tags: &[String],
    link_to_id: Option<Uuid>,
    link_relation: Option<&str>,
    link_note: Option<&str>,
    reason: &str,
) -> Result<ImportOptions, AppError> {
    Ok(ImportOptions {
        space: SpaceName::try_optional(space)?,
        title: nonblank(title).map(DocumentTitle::try_new).transpose()?,
        tags: Tag::normalize_list(tags, MAX_DOCUMENT_TAGS)?,
        link: ImportLink::parse(link_to_id, nonblank(link_relation), nonblank(link_note))?,
        reason: McpAuditReason::try_new(reason)?,
    })
}

fn normalize_email_import_attachment_indices(indices: &[usize]) -> Result<Vec<usize>, AppError> {
    if indices.len() > MAX_EMAIL_IMPORT_ATTACHMENT_INDICES {
        return Err(AppError::BadRequest(format!(
            "Too many `attachment_indices`: maximum is {MAX_EMAIL_IMPORT_ATTACHMENT_INDICES}."
        )));
    }
    let mut out = indices.to_vec();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

pub fn parse_email_import_payload(
    source_id: Uuid,
    payload: &EmailImportPayload,
) -> Result<ImportEmailRequest, AppError> {
    let message = ImapMessageFetchRef::try_new(&payload.folder, payload.uid, payload.uidvalidity)?;
    let attachment_indices = payload
        .attachment_indices
        .as_deref()
        .map(normalize_email_import_attachment_indices)
        .transpose()?;

    let options = parse_import_options(
        payload.space.as_deref(),
        payload.title.as_deref(),
        &payload.tags,
        payload.link_to_id,
        payload.link_relation.as_deref(),
        payload.link_note.as_deref(),
        nonblank(payload.reason.as_deref()).unwrap_or(DEFAULT_EMAIL_IMPORT_REASON),
    )?;

    Ok(ImportEmailRequest {
        source_id,
        message,
        options,
        save_attachments: payload.save_attachments,
        attachment_indices,
    })
}

pub fn parse_email_thread_import_payload(
    source_id: Uuid,
    payload: &EmailThreadImportPayload,
) -> Result<ImportEmailThreadRequest, AppError> {
    let messages = ThreadMessages::parse(&payload.messages)?;

    let options = parse_import_options(
        payload.space.as_deref(),
        payload.title.as_deref(),
        &payload.tags,
        payload.link_to_id,
        payload.link_relation.as_deref(),
        payload.link_note.as_deref(),
        nonblank(payload.reason.as_deref()).unwrap_or(DEFAULT_EMAIL_THREAD_IMPORT_REASON),
    )?;

    Ok(ImportEmailThreadRequest {
        source_id,
        messages,
        options,
        save_attachments: payload.save_attachments,
    })
}

pub fn parse_paperless_import_payload(
    source_id: Uuid,
    payload: &PaperlessImportPayload,
) -> Result<ImportPaperlessRequest, AppError> {
    validate_paperless_doc_id(payload.doc_id)?;

    let options = parse_import_options(
        payload.space.as_deref(),
        payload.title.as_deref(),
        &payload.tags,
        payload.link_to_id,
        payload.link_relation.as_deref(),
        payload.link_note.as_deref(),
        nonblank(payload.reason.as_deref()).unwrap_or("Selective Paperless import via web console"),
    )?;

    Ok(ImportPaperlessRequest {
        source_id,
        doc_id: payload.doc_id,
        options,
        save_pdf: payload.save_pdf,
    })
}

pub enum ParsedSourceCredentials {
    Imap(ImapCredentials),
    Paperless(PaperlessCredentials),
}

pub struct ParsedSourcePayload {
    pub name: String,
    pub config: SourceConfig,
    pub credentials: Option<ParsedSourceCredentials>,
    pub enabled: bool,
}

pub fn parse_source_payload(
    payload: &SourcePayload,
    config: &Config,
    require_secret: bool,
    default_sync_mode: SyncMode,
) -> Result<ParsedSourcePayload, AppError> {
    let name = validate_source_name(&payload.name)?;
    let kind = match payload.kind.as_deref() {
        Some(raw) => SourceKind::parse_user_input(raw)?,
        None => SourceKind::Imap,
    };

    let sync_mode = match payload.sync_mode.as_deref() {
        Some(raw) => SyncMode::parse(raw)?,
        None => default_sync_mode,
    };

    match kind {
        SourceKind::Imap => {
            let tls_mode = ImapTlsMode::parse(&payload.tls_mode)?;
            let sender_rules = parse_sender_rules_lines(&payload.sender_rules_text)?;

            let max_initial_messages = payload
                .max_initial_messages
                .unwrap_or(config.sources.max_initial_messages);
            let poll_interval_secs = payload
                .poll_interval_secs
                .unwrap_or(config.sources.default_poll_interval_secs);

            let mut cfg = ImapSourceConfig {
                host: payload.host.clone(),
                port: payload.port,
                tls_mode,
                folders: payload.folders.clone(),
                default_tags: payload.default_tags.clone(),
                sender_rules,
                only_matching_rules: payload.only_matching_rules,
                save_attachments: payload.save_attachments,
                max_initial_messages,
                poll_interval_secs,
                sync_mode,
            };
            cfg.validate_and_normalize(config.sources.max_initial_messages)?;

            let creds = if !payload.password.is_empty() || require_secret {
                let c = ImapCredentials {
                    username: payload.username.trim().to_string(),
                    password: payload.password.clone(),
                };
                c.validate()
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
                Some(ParsedSourceCredentials::Imap(c))
            } else {
                None
            };

            Ok(ParsedSourcePayload {
                name,
                config: SourceConfig::Imap(cfg),
                credentials: creds,
                enabled: payload.enabled,
            })
        }
        SourceKind::Paperless => {
            let mut cfg = PaperlessSourceConfig {
                base_url: payload.base_url.clone(),
                default_tags: payload.default_tags.clone(),
                include_tags: payload.include_tags.clone(),
                save_pdf: payload.save_pdf,
                sync_mode,
            };
            cfg.validate_and_normalize()?;

            let creds = if !payload.api_token.trim().is_empty() || require_secret {
                let c = PaperlessCredentials {
                    api_token: payload.api_token.trim().to_string(),
                };
                c.validate()
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
                Some(ParsedSourceCredentials::Paperless(c))
            } else {
                None
            };

            Ok(ParsedSourcePayload {
                name,
                config: SourceConfig::Paperless(cfg),
                credentials: creds,
                enabled: payload.enabled,
            })
        }
    }
}

fn preview_limit(requested: Option<usize>) -> usize {
    requested
        .unwrap_or(DEFAULT_EMAIL_PREVIEW_BODY_CHARS)
        .clamp(MIN_EMAIL_PREVIEW_BODY_CHARS, MAX_EMAIL_PREVIEW_BODY_CHARS)
}

pub fn parse_paperless_preview_payload(
    payload: PaperlessPreviewPayload,
) -> Result<(u64, usize), AppError> {
    validate_paperless_doc_id(payload.doc_id)?;
    Ok((payload.doc_id, preview_limit(payload.max_body_chars)))
}

#[cfg(test)]
mod tests;
