use myctx_caller::ServiceError;
use myctx_config::Config;
use myctx_sources::ImapMessageFetchRef;
use myctx_sources::crypto::{ImapCredentials, PaperlessCredentials};
use myctx_sources::imap::ImapSearchRequest;
use myctx_sources::store::{
    CredentialUpdate, ImapSourceConfig, PaperlessSourceConfig, SourceChange, SourceConfig,
    SourceKind, SyncMode, parse_sender_rules_lines,
};
use myctx_sources::sync::{
    EmailFeedRequest, ImportEmailRequest, ImportEmailThreadRequest, ImportLink, ImportOptions,
    ImportPaperlessRequest, ThreadMessages,
};
use myctx_types::{
    AuditReason, DocumentTitle, PaperlessDocId, RecordPrefix, SourceUuid, SpaceName, Tag,
};
#[cfg(test)]
pub use myctx_wire::sources::ThreadMessageInput;
pub use myctx_wire::sources::{
    EmailFeedPayload, EmailImportPayload, EmailPreviewPayload, EmailSearchPayload,
    EmailThreadImportPayload, EmailTriagePayload, PaperlessImportPayload, PaperlessPreviewPayload,
    PaperlessTriagePayload, SourcePayload,
};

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

fn validate_email_search_term(
    raw: Option<&str>,
    field_name: &str,
) -> Result<Option<String>, ServiceError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ServiceError::BadRequest(format!(
            "Invalid `{field_name}`: control characters (including CR/LF) are not allowed."
        )));
    }
    if trimmed.chars().count() > MAX_EMAIL_SEARCH_TERM_CHARS {
        return Err(ServiceError::BadRequest(format!(
            "`{field_name}` exceeds maximum length of {MAX_EMAIL_SEARCH_TERM_CHARS} characters."
        )));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn parse_email_search_payload(
    payload: &EmailSearchPayload,
) -> Result<ImapSearchRequest, ServiceError> {
    let folder = payload.folder.clone();
    let query = validate_email_search_term(payload.query.as_deref(), "query")?;
    let from = validate_email_search_term(payload.from.as_deref(), "from")?;
    let subject = validate_email_search_term(payload.subject.as_deref(), "subject")?;
    let since = payload.since;
    let before = payload.before;
    if let (Some(s), Some(b)) = (since, before)
        && s >= b
    {
        return Err(ServiceError::BadRequest(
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
        before_uid: None,
        unseen_only: payload.unseen_only,
        limit,
    })
}

pub fn parse_email_feed_payload(
    payload: &EmailFeedPayload,
) -> Result<EmailFeedRequest, ServiceError> {
    let kind = payload.kind;
    let folder = payload.folder.clone();
    let query = validate_email_search_term(payload.query.as_deref(), "query")?;
    let before = payload.before;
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
) -> Result<(ImapMessageFetchRef, usize), ServiceError> {
    let message = ImapMessageFetchRef {
        folder: payload.folder.clone(),
        uid: payload.uid,
        uidvalidity: payload.uidvalidity,
    };
    let max_body_chars = preview_limit(payload.max_body_chars);
    Ok((message, max_body_chars))
}

fn resolve_import_reason(
    reason: Option<&AuditReason>,
    default_reason: &'static str,
) -> Result<AuditReason, ServiceError> {
    match reason {
        Some(r) => Ok(r.clone()),
        None => Ok(AuditReason::try_new(default_reason)?),
    }
}

fn parse_import_options(
    space: Option<SpaceName>,
    prefix: Option<RecordPrefix>,
    title: Option<DocumentTitle>,
    tags: &[String],
    link: Option<ImportLink>,
    reason: AuditReason,
) -> Result<ImportOptions, ServiceError> {
    Ok(ImportOptions {
        space,
        prefix: prefix.unwrap_or_default(),
        title,
        tags: Tag::normalize_document_tags(tags)?,
        link,
        reason,
    })
}

fn normalize_email_import_attachment_indices(
    indices: &[usize],
) -> Result<Vec<usize>, ServiceError> {
    if indices.len() > MAX_EMAIL_IMPORT_ATTACHMENT_INDICES {
        return Err(ServiceError::BadRequest(format!(
            "Too many `attachment_indices`: maximum is {MAX_EMAIL_IMPORT_ATTACHMENT_INDICES}."
        )));
    }
    let mut out = indices.to_vec();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

pub fn parse_email_import_payload(
    source_id: SourceUuid,
    payload: &EmailImportPayload,
) -> Result<ImportEmailRequest, ServiceError> {
    let message = ImapMessageFetchRef {
        folder: payload.folder.clone(),
        uid: payload.uid,
        uidvalidity: payload.uidvalidity,
    };
    let attachment_indices = payload
        .attachment_indices
        .as_deref()
        .map(normalize_email_import_attachment_indices)
        .transpose()?;

    let options = parse_import_options(
        payload.space.clone(),
        payload.prefix.clone(),
        payload.title.clone(),
        &payload.tags,
        ImportLink::from_parts(
            payload.link_to_id,
            payload.link_relation.clone(),
            payload.link_note.clone(),
        )?,
        resolve_import_reason(payload.reason.as_ref(), DEFAULT_EMAIL_IMPORT_REASON)?,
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
    source_id: SourceUuid,
    payload: &EmailThreadImportPayload,
) -> Result<ImportEmailThreadRequest, ServiceError> {
    let messages =
        ThreadMessages::from_refs(payload.messages.iter().map(|m| ImapMessageFetchRef {
            folder: m.folder.clone(),
            uid: m.uid,
            uidvalidity: m.uidvalidity,
        }))?;

    let options = parse_import_options(
        payload.space.clone(),
        payload.prefix.clone(),
        payload.title.clone(),
        &payload.tags,
        ImportLink::from_parts(
            payload.link_to_id,
            payload.link_relation.clone(),
            payload.link_note.clone(),
        )?,
        resolve_import_reason(payload.reason.as_ref(), DEFAULT_EMAIL_THREAD_IMPORT_REASON)?,
    )?;

    Ok(ImportEmailThreadRequest {
        source_id,
        messages,
        options,
        save_attachments: payload.save_attachments,
    })
}

pub fn parse_paperless_import_payload(
    source_id: SourceUuid,
    payload: &PaperlessImportPayload,
) -> Result<ImportPaperlessRequest, ServiceError> {
    let options = parse_import_options(
        payload.space.clone(),
        payload.prefix.clone(),
        payload.title.clone(),
        &payload.tags,
        ImportLink::from_parts(
            payload.link_to_id,
            payload.link_relation.clone(),
            payload.link_note.clone(),
        )?,
        resolve_import_reason(
            payload.reason.as_ref(),
            "Selective Paperless import via web console",
        )?,
    )?;

    Ok(ImportPaperlessRequest {
        source_id,
        doc_id: payload.doc_id,
        options,
        save_pdf: payload.save_pdf,
    })
}

pub fn parse_source_payload(
    payload: &SourcePayload,
    config: &Config,
    require_secret: bool,
    default_sync_mode: SyncMode,
) -> Result<SourceChange, ServiceError> {
    let name = payload.name.clone();
    let kind = payload.kind.unwrap_or(SourceKind::Imap);
    let sync_mode = payload.sync_mode.unwrap_or(default_sync_mode);

    match kind {
        SourceKind::Imap => {
            let tls_mode = payload.tls_mode;
            let sender_rules = parse_sender_rules_lines(&payload.sender_rules_text)?;

            let max_initial_messages = payload
                .max_initial_messages
                .unwrap_or(config.sources.max_initial_messages);
            let poll_interval = payload
                .poll_interval
                .unwrap_or(config.sources.default_poll_interval);

            let mut cfg = ImapSourceConfig {
                host: payload.host.clone(),
                port: payload.port,
                tls_mode,
                folders: payload.folders.clone(),
                default_tags: payload
                    .default_tags
                    .iter()
                    .map(|t| t.as_str().to_string())
                    .collect(),
                sender_rules,
                only_matching_rules: payload.only_matching_rules,
                save_attachments: payload.save_attachments,
                max_initial_messages,
                poll_interval,
                sync_mode,
            };
            cfg.validate_and_normalize(config.sources.max_initial_messages)?;

            let creds = if !payload.password.is_empty() || require_secret {
                let c = ImapCredentials {
                    username: payload.username.trim().to_string(),
                    password: payload.password.clone(),
                };
                c.validate()
                    .map_err(|e| ServiceError::BadRequest(e.to_string()))?;
                CredentialUpdate::Replace(c)
            } else {
                CredentialUpdate::KeepExisting {
                    username: payload.username.clone(),
                }
            };

            Ok(SourceChange {
                name,
                config: SourceConfig::Imap(cfg),
                credentials: creds,
                enabled: payload.enabled,
            })
        }
        SourceKind::Paperless => {
            let mut cfg = PaperlessSourceConfig {
                base_url: payload.base_url.clone(),
                default_tags: payload
                    .default_tags
                    .iter()
                    .map(|t| t.as_str().to_string())
                    .collect(),
                include_tags: payload
                    .include_tags
                    .iter()
                    .map(|t| t.as_str().to_string())
                    .collect(),
                save_pdf: payload.save_pdf,
                sync_mode,
            };
            cfg.validate_and_normalize()?;

            let creds = if !payload.api_token.trim().is_empty() || require_secret {
                let c = PaperlessCredentials {
                    api_token: payload.api_token.trim().to_string(),
                };
                c.validate()
                    .map_err(|e| ServiceError::BadRequest(e.to_string()))?;
                CredentialUpdate::ReplacePaperless(c)
            } else {
                CredentialUpdate::KeepExistingPaperless
            };

            Ok(SourceChange {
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
) -> Result<(PaperlessDocId, usize), ServiceError> {
    Ok((payload.doc_id, preview_limit(payload.max_body_chars)))
}

#[cfg(test)]
mod tests;
