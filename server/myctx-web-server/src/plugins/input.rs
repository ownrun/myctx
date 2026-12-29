use myctx_caller::ServiceError;
pub use myctx_console_api::plugins::PluginPayload;
use myctx_console_api::plugins::{ItemImportPayload, ItemSearchPayload};
use myctx_plugin_host::store::{LoginChange, PluginChange};
use myctx_plugin_host::sync::{EmailFeedRequest, ImportOptions, ImportRequest};
use myctx_plugin_host::{Connections, Login, service_error};
use myctx_records::imports::ImportLink;
use myctx_types::{AuditReason, PluginKind, SyncMode, Tag};

use super::settings::{
    BitwardenLogin, BitwardenSettings, MailLogin, MailSettings, PaperlessLogin, PaperlessSettings,
    parse_sender_rules,
};
use crate::options::PluginDefaults;

const MAX_EMAIL_SEARCH_TERM_CHARS: usize = 200;
const DEFAULT_EMAIL_FEED_LIMIT: usize = 30;
const MAX_EMAIL_FEED_LIMIT: usize = 100;
const DEFAULT_EMAIL_PREVIEW_BODY_CHARS: usize = 20_000;
const MIN_EMAIL_PREVIEW_BODY_CHARS: usize = 100;
const MAX_EMAIL_PREVIEW_BODY_CHARS: usize = 50_000;
const MAX_EMAIL_IMPORT_ATTACHMENT_INDICES: usize = 64;
const DEFAULT_IMPORT_REASON: &str = "Import from a plugin in the console";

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
        return Err(ServiceError::Invalid(format!(
            "Invalid `{field_name}`: control characters (including CR/LF) are not allowed."
        )));
    }
    if trimmed.chars().count() > MAX_EMAIL_SEARCH_TERM_CHARS {
        return Err(ServiceError::Invalid(format!(
            "`{field_name}` exceeds maximum length of {MAX_EMAIL_SEARCH_TERM_CHARS} characters."
        )));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn parse_item_search(payload: ItemSearchPayload) -> Result<EmailFeedRequest, ServiceError> {
    Ok(EmailFeedRequest {
        plugin_id: payload.plugin_id,
        kind: payload.kind,
        folder: payload.folder,
        query: validate_email_search_term(payload.query.as_deref(), "query")?,
        from: validate_email_search_term(payload.from.as_deref(), "from")?,
        since: payload.since,
        before: payload.before,
        status: payload.status,
        cursor: payload.cursor,
        limit: payload
            .limit
            .unwrap_or(DEFAULT_EMAIL_FEED_LIMIT)
            .clamp(1, MAX_EMAIL_FEED_LIMIT),
        refresh: payload.refresh,
    })
}

fn normalize_attachment_indices(mut indices: Vec<usize>) -> Result<Vec<usize>, ServiceError> {
    if indices.len() > MAX_EMAIL_IMPORT_ATTACHMENT_INDICES {
        return Err(ServiceError::Invalid(format!(
            "Too many `attachment_indices`: maximum is {MAX_EMAIL_IMPORT_ATTACHMENT_INDICES}."
        )));
    }
    indices.sort_unstable();
    indices.dedup();
    Ok(indices)
}

pub fn parse_item_import(payload: ItemImportPayload) -> Result<ImportRequest, ServiceError> {
    Ok(ImportRequest {
        items: payload.items,
        options: ImportOptions {
            space: payload.space,
            prefix: payload.prefix.unwrap_or_default(),
            title: payload.title,
            tags: Tag::normalize_document_tags(&payload.tags)?,
            link: ImportLink::from_parts(
                payload.link_to_id,
                payload.link_relation,
                payload.link_note,
            )?,
            reason: match payload.reason {
                Some(reason) => reason,
                None => AuditReason::try_new(DEFAULT_IMPORT_REASON)?,
            },
        },
        files: payload.save_files,
        only_files: payload
            .attachment_indices
            .map(normalize_attachment_indices)
            .transpose()?,
    })
}

pub fn parse_plugin_payload(
    connections: &Connections,
    payload: &PluginPayload,
    defaults: &PluginDefaults,
    require_secret: bool,
    default_sync_mode: SyncMode,
) -> Result<PluginChange, ServiceError> {
    let kind = payload.kind.unwrap_or(PluginKind::Imap);
    let sync_mode = payload.sync_mode.unwrap_or(default_sync_mode);
    let texts = |tags: &[Tag]| tags.iter().map(|tag| tag.as_str().to_owned()).collect();

    let (settings, new_login, kept_account) = match kind {
        PluginKind::Imap => (
            serde_json::to_value(MailSettings {
                host: payload.host.clone(),
                port: payload.port,
                tls_mode: payload.tls_mode,
                folders: payload.folders.clone(),
                default_tags: texts(&payload.default_tags),
                sender_rules: parse_sender_rules(&payload.sender_rules_text),
                only_matching_rules: payload.only_matching_rules,
                save_attachments: payload.save_attachments,
                max_initial_messages: payload
                    .max_initial_messages
                    .unwrap_or(defaults.max_initial_messages)
                    .min(defaults.max_initial_messages),
                poll_interval_secs: payload
                    .poll_interval
                    .unwrap_or(defaults.poll_interval)
                    .as_secs(),
                sync_mode,
            }),
            (!payload.password.is_empty() || require_secret).then(|| {
                Login::of(&MailLogin {
                    username: payload.username.trim(),
                    password: &payload.password,
                })
            }),
            Some(payload.username.clone()),
        ),
        PluginKind::Paperless => (
            serde_json::to_value(PaperlessSettings {
                base_url: payload.base_url.clone(),
                default_tags: texts(&payload.default_tags),
                include_tags: texts(&payload.include_tags),
                save_pdf: payload.save_pdf,
                sync_mode,
            }),
            (!payload.api_token.trim().is_empty() || require_secret).then(|| {
                Login::of(&PaperlessLogin {
                    api_token: payload.api_token.trim(),
                })
            }),
            None,
        ),
        PluginKind::Bitwarden => (
            serde_json::to_value(BitwardenSettings {
                base_url: payload.base_url.clone(),
            }),
            (require_secret
                || !payload.client_id.trim().is_empty()
                || !payload.client_secret.trim().is_empty())
            .then(|| {
                Login::of(&BitwardenLogin {
                    email: &payload.username,
                    client_id: &payload.client_id,
                    client_secret: &payload.client_secret,
                })
            }),
            Some(payload.username.clone()),
        ),
    };
    let settings = settings.map_err(|err| ServiceError::Internal(err.into()))?;

    Ok(PluginChange {
        name: payload.name.clone(),
        kind,
        settings: connections.check_settings(kind, settings)?,
        login: match new_login.transpose().map_err(service_error)? {
            Some(entered) => LoginChange::New(connections.check_login(kind, &entered)?),
            None => LoginChange::Keep {
                account: kept_account,
            },
        },
        enabled: payload.enabled,
    })
}

pub fn preview_limit(requested: Option<usize>) -> usize {
    requested
        .unwrap_or(DEFAULT_EMAIL_PREVIEW_BODY_CHARS)
        .clamp(MIN_EMAIL_PREVIEW_BODY_CHARS, MAX_EMAIL_PREVIEW_BODY_CHARS)
}

#[cfg(test)]
mod tests;
