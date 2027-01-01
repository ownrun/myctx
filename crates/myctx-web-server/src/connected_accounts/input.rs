use myctx_connector_host::accounts::{ConnectedAccountChange, LoginChange};
use myctx_connector_host::sync::{EmailFeedRequest, ImportOptions, ImportRequest};
use myctx_connector_host::{ConnectedAccountError, Connections, Login};
pub use myctx_console_api::connected_accounts::ConnectedAccountPayload;
use myctx_console_api::connected_accounts::{
    ConnectedAccountForm, ItemImportPayload, ItemSearchPayload,
};
use myctx_database::ServiceError;
use myctx_database::records::imports::ImportLink;
use myctx_types::{AuditReason, ConnectorKind, ImapFolder, Tag};

use crate::error::of_connected_account;
use crate::options::ConnectedAccountDefaults;

const MAX_EMAIL_SEARCH_TERM_CHARS: usize = 200;
const DEFAULT_EMAIL_FEED_LIMIT: usize = 30;
const MAX_EMAIL_FEED_LIMIT: usize = 100;
const DEFAULT_EMAIL_PREVIEW_BODY_CHARS: usize = 20_000;
const MIN_EMAIL_PREVIEW_BODY_CHARS: usize = 100;
const MAX_EMAIL_PREVIEW_BODY_CHARS: usize = 50_000;
const MAX_EMAIL_IMPORT_ATTACHMENT_INDICES: usize = 64;
const DEFAULT_IMPORT_REASON: &str = "Import from a connected account in the console";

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
        connected_account_id: payload.connected_account_id,
        kind: payload.kind,
        folder: payload
            .folder
            .as_ref()
            .map(ImapFolder::as_part)
            .transpose()?,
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

/// A new connection needs its whole login. When one changes, an empty secret keeps the saved login.
pub fn parse_connected_account_payload(
    connections: &Connections,
    payload: ConnectedAccountPayload,
    defaults: &ConnectedAccountDefaults,
    is_new: bool,
) -> Result<ConnectedAccountChange, ServiceError> {
    let (kind, settings, login, has_secret, username) = match payload.system {
        ConnectedAccountForm::Imap {
            mut settings,
            mut login,
        } => {
            settings.max_initial_messages = settings
                .max_initial_messages
                .min(defaults.max_initial_messages);
            login.username = login.username.trim().to_owned();
            (
                ConnectorKind::Imap,
                serde_json::to_value(settings),
                Login::of(&login),
                !login.password.as_ref().expose().is_empty(),
                Some(login.username.clone()),
            )
        }
        ConnectedAccountForm::Paperless { settings, login } => (
            ConnectorKind::Paperless,
            serde_json::to_value(settings),
            Login::of(&login),
            !login.api_token.as_ref().expose().is_empty(),
            None,
        ),
        ConnectedAccountForm::Bitwarden { settings, login } => (
            ConnectorKind::Bitwarden,
            serde_json::to_value(settings),
            Login::of(&login),
            !login.client_id.as_ref().expose().is_empty()
                || !login.client_secret.as_ref().expose().is_empty(),
            Some(login.email.clone()),
        ),
    };
    let settings = settings.map_err(|err| ServiceError::Internal(err.into()))?;
    let login = if is_new || has_secret {
        let checked = login
            .map_err(ConnectedAccountError::from)
            .and_then(|login| connections.check_login(kind, &login));
        LoginChange::New(checked.map_err(of_connected_account)?)
    } else {
        LoginChange::Keep { username }
    };
    Ok(ConnectedAccountChange {
        name: payload.name,
        kind,
        settings: connections
            .check_settings(kind, settings)
            .map_err(of_connected_account)?,
        login,
        enabled: payload.enabled,
        assistant_access: payload.assistant_access,
    })
}

pub fn preview_limit(requested: Option<usize>) -> usize {
    requested
        .unwrap_or(DEFAULT_EMAIL_PREVIEW_BODY_CHARS)
        .clamp(MIN_EMAIL_PREVIEW_BODY_CHARS, MAX_EMAIL_PREVIEW_BODY_CHARS)
}

#[cfg(test)]
mod tests;
