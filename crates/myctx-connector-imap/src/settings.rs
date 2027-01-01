use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::Context as _;
use myctx_connector_api::{ConnectorError, MAX_TAGS, Settings};
use myctx_net_guard::Host;
use myctx_types::{
    ConnectedAccountEndpoint, ConnectorKind, ImapFolder, MailSettings, SenderRule, Tag,
    ValidationError,
};
use serde::{Deserialize, Serialize};

use crate::place::{ImapUid, ImapUidValidity};

const MAX_FOLDERS: usize = 20;
const MAX_SENDER_RULES: usize = 50;

/// What everybody else needs to know of the settings.
pub fn settings_of(mail: &MailSettings) -> Result<Settings, ConnectorError> {
    let noted = [
        ("host", mail.host.as_str().into()),
        ("port", mail.port.into()),
        ("tls_mode", mail.tls_mode.as_str().into()),
    ];
    Ok(Settings {
        saved: Settings::json(mail)?,
        endpoint: ConnectedAccountEndpoint::of(
            ConnectorKind::Imap,
            format_args!(
                "{}:{}:{}",
                mail.host.trim().to_ascii_lowercase(),
                mail.port,
                mail.tls_mode.as_str()
            ),
        ),
        sync_mode: mail.sync_mode,
        sync_every: mail.poll_interval,
        parts: mail
            .folders
            .iter()
            .map(ImapFolder::as_part)
            .collect::<Result<_, _>>()
            .context("a folder has no part")?,
        saves_files: mail.save_attachments,
        noted: noted
            .map(|(name, value)| (name.to_owned(), value))
            .into_iter()
            .collect(),
    })
}

pub fn validate_and_normalize(mail: &mut MailSettings) -> Result<(), ConnectorError> {
    mail.host = mail.host.trim().to_ascii_lowercase();
    if mail.host.parse::<Host>().is_err() {
        return Err(ConnectorError::Invalid(
            "IMAP host must be a valid hostname or IP address without scheme or path.".to_string(),
        ));
    }

    if mail.port == 0 {
        return Err(ConnectorError::Invalid(
            "IMAP port must be between 1 and 65535.".to_string(),
        ));
    }

    let mut seen_folders = BTreeSet::new();
    let mut clean_folders: Vec<ImapFolder> = mail
        .folders
        .iter()
        .filter(|folder| seen_folders.insert((*folder).clone()))
        .cloned()
        .collect();
    if clean_folders.is_empty() {
        clean_folders.push(ImapFolder::try_new("INBOX").map_err(ValidationError::from)?);
    }
    if clean_folders.len() > MAX_FOLDERS {
        return Err(ConnectorError::Invalid(format!(
            "At most {MAX_FOLDERS} IMAP folders may be configured per connected account."
        )));
    }
    mail.folders = clean_folders;

    // Ensure "email" is included BEFORE enforcing MAX_TAGS so default_tags never exceeds MAX_TAGS.
    mail.default_tags = Tag::merge_list(
        mail.default_tags
            .iter()
            .map(String::as_str)
            .chain(["email"]),
        MAX_TAGS,
    )?;

    if mail.sender_rules.len() > MAX_SENDER_RULES {
        return Err(ConnectorError::Invalid(format!(
            "At most {MAX_SENDER_RULES} sender rules may be configured per connected account."
        )));
    }
    let mut clean_rules = Vec::with_capacity(mail.sender_rules.len());
    mail.sender_rules.iter().try_for_each(|rule| {
        let from = rule.from_contains.trim().to_lowercase();
        let subj = rule
            .subject_contains
            .as_deref()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        if from.is_empty() && subj.is_none() {
            return Ok::<_, ConnectorError>(());
        }
        if from.chars().count() > 200 || from.chars().any(char::is_control) {
            return Err(ConnectorError::Invalid(
                "Sender rule matcher is invalid or too long.".to_string(),
            ));
        }
        if let Some(ref s) = subj
            && (s.chars().count() > 200 || s.chars().any(char::is_control))
        {
            return Err(ConnectorError::Invalid(
                "Subject rule matcher is invalid or too long.".to_string(),
            ));
        }
        let tags = Tag::merge_list(&rule.tags, MAX_TAGS)?;
        clean_rules.push(SenderRule {
            from_contains: from,
            subject_contains: subj,
            tags,
        });
        Ok::<_, ConnectorError>(())
    })?;
    mail.sender_rules = clean_rules;

    if mail.only_matching_rules && mail.sender_rules.is_empty() {
        return Err(ConnectorError::Invalid(
            "'Only import matching rules' requires at least one sender/subject rule.".to_string(),
        ));
    }

    mail.max_initial_messages = mail.max_initial_messages.clamp(1, 500);
    mail.poll_interval = mail
        .poll_interval
        .clamp(Duration::from_secs(60), Duration::from_secs(86_400));

    Ok(())
}

/// The last message of a folder that was imported. The caller keeps it as JSON between two syncs, so the names of the
/// fields must stay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImapCursor {
    pub uidvalidity: Option<ImapUidValidity>,
    pub last_uid: Option<ImapUid>,
}

#[cfg(test)]
mod tests;
