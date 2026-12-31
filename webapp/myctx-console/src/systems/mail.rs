use std::collections::HashSet;

use myctx_console_api::connected_accounts::{
    ConnectedAccountView, ConnectorKindWire, EmailFeedHitView, SyncModeWire,
};
use myctx_types::ConnectorSettings;

use super::{Feed, System};
use crate::ui::{IconName, format_relative_past_ts};

pub(super) const SYSTEM: System = System {
    name: "Email",
    icon: IconName::Mail,
    add_title: "Email (IMAP)",
    add_text: "Import messages and attachments",
    delete_hint: "Removes credentials. Imported documents are kept.",
    subtitle,
    feed: Some(Feed {
        item: "message",
        sender,
        file: None,
        saves_files: Some(true),
        can_import_by_itself: true,
    }),
};

/// Only mails form a conversation.
pub fn is_email_chain(hit: &EmailFeedHitView) -> bool {
    hit.kind == ConnectorKindWire::Imap && (hit.thread_count >= 2 || hit.thread_messages.len() >= 2)
}

pub fn sender_name(from: &str) -> String {
    let trimmed = from.trim();
    if trimmed.is_empty() {
        return "(Unknown sender)".to_string();
    }
    if let Some((before_lt, _)) = trimmed.split_once('<') {
        let name = before_lt.trim().trim_matches(|c| c == '"' || c == '\'');
        if !name.is_empty() {
            return name.to_string();
        }
    }
    trimmed.trim_matches(|c| c == '<' || c == '>').to_string()
}

fn sender(hit: &EmailFeedHitView) -> String {
    if is_email_chain(hit) {
        let mut seen = HashSet::new();
        let mut names = Vec::new();
        let raw_list: Vec<String> = if !hit.thread_participants.is_empty() {
            hit.thread_participants.clone()
        } else {
            hit.thread_messages
                .iter()
                .map(|m| sender_name(&m.from))
                .collect()
        };
        raw_list.into_iter().for_each(|p| {
            let clean = p.trim();
            if clean.is_empty() {
                return;
            }
            if seen.insert(clean.to_ascii_lowercase()) {
                names.push(clean.to_string());
            }
        });
        if names.is_empty() {
            return sender_name(&hit.from);
        }
        if names.len() <= 3 {
            return names.join(", ");
        }
        return format!("{}, {}, +{}", names[0], names[1], names.len() - 2);
    }
    sender_name(&hit.from)
}

fn subtitle(src: &ConnectedAccountView) -> String {
    let ConnectorSettings::Imap(mail) = &src.settings else {
        return String::new();
    };
    let mut parts: Vec<String> = Vec::new();
    if !src.username.is_empty() {
        parts.push(src.username.clone());
    }
    match mail.folders.as_slice() {
        [] => {}
        [one] => parts.push(one.to_string()),
        [one, two] => parts.push(format!("{one}, {two}")),
        [one, two, more @ ..] => parts.push(format!("{one}, {two} +{}", more.len())),
    }
    if !src.enabled {
        parts.push("Paused".to_string());
    } else if mail.sync_mode == SyncModeWire::Auto {
        let sync = src
            .last_sync_at
            .map(|ts| format!("Synced {}", format_relative_past_ts(ts)))
            .unwrap_or_else(|| "Auto-import pending".to_string());
        parts.push(sync);
    } else {
        parts.push("Triage in Feed".to_string());
    }
    parts.join(" \u{00B7} ")
}
