use myctx_console_api::connected_accounts::{ConnectedAccountView, EmailFeedHitView};
use myctx_types::ConnectorSettings;
use url::Url;

use super::{Feed, System};
use crate::ui::{IconName, format_relative_past_ts};

pub(super) const SYSTEM: System = System {
    name: "Paperless-ngx",
    icon: IconName::FileText,
    add_title: "Paperless-ngx",
    add_text: "Browse and import Paperless-ngx documents",
    delete_hint: "Removes credentials. Imported documents are kept.",
    subtitle,
    feed: Some(Feed {
        item: "document",
        sender,
        file: Some("PDF"),
        saves_files: None,
        can_import_by_itself: false,
    }),
};

fn sender(hit: &EmailFeedHitView) -> String {
    hit.correspondent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Paperless")
        .to_string()
}

fn subtitle(src: &ConnectedAccountView) -> String {
    let ConnectorSettings::Paperless(server) = &src.settings else {
        return String::new();
    };
    let raw_base = server.base_url.trim();
    let host = if raw_base.is_empty() {
        "Paperless-ngx".to_string()
    } else if let Ok(parsed) = Url::parse(raw_base)
        && let Some(h) = parsed.host_str()
    {
        match parsed.port() {
            Some(p) => format!("{h}:{p}"),
            None => h.to_string(),
        }
    } else {
        raw_base.to_string()
    };
    if !src.enabled {
        return format!("{host} \u{00B7} Paused");
    }
    if let Some(ts) = src.last_sync_at {
        return format!("{host} \u{00B7} Synced {}", format_relative_past_ts(ts));
    }
    let mode = if server.save_pdf {
        "PDF copy"
    } else {
        "Reference only"
    };
    format!("{host} \u{00B7} {mode}")
}
