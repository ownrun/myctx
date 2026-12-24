use std::collections::BTreeMap;

use myctx_http_client::ApiClientError;
use myctx_text::markdown::HeadingEntry;
use myctx_types::SourcePrefix;
use myctx_ui::format_relative_past;
use myctx_wire::content::SecretRevealResponse;
use uuid::Uuid;

use crate::editor::LocalDraftBackup;

pub(super) const SECRET_AUTOHIDE_SECS: u32 = 60;
pub(super) const INSPECTOR_OPEN_STORAGE_KEY: &str = "lc_reader_inspector_open";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DocPanel {
    Reader,
    History,
    Files,
    Relations,
    Access,
    Secret,
}

impl DocPanel {
    pub(super) fn from_view_query(raw: Option<&str>) -> Self {
        match raw {
            Some("history") => Self::History,
            Some("links" | "relations") => Self::Relations,
            Some("files") => Self::Files,
            Some("access") => Self::Access,
            Some("secret") => Self::Secret,
            _ => Self::Reader,
        }
    }

    pub(super) const fn as_view_query(self) -> Option<&'static str> {
        match self {
            Self::Reader => None,
            Self::History => Some("history"),
            Self::Relations => Some("links"),
            Self::Files => Some("files"),
            Self::Access => Some("access"),
            Self::Secret => Some("secret"),
        }
    }
}

pub(super) const LOCAL_DRAFT_PREFIX: &str = "lc_doc_draft:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocSubviewRoute {
    pub view: Option<String>,
    pub hmode: Option<String>,
    pub version: Option<i32>,
    pub compare_from: Option<i32>,
}

pub(super) fn draft_storage_key(user_id: &str, id: Uuid) -> String {
    let scope = user_id.trim();
    if scope.is_empty() {
        format!("{LOCAL_DRAFT_PREFIX}{id}")
    } else {
        format!("{LOCAL_DRAFT_PREFIX}{scope}:{id}")
    }
}

pub(super) fn load_local_draft(user_id: &str, id: Uuid) -> Option<LocalDraftBackup> {
    let storage = web_sys::window()?.session_storage().ok()??;
    let raw = storage.get_item(&draft_storage_key(user_id, id)).ok()??;
    LocalDraftBackup::from_json_str(&raw)
}

pub(super) fn save_local_draft(user_id: &str, id: Uuid, backup: &LocalDraftBackup) -> bool {
    let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) else {
        return false;
    };
    backup.to_json_string().is_some_and(|raw| {
        storage
            .set_item(&draft_storage_key(user_id, id), &raw)
            .is_ok()
    })
}

pub(super) fn clear_local_draft(user_id: &str, id: Uuid) {
    if let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) {
        myctx_ui::report_browser_error(
            storage.remove_item(&draft_storage_key(user_id, id)),
            "remove draft",
        );
    }
}

/// Remove all unsaved document edit drafts from browser `sessionStorage` (e.g. on sign-out).
pub fn clear_all_local_drafts() {
    let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) else {
        return;
    };
    let Ok(len) = storage.length() else {
        return;
    };
    #[allow(
        clippy::needless_collect,
        reason = "removing sessionStorage keys invalidates live Storage::key(idx) iteration"
    )]
    let keys: Vec<String> = (0..len)
        .filter_map(|idx| storage.key(idx).ok().flatten())
        .filter(|key| key.starts_with(LOCAL_DRAFT_PREFIX))
        .collect();
    keys.into_iter().for_each(|key| {
        myctx_ui::report_browser_error(storage.remove_item(&key), "clear local draft on sign out");
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DocLoadPhase {
    Loading,
    Error(String),
    Ready,
}

pub(super) fn default_inspector_open() -> bool {
    web_sys::window()
        .and_then(|w| w.match_media("(min-width: 1080px)").ok().flatten())
        .is_some_and(|m| m.matches())
}

pub(super) fn load_initial_inspector_open() -> bool {
    if !default_inspector_open() {
        return false;
    }
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(INSPECTOR_OPEN_STORAGE_KEY).ok().flatten())
        .is_none_or(|raw| raw != "0")
}

pub(super) fn save_inspector_open_pref(open: bool) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        myctx_ui::report_browser_error(
            storage.set_item(INSPECTOR_OPEN_STORAGE_KEY, if open { "1" } else { "0" }),
            "save inspector state",
        );
    }
}

pub(super) const SECRET_VISIBLE_CAP: usize = 6;

/// Extract the 8..=32 lowercase hex source prefix from an `email:<hex>:<rest>` external key
/// (matching server-side `/api/content/documents?source_prefix=`).
pub fn source_prefix_from_external_key(key: &str) -> Option<SourcePrefix> {
    SourcePrefix::from_email_external_key(key)
}

pub fn format_save_conflict_message(err: &ApiClientError) -> String {
    if err.status == 409 {
        if err.code.as_deref() == Some("item_archived") {
            return "This document was archived and cannot be edited. Reload to view its current status."
                .to_string();
        }
        if let Some(details) = err
            .details
            .as_deref()
            .and_then(serde_json::Value::as_object)
            && let Some(cur_ver) = details
                .get("current_version")
                .and_then(serde_json::Value::as_i64)
        {
            let mut parts = vec![format!("This document was updated to v{cur_ver}")];
            if let Some(by) = details
                .get("updated_by")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                parts.push(format!("by {by}"));
            }
            if let Some(at) = details
                .get("updated_at")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                parts.push(format_relative_past(Some(at), at));
            }
            return format!(
                "{}. Copy any changes you want to keep, then reload the latest version.",
                parts.join(" ")
            );
        }
        if !err.message.trim().is_empty() {
            return err.message.clone();
        }
        return "This document was modified elsewhere. Reload the latest version before saving."
            .to_string();
    }
    err.message.clone()
}

pub fn build_heading_ancestors(headings: &[HeadingEntry]) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    let mut current_h2: Option<String> = None;
    headings.iter().for_each(|h| {
        if h.level == 2 {
            current_h2 = Some(h.id.clone());
            map.insert(h.id.clone(), vec![h.id.clone()]);
        } else if h.level == 3 {
            let mut chain = Vec::new();
            if let Some(parent) = &current_h2 {
                chain.push(parent.clone());
            }
            chain.push(h.id.clone());
            map.insert(h.id.clone(), chain);
        } else {
            if h.level == 1 {
                current_h2 = None;
            }
            map.insert(h.id.clone(), vec![h.id.clone()]);
        }
    });
    map
}

pub(super) fn format_secret_value(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub(super) fn extract_secret_fields(resp: &SecretRevealResponse) -> Vec<(String, String)> {
    match &resp.data {
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(k, v)| (k.clone(), format_secret_value(v)))
            .collect(),
        other => vec![("secret".to_string(), format_secret_value(other))],
    }
}
