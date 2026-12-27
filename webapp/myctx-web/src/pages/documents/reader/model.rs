use std::collections::BTreeMap;

use myctx_text::markdown::HeadingEntry;
use myctx_types::{RecordUuid, SourcePrefix, UserId};
use myctx_wire::content::ContentDocumentDetailResponse;

use crate::api::ApiClientError;
use crate::editor::LocalDraftBackup;
use crate::routes::ConsoleRoute;
pub use crate::routes::{DocPanel, HistoryMode};
use crate::ui::format_relative_past;

pub(super) const INSPECTOR_OPEN_STORAGE_KEY: &str = "lc_reader_inspector_open";

pub(super) const LOCAL_DRAFT_PREFIX: &str = "lc_doc_draft:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocSubviewRoute {
    pub view: DocPanel,
    pub hmode: HistoryMode,
    pub version: Option<i32>,
    pub compare_from: Option<i32>,
}

pub(super) fn draft_storage_key(user_id: UserId, id: RecordUuid) -> String {
    format!("{LOCAL_DRAFT_PREFIX}{user_id}:{id}")
}

pub(super) fn load_local_draft(user_id: UserId, id: RecordUuid) -> Option<LocalDraftBackup> {
    let storage = web_sys::window()?.session_storage().ok()??;
    let raw = storage.get_item(&draft_storage_key(user_id, id)).ok()??;
    LocalDraftBackup::from_json_str(&raw)
}

pub(super) fn save_local_draft(
    user_id: UserId,
    id: RecordUuid,
    backup: &LocalDraftBackup,
) -> bool {
    let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) else {
        return false;
    };
    backup.to_json_string().is_some_and(|raw| {
        storage
            .set_item(&draft_storage_key(user_id, id), &raw)
            .is_ok()
    })
}

pub(super) fn clear_local_draft(user_id: UserId, id: RecordUuid) {
    if let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) {
        crate::ui::report_browser_error(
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
        crate::ui::report_browser_error(storage.remove_item(&key), "clear local draft on sign out");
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
        crate::ui::report_browser_error(
            storage.set_item(INSPECTOR_OPEN_STORAGE_KEY, if open { "1" } else { "0" }),
            "save inspector state",
        );
    }
}

/// Extract the 8..=32 lowercase hex source prefix from an `email:<hex>:<rest>` external key
/// (matching server-side `/api/content/documents?source_prefix=`).
pub fn source_prefix_from_external_key(key: &str) -> Option<SourcePrefix> {
    SourcePrefix::from_email_external_key(key)
}

/// The other documents with the space and prefix of this one.
pub(super) fn documents_at(doc: &ContentDocumentDetailResponse) -> ConsoleRoute {
    ConsoleRoute::Documents {
        space: Some(doc.space.clone()),
        prefix: Some(doc.prefix.clone()),
        query: None,
        tags: Vec::new(),
        origin: None,
        source_prefix: None,
        sort: None,
        expiring: false,
        archived: false,
    }
}

pub fn format_save_conflict_message(err: &ApiClientError) -> String {
    if err.status == 409 {
        if err.code.as_deref() == Some("item_archived") {
            return "Document was archived. Reload to view.".to_string();
        }
        if let Some(details) = err
            .details
            .as_deref()
            .and_then(serde_json::Value::as_object)
            && details.contains_key("current_revision")
        {
            let mut parts = vec!["This document was changed".to_string()];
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
            return format!("{}. Copy your changes, then reload.", parts.join(" "));
        }
        if !err.message.trim().is_empty() {
            return err.message.clone();
        }
        return "Modified elsewhere. Reload before saving.".to_string();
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
