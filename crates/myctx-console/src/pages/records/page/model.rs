use std::collections::BTreeMap;

use myctx_markdown::{BlockNode, HeadingLevel, plain_text};
use myctx_types::{ConnectedAccountPrefix, RecordKind, RecordUuid, UserId};

use crate::api::ApiClientError;
use crate::editor::LocalDraftBackup;
pub use crate::routes::{DocPanel, HistoryMode};
use crate::ui::format_relative_past;
use crate::ui::image_text;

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

pub(super) fn save_local_draft(user_id: UserId, id: RecordUuid, backup: &LocalDraftBackup) -> bool {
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
    clear_local_drafts(|_| true);
}

/// The browser keeps no text of a record that became sensitive.
pub fn clear_local_drafts_of(ids: &[RecordUuid]) {
    clear_local_drafts(|key| ids.iter().any(|id| key.ends_with(&format!(":{id}"))));
}

fn clear_local_drafts(chosen: impl Fn(&str) -> bool) {
    let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) else {
        return;
    };
    // A list made before the first removal, because a removal can change the order of `Storage::key`.
    js_sys::Object::keys(&storage)
        .iter()
        .filter_map(|key| key.as_string())
        .filter(|key| key.starts_with(LOCAL_DRAFT_PREFIX) && chosen(key))
        .for_each(|key| {
            crate::ui::report_browser_error(storage.remove_item(&key), "clear local draft");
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

/// Extract the 8..=32 lowercase hex connected account prefix from an `email:<hex>:<rest>` external key
/// (matching server-side `/api/content/records?connected_account_prefix=`).
pub fn connected_account_prefix_from_external_key(key: &str) -> Option<ConnectedAccountPrefix> {
    ConnectedAccountPrefix::from_email_external_key(key)
}

pub fn format_save_conflict_message(kind: RecordKind, err: &ApiClientError) -> String {
    let noun = kind.as_str();
    if err.status == 409 {
        if err.code.as_deref() == Some("record_archived") {
            return format!("The {noun} was archived. Reload to view.");
        }
        if let Some(details) = err
            .details
            .as_deref()
            .and_then(serde_json::Value::as_object)
            && details.contains_key("current_revision")
        {
            let mut parts = vec![format!("This {noun} was changed")];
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

/// A line in the table of contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadingEntry {
    pub id: String,
    pub level: HeadingLevel,
    pub text: String,
}

/// The table of contents has only the first three levels.
pub fn table_of_contents(blocks: Vec<BlockNode>) -> Vec<HeadingEntry> {
    blocks
        .into_iter()
        .filter_map(|block| match block {
            BlockNode::Heading {
                id: Some(id),
                level,
                inlines,
            } if level <= HeadingLevel::H3 => Some(HeadingEntry {
                id,
                level,
                text: plain_text(&inlines, image_text),
            }),
            _ => None,
        })
        .collect()
}

pub fn build_heading_ancestors(headings: &[HeadingEntry]) -> BTreeMap<String, Vec<String>> {
    let mut map = BTreeMap::new();
    let mut current_h2: Option<String> = None;
    headings.iter().for_each(|h| {
        if h.level == HeadingLevel::H2 {
            current_h2 = Some(h.id.clone());
            map.insert(h.id.clone(), vec![h.id.clone()]);
        } else if h.level == HeadingLevel::H3 {
            let mut chain = Vec::new();
            if let Some(parent) = &current_h2 {
                chain.push(parent.clone());
            }
            chain.push(h.id.clone());
            map.insert(h.id.clone(), chain);
        } else {
            if h.level == HeadingLevel::H1 {
                current_h2 = None;
            }
            map.insert(h.id.clone(), vec![h.id.clone()]);
        }
    });
    map
}
