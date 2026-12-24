use crate::routes::{ConsoleRoute, FlashKind, ThemeMode, extract_draft_token, extract_url_flash};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FlashState {
    pub kind: FlashKind,
    pub text: String,
}

pub(super) fn classify_flash_kind(msg: &str) -> FlashKind {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("failed")
        || lower.contains("error")
        || lower.contains("could not")
        || lower.contains("unable")
        || lower.contains("invalid")
        || lower.contains("cannot")
        || lower.contains("finish ")
        || lower.contains("save or discard")
        || lower.contains("wait for or cancel")
        || lower.contains("not enabled")
        || lower.contains("at most ")
        || lower.contains("up to ")
        || lower.contains("select a target")
        || lower.contains("skipped ")
        || lower.contains("rejected ")
        || lower.contains("quota")
        || lower.contains("conflict")
        || lower.contains("warning")
    {
        FlashKind::Err
    } else {
        FlashKind::Ok
    }
}

pub(super) fn read_initial_url_flash() -> Option<FlashState> {
    let search = web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default();
    extract_url_flash(&search).map(|(kind, text)| FlashState { kind, text })
}

pub(super) fn set_document_title(title: &str) {
    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
        doc.set_title(title);
    }
}

pub(super) fn read_initial_draft_token() -> Option<String> {
    let search = web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default();
    extract_draft_token(&search)
}

pub(super) fn read_browser_route() -> ConsoleRoute {
    let search = web_sys::window()
        .and_then(|w| w.location().search().ok())
        .unwrap_or_default();
    let hash = web_sys::window()
        .and_then(|w| w.location().hash().ok())
        .unwrap_or_default();
    ConsoleRoute::from_search_and_hash(&search, &hash)
}

pub(super) fn read_history_idx() -> Option<i32> {
    web_sys::window()
        .and_then(|w| w.history().ok())
        .and_then(|h| h.state().ok())
        .and_then(|val| val.as_f64())
        .map(|n| n as i32)
}

pub(super) fn push_browser_route_indexed(route: &ConsoleRoute, next_idx: i32) {
    if let Some(window) = web_sys::window()
        && let Ok(history) = window.history()
    {
        myctx_ui::report_browser_error(
            history.push_state_with_url(
                &wasm_bindgen::JsValue::from_f64(f64::from(next_idx)),
                "",
                Some(&route.to_href()),
            ),
            "update browser history",
        );
    }
}

pub(super) fn replace_browser_route_indexed(route: &ConsoleRoute, idx: i32) {
    if let Some(window) = web_sys::window()
        && let Ok(history) = window.history()
    {
        myctx_ui::report_browser_error(
            history.replace_state_with_url(
                &wasm_bindgen::JsValue::from_f64(f64::from(idx)),
                "",
                Some(&route.to_href()),
            ),
            "update browser history",
        );
    }
}

pub(super) fn strip_flash_params_preserve_url(idx: i32) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let Ok(history) = window.history() else {
        return;
    };
    let search = window.location().search().unwrap_or_default();
    let hash = window.location().hash().unwrap_or_default();
    let raw = search.strip_prefix('?').unwrap_or(&search);
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    let mut had_flash = false;
    url::form_urlencoded::parse(raw.as_bytes()).for_each(|(k, v)| {
        if k == "err" || k == "msg" {
            had_flash = true;
            return;
        }
        ser.append_pair(&k, &v);
    });
    let next_url = if had_flash {
        let qs = ser.finish();
        if qs.is_empty() {
            format!("/{hash}")
        } else {
            format!("/?{qs}{hash}")
        }
    } else {
        let path = window
            .location()
            .pathname()
            .unwrap_or_else(|_| "/".to_string());
        format!("{path}{search}{hash}")
    };
    myctx_ui::report_browser_error(
        history.replace_state_with_url(
            &wasm_bindgen::JsValue::from_f64(f64::from(idx)),
            "",
            Some(&next_url),
        ),
        "update browser history",
    );
}

pub fn apply_saved_theme_sync() {
    apply_theme(load_saved_theme());
}

const THEME_STORAGE_KEY: &str = "myctx_console_theme";
const LEGACY_THEME_STORAGE_KEY: &str = "myctx_theme";

pub(super) fn load_saved_theme() -> ThemeMode {
    let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) else {
        return ThemeMode::System;
    };
    if let Some(value) = storage.get_item(THEME_STORAGE_KEY).ok().flatten() {
        return ThemeMode::from_str_lossy(&value);
    }
    if let Some(legacy) = storage.get_item(LEGACY_THEME_STORAGE_KEY).ok().flatten() {
        let mode = ThemeMode::from_str_lossy(&legacy);
        persist_theme(&storage, mode);
        return mode;
    }
    ThemeMode::System
}

fn persist_theme(storage: &web_sys::Storage, mode: ThemeMode) {
    let saved = match mode {
        ThemeMode::System => storage.remove_item(THEME_STORAGE_KEY),
        _ => storage.set_item(THEME_STORAGE_KEY, mode.as_str()),
    };
    myctx_ui::report_browser_error(
        saved.and_then(|()| storage.remove_item(LEGACY_THEME_STORAGE_KEY)),
        "persist theme preference",
    );
}

pub(super) fn apply_theme(mode: ThemeMode) {
    let Some(window) = web_sys::window() else {
        return;
    };
    if let Ok(Some(storage)) = window.local_storage() {
        persist_theme(&storage, mode);
    }
    if let Some(doc) = window.document()
        && let Some(root) = doc.document_element()
    {
        let applied = match mode {
            ThemeMode::System => root.remove_attribute("data-theme"),
            _ => root.set_attribute("data-theme", mode.as_str()),
        };
        myctx_ui::report_browser_error(applied, "apply theme");
    }
}

pub(super) fn is_mobile_viewport() -> bool {
    web_sys::window()
        .and_then(|w| w.match_media("(max-width: 959px)").ok().flatten())
        .is_some_and(|mql| mql.matches())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_flash_kind_identifies_error_and_warning_phrases() {
        let error_messages = [
            "Upload FAILED for report.pdf",
            "Unexpected Error saving document",
            "Could not reach server",
            "Unable to open attachment",
            "Invalid filename provided",
            "Cannot delete archived record",
            "Finish editing before navigating away",
            "Save or discard your draft first",
            "Wait for or cancel the active upload",
            "Vault secrets are not enabled on this server",
            "At most 20 tags are allowed",
            "Choose a non-empty file up to 10 MB.",
            "Select a target document first",
            "Skipped 2 read-only documents",
            "Rejected invalid upload",
            "Storage quota exceeded",
            "Version conflict detected",
            "Warning: upload may still finish on the server.",
        ];
        error_messages.iter().for_each(|msg| {
            assert_eq!(
                classify_flash_kind(msg),
                FlashKind::Err,
                "expected FlashKind::Err for {msg:?}"
            );
        });
    }

    #[test]
    fn classify_flash_kind_treats_neutral_and_success_messages_as_ok() {
        let ok_messages = [
            "",
            "Saved changes.",
            "Document archived.",
            "Restored vault secret from v1 as v2.",
            "Attached passport.pdf to \"Travel\".",
            "Copied link to clipboard.",
            "Finished uploading attachment.",
        ];
        ok_messages.iter().for_each(|msg| {
            assert_eq!(
                classify_flash_kind(msg),
                FlashKind::Ok,
                "expected FlashKind::Ok for {msg:?}"
            );
        });
    }
}
