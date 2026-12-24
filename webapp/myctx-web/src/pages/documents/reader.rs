use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_text::email::extract_email_envelope;
use myctx_text::markdown::{HeadingEntry, parse_markdown_with};
use myctx_types::{DocumentTitle, SpaceName, Tag};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, FilePreviewModal, GenCounter, Icon, IconName,
    IconSize, MarkdownBodyView, PreviewTarget, format_relative_past, has_blocking_dialog,
    is_typing_target,
};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{
    ContentDocumentDetailResponse, ContentDocumentMutationRequest, DocumentDetailQuery,
    SecretRevealRequest, SecretRevealResponse, UpdateContentDocumentRequest,
};
use uuid::Uuid;
use wasm_bindgen_futures::JsFuture;

use super::access::AccessPanel;
use super::attachments::AttachmentsPanel;
use super::history::{HistoryMode, HistoryPanel};
use super::relations::RelationsPanel;
use super::secret::SecretPanel;
use crate::app::AppOverlayState;
use crate::editor::{EditorState, LocalDraftBackup, SaveBanner};
use crate::routes::{ConsoleRoute, FeedStatusFilter};
use crate::search_preview::DocumentFocusTarget;

const SECRET_AUTOHIDE_SECS: u32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocPanel {
    Reader,
    History,
    Files,
    Relations,
    Access,
    Secret,
}

impl DocPanel {
    fn from_view_query(raw: Option<&str>) -> Self {
        match raw {
            Some("history") => Self::History,
            Some("links" | "relations") => Self::Relations,
            Some("files") => Self::Files,
            Some("access") => Self::Access,
            Some("secret") => Self::Secret,
            _ => Self::Reader,
        }
    }

    const fn as_view_query(self) -> Option<&'static str> {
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

fn draft_storage_key(id: Uuid) -> String {
    format!("lc_doc_draft:{id}")
}

fn load_local_draft(id: Uuid) -> Option<LocalDraftBackup> {
    let storage = web_sys::window()?.session_storage().ok()??;
    let raw = storage.get_item(&draft_storage_key(id)).ok()??;
    LocalDraftBackup::from_json_str(&raw)
}

fn save_local_draft(id: Uuid, backup: &LocalDraftBackup) -> bool {
    let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) else {
        return false;
    };
    backup
        .to_json_string()
        .is_some_and(|raw| storage.set_item(&draft_storage_key(id), &raw).is_ok())
}

fn clear_local_draft(id: Uuid) {
    if let Some(storage) = web_sys::window().and_then(|w| w.session_storage().ok().flatten()) {
        myctx_ui::report_browser_error(storage.remove_item(&draft_storage_key(id)), "remove draft");
    }
}

fn default_inspector_open() -> bool {
    web_sys::window()
        .and_then(|w| w.match_media("(min-width: 1080px)").ok().flatten())
        .is_some_and(|m| m.matches())
}

fn source_prefix_from_external_key(key: &str) -> Option<&str> {
    if key.starts_with("email:") {
        Some("email:")
    } else if key.starts_with("paperless:") {
        Some("paperless:")
    } else {
        key.split_once(':').map(|(prefix, _)| &key[..=prefix.len()])
    }
}

fn format_secret_value(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn extract_secret_fields(resp: &SecretRevealResponse) -> Vec<(String, String)> {
    match &resp.data {
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(k, v)| (k.clone(), format_secret_value(v)))
            .collect(),
        other => vec![("secret".to_string(), format_secret_value(other))],
    }
}

#[component]
pub fn DocumentReaderView(
    api: ConsoleApi,
    id: Uuid,
    user_id: String,
    current_username: String,
    secrets_enabled: bool,
    can_access_vault: Signal<bool>,
    can_import_email: Signal<bool>,
    uploads: UploadCapabilitiesView,
    allowed_spaces: Signal<Vec<String>>,
    focus_target: Signal<Option<DocumentFocusTarget>>,
    initial_view: Option<String>,
    initial_hmode: Option<String>,
    initial_version: Option<i32>,
    initial_compare_from: Option<i32>,
    #[prop(optional)] previous_doc: Option<Signal<Option<(Uuid, String)>>>,
    #[prop(optional)] on_open_related_doc: Option<Callback<(Uuid, Uuid, String)>>,
    #[prop(optional)] on_pop_previous_doc: Option<Callback<()>>,
    on_clear_focus: Callback<()>,
    on_navigate: Callback<ConsoleRoute>,
    on_replace_route: Callback<ConsoleRoute>,
    on_back: impl Fn(Option<SpaceName>) + Copy + Send + Sync + 'static,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_unsaved: impl Fn(bool) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let load_gen = GenCounter::new();
    let edit_load_gen = GenCounter::new();
    let (doc_state, set_doc_state) =
        signal(Option::<Result<ContentDocumentDetailResponse, ApiClientError>>::None);
    let (editor, set_editor) = signal(Option::<EditorState>::None);
    let (recovered_draft, set_recovered_draft) = signal(load_local_draft(id));
    let (confirm_discard_conflict, set_confirm_discard_conflict) = signal(false);
    let (loading_full, set_loading_full) = signal(false);
    let (tag_input, set_tag_input) = signal(String::new());
    let (tag_error, set_tag_error) = signal(Option::<String>::None);
    let (active_panel, set_active_panel) =
        signal(DocPanel::from_view_query(initial_view.as_deref()));
    let (history_mode_state, set_history_mode_state) =
        signal(HistoryMode::from_query(initial_hmode.as_deref()));
    let (history_ver_state, set_history_ver_state) = signal(initial_version);
    let (history_cmp_state, set_history_cmp_state) = signal(initial_compare_from);
    let (raw_markdown, set_raw_markdown) = signal(false);
    let (inspector_open, set_inspector_open) = signal(default_inspector_open());
    let (collapsed_sections, set_collapsed_sections) = signal(BTreeSet::<String>::new());
    let (preview_target, set_preview_target) = signal(Option::<PreviewTarget>::None);
    let (lifecycle_busy, set_lifecycle_busy) = signal(false);
    let (confirming_archive, set_confirming_archive) = signal(false);
    let (archive_reason, set_archive_reason) = signal(String::new());
    let (secret_dirty, set_secret_dirty) = signal(false);
    let (upload_busy, set_upload_busy) = signal(false);
    let (highlighted_file_id, set_highlighted_file_id) = signal(Option::<Uuid>::None);
    let (highlighted_secret_key, set_highlighted_secret_key) = signal(Option::<String>::None);
    let (dragging_files, set_dragging_files) = signal(false);

    // Inline Vault secret reveal state on Read view
    let (inline_secret, set_inline_secret) = signal(Option::<SecretRevealResponse>::None);
    let (inline_secret_busy, set_inline_secret_busy) = signal(false);
    let (inline_secret_secs, set_inline_secret_secs) = signal(0u32);
    let (unmasked_keys, set_unmasked_keys) = signal(BTreeSet::<String>::new());
    let (copied_secret_key, set_copied_secret_key) = signal(Option::<String>::None);

    let api_store = StoredValue::new(api);
    let user_id_store = StoredValue::new(user_id);
    let username_store = StoredValue::new(current_username);
    let uploads_store = StoredValue::new(uploads);
    let debounce_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    let secret_tick_timer = StoredValue::new_local(Option::<IntervalHandle>::None);
    let copy_badge_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);

    let on_navigate_href = Callback::new(move |href: String| {
        let search = href.strip_prefix('/').unwrap_or(&href);
        let next = ConsoleRoute::from_search(search);
        if let ConsoleRoute::Document { id: target_id, .. } = &next
            && *target_id != id
            && let Some(cb) = on_open_related_doc
        {
            let cur_title = doc_state
                .get_untracked()
                .and_then(Result::ok)
                .map(|d| d.title)
                .unwrap_or_else(|| "Document".to_string());
            let _ = cb.try_run((id, *target_id, cur_title));
            return;
        }
        let _ = on_navigate.try_run(next);
    });

    let sync_url_for_panel =
        move |panel: DocPanel, hmode: HistoryMode, ver: Option<i32>, cmp: Option<i32>| {
            let next = ConsoleRoute::Document {
                id,
                view: panel.as_view_query().map(str::to_string),
                hmode: if panel == DocPanel::History && hmode == HistoryMode::Snapshot {
                    Some("snapshot".to_string())
                } else {
                    None
                },
                version: if panel == DocPanel::History {
                    ver
                } else {
                    None
                },
                compare_from: if panel == DocPanel::History {
                    cmp
                } else {
                    None
                },
            };
            let _ = on_replace_route.try_run(next);
        };

    let cancel_timer = move || {
        debounce_timer.update_value(|slot| {
            if let Some(handle) = slot.take() {
                handle.clear();
            }
        });
    };

    let clear_inline_secret = move || {
        secret_tick_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        let _ = set_inline_secret.try_set(None);
        let _ = set_inline_secret_secs.try_set(0);
        let _ = set_unmasked_keys.try_set(BTreeSet::new());
    };

    on_cleanup(move || {
        cancel_timer();
        clear_inline_secret();
        copy_badge_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        on_unsaved(false);
    });

    Effect::new(move || {
        let dirty_or_busy = editor
            .get()
            .is_some_and(|ed| ed.editing && (ed.is_dirty() || ed.is_busy()))
            || secret_dirty.get()
            || upload_busy.get();
        on_unsaved(dirty_or_busy);
    });

    let load_document_with_focus = move |focus_file: Option<Uuid>| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = load_gen.next_token() else {
            return;
        };
        spawn_local(async move {
            let res = client
                .document(
                    id,
                    &DocumentDetailQuery {
                        focus_file,
                        include_archived: Some("1".to_string()),
                        ..DocumentDetailQuery::default()
                    },
                )
                .await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(doc) => {
                    let editing_now = editor
                        .try_get_untracked()
                        .flatten()
                        .is_some_and(|ed| ed.editing)
                        || secret_dirty.try_get_untracked().unwrap_or(false);
                    if !editing_now {
                        let initial_editor = EditorState::from_document(&doc);
                        let _ = set_editor.try_set(Some(initial_editor));
                        let _ = set_doc_state.try_set(Some(Ok(doc)));
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_doc_state.try_set(Some(Err(err)));
                    }
                }
            }
        });
    };

    let load_document = move || {
        load_document_with_focus(highlighted_file_id.get_untracked());
    };

    Effect::new(move || {
        let initial_focus_file = match focus_target.get_untracked() {
            Some(DocumentFocusTarget::File(fid)) => Some(fid),
            _ => None,
        };
        load_document_with_focus(initial_focus_file);
    });

    // Autosave runs on every edit. Warn once until local backups work again.
    let backup_failed = StoredValue::new(false);
    let back_up_draft = move |backup: &LocalDraftBackup| {
        let failed = !save_local_draft(id, backup);
        if failed && !backup_failed.get_value() {
            on_flash("Could not back up the draft in this tab. Check that your edits save before leaving.".to_string());
        }
        backup_failed.set_value(failed);
    };

    let persist_draft_snapshot = move || {
        if let Some(ed) = editor.get_untracked()
            && ed.editing
            && ed.is_dirty()
        {
            back_up_draft(&ed.to_backup(js_sys::Date::now()));
        }
    };

    let dispatch_patch = move |initial_rev: u64, initial_req: UpdateContentDocumentRequest| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        spawn_local(async move {
            let mut next = Some((initial_rev, initial_req));
            while let Some((sent_rev, req)) = next.take() {
                let res = client.patch_document(id, &req).await;
                if !alive_tok.load(Ordering::Acquire) {
                    return;
                }
                match res {
                    Ok(updated) => {
                        let _ = set_doc_state.try_set(Some(Ok(updated.clone())));
                        let mut follow_up = None;
                        let mut still_dirty = false;
                        let _ = set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                follow_up = ed.on_save_ok(sent_rev, &updated);
                                still_dirty = ed.is_dirty();
                            }
                        });
                        if !still_dirty {
                            clear_local_draft(id);
                            let _ = set_recovered_draft.try_set(None);
                        }
                        next = follow_up;
                    }
                    Err(err) => {
                        if err.is_unauthorized() || err.reauth_url.is_some() {
                            on_auth_err(err);
                            break;
                        }
                        let is_conflict = err.is_version_conflict();
                        let ambiguous = err.ambiguous;
                        let msg = err.message;
                        let _ = set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                ed.on_save_err(is_conflict, msg, ambiguous);
                                back_up_draft(&ed.to_backup(js_sys::Date::now()));
                            }
                        });
                        break;
                    }
                }
            }
        });
    };

    let flush_save_now = move || {
        cancel_timer();
        let mut to_send = None;
        let _ = set_editor.try_update(|slot| {
            if let Some(ed) = slot.as_mut() {
                to_send = ed.begin_save();
            }
        });
        if let Some((rev, req)) = to_send {
            dispatch_patch(rev, req);
        }
    };

    let schedule_autosave = move || {
        persist_draft_snapshot();
        cancel_timer();
        if let Ok(handle) = set_timeout_with_handle(
            move || {
                let mut to_send = None;
                let _ = set_editor.try_update(|slot| {
                    if let Some(ed) = slot.as_mut() {
                        to_send = ed.begin_save();
                    }
                });
                if let Some((rev, req)) = to_send {
                    dispatch_patch(rev, req);
                }
            },
            Duration::from_millis(800),
        ) {
            debounce_timer.set_value(Some(handle));
        }
    };

    let commit_pending_tag = move || -> bool {
        let raw = tag_input.get_untracked();
        let trimmed = raw.trim().trim_end_matches(',').trim();
        if trimmed.is_empty() {
            set_tag_input.set(String::new());
            set_tag_error.set(None);
            return true;
        }
        let mut res = Ok(());
        set_editor.update(|slot| {
            if let Some(ed) = slot.as_mut() {
                res = ed.add_tag(trimmed);
            }
        });
        match res {
            Ok(()) => {
                load_gen.bump();
                set_tag_input.set(String::new());
                set_tag_error.set(None);
                schedule_autosave();
                true
            }
            Err(msg) => {
                set_tag_error.set(Some(msg.to_string()));
                false
            }
        }
    };

    let start_edit = move || {
        if lifecycle_busy.get_untracked()
            || loading_full.get_untracked()
            || secret_dirty.get_untracked()
            || upload_busy.get_untracked()
            || editor.get_untracked().is_some_and(|ed| ed.editing)
        {
            return;
        }
        let Some(Ok(doc)) = doc_state.get_untracked() else {
            return;
        };
        if !matches!(doc.my_access.as_str(), "owner" | "write") || doc.archived_at.is_some() {
            return;
        }
        clear_inline_secret();
        if !doc.body_truncated {
            load_gen.bump();
            edit_load_gen.bump();
            set_active_panel.set(DocPanel::Reader);
            sync_url_for_panel(DocPanel::Reader, HistoryMode::Diff, None, None);
            set_tag_error.set(None);
            set_editor.update(|slot| {
                if let Some(ed) = slot.as_mut() {
                    ed.enter_edit(&doc);
                }
            });
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = edit_load_gen.next_token() else {
            return;
        };
        set_loading_full.set(true);
        let include_arch = doc.archived_at.is_some();
        spawn_local(async move {
            let res = client.document_full(id, Some(doc), include_arch).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(full_doc) => {
                    let blocked = editor
                        .try_get_untracked()
                        .flatten()
                        .is_some_and(|ed| ed.editing)
                        || secret_dirty.try_get_untracked().unwrap_or(false)
                        || lifecycle_busy.try_get_untracked().unwrap_or(false)
                        || active_panel.try_get_untracked() != Some(DocPanel::Reader);
                    if !blocked {
                        load_gen.bump();
                        let _ = set_doc_state.try_set(Some(Ok(full_doc.clone())));
                        let _ = set_tag_error.try_set(None);
                        let _ = set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                ed.enter_edit(&full_doc);
                            }
                        });
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        on_flash(format!(
                            "Could not load complete document for editing: {}",
                            err.message
                        ));
                    }
                }
            }
            let _ = set_loading_full.try_set(false);
        });
    };

    let finish_edit_now = move || {
        if !commit_pending_tag() {
            return;
        }
        cancel_timer();
        let mut to_send = None;
        let mut closed_clean = false;
        set_editor.update(|slot| {
            if let Some(ed) = slot.as_mut() {
                to_send = ed.request_done();
                closed_clean = !ed.editing;
            }
        });
        if closed_clean {
            clear_local_draft(id);
            set_recovered_draft.set(None);
        }
        if let Some((rev, req)) = to_send {
            dispatch_patch(rev, req);
        }
    };

    let perform_reload_latest = move || {
        cancel_timer();
        clear_local_draft(id);
        set_recovered_draft.set(None);
        set_confirm_discard_conflict.set(false);
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = load_gen.next_token() else {
            return;
        };
        spawn_local(async move {
            let res = client.document_full(id, None, true).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(latest) => {
                    let _ = set_doc_state.try_set(Some(Ok(latest.clone())));
                    let _ = set_editor.try_update(|slot| {
                        if let Some(ed) = slot.as_mut() {
                            ed.reload_from_document(&latest);
                        }
                    });
                    on_flash("Reloaded latest version from server.".to_string());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        on_flash(err.message);
                    }
                }
            }
        });
    };

    let request_reload_latest = move |_| {
        let is_dirty_conflict = editor.get_untracked().is_some_and(|ed| {
            ed.editing && ed.is_dirty() && matches!(ed.banner, SaveBanner::Conflict { .. })
        });
        if is_dirty_conflict {
            set_confirm_discard_conflict.set(true);
        } else {
            perform_reload_latest();
        }
    };

    let copy_permalink = move |_| {
        let Some(window) = web_sys::window() else {
            return;
        };
        let Ok(origin) = window.location().origin() else {
            return;
        };
        let url = format!("{origin}{}", ConsoleRoute::document(id).to_href());
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let promise = window.navigator().clipboard().write_text(&url);
        spawn_local(async move {
            let res = JsFuture::from(promise).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(_) => on_flash("Document link copied to clipboard.".to_string()),
                Err(_) => on_flash("Clipboard permission denied.".to_string()),
            }
        });
    };

    let copy_body = move |_| {
        let Some(alive_tok) = alive.token() else {
            return;
        };
        if let Some(ed) = editor.get_untracked()
            && ed.editing
        {
            let text = ed.draft_body;
            if let Some(window) = web_sys::window() {
                let promise = window.navigator().clipboard().write_text(&text);
                spawn_local(async move {
                    let res = JsFuture::from(promise).await;
                    if !alive_tok.load(Ordering::Acquire) {
                        return;
                    }
                    match res {
                        Ok(_) => on_flash("Draft body copied to clipboard.".to_string()),
                        Err(_) => on_flash("Clipboard permission denied.".to_string()),
                    }
                });
            }
            return;
        }
        let Some(Ok(doc)) = doc_state.get_untracked() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let include_arch = doc.archived_at.is_some();
        spawn_local(async move {
            let full_body = if doc.body_truncated {
                let res = client.document_full(id, Some(doc), include_arch).await;
                if !alive_tok.load(Ordering::Acquire) {
                    return;
                }
                match res {
                    Ok(full) => {
                        let body = full.body.clone();
                        let _ = set_doc_state.try_set(Some(Ok(full)));
                        body
                    }
                    Err(err) => {
                        on_flash(format!("Failed loading full body to copy: {}", err.message));
                        return;
                    }
                }
            } else {
                doc.body
            };
            if let Some(window) = web_sys::window() {
                let promise = window.navigator().clipboard().write_text(&full_body);
                let res = JsFuture::from(promise).await;
                if !alive_tok.load(Ordering::Acquire) {
                    return;
                }
                match res {
                    Ok(_) => on_flash("Document body copied to clipboard.".to_string()),
                    Err(_) => on_flash("Clipboard permission denied.".to_string()),
                }
            }
        });
    };

    let reveal_inline_secret = move |_| {
        if inline_secret_busy.get_untracked() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_inline_secret_busy.set(true);
        spawn_local(async move {
            let res = client
                .reveal_document_secret(
                    id,
                    &SecretRevealRequest {
                        version: None,
                        reason: Some("Console inline secret reveal".to_string()),
                    },
                )
                .await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_inline_secret_busy.try_set(false);
            match res {
                Ok(resp) => {
                    let _ = set_inline_secret.try_set(Some(resp));
                    let _ = set_inline_secret_secs.try_set(SECRET_AUTOHIDE_SECS);
                    let _ = set_unmasked_keys.try_set(BTreeSet::new());
                    secret_tick_timer.update_value(|slot| {
                        if let Some(h) = slot.take() {
                            h.clear();
                        }
                        if let Ok(h) = set_interval_with_handle(
                            move || {
                                let mut done = false;
                                let _ = set_inline_secret_secs.try_update(|s| {
                                    if *s <= 1 {
                                        *s = 0;
                                        done = true;
                                    } else {
                                        *s -= 1;
                                    }
                                });
                                if done {
                                    clear_inline_secret();
                                }
                            },
                            Duration::from_secs(1),
                        ) {
                            *slot = Some(h);
                        }
                    });
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        on_flash(err.message);
                    }
                }
            }
        });
    };

    let is_loaded_ok = Memo::new(move |_| matches!(doc_state.get(), Some(Ok(_))));
    let is_editing = Memo::new(move |_| editor.get().is_some_and(|ed| ed.editing));
    let is_busy = Memo::new(move |_| editor.get().is_some_and(|ed| ed.is_busy()));

    let execute_archive_toggle = move |reason: Option<String>| {
        if is_editing.get_untracked()
            || secret_dirty.get_untracked()
            || upload_busy.get_untracked()
            || lifecycle_busy.get_untracked()
        {
            return;
        }
        edit_load_gen.bump();
        set_loading_full.set(false);
        let Some(Ok(doc)) = doc_state.get_untracked() else {
            return;
        };
        if doc.my_access != "owner" {
            on_flash("Only document owners can archive or restore.".to_string());
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let is_archived = doc.archived_at.is_some();
        let req = ContentDocumentMutationRequest {
            expected_version: doc.version,
            reason,
        };
        set_lifecycle_busy.set(true);
        spawn_local(async move {
            let res = if is_archived {
                client.restore_document(id, &req).await
            } else {
                client.archive_document(id, &req).await
            };
            if !alive_tok.load(Ordering::Acquire) {
                if let Err(err) = res {
                    on_flash(format!(
                        "Could not archive or restore the document: {}",
                        err.message
                    ));
                }
                return;
            }
            let _ = set_confirming_archive.try_set(false);
            let _ = set_archive_reason.try_set(String::new());
            match res {
                Ok(_) => {
                    on_flash(if is_archived {
                        "Document restored.".to_string()
                    } else {
                        "Document archived.".to_string()
                    });
                    load_document();
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        on_flash(err.message);
                    }
                }
            }
            let _ = set_lifecycle_busy.try_set(false);
        });
    };

    let open_panel = move |panel: DocPanel| -> bool {
        if panel != DocPanel::Reader && is_editing.get_untracked() {
            on_flash("Finish editing before switching panels.".to_string());
            return false;
        }
        if panel != DocPanel::Secret && secret_dirty.get_untracked() {
            on_flash("Save or discard unsaved secret edits before switching panels.".to_string());
            return false;
        }
        if panel != DocPanel::Files && upload_busy.get_untracked() {
            on_flash("Wait for or cancel the active upload before switching panels.".to_string());
            return false;
        }
        if panel != DocPanel::Reader {
            edit_load_gen.bump();
            set_loading_full.set(false);
            clear_inline_secret();
        }
        set_active_panel.set(panel);
        sync_url_for_panel(
            panel,
            history_mode_state.get_untracked(),
            history_ver_state.get_untracked(),
            history_cmp_state.get_untracked(),
        );
        true
    };

    // Jump directly to Files or Secret panel when opened from a search match hit.
    Effect::new(move || {
        let Some(target) = focus_target.get() else {
            return;
        };
        let Some(Ok(doc)) = doc_state.get() else {
            return;
        };
        match target {
            DocumentFocusTarget::File(fid) => {
                if open_panel(DocPanel::Files) {
                    set_highlighted_file_id.set(Some(fid));
                    if !doc.files.iter().any(|f| f.id == fid) {
                        load_document_with_focus(Some(fid));
                    }
                }
            }
            DocumentFocusTarget::SecretField(key) => {
                if secrets_enabled
                    && (doc.can_manage_secret || doc.can_reveal_secret)
                    && open_panel(DocPanel::Secret)
                {
                    set_highlighted_secret_key.set(Some(key));
                }
            }
        }
        let _ = on_clear_focus.try_run(());
    });

    let overlay_state = use_context::<AppOverlayState>();
    // Document-scoped keyboard shortcuts:
    // - Edit mode: Cmd/Ctrl+S saves immediately, Esc triggers Done (save-and-exit).
    // - Read mode: `e` edit, `]` toggle inspector, `1`..`4` switch Document/History/Links/Files.
    let reader_keydown = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        if has_blocking_dialog() || overlay_state.is_some_and(|o| o.search_open.get_untracked()) {
            return;
        }
        if is_editing.get_untracked() {
            let key = ev.key();
            if (ev.meta_key() || ev.ctrl_key()) && !ev.alt_key() && key.eq_ignore_ascii_case("s") {
                ev.prevent_default();
                if commit_pending_tag() {
                    flush_save_now();
                }
                return;
            }
            if key == "Escape" && !ev.meta_key() && !ev.ctrl_key() && !ev.alt_key() {
                ev.prevent_default();
                finish_edit_now();
                return;
            }
            return;
        }

        if ev.meta_key()
            || ev.ctrl_key()
            || ev.alt_key()
            || ev.repeat()
            || is_typing_target(ev.target())
            || secret_dirty.get_untracked()
            || upload_busy.get_untracked()
        {
            return;
        }
        if !matches!(doc_state.get_untracked(), Some(Ok(_))) {
            return;
        }
        match ev.key().as_str() {
            "e" => {
                ev.prevent_default();
                start_edit();
            }
            "]" => {
                ev.prevent_default();
                set_inspector_open.update(|v| *v = !*v);
            }
            "1" => {
                ev.prevent_default();
                open_panel(DocPanel::Reader);
            }
            "2" => {
                ev.prevent_default();
                open_panel(DocPanel::History);
            }
            "3" => {
                ev.prevent_default();
                open_panel(DocPanel::Relations);
            }
            "4" => {
                ev.prevent_default();
                open_panel(DocPanel::Files);
            }
            _ => {}
        }
    });

    // Flush unsaved edits to server/sessionStorage when tab hides or unloads.
    let vis_listener = window_event_listener(ev::visibilitychange, move |_| {
        if web_sys::window()
            .and_then(|w| w.document())
            .is_some_and(|d| d.hidden())
            && is_editing.get_untracked()
        {
            persist_draft_snapshot();
            flush_save_now();
        }
    });
    let pagehide_listener = window_event_listener(ev::pagehide, move |_| {
        if is_editing.get_untracked() {
            persist_draft_snapshot();
            flush_save_now();
        }
    });

    on_cleanup(move || {
        reader_keydown.remove();
        vis_listener.remove();
        pagehide_listener.remove();
    });

    // Parsed email envelope & headings for the Read view + Details Inspector
    let parsed_email = Memo::new(move |_| {
        doc_state
            .get()
            .and_then(Result::ok)
            .map(|d| extract_email_envelope(&d.body, d.external_key.as_deref()))
    });

    let display_body =
        Signal::derive(move || parsed_email.get().map(|p| p.body).unwrap_or_default());

    let toc_headings = Memo::new(move |_| -> Vec<HeadingEntry> {
        let body = display_body.get();
        parse_markdown_with(&body, Some(ConsoleRoute::canonicalize_search))
            .headings
            .into_iter()
            .filter(|h| h.level <= 3)
            .collect()
    });

    let collapsible_heading_ids = Memo::new(move |_| -> Vec<String> {
        toc_headings
            .get()
            .into_iter()
            .filter(|h| h.level == 2 || h.level == 3)
            .map(|h| h.id)
            .collect()
    });

    let discard_conflict_spec = Signal::derive(move || {
        confirm_discard_conflict.get().then(|| ConfirmDialogSpec {
            title: "Discard unsaved changes?".to_string(),
            body: "Reloading the latest server version will replace your unsaved draft. Copy your draft first if you want to keep it.".to_string(),
            confirm_label: "Discard & reload".to_string(),
            danger: true,
        })
    });

    view! {
        {move || match doc_state.get() {
            None => view! { <div class="sheet"><p class="muted">"Loading document..."</p></div> }.into_any(),
            Some(Err(err)) => view! {
                <div class="sheet">
                    <div class="banner banner-err">
                        <span>{err.message}</span>
                        <button type="button" class="btn btn-sm" on:click=move |_| load_document()>
                            "Retry"
                        </button>
                    </div>
                    <button type="button" class="btn" on:click=move |_| on_back(None)>
                        "Back to documents"
                    </button>
                </div>
            }.into_any(),
            Some(Ok(_)) => view! { <span class="u-hidden"></span> }.into_any(),
        }}

        <Show when=move || is_loaded_ok.get()>
            <div class="u-mb-12 u-flex u-justify-between u-items-center u-gap-10 u-flex-wrap">
                <div class="crumb-row">
                    {move || previous_doc.and_then(|sig| sig.get()).map(|(_, prev_title)| view! {
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                if let Some(cb) = on_pop_previous_doc {
                                    let _ = cb.try_run(());
                                }
                            }
                        >
                            <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                            <span>{format!("Back to {prev_title}")}</span>
                        </button>
                    })}
                    <button
                        type="button"
                        class="btn btn-sm"
                        on:click=move |_| {
                            let sp = doc_state
                                .get_untracked()
                                .and_then(Result::ok)
                                .and_then(|d| SpaceName::try_new(d.space).ok());
                            on_back(sp);
                        }
                    >
                        <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                        <span>
                            {move || {
                                doc_state
                                    .get()
                                    .and_then(Result::ok)
                                    .map(|d| d.space)
                                    .unwrap_or_else(|| "documents".to_string())
                            }}
                        </span>
                    </button>
                    <span class="mono">
                        {move || doc_state.get().and_then(Result::ok).map(|d| format!("v{}", d.version)).unwrap_or_default()}
                    </span>
                    <span
                        class="muted u-text-12"
                        title=move || doc_state.get().and_then(Result::ok).map(|d| d.updated_at).unwrap_or_default()
                    >
                        {move || {
                            doc_state
                                .get()
                                .and_then(Result::ok)
                                .map(|d| format_relative_past(Some(&d.updated_at), &d.updated_at))
                                .unwrap_or_default()
                        }}
                    </span>
                    <Show when=move || doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some())>
                        <span class="badge badge-warn">"Archived"</span>
                    </Show>
                    <Show when=move || is_editing.get()>
                        <span class="badge badge-ok">
                            {move || editor.get().map_or("", |ed| ed.banner.label())}
                        </span>
                    </Show>
                </div>

                <div class="pill-group">
                    <button
                        type="button"
                        class="btn btn-sm"
                        class:btn-primary=move || active_panel.get() == DocPanel::Reader
                        on:click=move |_| { open_panel(DocPanel::Reader); }
                    >
                        "Document"
                    </button>
                    <button
                        type="button"
                        class="btn btn-sm"
                        class:btn-primary=move || active_panel.get() == DocPanel::History
                        on:click=move |_| { open_panel(DocPanel::History); }
                    >
                        "History"
                    </button>
                    <button
                        type="button"
                        class="btn btn-sm"
                        class:btn-primary=move || active_panel.get() == DocPanel::Relations
                        on:click=move |_| { open_panel(DocPanel::Relations); }
                    >
                        "Links"
                    </button>
                    <button
                        type="button"
                        class="btn btn-sm"
                        aria-label="Attached files"
                        class:btn-primary=move || active_panel.get() == DocPanel::Files
                        on:click=move |_| { open_panel(DocPanel::Files); }
                    >
                        {move || {
                            let count = doc_state
                                .get()
                                .and_then(Result::ok)
                                .map(|d| d.files.len())
                                .unwrap_or(0);
                            if count > 0 {
                                format!("Files ({count})")
                            } else {
                                "Files".to_string()
                            }
                        }}
                    </button>
                    <button
                        type="button"
                        class="btn btn-sm"
                        aria-label="Access and sharing"
                        class:btn-primary=move || active_panel.get() == DocPanel::Access
                        on:click=move |_| { open_panel(DocPanel::Access); }
                    >
                        "Access"
                    </button>
                    <Show when=move || {
                        secrets_enabled
                            && doc_state
                                .get()
                                .and_then(Result::ok)
                                .is_some_and(|d| d.can_manage_secret || d.can_reveal_secret)
                    }>
                        <button
                            type="button"
                            class="btn btn-sm"
                            class:btn-primary=move || active_panel.get() == DocPanel::Secret
                            on:click=move |_| { open_panel(DocPanel::Secret); }
                        >
                            {move || {
                                if doc_state.get().and_then(Result::ok).is_some_and(|d| d.has_secret) {
                                    "Secret *"
                                } else {
                                    "Secret"
                                }
                            }}
                        </button>
                    </Show>
                    <Show when=move || {
                        doc_state
                            .get()
                            .and_then(Result::ok)
                            .is_some_and(|d| d.my_access == "owner")
                    }>
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=move || lifecycle_busy.get() || is_editing.get() || secret_dirty.get() || upload_busy.get()
                            on:click=move |_| set_confirming_archive.update(|v| *v = !*v)
                        >
                            {move || {
                                if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                    "Restore"
                                } else {
                                    "Archive"
                                }
                            }}
                        </button>
                    </Show>
                </div>
            </div>

            <Show when=move || confirming_archive.get()>
                <div class="banner banner-warn u-mb-12">
                    <form
                        class="inline-form u-w-full"
                        on:submit=move |ev: ev::SubmitEvent| {
                            ev.prevent_default();
                            let r = archive_reason.get_untracked();
                            let reason = (!r.trim().is_empty()).then(|| r.trim().to_string());
                            execute_archive_toggle(reason);
                        }
                    >
                        <span>
                            {move || {
                                if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                    "Restore this document?"
                                } else {
                                    "Archive this document?"
                                }
                            }}
                        </span>
                        <input
                            type="text"
                            class="text-input"
                            placeholder="Optional reason for audit log..."
                            aria-label="Archive or restore reason"
                            prop:value=move || archive_reason.get()
                            on:input=move |ev| set_archive_reason.set(event_target_value(&ev))
                        />
                        <button
                            type="submit"
                            class="btn btn-danger-solid btn-sm"
                            disabled=move || lifecycle_busy.get()
                        >
                            {move || {
                                let arch = doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some());
                                if lifecycle_busy.get() {
                                    "Working..."
                                } else if arch {
                                    "Confirm restore"
                                } else {
                                    "Confirm archive"
                                }
                            }}
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=move || lifecycle_busy.get()
                            on:click=move |_| set_confirming_archive.set(false)
                        >
                            "Cancel"
                        </button>
                    </form>
                </div>
            </Show>

            <Show when=move || active_panel.get() == DocPanel::History>
                {move || {
                    let cur_v = doc_state
                        .get()
                        .and_then(Result::ok)
                        .map(|d| d.version)
                        .unwrap_or(1);
                    view! {
                        <HistoryPanel
                            api=api_store.get_value()
                            document_id=id
                            current_version=cur_v
                            initial_mode=history_mode_state.get_untracked()
                            initial_version=history_ver_state.get_untracked()
                            initial_compare_from=history_cmp_state.get_untracked()
                            on_history_state=Callback::new(move |(m, v, c): (HistoryMode, Option<i32>, Option<i32>)| {
                                set_history_mode_state.set(m);
                                set_history_ver_state.set(v);
                                set_history_cmp_state.set(c);
                                if active_panel.get_untracked() == DocPanel::History {
                                    sync_url_for_panel(DocPanel::History, m, v, c);
                                }
                            })
                            on_navigate_href=on_navigate_href
                            on_close=Callback::new(move |()| {
                                let _ = open_panel(DocPanel::Reader);
                            })
                            on_auth_err=Callback::new(on_auth_err)
                        />
                    }
                }}
            </Show>

            <Show when=move || active_panel.get() != DocPanel::History>
                <div
                    class="reader-layout"
                    class:reader-layout-inspector=move || {
                        active_panel.get() == DocPanel::Reader && !is_editing.get() && inspector_open.get()
                    }
                    class:reader-drop-active=move || dragging_files.get()
                    on:dragover=move |ev: web_sys::DragEvent| {
                        let can_drop = doc_state
                            .get_untracked()
                            .and_then(Result::ok)
                            .is_some_and(|d| {
                                matches!(d.my_access.as_str(), "owner" | "write")
                                    && d.archived_at.is_none()
                            });
                        if can_drop && can_access_vault.get_untracked() && !is_editing.get_untracked() {
                            ev.prevent_default();
                            set_dragging_files.set(true);
                        }
                    }
                    on:dragleave=move |_| set_dragging_files.set(false)
                    on:drop=move |ev: web_sys::DragEvent| {
                        set_dragging_files.set(false);
                        if active_panel.get_untracked() == DocPanel::Reader
                            && can_access_vault.get_untracked()
                            && !is_editing.get_untracked()
                        {
                            ev.prevent_default();
                            if open_panel(DocPanel::Files) {
                                on_flash("Drop your file in the Attachments panel to upload.".to_string());
                            }
                        }
                    }
                >
                    <article class="sheet reader-main" class:editing=move || is_editing.get() && active_panel.get() == DocPanel::Reader>
                        <Show when=move || active_panel.get() == DocPanel::Reader>
                            <div class="sheet-header">
                                <div class="pill-group">
                                    <Show when=move || !is_editing.get()>
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| set_raw_markdown.update(|v| *v = !*v)
                                        >
                                            {move || if raw_markdown.get() { "Rendered" } else { "Source" }}
                                        </button>
                                    </Show>
                                    <button type="button" class="btn btn-sm" on:click=copy_body>
                                        <Icon name=IconName::Copy size=IconSize::Sm />
                                        <span>"Copy"</span>
                                    </button>
                                    <button type="button" class="btn btn-sm" on:click=copy_permalink>
                                        <Icon name=IconName::Link size=IconSize::Sm />
                                        <span>"Copy link"</span>
                                    </button>
                                </div>

                                <div class="pill-group">
                                    <Show when=move || !is_editing.get()>
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            aria-pressed=move || if inspector_open.get() { "true" } else { "false" }
                                            title="Toggle details inspector (])"
                                            on:click=move |_| set_inspector_open.update(|v| *v = !*v)
                                        >
                                            <Icon name=IconName::Sidebar size=IconSize::Sm />
                                            <span>{move || if inspector_open.get() { "Hide details" } else { "Details" }}</span>
                                        </button>
                                    </Show>
                                    <Show when=move || {
                                        doc_state.get().and_then(Result::ok).is_some_and(|d| {
                                            matches!(d.my_access.as_str(), "owner" | "write")
                                                && d.archived_at.is_none()
                                        })
                                    }>
                                        <Show
                                            when=move || is_editing.get()
                                            fallback=move || view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-primary btn-sm"
                                                    disabled=move || loading_full.get() || lifecycle_busy.get()
                                                    on:click=move |_| start_edit()
                                                >
                                                    <Icon name=IconName::Edit size=IconSize::Sm />
                                                    <span>{move || if loading_full.get() { "Loading..." } else { "Edit" }}</span>
                                                </button>
                                            }
                                        >
                                            <button
                                                type="button"
                                                class="btn btn-primary btn-sm"
                                                disabled=move || is_busy.get()
                                                on:click=move |_| finish_edit_now()
                                            >
                                                {move || if is_busy.get() { "Saving..." } else { "Done" }}
                                            </button>
                                        </Show>
                                    </Show>
                                </div>
                            </div>

                            {move || {
                                let backup = recovered_draft.get()?;
                                let can_edit = doc_state.get().and_then(Result::ok).is_some_and(|d| {
                                    matches!(d.my_access.as_str(), "owner" | "write")
                                        && d.archived_at.is_none()
                                });
                                if !can_edit {
                                    return None;
                                }
                                let backup_restore = backup;
                                Some(view! {
                                    <div class="banner banner-warn u-mb-12" role="status">
                                        <span>"An unsaved draft from this browser session is available."</span>
                                        <div class="pill-group">
                                            <button
                                                type="button"
                                                class="btn btn-primary btn-sm"
                                                on:click=move |_| {
                                                    if !is_editing.get_untracked() {
                                                        start_edit();
                                                    }
                                                    let b = backup_restore.clone();
                                                    set_editor.update(|slot| {
                                                        if let Some(ed) = slot.as_mut() {
                                                            ed.restore_backup(&b);
                                                        }
                                                    });
                                                    set_recovered_draft.set(None);
                                                    schedule_autosave();
                                                }
                                            >
                                                "Restore draft"
                                            </button>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                on:click=move |_| {
                                                    clear_local_draft(id);
                                                    set_recovered_draft.set(None);
                                                }
                                            >
                                                "Discard"
                                            </button>
                                        </div>
                                    </div>
                                })
                            }}

                            {move || editor.get().and_then(|ed| match ed.banner {
                                SaveBanner::Conflict { message } => Some(view! {
                                    <div class="banner banner-err u-mb-12" role="alert">
                                        <span>{format!("Version conflict: {message}")}</span>
                                        <div class="pill-group">
                                            <button type="button" class="btn btn-sm" on:click=copy_body>
                                                "Copy draft"
                                            </button>
                                            <button type="button" class="btn btn-sm" on:click=request_reload_latest>
                                                "Reload latest"
                                            </button>
                                        </div>
                                    </div>
                                }.into_any()),
                                SaveBanner::Error { message, ambiguous } => Some(view! {
                                    <div class="banner banner-err u-mb-12" role="alert">
                                        <span>
                                            {if ambiguous {
                                                format!("{message} (reload to verify whether the server applied it)")
                                            } else {
                                                message
                                            }}
                                        </span>
                                        <div class="pill-group">
                                            <button type="button" class="btn btn-sm" on:click=move |_| flush_save_now()>
                                                "Retry"
                                            </button>
                                            <button type="button" class="btn btn-sm" on:click=request_reload_latest>
                                                "Reload"
                                            </button>
                                        </div>
                                    </div>
                                }.into_any()),
                                _ => None,
                            })}

                            <Show
                                when=move || is_editing.get()
                                fallback=move || {
                                    view! {
                                        <h1 class="doc-title">
                                            {move || doc_state.get().and_then(Result::ok).map(|d| d.title).unwrap_or_default()}
                                        </h1>

                                        {move || parsed_email.get().and_then(|p| p.envelope).map(|env| {
                                            let from_str = env.from.unwrap_or_default();
                                            let date_str = env.date.unwrap_or_default();
                                            let byline = match (from_str.is_empty(), date_str.is_empty()) {
                                                (false, false) => format!("{from_str} - {date_str}"),
                                                (false, true) => from_str,
                                                (true, false) => date_str,
                                                (true, true) => String::new(),
                                            };
                                            (!byline.is_empty()).then(|| view! {
                                                <div class="doc-email-byline muted u-text-13 u-mb-10">
                                                    <Icon name=IconName::Mail size=IconSize::Sm />
                                                    <span>{byline}</span>
                                                </div>
                                            })
                                        })}

                                        <div class="tag-list">
                                            {move || {
                                                let cur_space = doc_state
                                                    .get()
                                                    .and_then(Result::ok)
                                                    .and_then(|d| SpaceName::try_new(d.space).ok());
                                                doc_state
                                                    .get()
                                                    .and_then(Result::ok)
                                                    .map(|d| d.tags)
                                                    .unwrap_or_default()
                                                    .into_iter()
                                                    .map(|tag| {
                                                        let tag_click = tag.clone();
                                                        let sp_click = cur_space.clone();
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="tag tag-btn"
                                                                on:click=move |_| {
                                                                    let _ = on_navigate.try_run(ConsoleRoute::Documents {
                                                                        space: sp_click.clone(),
                                                                        query: None,
                                                                        tags: vec![tag_click.clone()],
                                                                        origin: None,
                                                                        source_prefix: None,
                                                                        sort: None,
                                                                        expiring: false,
                                                                        archived: false,
                                                                    });
                                                                }
                                                            >
                                                                {format!("#{tag}")}
                                                            </button>
                                                        }
                                                    })
                                                    .collect_view()
                                            }}
                                        </div>

                                        <Show when=move || {
                                            secrets_enabled
                                                && doc_state.get().and_then(Result::ok).is_some_and(|d| {
                                                    d.has_secret && d.can_reveal_secret
                                                })
                                        }>
                                            <div class="inline-secret-bar u-my-14-8" role="region" aria-label="Document vault secret">
                                                <div class="inline-secret-head">
                                                    <span class="u-flex u-items-center u-gap-6">
                                                        <Icon name=IconName::Lock size=IconSize::Sm />
                                                        <strong>"Vault secret"</strong>
                                                        <Show when=move || inline_secret.get().is_some()>
                                                            <span class="badge badge-warn tabular">
                                                                {move || format!("Hides in {}s", inline_secret_secs.get())}
                                                            </span>
                                                        </Show>
                                                    </span>
                                                    <div class="pill-group">
                                                        <Show
                                                            when=move || inline_secret.get().is_some()
                                                            fallback=move || view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    disabled=move || inline_secret_busy.get()
                                                                    on:click=reveal_inline_secret
                                                                >
                                                                    <Icon name=IconName::Eye size=IconSize::Sm />
                                                                    <span>{move || if inline_secret_busy.get() { "Revealing..." } else { "Reveal secret" }}</span>
                                                                </button>
                                                            }
                                                        >
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| clear_inline_secret()
                                                            >
                                                                <Icon name=IconName::EyeOff size=IconSize::Sm />
                                                                <span>"Hide"</span>
                                                            </button>
                                                        </Show>
                                                        <button
                                                            type="button"
                                                            class="btn btn-ghost btn-sm"
                                                            on:click=move |_| { open_panel(DocPanel::Secret); }
                                                        >
                                                            "Manage"
                                                        </button>
                                                    </div>
                                                </div>

                                                {move || inline_secret.get().map(|sec| {
                                                    let fields = extract_secret_fields(&sec);
                                                    view! {
                                                        <div class="inline-secret-fields">
                                                            {fields.into_iter().map(|(k, v)| {
                                                                let k_toggle = k.clone();
                                                                let k_check = k.clone();
                                                                let k_copy = k.clone();
                                                                let k_copied = k.clone();
                                                                let k_copied_lbl = k.clone();
                                                                let v_copy = v.clone();
                                                                let v_show = v;
                                                                view! {
                                                                    <div class="inline-secret-row">
                                                                        <code class="inline-secret-key">{k}</code>
                                                                        <code class="inline-secret-val">
                                                                            {move || if unmasked_keys.get().contains(&k_check) {
                                                                                v_show.clone()
                                                                            } else {
                                                                                "********".to_string()
                                                                            }}
                                                                        </code>
                                                                        <div class="pill-group">
                                                                            <button
                                                                                type="button"
                                                                                class="btn btn-ghost btn-sm"
                                                                                aria-label="Toggle field visibility"
                                                                                on:click=move |_| {
                                                                                    set_unmasked_keys.update(|set| {
                                                                                        if !set.remove(&k_toggle) {
                                                                                            set.insert(k_toggle.clone());
                                                                                        }
                                                                                    });
                                                                                }
                                                                            >
                                                                                {move || if unmasked_keys.get().contains(&k_copy) { "Mask" } else { "Show" }}
                                                                            </button>
                                                                            <button
                                                                                type="button"
                                                                                class="btn btn-sm"
                                                                                on:click=move |_| {
                                                                                    if let Some(window) = web_sys::window() {
                                                                                        let key = k_copied.clone();
                                                                                        myctx_ui::copy_to_clipboard(window.navigator().clipboard().write_text(&v_copy), move |copied| {
                                                                                            if !copied {
                                                                                                on_flash("Could not copy the secret to the clipboard.".to_string());
                                                                                                return;
                                                                                            }
                                                                                            let _ = set_copied_secret_key.try_set(Some(key));
                                                                                            let _ = copy_badge_timer.try_update_value(|slot| {
                                                                                                if let Some(h) = slot.take() {
                                                                                                    h.clear();
                                                                                                }
                                                                                                if let Ok(h) = set_timeout_with_handle(
                                                                                                    move || {
                                                                                                        let _ = set_copied_secret_key.try_set(None);
                                                                                                    },
                                                                                                    Duration::from_millis(1600),
                                                                                                ) {
                                                                                                    *slot = Some(h);
                                                                                                }
                                                                                            });
                                                                                        });
                                                                                    }
                                                                                }
                                                                            >
                                                                                {move || if copied_secret_key.get().as_deref() == Some(k_copied_lbl.as_str()) {
                                                                                    "Copied"
                                                                                } else {
                                                                                    "Copy"
                                                                                }}
                                                                            </button>
                                                                        </div>
                                                                    </div>
                                                                }
                                                            }).collect_view()}
                                                        </div>
                                                    }
                                                })}
                                            </div>
                                        </Show>

                                        <Show
                                            when=move || !raw_markdown.get()
                                            fallback=move || view! {
                                                <div class="doc-body">{move || doc_state.get().and_then(Result::ok).map(|d| d.body).unwrap_or_default()}</div>
                                            }
                                        >
                                            <MarkdownBodyView
                                                source=display_body
                                                on_navigate_href=on_navigate_href
                                                canonicalize_internal=ConsoleRoute::canonicalize_search
                                                collapsible=true
                                                collapsed_sections=collapsed_sections.into()
                                                on_toggle_section=Callback::new(move |hid: String| {
                                                    set_collapsed_sections.update(|set| {
                                                        if !set.remove(&hid) {
                                                            set.insert(hid);
                                                        }
                                                    });
                                                })
                                            />
                                        </Show>
                                        <Show when=move || doc_state.get().and_then(Result::ok).is_some_and(|d| d.body_truncated)>
                                            <div class="banner banner-warn u-mt-16">
                                                <span>"Showing first part of a long document."</span>
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || loading_full.get()
                                                    on:click=move |_| {
                                                        let Some(Ok(doc)) = doc_state.get_untracked() else { return };
                                                        let Some(client) = api_store.try_get_value() else { return };
                                                        let Some(alive_tok) = alive.token() else { return };
                                                        let include_arch = doc.archived_at.is_some();
                                                        set_loading_full.set(true);
                                                        spawn_local(async move {
                                                            let res = client.document_full(id, Some(doc), include_arch).await;
                                                            if !alive_tok.load(Ordering::Acquire) {
                                                                return;
                                                            }
                                                            match res {
                                                                Ok(full) => {
                                                                    let _ = set_doc_state.try_set(Some(Ok(full)));
                                                                }
                                                                Err(err) => {
                                                                    if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                        on_auth_err(err);
                                                                    } else {
                                                                        on_flash(err.message);
                                                                    }
                                                                }
                                                            }
                                                            let _ = set_loading_full.try_set(false);
                                                        });
                                                    }
                                                >
                                                    {move || if loading_full.get() { "Loading..." } else { "Load full body" }}
                                                </button>
                                            </div>
                                        </Show>
                                    }
                                }
                            >
                                <div>
                                    <input
                                        class="title-input"
                                        type="text"
                                        maxlength=DocumentTitle::MAX_CHARS.to_string()
                                        prop:value=move || editor.get().map(|ed| ed.draft_title).unwrap_or_default()
                                        on:input=move |ev| {
                                            let val = event_target_value(&ev);
                                            load_gen.bump();
                                            set_editor.update(|slot| {
                                                if let Some(ed) = slot.as_mut() {
                                                    ed.set_title(val);
                                                }
                                            });
                                            schedule_autosave();
                                        }
                                    />
                                    {move || {
                                        let raw = editor.get().map(|ed| ed.draft_title).unwrap_or_default();
                                        match DocumentTitle::try_new(&raw) {
                                            Ok(_) => view! {
                                                <div class="muted u-mt-4">
                                                    {format!("{}/{} chars", raw.chars().count(), DocumentTitle::MAX_CHARS)}
                                                </div>
                                            }.into_any(),
                                            Err(err) => view! {
                                                <div class="field-error">{err.to_string()}</div>
                                            }.into_any(),
                                        }
                                    }}

                                    <div class="tag-list u-mt-12">
                                        {move || editor
                                            .get()
                                            .map(|ed| ed.draft_tags)
                                            .unwrap_or_default()
                                            .into_iter()
                                            .map(|tag| {
                                                let label = tag.clone();
                                                view! {
                                                    <span class="tag">
                                                        <span>{format!("#{label}")}</span>
                                                        <button
                                                            type="button"
                                                            class="u-border-none u-bg-none u-text-inherit u-pointer u-px-2"
                                                            aria-label=format!("Remove tag {label}")
                                                            on:click=move |_| {
                                                                load_gen.bump();
                                                                set_editor.update(|slot| {
                                                                    if let Some(ed) = slot.as_mut() {
                                                                        ed.remove_tag(&tag);
                                                                    }
                                                                });
                                                                schedule_autosave();
                                                            }
                                                        >
                                                            "x"
                                                        </button>
                                                    </span>
                                                }
                                            })
                                            .collect_view()}
                                    </div>

                                    <form
                                        on:submit=move |ev: ev::SubmitEvent| {
                                            ev.prevent_default();
                                            let _ = commit_pending_tag();
                                        }
                                        class="u-flex u-gap-8 u-mb-14"
                                    >
                                        <input
                                            type="text"
                                            placeholder="Add tag (Enter or comma)..."
                                            maxlength=Tag::MAX_CHARS.to_string()
                                            class="text-input u-min-w-240"
                                            prop:value=move || tag_input.get()
                                            on:input=move |ev| {
                                                let val = event_target_value(&ev);
                                                if val.contains(',') {
                                                    let parts: Vec<String> = val
                                                        .split(',')
                                                        .map(|s| s.trim().to_string())
                                                        .filter(|s| !s.is_empty())
                                                        .collect();
                                                    set_tag_input.set(String::new());
                                                    for part in parts {
                                                        set_tag_input.set(part);
                                                        if !commit_pending_tag() {
                                                            break;
                                                        }
                                                    }
                                                } else {
                                                    set_tag_input.set(val);
                                                }
                                            }
                                            on:keydown=move |ev: ev::KeyboardEvent| {
                                                if ev.key() == "Backspace" && tag_input.get_untracked().is_empty() {
                                                    let last = editor
                                                        .get_untracked()
                                                        .and_then(|ed| ed.draft_tags.last().cloned());
                                                    if let Some(t) = last {
                                                        load_gen.bump();
                                                        set_editor.update(|slot| {
                                                            if let Some(ed) = slot.as_mut() {
                                                                ed.remove_tag(&t);
                                                            }
                                                        });
                                                        schedule_autosave();
                                                    }
                                                }
                                            }
                                            on:blur=move |_| {
                                                if !tag_input.get_untracked().trim().is_empty() {
                                                    let _ = commit_pending_tag();
                                                }
                                            }
                                        />
                                        <button type="submit" class="btn btn-sm">"Add tag"</button>
                                    </form>
                                    {move || tag_error.get().map(|e| view! { <div class="field-error u-mb-10">{e}</div> })}

                                    <textarea
                                        class="body-textarea"
                                        aria-label="Document Markdown body"
                                        prop:value=move || editor.get().map(|ed| ed.draft_body).unwrap_or_default()
                                        on:input=move |ev| {
                                            let val = event_target_value(&ev);
                                            load_gen.bump();
                                            set_editor.update(|slot| {
                                                if let Some(ed) = slot.as_mut() {
                                                    ed.set_body(val);
                                                }
                                            });
                                            schedule_autosave();
                                        }
                                    />
                                </div>
                            </Show>
                        </Show>

                        <Show when=move || active_panel.get() == DocPanel::Files>
                            {move || {
                                let files_sig = Signal::derive(move || {
                                    doc_state
                                        .get()
                                        .and_then(Result::ok)
                                        .map(|d| d.files)
                                        .unwrap_or_default()
                                });
                                let can_write = doc_state
                                    .get()
                                    .and_then(Result::ok)
                                    .is_some_and(|d| {
                                        matches!(d.my_access.as_str(), "owner" | "write")
                                            && d.archived_at.is_none()
                                    });
                                let is_owner = doc_state
                                    .get()
                                    .and_then(Result::ok)
                                    .is_some_and(|d| d.my_access == "owner" && d.archived_at.is_none());
                                view! {
                                    <AttachmentsPanel
                                        api=api_store.get_value()
                                        document_id=id
                                        user_id=user_id_store.get_value()
                                        files=files_sig
                                        highlight_file_id=highlighted_file_id.into()
                                        can_write=can_write
                                        is_owner=is_owner
                                        secrets_enabled=secrets_enabled
                                        can_access_vault=can_access_vault
                                        uploads=uploads_store.get_value()
                                        on_upload_busy=Callback::new(move |busy| set_upload_busy.set(busy))
                                        on_preview=Callback::new(move |t| set_preview_target.set(Some(t)))
                                        on_reload_doc=Callback::new(move |()| load_document())
                                        on_flash=Callback::new(on_flash)
                                        on_auth_err=Callback::new(on_auth_err)
                                    />
                                }
                            }}
                        </Show>

                        <Show when=move || active_panel.get() == DocPanel::Relations>
                            {move || {
                                let can_write = doc_state
                                    .get()
                                    .and_then(Result::ok)
                                    .is_some_and(|d| {
                                        matches!(d.my_access.as_str(), "owner" | "write")
                                            && d.archived_at.is_none()
                                    });
                                view! {
                                    <RelationsPanel
                                        api=api_store.get_value()
                                        document_id=id
                                        can_write=can_write
                                        can_import_email=can_import_email.get()
                                        on_import_email=Callback::new(move |()| {
                                            let _ = on_navigate.try_run(ConsoleRoute::Feed {
                                                source: None,
                                                status: FeedStatusFilter::New,
                                                query: None,
                                                link: Some(id),
                                            });
                                        })
                                        on_open_doc=Callback::new(move |doc_id| {
                                            if let Some(cb) = on_open_related_doc {
                                                let cur_title = doc_state
                                                    .get_untracked()
                                                    .and_then(Result::ok)
                                                    .map(|d| d.title)
                                                    .unwrap_or_else(|| "Document".to_string());
                                                let _ = cb.try_run((id, doc_id, cur_title));
                                            } else {
                                                let _ = on_navigate.try_run(ConsoleRoute::document(doc_id));
                                            }
                                        })
                                        on_flash=Callback::new(on_flash)
                                        on_auth_err=Callback::new(on_auth_err)
                                    />
                                }
                            }}
                        </Show>

                        <Show when=move || active_panel.get() == DocPanel::Access>
                            {move || {
                                let Some(Ok(cur_doc)) = doc_state.get() else {
                                    return view! { <span></span> }.into_any();
                                };
                                let doc_sig = Signal::derive(move || {
                                    doc_state
                                        .get()
                                        .and_then(Result::ok)
                                        .unwrap_or_else(|| cur_doc.clone())
                                });
                                view! {
                                    <AccessPanel
                                        api=api_store.get_value()
                                        doc=doc_sig
                                        current_username=username_store.get_value()
                                        allowed_spaces=allowed_spaces
                                        on_reload_doc=Callback::new(move |()| load_document())
                                        on_flash=Callback::new(on_flash)
                                        on_auth_err=Callback::new(on_auth_err)
                                    />
                                }.into_any()
                            }}
                        </Show>

                        <Show when=move || active_panel.get() == DocPanel::Secret>
                            {move || {
                                let Some(Ok(cur_doc)) = doc_state.get() else {
                                    return view! { <span></span> }.into_any();
                                };
                                let doc_sig = Signal::derive(move || {
                                    doc_state
                                        .get()
                                        .and_then(Result::ok)
                                        .unwrap_or_else(|| cur_doc.clone())
                                });
                                view! {
                                    <SecretPanel
                                        api=api_store.get_value()
                                        doc=doc_sig
                                        highlight_secret_key=highlighted_secret_key.into()
                                        on_dirty_change=Callback::new(move |dirty| set_secret_dirty.set(dirty))
                                        on_reload_doc=Callback::new(move |()| load_document())
                                        on_flash=Callback::new(on_flash)
                                        on_auth_err=Callback::new(on_auth_err)
                                    />
                                }.into_any()
                            }}
                        </Show>
                    </article>

                    <Show when=move || active_panel.get() == DocPanel::Reader && !is_editing.get() && inspector_open.get()>
                        <aside class="inspector-rail" aria-label="Document details">
                            <Show when=move || !toc_headings.get().is_empty()>
                                <section class="inspector-section">
                                    <div class="inspector-head">
                                        <span class="nav-label">"On this page"</span>
                                        <Show when=move || !collapsible_heading_ids.get().is_empty()>
                                            <button
                                                type="button"
                                                class="btn btn-ghost btn-sm"
                                                on:click=move |_| {
                                                    let all = collapsible_heading_ids.get_untracked();
                                                    let cur = collapsed_sections.get_untracked();
                                                    let all_collapsed = all.iter().all(|id| cur.contains(id));
                                                    if all_collapsed {
                                                        set_collapsed_sections.set(BTreeSet::new());
                                                    } else {
                                                        set_collapsed_sections.set(all.into_iter().collect());
                                                    }
                                                }
                                            >
                                                {move || {
                                                    let all = collapsible_heading_ids.get();
                                                    let cur = collapsed_sections.get();
                                                    if !all.is_empty() && all.iter().all(|id| cur.contains(id)) {
                                                        "Expand all"
                                                    } else {
                                                        "Collapse all"
                                                    }
                                                }}
                                            </button>
                                        </Show>
                                    </div>
                                    <nav class="toc-list" aria-label="Table of contents">
                                        {move || toc_headings.get().into_iter().map(|h| {
                                            let hid = h.id;
                                            let cls = match h.level {
                                                1 => "toc-item toc-l1",
                                                2 => "toc-item toc-l2",
                                                _ => "toc-item toc-l3",
                                            };
                                            view! {
                                                <button
                                                    type="button"
                                                    class=cls
                                                    on:click=move |_| {
                                                        set_collapsed_sections.update(|set| {
                                                            set.remove(&hid);
                                                        });
                                                        if let Some(el) = web_sys::window()
                                                            .and_then(|w| w.document())
                                                            .and_then(|d| d.get_element_by_id(&hid))
                                                        {
                                                            el.scroll_into_view();
                                                        }
                                                    }
                                                >
                                                    {h.text}
                                                </button>
                                            }
                                        }).collect_view()}
                                    </nav>
                                </section>
                            </Show>

                            {move || parsed_email.get().and_then(|p| p.envelope).map(|env| {
                                let rows: Vec<(&'static str, String)> = [
                                    ("From", env.from),
                                    ("To", env.to),
                                    ("CC", env.cc),
                                    ("Reply-To", env.reply_to),
                                    ("Date", env.date),
                                    ("Source", env.source),
                                    ("Folder", env.folder),
                                    ("Message-ID", env.message_id),
                                ]
                                .into_iter()
                                .filter_map(|(k, v)| v.filter(|s| !s.is_empty()).map(|s| (k, s)))
                                .collect();
                                (!rows.is_empty()).then(|| view! {
                                    <section class="inspector-section">
                                        <div class="nav-label u-mb-6">"Email headers"</div>
                                        <dl class="inspector-dl">
                                            {rows.into_iter().map(|(k, v)| view! {
                                                <div class="inspector-kv">
                                                    <dt>{k}</dt>
                                                    <dd class="u-break-all">{v}</dd>
                                                </div>
                                            }).collect_view()}
                                        </dl>
                                    </section>
                                })
                            })}

                            {move || doc_state.get().and_then(Result::ok).map(|doc| {
                                let space_str = doc.space.clone();
                                let ver_str = format!("v{}", doc.version);
                                let updated_rel = format_relative_past(Some(&doc.updated_at), &doc.updated_at);
                                let created_rel = format_relative_past(Some(&doc.created_at), &doc.created_at);
                                let ext_key = doc.external_key.clone();
                                let src_prefix = ext_key
                                    .as_deref()
                                    .and_then(source_prefix_from_external_key)
                                    .map(str::to_string);
                                let member_count = doc.members.len();
                                let circle_count = doc.circles.len();
                                let file_count = doc.files.len();
                                let days_left = doc.days_left;
                                view! {
                                    <section class="inspector-section">
                                        <div class="nav-label u-mb-6">"Details"</div>
                                        <dl class="inspector-dl">
                                            <div class="inspector-kv">
                                                <dt>"Space"</dt>
                                                <dd class="mono">{space_str}</dd>
                                            </div>
                                            <div class="inspector-kv">
                                                <dt>"Version"</dt>
                                                <dd class="mono">{ver_str}</dd>
                                            </div>
                                            <div class="inspector-kv">
                                                <dt>"Updated"</dt>
                                                <dd title=doc.updated_at>{updated_rel}</dd>
                                            </div>
                                            <div class="inspector-kv">
                                                <dt>"Created"</dt>
                                                <dd title=doc.created_at>{created_rel}</dd>
                                            </div>
                                            {doc.starts_on.map(|s| view! {
                                                <div class="inspector-kv">
                                                    <dt>"Starts on"</dt>
                                                    <dd class="mono">{s}</dd>
                                                </div>
                                            })}
                                            {doc.ends_on.map(|e| view! {
                                                <div class="inspector-kv">
                                                    <dt>"Ends on"</dt>
                                                    <dd class="mono">
                                                        <span>{e}</span>
                                                        {days_left.map(|d| {
                                                            let lbl = if d < 0 {
                                                                format!(" ({}d ago)", -d)
                                                            } else if d == 0 {
                                                                " (today)".to_string()
                                                            } else {
                                                                format!(" ({d}d)")
                                                            };
                                                            view! { <span class="muted">{lbl}</span> }
                                                        })}
                                                    </dd>
                                                </div>
                                            })}
                                            {ext_key.map(|ek| {
                                                let prefix_click = src_prefix.clone();
                                                view! {
                                                    <div class="inspector-kv">
                                                        <dt>"Source key"</dt>
                                                        <dd class="mono u-break-all">
                                                            <span>{ek}</span>
                                                            {prefix_click.map(|pfx| view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-ghost btn-sm u-mt-4"
                                                                    on:click=move |_| {
                                                                        let _ = on_navigate.try_run(ConsoleRoute::Documents {
                                                                            space: None,
                                                                            query: None,
                                                                            tags: Vec::new(),
                                                                            origin: None,
                                                                            source_prefix: Some(pfx.clone()),
                                                                            sort: None,
                                                                            expiring: false,
                                                                            archived: false,
                                                                        });
                                                                    }
                                                                >
                                                                    "Filter similar"
                                                                </button>
                                                            })}
                                                        </dd>
                                                    </div>
                                                }
                                            })}
                                            <div class="inspector-kv">
                                                <dt>"Access"</dt>
                                                <dd>
                                                    <span>{format!("{member_count} people, {circle_count} circles")}</span>
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost btn-sm u-ml-6"
                                                        on:click=move |_| { open_panel(DocPanel::Access); }
                                                    >
                                                        "Manage"
                                                    </button>
                                                </dd>
                                            </div>
                                            <div class="inspector-kv">
                                                <dt>"Files"</dt>
                                                <dd>
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost btn-sm"
                                                        on:click=move |_| { open_panel(DocPanel::Files); }
                                                    >
                                                        {format!("{file_count} attached")}
                                                    </button>
                                                </dd>
                                            </div>
                                            <div class="inspector-kv">
                                                <dt>"Links"</dt>
                                                <dd>
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost btn-sm"
                                                        on:click=move |_| { open_panel(DocPanel::Relations); }
                                                    >
                                                        "View relations"
                                                    </button>
                                                </dd>
                                            </div>
                                        </dl>
                                    </section>
                                }
                            })}
                        </aside>
                    </Show>
                </div>
            </Show>

            {move || discard_conflict_spec.get().map(|spec| view! {
                <ConfirmModal
                    spec=spec
                    busy=Signal::derive(|| false)
                    on_confirm=Callback::new(move |()| perform_reload_latest())
                    on_cancel=Callback::new(move |()| set_confirm_discard_conflict.set(false))
                />
            })}

            {move || preview_target.get().map(|target| {
                let gallery: Vec<PreviewTarget> = doc_state
                    .get()
                    .and_then(Result::ok)
                    .map(|d| {
                        d.files
                            .into_iter()
                            .filter(|f| f.downloadable && f.preview_kind.is_some())
                            .map(|f| PreviewTarget::new(f, None))
                            .collect()
                    })
                    .unwrap_or_default();
                view! {
                    <FilePreviewModal
                        api=api_store.get_value()
                        target=target
                        gallery=gallery
                        on_close=Callback::new(move |()| set_preview_target.set(None))
                        on_auth_err=Callback::new(on_auth_err)
                    />
                }
            })}
        </Show>
    }
}
