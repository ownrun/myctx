mod model;
#[cfg(test)]
mod tests;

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
    IconSize, MarkdownBodyView, PreviewTarget, format_bytes, format_email_date,
    format_relative_past, has_blocking_dialog, is_typing_target,
};
use myctx_wire::agents::ApprovalDecision;
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{
    ContentDocumentDetailResponse, ContentDocumentMutationRequest, DocumentDetailQuery,
    SecretRevealRequest, SecretRevealResponse, UpdateContentDocumentRequest,
};
use uuid::Uuid;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use wasm_bindgen_futures::JsFuture;

pub use self::model::*;
use super::access::AccessPanel;
use super::attachments::AttachmentsPanel;
use super::history::{HistoryMode, HistoryPanel};
use super::relations::RelationsPanel;
use super::secret::SecretPanel;
use crate::app::{AppOverlayState, ShellContext, render_topbar_search_button};
use crate::editor::{EditorState, LocalDraftBackup, SaveBanner};
use crate::routes::{ConsoleRoute, FeedStatusFilter};
use crate::search_preview::DocumentFocusTarget;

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
    let (inspector_open, set_inspector_open) = signal(load_initial_inspector_open());
    let (collapsed_sections, set_collapsed_sections) = signal(BTreeSet::<String>::new());
    let (show_all_secret_fields, set_show_all_secret_fields) = signal(false);
    let (preview_target, set_preview_target) = signal(Option::<PreviewTarget>::None);
    let (lifecycle_busy, set_lifecycle_busy) = signal(false);
    let (confirming_archive, set_confirming_archive) = signal(false);
    let (archive_reason, set_archive_reason) = signal(String::new());
    let (secret_dirty, set_secret_dirty) = signal(false);
    let (upload_busy, set_upload_busy) = signal(false);
    let (highlighted_file_id, set_highlighted_file_id) = signal(Option::<Uuid>::None);
    let (highlighted_secret_key, set_highlighted_secret_key) = signal(Option::<String>::None);
    let (dragging_files, set_dragging_files) = signal(false);
    let drag_depth = StoredValue::new(0i32);
    let (reloading_latest, set_reloading_latest) = signal(false);
    let (is_wide_inspector, set_is_wide_inspector) = signal(default_inspector_open());
    let pending_restore_backup = StoredValue::new(Option::<LocalDraftBackup>::None);

    let inspector_resize_handle = window_event_listener(ev::resize, move |_| {
        let wide = default_inspector_open();
        let was_wide = is_wide_inspector.get_untracked();
        set_is_wide_inspector.set(wide);
        if was_wide && !wide {
            set_inspector_open.set(false);
        }
    });
    on_cleanup(move || inspector_resize_handle.remove());

    let toggle_inspector = move || {
        let next = !inspector_open.get_untracked();
        set_inspector_open.set(next);
        if is_wide_inspector.get_untracked() {
            save_inspector_open_pref(next);
        }
    };

    // Inline Vault secret reveal state on Read view
    let (inline_secret, set_inline_secret) = signal(Option::<SecretRevealResponse>::None);
    let (inline_secret_busy, set_inline_secret_busy) = signal(false);
    let (inline_secret_error, set_inline_secret_error) = signal(Option::<String>::None);
    let (inline_secret_secs, set_inline_secret_secs) = signal(0u32);
    let (unmasked_keys, set_unmasked_keys) = signal(BTreeSet::<String>::new());
    let (copied_secret_key, set_copied_secret_key) = signal(Option::<String>::None);
    let (copied_link, set_copied_link) = signal(false);
    let (copied_body, set_copied_body) = signal(false);

    let api_store = StoredValue::new(api);
    let user_id_store = StoredValue::new(user_id);
    let username_store = StoredValue::new(current_username);
    let uploads_store = StoredValue::new(uploads);
    let debounce_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    let secret_tick_timer = StoredValue::new_local(Option::<IntervalHandle>::None);
    let copy_badge_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    let copy_link_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    let copy_body_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);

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
                compare_from: if panel == DocPanel::History && hmode == HistoryMode::Diff {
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
        let _ = set_show_all_secret_fields.try_set(false);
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
        copy_link_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        copy_body_timer.update_value(|slot| {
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
            on_flash(
                "Could not back up the draft in this tab. Check that your edits save before leaving."
                    .to_string(),
            );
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
                        let is_conflict = err.status == 409 || err.is_version_conflict();
                        let ambiguous = err.ambiguous;
                        let msg = if is_conflict {
                            format_save_conflict_message(&err)
                        } else {
                            err.message
                        };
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
                        let pending_backup = pending_restore_backup.try_get_value().flatten();
                        let had_pending_backup = pending_backup.is_some();
                        pending_restore_backup.set_value(None);
                        let _ = set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                ed.enter_edit(&full_doc);
                                if let Some(b) = pending_backup {
                                    ed.restore_backup(&b);
                                }
                            }
                        });
                        if had_pending_backup {
                            schedule_autosave();
                        }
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
        if editor
            .get_untracked()
            .is_some_and(|ed| matches!(ed.banner, SaveBanner::Conflict { .. }))
        {
            set_confirm_discard_conflict.set(true);
            return;
        }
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
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = load_gen.next_token() else {
            return;
        };
        set_reloading_latest.set(true);
        spawn_local(async move {
            let res = client.document_full(id, None, true).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            let _ = set_reloading_latest.try_set(false);
            match res {
                Ok(latest) => {
                    clear_local_draft(id);
                    let _ = set_recovered_draft.try_set(None);
                    let _ = set_confirm_discard_conflict.try_set(false);
                    let _ = set_doc_state.try_set(Some(Ok(latest.clone())));
                    let _ = set_editor.try_update(|slot| {
                        if let Some(ed) = slot.as_mut() {
                            ed.reload_from_document(&latest);
                            ed.editing = false;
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
        let panel = active_panel.get_untracked();
        let hmode = history_mode_state.get_untracked();
        let cur_route = ConsoleRoute::Document {
            id,
            view: panel.as_view_query().map(str::to_string),
            hmode: if panel == DocPanel::History && hmode == HistoryMode::Snapshot {
                Some("snapshot".to_string())
            } else {
                None
            },
            version: if panel == DocPanel::History {
                history_ver_state.get_untracked()
            } else {
                None
            },
            compare_from: if panel == DocPanel::History && hmode == HistoryMode::Diff {
                history_cmp_state.get_untracked()
            } else {
                None
            },
        };
        let url = format!("{origin}{}", cur_route.to_href());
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
                Ok(_) => {
                    let _ = set_copied_link.try_set(true);
                    copy_link_timer.update_value(|slot| {
                        if let Some(h) = slot.take() {
                            h.clear();
                        }
                        if let Ok(h) = set_timeout_with_handle(
                            move || {
                                let _ = set_copied_link.try_set(false);
                            },
                            Duration::from_millis(1500),
                        ) {
                            *slot = Some(h);
                        }
                    });
                }
                Err(_) => on_flash("Unable to copy link to clipboard.".to_string()),
            }
        });
    };

    let mark_body_copied = move || {
        let _ = set_copied_body.try_set(true);
        copy_body_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
            if let Ok(h) = set_timeout_with_handle(
                move || {
                    let _ = set_copied_body.try_set(false);
                },
                Duration::from_millis(1500),
            ) {
                *slot = Some(h);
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
                        Ok(_) => mark_body_copied(),
                        Err(_) => on_flash("Unable to copy to clipboard.".to_string()),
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
                        if err.is_unauthorized() || err.reauth_url.is_some() {
                            on_auth_err(err);
                        } else {
                            on_flash(format!("Failed loading full body to copy: {}", err.message));
                        }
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
                    Ok(_) => mark_body_copied(),
                    Err(_) => on_flash("Unable to copy to clipboard.".to_string()),
                }
            }
        });
    };

    let apply_shared_secret = move |resp: SecretRevealResponse| {
        let _ = set_inline_secret.try_set(Some(resp));
        let _ = set_inline_secret_secs.try_set(SECRET_AUTOHIDE_SECS);
        let _ = set_unmasked_keys.try_set(BTreeSet::new());
        let _ = set_show_all_secret_fields.try_set(false);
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
        set_inline_secret_error.set(None);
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
                    apply_shared_secret(resp);
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_inline_secret_error.try_set(Some(err.message));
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
            if panel != DocPanel::Secret {
                clear_inline_secret();
            }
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
    let reader_keydown_closure =
        Closure::<dyn FnMut(web_sys::KeyboardEvent)>::new(move |ev: web_sys::KeyboardEvent| {
            if ev.default_prevented()
                || has_blocking_dialog()
                || overlay_state.is_some_and(|o| o.search_open.get_untracked())
            {
                return;
            }
            if ev.key() == "Escape"
                && !ev.meta_key()
                && !ev.ctrl_key()
                && !ev.alt_key()
                && !is_wide_inspector.get_untracked()
                && inspector_open.get_untracked()
            {
                ev.prevent_default();
                ev.stop_propagation();
                set_inspector_open.set(false);
                return;
            }
            if confirming_archive.get_untracked()
                && ev.key() == "Escape"
                && !ev.meta_key()
                && !ev.ctrl_key()
                && !ev.alt_key()
            {
                ev.prevent_default();
                ev.stop_propagation();
                set_confirming_archive.set(false);
                set_archive_reason.set(String::new());
                return;
            }
            if is_editing.get_untracked() {
                let key = ev.key();
                if (ev.meta_key() || ev.ctrl_key())
                    && !ev.alt_key()
                    && key.eq_ignore_ascii_case("s")
                {
                    ev.prevent_default();
                    if commit_pending_tag() {
                        flush_save_now();
                    }
                    return;
                }
                if key == "Escape" && !ev.meta_key() && !ev.ctrl_key() && !ev.alt_key() {
                    ev.prevent_default();
                    ev.stop_propagation();
                    finish_edit_now();
                    return;
                }
                if key == "]"
                    && !ev.meta_key()
                    && !ev.ctrl_key()
                    && !ev.alt_key()
                    && !is_typing_target(ev.target())
                {
                    ev.prevent_default();
                    toggle_inspector();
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
                    toggle_inspector();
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
    if let Some(doc) = web_sys::window().and_then(|w| w.document()) {
        myctx_ui::report_browser_error(
            doc.add_event_listener_with_callback(
                "keydown",
                reader_keydown_closure.as_ref().unchecked_ref(),
            ),
            "register reader keydown listener",
        );
    }
    let reader_keydown_store = StoredValue::new_local(Some(reader_keydown_closure));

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
        reader_keydown_store.update_value(|slot| {
            if let Some(cb) = slot.take()
                && let Some(doc) = web_sys::window().and_then(|w| w.document())
            {
                myctx_ui::report_browser_error(
                    doc.remove_event_listener_with_callback("keydown", cb.as_ref().unchecked_ref()),
                    "remove reader keydown listener",
                );
            }
        });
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

    let toc_ancestors = Memo::new(move |_| build_heading_ancestors(&toc_headings.get()));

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

    let shell = use_context::<ShellContext>();
    let is_desktop_rail = Signal::derive(move || shell.is_none_or(|s| s.is_desktop_rail.get()));
    let show_rail_expand = Signal::derive(move || shell.is_some_and(|s| s.show_rail_expand.get()));
    let on_expand_rail = Callback::new(move |()| {
        if let Some(s) = shell {
            s.on_expand_rail.run(());
        }
    });
    let on_open_mobile_menu = Callback::new(move |()| {
        if let Some(s) = shell {
            s.on_open_mobile_menu.run(());
        }
    });
    let on_open_palette = Callback::new(move |()| {
        if let Some(s) = shell {
            s.on_open_command_palette.run(());
        }
    });

    // Background fetch for inspector links and shared agent chips so the right-hand
    // Details Inspector matches Svelte on initial load.
    let (inspector_links, set_inspector_links) = signal(Vec::<(Uuid, String, String)>::new());
    let (links_reload_nonce, set_links_reload_nonce) = signal(0u64);
    let (inspector_shared_agents, set_inspector_shared_agents) =
        signal(Vec::<(myctx_types::SecretFieldId, String, String)>::new());
    Effect::new(move || {
        let _ = links_reload_nonce.get();
        let loaded = doc_state.get().and_then(Result::ok);
        let Some(doc) = loaded else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_id = doc.id;
        let has_sec = doc.has_secret && secrets_enabled;
        let client_rel = client.clone();
        let alive_rel = alive_tok.clone();
        spawn_local(async move {
            if let Ok(rel) = client_rel.document_relations(doc_id).await
                && alive_rel.load(Ordering::Acquire)
            {
                let mut rows: Vec<(Uuid, String, String)> = Vec::new();
                let mut seen = BTreeSet::<Uuid>::new();
                for l in rel.links {
                    if seen.insert(l.document.id) {
                        let sub = format!(
                            "{} \u{00B7} {}",
                            l.relation.replace('_', " "),
                            l.document.space
                        );
                        rows.push((l.document.id, l.document.title, sub));
                    }
                }
                for r in rel.related {
                    if seen.insert(r.id) {
                        let sub =
                            format!("{} \u{00B7} {}", r.relation_kind.replace('_', " "), r.space);
                        rows.push((r.id, r.title, sub));
                    }
                }
                let _ = set_inspector_links.try_set(rows);
            }
        });
        if has_sec {
            spawn_local(async move {
                if let Ok(approvals) = client.secret_approvals(Some(doc_id)).await
                    && alive_tok.load(Ordering::Acquire)
                {
                    let mut chips: Vec<(myctx_types::SecretFieldId, String, String)> = Vec::new();
                    for a in approvals {
                        if a.document_id == doc_id
                            && a.file_id.is_none()
                            && matches!(
                                a.decision,
                                ApprovalDecision::Always | ApprovalDecision::Once
                            )
                        {
                            let agent = a
                                .custom_name
                                .as_deref()
                                .filter(|s| !s.trim().is_empty())
                                .or_else(|| {
                                    a.default_name.as_deref().filter(|s| !s.trim().is_empty())
                                })
                                .unwrap_or(&a.client_id)
                                .to_string();
                            if !chips.iter().any(|(_, k, ag)| k == &a.key && ag == &agent) {
                                chips.push((a.field_id, a.key, agent));
                            }
                        }
                    }
                    let _ = set_inspector_shared_agents.try_set(chips);
                }
            });
        } else {
            set_inspector_shared_agents.set(Vec::new());
        }
    });

    let format_iso_date = |iso: &str| -> String {
        let parts: Vec<&str> = iso.split('-').collect();
        if parts.len() == 3
            && let (Ok(y), Ok(m), Ok(d)) = (
                parts[0].parse::<i32>(),
                parts[1].parse::<usize>(),
                parts[2].parse::<u32>(),
            )
            && (1..=12).contains(&m)
        {
            const MONTHS: [&str; 12] = [
                "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
            ];
            return format!("{} {d}, {y}", MONTHS[m - 1]);
        }
        iso.to_string()
    };

    let doc_load_phase = Memo::new(move |_| match doc_state.get() {
        None => DocLoadPhase::Loading,
        Some(Err(err)) => DocLoadPhase::Error(err.message),
        Some(Ok(_)) => DocLoadPhase::Ready,
    });
    let is_history_panel = Memo::new(move |_| active_panel.get() == DocPanel::History);

    view! {
        <div class="reader-view">
            <div class="canvas-topbar reader-toolbar">
                <div class="canvas-topbar-inner reader-topbar-inner">
                    <div class="canvas-topbar-left">
                        <Show
                            when=move || is_desktop_rail.get()
                            fallback=move || view! {
                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    aria-label="Open navigation menu"
                                    on:click=move |_| on_open_mobile_menu.run(())
                                >
                                    <Icon name=IconName::Menu size=IconSize::Sm />
                                </button>
                            }
                        >
                            <Show when=move || show_rail_expand.get()>
                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    aria-label="Show navigation sidebar"
                                    title="Show sidebar ([)"
                                    on:click=move |_| on_expand_rail.run(())
                                >
                                    <Icon name=IconName::Sidebar size=IconSize::Sm />
                                </button>
                            </Show>
                        </Show>
                        <Show when=move || !is_loaded_ok.get()>
                            <button type="button" class="toolbar-btn" on:click=move |_| on_back(None)>
                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                <span>"Documents"</span>
                            </button>
                        </Show>
                    </div>

                    {render_topbar_search_button(on_open_palette)}

                    <div class="canvas-topbar-right">
                        <Show when=move || is_loaded_ok.get()>
                            <div class="topbar-view-group" role="group" aria-label="Document sections">
                                <button
                                    type="button"
                                    class="topbar-view-btn tabular"
                                    class:topbar-view-btn-active=move || active_panel.get() == DocPanel::Files
                                    aria-label=move || {
                                        if active_panel.get() == DocPanel::Files {
                                            "Back to document"
                                        } else {
                                            "Attached files"
                                        }
                                    }
                                    aria-pressed=move || if active_panel.get() == DocPanel::Files { "true" } else { "false" }
                                    title="Attached files"
                                    on:click=move |_| {
                                        let next = if active_panel.get_untracked() == DocPanel::Files {
                                            DocPanel::Reader
                                        } else {
                                            DocPanel::Files
                                        };
                                        open_panel(next);
                                    }
                                >
                                    <Icon name=IconName::Paperclip size=IconSize::Sm />
                                    {move || {
                                        let count = doc_state
                                            .get()
                                            .and_then(Result::ok)
                                            .map(|d| d.files.len())
                                            .unwrap_or(0);
                                        (count > 0).then(|| view! { <span>{count}</span> })
                                    }}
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
                                        class="topbar-view-btn"
                                        class:topbar-view-btn-active=move || active_panel.get() == DocPanel::Secret
                                        aria-label=move || {
                                            if active_panel.get() == DocPanel::Secret {
                                                "Back to document"
                                            } else {
                                                "Vault secret"
                                            }
                                        }
                                        aria-pressed=move || if active_panel.get() == DocPanel::Secret { "true" } else { "false" }
                                        title="Vault secret"
                                        on:click=move |_| {
                                            let next = if active_panel.get_untracked() == DocPanel::Secret {
                                                DocPanel::Reader
                                            } else {
                                                DocPanel::Secret
                                            };
                                            open_panel(next);
                                        }
                                    >
                                        <Icon name=IconName::Lock size=IconSize::Sm />
                                    </button>
                                </Show>

                                <button
                                    type="button"
                                    class="topbar-view-btn tabular"
                                    class:topbar-view-btn-active=move || active_panel.get() == DocPanel::History
                                    aria-label=move || {
                                        if active_panel.get() == DocPanel::History {
                                            "Back to document".to_string()
                                        } else {
                                            doc_state
                                                .get()
                                                .and_then(Result::ok)
                                                .map_or_else(|| "Version history".to_string(), |d| format!("Version history (v{})", d.version))
                                        }
                                    }
                                    aria-pressed=move || if active_panel.get() == DocPanel::History { "true" } else { "false" }
                                    title="Version history"
                                    on:click=move |_| {
                                        let next = if active_panel.get_untracked() == DocPanel::History {
                                            DocPanel::Reader
                                        } else {
                                            DocPanel::History
                                        };
                                        open_panel(next);
                                    }
                                >
                                    <Icon name=IconName::History size=IconSize::Sm />
                                    <span>
                                        {move || {
                                            doc_state
                                                .get()
                                                .and_then(Result::ok)
                                                .map(|d| format!("v{}", d.version))
                                                .unwrap_or_default()
                                        }}
                                    </span>
                                </button>

                                <button
                                    type="button"
                                    class="topbar-view-btn tabular"
                                    class:topbar-view-btn-active=move || active_panel.get() == DocPanel::Relations
                                    aria-label="Links"
                                    aria-pressed=move || if active_panel.get() == DocPanel::Relations { "true" } else { "false" }
                                    title="Links"
                                    on:click=move |_| {
                                        let next = if active_panel.get_untracked() == DocPanel::Relations {
                                            DocPanel::Reader
                                        } else {
                                            DocPanel::Relations
                                        };
                                        open_panel(next);
                                    }
                                >
                                    <Icon name=IconName::Link size=IconSize::Sm />
                                    {move || {
                                        let n = inspector_links.get().len();
                                        (n > 0).then(|| view! { <span>{n}</span> })
                                    }}
                                </button>

                                <button
                                    type="button"
                                    class="topbar-view-btn"
                                    class:topbar-view-btn-active=move || active_panel.get() == DocPanel::Access
                                    aria-label=move || {
                                        if active_panel.get() == DocPanel::Access {
                                            "Back to document"
                                        } else {
                                            "Access and sharing"
                                        }
                                    }
                                    aria-pressed=move || if active_panel.get() == DocPanel::Access { "true" } else { "false" }
                                    title="Access and sharing"
                                    on:click=move |_| {
                                        let next = if active_panel.get_untracked() == DocPanel::Access {
                                            DocPanel::Reader
                                        } else {
                                            DocPanel::Access
                                        };
                                        open_panel(next);
                                    }
                                >
                                    <Icon name=IconName::Users size=IconSize::Sm />
                                </button>
                            </div>

                            <button
                                type="button"
                                class="rail-icon-btn"
                                class:rail-icon-btn-active=move || copied_link.get()
                                aria-label=move || if copied_link.get() { "Link copied" } else { "Copy link" }
                                title=move || if copied_link.get() { "Link copied" } else { "Copy link" }
                                on:click=copy_permalink
                            >
                                {move || if copied_link.get() {
                                    view! { <Icon name=IconName::Check size=IconSize::Sm /> }.into_any()
                                } else {
                                    view! { <Icon name=IconName::Share size=IconSize::Sm /> }.into_any()
                                }}
                            </button>

                            <Show when=move || {
                                doc_state
                                    .get()
                                    .and_then(Result::ok)
                                    .is_some_and(|d| d.my_access == "owner")
                            }>
                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    class:rail-icon-btn-active=move || confirming_archive.get()
                                    aria-label=move || {
                                        if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                            "Restore document"
                                        } else {
                                            "Archive document"
                                        }
                                    }
                                    title=move || {
                                        if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                            "Restore document"
                                        } else {
                                            "Archive document"
                                        }
                                    }
                                    disabled=move || lifecycle_busy.get() || is_editing.get() || secret_dirty.get() || upload_busy.get()
                                    on:click=move |_| set_confirming_archive.update(|v| *v = !*v)
                                >
                                    {move || {
                                        if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                            view! { <Icon name=IconName::Refresh size=IconSize::Sm /> }.into_any()
                                        } else {
                                            view! { <Icon name=IconName::Archive size=IconSize::Sm /> }.into_any()
                                        }
                                    }}
                                </button>
                            </Show>
                        </Show>

                        <button
                            type="button"
                            class="rail-icon-btn"
                            class:rail-icon-btn-active=move || inspector_open.get()
                            aria-label=move || {
                                if inspector_open.get() {
                                    "Hide details inspector"
                                } else {
                                    "Show details inspector"
                                }
                            }
                            aria-pressed=move || if inspector_open.get() { "true" } else { "false" }
                            title="Toggle details (])"
                            on:click=move |_| toggle_inspector()
                        >
                            <Icon name=IconName::SidebarRight size=IconSize::Sm />
                        </button>
                    </div>
                </div>
            </div>

            <Show when=move || is_loaded_ok.get()>
                <nav class="reader-mobile-tabs" aria-label="Document sections">
                    <button
                        type="button"
                        class="reader-mobile-tab"
                        class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Reader
                        on:click=move |_| { open_panel(DocPanel::Reader); }
                    >
                        <span>"Document"</span>
                    </button>
                    <button
                        type="button"
                        class="reader-mobile-tab tabular"
                        class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Files
                        on:click=move |_| { open_panel(DocPanel::Files); }
                    >
                        <Icon name=IconName::Paperclip size=IconSize::Sm />
                        <span>"Files"</span>
                        {move || {
                            let n = doc_state
                                .get()
                                .and_then(Result::ok)
                                .map_or(0, |d| d.files.len());
                            (n > 0).then(|| view! {
                                <span class="reader-mobile-tab-count">{n}</span>
                            })
                        }}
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
                            class="reader-mobile-tab"
                            class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Secret
                            on:click=move |_| { open_panel(DocPanel::Secret); }
                        >
                            <Icon name=IconName::Lock size=IconSize::Sm />
                            <span>"Secret"</span>
                        </button>
                    </Show>
                    <button
                        type="button"
                        class="reader-mobile-tab tabular"
                        class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::History
                        on:click=move |_| { open_panel(DocPanel::History); }
                    >
                        <Icon name=IconName::History size=IconSize::Sm />
                        <span>
                            {move || doc_state.get().and_then(Result::ok).map(|d| format!("v{}", d.version)).unwrap_or_default()}
                        </span>
                    </button>
                    <button
                        type="button"
                        class="reader-mobile-tab tabular"
                        class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Relations
                        on:click=move |_| { open_panel(DocPanel::Relations); }
                    >
                        <Icon name=IconName::Link size=IconSize::Sm />
                        <span>"Links"</span>
                        {move || {
                            let n = inspector_links.get().len();
                            (n > 0).then(|| view! {
                                <span class="reader-mobile-tab-count">{n}</span>
                            })
                        }}
                    </button>
                    <button
                        type="button"
                        class="reader-mobile-tab"
                        class:reader-mobile-tab-active=move || active_panel.get() == DocPanel::Access
                        on:click=move |_| { open_panel(DocPanel::Access); }
                    >
                        <Icon name=IconName::Users size=IconSize::Sm />
                        <span>"Access"</span>
                    </button>
                </nav>
            </Show>

            <Show when=move || confirming_archive.get()>
                <div
                    class="reader-confirm-bar"
                    role="region"
                    aria-label=move || {
                        if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                            "Confirm restore"
                        } else {
                            "Confirm archive"
                        }
                    }
                >
                    <div class="reader-confirm-inner">
                        <form
                            class="reader-confirm-form"
                            on:submit=move |ev: ev::SubmitEvent| {
                                ev.prevent_default();
                                let r = archive_reason.get_untracked();
                                let reason = (!r.trim().is_empty()).then(|| r.trim().to_string());
                                execute_archive_toggle(reason);
                            }
                        >
                            <span class="reader-confirm-label">
                                {move || {
                                    if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                        "Restore this document to active items?"
                                    } else {
                                        "Archive this document?"
                                    }
                                }}
                            </span>
                            <input
                                type="text"
                                class="reader-confirm-reason"
                                maxlength="500"
                                placeholder="Optional reason..."
                                aria-label="Audit reason (optional)"
                                disabled=move || lifecycle_busy.get()
                                prop:value=move || archive_reason.get()
                                on:input=move |ev| set_archive_reason.set(event_target_value(&ev))
                            />
                            <div class="reader-confirm-actions">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || lifecycle_busy.get()
                                    on:click=move |_| {
                                        set_confirming_archive.set(false);
                                        set_archive_reason.set(String::new());
                                    }
                                >
                                    "Cancel"
                                </button>
                                <button
                                    type="submit"
                                    class=move || {
                                        if doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some()) {
                                            "btn btn-sm btn-primary"
                                        } else {
                                            "btn btn-sm btn-danger"
                                        }
                                    }
                                    disabled=move || lifecycle_busy.get()
                                >
                                    {move || {
                                        let arch = doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some());
                                        if lifecycle_busy.get() {
                                            if arch { "Restoring..." } else { "Archiving..." }
                                        } else if arch {
                                            "Confirm restore"
                                        } else {
                                            "Confirm archive"
                                        }
                                    }}
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            </Show>

            <div
                class="reader-split"
                role="region"
                aria-label="Document workspace"
                on:dragenter=move |ev: web_sys::DragEvent| {
                    let can_drop = doc_state
                        .get_untracked()
                        .and_then(Result::ok)
                        .is_some_and(|d| {
                            matches!(d.my_access.as_str(), "owner" | "write")
                                && d.archived_at.is_none()
                        });
                    if can_drop
                        && can_access_vault.get_untracked()
                        && !is_editing.get_untracked()
                        && ev.data_transfer().is_some_and(|dt| {
                            dt.types()
                                .iter()
                                .any(|t| t.as_string().as_deref() == Some("Files"))
                        })
                    {
                        ev.prevent_default();
                        drag_depth.update_value(|d| *d += 1);
                        set_dragging_files.set(true);
                    }
                }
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
                    }
                }
                on:dragleave=move |_| {
                    drag_depth.update_value(|d| *d = (*d - 1).max(0));
                    if drag_depth.get_value() == 0 {
                        set_dragging_files.set(false);
                    }
                }
                on:drop=move |ev: web_sys::DragEvent| {
                    drag_depth.set_value(0);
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
                {move || match (doc_load_phase.get(), is_history_panel.get()) {
                    (DocLoadPhase::Loading, _) => view! {
                        <div class="reader-canvas">
                            <div class="reader-measure">
                                <div class="reader-doc-sheet reader-doc-sheet-loading" role="status">
                                    <span class="hint">"Loading document..."</span>
                                </div>
                            </div>
                        </div>
                    }.into_any(),
                    (DocLoadPhase::Error(message), _) => view! {
                        <div class="reader-canvas">
                            <div class="reader-measure">
                                <div class="reader-doc-sheet">
                                    <div class="flash flash-err reader-inline-flash" role="alert">
                                        <span class="flash-content">
                                            <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                            <span>{message}</span>
                                        </span>
                                    </div>
                                    <button type="button" class="btn btn-primary" on:click=move |_| load_document()>
                                        <Icon name=IconName::Refresh size=IconSize::Sm />
                                        <span>"Retry"</span>
                                    </button>
                                </div>
                            </div>
                        </div>
                    }.into_any(),
                    (DocLoadPhase::Ready, true) => {
                        let cur_v = doc_state
                            .get_untracked()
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
                                inspector_open=inspector_open.into()
                                is_wide_inspector=is_wide_inspector.into()
                                on_close_inspector=Callback::new(move |()| set_inspector_open.set(false))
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
                        }.into_any()
                    }
                    (DocLoadPhase::Ready, false) => view! {
                        <>
                            <div class="reader-canvas">
                                <div
                                    class=move || {
                                        if active_panel.get() == DocPanel::Reader {
                                            if is_editing.get() {
                                                "reader-measure reader-measure-editing"
                                            } else {
                                                "reader-measure"
                                            }
                                        } else {
                                            "reader-subview-measure"
                                        }
                                    }
                                >
                                    <Show when=move || dragging_files.get()>
                                        <div class="reader-drop-banner" role="status">
                                            <Icon name=IconName::Upload size=IconSize::Sm />
                                            <span>"Drop file to attach"</span>
                                        </div>
                                    </Show>

                                    <Show when=move || doc_state.get().and_then(Result::ok).is_some_and(|d| d.archived_at.is_some())>
                                        <div class="reader-archived-banner" role="status">
                                            <span class="reader-archived-copy">
                                                <Icon name=IconName::Archive size=IconSize::Sm />
                                                <span>"This document is archived."</span>
                                            </span>
                                            <Show when=move || doc_state.get().and_then(Result::ok).is_some_and(|d| d.my_access == "owner")>
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || lifecycle_busy.get()
                                                    on:click=move |_| set_confirming_archive.set(true)
                                                >
                                                    <Icon name=IconName::Refresh size=IconSize::Sm />
                                                    <span>"Restore"</span>
                                                </button>
                                            </Show>
                                        </div>
                                    </Show>

                                    <Show when=move || active_panel.get() != DocPanel::Reader>
                                        <div class="reader-subview-back">
                                            <button
                                                type="button"
                                                class="reader-back-link"
                                                on:click=move |_| { open_panel(DocPanel::Reader); }
                                            >
                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                <span>"Back to document"</span>
                                            </button>
                                        </div>
                                    </Show>

                                    <div class="reader-doc-sheet">
                                        <Show when=move || active_panel.get() == DocPanel::Reader>
                                            <div class="reader-doc-action-bar">
                                                <div class="reader-doc-crumb-group">
                                                    {move || match previous_doc.and_then(|sig| sig.get()) {
                                                        Some((_, prev_title)) => view! {
                                                            <button
                                                                type="button"
                                                                class="toolbar-btn traversal-back-btn"
                                                                on:click=move |_| {
                                                                    if let Some(cb) = on_pop_previous_doc {
                                                                        let _ = cb.try_run(());
                                                                    }
                                                                }
                                                            >
                                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                                <span class="traversal-back-label">{format!("Back to {prev_title}")}</span>
                                                            </button>
                                                        }.into_any(),
                                                        None => {
                                                            let cur_space = doc_state
                                                                .get()
                                                                .and_then(Result::ok)
                                                                .map(|d| d.space)
                                                                .unwrap_or_default();
                                                            let is_personal = cur_space == username_store.get_value();
                                                            let sp_for_click = SpaceName::try_new(cur_space.clone()).ok();
                                                            view! {
                                                                <nav class="topbar-breadcrumbs" aria-label="Document location">
                                                                    <button
                                                                        type="button"
                                                                        class="topbar-crumb-btn"
                                                                        on:click=move |_| on_back(None)
                                                                    >
                                                                        "Documents"
                                                                    </button>
                                                                    <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                                    <button
                                                                        type="button"
                                                                        class="topbar-crumb-btn topbar-crumb-space"
                                                                        on:click=move |_| on_back(sp_for_click.clone())
                                                                    >
                                                                        <Icon name=if is_personal { IconName::User } else { IconName::Users } size=IconSize::Sm />
                                                                        <span>{cur_space}</span>
                                                                    </button>
                                                                </nav>
                                                            }.into_any()
                                                        }
                                                    }}

                                                    <Show when=move || is_editing.get()>
                                                        {move || {
                                                            let banner = editor.get().map(|ed| ed.banner);
                                                            let is_saved = matches!(banner, Some(SaveBanner::Saved));
                                                            let lbl = banner.as_ref().map_or("", SaveBanner::label);
                                                            let cls = match banner {
                                                                Some(SaveBanner::Saved) => "reader-autosave-status reader-autosave-saved",
                                                                Some(SaveBanner::Conflict { .. } | SaveBanner::Error { .. }) => "reader-autosave-status reader-autosave-error",
                                                                Some(SaveBanner::ValidationError(_)) => "reader-autosave-status reader-autosave-warn",
                                                                _ => "reader-autosave-status",
                                                            };
                                                            (!lbl.is_empty() && lbl != "Ready").then(|| view! {
                                                                <span class=cls role="status">
                                                                    {is_saved.then(|| view! { <Icon name=IconName::Check size=IconSize::Sm /> })}
                                                                    <span>{lbl}</span>
                                                                </span>
                                                            })
                                                        }}
                                                    </Show>
                                                </div>

                                                <div class="reader-doc-controls">
                                                    <Show when=move || {
                                                        !is_editing.get()
                                                            && !display_body.get().trim().is_empty()
                                                    }>
                                                        <button
                                                            type="button"
                                                            class="reader-copy-body-btn"
                                                            class:reader-copy-body-btn-done=move || copied_body.get()
                                                            aria-label=move || if copied_body.get() { "Body copied" } else { "Copy document body" }
                                                            title=move || if copied_body.get() { "Copied" } else { "Copy body" }
                                                            on:click=copy_body
                                                        >
                                                            {move || if copied_body.get() {
                                                                view! { <Icon name=IconName::Check size=IconSize::Sm /> }.into_any()
                                                            } else {
                                                                view! { <Icon name=IconName::Copy size=IconSize::Sm /> }.into_any()
                                                            }}
                                                            <span>{move || if copied_body.get() { "Copied" } else { "Copy" }}</span>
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
                                                                    class="reader-mode-toggle"
                                                                    disabled=move || loading_full.get() || lifecycle_busy.get()
                                                                    title="Edit document (e)"
                                                                    on:click=move |_| start_edit()
                                                                >
                                                                    <Icon name=IconName::Edit size=IconSize::Sm />
                                                                    <span>{move || if loading_full.get() { "Loading..." } else { "Edit" }}</span>
                                                                </button>
                                                            }
                                                        >
                                                            <button
                                                                type="button"
                                                                class="reader-mode-toggle reader-mode-toggle-editing"
                                                                disabled=move || is_busy.get()
                                                                title="Finish editing (Esc)"
                                                                on:click=move |_| finish_edit_now()
                                                            >
                                                                <Icon name=IconName::Check size=IconSize::Sm />
                                                                <span>{move || if is_busy.get() { "Saving..." } else { "Done" }}</span>
                                                            </button>
                                                        </Show>
                                                    </Show>
                                                </div>
                                            </div>

                                            {move || {
                                                let backup = recovered_draft.get()?;
                                                let cur_doc = doc_state.get().and_then(Result::ok)?;
                                                let can_edit = matches!(cur_doc.my_access.as_str(), "owner" | "write")
                                                    && cur_doc.archived_at.is_none();
                                                if !can_edit || backup.version != cur_doc.version {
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
                                                                    let b = backup_restore.clone();
                                                                    let needs_full_load = !is_editing.get_untracked()
                                                                        && doc_state
                                                                            .get_untracked()
                                                                            .and_then(Result::ok)
                                                                            .is_some_and(|d| d.body_truncated);
                                                                    if needs_full_load {
                                                                        pending_restore_backup.set_value(Some(b));
                                                                        set_recovered_draft.set(None);
                                                                        start_edit();
                                                                    } else {
                                                                        if !is_editing.get_untracked() {
                                                                            start_edit();
                                                                        }
                                                                        set_editor.update(|slot| {
                                                                            if let Some(ed) = slot.as_mut() {
                                                                                ed.restore_backup(&b);
                                                                            }
                                                                        });
                                                                        set_recovered_draft.set(None);
                                                                        schedule_autosave();
                                                                    }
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
                                                    <div class="flash flash-err reader-edit-alert" role="alert">
                                                        <span class="flash-content">
                                                            <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                                            <span>{message}</span>
                                                        </span>
                                                        <div class="reader-confirm-error-actions">
                                                            <button type="button" class="btn btn-sm" on:click=copy_body>"Copy draft"</button>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                disabled=move || reloading_latest.get()
                                                                on:click=request_reload_latest
                                                            >
                                                                {move || if reloading_latest.get() { "Reloading..." } else { "Reload latest" }}
                                                            </button>
                                                            <button
                                                                type="button"
                                                                class="icon-btn"
                                                                aria-label="Dismiss edit error"
                                                                on:click=move |_| {
                                                                    set_editor.update(|slot| {
                                                                        if let Some(ed) = slot.as_mut() {
                                                                            ed.banner = SaveBanner::Idle;
                                                                        }
                                                                    });
                                                                }
                                                            >
                                                                <Icon name=IconName::Close size=IconSize::Sm />
                                                            </button>
                                                        </div>
                                                    </div>
                                                }.into_any()),
                                                SaveBanner::Error { message, ambiguous } => Some(view! {
                                                    <div class="flash flash-err reader-edit-alert" role="alert">
                                                        <span class="flash-content">
                                                            <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                                            <span>
                                                                {if ambiguous {
                                                                    format!("{message} (reload to verify whether the server applied it)")
                                                                } else {
                                                                    message
                                                                }}
                                                            </span>
                                                        </span>
                                                        <div class="reader-confirm-error-actions">
                                                            <button type="button" class="btn btn-sm" on:click=move |_| flush_save_now()>"Retry"</button>
                                                            <button
                                                                type="button"
                                                                class="icon-btn"
                                                                aria-label="Dismiss edit error"
                                                                on:click=move |_| {
                                                                    set_editor.update(|slot| {
                                                                        if let Some(ed) = slot.as_mut() {
                                                                            ed.banner = SaveBanner::Idle;
                                                                        }
                                                                    });
                                                                }
                                                            >
                                                                <Icon name=IconName::Close size=IconSize::Sm />
                                                            </button>
                                                        </div>
                                                    </div>
                                                }.into_any()),
                                                _ => None,
                                            })}

                                            <Show
                                                when=move || is_editing.get()
                                                fallback=move || {
                                                    let _ = raw_markdown.get();
                                                    let _ = set_raw_markdown;
                                                    view! {
                                                        <header class="reader-doc-header">
                                                            <div class="reader-title-row">
                                                                <h1>
                                                                    {move || doc_state.get().and_then(Result::ok).map(|d| d.title).unwrap_or_default()}
                                                                </h1>
                                                                {move || {
                                                                    let d = doc_state.get().and_then(Result::ok)?.days_left?;
                                                                    if d < 0 {
                                                                        Some(view! {
                                                                            <span class="reader-status-pill tabular reader-status-pill-danger">
                                                                                {"Expired".to_string()}
                                                                            </span>
                                                                        })
                                                                    } else if d == 0 {
                                                                        Some(view! {
                                                                            <span class="reader-status-pill tabular reader-status-pill-warn">
                                                                                {"Expires today".to_string()}
                                                                            </span>
                                                                        })
                                                                    } else if d <= 30 {
                                                                        Some(view! {
                                                                            <span class="reader-status-pill tabular reader-status-pill-warn">
                                                                                {format!("Expires in {d}d")}
                                                                            </span>
                                                                        })
                                                                    } else {
                                                                        None
                                                                    }
                                                                }}
                                                            </div>

                                                            {move || parsed_email.get().and_then(|p| p.envelope).map(|env| {
                                                                let from_str = env.from.unwrap_or_default();
                                                                let raw_date = env.date.unwrap_or_default();
                                                                let date_str = format_email_date(&raw_date);
                                                                let has_from = !from_str.is_empty();
                                                                let has_date = !date_str.is_empty();
                                                                (has_from || has_date).then(|| view! {
                                                                    <div class="reader-email-byline">
                                                                        {has_from.then(|| view! {
                                                                            <span class="reader-email-from">{from_str}</span>
                                                                        })}
                                                                        {(has_from && has_date).then(|| view! {
                                                                            <span class="meta-sep" aria-hidden="true">"\u{00B7}"</span>
                                                                        })}
                                                                        {has_date.then(|| view! {
                                                                            <span class="tabular" title=raw_date>{date_str}</span>
                                                                        })}
                                                                    </div>
                                                                })
                                                            })}
                                                        </header>

                                                        {move || inline_secret_error.get().map(|err| view! {
                                                            <div class="flash flash-err secret-reveal-error" role="alert">
                                                                <span class="flash-content">
                                                                    <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                                                    <span>{err}</span>
                                                                </span>
                                                                <button
                                                                    type="button"
                                                                    class="icon-btn"
                                                                    aria-label="Dismiss secret error"
                                                                    on:click=move |_| set_inline_secret_error.set(None)
                                                                >
                                                                    <Icon name=IconName::Close size=IconSize::Sm />
                                                                </button>
                                                            </div>
                                                        })}

                                                        <Show when=move || {
                                                            secrets_enabled
                                                                && doc_state.get().and_then(Result::ok).is_some_and(|d| d.secret_version.is_some())
                                                        }>
                                                            {move || match inline_secret.get().filter(|s| s.document_id == id && !s.is_historical) {
                                                                Some(sec) => {
                                                                    let fields = extract_secret_fields(&sec);
                                                                    view! {
                                                                        <section class="vault-card-v2" aria-label="Vault secret">
                                                                            <div class="vault-card-v2-head">
                                                                                <span class="vault-v2-title">
                                                                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                                                                    <strong>"Vault secret"</strong>
                                                                                    <span class="vault-v2-ver tabular">
                                                                                        {if sec.is_historical {
                                                                                            format!("v{} (historical)", sec.version)
                                                                                        } else {
                                                                                            format!("v{}", sec.version)
                                                                                        }}
                                                                                    </span>
                                                                                </span>
                                                                                <div class="vault-v2-actions">
                                                                                    <span class="vault-v2-timer tabular">
                                                                                        {move || format!("Hides in {}s", inline_secret_secs.get())}
                                                                                    </span>
                                                                                    <button
                                                                                        type="button"
                                                                                        class="btn btn-ghost btn-sm"
                                                                                        on:click=move |_| { open_panel(DocPanel::Secret); }
                                                                                    >
                                                                                        {move || {
                                                                                            if doc_state.get().and_then(Result::ok).is_some_and(|d| d.can_manage_secret) {
                                                                                                "Manage"
                                                                                            } else {
                                                                                                "Versions"
                                                                                            }
                                                                                        }}
                                                                                    </button>
                                                                                    <button
                                                                                        type="button"
                                                                                        class="btn btn-sm"
                                                                                        on:click=move |_| clear_inline_secret()
                                                                                    >
                                                                                        "Hide"
                                                                                    </button>
                                                                                </div>
                                                                            </div>
                                                                            {if fields.is_empty() {
                                                                                view! { <div class="vault-v2-empty">"Secret payload is empty."</div> }.into_any()
                                                                            } else {
                                                                                let total_fields = fields.len();
                                                                                let show_all = show_all_secret_fields.get();
                                                                                let visible_fields: Vec<(String, String)> = if show_all {
                                                                                    fields
                                                                                } else {
                                                                                    fields.into_iter().take(SECRET_VISIBLE_CAP).collect()
                                                                                };
                                                                                view! {
                                                                                    <div class="vault-v2-rows">
                                                                                        {visible_fields.into_iter().map(|(k, v)| {
                                                                                            let k_toggle = k.clone();
                                                                                            let k_check = k.clone();
                                                                                            let k_aria = k.clone();
                                                                                            let k_aria_lbl = k.clone();
                                                                                            let k_title = k.clone();
                                                                                            let k_icon = k.clone();
                                                                                            let k_code_title = k.clone();
                                                                                            let k_copy = k.clone();
                                                                                            let k_copied_cls = k.clone();
                                                                                            let k_copied_icon = k.clone();
                                                                                            let k_copied_lbl = k.clone();
                                                                                            let v_copy = v.clone();
                                                                                            let is_multiline = v.contains('\n');
                                                                                            let v_show = v;
                                                                                            let k_shared = k.clone();
                                                                                            view! {
                                                                                                <div class="vault-v2-row">
                                                                                                    <div class="vault-v2-key">
                                                                                                        <code title=k_code_title>{k}</code>
                                                                                                        {move || {
                                                                                                            let matched: Vec<(myctx_types::SecretFieldId, String)> = inspector_shared_agents
                                                                                                                .get()
                                                                                                                .into_iter()
                                                                                                                .filter(|(_, fk, _)| fk == &k_shared)
                                                                                                                .map(|(fid, _, ag)| (fid, ag))
                                                                                                                .collect();
                                                                                                            matched.first().cloned().map(|(first_fid, first_ag)| {
                                                                                                                let text = if matched.len() == 1 {
                                                                                                                    format!("Your agent: {first_ag}")
                                                                                                                } else {
                                                                                                                    format!("{} of your agents", matched.len())
                                                                                                                };
                                                                                                                let href = format!("/?tab=secrets&field={}", first_fid.as_str());
                                                                                                                view! {
                                                                                                                    <a
                                                                                                                        class="shared"
                                                                                                                        href=href
                                                                                                                        on:click=move |ev: ev::MouseEvent| {
                                                                                                                            if ev.button() != 0
                                                                                                                                || ev.meta_key()
                                                                                                                                || ev.ctrl_key()
                                                                                                                                || ev.shift_key()
                                                                                                                                || ev.alt_key()
                                                                                                                            {
                                                                                                                                return;
                                                                                                                            }
                                                                                                                            ev.prevent_default();
                                                                                                                            let _ = on_navigate.try_run(
                                                                                                                                ConsoleRoute::Settings(
                                                                                                                                    crate::routes::SettingsRoute::secrets(Some(first_fid.clone()), None),
                                                                                                                                ),
                                                                                                                            );
                                                                                                                        }
                                                                                                                    >
                                                                                                                        {text}
                                                                                                                    </a>
                                                                                                                }
                                                                                                            })
                                                                                                        }}
                                                                                                    </div>
                                                                                                    <div class="vault-v2-val-cell">
                                                                                                        {move || if unmasked_keys.get().contains(&k_check) {
                                                                                                            let cls = if is_multiline {
                                                                                                                "vault-v2-val vault-v2-val-multi"
                                                                                                            } else {
                                                                                                                "vault-v2-val"
                                                                                                            };
                                                                                                            view! { <code class=cls>{v_show.clone()}</code> }.into_any()
                                                                                                        } else {
                                                                                                            view! { <span class="vault-v2-masked" aria-label="Hidden value">"\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}"</span> }.into_any()
                                                                                                        }}
                                                                                                    </div>
                                                                                                    <div class="vault-v2-row-actions">
                                                                                                        <button
                                                                                                            type="button"
                                                                                                            class="icon-btn"
                                                                                                            aria-label=move || {
                                                                                                                if unmasked_keys.get().contains(&k_aria) {
                                                                                                                    format!("Hide {k_aria_lbl}")
                                                                                                                } else {
                                                                                                                    format!("Show {k_aria_lbl}")
                                                                                                                }
                                                                                                            }
                                                                                                            title=move || {
                                                                                                                if unmasked_keys.get().contains(&k_title) {
                                                                                                                    "Mask value"
                                                                                                                } else {
                                                                                                                    "Show value"
                                                                                                                }
                                                                                                            }
                                                                                                            on:click=move |_| {
                                                                                                                set_unmasked_keys.update(|set| {
                                                                                                                    if !set.remove(&k_toggle) {
                                                                                                                        set.insert(k_toggle.clone());
                                                                                                                    }
                                                                                                                });
                                                                                                            }
                                                                                                        >
                                                                                                            {move || if unmasked_keys.get().contains(&k_icon) {
                                                                                                                view! { <Icon name=IconName::EyeOff size=IconSize::Sm /> }.into_any()
                                                                                                            } else {
                                                                                                                view! { <Icon name=IconName::Eye size=IconSize::Sm /> }.into_any()
                                                                                                            }}
                                                                                                        </button>
                                                                                                        <button
                                                                                                            type="button"
                                                                                                            class="btn btn-sm secret-copy-btn"
                                                                                                            class:btn-active-subtle=move || copied_secret_key.get().as_deref() == Some(k_copied_cls.as_str())
                                                                                                            on:click=move |_| {
                                                                                                                if let Some(window) = web_sys::window() {
                                                                                                                    let k_mark = k_copy.clone();
                                                                                                                    let alive_tok = alive.token();
                                                                                                                    myctx_ui::copy_to_clipboard(
                                                                                                                        window.navigator().clipboard().write_text(&v_copy),
                                                                                                                        move |copied| {
                                                                                                                            if alive_tok.as_ref().is_some_and(|t| !t.load(Ordering::Acquire)) {
                                                                                                                                return;
                                                                                                                            }
                                                                                                                            if !copied {
                                                                                                                                on_flash("Could not copy the secret to the clipboard.".to_string());
                                                                                                                                return;
                                                                                                                            }
                                                                                                                            let _ = set_copied_secret_key.try_set(Some(k_mark));
                                                                                                                            let _ = copy_badge_timer.try_update_value(|slot| {
                                                                                                                                if let Some(h) = slot.take() {
                                                                                                                                    h.clear();
                                                                                                                                }
                                                                                                                                if let Ok(h) = set_timeout_with_handle(
                                                                                                                                    move || {
                                                                                                                                        let _ = set_copied_secret_key.try_set(None);
                                                                                                                                    },
                                                                                                                                    Duration::from_millis(1500),
                                                                                                                                ) {
                                                                                                                                    *slot = Some(h);
                                                                                                                                }
                                                                                                                            });
                                                                                                                        },
                                                                                                                    );
                                                                                                                }
                                                                                                            }
                                                                                                        >
                                                                                                            {move || {
                                                                                                                if copied_secret_key.get().as_deref() == Some(k_copied_icon.as_str()) {
                                                                                                                    view! { <Icon name=IconName::Check size=IconSize::Sm /> }.into_any()
                                                                                                                } else {
                                                                                                                    view! { <Icon name=IconName::Copy size=IconSize::Sm /> }.into_any()
                                                                                                                }
                                                                                                            }}
                                                                                                            <span>
                                                                                                                {move || if copied_secret_key.get().as_deref() == Some(k_copied_lbl.as_str()) {
                                                                                                                    "Copied"
                                                                                                                } else {
                                                                                                                    "Copy"
                                                                                                                }}
                                                                                                            </span>
                                                                                                        </button>
                                                                                                    </div>
                                                                                                </div>
                                                                                            }
                                                                                        }).collect_view()}
                                                                                    </div>
                                                                                    {(total_fields > SECRET_VISIBLE_CAP).then(|| view! {
                                                                                        <div class="vault-v2-foot">
                                                                                            <button
                                                                                                type="button"
                                                                                                class="inline-link"
                                                                                                on:click=move |_| set_show_all_secret_fields.update(|v| *v = !*v)
                                                                                            >
                                                                                                {if show_all {
                                                                                                    "Show fewer fields".to_string()
                                                                                                } else {
                                                                                                    format!("Show all {total_fields} fields")
                                                                                                }}
                                                                                            </button>
                                                                                        </div>
                                                                                    })}
                                                                                }.into_any()
                                                                            }}
                                                                        </section>
                                                                    }.into_any()
                                                                }
                                                                None => {
                                                                    let sec_ver = doc_state.get().and_then(Result::ok).and_then(|d| d.secret_version);
                                                                    let can_reveal = doc_state.get().and_then(Result::ok).is_some_and(|d| d.can_reveal_secret);
                                                                    let can_manage = doc_state.get().and_then(Result::ok).is_some_and(|d| d.can_manage_secret);
                                                                    view! {
                                                                        <section class="vault-bar-v2" aria-label="Vault secret">
                                                                            <div class="vault-bar-v2-left">
                                                                                <span class="vault-bar-v2-icon" aria-hidden="true">
                                                                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                                                                </span>
                                                                                <span class="vault-bar-v2-text">
                                                                                    <strong>"Vault secret"</strong>
                                                                                    {sec_ver.map(|v| view! {
                                                                                        <span class="vault-v2-ver tabular">{format!("v{v}")}</span>
                                                                                    })}
                                                                                    <span class="vault-bar-v2-sub">
                                                                                        {if can_reveal {
                                                                                            " \u{00B7} Read audited"
                                                                                        } else {
                                                                                            " \u{00B7} Reveal unavailable"
                                                                                        }}
                                                                                    </span>
                                                                                </span>
                                                                            </div>
                                                                            <div class="vault-v2-actions">
                                                                                <button
                                                                                    type="button"
                                                                                    class="btn btn-ghost btn-sm"
                                                                                    on:click=move |_| { open_panel(DocPanel::Secret); }
                                                                                >
                                                                                    {if can_manage { "Manage" } else { "Versions" }}
                                                                                </button>
                                                                                {can_reveal.then(|| view! {
                                                                                    <button
                                                                                        type="button"
                                                                                        class="btn btn-sm"
                                                                                        disabled=move || inline_secret_busy.get()
                                                                                        on:click=reveal_inline_secret
                                                                                    >
                                                                                        {move || if inline_secret_busy.get() { "Revealing..." } else { "Reveal" }}
                                                                                    </button>
                                                                                })}
                                                                            </div>
                                                                        </section>
                                                                    }.into_any()
                                                                }
                                                            }}
                                                        </Show>

                                                        <article class="reader-prose">
                                                            {move || if display_body.get().trim().is_empty() {
                                                                view! { <p class="hint">"This item has no body text."</p> }.into_any()
                                                            } else {
                                                                view! {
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
                                                                }.into_any()
                                                            }}
                                                            <Show when=move || doc_state.get().and_then(Result::ok).is_some_and(|d| d.body_truncated)>
                                                                <div class="reader-more">
                                                                    <span class="hint tabular">"Showing first part of a long document"</span>
                                                                    <button
                                                                        type="button"
                                                                        class="btn"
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
                                                                        {move || if loading_full.get() { "Loading..." } else { "Load more content" }}
                                                                    </button>
                                                                </div>
                                                            </Show>
                                                        </article>
                                                    }
                                                }
                                            >
                                                <header class="reader-doc-header reader-edit-header">
                                                    <input
                                                        class="reader-edit-title-input"
                                                        type="text"
                                                        maxlength=DocumentTitle::MAX_CHARS.to_string()
                                                        placeholder="Document title"
                                                        aria-label="Document title"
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
                                                        DocumentTitle::try_new(&raw).err().map(|err| view! {
                                                            <div class="field-error">{err.to_string()}</div>
                                                        })
                                                    }}

                                                    <div class="reader-edit-tags-row" aria-label="Document tags">
                                                        {move || editor
                                                            .get()
                                                            .map(|ed| ed.draft_tags)
                                                            .unwrap_or_default()
                                                            .into_iter()
                                                            .map(|tag| {
                                                                let label = tag.clone();
                                                                view! {
                                                                    <span class="reader-edit-tag-chip">
                                                                        <span>{format!("#{label}")}</span>
                                                                        <button
                                                                            type="button"
                                                                            class="reader-edit-tag-remove"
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
                                                                            <Icon name=IconName::Close size=IconSize::Sm />
                                                                        </button>
                                                                    </span>
                                                                }
                                                            })
                                                            .collect_view()}
                                                        <input
                                                            type="text"
                                                            class="reader-edit-tag-input"
                                                            placeholder="+ Add tag"
                                                            aria-label="Add tag"
                                                            maxlength=Tag::MAX_CHARS.to_string()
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
                                                                if ev.key() == "Enter" {
                                                                    ev.prevent_default();
                                                                    let _ = commit_pending_tag();
                                                                } else if ev.key() == "Backspace" && tag_input.get_untracked().is_empty() {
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
                                                    </div>
                                                    {move || tag_error.get().map(|e| view! { <div class="field-error">{e}</div> })}
                                                </header>

                                                <div
                                                    class="reader-edit-autogrow"
                                                    attr:data-replicated-value=move || {
                                                        format!("{}\n", editor.get().map(|ed| ed.draft_body).unwrap_or_default())
                                                    }
                                                >
                                                    <textarea
                                                        class="reader-edit-textarea"
                                                        placeholder="Write Markdown content..."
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
                                                    .get_untracked()
                                                    .and_then(Result::ok)
                                                    .is_some_and(|d| {
                                                        matches!(d.my_access.as_str(), "owner" | "write")
                                                            && d.archived_at.is_none()
                                                    });
                                                let is_owner = doc_state
                                                    .get_untracked()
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
                                                    .get_untracked()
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
                                                        can_import_email=can_import_email.get_untracked()
                                                        on_links_mutated=Callback::new(move |()| {
                                                            set_links_reload_nonce.update(|n| *n = n.saturating_add(1));
                                                        })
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
                                                let Some(Ok(cur_doc)) = doc_state.get_untracked() else {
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
                                                let Some(Ok(cur_doc)) = doc_state.get_untracked() else {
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
                                                        shared_revealed=inline_secret
                                                        shared_countdown=inline_secret_secs
                                                        on_set_shared_revealed=Callback::new(apply_shared_secret)
                                                        on_clear_shared_revealed=Callback::new(move |()| clear_inline_secret())
                                                        on_dirty_change=Callback::new(move |dirty| set_secret_dirty.set(dirty))
                                                        on_reload_doc=Callback::new(move |()| load_document())
                                                        on_flash=Callback::new(on_flash)
                                                        on_auth_err=Callback::new(on_auth_err)
                                                    />
                                                }.into_any()
                                            }}
                                        </Show>
                                    </div>
                                </div>
                            </div>

                            <Show when=move || inspector_open.get()>
                                <div class=move || if is_wide_inspector.get() { "u-contents" } else { "inspector-drawer-layer" }>
                                    <Show when=move || !is_wide_inspector.get()>
                                        <button
                                            type="button"
                                            class="scrim"
                                            tabindex="-1"
                                            aria-label="Close details inspector"
                                            on:click=move |_| set_inspector_open.set(false)
                                        ></button>
                                    </Show>
                                    <aside
                                        class=move || {
                                            if is_wide_inspector.get() {
                                                "reader-inspector"
                                            } else {
                                                "reader-inspector reader-inspector-drawer"
                                            }
                                        }
                                        aria-label="Document details"
                                    >
                                        <Show when=move || !is_wide_inspector.get()>
                                            <div class="inspector-drawer-head">
                                                <span class="inspector-drawer-title">"Details"</span>
                                                <button
                                                    type="button"
                                                    class="icon-btn"
                                                    aria-label="Close details"
                                                    on:click=move |_| set_inspector_open.set(false)
                                                >
                                                    <Icon name=IconName::Close size=IconSize::Sm />
                                                </button>
                                            </div>
                                        </Show>
                                        <div class="inspector-scroll">
                                        <Show when=move || {
                                            active_panel.get() == DocPanel::Reader
                                                && toc_headings.get().len() >= 2
                                        }>
                                            <section class="insp-section" aria-label="On this page">
                                                <div class="insp-head">
                                                    <span class="insp-label">"On this page"</span>
                                                    <Show when=move || {
                                                        collapsible_heading_ids.get().len() >= 3
                                                    }>
                                                        <button
                                                            type="button"
                                                            class="insp-action-btn"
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
                                                <nav class="insp-toc-list">
                                                    {move || toc_headings.get().into_iter().map(|h| {
                                                        let hid = h.id;
                                                        let cls = format!("insp-toc-link toc-level-{}", h.level);
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class=cls
                                                                on:click=move |_| {
                                                                    let ancestors = toc_ancestors.get_untracked();
                                                                    set_collapsed_sections.update(|set| {
                                                                        if let Some(chain) = ancestors.get(&hid) {
                                                                            for anc in chain {
                                                                                set.remove(anc);
                                                                            }
                                                                        } else {
                                                                            set.remove(&hid);
                                                                        }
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

                                        {move || doc_state.get().and_then(Result::ok).map(|doc| {
                                            let can_upload_insp = matches!(doc.my_access.as_str(), "owner" | "write")
                                                && doc.archived_at.is_none()
                                                && can_access_vault.get();
                                            let file_count = doc.files.len();
                                            let files_preview = doc.files.clone();
                                            let space_str = doc.space.clone();
                                            let space_for_nav = SpaceName::try_new(doc.space.clone()).ok();
                                            let space_for_tag = space_for_nav.clone();
                                            let ver_str = format!("v{}", doc.version);
                                            let updated_rel = format_relative_past(Some(&doc.updated_at), &doc.updated_at);
                                            let date_range = match (&doc.starts_on, &doc.ends_on) {
                                                (Some(s), Some(e)) if s == e => Some(format_iso_date(s)),
                                                (Some(s), Some(e)) => Some(format!("{} - {}", format_iso_date(s), format_iso_date(e))),
                                                (None, Some(e)) => Some(format_iso_date(e)),
                                                (Some(s), None) => Some(format!("Starts {}", format_iso_date(s))),
                                                (None, None) => None,
                                            };
                                            let exp_info: Option<(String, &'static str)> = match doc.days_left {
                                                Some(d) if d < 0 => Some(("Expired".to_string(), "exp-cue exp-cue-danger")),
                                                Some(0) => Some(("Expires today".to_string(), "exp-cue exp-cue-warn")),
                                                Some(d) if d <= 30 => Some((format!("Expires in {d}d"), "exp-cue exp-cue-warn")),
                                                Some(d) if d <= 90 => Some((format!("Expires in {d}d"), "exp-cue")),
                                                _ => None,
                                            };
                                            let exp_key = if exp_info.is_some() { "Expires" } else { "Dates" };
                                            let initials: Vec<String> = doc
                                                .members
                                                .iter()
                                                .take(4)
                                                .map(|m| {
                                                    m.member
                                                        .trim()
                                                        .chars()
                                                        .next()
                                                        .map(|c| c.to_uppercase().to_string())
                                                        .unwrap_or_else(|| "?".to_string())
                                                })
                                                .collect();
                                            let people_n = doc.members.len();
                                            let circle_n = doc.circles.len();
                                            let owners = doc
                                                .members
                                                .iter()
                                                .filter(|m| m.role == "owner")
                                                .count();
                                            let access_label = if circle_n == 0 && people_n <= 1 {
                                                "Private".to_string()
                                            } else {
                                                let mut parts = Vec::new();
                                                if owners > 1 {
                                                    parts.push(format!("Joint ({owners} owners)"));
                                                } else if people_n > 1 {
                                                    parts.push(format!("{people_n} people"));
                                                }
                                                if circle_n > 0 {
                                                    parts.push(format!(
                                                        "{circle_n} {}",
                                                        if circle_n == 1 { "circle" } else { "circles" }
                                                    ));
                                                }
                                                if parts.is_empty() {
                                                    "Shared".to_string()
                                                } else {
                                                    parts.join(" \u{00B7} ")
                                                }
                                            };
                                            let access_btn_lbl = if doc.my_access == "owner" && doc.archived_at.is_none() {
                                                "Manage"
                                            } else {
                                                "View"
                                            };
                                            let links_btn_lbl = if doc.my_access != "read" && doc.archived_at.is_none() {
                                                "Manage"
                                            } else {
                                                "View all"
                                            };
                                            let tags_list = doc.tags.clone();
                                            let ext_key = doc.external_key.clone();
                                            let src_prefix = ext_key
                                                .as_deref()
                                                .and_then(source_prefix_from_external_key);
                                            view! {
                                                <>
                                                    {(file_count > 0).then(|| view! {
                                                        <section class="insp-section" aria-label="Attached files">
                                                            <div class="insp-head">
                                                                <span class="insp-label tabular">{format!("Files \u{00B7} {file_count}")}</span>
                                                                <div class="insp-head-actions">
                                                                    {can_upload_insp.then(|| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="insp-action-btn"
                                                                            on:click=move |_| { open_panel(DocPanel::Files); }
                                                                        >
                                                                            "+ Upload"
                                                                        </button>
                                                                    })}
                                                                </div>
                                                            </div>
                                                            <div class="insp-file-list">
                                                                {files_preview.into_iter().take(5).map(|f| {
                                                                    let fname = if f.is_secret {
                                                                        format!("Secret \u{00B7} {}", f.filename)
                                                                    } else {
                                                                        f.filename.clone()
                                                                    };
                                                                    let fname_title = fname.clone();
                                                                    let sz = f.size_bytes.map(format_bytes);
                                                                    let is_img = f.mime_type.starts_with("image/");
                                                                    let can_prev = f.downloadable && f.preview_kind.is_some();
                                                                    let f_prev = f;
                                                                    view! {
                                                                        <button
                                                                            type="button"
                                                                            class="insp-file-row"
                                                                            title=fname_title
                                                                            on:click=move |_| {
                                                                                if can_prev {
                                                                                    set_preview_target.set(Some(PreviewTarget::new(f_prev.clone(), None)));
                                                                                } else {
                                                                                    open_panel(DocPanel::Files);
                                                                                }
                                                                            }
                                                                        >
                                                                            <span class="insp-file-left">
                                                                                <span class="insp-file-icon" aria-hidden="true">
                                                                                    <Icon name=if is_img { IconName::Image } else { IconName::FileText } size=IconSize::Sm />
                                                                                </span>
                                                                                <span class="insp-file-name">{fname}</span>
                                                                            </span>
                                                                            {sz.map(|s| view! { <span class="insp-file-size tabular">{s}</span> })}
                                                                        </button>
                                                                    }
                                                                }).collect_view()}
                                                                {(file_count > 5).then(|| view! {
                                                                    <button
                                                                        type="button"
                                                                        class="insp-more-btn"
                                                                        on:click=move |_| { open_panel(DocPanel::Files); }
                                                                    >
                                                                        {format!("View all {file_count} files")}
                                                                    </button>
                                                                })}
                                                            </div>
                                                        </section>
                                                    })}

                                                    <section class="insp-section" aria-label="Document properties">
                                                        <div class="insp-head">
                                                            <span class="insp-label">"Details"</span>
                                                        </div>
                                                        <div class="insp-prop-list">
                                                            <div class="insp-prop-row">
                                                                <span class="insp-prop-key">"Space"</span>
                                                                <span class="insp-prop-val">
                                                                    <button
                                                                        type="button"
                                                                        class="space-chip space-chip-btn"
                                                                        on:click=move |_| on_back(space_for_nav.clone())
                                                                    >
                                                                        <code>{space_str}</code>
                                                                    </button>
                                                                </span>
                                                            </div>
                                                            {(date_range.is_some() || exp_info.is_some()).then(|| view! {
                                                                <div class="insp-prop-row">
                                                                    <span class="insp-prop-key">{exp_key}</span>
                                                                    <span class="insp-prop-val insp-prop-val-stack tabular">
                                                                        {date_range.map(|r| view! { <span>{r}</span> })}
                                                                        {exp_info.map(|(lbl, cls)| view! { <span class=cls>{lbl}</span> })}
                                                                    </span>
                                                                </div>
                                                            })}
                                                            <div class="insp-prop-row">
                                                                <span class="insp-prop-key">"Updated"</span>
                                                                <span class="insp-prop-val insp-prop-muted tabular" title=doc.updated_at>{updated_rel}</span>
                                                            </div>
                                                            <div class="insp-prop-row">
                                                                <span class="insp-prop-key">"Version"</span>
                                                                <span class="insp-prop-val tabular">
                                                                    <span class="insp-prop-muted">{ver_str}</span>
                                                                    <button
                                                                        type="button"
                                                                        class="insp-action-btn"
                                                                        on:click=move |_| { open_panel(DocPanel::History); }
                                                                    >
                                                                        "History"
                                                                    </button>
                                                                </span>
                                                            </div>
                                                            {ext_key.map(|ek| {
                                                                let is_email_key = ek.starts_with("email:");
                                                                let pfx_opt = is_email_key.then(|| src_prefix.clone()).flatten();
                                                                let prop_key = if pfx_opt.is_some() { "Source" } else { "Item key" };
                                                                view! {
                                                                    <div class="insp-prop-row">
                                                                        <span class="insp-prop-key">{prop_key}</span>
                                                                        <span class="insp-prop-val">
                                                                            {match pfx_opt {
                                                                                Some(pfx) => view! {
                                                                                    <button
                                                                                        type="button"
                                                                                        class="provenance-link"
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
                                                                                        <Icon name=IconName::Mail size=IconSize::Sm />
                                                                                        <span>"Synced email"</span>
                                                                                    </button>
                                                                                }.into_any(),
                                                                                None => view! { <code class="insp-mono-key">{ek}</code> }.into_any(),
                                                                            }}
                                                                        </span>
                                                                    </div>
                                                                }
                                                            })}
                                                        </div>
                                                        {(!tags_list.is_empty()).then(|| view! {
                                                            <div class="insp-tag-list">
                                                                {tags_list.into_iter().map(|tag| {
                                                                    let t_click = tag.clone();
                                                                    let _ = &space_for_tag;
                                                                    view! {
                                                                        <button
                                                                            type="button"
                                                                            class="reader-tag-token"
                                                                            on:click=move |_| {
                                                                                let _ = on_navigate.try_run(ConsoleRoute::Documents {
                                                                                    space: None,
                                                                                    query: None,
                                                                                    tags: vec![t_click.clone()],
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
                                                                }).collect_view()}
                                                            </div>
                                                        })}
                                                    </section>

                                                    <section class="insp-section" aria-label="Document access">
                                                        <div class="insp-head">
                                                            <span class="insp-label">"Access"</span>
                                                            <button
                                                                type="button"
                                                                class="insp-action-btn"
                                                                class:insp-action-btn-active=move || active_panel.get() == DocPanel::Access
                                                                on:click=move |_| { open_panel(DocPanel::Access); }
                                                            >
                                                                {access_btn_lbl}
                                                            </button>
                                                        </div>
                                                        <div class="insp-access-row">
                                                            {(!initials.is_empty()).then(|| view! {
                                                                <span class="insp-avatar-stack" aria-hidden="true">
                                                                    {initials.into_iter().map(|ch| view! {
                                                                        <span class="insp-avatar-dot">{ch}</span>
                                                                    }).collect_view()}
                                                                </span>
                                                            })}
                                                            <span class="insp-access-label">{access_label}</span>
                                                        </div>
                                                        {move || {
                                                            let chips = inspector_shared_agents.get();
                                                            (!chips.is_empty()).then(|| view! {
                                                                <div class="shared-fields">
                                                                    <span>"Your agents with access"</span>
                                                                    {chips.into_iter().map(|(fid, k, ag)| {
                                                                        let href = format!("/?tab=secrets&field={}", fid.as_str());
                                                                        view! {
                                                                            <a
                                                                                class="shared"
                                                                                href=href
                                                                                on:click=move |ev: ev::MouseEvent| {
                                                                                    if ev.button() != 0
                                                                                        || ev.meta_key()
                                                                                        || ev.ctrl_key()
                                                                                        || ev.shift_key()
                                                                                        || ev.alt_key()
                                                                                    {
                                                                                        return;
                                                                                    }
                                                                                    ev.prevent_default();
                                                                                    let _ = on_navigate.try_run(
                                                                                        ConsoleRoute::Settings(
                                                                                            crate::routes::SettingsRoute::secrets(Some(fid.clone()), None),
                                                                                        ),
                                                                                    );
                                                                                }
                                                                            >
                                                                                {format!("{k} \u{00B7} {ag}")}
                                                                            </a>
                                                                        }
                                                                    }).collect_view()}
                                                                </div>
                                                            })
                                                        }}
                                                    </section>

                                                    {move || {
                                                        let links = inspector_links.get();
                                                        let n = links.len();
                                                        (n > 0).then(|| view! {
                                                            <section class="insp-section" aria-label="Linked documents">
                                                                <div class="insp-head">
                                                                    <span class="insp-label tabular">{format!("Links \u{00B7} {n}")}</span>
                                                                    <button
                                                                        type="button"
                                                                        class="insp-action-btn"
                                                                        class:insp-action-btn-active=move || active_panel.get() == DocPanel::Relations
                                                                        on:click=move |_| { open_panel(DocPanel::Relations); }
                                                                    >
                                                                        {links_btn_lbl}
                                                                    </button>
                                                                </div>
                                                                <div class="insp-link-list">
                                                                    {links.into_iter().take(5).map(|(tid, title, sub)| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="insp-link-row"
                                                                            on:click=move |_| {
                                                                                if let Some(cb) = on_open_related_doc {
                                                                                    let cur_title = doc_state
                                                                                        .get_untracked()
                                                                                        .and_then(Result::ok)
                                                                                        .map(|d| d.title)
                                                                                        .unwrap_or_else(|| "Document".to_string());
                                                                                    let _ = cb.try_run((id, tid, cur_title));
                                                                                } else {
                                                                                    let _ = on_navigate.try_run(ConsoleRoute::document(tid));
                                                                                }
                                                                            }
                                                                        >
                                                                            <span class="insp-link-title">{title}</span>
                                                                            <span class="insp-link-sub">{sub}</span>
                                                                        </button>
                                                                    }).collect_view()}
                                                                </div>
                                                            </section>
                                                        })
                                                    }}
                                                    {move || {
                                                        let env = parsed_email.get().and_then(|p| p.envelope)?;
                                                        let has_any = env.to.is_some()
                                                            || env.cc.is_some()
                                                            || env.source.is_some()
                                                            || env.folder.is_some()
                                                            || env.account.is_some()
                                                            || env.reply_to.is_some()
                                                            || env.message_id.is_some();
                                                        has_any.then(|| view! {
                                                            <section class="insp-section" aria-label="Email headers">
                                                                <details class="insp-email-details">
                                                                    <summary class="insp-email-summary">
                                                                        <span class="insp-label">"Email headers"</span>
                                                                        <span class="disclosure-chevron"><Icon name=IconName::Chevron size=IconSize::Sm /></span>
                                                                    </summary>
                                                                    <div class="insp-email-grid">
                                                                        {env.to.map(|v| view! {
                                                                            <div class="insp-email-row">
                                                                                <span class="insp-prop-key">"To"</span>
                                                                                <span class="insp-prop-muted mono-wrap">{v}</span>
                                                                            </div>
                                                                        })}
                                                                        {env.cc.map(|v| view! {
                                                                            <div class="insp-email-row">
                                                                                <span class="insp-prop-key">"Cc"</span>
                                                                                <span class="insp-prop-muted mono-wrap">{v}</span>
                                                                            </div>
                                                                        })}
                                                                        {env.source.map(|v| view! {
                                                                            <div class="insp-email-row">
                                                                                <span class="insp-prop-key">"Source"</span>
                                                                                <span class="insp-prop-muted">{v}</span>
                                                                            </div>
                                                                        })}
                                                                        {env.folder.map(|v| view! {
                                                                            <div class="insp-email-row">
                                                                                <span class="insp-prop-key">"Folder"</span>
                                                                                <code class="insp-mono-key">{v}</code>
                                                                            </div>
                                                                        })}
                                                                        {env.account.map(|v| view! {
                                                                            <div class="insp-email-row">
                                                                                <span class="insp-prop-key">"Account"</span>
                                                                                <code class="insp-mono-key">{v}</code>
                                                                            </div>
                                                                        })}
                                                                        {env.reply_to.map(|v| view! {
                                                                            <div class="insp-email-row">
                                                                                <span class="insp-prop-key">"Reply-To"</span>
                                                                                <span class="insp-prop-muted mono-wrap">{v}</span>
                                                                            </div>
                                                                        })}
                                                                        {env.message_id.map(|v| view! {
                                                                            <div class="insp-email-row">
                                                                                <span class="insp-prop-key">"Msg-ID"</span>
                                                                                <code class="insp-mono-key mono-wrap">{v}</code>
                                                                            </div>
                                                                        })}
                                                                    </div>
                                                                </details>
                                                            </section>
                                                        })
                                                    }}
                                                </>
                                            }
                                        })}
                                        </div>
                                    </aside>
                                </div>
                            </Show>
                        </>
                    }.into_any(),
                }}
            </div>

            {move || discard_conflict_spec.get().map(|spec| view! {
                <ConfirmModal
                    spec=spec
                    busy=reloading_latest.into()
                    on_confirm=Callback::new(move |()| perform_reload_latest())
                    on_cancel=Callback::new(move |()| set_confirm_discard_conflict.set(false))
                />
            })}

            {move || preview_target.get().map(|target| {
                let gallery: Vec<PreviewTarget> = doc_state
                    .get_untracked()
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
        </div>
    }
}
