use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{DocumentTitle, SpaceName, Tag};
use myctx_ui::{
    AliveGuard, FilePreviewModal, GenCounter, MarkdownBodyView, PreviewTarget, has_blocking_dialog,
    is_typing_target,
};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{
    ContentDocumentDetailResponse, ContentDocumentMutationRequest, DocumentDetailQuery,
    UpdateContentDocumentRequest,
};
use uuid::Uuid;
use wasm_bindgen_futures::JsFuture;

use super::access::AccessPanel;
use super::attachments::AttachmentsPanel;
use super::history::HistoryPanel;
use super::relations::RelationsPanel;
use super::secret::SecretPanel;
use crate::app::AppOverlayState;
use crate::editor::{EditorState, SaveBanner};
use crate::routes::ConsoleRoute;
use crate::search_preview::DocumentFocusTarget;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DocPanel {
    Reader,
    History,
    Files,
    Relations,
    Access,
    Secret,
}

#[component]
pub fn DocumentReaderView(
    api: ConsoleApi,
    id: Uuid,
    user_id: String,
    secrets_enabled: bool,
    can_access_vault: Signal<bool>,
    uploads: UploadCapabilitiesView,
    allowed_spaces: Signal<Vec<String>>,
    focus_target: Signal<Option<DocumentFocusTarget>>,
    on_clear_focus: Callback<()>,
    on_navigate: Callback<ConsoleRoute>,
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
    let (loading_full, set_loading_full) = signal(false);
    let (tag_input, set_tag_input) = signal(String::new());
    let (tag_error, set_tag_error) = signal(Option::<String>::None);
    let (active_panel, set_active_panel) = signal(DocPanel::Reader);
    let (raw_markdown, set_raw_markdown) = signal(false);
    let (preview_target, set_preview_target) = signal(Option::<PreviewTarget>::None);
    let (lifecycle_busy, set_lifecycle_busy) = signal(false);
    let (secret_dirty, set_secret_dirty) = signal(false);
    let (upload_busy, set_upload_busy) = signal(false);
    let (highlighted_file_id, set_highlighted_file_id) = signal(Option::<Uuid>::None);
    let (highlighted_secret_key, set_highlighted_secret_key) = signal(Option::<String>::None);

    let api_store = StoredValue::new(api);
    let user_id_store = StoredValue::new(user_id);
    let uploads_store = StoredValue::new(uploads);
    let debounce_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);

    let on_navigate_href = Callback::new(move |href: String| {
        let search = href.strip_prefix('/').unwrap_or(&href);
        let _ = on_navigate.try_run(ConsoleRoute::from_search(search));
    });

    let cancel_timer = move || {
        debounce_timer.update_value(|slot| {
            if let Some(handle) = slot.take() {
                handle.clear();
            }
        });
    };

    on_cleanup(move || {
        cancel_timer();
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
                        let _ = set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                follow_up = ed.on_save_ok(sent_rev, &updated);
                            }
                        });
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
        if !doc.body_truncated {
            load_gen.bump();
            edit_load_gen.bump();
            set_active_panel.set(DocPanel::Reader);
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

    let finish_edit = move |_| {
        cancel_timer();
        let mut to_send = None;
        set_editor.update(|slot| {
            if let Some(ed) = slot.as_mut() {
                to_send = ed.request_done();
            }
        });
        if let Some((rev, req)) = to_send {
            dispatch_patch(rev, req);
        }
    };

    let reload_latest = move |_| {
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

    let add_tag = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let raw = tag_input.get();
        let mut res = Ok(());
        set_editor.update(|slot| {
            if let Some(ed) = slot.as_mut() {
                res = ed.add_tag(&raw);
            }
        });
        match res {
            Ok(()) => {
                load_gen.bump();
                set_tag_input.set(String::new());
                set_tag_error.set(None);
                schedule_autosave();
            }
            Err(msg) => set_tag_error.set(Some(msg)),
        }
    };

    let is_loaded_ok = Memo::new(move |_| matches!(doc_state.get(), Some(Ok(_))));
    let is_editing = Memo::new(move |_| editor.get().is_some_and(|ed| ed.editing));
    let is_busy = Memo::new(move |_| editor.get().is_some_and(|ed| ed.is_busy()));

    let toggle_archive = move |_| {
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
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let is_archived = doc.archived_at.is_some();
        let req = ContentDocumentMutationRequest {
            expected_version: doc.version,
            reason: None,
        };
        set_lifecycle_busy.set(true);
        spawn_local(async move {
            let res = if is_archived {
                client.restore_document(id, &req).await
            } else {
                client.archive_document(id, &req).await
            };
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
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
        }
        set_active_panel.set(panel);
        true
    };

    // Jump directly to Files or Secret panel when opened from a search match hit, respecting
    // active editing guards and promoting missing attachments via `focus_file`.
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
    // Document-scoped keyboard shortcuts: `e` edit, `1`..`4` switch Document / History / Links / Files.
    let reader_keydown = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        if ev.meta_key()
            || ev.ctrl_key()
            || ev.alt_key()
            || ev.repeat()
            || has_blocking_dialog()
            || overlay_state.is_some_and(|o| o.search_open.get_untracked())
            || is_typing_target(ev.target())
            || is_editing.get_untracked()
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
    on_cleanup(move || {
        reader_keydown.remove();
    });

    view! {
        {move || match doc_state.get() {
            None => view! { <div class="sheet"><p class="muted">"Loading document..."</p></div> }.into_any(),
            Some(Err(err)) => view! {
                <div class="sheet">
                    <div class="banner banner-err"><span>{err.message}</span></div>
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
                        {move || {
                            let label = doc_state
                                .get()
                                .and_then(Result::ok)
                                .map(|d| d.space)
                                .unwrap_or_else(|| "documents".to_string());
                            format!("<- {label}")
                        }}
                    </button>
                    <span class="mono">
                        {move || doc_state.get().and_then(Result::ok).map(|d| format!("v{}", d.version)).unwrap_or_default()}
                    </span>
                    <span>
                        {move || doc_state.get().and_then(Result::ok).map(|d| d.updated_at).unwrap_or_default()}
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
                            .is_some_and(|d| matches!(d.my_access.as_str(), "owner" | "write"))
                    }>
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=move || lifecycle_busy.get() || is_editing.get() || secret_dirty.get() || upload_busy.get()
                            on:click=toggle_archive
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
                            on_navigate_href=on_navigate_href
                            on_close=Callback::new(move |()| set_active_panel.set(DocPanel::Reader))
                            on_auth_err=Callback::new(on_auth_err)
                        />
                    }
                }}
            </Show>

            <Show when=move || active_panel.get() != DocPanel::History>
                <article class="sheet" class:editing=move || is_editing.get() && active_panel.get() == DocPanel::Reader>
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
                                    "Copy"
                                </button>
                            </div>

                            <div class="pill-group">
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
                                                {move || if loading_full.get() { "Loading..." } else { "Edit" }}
                                            </button>
                                        }
                                    >
                                        <button
                                            type="button"
                                            class="btn btn-primary btn-sm"
                                            disabled=move || is_busy.get()
                                            on:click=finish_edit
                                        >
                                            {move || if is_busy.get() { "Saving..." } else { "Done" }}
                                        </button>
                                    </Show>
                                </Show>
                            </div>
                        </div>

                        {move || editor.get().and_then(|ed| match ed.banner {
                            SaveBanner::Conflict { message } => Some(view! {
                                <div class="banner banner-err">
                                    <span>{format!("Version conflict: {message}")}</span>
                                    <button type="button" class="btn btn-sm" on:click=reload_latest>
                                        "Reload latest"
                                    </button>
                                </div>
                            }.into_any()),
                            SaveBanner::Error { message, ambiguous } => Some(view! {
                                <div class="banner banner-err">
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
                                        <button type="button" class="btn btn-sm" on:click=reload_latest>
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
                                let body_sig = Signal::derive(move || {
                                    doc_state
                                        .get()
                                        .and_then(Result::ok)
                                        .map(|d| d.body)
                                        .unwrap_or_default()
                                });
                                view! {
                                    <h1 class="doc-title">
                                        {move || doc_state.get().and_then(Result::ok).map(|d| d.title).unwrap_or_default()}
                                    </h1>
                                    <div class="tag-list">
                                        {move || doc_state
                                            .get()
                                            .and_then(Result::ok)
                                            .map(|d| d.tags)
                                            .unwrap_or_default()
                                            .into_iter()
                                            .map(|tag| view! { <span class="tag">{tag}</span> })
                                            .collect_view()}
                                    </div>
                                    <Show
                                        when=move || !raw_markdown.get()
                                        fallback=move || view! {
                                            <div class="doc-body">{move || body_sig.get()}</div>
                                        }
                                    >
                                        <MarkdownBodyView
                                            source=body_sig
                                            on_navigate_href=on_navigate_href
                                            canonicalize_internal=ConsoleRoute::canonicalize_search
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
                                                    <span>{label}</span>
                                                    <button
                                                        type="button"
                                                        class="u-border-none u-bg-none u-text-inherit u-pointer u-px-2"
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

                                <form on:submit=add_tag class="u-flex u-gap-8 u-mb-14">
                                    <input
                                        type="text"
                                        placeholder="Add tag..."
                                        maxlength=Tag::MAX_CHARS.to_string()
                                        class="text-input u-min-w-240"
                                        prop:value=move || tag_input.get()
                                        on:input=move |ev| set_tag_input.set(event_target_value(&ev))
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
                                    on_open_doc=Callback::new(move |doc_id| {
                                        let _ = on_navigate.try_run(ConsoleRoute::Document { id: doc_id });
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
            </Show>

            {move || preview_target.get().map(|target| view! {
                <FilePreviewModal
                    api=api_store.get_value()
                    target=target
                    on_close=Callback::new(move |()| set_preview_target.set(None))
                    on_auth_err=Callback::new(on_auth_err)
                />
            })}
        </Show>
    }
}
