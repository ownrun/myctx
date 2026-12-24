mod body;
mod edit;
mod inspector;
mod model;
mod secret_bar;
#[cfg(test)]
mod tests;
mod toolbar;

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_text::email::extract_email_envelope;
use myctx_types::SpaceName;
use myctx_ui::{
    AliveGuard, CopyFeedback, FilePreviewModal, FlashError, GenCounter, Icon, IconName, IconSize,
    PreviewTarget, has_blocking_dialog, is_typing_target,
};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{ContentDocumentDetailResponse, DocumentDetailQuery};
use uuid::Uuid;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;

use self::body::{ReaderDocActionBar, ReaderReadContent};
use self::edit::{DiscardConflictModal, DocumentInlineEditor, EditorBanners, EditorController};
use self::inspector::{InspectorState, ReaderInspector};
pub use self::model::*;
use self::secret_bar::InlineSecretController;
use self::toolbar::ReaderTopbarAndConfirm;
use super::access::AccessPanel;
use super::attachments::AttachmentsPanel;
use super::history::{HistoryMode, HistoryPanel};
use super::relations::RelationsPanel;
use super::secret::SecretPanel;
use crate::app::AppOverlayState;
use crate::editor::EditorState;
use crate::routes::{ConsoleRoute, FeedStatusFilter, FlashMessage};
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
    route_subview: Signal<DocSubviewRoute>,
    #[prop(optional)] previous_doc: Option<Signal<Option<(Uuid, String)>>>,
    #[prop(optional)] on_open_related_doc: Option<Callback<(Uuid, Uuid, String)>>,
    #[prop(optional)] on_pop_previous_doc: Option<Callback<()>>,
    on_clear_focus: Callback<()>,
    on_navigate: Callback<ConsoleRoute>,
    on_replace_route: Callback<ConsoleRoute>,
    on_back: impl Fn(Option<SpaceName>) + Copy + Send + Sync + 'static,
    on_flash: Callback<FlashMessage>,
    on_unsaved: impl Fn(bool) + Copy + Send + Sync + 'static,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let load_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let user_id_store = StoredValue::new(user_id);
    let username_store = StoredValue::new(current_username);
    let uploads_store = StoredValue::new(uploads);

    let initial_subview = route_subview.get_untracked();
    let (doc_state, set_doc_state) =
        signal(Option::<Result<ContentDocumentDetailResponse, ApiClientError>>::None);
    let (active_panel, set_active_panel) =
        signal(DocPanel::from_view_query(initial_subview.view.as_deref()));
    let (history_mode_state, set_history_mode_state) =
        signal(HistoryMode::from_query(initial_subview.hmode.as_deref()));
    let (history_ver_state, set_history_ver_state) = signal(initial_subview.version);
    let (history_cmp_state, set_history_cmp_state) = signal(initial_subview.compare_from);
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
    let drag_depth = StoredValue::new(0i32);
    let body_copy = CopyFeedback::new();

    let on_back_cb = Callback::new(on_back);
    let on_flash_cb = on_flash;
    let on_auth_err_cb = on_auth_err;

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
    let on_sync_url = Callback::new(move |(panel, hmode, ver, cmp)| {
        sync_url_for_panel(panel, hmode, ver, cmp);
    });

    let inline_secret = InlineSecretController::new(id, api_store, alive, on_auth_err_cb);
    let edit = EditorController::new(
        id,
        user_id_store,
        api_store,
        alive,
        load_gen,
        doc_state,
        set_doc_state,
        active_panel,
        set_active_panel,
        lifecycle_busy,
        secret_dirty,
        upload_busy,
        inline_secret,
        on_sync_url,
        on_flash_cb,
        on_auth_err_cb,
    );
    let inspector =
        InspectorState::new(api_store, alive, doc_state, secrets_enabled, on_auth_err_cb);

    // Synchronize same-document sub-view route changes (e.g. internal Markdown links or browser
    // Back/Forward) into local panel/history state when no dirty/busy guard is active.
    Effect::new(move || {
        let sub = route_subview.get();
        let next_panel = DocPanel::from_view_query(sub.view.as_deref());
        let next_hmode = HistoryMode::from_query(sub.hmode.as_deref());
        let blocked = (next_panel != DocPanel::Reader && edit.is_editing.get_untracked())
            || (next_panel != DocPanel::Secret && secret_dirty.get_untracked())
            || (next_panel != DocPanel::Files && upload_busy.get_untracked());
        if blocked {
            return;
        }
        if active_panel.get_untracked() != next_panel {
            if next_panel != DocPanel::Reader {
                edit.edit_load_gen.bump();
                edit.set_loading_full.set(false);
                if next_panel != DocPanel::Secret {
                    inline_secret.clear();
                }
            }
            set_active_panel.set(next_panel);
        }
        if history_mode_state.get_untracked() != next_hmode {
            set_history_mode_state.set(next_hmode);
        }
        if history_ver_state.get_untracked() != sub.version {
            set_history_ver_state.set(sub.version);
        }
        if history_cmp_state.get_untracked() != sub.compare_from {
            set_history_cmp_state.set(sub.compare_from);
        }
    });

    on_cleanup(move || {
        on_unsaved(false);
    });

    Effect::new(move || {
        let dirty_or_busy = edit
            .editor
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
                    let editing_now = edit
                        .editor
                        .try_get_untracked()
                        .flatten()
                        .is_some_and(|ed| ed.editing)
                        || secret_dirty.try_get_untracked().unwrap_or(false);
                    if !editing_now {
                        let initial_editor = EditorState::from_document(&doc);
                        let _ = edit.set_editor.try_set(Some(initial_editor));
                        let _ = set_doc_state.try_set(Some(Ok(doc)));
                    }
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err_cb.try_run(err);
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
    let on_reload_doc = Callback::new(move |()| load_document());

    Effect::new(move || {
        let initial_focus_file = match focus_target.get_untracked() {
            Some(DocumentFocusTarget::File(fid)) => Some(fid),
            _ => None,
        };
        load_document_with_focus(initial_focus_file);
    });

    let copy_body = move || {
        if let Some(ed) = edit.editor.get_untracked()
            && ed.editing
        {
            body_copy.copy(&ed.draft_body, move || {
                let _ = on_flash_cb.try_run(FlashMessage::err("Unable to copy to clipboard."));
            });
            return;
        }
        let Some(Ok(doc)) = doc_state.get_untracked() else {
            return;
        };
        if !doc.body_truncated {
            body_copy.copy(&doc.body, move || {
                let _ = on_flash_cb.try_run(FlashMessage::err("Unable to copy to clipboard."));
            });
            return;
        }
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some((req_gen, gen_arc)) = load_gen.next_token() else {
            return;
        };
        let include_arch = doc.archived_at.is_some();
        spawn_local(async move {
            let res = client.document_full(id, Some(doc), include_arch).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(full) => {
                    let body = full.body.clone();
                    if gen_arc.load(Ordering::Acquire) == req_gen
                        && !edit.is_editing.try_get_untracked().unwrap_or(false)
                    {
                        let _ = set_doc_state.try_set(Some(Ok(full)));
                    }
                    body_copy.copy(&body, move || {
                        let _ =
                            on_flash_cb.try_run(FlashMessage::err("Unable to copy to clipboard."));
                    });
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err_cb.try_run(err);
                    } else {
                        let _ = on_flash_cb.try_run(FlashMessage::err(format!(
                            "Failed loading full body to copy: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    };
    let on_copy_body = Callback::new(move |()| copy_body());

    let is_loaded_ok = Memo::new(move |_| matches!(doc_state.get(), Some(Ok(_))));

    let open_panel = move |panel: DocPanel| -> bool {
        if panel != DocPanel::Reader && edit.is_editing.get_untracked() {
            let _ =
                on_flash_cb.try_run(FlashMessage::err("Finish editing before switching panels."));
            return false;
        }
        if panel != DocPanel::Secret && secret_dirty.get_untracked() {
            let _ = on_flash_cb.try_run(FlashMessage::err(
                "Save or discard unsaved secret edits before switching panels.",
            ));
            return false;
        }
        if panel != DocPanel::Files && upload_busy.get_untracked() {
            let _ = on_flash_cb.try_run(FlashMessage::err(
                "Wait for or cancel the active upload before switching panels.",
            ));
            return false;
        }
        if panel != DocPanel::Reader {
            edit.edit_load_gen.bump();
            edit.set_loading_full.set(false);
            if panel != DocPanel::Secret {
                inline_secret.clear();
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
    let on_open_panel = Callback::new(move |panel| {
        let _ = open_panel(panel);
    });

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
                && !inspector.is_wide_inspector.get_untracked()
                && inspector.inspector_open.get_untracked()
            {
                ev.prevent_default();
                ev.stop_propagation();
                inspector.set_inspector_open.set(false);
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
            if edit.is_editing.get_untracked() {
                let key = ev.key();
                if (ev.meta_key() || ev.ctrl_key())
                    && !ev.alt_key()
                    && key.eq_ignore_ascii_case("s")
                {
                    ev.prevent_default();
                    if edit.commit_pending_tag() {
                        edit.flush_save_now();
                    }
                    return;
                }
                if key == "Escape" && !ev.meta_key() && !ev.ctrl_key() && !ev.alt_key() {
                    ev.prevent_default();
                    ev.stop_propagation();
                    edit.finish_edit_now();
                    return;
                }
                if key == "]"
                    && !ev.meta_key()
                    && !ev.ctrl_key()
                    && !ev.alt_key()
                    && !is_typing_target(ev.target())
                {
                    ev.prevent_default();
                    inspector.toggle();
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
                    edit.start_edit();
                }
                "]" => {
                    ev.prevent_default();
                    inspector.toggle();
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
    });

    let parsed_email = Memo::new(move |_| {
        doc_state
            .get()
            .and_then(Result::ok)
            .map(|d| extract_email_envelope(&d.body, d.external_key.as_deref()))
    });
    let display_body =
        Signal::derive(move || parsed_email.get().map(|p| p.body).unwrap_or_default());

    let doc_load_phase = Memo::new(move |_| match doc_state.get() {
        None => DocLoadPhase::Loading,
        Some(Err(err)) => DocLoadPhase::Error(err.message),
        Some(Ok(_)) => DocLoadPhase::Ready,
    });
    let is_history_panel = Memo::new(move |_| active_panel.get() == DocPanel::History);

    view! {
        <div class="reader-view">
            <ReaderTopbarAndConfirm
                id=id
                api_store=api_store
                alive=alive
                edit_load_gen=edit.edit_load_gen
                set_loading_full=edit.set_loading_full
                doc_state=doc_state
                is_loaded_ok=is_loaded_ok
                active_panel=active_panel
                history_mode_state=history_mode_state
                history_ver_state=history_ver_state
                history_cmp_state=history_cmp_state
                inspector_open=inspector.inspector_open
                inspector_links=inspector.inspector_links
                is_editing=edit.is_editing
                secret_dirty=secret_dirty
                upload_busy=upload_busy
                secrets_enabled=secrets_enabled
                confirming_archive=confirming_archive
                set_confirming_archive=set_confirming_archive
                archive_reason=archive_reason
                set_archive_reason=set_archive_reason
                lifecycle_busy=lifecycle_busy
                set_lifecycle_busy=set_lifecycle_busy
                on_open_panel=on_open_panel
                on_toggle_inspector=Callback::new(move |()| inspector.toggle())
                on_back=on_back_cb
                on_reload_doc=on_reload_doc
                on_flash=on_flash_cb
                on_auth_err=on_auth_err_cb
            />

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
                        && !edit.is_editing.get_untracked()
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
                    if can_drop && can_access_vault.get_untracked() && !edit.is_editing.get_untracked() {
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
                        && !edit.is_editing.get_untracked()
                    {
                        ev.prevent_default();
                        if open_panel(DocPanel::Files) {
                            let _ = on_flash_cb.try_run(FlashMessage::ok(
                                "Drop your file in the Attachments panel to upload.",
                            ));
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
                                    <FlashError message=message extra_class="reader-inline-flash" />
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
                                inspector_open=inspector.inspector_open.into()
                                is_wide_inspector=inspector.is_wide_inspector.into()
                                on_close_inspector=Callback::new(move |()| inspector.set_inspector_open.set(false))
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
                                on_auth_err=on_auth_err_cb
                            />
                        }.into_any()
                    }
                    (DocLoadPhase::Ready, false) => view! {
                        <>
                            <div class="reader-canvas">
                                <div
                                    class=move || {
                                        if active_panel.get() == DocPanel::Reader {
                                            if edit.is_editing.get() {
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
                                            <ReaderDocActionBar
                                                edit=edit
                                                doc_state=doc_state
                                                username_store=username_store
                                                display_body=display_body
                                                body_copy=body_copy
                                                previous_doc=previous_doc
                                                on_pop_previous_doc=on_pop_previous_doc
                                                on_back=on_back_cb
                                                on_copy_body=on_copy_body
                                            />

                                            <EditorBanners edit=edit on_copy_body=on_copy_body />

                                            <Show
                                                when=move || edit.is_editing.get()
                                                fallback=move || view! {
                                                    <ReaderReadContent
                                                        id=id
                                                        api_store=api_store
                                                        alive=alive
                                                        load_gen=load_gen
                                                        is_editing=edit.is_editing
                                                        doc_state=doc_state
                                                        set_doc_state=set_doc_state
                                                        parsed_email=parsed_email
                                                        display_body=display_body
                                                        collapsed_sections=collapsed_sections
                                                        set_collapsed_sections=set_collapsed_sections
                                                        loading_full=edit.loading_full
                                                        set_loading_full=edit.set_loading_full
                                                        inline_secret=inline_secret
                                                        inspector_shared_agents=inspector.inspector_shared_agents
                                                        secrets_enabled=secrets_enabled
                                                        on_open_panel=on_open_panel
                                                        on_navigate_href=on_navigate_href
                                                        on_navigate=on_navigate
                                                        on_flash=on_flash_cb
                                                        on_auth_err=on_auth_err_cb
                                                    />
                                                }
                                            >
                                                <DocumentInlineEditor edit=edit />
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
                                                let can_write_sig = Signal::derive(move || {
                                                    doc_state
                                                        .get()
                                                        .and_then(Result::ok)
                                                        .is_some_and(|d| {
                                                            matches!(d.my_access.as_str(), "owner" | "write")
                                                                && d.archived_at.is_none()
                                                        })
                                                });
                                                let is_owner_sig = Signal::derive(move || {
                                                    doc_state
                                                        .get()
                                                        .and_then(Result::ok)
                                                        .is_some_and(|d| d.my_access == "owner" && d.archived_at.is_none())
                                                });
                                                view! {
                                                    <AttachmentsPanel
                                                        api=api_store.get_value()
                                                        document_id=id
                                                        user_id=user_id_store.get_value()
                                                        files=files_sig
                                                        highlight_file_id=highlighted_file_id.into()
                                                        can_write=can_write_sig
                                                        is_owner=is_owner_sig
                                                        secrets_enabled=secrets_enabled
                                                        can_access_vault=can_access_vault
                                                        uploads=uploads_store.get_value()
                                                        on_upload_busy=Callback::new(move |busy| set_upload_busy.set(busy))
                                                        on_preview=Callback::new(move |t| set_preview_target.set(Some(t)))
                                                        on_reload_doc=on_reload_doc
                                                        on_flash=on_flash_cb
                                                        on_auth_err=on_auth_err_cb
                                                    />
                                                }
                                            }}
                                        </Show>

                                        <Show when=move || active_panel.get() == DocPanel::Relations>
                                            {move || {
                                                let can_write_sig = Signal::derive(move || {
                                                    doc_state
                                                        .get()
                                                        .and_then(Result::ok)
                                                        .is_some_and(|d| {
                                                            matches!(d.my_access.as_str(), "owner" | "write")
                                                                && d.archived_at.is_none()
                                                        })
                                                });
                                                view! {
                                                    <RelationsPanel
                                                        api=api_store.get_value()
                                                        document_id=id
                                                        can_write=can_write_sig
                                                        can_import_email=can_import_email
                                                        on_links_mutated=Callback::new(move |()| {
                                                            inspector.set_links_reload_nonce.update(|n| *n = n.saturating_add(1));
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
                                                        on_flash=on_flash_cb
                                                        on_auth_err=on_auth_err_cb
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
                                                        on_reload_doc=on_reload_doc
                                                        on_flash=on_flash_cb
                                                        on_auth_err=on_auth_err_cb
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
                                                        shared_revealed=inline_secret.inline_secret
                                                        shared_countdown=inline_secret.inline_secret_secs
                                                        on_set_shared_revealed=Callback::new(move |resp| {
                                                            inline_secret.apply_shared_secret(resp);
                                                        })
                                                        on_clear_shared_revealed=Callback::new(move |()| {
                                                            inline_secret.clear();
                                                        })
                                                        on_dirty_change=Callback::new(move |dirty| set_secret_dirty.set(dirty))
                                                        on_reload_doc=on_reload_doc
                                                        on_flash=on_flash_cb
                                                        on_auth_err=on_auth_err_cb
                                                    />
                                                }.into_any()
                                            }}
                                        </Show>
                                    </div>
                                </div>
                            </div>

                            <ReaderInspector
                                id=id
                                inspector=inspector
                                doc_state=doc_state
                                active_panel=active_panel
                                parsed_email=parsed_email
                                display_body=display_body
                                collapsed_sections=collapsed_sections
                                set_collapsed_sections=set_collapsed_sections
                                can_access_vault=can_access_vault
                                on_open_panel=on_open_panel
                                on_preview=Callback::new(move |t| set_preview_target.set(Some(t)))
                                on_open_related_doc=on_open_related_doc
                                on_back=on_back_cb
                                on_navigate=on_navigate
                            />
                        </>
                    }.into_any(),
                }}
            </div>

            <DiscardConflictModal edit=edit />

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
                        on_auth_err=on_auth_err_cb
                    />
                }
            })}
        </div>
    }
}
