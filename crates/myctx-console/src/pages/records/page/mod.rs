mod body;
mod contents;
mod edit;
mod email;
mod inspector;
mod model;
#[cfg(test)]
mod tests;
mod toolbar;

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::records::{ContentDocumentDetailResponse, DocumentDetailQuery};
use myctx_types::{RecordKind, RecordUuid, SpaceName, TextOf, UserId, Username};
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;

use self::body::{FollowBackButton, ReaderDocActionBar, ReaderReadContent};
use self::contents::FileContents;
use self::edit::{
    DiscardConflictModal, EditorBanners, EditorController, EditorInputs, InlineEditor,
};
use self::email::extract_email_envelope;
use self::inspector::{InspectorState, ReaderInspector};
pub use self::model::*;
use self::toolbar::ReaderTopbar;
use crate::api::{ApiClientError, ConsoleApi};
use crate::app::AppOverlayState;
use crate::components::{Place, RouteLink};
use crate::editor::EditorState;
use crate::pages::access::sharing::AccessPanel;
use crate::pages::records::attachments::{AttachmentsPanel, DocumentsPanel};
use crate::pages::records::change::{Questions, RecordChange, RecordChangeDialog};
use crate::pages::records::history::{HistoryMode, HistoryPanel};
use crate::pages::records::relations::RelationsPanel;
use crate::routes::{ConsoleRoute, FeedStatusFilter, FlashMessage};
use crate::ui::{
    AliveGuard, CopyFeedback, FileDropTracker, FilePreviewModal, FlashError, GenCounter, Icon,
    IconName, IconSize, PreviewTarget, format_short_date_ts, has_blocking_dialog, is_typing_target,
};

/// The page of one document or file.
#[component]
pub fn RecordPageView(
    api: ConsoleApi,
    id: RecordUuid,
    kind: RecordKind,
    user_id: UserId,
    current_username: Username,
    can_import_email: Signal<bool>,
    uploads: UploadCapabilitiesView,
    allowed_spaces: Signal<Vec<SpaceName>>,
    /// The personal space.
    home: SpaceName,
    route_subview: Signal<DocSubviewRoute>,
    /// Of the record whose link led here.
    previous_title: Signal<Option<String>>,
    /// Opens another record. The title is the one of this page.
    on_follow_link: Callback<(ConsoleRoute, String)>,
    on_follow_back: Callback<()>,
    on_navigate: Callback<ConsoleRoute>,
    on_replace_route: Callback<ConsoleRoute>,
    on_back: impl Fn(Option<SpaceName>) + Copy + Send + Sync + 'static,
    /// Lists show something else now.
    on_changed: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_unsaved: impl Fn(bool) + Copy + Send + Sync + 'static,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let load_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let username_store = StoredValue::new(current_username);
    let home = StoredValue::new(home);
    let uploads_store = StoredValue::new(uploads);

    let initial_subview = route_subview.get_untracked();
    let (doc_state, set_doc_state) =
        signal(Option::<Result<ContentDocumentDetailResponse, ApiClientError>>::None);
    let (active_panel, set_active_panel) = signal(initial_subview.view);
    let (history_mode_state, set_history_mode_state) = signal(initial_subview.hmode);
    let (history_ver_state, set_history_ver_state) = signal(initial_subview.version);
    let (history_cmp_state, set_history_cmp_state) = signal(initial_subview.compare_from);
    let (collapsed_sections, set_collapsed_sections) = signal(BTreeSet::<String>::new());
    let (preview_target, set_preview_target) = signal(Option::<PreviewTarget>::None);
    let (upload_open, set_upload_open) = signal(false);
    let on_preview = Callback::new(move |target| set_preview_target.set(Some(target)));
    let on_upload_open = Callback::new(move |open| {
        let _ = set_upload_open.try_set(open);
    });
    let change = RwSignal::new(Option::<RecordChange>::None);
    let drop_tracker = FileDropTracker::new();
    let dragging_files = drop_tracker.signal();
    let body_copy = CopyFeedback::new();

    // An upload would stop, and its form would be lost, if the person left the panel where it is.
    let upload_panel = match kind {
        RecordKind::Document => DocPanel::Files,
        RecordKind::File => DocPanel::Reader,
    };

    let on_back_cb = Callback::new(on_back);
    let on_flash_cb = on_flash;
    let on_auth_err_cb = on_auth_err;

    let on_navigate = Callback::new(move |next: ConsoleRoute| {
        if matches!(&next, ConsoleRoute::Record { id: other, .. } if *other != id) {
            let title = doc_state
                .get_untracked()
                .and_then(Result::ok)
                .map_or_else(|| kind.as_str().to_string(), |d| d.title);
            let _ = on_follow_link.try_run((next, title));
        } else {
            let _ = on_navigate.try_run(next);
        }
    });
    let on_navigate_href = Callback::new(move |href: String| {
        on_navigate.run(ConsoleRoute::from_search(
            href.strip_prefix('/').unwrap_or(&href),
        ));
    });

    let sync_url_for_panel =
        move |panel: DocPanel, hmode: HistoryMode, ver: Option<i32>, cmp: Option<i32>| {
            let next = ConsoleRoute::Record {
                id,
                kind,
                view: panel,
                hmode: if panel == DocPanel::History {
                    hmode
                } else {
                    HistoryMode::Diff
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

    let questions = Questions::default();
    provide_context(questions);
    let edit = EditorController::new(EditorInputs {
        id,
        kind,
        user_id,
        api_store,
        alive,
        load_gen,
        doc_state,
        set_doc_state,
        active_panel,
        set_active_panel,
        upload_open,
        on_sync_url,
        on_flash: on_flash_cb,
        on_auth_err: on_auth_err_cb,
    });
    let inspector = InspectorState::new(kind, api_store, alive, doc_state, on_auth_err_cb);

    // Synchronize same-document sub-view route changes (e.g. internal Markdown links or browser
    // Back/Forward) into local panel/history state when no dirty/busy guard is active.
    Effect::new(move || {
        let sub = route_subview.get();
        let next_panel = sub.view;
        let next_hmode = sub.hmode;
        let blocked = (next_panel != DocPanel::Reader && edit.is_editing.get_untracked())
            || (next_panel != upload_panel && upload_open.get_untracked());
        if blocked {
            return;
        }
        if active_panel.get_untracked() != next_panel {
            if next_panel != DocPanel::Reader {
                edit.edit_load_gen.bump();
                edit.set_loading_full.set(false);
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
            || upload_open.get();
        on_unsaved(dirty_or_busy);
    });

    let load_document = move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = load_gen.next_token() else {
            return;
        };
        edit.reloads.update(|count| *count += 1);
        spawn_local(async move {
            // The page of a file loads its contents.
            let query = DocumentDetailQuery {
                text_of: Some(TextOf::Description),
                ..DocumentDetailQuery::default()
            };
            let res = client.document(id, &query).await;
            let _ = edit.reloads.try_update(|count| *count -= 1);
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                // An old link names a file like a document.
                Ok(doc) if doc.kind != kind => {
                    let Some(sub) = route_subview.try_get_untracked() else {
                        return;
                    };
                    let _ = on_replace_route.try_run(ConsoleRoute::Record {
                        id,
                        kind: doc.kind,
                        view: DocPanel::from_view_query(sub.view.as_view_query(kind), doc.kind),
                        hmode: sub.hmode,
                        version: sub.version,
                        compare_from: sub.compare_from,
                    });
                }
                Ok(doc) => {
                    let editing_now = edit
                        .editor
                        .try_get_untracked()
                        .flatten()
                        .is_some_and(|ed| ed.editing);
                    if !editing_now {
                        let initial_editor = EditorState::from_document(&doc);
                        let _ = edit.set_editor.try_set(Some(initial_editor));
                        let _ = set_doc_state.try_set(Some(Ok(doc)));
                    }
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err_cb.try_run(err);
                    } else if err.status == 404 {
                        edit.forget(err);
                    } else {
                        let _ = set_doc_state.try_set(Some(Err(err)));
                    }
                }
            }
        });
    };

    let on_reload_doc = Callback::new(move |()| load_document());
    let on_lost = Callback::new(move |()| {
        set_preview_target.set(None);
        edit.forget(ApiClientError::local(format!(
            "You have no access to this {} any more.",
            kind.as_str()
        )));
    });

    Effect::new(load_document);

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
        if !doc.text_truncated {
            body_copy.copy(&doc.text, move || {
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
        spawn_local(async move {
            let res = client.document_full(id, None, Some(doc)).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(full) => {
                    let body = full.text.clone();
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
        if panel != upload_panel && upload_open.get_untracked() {
            let _ = on_flash_cb.try_run(FlashMessage::err(
                "Finish or cancel the upload before switching panels.",
            ));
            return false;
        }
        if panel != DocPanel::Reader {
            edit.edit_load_gen.bump();
            edit.set_loading_full.set(false);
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

    let on_restored = Callback::new(move |()| {
        // The person can be somewhere else on the page already.
        if active_panel.get_untracked() == DocPanel::History {
            let _ = open_panel(DocPanel::Reader);
        }
        load_document();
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
                "3" if kind == RecordKind::Document => {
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
        crate::ui::report_browser_error(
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
                crate::ui::report_browser_error(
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
            .map(|d| extract_email_envelope(&d.text, d.mail.is_some()))
    });
    let display_body =
        Signal::derive(move || parsed_email.get().map(|p| p.body).unwrap_or_default());

    let doc_load_phase = Memo::new(move |_| match doc_state.get() {
        None => DocLoadPhase::Loading,
        Some(Err(err)) if err.status == 404 => {
            let kind = kind.as_str();
            DocLoadPhase::Error(match err.in_trash_until() {
                Some(purge_at) => format!(
                    "This {kind} is in the trash. You can restore it until {}.",
                    format_short_date_ts(purge_at, None)
                ),
                None => format!("This {kind} does not exist, or you have no access to it."),
            })
        }
        Some(Err(err)) => DocLoadPhase::Error(err.message),
        Some(Ok(_)) => DocLoadPhase::Ready,
    });
    let in_trash = move || {
        doc_state.with(|state| matches!(state, Some(Err(err)) if err.in_trash_until().is_some()))
    };
    // Only a document takes a file that is dropped anywhere on its page.
    let can_drop = move || {
        kind == RecordKind::Document
            && !edit.is_editing.get_untracked()
            && doc_state
                .get_untracked()
                .and_then(Result::ok)
                .is_some_and(|d| d.my_access.can_write() && d.archived_at.is_none())
    };
    // A preview shows the contents, so it closes with a record that is gone.
    Effect::new(move || {
        if doc_state.with(|state| matches!(state, Some(Err(err)) if err.status == 404)) {
            set_preview_target.set(None);
        }
    });
    let is_history_panel = Memo::new(move |_| active_panel.get() == DocPanel::History);

    view! {
        <div class="reader-view">
            <ReaderTopbar
                id=id
                kind=kind
                doc_state=doc_state
                is_loaded_ok=is_loaded_ok
                active_panel=active_panel
                history_mode_state=history_mode_state
                history_ver_state=history_ver_state
                history_cmp_state=history_cmp_state
                inspector_open=inspector.inspector_open
                inspector_links=inspector.inspector_links
                blocked=Signal::derive(move || {
                    edit.is_editing.get() || edit.loading_full.get() || upload_open.get() || questions.any()
                })
                change=change
                on_open_panel=on_open_panel
                on_toggle_inspector=Callback::new(move |()| inspector.toggle())
                on_back=on_back_cb
                on_flash=on_flash_cb
            />

            <div
                class="reader-split"
                role="region"
                aria-label=match kind {
                    RecordKind::Document => "Document workspace",
                    RecordKind::File => "File workspace",
                }
                on:dragenter=move |ev: web_sys::DragEvent| {
                    drop_tracker.on_dragenter(&ev, can_drop());
                }
                on:dragover=move |ev: web_sys::DragEvent| {
                    drop_tracker.on_dragover(&ev, can_drop());
                }
                on:dragleave=move |ev: web_sys::DragEvent| {
                    drop_tracker.on_dragleave(&ev, can_drop());
                }
                on:drop=move |ev: web_sys::DragEvent| {
                    let can_open_files = kind == RecordKind::Document
                        && active_panel.get_untracked() == DocPanel::Reader
                        && !edit.is_editing.get_untracked();
                    drop_tracker.reset();
                    if can_open_files {
                        ev.prevent_default();
                        if open_panel(DocPanel::Files) {
                            let _ = on_flash_cb.try_run(FlashMessage::ok(
                                "Drop file here to upload.",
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
                                    <span class="hint">"Loading..."</span>
                                </div>
                            </div>
                        </div>
                    }.into_any(),
                    (DocLoadPhase::Error(message), _) => view! {
                        <div class="reader-canvas">
                            <div class="reader-measure">
                                {move || previous_title.get().map(|title| view! {
                                    <div class="reader-subview-back">
                                        <FollowBackButton title=title on_follow_back=on_follow_back />
                                    </div>
                                })}
                                <div class="reader-doc-sheet">
                                    <FlashError message=message extra_class="reader-inline-flash" />
                                    {in_trash().then(|| view! {
                                        <RouteLink route=ConsoleRoute::Trash on_navigate class="btn">
                                            "Open the trash"
                                        </RouteLink>
                                    })}
                                    <button type="button" class="btn btn-primary" on:click=move |_| load_document()>
                                        <Icon name=IconName::Refresh size=IconSize::Sm />
                                        <span>"Retry"</span>
                                    </button>
                                </div>
                            </div>
                        </div>
                    }.into_any(),
                    (DocLoadPhase::Ready, true) => {
                        let current = move || doc_state.get().and_then(Result::ok);
                        let can_restore = Signal::derive(move || {
                            current()
                                .is_some_and(|d| d.my_access.can_write() && d.archived_at.is_none())
                        });
                        let can_delete =
                            Signal::derive(move || current().is_some_and(|d| d.my_access.is_owner()));
                        let revision = Memo::new(move |_| current().map(|d| d.revision));
                        view! {
                            <HistoryPanel
                                api=api_store.get_value()
                                document_id=id
                                kind=kind
                                can_restore=can_restore
                                can_delete=can_delete
                                revision=revision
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
                                on_preview=on_preview
                                on_close=Callback::new(move |()| {
                                    let _ = open_panel(DocPanel::Reader);
                                })
                                on_restored=on_restored
                                on_reload=on_reload_doc
                                on_gone=Callback::new(move |err| edit.forget(err))
                                on_flash=on_flash_cb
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
                                                <span>"Archived"</span>
                                            </span>
                                            <Show when=move || doc_state.get().and_then(Result::ok).is_some_and(|d| d.my_access.is_owner())>
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || questions.any()
                                                    on:click=move |_| change.set(
                                                        doc_state
                                                            .get_untracked()
                                                            .and_then(Result::ok)
                                                            .as_ref()
                                                            .map(RecordChange::archive),
                                                    )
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
                                                <span>{format!("Back to {}", kind.as_str())}</span>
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
                                                previous_title=previous_title
                                                on_follow_back=on_follow_back
                                                on_back=on_back_cb
                                                on_copy_body=on_copy_body
                                                on_navigate=on_navigate
                                            />

                                            <EditorBanners edit=edit on_copy_body=on_copy_body />

                                            <Show
                                                when=move || edit.is_editing.get()
                                                fallback=move || view! {
                                                    <ReaderReadContent
                                                        id=id
                                                        kind=kind
                                                        api_store=api_store
                                                        alive=alive
                                                        load_gen=load_gen
                                                        is_editing=edit.is_editing
                                                        doc_state=doc_state
                                                        set_doc_state=set_doc_state
                                                        display_body=display_body
                                                        collapsed_sections=collapsed_sections
                                                        set_collapsed_sections=set_collapsed_sections
                                                        loading_full=edit.loading_full
                                                        set_loading_full=edit.set_loading_full
                                                        on_navigate_href=on_navigate_href
                                                        on_flash=on_flash_cb
                                                        on_auth_err=on_auth_err_cb
                                                    >
                                                        {(kind == RecordKind::File).then(|| view! {
                                                            <FileContents
                                                                id=id
                                                                user_id=user_id
                                                                api_store=api_store
                                                                doc_state=doc_state
                                                                uploads=uploads_store.get_value()
                                                                home=home.get_value()
                                                                spaces=allowed_spaces
                                                                on_upload_open=on_upload_open
                                                                on_preview=on_preview
                                                                on_reload_doc=on_reload_doc
                                                                on_changed=on_changed
                                                                on_flash=on_flash_cb
                                                                on_auth_err=on_auth_err_cb
                                                            />
                                                        })}
                                                    </ReaderReadContent>
                                                }
                                            >
                                                <InlineEditor edit=edit />
                                            </Show>
                                        </Show>

                                        <Show when=move || active_panel.get() == DocPanel::Files && kind == RecordKind::File>
                                            {move || {
                                                let Some(Ok(opened)) = doc_state.get_untracked() else {
                                                    return view! { <span></span> }.into_any();
                                                };
                                                view! {
                                                    <DocumentsPanel
                                                        api_store=api_store
                                                        file=Signal::derive(move || {
                                                            doc_state
                                                                .get()
                                                                .and_then(Result::ok)
                                                                .unwrap_or_else(|| opened.clone())
                                                        })
                                                        on_navigate=on_navigate
                                                        on_reload=on_reload_doc
                                                        on_changed=on_changed
                                                        on_flash=on_flash_cb
                                                        on_auth_err=on_auth_err_cb
                                                    />
                                                }
                                                .into_any()
                                            }}
                                        </Show>

                                        <Show when=move || active_panel.get() == DocPanel::Files && kind == RecordKind::Document>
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
                                                            d.my_access.can_write()
                                                                && d.archived_at.is_none()
                                                        })
                                                });
                                                let sensitive_sig = Signal::derive(move || {
                                                    doc_state.get().and_then(Result::ok).is_some_and(|d| d.sensitive)
                                                });
                                                view! {
                                                    <AttachmentsPanel
                                                        api=api_store.get_value()
                                                        document_id=id
                                                        place=Signal::derive(move || {
                                                            doc_state.get().and_then(Result::ok).map(|d| Place {
                                                                space: d.space,
                                                                prefix: d.prefix,
                                                            })
                                                        })
                                                        home=home.get_value()
                                                        spaces=allowed_spaces
                                                        user_id=user_id
                                                        files=files_sig
                                                        can_write=can_write_sig
                                                        sensitive=sensitive_sig
                                                        uploads=uploads_store.get_value()
                                                        on_upload_open=on_upload_open
                                                        on_preview=on_preview
                                                        on_reload_doc=on_reload_doc
                                                        on_changed=on_changed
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
                                                            d.my_access.can_write()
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
                                                                connected_account: None,
                                                                status: FeedStatusFilter::New,
                                                                query: None,
                                                                link: Some(id),
                                                            });
                                                        })
                                                        on_open_doc=Callback::new(move |doc_id| {
                                                            on_navigate.run(ConsoleRoute::document(doc_id));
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
                                                        on_navigate=on_navigate
                                                        on_reload_doc=on_reload_doc
                                                        on_lost=on_lost
                                                        on_changed=on_changed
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
                                kind=kind
                                inspector=inspector
                                doc_state=doc_state
                                active_panel=active_panel
                                parsed_email=parsed_email
                                display_body=display_body
                                collapsed_sections=collapsed_sections
                                set_collapsed_sections=set_collapsed_sections
                                on_open_panel=on_open_panel
                                on_preview=on_preview
                                on_back=on_back_cb
                                on_navigate=on_navigate
                            />
                        </>
                    }.into_any(),
                }}
            </div>

            <DiscardConflictModal edit=edit />
            <RecordChangeDialog
                api_store=api_store
                change=change
                on_deleted=Callback::new(move |()| {
                    let space = doc_state.get_untracked().and_then(Result::ok).map(|d| d.space);
                    edit.clear_draft();
                    let _ = on_back_cb.try_run(space);
                })
                on_changed=on_changed
                on_reload=on_reload_doc
                on_flash=on_flash_cb
                on_auth_err=on_auth_err_cb
            />

            {move || preview_target.get().map(|target| {
                let gallery: Vec<PreviewTarget> = doc_state
                    .get_untracked()
                    .and_then(Result::ok)
                    .map(|d| {
                        d.files
                            .into_iter()
                            .filter(|f| f.downloadable && f.preview_kind.is_some())
                            .map(PreviewTarget::new)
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
