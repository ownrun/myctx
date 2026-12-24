use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::upload::{SINGLE_SHOT_CANCEL_WARNING, can_upload_private_file};
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_types::{SpaceName, UploadFilename};
use myctx_ui::{
    AliveGuard, DropdownAlign, DropdownMenu, DropdownOption, DropdownVariant, FilePreviewModal,
    FolderMascot, GenCounter, Icon, IconName, IconSize, JsTimeoutHandle, MascotScene,
    PreviewTarget, SecretFileOption, format_bytes, format_file_type_label, format_relative_past,
    set_js_timeout,
};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{ContentDocumentSummary, DocumentsQuery, FileListEntry, FilesQuery};
use strum::VariantArray;
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::app::{ShellContext, render_topbar_search_button};
use crate::routes::{ConsoleRoute, FileKindFilter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadTargetMode {
    PrivateDoc,
    AttachToDoc,
}

#[component]
pub fn FilesView(
    api: ConsoleApi,
    kind: Signal<FileKindFilter>,
    space: Signal<Option<SpaceName>>,
    query: Signal<Option<String>>,
    allowed_spaces: Signal<Vec<String>>,
    personal_space: String,
    secrets_enabled: bool,
    can_access_vault: Signal<bool>,
    uploads: UploadCapabilitiesView,
    on_update_route: Callback<(ConsoleRoute, bool)>,
    on_open_doc: impl Fn(Uuid) + Copy + Send + Sync + 'static,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let files_gen = GenCounter::new();
    let upload_gen = GenCounter::new();
    let doc_search_gen = GenCounter::new();
    let personal_space_store = StoredValue::new(personal_space);
    let uploads_store = StoredValue::new(uploads.clone());
    let can_upload = move || {
        uploads_store.try_get_value().is_some_and(|u| {
            can_access_vault.get() && (u.single_shot_enabled || u.multipart_enabled)
        })
    };
    let can_upload_untracked = move || {
        uploads_store.try_get_value().is_some_and(|u| {
            can_access_vault.get_untracked() && (u.single_shot_enabled || u.multipart_enabled)
        })
    };
    let can_upload_private = move || {
        uploads_store
            .try_get_value()
            .is_some_and(|u| can_upload_private_file(can_access_vault.get(), Some(&u)))
    };
    let initial_upload_mode = if uploads.single_shot_enabled {
        UploadTargetMode::PrivateDoc
    } else {
        UploadTargetMode::AttachToDoc
    };
    let max_blob_bytes = uploads.max_blob_bytes;
    let upload_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let pending_file = StoredValue::new_local(Option::<web_sys::File>::None);
    let file_input_ref = NodeRef::<leptos::html::Input>::new();
    let fetch_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let append_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let inline_debounce = StoredValue::new_local(Option::<JsTimeoutHandle>::None);
    let doc_picker_timer = StoredValue::new_local(Option::<JsTimeoutHandle>::None);
    let last_committed_trimmed = StoredValue::new(
        query
            .get_untracked()
            .as_deref()
            .map(str::trim)
            .unwrap_or_default()
            .to_string(),
    );
    let last_failed = StoredValue::new(false);
    let internal_commit = StoredValue::new(false);
    let filter_input_ref = NodeRef::<leptos::html::Input>::new();

    let (items, set_items) = signal(Vec::<FileListEntry>::new());
    let (loading, set_loading) = signal(true);
    let (loading_more, set_loading_more) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);
    let (next_cursor, set_next_cursor) = signal(Option::<String>::None);
    let (drag_over, set_drag_over) = signal(false);
    let drag_depth = StoredValue::new(0i32);
    let (uploading, set_uploading) = signal(false);
    let (picking_upload, set_picking_upload) = signal(false);
    let (pending_meta, set_pending_meta) = signal(Option::<(String, u64)>::None);
    let (pending_filename, set_pending_filename) = signal(String::new());
    let (upload_mode, set_upload_mode) = signal(initial_upload_mode);
    let (upload_secret, set_upload_secret) = signal(false);
    let (attach_doc_query, set_attach_doc_query) = signal(String::new());
    let (attach_doc_results, set_attach_doc_results) = signal(Vec::<ContentDocumentSummary>::new());
    let (attach_doc_loading, set_attach_doc_loading) = signal(false);
    let (attach_target_doc, set_attach_target_doc) = signal(Option::<(Uuid, String, String)>::None);
    let (preview_target, set_preview_target) = signal(Option::<PreviewTarget>::None);
    let (filter_input, set_filter_input) = signal(query.get_untracked().unwrap_or_default());
    let (retry_nonce, set_retry_nonce) = signal(0u64);

    let api_store = StoredValue::new(api);

    let cancel_debounce = move || {
        inline_debounce.update_value(|slot| {
            if let Some(handle) = slot.take() {
                handle.clear();
            }
        });
    };

    let abort_append = move || {
        append_abort.update_value(|slot| {
            if let Some(ctrl) = slot.take() {
                ctrl.abort();
            }
        });
    };

    Effect::new(move || {
        let _ = kind.get();
        let _ = space.get();
        let route_q = query.get().unwrap_or_default();
        let trimmed = route_q.trim().to_string();
        if internal_commit.get_value() {
            internal_commit.set_value(false);
            last_committed_trimmed.set_value(trimmed);
            return;
        }
        cancel_debounce();
        last_committed_trimmed.set_value(trimmed);
        if filter_input.get_untracked() != route_q {
            set_filter_input.set(route_q);
        }
    });

    let fetch_page = move |cursor: Option<String>, append: bool| {
        if !can_access_vault.get_untracked() {
            set_loading.set(false);
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = files_gen.next_token() else {
            return;
        };
        let req = FilesQuery {
            q: query.get_untracked(),
            kind: kind.get_untracked().query_value().map(str::to_owned),
            space: space.get_untracked().map(SpaceName::into_inner),
            before: cursor,
            limit: None,
        };
        if append {
            abort_append();
            set_loading_more.set(true);
        } else {
            fetch_abort.update_value(|slot| {
                if let Some(ctrl) = slot.take() {
                    ctrl.abort();
                }
            });
            abort_append();
            set_items.set(Vec::new());
            set_next_cursor.set(None);
            set_loading_more.set(false);
            set_error.set(None);
            set_loading.set(true);
        }
        let controller = web_sys::AbortController::new().ok();
        let signal = controller.as_ref().map(|c| c.signal());
        if append {
            append_abort.set_value(controller);
        } else {
            fetch_abort.set_value(controller);
        }
        spawn_local(async move {
            let res = client.files(&req).signal_opt(signal.as_ref()).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    last_failed.set_value(false);
                    let _ = set_error.try_set(None);
                    let _ = set_next_cursor.try_set(resp.next_cursor);
                    if append {
                        let _ = set_items.try_update(|all| all.extend(resp.files));
                    } else {
                        let _ = set_items.try_set(resp.files);
                    }
                }
                Err(err) => {
                    if signal.as_ref().is_some_and(|s| s.aborted()) {
                        return;
                    }
                    last_failed.set_value(true);
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_error.try_set(Some(err.message));
                    }
                }
            }
            let _ = set_loading.try_set(false);
            let _ = set_loading_more.try_set(false);
        });
    };

    Effect::new(move || {
        let _ = can_access_vault.get();
        let _ = kind.get();
        let _ = space.get();
        let _ = query.get();
        let _ = retry_nonce.get();
        fetch_page(None, false);
    });

    on_cleanup(move || {
        cancel_debounce();
        doc_picker_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        fetch_abort.update_value(|slot| {
            if let Some(ctrl) = slot.take() {
                ctrl.abort();
            }
        });
        abort_append();
        upload_gen.bump();
        if let Some(ctrl) = upload_abort.try_get_value().flatten() {
            upload_abort.set_value(None);
            ctrl.abort();
            on_flash(SINGLE_SHOT_CANCEL_WARNING.to_string());
        }
    });

    let schedule_attach_doc_search = move |raw: String| {
        doc_picker_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
        let trimmed = raw.trim().to_string();
        let delay = if trimmed.is_empty() { 0 } else { 250 };
        set_attach_doc_loading.set(true);
        let alive_tok = alive.token();
        if let Some(handle) = set_js_timeout(
            move || {
                if alive_tok
                    .as_ref()
                    .is_some_and(|t| !t.load(Ordering::Acquire))
                {
                    return;
                }
                let _ = doc_picker_timer.try_set_value(None);
                let Some(client) = api_store.try_get_value() else {
                    return;
                };
                let Some(alive_tok) = alive.token() else {
                    return;
                };
                let Some((req_gen, gen_arc)) = doc_search_gen.next_token() else {
                    return;
                };
                spawn_local(async move {
                    let res = client
                        .documents(&DocumentsQuery {
                            q: (!trimmed.is_empty()).then_some(trimmed),
                            limit: Some("8".to_string()),
                            sort: Some("updated".to_string()),
                            ..DocumentsQuery::default()
                        })
                        .await;
                    if !alive_tok.load(Ordering::Acquire)
                        || gen_arc.load(Ordering::Acquire) != req_gen
                    {
                        return;
                    }
                    let _ = set_attach_doc_loading.try_set(false);
                    match res {
                        Ok(resp) => {
                            let _ = set_attach_doc_results.try_set(resp.documents);
                        }
                        Err(err) => {
                            let _ = set_attach_doc_results.try_set(Vec::new());
                            if err.is_unauthorized() || err.reauth_url.is_some() {
                                on_auth_err(err);
                            } else {
                                on_flash(err.message);
                            }
                        }
                    }
                });
            },
            delay,
        ) {
            doc_picker_timer.set_value(Some(handle));
        }
    };

    let accept_staged_file = move |file: web_sys::File| {
        if !can_upload_untracked() || uploading.get_untracked() {
            return;
        }
        let size_bytes = file.size() as u64;
        if size_bytes == 0 || (max_blob_bytes > 0 && size_bytes > max_blob_bytes) {
            let msg = if max_blob_bytes > 0 {
                format!(
                    "Choose a non-empty file up to {}.",
                    format_bytes(max_blob_bytes)
                )
            } else {
                "Choose a non-empty file within the upload limit.".to_string()
            };
            on_flash(msg);
            return;
        }
        let name = file.name();
        pending_file.set_value(Some(file));
        set_pending_meta.set(Some((name.clone(), size_bytes)));
        set_pending_filename.set(name);
        set_picking_upload.set(true);
        if !can_upload_private() {
            set_upload_mode.set(UploadTargetMode::AttachToDoc);
            schedule_attach_doc_search(attach_doc_query.get_untracked());
        }
    };

    let submit_staged_upload = move |target_doc: Option<(Uuid, String)>| {
        if !can_upload_untracked() || uploading.get_untracked() {
            return;
        }
        let Some(file) = pending_file.try_get_value().flatten() else {
            return;
        };
        let private_filename = if target_doc.is_none() {
            let name_trimmed = pending_filename.get_untracked().trim().to_string();
            match UploadFilename::try_new(name_trimmed) {
                Ok(valid) => Some(valid.into_inner()),
                Err(err) => {
                    on_flash(err.to_string());
                    return;
                }
            }
        } else {
            None
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = upload_gen.next_token() else {
            return;
        };
        let Ok(ctrl) = web_sys::AbortController::new() else {
            on_flash("Failed to initialize upload controller.".to_string());
            return;
        };
        let signal = ctrl.signal();
        upload_abort.set_value(Some(ctrl));
        let is_secret = upload_secret.get_untracked();
        let file_name_display = file.name();
        set_uploading.set(true);
        spawn_local(async move {
            let res = if let Some((doc_id, ref doc_title)) = target_doc {
                client
                    .upload_document_file(doc_id, &file)
                    .secret(is_secret)
                    .signal(&signal)
                    .await
                    .map(|u| format!("Attached {} to \"{doc_title}\".", u.filename))
            } else {
                client
                    .upload_private_file(&file)
                    .filename(private_filename.as_deref())
                    .secret(is_secret)
                    .signal(&signal)
                    .await
                    .map(|u| format!("Saved {} as a private document.", u.filename))
            };
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            upload_abort.set_value(None);
            let _ = set_uploading.try_set(false);
            match res {
                Ok(msg) => {
                    pending_file.set_value(None);
                    let _ = set_pending_meta.try_set(None);
                    let _ = set_pending_filename.try_set(String::new());
                    let _ = set_attach_target_doc.try_set(None);
                    let _ = set_picking_upload.try_set(false);
                    on_flash(msg);
                    fetch_page(None, false);
                }
                Err(err) => {
                    if err.aborted {
                        on_flash(SINGLE_SHOT_CANCEL_WARNING.to_string());
                        return;
                    }
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                        return;
                    }
                    on_flash(format!(
                        "Upload failed for '{file_name_display}': {}",
                        err.message
                    ));
                }
            }
        });
    };

    let cancel_upload = move |_| {
        upload_gen.bump();
        if let Some(ctrl) = upload_abort.try_get_value().flatten() {
            upload_abort.set_value(None);
            ctrl.abort();
            set_uploading.set(false);
            on_flash(SINGLE_SHOT_CANCEL_WARNING.to_string());
        }
    };

    let handle_inline_input = move |next: String| {
        let trimmed = next.trim().to_string();
        set_filter_input.set(next);
        cancel_debounce();
        let prev = last_committed_trimmed.get_value();
        let failed = last_failed.get_value();
        if trimmed == prev && !failed {
            return;
        }
        let alive_tok = alive.token();
        if let Some(handle) = set_js_timeout(
            move || {
                if alive_tok
                    .as_ref()
                    .is_some_and(|t| !t.load(Ordering::Acquire))
                {
                    return;
                }
                let _ = inline_debounce.try_set_value(None);
                let Some(cur_input) = filter_input.try_get_untracked() else {
                    return;
                };
                if cur_input.trim() != trimmed {
                    return;
                }
                let Some(prev_now) = last_committed_trimmed.try_get_value() else {
                    return;
                };
                if trimmed == prev_now {
                    if last_failed.try_get_value().unwrap_or(false) {
                        let _ = set_retry_nonce.try_update(|n| *n = n.saturating_add(1));
                    }
                    return;
                }
                let _ = last_committed_trimmed.try_set_value(trimmed.clone());
                let _ = internal_commit.try_set_value(true);
                let _ = on_update_route.try_run((
                    ConsoleRoute::Files {
                        kind: kind.get_untracked(),
                        space: space.get_untracked(),
                        query: (!trimmed.is_empty()).then_some(trimmed),
                    },
                    true,
                ));
            },
            180,
        ) {
            inline_debounce.set_value(Some(handle));
        }
    };

    let clear_inline_filter = move || {
        cancel_debounce();
        set_filter_input.set(String::new());
        if !last_committed_trimmed.get_value().is_empty() {
            last_committed_trimmed.set_value(String::new());
            let _ = on_update_route.try_run((
                ConsoleRoute::Files {
                    kind: kind.get_untracked(),
                    space: space.get_untracked(),
                    query: None,
                },
                true,
            ));
        }
    };

    let has_any_filter =
        move || kind.get() != FileKindFilter::All || space.get().is_some() || query.get().is_some();

    let clear_all_filters = move || {
        cancel_debounce();
        last_committed_trimmed.set_value(String::new());
        set_filter_input.set(String::new());
        let _ = on_update_route.try_run((
            ConsoleRoute::Files {
                kind: FileKindFilter::All,
                space: None,
                query: None,
            },
            false,
        ));
    };

    let shell = use_context::<ShellContext>();
    let is_desktop_rail = Signal::derive(move || shell.is_none_or(|s| s.is_desktop_rail.get()));
    let show_rail_expand = Signal::derive(move || shell.is_some_and(|s| s.show_rail_expand.get()));
    let on_expand_rail = Callback::new(move |()| {
        if let Some(s) = shell {
            s.on_expand_rail.run(());
        }
    });
    let on_open_palette = Callback::new(move |()| {
        if let Some(s) = shell {
            s.on_open_command_palette.run(());
        }
    });

    let space_label = Signal::derive(move || {
        space
            .get()
            .map_or_else(|| "All spaces".to_string(), SpaceName::into_inner)
    });
    let space_active = Signal::derive(move || space.get().is_some());
    let space_menu_options = Signal::derive(move || {
        let cur = space.get().map(SpaceName::into_inner).unwrap_or_default();
        let personal = personal_space_store.try_get_value().unwrap_or_default();
        let mut opts = vec![
            DropdownOption::new("", "All spaces")
                .icon(IconName::Layers)
                .checked(cur.is_empty()),
        ];
        allowed_spaces.get().into_iter().for_each(|sp| {
            let checked = cur == sp;
            let is_personal = sp == personal;
            opts.push(
                DropdownOption::new(sp.clone(), sp)
                    .detail(if is_personal { "Personal" } else { "Circle" })
                    .icon(if is_personal {
                        IconName::User
                    } else {
                        IconName::Users
                    })
                    .checked(checked),
            );
        });
        opts
    });
    let on_select_space = Callback::new(move |val: String| {
        let next_sp = (!val.is_empty())
            .then(|| SpaceName::try_new(val).ok())
            .flatten();
        let _ = on_update_route.try_run((
            ConsoleRoute::Files {
                kind: kind.get_untracked(),
                space: next_sp,
                query: query.get_untracked(),
            },
            false,
        ));
    });

    let type_label = Signal::derive(move || {
        let k = kind.get();
        if k == FileKindFilter::All {
            "Type".to_string()
        } else {
            k.label().to_string()
        }
    });
    let type_active = Signal::derive(move || kind.get() != FileKindFilter::All);
    let type_menu_options = Signal::derive(move || {
        let cur = kind.get();
        FileKindFilter::VARIANTS
            .iter()
            .copied()
            .map(|k| {
                let val = k.query_value().unwrap_or_default().to_string();
                let label = if k == FileKindFilter::All {
                    "All types"
                } else {
                    k.label()
                };
                DropdownOption::new(val, label).checked(cur == k)
            })
            .collect::<Vec<_>>()
    });
    let on_select_type = Callback::new(move |val: String| {
        let next_kind = FileKindFilter::from_query(if val.is_empty() {
            None
        } else {
            Some(val.as_str())
        });
        let _ = on_update_route.try_run((
            ConsoleRoute::Files {
                kind: next_kind,
                space: space.get_untracked(),
                query: query.get_untracked(),
            },
            false,
        ));
    });

    let has_removable_chips =
        Signal::derive(move || space.get().is_some() || kind.get() != FileKindFilter::All);

    let preview_gallery = Memo::new(move |_| {
        items
            .get()
            .into_iter()
            .filter(|e| e.file.preview_kind.is_some() && e.file.downloadable)
            .map(|e| {
                PreviewTarget::new(e.file, None)
                    .with_page(e.page.and_then(|p| u32::try_from(p).ok()))
            })
            .collect::<Vec<_>>()
    });

    view! {
        <div
            class="collection-view files-drop-host"
            role="region"
            aria-label="Files library"
            on:dragenter=move |ev: ev::DragEvent| {
                if can_upload_untracked()
                    && ev.data_transfer().is_some_and(|dt| {
                        dt.types()
                            .iter()
                            .any(|t| t.as_string().as_deref() == Some("Files"))
                    })
                {
                    ev.prevent_default();
                    drag_depth.update_value(|d| *d += 1);
                    set_drag_over.set(true);
                }
            }
            on:dragover=move |ev: ev::DragEvent| {
                if can_upload_untracked() {
                    ev.prevent_default();
                }
            }
            on:dragleave=move |_| {
                drag_depth.update_value(|d| *d = (*d - 1).max(0));
                if drag_depth.get_value() == 0 {
                    set_drag_over.set(false);
                }
            }
            on:drop=move |ev: ev::DragEvent| {
                drag_depth.set_value(0);
                set_drag_over.set(false);
                if can_upload_untracked()
                    && let Some(dt) = ev.data_transfer()
                    && let Some(list) = dt.files()
                    && let Some(file) = list.get(0)
                {
                    ev.prevent_default();
                    accept_staged_file(file);
                }
            }
        >
            <Show when=move || is_desktop_rail.get()>
                <div class="canvas-topbar">
                    <div class="canvas-topbar-inner">
                        <div class="canvas-topbar-left">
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

                            <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Files scope">
                                <span class="topbar-title-crumb">"Files"</span>
                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                <div class="topbar-scope-menu">
                                    <DropdownMenu
                                        label=space_label
                                        aria_label="Switch space scope"
                                        options=space_menu_options
                                        variant=DropdownVariant::Ghost
                                        align=DropdownAlign::Left
                                        on_select=on_select_space
                                    />
                                </div>
                            </nav>
                        </div>

                        {render_topbar_search_button(on_open_palette)}

                        <div class="canvas-topbar-right">
                            <Show when=move || can_access_vault.get()>
                                <DropdownMenu
                                    label=type_label
                                    icon=IconName::Filter
                                    aria_label="Filter files by type"
                                    sheet_title="File type"
                                    options=type_menu_options
                                    variant=DropdownVariant::Secondary
                                    align=DropdownAlign::Right
                                    active=type_active
                                    on_select=on_select_type
                                />
                                <Show when=can_upload>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        class:btn-primary=move || !picking_upload.get()
                                        aria-expanded=move || if picking_upload.get() { "true" } else { "false" }
                                        disabled=move || uploading.get()
                                        on:click=move |_| {
                                            let next = !picking_upload.get_untracked();
                                            if !next {
                                                pending_file.set_value(None);
                                                set_pending_meta.set(None);
                                                set_pending_filename.set(String::new());
                                                set_attach_target_doc.set(None);
                                            }
                                            set_picking_upload.set(next);
                                        }
                                    >
                                        {move || if picking_upload.get() {
                                            view! { <Icon name=IconName::Close size=IconSize::Sm /> }.into_any()
                                        } else {
                                            view! { <Icon name=IconName::Upload size=IconSize::Sm /> }.into_any()
                                        }}
                                        <span>{move || if picking_upload.get() { "Cancel" } else { "Upload" }}</span>
                                    </button>
                                </Show>
                            </Show>
                        </div>
                    </div>
                </div>
            </Show>

            <div class="collection-canvas">
                <Show
                    when=move || can_access_vault.get()
                    fallback=|| view! {
                        <section class="surface-box empty-state">
                            <FolderMascot scene=MascotScene::Empty />
                            <h2>"Vault access required"</h2>
                            <p>"Vault access is required to view attachments."</p>
                        </section>
                    }
                >
                    <Show when=move || !is_desktop_rail.get()>
                        <div class="collection-filterbar">
                            <div class="collection-menus collection-menus-mobile">
                                <DropdownMenu
                                    label=space_label
                                    aria_label="Switch space scope"
                                    sheet_title="Space"
                                    options=space_menu_options
                                    variant=DropdownVariant::Secondary
                                    align=DropdownAlign::Left
                                    active=space_active
                                    on_select=on_select_space
                                />
                                <DropdownMenu
                                    label=type_label
                                    icon=IconName::Filter
                                    aria_label="Filter files by type"
                                    sheet_title="File type"
                                    options=type_menu_options
                                    variant=DropdownVariant::Secondary
                                    align=DropdownAlign::Left
                                    active=type_active
                                    on_select=on_select_type
                                />
                                <Show when=can_upload>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        class:btn-primary=move || !picking_upload.get()
                                        aria-expanded=move || if picking_upload.get() { "true" } else { "false" }
                                        disabled=move || uploading.get()
                                        on:click=move |_| {
                                            let next = !picking_upload.get_untracked();
                                            if !next {
                                                pending_file.set_value(None);
                                                set_pending_meta.set(None);
                                                set_pending_filename.set(String::new());
                                                set_attach_target_doc.set(None);
                                            }
                                            set_picking_upload.set(next);
                                        }
                                    >
                                        {move || if picking_upload.get() {
                                            view! { <Icon name=IconName::Close size=IconSize::Sm /> }.into_any()
                                        } else {
                                            view! { <Icon name=IconName::Upload size=IconSize::Sm /> }.into_any()
                                        }}
                                        <span>{move || if picking_upload.get() { "Cancel" } else { "Upload" }}</span>
                                    </button>
                                </Show>
                            </div>
                            <div class="collection-search-wrap collection-keyword-row">
                                <span class="collection-search-icon" aria-hidden="true">
                                    <Icon name=IconName::Filter size=IconSize::Sm />
                                </span>
                                <input
                                    node_ref=filter_input_ref
                                    type="text"
                                    data-inline-filter="true"
                                    class="collection-search-input"
                                    maxlength="200"
                                    placeholder="Filter files or indexed text..."
                                    aria-label="Search files"
                                    prop:value=move || filter_input.get()
                                    on:input=move |ev| handle_inline_input(event_target_value(&ev))
                                    on:keydown=move |ev: ev::KeyboardEvent| {
                                        if ev.key() == "Escape" {
                                            ev.prevent_default();
                                            ev.stop_propagation();
                                            if !filter_input.get_untracked().is_empty() {
                                                clear_inline_filter();
                                            } else if let Some(el) = filter_input_ref.get_untracked() {
                                                myctx_ui::report_browser_error(el.blur(), "blur element");
                                            }
                                        }
                                    }
                                />
                                <Show when=move || !filter_input.get().is_empty()>
                                    <button
                                        type="button"
                                        class="search-clear"
                                        aria-label="Clear file search"
                                        on:mousedown=|ev| ev.prevent_default()
                                        on:click=move |_| clear_inline_filter()
                                    >
                                        <Icon name=IconName::Close size=IconSize::Sm />
                                    </button>
                                </Show>
                            </div>
                        </div>
                    </Show>

                    <div class="files-intro-row">
                        <p class="files-subnote">
                            "Attachments across your documents. Files marked secret need your approval before an agent can download them."
                        </p>
                        <Show when=move || is_desktop_rail.get()>
                            <div class="collection-search-wrap files-inline-filter">
                                <span class="collection-search-icon" aria-hidden="true">
                                    <Icon name=IconName::Filter size=IconSize::Sm />
                                </span>
                                <input
                                    node_ref=filter_input_ref
                                    type="text"
                                    data-inline-filter="true"
                                    class="collection-search-input"
                                    maxlength="200"
                                    placeholder="Filter files or text..."
                                    aria-label="Search files"
                                    prop:value=move || filter_input.get()
                                    on:input=move |ev| handle_inline_input(event_target_value(&ev))
                                    on:keydown=move |ev: ev::KeyboardEvent| {
                                        if ev.key() == "Escape" {
                                            ev.prevent_default();
                                            ev.stop_propagation();
                                            if !filter_input.get_untracked().is_empty() {
                                                clear_inline_filter();
                                            } else if let Some(el) = filter_input_ref.get_untracked() {
                                                myctx_ui::report_browser_error(el.blur(), "blur element");
                                            }
                                        }
                                    }
                                />
                                <Show when=move || !filter_input.get().is_empty()>
                                    <button
                                        type="button"
                                        class="search-clear"
                                        aria-label="Clear file search"
                                        on:mousedown=|ev| ev.prevent_default()
                                        on:click=move |_| {
                                            clear_inline_filter();
                                            if let Some(el) = filter_input_ref.get_untracked() {
                                                myctx_ui::hooks::try_focus(&el);
                                            }
                                        }
                                    >
                                        <Icon name=IconName::Close size=IconSize::Sm />
                                    </button>
                                </Show>
                            </div>
                        </Show>
                    </div>

                    <Show when=move || drag_over.get() && can_upload()>
                        <div class="files-view-drop-banner" role="status">
                            <Icon name=IconName::Upload size=IconSize::Sm />
                            <span>"Drop file to upload"</span>
                        </div>
                    </Show>

                    <Show when=move || picking_upload.get() && can_upload()>
                        <div class="files-upload-panel">
                            <section
                                class="upload-picker"
                                class:upload-picker-dragging=move || drag_over.get()
                                aria-label="Upload file"
                            >
                                <input
                                    node_ref=file_input_ref
                                    type="file"
                                    hidden=true
                                    aria-label="Choose a file to upload"
                                    disabled=move || uploading.get()
                                    on:change=move |ev: ev::Event| {
                                        if let Some(target) = ev.target()
                                            && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                            && let Some(list) = input.files()
                                            && let Some(file) = list.get(0)
                                        {
                                            accept_staged_file(file);
                                            input.set_value("");
                                        }
                                    }
                                />

                                {move || match pending_meta.get() {
                                    None => {
                                        let sub_text = if max_blob_bytes == 0 {
                                            "Encrypt and store as a private file or attach to a document.".to_string()
                                        } else {
                                            format!(
                                                "Encrypt and store as a private file or attach to a document (up to {}).",
                                                format_bytes(max_blob_bytes)
                                            )
                                        };
                                        view! {
                                            <button
                                                type="button"
                                                class="dropzone"
                                                disabled=move || uploading.get()
                                                on:click=move |_| {
                                                    if let Some(el) = file_input_ref.get_untracked() {
                                                        el.click();
                                                    }
                                                }
                                            >
                                                <span class="dropzone-icon" aria-hidden="true">
                                                    <Icon name=IconName::Upload size=IconSize::Sm />
                                                </span>
                                                <span class="dropzone-copy">
                                                    <strong>"Drop a file here or click to select"</strong>
                                                    <span class="dropzone-sub">{sub_text}</span>
                                                </span>
                                            </button>
                                        }.into_any()
                                    }
                                    Some((file_name, file_size)) => view! {
                                        <>
                                            <div class="picked-file-bar">
                                                <div class="picked-file-info">
                                                    <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                    <strong class="picked-file-name">{file_name}</strong>
                                                    <span class="picked-file-size tabular">{format_bytes(file_size)}</span>
                                                </div>
                                                <div class="picked-file-actions">
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        disabled=move || uploading.get()
                                                        on:click=move |_| {
                                                            if let Some(el) = file_input_ref.get_untracked() {
                                                                el.click();
                                                            }
                                                        }
                                                    >
                                                        "Replace"
                                                    </button>
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost btn-sm"
                                                        disabled=move || uploading.get()
                                                        on:click=move |_| {
                                                            pending_file.set_value(None);
                                                            set_pending_meta.set(None);
                                                            set_pending_filename.set(String::new());
                                                            set_attach_target_doc.set(None);
                                                        }
                                                    >
                                                        "Clear"
                                                    </button>
                                                </div>
                                            </div>

                                            <Show when=can_upload_private>
                                                <div class="dest-switch" role="tablist" aria-label="Upload destination">
                                                    <button
                                                        type="button"
                                                        role="tab"
                                                        aria-selected=move || if upload_mode.get() == UploadTargetMode::PrivateDoc { "true" } else { "false" }
                                                        disabled=move || uploading.get()
                                                        class="dest-tab"
                                                        class:dest-tab-active=move || upload_mode.get() == UploadTargetMode::PrivateDoc
                                                        on:click=move |_| {
                                                            set_upload_mode.set(UploadTargetMode::PrivateDoc);
                                                            set_attach_target_doc.set(None);
                                                        }
                                                    >
                                                        "New private document"
                                                    </button>
                                                    <button
                                                        type="button"
                                                        role="tab"
                                                        aria-selected=move || if upload_mode.get() == UploadTargetMode::AttachToDoc { "true" } else { "false" }
                                                        disabled=move || uploading.get()
                                                        class="dest-tab"
                                                        class:dest-tab-active=move || upload_mode.get() == UploadTargetMode::AttachToDoc
                                                        on:click=move |_| {
                                                            set_upload_mode.set(UploadTargetMode::AttachToDoc);
                                                            schedule_attach_doc_search(attach_doc_query.get_untracked());
                                                        }
                                                    >
                                                        "Attach to document"
                                                    </button>
                                                </div>
                                            </Show>

                                            {move || {
                                                let private_mode = upload_mode.get() == UploadTargetMode::PrivateDoc && can_upload_private();
                                                if private_mode {
                                                    let valid_name = move || {
                                                        let raw = pending_filename.get();
                                                        let stripped = raw.trim().trim_start_matches(['.', ' ']);
                                                        !stripped.is_empty() && !raw.contains(['/', '\\'])
                                                    };
                                                    view! {
                                                        <form
                                                            class="dest-form"
                                                            on:submit=move |ev: ev::SubmitEvent| {
                                                                ev.prevent_default();
                                                                submit_staged_upload(None);
                                                            }
                                                        >
                                                            <label class="field-label">
                                                                <span>"Filename"</span>
                                                                <input
                                                                    type="text"
                                                                    required=true
                                                                    disabled=move || uploading.get()
                                                                    aria-describedby="private-note"
                                                                    prop:value=move || pending_filename.get()
                                                                    on:input=move |ev| set_pending_filename.set(event_target_value(&ev))
                                                                />
                                                            </label>
                                                            <p id="private-note" class="dest-note">
                                                                "Only you have access. The filename becomes the document title."
                                                            </p>
                                                            <Show when=move || !valid_name()>
                                                                <p class="dest-err" role="alert">"Enter a filename without slashes."</p>
                                                            </Show>
                                                            {secrets_enabled.then(|| view! {
                                                                <SecretFileOption
                                                                    checked=upload_secret
                                                                    disabled=uploading
                                                                    on_change=Callback::new(move |val| set_upload_secret.set(val))
                                                                />
                                                            })}
                                                            <div class="dest-actions">
                                                                <button
                                                                    class="btn btn-primary btn-sm"
                                                                    type="submit"
                                                                    disabled=move || uploading.get() || !valid_name()
                                                                >
                                                                    {move || if uploading.get() {
                                                                        "Uploading..."
                                                                    } else if upload_secret.get() {
                                                                        "Upload secret file"
                                                                    } else {
                                                                        "Upload privately"
                                                                    }}
                                                                </button>
                                                                <Show when=move || uploading.get()>
                                                                    <button type="button" class="btn btn-sm" on:click=cancel_upload>"Cancel"</button>
                                                                </Show>
                                                            </div>
                                                        </form>
                                                    }.into_any()
                                                } else if let Some((did, title, sp)) = attach_target_doc.get() {
                                                    let title_submit = title.clone();
                                                    view! {
                                                        <>
                                                            <div class="destination">
                                                                <div class="destination-copy">
                                                                    <strong>{title}</strong>
                                                                    <small>{format!("{sp} \u{00B7} People with access to this document can open this file.")}</small>
                                                                </div>
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    disabled=move || uploading.get()
                                                                    on:click=move |_| set_attach_target_doc.set(None)
                                                                >
                                                                    "Change"
                                                                </button>
                                                            </div>
                                                            {secrets_enabled.then(|| view! {
                                                                <SecretFileOption
                                                                    checked=upload_secret
                                                                    disabled=uploading
                                                                    on_change=Callback::new(move |val| set_upload_secret.set(val))
                                                                />
                                                            })}
                                                            <div class="dest-actions">
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-primary btn-sm"
                                                                    disabled=move || uploading.get()
                                                                    on:click=move |_| submit_staged_upload(Some((did, title_submit.clone())))
                                                                >
                                                                    {move || if uploading.get() {
                                                                        "Uploading..."
                                                                    } else if upload_secret.get() {
                                                                        "Attach secret file"
                                                                    } else {
                                                                        "Attach file"
                                                                    }}
                                                                </button>
                                                                <Show when=move || uploading.get()>
                                                                    <button type="button" class="btn btn-sm" on:click=cancel_upload>"Cancel"</button>
                                                                </Show>
                                                            </div>
                                                        </>
                                                    }.into_any()
                                                } else {
                                                    view! {
                                                        <div class="doc-picker">
                                                            <input
                                                                type="search"
                                                                placeholder="Search documents to attach to..."
                                                                aria-label="Find a document"
                                                                maxlength="200"
                                                                prop:value=move || attach_doc_query.get()
                                                                on:input=move |ev| {
                                                                    let val = event_target_value(&ev);
                                                                    set_attach_doc_query.set(val.clone());
                                                                    schedule_attach_doc_search(val);
                                                                }
                                                            />
                                                            {move || {
                                                                if attach_doc_loading.get() {
                                                                    return view! { <p class="dest-note" role="status">"Loading documents..."</p> }.into_any();
                                                                }
                                                                let docs = attach_doc_results.get();
                                                                if docs.is_empty() {
                                                                    return view! { <p class="dest-note">"No matching documents."</p> }.into_any();
                                                                }
                                                                view! {
                                                                    <div class="doc-choices">
                                                                        {docs.into_iter().map(|doc| {
                                                                            let did = doc.id;
                                                                            let writable = doc.archived_at.is_none()
                                                                                && matches!(doc.my_access.as_str(), "owner" | "write");
                                                                            let title = doc.title.clone();
                                                                            let title_pick = doc.title;
                                                                            let sp_display = if writable {
                                                                                doc.space.clone()
                                                                            } else {
                                                                                format!("{} (read only)", doc.space)
                                                                            };
                                                                            let sp_pick = doc.space;
                                                                            view! {
                                                                                <button
                                                                                    type="button"
                                                                                    class="choice"
                                                                                    disabled=move || !writable || uploading.get()
                                                                                    on:click=move |_| {
                                                                                        set_attach_target_doc.set(Some((did, title_pick.clone(), sp_pick.clone())));
                                                                                    }
                                                                                >
                                                                                    <span class="choice-title">{title}</span>
                                                                                    <small>{sp_display}</small>
                                                                                </button>
                                                                            }
                                                                        }).collect_view()}
                                                                    </div>
                                                                }.into_any()
                                                            }}
                                                        </div>
                                                    }.into_any()
                                                }
                                            }}
                                        </>
                                    }.into_any(),
                                }}
                            </section>
                        </div>
                    </Show>

                    <Show when=move || has_removable_chips.get()>
                        <div class="collection-active-chips" aria-label="Active filters">
                            {move || space.get().map(|sp| {
                                let label = format!("Space: {}", sp.as_str());
                                view! {
                                    <button
                                        type="button"
                                        class="active-filter-pill"
                                        on:click=move |_| {
                                            let _ = on_update_route.try_run((
                                                ConsoleRoute::Files {
                                                    kind: kind.get_untracked(),
                                                    space: None,
                                                    query: query.get_untracked(),
                                                },
                                                false,
                                            ));
                                        }
                                    >
                                        <span>{label}</span>
                                        <Icon name=IconName::Close size=IconSize::Sm />
                                    </button>
                                }
                            })}
                            {move || (kind.get() != FileKindFilter::All).then(|| {
                                let lbl = kind.get().label().to_string();
                                view! {
                                    <button
                                        type="button"
                                        class="active-filter-pill"
                                        on:click=move |_| {
                                            let _ = on_update_route.try_run((
                                                ConsoleRoute::Files {
                                                    kind: FileKindFilter::All,
                                                    space: space.get_untracked(),
                                                    query: query.get_untracked(),
                                                },
                                                false,
                                            ));
                                        }
                                    >
                                        <span>{lbl}</span>
                                        <Icon name=IconName::Close size=IconSize::Sm />
                                    </button>
                                }
                            })}
                            <button
                                type="button"
                                class="inline-link collection-reset-link"
                                on:click=move |_| clear_all_filters()
                            >
                                "Clear all"
                            </button>
                        </div>
                    </Show>

                    {move || error.get().map(|msg| view! {
                        <div class="flash flash-err" role="alert">
                            <span class="flash-content">
                                <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                <span>{msg}</span>
                            </span>
                            <button
                                type="button"
                                class="btn btn-sm"
                                on:click=move |_| set_retry_nonce.update(|n| *n = n.saturating_add(1))
                            >
                                "Retry"
                            </button>
                        </div>
                    })}

                    <Show
                        when=move || !loading.get() || !items.get().is_empty()
                        fallback=|| view! { <div class="loading-box" role="status">"Loading files..."</div> }
                    >
                        <Show
                            when=move || !items.get().is_empty()
                            fallback=move || {
                                if error.get().is_some() {
                                    return view! { <span class="u-hidden"></span> }.into_any();
                                }
                                let filtered = has_any_filter();
                                view! {
                                    <section class="surface-box empty-state">
                                        <FolderMascot scene=if filtered { MascotScene::Search } else { MascotScene::Empty } />
                                        <h2>{if filtered { "No matching files" } else { "No files attached yet" }}</h2>
                                        <p>
                                            {if filtered {
                                                "Try a different search or clear your filters."
                                            } else {
                                                "Files attached to documents you can access will appear here."
                                            }}
                                        </p>
                                        {filtered.then(|| view! {
                                            <button type="button" class="btn" on:click=move |_| clear_all_filters()>
                                                "Clear all"
                                            </button>
                                        })}
                                    </section>
                                }.into_any()
                            }
                        >
                            <section class="doc-table files-collection-table" aria-label="Files">
                                <div class="doc-table-head files-lib-grid" role="row">
                                    <div class="doc-col-title" role="columnheader">
                                        <span class="col-static-label">"File"</span>
                                    </div>
                                    <div class="doc-col-space" role="columnheader">
                                        <span class="col-static-label">"Space"</span>
                                    </div>
                                    <div class="files-col-type" role="columnheader">
                                        <span class="col-static-label">"Type"</span>
                                    </div>
                                    <div class="files-col-size" role="columnheader">
                                        <span class="col-static-label">"Size"</span>
                                    </div>
                                    <div class="doc-col-updated" role="columnheader">
                                        <span class="col-static-label">"Added"</span>
                                    </div>
                                    <div class="files-col-actions" role="columnheader">
                                        <span class="col-static-label">"Actions"</span>
                                    </div>
                                </div>

                                {move || items.get().into_iter().map(|entry| {
                                    let doc_id = entry.document_id;
                                    let fid = entry.file.id;
                                    let is_secret = entry.file.is_secret;
                                    let can_preview = entry.file.preview_kind.is_some() && entry.file.downloadable;
                                    let dl_url = build_file_download_url(fid, false, None);
                                    let preview_file = entry.file.clone();
                                    let preview_file_name = entry.file.clone();
                                    let page_u32 = entry.page.and_then(|p| u32::try_from(p).ok());
                                    let page_badge = entry.page;
                                    let excerpt = entry.excerpt;
                                    let type_label = format_file_type_label(
                                        &entry.file.mime_type,
                                        &entry.file.filename,
                                        entry.file.downloadable,
                                        entry.file.external_uri.is_some(),
                                    );
                                    let size = entry.file.size_bytes.map_or_else(|| "-".to_string(), format_bytes);
                                    let added_rel = format_relative_past(Some(&entry.file.created_at), &entry.file.created_at);
                                    let added_iso = entry.file.created_at.clone();
                                    let fname_title = entry.file.filename.clone();
                                    let fname_aria = entry.file.filename.clone();
                                    let fname_dl_aria = entry.file.filename.clone();
                                    view! {
                                        <div class="doc-table-row files-lib-grid" role="row">
                                            <div class="doc-col-title" role="cell">
                                                <div class="files-title-cell">
                                                    <div class="doc-row-title-line">
                                                        {if can_preview {
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    class="doc-row-title files-name-btn"
                                                                    title=format!("Preview {fname_title}")
                                                                    on:click=move |_| {
                                                                        set_preview_target.set(Some(
                                                                            PreviewTarget::new(preview_file_name.clone(), None).with_page(page_u32)
                                                                        ));
                                                                    }
                                                                >
                                                                    {entry.file.filename.clone()}
                                                                </button>
                                                            }.into_any()
                                                        } else {
                                                            view! { <span class="doc-row-title">{entry.file.filename.clone()}</span> }.into_any()
                                                        }}
                                                        {is_secret.then(|| view! {
                                                            <span class="files-secret-pill" title="Protected secret file">
                                                                <Icon name=IconName::Lock size=IconSize::Sm />
                                                                <span>"Secret"</span>
                                                            </span>
                                                        })}
                                                    </div>

                                                    <button
                                                        type="button"
                                                        class="doc-row-snippet files-parent-btn"
                                                        title=format!("Open {}", entry.title)
                                                        on:click=move |_| on_open_doc(doc_id)
                                                    >
                                                        {entry.title.clone()}
                                                    </button>

                                                    {page_badge.map(|p| {
                                                        let text = match excerpt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                                                            Some(ex) => format!("Page {p} \u{00B7} {ex}"),
                                                            None => format!("Page {p}"),
                                                        };
                                                        view! { <span class="files-page-excerpt">{text}</span> }
                                                    })}
                                                </div>
                                            </div>

                                            <div class="doc-col-space" role="cell">
                                                <code class="doc-space-code">{entry.space}</code>
                                            </div>

                                            <div class="files-col-type" role="cell">
                                                <span class="doc-tag-token files-type-token" title=entry.file.mime_type>{type_label}</span>
                                            </div>

                                            <div class="files-col-size tabular" role="cell">{size}</div>

                                            <div class="doc-col-updated tabular" role="cell">
                                                <time datetime=added_iso>{added_rel}</time>
                                            </div>

                                            <div class="files-col-actions" role="cell">
                                                {can_preview.then(|| {
                                                    let pf = preview_file.clone();
                                                    view! {
                                                        <button
                                                            type="button"
                                                            class="icon-btn"
                                                            title="Preview"
                                                            aria-label=format!("Preview {fname_aria}")
                                                            on:click=move |_| {
                                                                set_preview_target.set(Some(
                                                                    PreviewTarget::new(pf.clone(), None).with_page(page_u32)
                                                                ));
                                                            }
                                                        >
                                                            <Icon name=IconName::Eye size=IconSize::Sm />
                                                        </button>
                                                    }
                                                })}
                                                {if entry.file.downloadable {
                                                    view! {
                                                        <a
                                                            class="icon-btn"
                                                            href=dl_url
                                                            download=entry.file.filename
                                                            title="Download"
                                                            aria-label=format!("Download {fname_dl_aria}")
                                                        >
                                                            <Icon name=IconName::Download size=IconSize::Sm />
                                                        </a>
                                                    }.into_any()
                                                } else {
                                                    view! { <span class="files-ref-note">"Ref"</span> }.into_any()
                                                }}
                                            </div>
                                        </div>
                                    }
                                }).collect_view()}
                            </section>

                            <div class="files-table-footer">
                                <span class="hint tabular" role="status">
                                    {move || {
                                        let n = items.get().len();
                                        if loading.get() || loading_more.get() {
                                            "Updating...".to_string()
                                        } else if n == 1 {
                                            "1 file shown".to_string()
                                        } else {
                                            format!("{n} files shown")
                                        }
                                    }}
                                </span>
                                {move || next_cursor.get().map(|cursor| view! {
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=move || loading_more.get()
                                        on:click=move |_| fetch_page(Some(cursor.clone()), true)
                                    >
                                        {move || if loading_more.get() { "Loading..." } else { "Load more" }}
                                    </button>
                                })}
                            </div>
                        </Show>

                        {move || preview_target.get().map(|target| view! {
                            <FilePreviewModal
                                api=api_store.get_value()
                                target=target
                                gallery=preview_gallery.get_untracked()
                                on_close=Callback::new(move |()| set_preview_target.set(None))
                                on_auth_err=Callback::new(on_auth_err)
                            />
                        })}
                    </Show>
                </Show>
            </div>
        </div>
    }
}
