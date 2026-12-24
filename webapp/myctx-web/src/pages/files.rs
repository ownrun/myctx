use std::sync::atomic::Ordering;
use std::time::Duration;

use js_sys::Uint8Array;
use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::upload::{
    PrivateBatchOutcome, SINGLE_SHOT_CANCEL_WARNING, can_upload_private_file,
};
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_types::{
    SpaceName, UploadFilename, is_inline_preview_allowed, normalize_and_validate_mime_type,
    sniff_mime,
};
use myctx_ui::{
    AliveGuard, FilePreviewModal, FolderMascot, GenCounter, Icon, IconName, IconSize, MascotScene,
    PreviewTarget, format_bytes, format_file_type_label, format_relative_past,
};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{ContentDocumentSummary, DocumentsQuery, FileListEntry, FilesQuery};
use strum::VariantArray;
use uuid::Uuid;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

use crate::routes::{ConsoleRoute, FileKindFilter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadTargetMode {
    PrivateDoc,
    AttachToDoc,
}

#[derive(Debug, Clone)]
struct PreflightFile {
    filename: String,
    declared_mime: String,
    sniffed_mime: Option<&'static str>,
    size_bytes: u64,
    inline_preview_candidate: bool,
}

#[component]
pub fn FilesView(
    api: ConsoleApi,
    kind: Signal<FileKindFilter>,
    space: Signal<Option<SpaceName>>,
    query: Signal<Option<String>>,
    allowed_spaces: Signal<Vec<String>>,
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
    let uploads_store = StoredValue::new(uploads.clone());
    let can_upload = move || {
        uploads_store
            .try_get_value()
            .is_some_and(|u| can_upload_private_file(can_access_vault.get(), Some(&u)))
    };
    let can_upload_untracked = move || {
        uploads_store
            .try_get_value()
            .is_some_and(|u| can_upload_private_file(can_access_vault.get_untracked(), Some(&u)))
    };
    let max_blob_bytes = uploads.max_blob_bytes;
    let upload_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let fetch_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let append_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let inline_debounce = StoredValue::new_local(Option::<TimeoutHandle>::None);
    let doc_picker_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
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
    let (preflight, set_preflight) = signal(Vec::<PreflightFile>::new());
    let (uploading, set_uploading) = signal(false);
    let (upload_mode, set_upload_mode) = signal(UploadTargetMode::PrivateDoc);
    let (upload_secret, set_upload_secret) = signal(false);
    let (upload_desc, set_upload_desc) = signal(String::new());
    let (attach_doc_query, set_attach_doc_query) = signal(String::new());
    let (attach_doc_results, set_attach_doc_results) = signal(Vec::<ContentDocumentSummary>::new());
    let (attach_target_doc, set_attach_target_doc) = signal(Option::<(Uuid, String)>::None);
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
        if trimmed.is_empty() {
            let _ = doc_search_gen.next_token();
            set_attach_doc_results.set(Vec::new());
            return;
        }
        if let Ok(handle) = set_timeout_with_handle(
            move || {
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
                            q: Some(trimmed),
                            limit: Some("8".to_string()),
                            ..DocumentsQuery::default()
                        })
                        .await;
                    if !alive_tok.load(Ordering::Acquire)
                        || gen_arc.load(Ordering::Acquire) != req_gen
                    {
                        return;
                    }
                    if let Ok(resp) = res {
                        let writable = resp
                            .documents
                            .into_iter()
                            .filter(|d| {
                                d.archived_at.is_none()
                                    && matches!(d.my_access.as_str(), "owner" | "write")
                            })
                            .collect();
                        let _ = set_attach_doc_results.try_set(writable);
                    }
                });
            },
            Duration::from_millis(200),
        ) {
            doc_picker_timer.set_value(Some(handle));
        }
    };

    let upload_and_inspect_files = move |list: web_sys::FileList| {
        if !can_upload_untracked() || uploading.get_untracked() {
            return;
        }
        let target_doc = if upload_mode.get_untracked() == UploadTargetMode::AttachToDoc {
            let Some((doc_id, _)) = attach_target_doc.get_untracked() else {
                on_flash("Select a target document before uploading.".to_string());
                return;
            };
            Some(doc_id)
        } else {
            None
        };

        let mut valid_files = Vec::new();
        let mut preflight_warnings = Vec::new();
        for idx in 0..list.length() {
            let Some(file) = list.get(idx) else {
                continue;
            };
            let raw_name = file.name();
            let valid_name = match UploadFilename::try_new(raw_name.clone()) {
                Ok(n) => n.into_inner(),
                Err(err) => {
                    preflight_warnings.push(format!("Rejected filename '{raw_name}': {err}"));
                    continue;
                }
            };
            let size_bytes = file.size() as u64;
            if size_bytes == 0 {
                preflight_warnings.push(format!(
                    "Skipped '{raw_name}': cannot upload an empty file."
                ));
                continue;
            }
            if max_blob_bytes > 0 && size_bytes > max_blob_bytes {
                preflight_warnings.push(format!(
                    "Skipped '{raw_name}': exceeds maximum size of {}.",
                    format_bytes(max_blob_bytes)
                ));
                continue;
            }
            let declared_mime = normalize_and_validate_mime_type(&file.type_())
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let head = file.slice_with_f64_and_f64(0.0, 16.0).ok();
            valid_files.push((file, valid_name, declared_mime, size_bytes, head));
        }

        if valid_files.is_empty() {
            if !preflight_warnings.is_empty() {
                on_flash(preflight_warnings.join(" "));
            }
            return;
        }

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
        let desc = upload_desc.get_untracked();
        set_uploading.set(true);
        spawn_local(async move {
            let mut outcome = PrivateBatchOutcome {
                failures: preflight_warnings,
                ..PrivateBatchOutcome::default()
            };
            for (file, valid_name, declared_mime, size_bytes, head) in valid_files {
                if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen
                {
                    return;
                }
                if signal.aborted() {
                    outcome.cancelled = true;
                    break;
                }
                let sniffed_mime = match head {
                    Some(slice) => match JsFuture::from(slice.array_buffer()).await {
                        Ok(buf) => sniff_mime(&Uint8Array::new(&buf).to_vec()).map(|s| s.mime),
                        Err(_) => None,
                    },
                    None => None,
                };
                if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen
                {
                    return;
                }
                if signal.aborted() {
                    outcome.cancelled = true;
                    break;
                }
                let inline_preview_candidate = sniffed_mime.is_some_and(is_inline_preview_allowed);
                let _ = set_preflight.try_update(|all| {
                    all.insert(
                        0,
                        PreflightFile {
                            filename: valid_name,
                            declared_mime,
                            sniffed_mime,
                            size_bytes,
                            inline_preview_candidate,
                        },
                    );
                });

                let desc_opt = (!desc.trim().is_empty()).then_some(desc.as_str());
                let res = if let Some(doc_id) = target_doc {
                    client
                        .upload_document_file(doc_id, &file)
                        .description(desc_opt)
                        .secret(is_secret)
                        .signal(&signal)
                        .await
                        .map(|_| ())
                } else {
                    client
                        .upload_private_file(&file)
                        .description(desc_opt)
                        .secret(is_secret)
                        .signal(&signal)
                        .await
                        .map(|_| ())
                };
                if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen
                {
                    return;
                }
                match res {
                    Ok(()) => outcome.uploaded_count += 1,
                    Err(err) => {
                        if err.aborted {
                            outcome.cancelled = true;
                            break;
                        }
                        if err.is_unauthorized() || err.reauth_url.is_some() {
                            upload_abort.set_value(None);
                            let _ = set_uploading.try_set(false);
                            on_auth_err(err);
                            return;
                        }
                        if err.ambiguous {
                            outcome.ambiguous_failure = true;
                        }
                        outcome.failures.push(format!(
                            "Upload failed for '{}': {}",
                            file.name(),
                            err.message
                        ));
                    }
                }
            }
            if gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            upload_abort.set_value(None);
            let _ = set_uploading.try_set(false);
            if outcome.uploaded_count > 0 {
                let _ = set_upload_desc.try_set(String::new());
                fetch_page(None, false);
            }
            if let Some(msg) = outcome.summary_message() {
                on_flash(msg);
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
        if let Ok(handle) = set_timeout_with_handle(
            move || {
                inline_debounce.set_value(None);
                if filter_input.get_untracked().trim() != trimmed {
                    return;
                }
                let prev_now = last_committed_trimmed.get_value();
                if trimmed == prev_now {
                    if last_failed.get_value() {
                        set_retry_nonce.update(|n| *n = n.saturating_add(1));
                    }
                    return;
                }
                last_committed_trimmed.set_value(trimmed.clone());
                internal_commit.set_value(true);
                let _ = on_update_route.try_run((
                    ConsoleRoute::Files {
                        kind: kind.get_untracked(),
                        space: space.get_untracked(),
                        query: (!trimmed.is_empty()).then_some(trimmed),
                    },
                    true,
                ));
            },
            Duration::from_millis(180),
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

    let has_multiple_spaces = Memo::new(move |_| allowed_spaces.get().len() > 1);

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
            class="files-drop-shell"
            class:files-drop-over=move || drag_over.get()
            on:dragover=move |ev: ev::DragEvent| {
                if can_upload_untracked() {
                    ev.prevent_default();
                    set_drag_over.set(true);
                }
            }
            on:dragleave=move |_| set_drag_over.set(false)
            on:drop=move |ev: ev::DragEvent| {
                set_drag_over.set(false);
                if can_upload_untracked()
                    && let Some(dt) = ev.data_transfer()
                    && let Some(list) = dt.files()
                    && list.length() > 0
                {
                    ev.prevent_default();
                    upload_and_inspect_files(list);
                }
            }
        >
            <Show
                when=move || can_access_vault.get()
                fallback=|| view! {
                    <div class="empty-state-card">
                        <FolderMascot scene=MascotScene::Empty />
                        <h3 class="u-mb-6-only">"Vault file access is disabled"</h3>
                        <p class="muted u-m-0">
                            "Your current session does not have vault access enabled to browse or upload files."
                        </p>
                    </div>
                }
            >
                <div class="filter-bar">
                    <div class="pill-group u-items-center">
                        <div class="inline-search-wrap">
                            <input
                                node_ref=filter_input_ref
                                type="text"
                                class="text-input inline-search-input"
                                data-inline-filter="true"
                                placeholder="Filter files (/)..."
                                aria-label="Filter files by filename or description"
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
                                    class="inline-search-clear"
                                    aria-label="Clear file filter"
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

                        <Show when=move || has_multiple_spaces.get()>
                            <select
                                class="text-input"
                                aria-label="Filter files by space"
                                prop:value=move || space.get().map_or_else(String::new, SpaceName::into_inner)
                                on:change=move |ev| {
                                    let val = event_target_value(&ev);
                                    let next_sp = (!val.is_empty()).then(|| SpaceName::try_new(val).ok()).flatten();
                                    let _ = on_update_route.try_run((
                                        ConsoleRoute::Files {
                                            kind: kind.get_untracked(),
                                            space: next_sp,
                                            query: query.get_untracked(),
                                        },
                                        false,
                                    ));
                                }
                            >
                                <option value="">"All spaces"</option>
                                {move || allowed_spaces.get().into_iter().map(|sp| {
                                    let val = sp.clone();
                                    view! { <option value=val>{sp}</option> }
                                }).collect_view()}
                            </select>
                        </Show>

                        {FileKindFilter::VARIANTS
                            .iter()
                            .copied()
                            .map(|k| {
                                view! {
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        class:btn-primary=move || kind.get() == k
                                        on:click=move |_| {
                                            let _ = on_update_route.try_run((
                                                ConsoleRoute::Files {
                                                    kind: k,
                                                    space: space.get_untracked(),
                                                    query: query.get_untracked(),
                                                },
                                                false,
                                            ));
                                        }
                                    >
                                        {k.label()}
                                    </button>
                                }
                            })
                            .collect_view()}
                    </div>
                </div>

                <Show when=has_any_filter>
                    <div class="active-filter-strip">
                        {move || space.get().map(|sp| {
                            let label = format!("Space: {}", sp.as_str());
                            view! {
                                <button
                                    type="button"
                                    class="filter-chip filter-chip-active"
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
                            let lbl = format!("Type: {}", kind.get().label());
                            view! {
                                <button
                                    type="button"
                                    class="filter-chip filter-chip-active"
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
                            class="btn btn-ghost btn-sm"
                            on:click=move |_| clear_all_filters()
                        >
                            "Clear all"
                        </button>
                    </div>
                </Show>

                <Show when=can_upload>
                    <div class="dropzone" class:over=move || drag_over.get()>
                        <div class="pill-group u-justify-center u-mb-10">
                            <button
                                type="button"
                                class="btn btn-sm"
                                class:btn-primary=move || upload_mode.get() == UploadTargetMode::PrivateDoc
                                on:click=move |_| set_upload_mode.set(UploadTargetMode::PrivateDoc)
                            >
                                "New private document"
                            </button>
                            <button
                                type="button"
                                class="btn btn-sm"
                                class:btn-primary=move || upload_mode.get() == UploadTargetMode::AttachToDoc
                                on:click=move |_| set_upload_mode.set(UploadTargetMode::AttachToDoc)
                            >
                                "Attach to document"
                            </button>
                        </div>

                        <Show when=move || upload_mode.get() == UploadTargetMode::AttachToDoc>
                            <div class="rel-picker-wrap u-max-w-420 u-mx-auto-mb-8">
                                {move || match attach_target_doc.get() {
                                    Some((_, title)) => view! {
                                        <div class="rel-selected-chip">
                                            <Icon name=IconName::FileText size=IconSize::Sm />
                                            <span class="rel-selected-title">{title}</span>
                                            <button
                                                type="button"
                                                class="icon-btn"
                                                aria-label="Clear target document"
                                                on:click=move |_| set_attach_target_doc.set(None)
                                            >
                                                <Icon name=IconName::Close size=IconSize::Sm />
                                            </button>
                                        </div>
                                    }.into_any(),
                                    None => view! {
                                        <div class="rel-search-box">
                                            <input
                                                type="text"
                                                class="text-input u-w-full"
                                                placeholder="Search target document to attach to..."
                                                aria-label="Search target document for upload"
                                                prop:value=move || attach_doc_query.get()
                                                on:input=move |ev| {
                                                    let val = event_target_value(&ev);
                                                    set_attach_doc_query.set(val.clone());
                                                    schedule_attach_doc_search(val);
                                                }
                                            />
                                            <Show when=move || !attach_doc_results.get().is_empty()>
                                                <div class="rel-search-results" role="listbox" aria-label="Target documents">
                                                    {move || attach_doc_results.get().into_iter().map(|doc| {
                                                        let did = doc.id;
                                                        let title = doc.title.clone();
                                                        let title_pick = doc.title;
                                                        let sp = doc.space;
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="rel-search-option"
                                                                role="option"
                                                                on:click=move |_| {
                                                                    set_attach_target_doc.set(Some((did, title_pick.clone())));
                                                                    set_attach_doc_query.set(String::new());
                                                                    set_attach_doc_results.set(Vec::new());
                                                                }
                                                            >
                                                                <span class="rel-search-option-title">{title}</span>
                                                                <span class="badge mono">{sp}</span>
                                                            </button>
                                                        }
                                                    }).collect_view()}
                                                </div>
                                            </Show>
                                        </div>
                                    }.into_any(),
                                }}
                            </div>
                        </Show>

                        <div class="u-flex u-gap-10 u-items-center u-justify-center u-flex-wrap u-mb-8">
                            <input
                                type="text"
                                placeholder="Optional file description..."
                                class="text-input"
                                prop:value=move || upload_desc.get()
                                on:input=move |ev| set_upload_desc.set(event_target_value(&ev))
                            />
                            {secrets_enabled.then(|| view! {
                                <label class="checkbox-label">
                                    <input
                                        type="checkbox"
                                        prop:checked=move || upload_secret.get()
                                        on:change=move |ev| {
                                            if let Some(target) = ev.target()
                                                && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                            {
                                                set_upload_secret.set(input.checked());
                                            }
                                        }
                                    />
                                    <span>"Secret file"</span>
                                </label>
                            })}
                            <label class="btn btn-primary btn-sm">
                                <Icon name=IconName::Upload size=IconSize::Sm />
                                <span>{move || if uploading.get() { "Uploading..." } else { "Upload file" }}</span>
                                <input
                                    type="file"
                                    multiple=true
                                    disabled=move || uploading.get()
                                    class="u-hidden"
                                    on:change=move |ev: ev::Event| {
                                        if let Some(target) = ev.target()
                                            && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                            && let Some(list) = input.files()
                                        {
                                            upload_and_inspect_files(list);
                                            input.set_value("");
                                        }
                                    }
                                />
                            </label>
                            <Show when=move || uploading.get()>
                                <button type="button" class="btn btn-sm" on:click=cancel_upload>
                                    "Cancel"
                                </button>
                            </Show>
                        </div>
                        <Show when=move || uploading.get()>
                            <progress
                                class="upload-progress-bar u-max-w-420 u-mx-auto-mb-8"
                                aria-label="File upload in progress"
                            ></progress>
                        </Show>
                        <div class="muted u-text-12">
                            "Drop files anywhere on this page or choose from disk (preflighted locally, enforced by server)."
                        </div>
                    </div>
                </Show>

                <Show when=move || !preflight.get().is_empty()>
                    <div class="table-card u-mb-16">
                        <table>
                            <thead>
                                <tr>
                                    <th>"Recent upload preflight"</th>
                                    <th>"Declared MIME"</th>
                                    <th>"Magic-byte sniff"</th>
                                    <th>"Size"</th>
                                </tr>
                            </thead>
                            <tbody>
                                {move || preflight.get().into_iter().map(|f| view! {
                                    <tr>
                                        <td><strong>{f.filename}</strong></td>
                                        <td class="mono muted">{f.declared_mime}</td>
                                        <td>
                                            {match f.sniffed_mime {
                                                Some(m) => view! {
                                                    <span class=if f.inline_preview_candidate { "badge badge-ok" } else { "badge" }>
                                                        {m}
                                                    </span>
                                                }.into_any(),
                                                None => view! {
                                                    <span class="muted">"unmatched (attachment-only)"</span>
                                                }.into_any(),
                                            }}
                                        </td>
                                        <td class="mono muted">{format_bytes(f.size_bytes)}</td>
                                    </tr>
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                </Show>

                {move || error.get().map(|msg| view! {
                    <div class="banner banner-err" role="alert">
                        <span>{msg}</span>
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
                    when=move || !loading.get()
                    fallback=|| view! { <p class="muted">"Loading files..."</p> }
                >
                    <Show
                        when=move || !items.get().is_empty()
                        fallback=move || {
                            if error.get().is_some() {
                                return view! { <span class="u-hidden"></span> }.into_any();
                            }
                            let filtered = has_any_filter();
                            view! {
                                <div class="empty-state-card">
                                    <FolderMascot scene=if filtered { MascotScene::Search } else { MascotScene::Empty } />
                                    <h3 class="u-mb-6-only">
                                        {if filtered { "No matching files" } else { "No files yet" }}
                                    </h3>
                                    <p class="muted u-m-0">
                                        {if filtered {
                                            "Try clearing the search query, space, or file type filter."
                                        } else {
                                            "Upload a private file above or attach files inside any document."
                                        }}
                                    </p>
                                </div>
                            }.into_any()
                        }
                    >
                        <div class="table-card">
                            <table>
                                <thead>
                                    <tr>
                                        <th>"Filename"</th>
                                        <th>"Document"</th>
                                        <th>"Space"</th>
                                        <th>"Type"</th>
                                        <th>"Size"</th>
                                        <th>"Added"</th>
                                        <th>"Actions"</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {move || items.get().into_iter().map(|entry| {
                                        let doc_id = entry.document_id;
                                        let fid = entry.file.id;
                                        let is_secret = entry.file.is_secret;
                                        let is_ref = !entry.file.downloadable && entry.file.external_uri.is_some();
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
                                        view! {
                                            <tr>
                                                <td>
                                                    <div class="doc-title-row">
                                                        {if can_preview {
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-ghost btn-sm u-p-0 u-font-semibold"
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
                                                            view! { <strong>{entry.file.filename.clone()}</strong> }.into_any()
                                                        }}
                                                        {is_secret.then(|| view! {
                                                            <span class="badge badge-warn">"Secret"</span>
                                                        })}
                                                        {is_ref.then(|| view! {
                                                            <span class="badge">"Ref"</span>
                                                        })}
                                                        {page_badge.map(|p| view! {
                                                            <span class="badge mono">{format!("p.{p}")}</span>
                                                        })}
                                                    </div>
                                                    {excerpt.filter(|ex| !ex.trim().is_empty()).map(|ex| view! {
                                                        <div class="doc-snippet">{ex}</div>
                                                    })}
                                                </td>
                                                <td>
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost btn-sm"
                                                        on:click=move |_| on_open_doc(doc_id)
                                                    >
                                                        {entry.title}
                                                    </button>
                                                </td>
                                                <td class="mono muted u-text-12">{entry.space}</td>
                                                <td class="muted u-text-12" title=entry.file.mime_type>{type_label}</td>
                                                <td class="mono muted tabular">{size}</td>
                                                <td class="muted u-text-12 tabular" title=added_iso>{added_rel}</td>
                                                <td>
                                                    <div class="pill-group">
                                                        {can_preview.then(|| {
                                                            let pf = preview_file.clone();
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| {
                                                                        set_preview_target.set(Some(
                                                                            PreviewTarget::new(pf.clone(), None).with_page(page_u32)
                                                                        ));
                                                                    }
                                                                >
                                                                    "Preview"
                                                                </button>
                                                            }
                                                        })}
                                                        {entry.file.downloadable.then(|| view! {
                                                            <a href=dl_url download=entry.file.filename class="btn btn-sm">
                                                                "Download"
                                                            </a>
                                                        })}
                                                    </div>
                                                </td>
                                            </tr>
                                        }
                                    }).collect_view()}
                                </tbody>
                            </table>
                        </div>

                        <div class="table-footer u-mt-12 u-text-center">
                            <span class="muted u-text-12 tabular">
                                {move || {
                                    let n = items.get().len();
                                    if n == 1 {
                                        "1 file shown".to_string()
                                    } else {
                                        format!("{n} files shown")
                                    }
                                }}
                            </span>
                            {move || next_cursor.get().map(|cursor| view! {
                                <div class="u-mt-8">
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=move || loading_more.get()
                                        on:click=move |_| fetch_page(Some(cursor.clone()), true)
                                    >
                                        {move || if loading_more.get() { "Loading..." } else { "Load more" }}
                                    </button>
                                </div>
                            })}
                        </div>
                    </Show>

                    {move || preview_target.get().map(|target| view! {
                        <FilePreviewModal
                            api=api_store.get_value()
                            target=target
                            gallery=preview_gallery.get()
                            on_close=Callback::new(move |()| set_preview_target.set(None))
                            on_auth_err=Callback::new(on_auth_err)
                        />
                    })}
                </Show>
            </Show>
        </div>
    }
}
