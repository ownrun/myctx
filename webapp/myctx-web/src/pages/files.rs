use std::sync::atomic::Ordering;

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
use myctx_ui::{AliveGuard, FilePreviewModal, GenCounter, PreviewTarget, format_bytes};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{FileListEntry, FilesQuery};
use uuid::Uuid;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

use crate::routes::FileKindFilter;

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
    kind: FileKindFilter,
    space: Option<SpaceName>,
    query: Option<String>,
    secrets_enabled: bool,
    can_access_vault: Signal<bool>,
    uploads: UploadCapabilitiesView,
    on_kind: Callback<FileKindFilter>,
    on_open_doc: impl Fn(Uuid) + Copy + Send + Sync + 'static,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let files_gen = GenCounter::new();
    let upload_gen = GenCounter::new();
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

    let (items, set_items) = signal(Vec::<FileListEntry>::new());
    let (loading, set_loading) = signal(true);
    let (loading_more, set_loading_more) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);
    let (next_cursor, set_next_cursor) = signal(Option::<String>::None);
    let (drag_over, set_drag_over) = signal(false);
    let (preflight, set_preflight) = signal(Vec::<PreflightFile>::new());
    let (uploading, set_uploading) = signal(false);
    let (upload_secret, set_upload_secret) = signal(false);
    let (upload_desc, set_upload_desc) = signal(String::new());
    let (preview_target, set_preview_target) = signal(Option::<PreviewTarget>::None);

    let base_query = StoredValue::new(FilesQuery {
        q: query,
        kind: kind.query_value().map(str::to_owned),
        space: space.map(SpaceName::into_inner),
        before: None,
        limit: None,
    });
    let api_store = StoredValue::new(api);

    let fetch_page = move |cursor: Option<String>, append: bool| {
        let Some(mut req) = base_query.try_get_value() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = files_gen.next_token() else {
            return;
        };
        if append {
            set_loading_more.set(true);
        } else {
            set_loading.set(true);
        }
        req.before = cursor;
        spawn_local(async move {
            let res = client.files(&req).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_error.try_set(None);
                    let _ = set_next_cursor.try_set(resp.next_cursor);
                    if append {
                        let _ = set_items.try_update(|all| all.extend(resp.files));
                    } else {
                        let _ = set_items.try_set(resp.files);
                    }
                }
                Err(err) => {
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
        fetch_page(None, false);
    });

    on_cleanup(move || {
        upload_gen.bump();
        if let Some(ctrl) = upload_abort.try_get_value().flatten() {
            upload_abort.set_value(None);
            ctrl.abort();
            on_flash(SINGLE_SHOT_CANCEL_WARNING.to_string());
        }
    });

    let upload_and_inspect_files = move |list: web_sys::FileList| {
        if !can_upload_untracked() || uploading.get_untracked() {
            return;
        }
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

                let res = client
                    .upload_private_file_with_signal(
                        &file,
                        if desc.trim().is_empty() {
                            None
                        } else {
                            Some(desc.as_str())
                        },
                        is_secret,
                        Some(&signal),
                    )
                    .await;
                if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen
                {
                    return;
                }
                match res {
                    Ok(_) => outcome.uploaded_count += 1,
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

    view! {
        <div class="filter-bar">
            <h2 style="margin:0;">"Files"</h2>
            <div class="pill-group">
                {FileKindFilter::ALL
                    .into_iter()
                    .map(|k| {
                        view! {
                            <button
                                type="button"
                                class="btn btn-sm"
                                class:btn-primary=move || kind == k
                                on:click=move |_| {
                                    let _ = on_kind.try_run(k);
                                }
                            >
                                {k.label()}
                            </button>
                        }
                    })
                    .collect_view()}
            </div>
        </div>

        <Show when=can_upload>
            <div
                class="dropzone"
                class:over=move || drag_over.get()
                on:dragover=move |ev: ev::DragEvent| {
                    ev.prevent_default();
                    set_drag_over.set(true);
                }
                on:dragleave=move |_| set_drag_over.set(false)
                on:drop=move |ev: ev::DragEvent| {
                    ev.prevent_default();
                    set_drag_over.set(false);
                    if let Some(dt) = ev.data_transfer()
                        && let Some(list) = dt.files()
                    {
                        upload_and_inspect_files(list);
                    }
                }
            >
                <div style="display:flex;gap:10px;align-items:center;justify-content:center;flex-wrap:wrap;margin-bottom:8px;">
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
                        <span>{move || if uploading.get() { "Uploading..." } else { "Upload file" }}</span>
                        <input
                            type="file"
                            multiple=true
                            disabled=move || uploading.get()
                            style="display:none;"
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
                        class="upload-progress-bar"
                        style="max-width:420px;margin:0 auto 8px;"
                        aria-label="Private file upload in progress"
                    ></progress>
                </Show>
                <div class="muted" style="font-size:12px;">
                    "Drop files here or choose from disk to upload into your personal space (preflighted locally, enforced by server)."
                </div>
            </div>
        </Show>

        <Show when=move || !preflight.get().is_empty()>
            <div class="table-card" style="margin-bottom:16px;">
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
            <div class="banner banner-err"><span>{msg}</span></div>
        })}

        <Show
            when=move || !loading.get()
            fallback=|| view! { <p class="muted">"Loading files..."</p> }
        >
            <div class="table-card">
                <table>
                    <thead>
                        <tr>
                            <th>"Filename"</th>
                            <th>"Document"</th>
                            <th>"MIME"</th>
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
                            let can_preview = entry.file.preview_kind.is_some();
                            let dl_url = build_file_download_url(fid, false, None);
                            let preview_file = entry.file.clone();
                            let size = entry.file.size_bytes.map_or_else(|| "-".to_string(), format_bytes);
                            view! {
                                <tr>
                                    <td>
                                        <strong>{entry.file.filename.clone()}</strong>
                                        {is_secret.then(|| view! {
                                            <span class="badge badge-warn" style="margin-left:8px;">"Secret"</span>
                                        })}
                                    </td>
                                    <td>
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| on_open_doc(doc_id)
                                        >
                                            {entry.title}
                                        </button>
                                    </td>
                                    <td class="mono muted">{entry.file.mime_type}</td>
                                    <td class="mono muted">{size}</td>
                                    <td class="muted">{entry.file.created_at}</td>
                                    <td>
                                        <div class="pill-group">
                                            {can_preview.then(|| {
                                                let pf = preview_file.clone();
                                                view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        on:click=move |_| set_preview_target.set(Some(PreviewTarget { file: pf.clone(), history_of: None }))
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

            {move || next_cursor.get().map(|cursor| view! {
                <div style="margin-top:14px;text-align:center;">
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
