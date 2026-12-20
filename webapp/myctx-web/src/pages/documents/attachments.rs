use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_types::UploadFilename;
use myctx_ui::{AliveGuard, GenCounter, PreviewTarget, format_bytes};
use myctx_wire::content::{ContentFileView, FileVersionsResponse};
use uuid::Uuid;
use wasm_bindgen::JsCast;

#[component]
pub fn AttachmentsPanel(
    api: ConsoleApi,
    document_id: Uuid,
    files: Signal<Vec<ContentFileView>>,
    can_write: bool,
    is_owner: bool,
    secrets_enabled: bool,
    on_preview: Callback<PreviewTarget>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let hist_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let (uploading, set_uploading) = signal(false);
    let (drag_over, set_drag_over) = signal(false);
    let (upload_secret, set_upload_secret) = signal(false);
    let (upload_desc, set_upload_desc) = signal(String::new());
    let (busy_file, set_busy_file) = signal(Option::<Uuid>::None);
    let (open_history_file, set_open_history_file) = signal(Option::<Uuid>::None);
    let (file_history, set_file_history) =
        signal(Option::<Result<FileVersionsResponse, ApiClientError>>::None);
    let (loading_more_hist, set_loading_more_hist) = signal(false);

    let do_upload = move |file_list: web_sys::FileList, replace_target: Option<(Uuid, bool)>| {
        if !can_write {
            return;
        }
        let mut files_to_send = Vec::new();
        for idx in 0..file_list.length() {
            if let Some(f) = file_list.get(idx) {
                if let Err(err) = UploadFilename::try_new(f.name()) {
                    let _ = on_flash.try_run(format!("Rejected filename '{}': {err}", f.name()));
                    continue;
                }
                files_to_send.push(f);
            }
        }
        if files_to_send.is_empty() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let default_secret = upload_secret.get_untracked();
        let desc = upload_desc.get_untracked();
        set_uploading.set(true);
        spawn_local(async move {
            let mut uploaded_count = 0usize;
            for (i, file) in files_to_send.into_iter().enumerate() {
                let (target_replace, is_secret) = if i == 0 {
                    match replace_target {
                        Some((rid, existing_secret)) => (Some(rid), existing_secret),
                        None => (None, default_secret),
                    }
                } else {
                    (None, default_secret)
                };
                let res = client
                    .upload_document_file(
                        document_id,
                        &file,
                        if desc.trim().is_empty() {
                            None
                        } else {
                            Some(desc.as_str())
                        },
                        is_secret,
                        target_replace,
                    )
                    .await;
                if !alive_tok.load(Ordering::Acquire) {
                    return;
                }
                match res {
                    Ok(_) => uploaded_count += 1,
                    Err(err) => {
                        if err.is_unauthorized() || err.reauth_url.is_some() {
                            let _ = on_auth_err.try_run(err);
                            let _ = set_uploading.try_set(false);
                            return;
                        }
                        let _ = on_flash.try_run(format!(
                            "Upload failed for '{}': {}",
                            file.name(),
                            err.message
                        ));
                    }
                }
            }
            let _ = set_uploading.try_set(false);
            if uploaded_count > 0 {
                let _ = set_upload_desc.try_set(String::new());
                let _ = on_flash.try_run(format!("Uploaded {uploaded_count} file(s)."));
                let _ = on_reload_doc.try_run(());
            }
        });
    };

    let load_file_history = move |file_id: Uuid, before: Option<i32>, append: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = hist_gen.next_token() else {
            return;
        };
        if append {
            set_loading_more_hist.set(true);
        } else {
            set_open_history_file.set(Some(file_id));
            set_file_history.set(None);
        }
        spawn_local(async move {
            let res = client.file_versions(file_id, before).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(mut resp) => {
                    if append {
                        let _ = set_file_history.try_update(|slot| {
                            if let Some(Ok(existing)) = slot.as_mut() {
                                existing.versions.append(&mut resp.versions);
                                existing.more = resp.more;
                            } else {
                                *slot = Some(Ok(resp));
                            }
                        });
                    } else {
                        let _ = set_file_history.try_set(Some(Ok(resp)));
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if append {
                        let _ = on_flash.try_run(err.message);
                    } else {
                        let _ = set_file_history.try_set(Some(Err(err)));
                    }
                }
            }
            let _ = set_loading_more_hist.try_set(false);
        });
    };

    let toggle_history = move |file_id: Uuid| {
        if open_history_file.get_untracked() == Some(file_id) {
            hist_gen.bump();
            set_open_history_file.set(None);
            set_file_history.set(None);
            return;
        }
        load_file_history(file_id, None, false);
    };

    view! {
        <div class="panel-box">
            <div class="sheet-header" style="margin-bottom:12px;">
                <h3 style="margin:0;">"Attached files"</h3>
            </div>

            {can_write.then(|| view! {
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
                            do_upload(list, None);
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
                                        do_upload(list, None);
                                        input.set_value("");
                                    }
                                }
                            />
                        </label>
                    </div>
                    <div class="muted" style="font-size:12px;">
                        "Drop files here or choose from disk to attach directly to this document."
                    </div>
                </div>
            })}

            {move || {
                let list = files.get();
                if list.is_empty() {
                    return view! { <p class="muted">"No files attached to this document."</p> }.into_any();
                }
                view! {
                    <div class="table-card">
                        <table>
                            <thead>
                                <tr>
                                    <th>"Filename"</th>
                                    <th>"MIME"</th>
                                    <th>"Size"</th>
                                    <th>"Actions"</th>
                                </tr>
                            </thead>
                            <tbody>
                                {list.into_iter().map(|file| {
                                    let fid = file.id;
                                    let is_secret = file.is_secret;
                                    let rev = file.revision;
                                    let size = file.size_bytes.map_or_else(|| "-".to_string(), format_bytes);
                                    let dl_url = build_file_download_url(fid, false, None);
                                    let preview_file = file.clone();
                                    let can_preview = file.preview_kind.is_some();
                                    view! {
                                        <tr>
                                            <td>
                                                <div>
                                                    <strong>{file.filename.clone()}</strong>
                                                    {is_secret.then(|| view! {
                                                        <span class="badge badge-warn" style="margin-left:6px;">"Secret"</span>
                                                    })}
                                                    {(rev > 1).then(|| view! {
                                                        <span class="badge" style="margin-left:6px;">{format!("rev {rev}")}</span>
                                                    })}
                                                </div>
                                                {(!file.description.is_empty()).then(|| view! {
                                                    <div class="muted" style="font-size:12px;">{file.description.clone()}</div>
                                                })}
                                            </td>
                                            <td class="mono muted">{file.mime_type.clone()}</td>
                                            <td class="mono muted">{size}</td>
                                            <td>
                                                <div class="pill-group">
                                                    {can_preview.then(|| {
                                                        let pf = preview_file.clone();
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| {
                                                                    let _ = on_preview.try_run(PreviewTarget { file: pf.clone(), history_of: None });
                                                                }
                                                            >
                                                                "Preview"
                                                            </button>
                                                        }
                                                    })}
                                                    {file.downloadable.then(|| view! {
                                                        <a href=dl_url download=file.filename.clone() class="btn btn-sm">
                                                            "Download"
                                                        </a>
                                                    })}
                                                    {(is_owner && secrets_enabled).then(|| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            disabled=move || busy_file.get() == Some(fid)
                                                            on:click=move |_| {
                                                                let Some(client) = api_store.try_get_value() else {
                                                                    return;
                                                                };
                                                                let Some(alive_tok) = alive.token() else {
                                                                    return;
                                                                };
                                                                set_busy_file.set(Some(fid));
                                                                spawn_local(async move {
                                                                    let res = client.set_file_protection(fid, !is_secret).await;
                                                                    if !alive_tok.load(Ordering::Acquire) {
                                                                        return;
                                                                    }
                                                                    match res {
                                                                        Ok(_) => {
                                                                            let _ = on_flash.try_run(if is_secret {
                                                                                "Removed secret protection from file.".to_string()
                                                                            } else {
                                                                                "Marked file as secret.".to_string()
                                                                            });
                                                                            let _ = on_reload_doc.try_run(());
                                                                        }
                                                                        Err(err) => {
                                                                            if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                                let _ = on_auth_err.try_run(err);
                                                                            } else {
                                                                                let _ = on_flash.try_run(err.message);
                                                                            }
                                                                        }
                                                                    }
                                                                    let _ = set_busy_file.try_set(None);
                                                                });
                                                            }
                                                        >
                                                            {if is_secret { "Unprotect" } else { "Make secret" }}
                                                        </button>
                                                    })}
                                                    {can_write.then(|| view! {
                                                        <label class="btn btn-sm">
                                                            <span>"Replace"</span>
                                                            <input
                                                                type="file"
                                                                style="display:none;"
                                                                on:change=move |ev: ev::Event| {
                                                                    if let Some(target) = ev.target()
                                                                        && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                                        && let Some(list) = input.files()
                                                                    {
                                                                        do_upload(list, Some((fid, is_secret)));
                                                                        input.set_value("");
                                                                    }
                                                                }
                                                            />
                                                        </label>
                                                    })}
                                                    {(rev > 1).then(|| view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| toggle_history(fid)
                                                        >
                                                            "Versions"
                                                        </button>
                                                    })}
                                                </div>
                                            </td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                }.into_any()
            }}

            {move || open_history_file.get().map(|root_fid| view! {
                <div class="subpanel">
                    <div class="sheet-header" style="margin-bottom:8px;">
                        <strong>"File revision history"</strong>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                hist_gen.bump();
                                set_open_history_file.set(None);
                                set_file_history.set(None);
                            }
                        >
                            "Close"
                        </button>
                    </div>
                    {move || match file_history.get() {
                        None => view! { <p class="muted">"Loading versions..."</p> }.into_any(),
                        Some(Err(err)) => view! { <div class="banner banner-err"><span>{err.message}</span></div> }.into_any(),
                        Some(Ok(resp)) => {
                            let has_more = resp.more;
                            let oldest_rev = resp.versions.last().map(|v| v.revision);
                            view! {
                                <div>
                                    <div class="table-card">
                                        <table>
                                            <thead>
                                                <tr>
                                                    <th>"Revision"</th>
                                                    <th>"Filename"</th>
                                                    <th>"Added"</th>
                                                    <th>"Actions"</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {resp.versions.into_iter().map(|v| {
                                                    let src_id = v.id;
                                                    let dl = build_file_download_url(src_id, false, Some(root_fid));
                                                    view! {
                                                        <tr>
                                                            <td class="mono">{format!("rev {}", v.revision)}</td>
                                                            <td>{v.filename.clone()}</td>
                                                            <td class="muted">{v.created_at}</td>
                                                            <td>
                                                                <div class="pill-group">
                                                                    <a href=dl download=v.filename class="btn btn-sm">"Download"</a>
                                                                    {(can_write && src_id != root_fid).then(|| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm"
                                                                            on:click=move |_| {
                                                                                let Some(client) = api_store.try_get_value() else {
                                                                                    return;
                                                                                };
                                                                                let Some(alive_tok) = alive.token() else {
                                                                                    return;
                                                                                };
                                                                                spawn_local(async move {
                                                                                    let res = client.restore_file_version(root_fid, src_id).await;
                                                                                    if !alive_tok.load(Ordering::Acquire) {
                                                                                        return;
                                                                                    }
                                                                                    match res {
                                                                                        Ok(_) => {
                                                                                            let _ = on_flash.try_run("Restored file revision.".to_string());
                                                                                            let _ = set_open_history_file.try_set(None);
                                                                                            let _ = on_reload_doc.try_run(());
                                                                                        }
                                                                                        Err(err) => {
                                                                                            if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                                                let _ = on_auth_err.try_run(err);
                                                                                            } else {
                                                                                                let _ = on_flash.try_run(err.message);
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                });
                                                                            }
                                                                        >
                                                                            "Restore"
                                                                        </button>
                                                                    })}
                                                                </div>
                                                            </td>
                                                        </tr>
                                                    }
                                                }).collect_view()}
                                            </tbody>
                                        </table>
                                    </div>
                                    {(has_more && oldest_rev.is_some()).then(|| view! {
                                        <div style="margin-top:8px;text-align:center;">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || loading_more_hist.get()
                                                on:click=move |_| load_file_history(root_fid, oldest_rev, true)
                                            >
                                                {move || if loading_more_hist.get() { "Loading..." } else { "Load older revisions" }}
                                            </button>
                                        </div>
                                    })}
                                </div>
                            }.into_any()
                        }
                    }}
                </div>
            })}
        </div>
    }
}
