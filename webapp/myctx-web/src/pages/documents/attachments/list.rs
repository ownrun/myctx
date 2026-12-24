use std::collections::BTreeMap;

use leptos::prelude::*;
use myctx_http_client::build_file_download_url;
use myctx_ui::{
    Icon, IconName, IconSize, PreviewTarget, format_bytes, format_file_type_label,
    format_relative_past, middle_truncate_filename,
};
use myctx_wire::content::ContentFileView;
use uuid::Uuid;
use wasm_bindgen::JsCast;

use super::engine::UploadController;
use super::model::{count_attachment_kinds, filter_attachments};
use crate::routes::FlashMessage;

#[component]
pub(super) fn AttachmentFilterToolbar(
    files: Signal<Vec<ContentFileView>>,
    file_filter: ReadSignal<String>,
    set_file_filter: WriteSignal<String>,
    file_kind_filter: ReadSignal<&'static str>,
    set_file_kind_filter: WriteSignal<&'static str>,
) -> impl IntoView {
    view! {
        <Show when=move || files.with(|f| f.len() >= 6)>
            {move || {
                let counts = files.with(|list| count_attachment_kinds(list));
                let total = counts.total;
                let pdf_count = counts.pdf;
                let img_count = counts.image;
                let other_count = counts.other;
                view! {
                    <div class="files-toolbar">
                        <div class="files-filter-pills" role="group" aria-label="Filter by file type">
                            <button
                                type="button"
                                class="files-fpill"
                                class:files-fpill-active=move || file_kind_filter.get() == "all"
                                on:click=move |_| set_file_kind_filter.set("all")
                            >
                                <span>"All"</span>
                                <span class="files-fpill-n tabular">{total}</span>
                            </button>
                            {(pdf_count > 0).then(|| view! {
                                <button
                                    type="button"
                                    class="files-fpill"
                                    class:files-fpill-active=move || file_kind_filter.get() == "pdf"
                                    on:click=move |_| set_file_kind_filter.set("pdf")
                                >
                                    <span>"PDFs"</span>
                                    <span class="files-fpill-n tabular">{pdf_count}</span>
                                </button>
                            })}
                            {(img_count > 0).then(|| view! {
                                <button
                                    type="button"
                                    class="files-fpill"
                                    class:files-fpill-active=move || file_kind_filter.get() == "image"
                                    on:click=move |_| set_file_kind_filter.set("image")
                                >
                                    <span>"Images"</span>
                                    <span class="files-fpill-n tabular">{img_count}</span>
                                </button>
                            })}
                            {(other_count > 0).then(|| view! {
                                <button
                                    type="button"
                                    class="files-fpill"
                                    class:files-fpill-active=move || file_kind_filter.get() == "other"
                                    on:click=move |_| set_file_kind_filter.set("other")
                                >
                                    <span>"Other"</span>
                                    <span class="files-fpill-n tabular">{other_count}</span>
                                </button>
                            })}
                        </div>
                        <div class="files-search-wrap">
                            <span class="files-search-icon" aria-hidden="true">
                                <Icon name=IconName::Filter size=IconSize::Sm />
                            </span>
                            <input
                                type="search"
                                class="files-search-input"
                                data-inline-filter="true"
                                placeholder="Filter filenames..."
                                aria-label="Filter attached files by filename"
                                prop:value=move || file_filter.get()
                                on:input=move |ev| set_file_filter.set(event_target_value(&ev))
                                on:keydown=move |ev: web_sys::KeyboardEvent| {
                                    if ev.key() == "Escape" {
                                        ev.prevent_default();
                                        ev.stop_propagation();
                                        if !file_filter.get_untracked().is_empty() {
                                            set_file_filter.set(String::new());
                                        } else if let Some(target) = ev
                                            .target()
                                            .and_then(|t| t.dyn_into::<web_sys::HtmlElement>().ok())
                                        {
                                            myctx_ui::report_browser_error(
                                                target.blur(),
                                                "blur element",
                                            );
                                        }
                                    }
                                }
                            />
                        </div>
                    </div>
                }
            }}
        </Show>
    }
}

#[component]
pub(super) fn AttachmentsTable(
    files: Signal<Vec<ContentFileView>>,
    file_filter: ReadSignal<String>,
    set_file_filter: WriteSignal<String>,
    file_kind_filter: ReadSignal<&'static str>,
    set_file_kind_filter: WriteSignal<&'static str>,
    file_agents_map: Memo<BTreeMap<Uuid, Vec<String>>>,
    highlight_file_id: Signal<Option<Uuid>>,
    busy_file: ReadSignal<Option<Uuid>>,
    upload: UploadController,
    upload_input_ref: NodeRef<leptos::html::Input>,
    is_owner: bool,
    secrets_enabled: bool,
    can_access_vault: Signal<bool>,
    max_upload_label: Option<String>,
    on_preview: Callback<PreviewTarget>,
    on_toggle_history: Callback<Uuid>,
    on_request_protect: Callback<(Uuid, String, bool)>,
    on_flash: Callback<FlashMessage>,
) -> impl IntoView {
    let filtered_files = Signal::derive(move || {
        let all_list = files.get();
        let query = file_filter.get();
        let kind_filter = file_kind_filter.get();
        filter_attachments(all_list, kind_filter, &query)
    });

    let max_upload_store = StoredValue::new(max_upload_label);

    view! {
        <Show
            when=move || !files.with(Vec::is_empty)
            fallback=move || view! {
                <div class="files-empty-drop">
                    <Icon name=IconName::Paperclip size=IconSize::Md />
                    <p class="files-empty-title">"No attached files yet"</p>
                    <p class="files-empty-sub">
                        {move || if upload.can_upload() {
                            match max_upload_store.get_value().as_deref() {
                                Some(lbl) => format!(
                                    "Drop a file here or choose one to encrypt and attach (up to {lbl})."
                                ),
                                None => "Drop a file here or choose one to encrypt and attach."
                                    .to_string(),
                            }
                        } else {
                            "This document has no attached files.".to_string()
                        }}
                    </p>
                    <Show when=move || upload.can_upload()>
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=move || upload.upload_state.get().phase.is_busy()
                            on:click=move |_| {
                                upload.pending_replace_target.set_value(None);
                                if let Some(el) = upload_input_ref.try_get_untracked().flatten() {
                                    el.click();
                                }
                            }
                        >
                            <Icon name=IconName::Upload size=IconSize::Sm />
                            <span>"Choose file"</span>
                        </button>
                    </Show>
                </div>
            }
        >
            <Show
                when=move || !filtered_files.with(Vec::is_empty)
                fallback=move || view! {
                    <div class="flush-empty">
                        <span>"No files match the current filter. "</span>
                        <button
                            type="button"
                            class="inline-link"
                            on:click=move |_| {
                                set_file_filter.set(String::new());
                                set_file_kind_filter.set("all");
                            }
                        >
                            "Reset filter"
                        </button>
                    </div>
                }
            >
                <div class="files-table">
                    <div class="files-thead" aria-hidden="true">
                        <span>"Filename"</span>
                        <span>"Added"</span>
                        <span class="files-col-right">"Size"</span>
                        <span class="files-col-right">"Actions"</span>
                    </div>
                    <For
                        each=move || filtered_files.get()
                        key=|file| {
                            (
                                file.id,
                                file.revision,
                                file.is_secret,
                                file.filename.clone(),
                                file.description.clone(),
                                file.size_bytes,
                            )
                        }
                        children=move |file| view! {
                            <AttachmentRow
                                file=file
                                file_agents_map=file_agents_map
                                highlight_file_id=highlight_file_id
                                busy_file=busy_file
                                upload=upload
                                upload_input_ref=upload_input_ref
                                is_owner=is_owner
                                secrets_enabled=secrets_enabled
                                can_access_vault=can_access_vault
                                on_preview=on_preview
                                on_toggle_history=on_toggle_history
                                on_request_protect=on_request_protect
                                on_flash=on_flash
                            />
                        }
                    />
                </div>
            </Show>
        </Show>
    }
}

#[component]
fn AttachmentRow(
    file: ContentFileView,
    file_agents_map: Memo<BTreeMap<Uuid, Vec<String>>>,
    highlight_file_id: Signal<Option<Uuid>>,
    busy_file: ReadSignal<Option<Uuid>>,
    upload: UploadController,
    upload_input_ref: NodeRef<leptos::html::Input>,
    is_owner: bool,
    secrets_enabled: bool,
    can_access_vault: Signal<bool>,
    on_preview: Callback<PreviewTarget>,
    on_toggle_history: Callback<Uuid>,
    on_request_protect: Callback<(Uuid, String, bool)>,
    on_flash: Callback<FlashMessage>,
) -> impl IntoView {
    let fid = file.id;
    let row_id = format!("attachment-row-{fid}");
    let is_highlighted = move || highlight_file_id.get() == Some(fid);
    let is_secret = file.is_secret;
    let is_ref = !file.downloadable && file.external_uri.is_some();
    let rev = file.revision;
    let fname_for_replace = StoredValue::new(file.filename.clone());
    let fname_for_protect = StoredValue::new(file.filename.clone());
    let ext_uri = file.external_uri.clone();
    let ext_uri_row_click = file.external_uri.clone();
    let type_label = format_file_type_label(
        &file.mime_type,
        &file.filename,
        file.downloadable,
        file.external_uri.is_some(),
    );
    let size = file
        .size_bytes
        .map_or_else(|| type_label.clone(), format_bytes);
    let added_rel = format_relative_past(Some(&file.created_at), &file.created_at);
    let added_iso = file.created_at.clone();
    let dl_url = build_file_download_url(fid, false, None);
    let dl_url_row_click = dl_url.clone();
    let preview_file = file.clone();
    let preview_file_row = file.clone();
    let can_preview = file.downloadable && file.preview_kind.is_some();
    let can_dl = file.downloadable;
    let is_image = file.mime_type.starts_with("image/");

    let show_replace = move || upload.can_upload() && can_dl && !is_ref;
    let show_protect = move || is_owner && secrets_enabled && can_access_vault.get() && !is_ref;
    let show_subactions = move || rev > 1 || show_replace() || show_protect();

    view! {
        <div id=row_id class="files-row" class:row-highlight=is_highlighted>
            <div class="files-row-main">
                <button
                    type="button"
                    class="files-row-trigger"
                    title=file.filename.clone()
                    on:click=move |_| {
                        if can_preview {
                            let _ = on_preview.try_run(PreviewTarget::new(preview_file_row.clone(), None));
                        } else if can_dl {
                            if let Some(w) = web_sys::window() {
                                myctx_ui::report_browser_error(
                                    w.location().assign(&dl_url_row_click),
                                    "download file",
                                );
                            }
                        } else if let Some(uri) = ext_uri_row_click.as_ref()
                            && let Some(w) = web_sys::window()
                        {
                            myctx_ui::copy_to_clipboard(
                                w.navigator().clipboard().write_text(uri),
                                move |copied| {
                                    let message = if copied {
                                        FlashMessage::ok("External URI copied.")
                                    } else {
                                        FlashMessage::err("Unable to copy to clipboard.")
                                    };
                                    let _ = on_flash.try_run(message);
                                },
                            );
                        }
                    }
                >
                    <span class=if is_image { "files-row-icon files-row-icon-img" } else { "files-row-icon" } aria-hidden="true">
                        <Icon
                            name=if is_image {
                                IconName::Image
                            } else if file.preview_kind.as_deref() == Some("pdf")
                                || file.preview_kind.as_deref() == Some("text")
                                || file.mime_type.eq_ignore_ascii_case("application/pdf")
                            {
                                IconName::FileText
                            } else if is_ref {
                                IconName::Link
                            } else {
                                IconName::File
                            }
                            size=IconSize::Sm
                        />
                    </span>
                    <span class="files-row-copy">
                        <span class="files-row-title-line">
                            <span class="files-row-name">{middle_truncate_filename(&file.filename, 46)}</span>
                            {is_secret.then(|| view! {
                                <span class="files-row-secret-pill" title="Protected secret file">
                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                    <span>"Secret"</span>
                                </span>
                            })}
                        </span>
                        {if !file.description.is_empty() {
                            Some(view! {
                                <span class="files-row-desc" title=file.description.clone()>{file.description.clone()}</span>
                            }.into_any())
                        } else if !file.downloadable
                            && let Some(uri) = ext_uri.as_ref()
                        {
                            Some(view! {
                                <span class="files-row-desc mono-wrap">{uri.clone()}</span>
                            }.into_any())
                        } else {
                            None
                        }}
                    </span>
                </button>

                <Show when=show_subactions>
                    <div class="files-row-subactions">
                        {(rev > 1).then(|| view! {
                            <button
                                type="button"
                                class="files-subaction-btn"
                                on:click=move |_| {
                                    let _ = on_toggle_history.try_run(fid);
                                }
                            >
                                {format!("History (v{rev})")}
                            </button>
                        })}
                        <Show when=show_replace>
                            {move || {
                                let old_name = fname_for_replace.get_value();
                                let aria_replace = format!("Replace {old_name}");
                                view! {
                                    <button
                                        type="button"
                                        class="files-subaction-btn"
                                        aria-label=aria_replace
                                        disabled=move || upload.upload_state.get().phase.is_busy()
                                        on:click=move |_| {
                                            upload.pending_replace_target.set_value(Some((
                                                fid,
                                                old_name.clone(),
                                                is_secret,
                                            )));
                                            if let Some(el) = upload_input_ref.get_untracked() {
                                                el.click();
                                            }
                                        }
                                    >
                                        "Replace"
                                    </button>
                                }
                            }}
                        </Show>
                        <Show when=show_protect>
                            {move || {
                                let fname = fname_for_protect.get_value();
                                let aria_prot = if is_secret {
                                    format!("Remove protection from {fname}")
                                } else {
                                    format!("Make secret {fname}")
                                };
                                view! {
                                    <button
                                        type="button"
                                        class="files-subaction-btn"
                                        aria-label=aria_prot
                                        disabled=move || busy_file.get() == Some(fid)
                                        on:click=move |_| {
                                            let _ = on_request_protect.try_run((fid, fname.clone(), is_secret));
                                        }
                                    >
                                        <Icon name=IconName::Lock size=IconSize::Sm />
                                        <span>{if is_secret { "Remove protection" } else { "Make secret" }}</span>
                                    </button>
                                }
                            }}
                        </Show>
                    </div>
                </Show>

                {move || {
                    let granted_agents = file_agents_map.with(|m| m.get(&fid).cloned()).unwrap_or_default();
                    (!granted_agents.is_empty()).then(|| {
                        let label = if granted_agents.len() == 1 {
                            format!("Your agent: {}", granted_agents[0])
                        } else {
                            format!("{} of your agents", granted_agents.len())
                        };
                        view! {
                            <div class="files-row-shared">
                                <a class="shared" href="/?tab=secrets">{label}</a>
                            </div>
                        }
                    })
                }}
            </div>

            <span class="files-row-added tabular" title=added_iso>{added_rel}</span>
            <span class="files-row-size tabular">{size}</span>

            <div class="files-row-actions">
                {can_preview.then(|| {
                    let pf = preview_file.clone();
                    view! {
                        <button
                            type="button"
                            class="btn btn-sm files-action-btn"
                            on:click=move |_| {
                                let _ = on_preview.try_run(PreviewTarget::new(pf.clone(), None));
                            }
                        >
                            "Preview"
                        </button>
                    }
                })}
                {if can_dl {
                    let dl_label = format!("Download {}", file.filename);
                    view! {
                        <a
                            href=dl_url
                            download=file.filename
                            aria-label=dl_label
                            title="Download"
                            class="icon-btn"
                        >
                            <Icon name=IconName::Download size=IconSize::Sm />
                        </a>
                    }
                    .into_any()
                } else if let Some(uri) = ext_uri {
                    view! {
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                if let Some(w) = web_sys::window() {
                                    myctx_ui::copy_to_clipboard(
                                        w.navigator().clipboard().write_text(&uri),
                                        move |copied| {
                                            let message = if copied {
                                                FlashMessage::ok("External URI copied.")
                                            } else {
                                                FlashMessage::err("Unable to copy to clipboard.")
                                            };
                                            let _ = on_flash.try_run(message);
                                        },
                                    );
                                }
                            }
                        >
                            <Icon name=IconName::Copy size=IconSize::Sm />
                            <span>"Copy"</span>
                        </button>
                    }
                    .into_any()
                } else {
                    view! { <span class="u-hidden"></span> }.into_any()
                }}
            </div>
        </div>
    }
}
