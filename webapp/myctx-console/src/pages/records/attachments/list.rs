use leptos::prelude::*;
use myctx_console_api::records::{ContentFileView, PreviewKind};
use myctx_types::{RecordKind, RecordUuid, format_bytes};

use super::model::{AttachmentKind, count_attachment_kinds, filter_attachments};
use crate::api::transfers::build_file_download_url;
use crate::pages::records::change::Questions;
use crate::pages::records::sensitive::{SensitiveChange, sensitive_label};
use crate::pages::transfers::ReplaceTarget;
use crate::pages::transfers::engine::UploadController;
use crate::routes::{ConsoleRoute, DocPanel, FlashMessage};
use crate::ui::{
    Icon, IconName, IconSize, InlineFilterInput, PreviewTarget, format_file_type_label,
    format_relative_past_ts, format_ts_iso, middle_truncate_filename,
};

#[component]
pub(super) fn AttachmentFilterToolbar(
    files: Signal<Vec<ContentFileView>>,
    file_filter: ReadSignal<String>,
    set_file_filter: WriteSignal<String>,
    file_kind_filter: ReadSignal<Option<AttachmentKind>>,
    set_file_kind_filter: WriteSignal<Option<AttachmentKind>>,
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
                                class:files-fpill-active=move || file_kind_filter.get().is_none()
                                on:click=move |_| set_file_kind_filter.set(None)
                            >
                                <span>"All"</span>
                                <span class="files-fpill-n tabular">{total}</span>
                            </button>
                            {(pdf_count > 0).then(|| view! {
                                <button
                                    type="button"
                                    class="files-fpill"
                                    class:files-fpill-active=move || file_kind_filter.get() == Some(AttachmentKind::Pdf)
                                    on:click=move |_| set_file_kind_filter.set(Some(AttachmentKind::Pdf))
                                >
                                    <span>"PDFs"</span>
                                    <span class="files-fpill-n tabular">{pdf_count}</span>
                                </button>
                            })}
                            {(img_count > 0).then(|| view! {
                                <button
                                    type="button"
                                    class="files-fpill"
                                    class:files-fpill-active=move || file_kind_filter.get() == Some(AttachmentKind::Image)
                                    on:click=move |_| set_file_kind_filter.set(Some(AttachmentKind::Image))
                                >
                                    <span>"Images"</span>
                                    <span class="files-fpill-n tabular">{img_count}</span>
                                </button>
                            })}
                            {(other_count > 0).then(|| view! {
                                <button
                                    type="button"
                                    class="files-fpill"
                                    class:files-fpill-active=move || file_kind_filter.get() == Some(AttachmentKind::Other)
                                    on:click=move |_| set_file_kind_filter.set(Some(AttachmentKind::Other))
                                >
                                    <span>"Other"</span>
                                    <span class="files-fpill-n tabular">{other_count}</span>
                                </button>
                            })}
                        </div>
                        <InlineFilterInput
                            value=file_filter
                            placeholder=Signal::stored("Filter filenames...".to_string())
                            aria_label=Signal::stored(
                                "Filter attached files by filename".to_string(),
                            )
                            wrap_class="files-search-wrap"
                            icon_class="files-search-icon"
                            input_class="files-search-input"
                            input_type="search"
                            show_clear_button=false
                            on_input=Callback::new(move |val| set_file_filter.set(val))
                            on_clear=Callback::new(move |()| set_file_filter.set(String::new()))
                        />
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
    file_kind_filter: ReadSignal<Option<AttachmentKind>>,
    set_file_kind_filter: WriteSignal<Option<AttachmentKind>>,
    change: RwSignal<Option<SensitiveChange>>,
    on_detach: Callback<(RecordUuid, String)>,
    can_detach: Signal<bool>,
    upload: UploadController,
    upload_input_ref: NodeRef<leptos::html::Input>,
    max_upload_label: Option<String>,
    on_preview: Callback<PreviewTarget>,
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
                    <p class="files-empty-title">"No files"</p>
                    <Show when=move || upload.can_upload()>
                        <p class="files-empty-sub">
                            {move || match max_upload_store.get_value().as_deref() {
                                Some(lbl) => format!("Drop a file here (up to {lbl})"),
                                None => "Drop a file here".to_string(),
                            }}
                        </p>
                    </Show>
                    <Show when=move || upload.can_upload()>
                        <button
                            type="button"
                            class="btn btn-primary btn-sm"
                            disabled=move || upload.upload_state.get().phase.is_busy()
                            on:click=move |_| {
                                upload.pending_replace_target.set_value(None);
                                if let Some(el) = upload_input_ref.try_get_untracked().flatten() {
                                    el.click();
                                }
                            }
                        >
                            <Icon name=IconName::Upload size=IconSize::Sm />
                            <span>"Upload file"</span>
                        </button>
                    </Show>
                </div>
            }
        >
            <Show
                when=move || !filtered_files.with(Vec::is_empty)
                fallback=move || view! {
                    <div class="flush-empty">
                        <span>"No matching files. "</span>
                        <button
                            type="button"
                            class="inline-link"
                            on:click=move |_| {
                                set_file_filter.set(String::new());
                                set_file_kind_filter.set(None);
                            }
                        >
                            "Reset"
                        </button>
                    </div>
                }
            >
                <div class="files-table">
                    <div class="files-thead" aria-hidden="true">
                        <span>"Filename"</span>
                        <span>"Added"</span>
                        <span class="files-col-right">"Size"</span>
                        <span class="files-col-right"></span>
                    </div>
                    <For
                        each=move || filtered_files.get()
                        key=|file| {
                            (
                                file.id,
                                file.revision,
                                file.sensitive,
                                file.filename.clone(),
                                file.description.clone(),
                                file.size_bytes,
                                file.archived_at,
                            )
                        }
                        children=move |file| view! {
                            <AttachmentRow
                                file=file
                                change=change
                                on_detach=on_detach
                                can_detach=can_detach
                                upload=upload
                                upload_input_ref=upload_input_ref
                                on_preview=on_preview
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
    change: RwSignal<Option<SensitiveChange>>,
    on_detach: Callback<(RecordUuid, String)>,
    can_detach: Signal<bool>,
    upload: UploadController,
    upload_input_ref: NodeRef<leptos::html::Input>,
    on_preview: Callback<PreviewTarget>,
    on_flash: Callback<FlashMessage>,
) -> impl IntoView {
    let fid = file.id;
    let row_id = format!("attachment-row-{fid}");
    let sensitive = file.sensitive;
    let archived = file.archived_at.is_some();
    let is_ref = !file.downloadable && file.external_uri.is_some();
    let version = file.version;
    let versions_href =
        ConsoleRoute::record_view(fid, RecordKind::File, DocPanel::History).to_href();
    // The page of the file has its place, who sees it and everything else.
    let details_href = ConsoleRoute::file(fid).to_href();
    let details_label = format!("Details of {}", file.filename);
    let detach_label = format!("Detach {}", file.filename);
    // The person can have other rights on the file than on the document.
    let owns_file = file.my_access.is_owner();
    let questions = Questions::of_page();
    let writes_file = file.my_access.can_write();
    let replaced = StoredValue::new(ReplaceTarget {
        id: fid,
        filename: file.filename.clone(),
        revision: file.revision,
    });
    let file_store = StoredValue::new(file.clone());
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
    let added_rel = format_relative_past_ts(file.created_at);
    let added_iso = format_ts_iso(file.created_at);
    let dl_url = build_file_download_url(fid, false, None);
    let dl_url_row_click = dl_url.clone();
    let preview_file = file.clone();
    let preview_file_row = file.clone();
    let can_preview = file.downloadable && file.preview_kind.is_some();
    let can_dl = file.downloadable;
    let is_image = file.mime_type.starts_with("image/");

    let show_replace = move || upload.can_upload() && writes_file && !archived && can_dl && !is_ref;

    view! {
        <div id=row_id class="files-row">
            <div class="files-row-main">
                <button
                    type="button"
                    class="files-row-trigger"
                    title=file.filename.clone()
                    on:click=move |_| {
                        if can_preview {
                            let _ = on_preview.try_run(PreviewTarget::new(preview_file_row.clone()));
                        } else if can_dl {
                            if let Some(w) = web_sys::window() {
                                crate::ui::report_browser_error(
                                    w.location().assign(&dl_url_row_click),
                                    "download file",
                                );
                            }
                        } else if let Some(uri) = ext_uri_row_click.as_ref()
                            && let Some(w) = web_sys::window()
                        {
                            crate::ui::copy_to_clipboard(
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
                            } else if matches!(
                                file.preview_kind,
                                Some(PreviewKind::Pdf | PreviewKind::Text)
                            )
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
                            {sensitive.then(|| view! {
                                <span class="files-row-sensitive-pill" title="Assistants have to ask before they read it">
                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                    <span>"Sensitive"</span>
                                </span>
                            })}
                            {archived.then(|| view! { <span class="archived-badge">"Archived"</span> })}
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

                    <div class="files-row-subactions">
                        <a class="files-subaction-btn" href=details_href aria-label=details_label>"Details"</a>
                        {(version > 1).then(|| view! {
                            <a class="files-subaction-btn" href=versions_href.clone()>
                                {format!("Versions (v{version})")}
                            </a>
                        })}
                        <Show when=show_replace>
                            {move || {
                                let aria_replace = format!("Replace {}", replaced.get_value().filename);
                                view! {
                                    <button
                                        type="button"
                                        class="files-subaction-btn"
                                        aria-label=aria_replace
                                        disabled=move || upload.upload_state.get().phase.is_busy()
                                        on:click=move |_| {
                                            upload.pending_replace_target.set_value(Some(replaced.get_value()));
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
                        {owns_file.then(|| view! {
                            <button
                                type="button"
                                class="files-subaction-btn"
                                disabled=move || questions.any()
                                on:click=move |_| change.set(Some(file_store.with_value(|file| SensitiveChange {
                                    id: file.id,
                                    kind: RecordKind::File,
                                    title: file.filename.clone(),
                                    revision: file.revision,
                                    sensitive: file.sensitive,
                                })))
                            >
                                <Icon name=IconName::Lock size=IconSize::Sm />
                                <span>{move || sensitive_label(change, fid, sensitive)}</span>
                            </button>
                        })}
                        <Show when=move || can_detach.get()>
                            <button
                                type="button"
                                class="files-subaction-btn"
                                aria-label=detach_label.clone()
                                disabled=move || questions.any()
                                on:click=move |_| on_detach.run(
                                    file_store.with_value(|file| (file.id, file.filename.clone())),
                                )
                            >
                                "Detach"
                            </button>
                        </Show>
                    </div>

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
                                let _ = on_preview.try_run(PreviewTarget::new(pf.clone()));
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
                                    crate::ui::copy_to_clipboard(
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
