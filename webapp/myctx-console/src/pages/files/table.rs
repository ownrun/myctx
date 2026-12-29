use leptos::prelude::*;
use myctx_console_api::search::ContentDocumentSummary;
use myctx_types::{RecordPrefix, SpaceName};

use crate::api::transfers::build_file_download_url;
use crate::components::RouteLink;
use crate::routes::ConsoleRoute;
use crate::ui::{
    EmptyState, Icon, IconName, IconSize, LoadingBox, MascotScene, NARROW_SEARCH_HINT,
    PreviewTarget, format_bytes, format_file_type_label, format_relative_past_ts, format_ts_iso,
};

#[component]
pub(super) fn FilesTable(
    items: ReadSignal<Vec<ContentDocumentSummary>>,
    loading: ReadSignal<bool>,
    loading_more: ReadSignal<bool>,
    error: ReadSignal<Option<String>>,
    next_cursor: ReadSignal<Option<String>>,
    narrow_search: ReadSignal<bool>,
    has_any_filter: Signal<bool>,
    on_clear_all: Callback<()>,
    on_navigate: Callback<ConsoleRoute>,
    on_filter_prefix: Callback<(SpaceName, RecordPrefix)>,
    on_preview: Callback<PreviewTarget>,
    on_load_more: Callback<String>,
) -> impl IntoView {
    view! {
        <Show
            when=move || !loading.get() || !items.get().is_empty()
            fallback=|| view! { <LoadingBox message="Loading files..." /> }
        >
            <Show
                when=move || !items.get().is_empty()
                fallback=move || {
                    if error.get().is_some() {
                        return view! { <span class="u-hidden"></span> }.into_any();
                    }
                    let filtered = has_any_filter.get();
                    view! {
                        <EmptyState
                            scene=if filtered { MascotScene::Search } else { MascotScene::Empty }
                            title=if filtered { "No matching files" } else { "No files yet" }
                        >
                            {filtered.then(|| view! {
                                <button
                                    type="button"
                                    class="btn"
                                    on:click=move |_| {
                                        let _ = on_clear_all.try_run(());
                                    }
                                >
                                    "Clear all"
                                </button>
                            })}
                        </EmptyState>
                    }.into_any()
                }
            >
                <section class="doc-table files-collection-table" role="table" aria-label="Files">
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
                        <div class="files-col-actions" role="columnheader" aria-label="Actions"></div>
                    </div>

                    <For
                        each=move || items.get()
                        key=|e| (e.id, e.page, e.revision, e.sensitive, e.attached_to.len())
                        children=move |entry| {
                            let file = entry.file?;
                            let fid = file.id;
                            let sensitive = file.sensitive;
                            let can_preview = file.preview_kind.is_some() && file.downloadable;
                            let dl_url = build_file_download_url(fid, false, None);
                            let preview_file = file.clone();
                            let prefix = entry.prefix;
                            let attached_to = entry.attached_to;
                            let space_filter = entry.space.clone();
                            let page = entry.page;
                            let excerpt = entry.excerpt;
                            let type_label = format_file_type_label(
                                &file.mime_type,
                                &file.filename,
                                file.downloadable,
                                file.external_uri.is_some(),
                            );
                            let size = file.size_bytes.map_or_else(|| "-".to_string(), format_bytes);
                            let added_rel = format_relative_past_ts(file.created_at);
                            let added_iso = format_ts_iso(file.created_at);
                            let name = file.filename.clone();
                            let fname_aria = file.filename.clone();
                            let fname_dl_aria = file.filename.clone();
                            Some(view! {
                                <div class="doc-table-row files-lib-grid" role="row">
                                    <div class="doc-col-title" role="cell">
                                        <div class="files-title-cell">
                                            <div class="doc-row-title-line">
                                                <RouteLink
                                                    route=ConsoleRoute::file(fid)
                                                    on_navigate=on_navigate
                                                    class="doc-row-title files-name-link"
                                                >
                                                    {name}
                                                </RouteLink>
                                                {sensitive.then(|| view! {
                                                    <span class="files-sensitive-pill" title="Assistants have to ask before they read it">
                                                        <Icon name=IconName::Lock size=IconSize::Sm />
                                                        <span>"Sensitive"</span>
                                                    </span>
                                                })}
                                            </div>

                                            {(!prefix.as_str().is_empty() || !attached_to.is_empty()).then(|| view! {
                                                <div class="files-row-where">
                                                    {(!prefix.as_str().is_empty()).then(|| {
                                                        let name = prefix.as_str().to_string();
                                                        let title = format!("Show files in {name}");
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="files-prefix-btn"
                                                                title=title
                                                                on:click=move |_| {
                                                                    let _ = on_filter_prefix.try_run((space_filter.clone(), prefix.clone()));
                                                                }
                                                            >
                                                                {name}
                                                            </button>
                                                        }
                                                    })}
                                                    {attached_to.into_iter().map(|doc| view! {
                                                        <RouteLink
                                                            route=ConsoleRoute::document(doc.id)
                                                            on_navigate=on_navigate
                                                            class="files-parent-link"
                                                        >
                                                            <Icon name=IconName::FileText size=IconSize::Sm />
                                                            <span>{doc.title}</span>
                                                            {doc.archived_at.map(|_| view! { <span class="archived-badge">"Archived"</span> })}
                                                        </RouteLink>
                                                    }).collect_view()}
                                                </div>
                                            })}

                                            {page.map(|p| {
                                                let text = match excerpt.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                                                    Some(ex) => format!("Page {p} \u{00B7} {ex}"),
                                                    None => format!("Page {p}"),
                                                };
                                                view! { <span class="files-page-excerpt">{text}</span> }
                                            })}
                                        </div>
                                    </div>

                                    <div class="doc-col-space" role="cell">
                                        <code class="doc-space-code">{entry.space.into_inner()}</code>
                                    </div>

                                    <div class="files-col-type" role="cell">
                                        <span class="doc-tag-token files-type-token" title=file.mime_type>{type_label}</span>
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
                                                        let _ = on_preview.try_run(
                                                            PreviewTarget::new(pf.clone()).with_page(page),
                                                        );
                                                    }
                                                >
                                                    <Icon name=IconName::Eye size=IconSize::Sm />
                                                </button>
                                            }
                                        })}
                                        {if file.downloadable {
                                            view! {
                                                <a
                                                    class="icon-btn"
                                                    href=dl_url
                                                    download=file.filename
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
                            })
                        }
                    />
                </section>

                <div class="files-table-footer">
                    <span class="hint tabular" role="status">
                        {move || {
                            let n = items.get().len();
                            if loading.get() || loading_more.get() {
                                "Updating...".to_string()
                            } else if n == 1 {
                                "1 file".to_string()
                            } else {
                                format!("{n} files")
                            }
                        }}
                    </span>
                    {move || narrow_search.get().then(|| view! {
                        <span class="hint">{NARROW_SEARCH_HINT}</span>
                    })}
                    {move || next_cursor.get().map(|cursor| view! {
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=move || loading_more.get()
                            on:click=move |_| {
                                let _ = on_load_more.try_run(cursor.clone());
                            }
                        >
                            {move || if loading_more.get() { "Loading..." } else { "Load more" }}
                        </button>
                    })}
                </div>
            </Show>
        </Show>
    }
}
