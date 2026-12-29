use leptos::prelude::*;
use myctx_console_api::search::ContentDocumentSummary;
use myctx_types::{
    DocumentSortOrder, MAX_BULK_ARCHIVE_IDS, RecordKind, RecordPrefix, RecordUuid, SpaceName,
};

use super::bulk::BulkSelectState;
use super::model::{DocTableEntry, build_doc_table_entries, count_label, is_archivable_row};
use crate::api::transfers::build_file_download_url;
use crate::components::RouteLink;
use crate::routes::{ConsoleRoute, FlashMessage, ListFilter};
use crate::ui::{
    Icon, IconName, IconSize, PreviewTarget, QuietCheckbox, clean_browse_snippet, format_bytes,
    format_file_type_label, format_place, format_relative_past_ts, format_ts_iso,
};

/// What a click in a row does.
#[derive(Clone, Copy)]
pub(super) struct RowActions {
    pub on_open: Callback<(RecordUuid, RecordKind)>,
    pub on_navigate: Callback<ConsoleRoute>,
    pub on_prefix: Callback<(SpaceName, RecordPrefix)>,
    pub on_toggle_tag: Callback<String>,
    pub on_preview: Callback<PreviewTarget>,
    pub on_flash: Callback<FlashMessage>,
}

#[component]
pub(super) fn RecordTable(
    items: ReadSignal<Vec<ContentDocumentSummary>>,
    result_gen: ReadSignal<u64>,
    searching: Memo<bool>,
    effective_sort: Memo<DocumentSortOrder>,
    filter: Signal<ListFilter>,
    bulk: BulkSelectState,
    is_desktop_rail: Signal<bool>,
    on_set_sort: Callback<DocumentSortOrder>,
    actions: RowActions,
) -> impl IntoView {
    let table_entries = Signal::derive(move || {
        let is_search = searching.get();
        let cur_sort = effective_sort.get();
        let cur_gen = if is_search { result_gen.get() } else { 0 };
        let now_ms = js_sys::Date::now();
        build_doc_table_entries(items.get(), cur_sort, is_search, cur_gen, now_ms)
    });

    view! {
        <Show when=move || !bulk.select_mode.get() && !bulk.archivable_ids.get().is_empty() && is_desktop_rail.get()>
            <div class="doc-table-bar">
                <span class="doc-table-bar-count tabular">
                    {move || count_label(filter.with(|now| now.kind), items.with(Vec::len))}
                </span>
                <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    disabled=move || bulk.bulk_busy.get()
                    on:click=move |_| bulk.set_select_mode.set(true)
                >
                    "Select"
                </button>
            </div>
        </Show>

        <section
            class="doc-table"
            class:doc-table-selecting=move || bulk.select_mode.get()
            role="table"
            aria-label="Documents and files"
        >
            <div class="doc-table-head" role="row">
                <Show when=move || bulk.select_mode.get()>
                    <div class="doc-col-select" role="columnheader">
                        <QuietCheckbox
                            checked=bulk.all_archivable_selected
                            indeterminate=Signal::derive(move || {
                                !bulk.selected.get().is_empty()
                                    && !bulk.all_archivable_selected.get()
                            })
                            aria_label=Signal::derive(move || {
                                if bulk.all_archivable_selected.get() {
                                    "Deselect all visible records".to_string()
                                } else {
                                    "Select all visible records".to_string()
                                }
                            })
                            disabled=Signal::derive(move || {
                                bulk.bulk_busy.get() || bulk.archivable_ids.get().is_empty()
                            })
                            on_toggle=Callback::new(move |()| {
                                if bulk.all_archivable_selected.get_untracked() {
                                    bulk.clear_selected();
                                } else {
                                    bulk.select_all_visible();
                                }
                            })
                        />
                    </div>
                </Show>
                <div
                    class="doc-col-title"
                    role="columnheader"
                    aria-sort=move || (effective_sort.get() == DocumentSortOrder::Title).then_some("ascending")
                >
                    <button
                        type="button"
                        class="col-sort-btn"
                        class:col-sort-active=move || effective_sort.get() == DocumentSortOrder::Title
                        on:click=move |_| {
                            let _ = on_set_sort.try_run(DocumentSortOrder::Title);
                        }
                    >
                        <span>"Title"</span>
                        <Show when=move || effective_sort.get() == DocumentSortOrder::Title>
                            <span class="col-sort-mark" aria-hidden="true">"A-Z"</span>
                        </Show>
                    </button>
                </div>
                <div class="doc-col-space" role="columnheader">
                    <span class="col-static-label">"Space"</span>
                </div>
                <div class="doc-col-tags" role="columnheader">
                    <span class="col-static-label">"Tags"</span>
                </div>
                <div
                    class="doc-col-expiry"
                    role="columnheader"
                    aria-sort=move || (effective_sort.get() == DocumentSortOrder::Expiring).then_some("ascending")
                >
                    <button
                        type="button"
                        class="col-sort-btn"
                        class:col-sort-active=move || effective_sort.get() == DocumentSortOrder::Expiring
                        on:click=move |_| {
                            let _ = on_set_sort.try_run(DocumentSortOrder::Expiring);
                        }
                    >
                        <span>"Expiry"</span>
                        <Show when=move || effective_sort.get() == DocumentSortOrder::Expiring>
                            <span class="col-sort-mark" aria-hidden="true">"\u{2191}"</span>
                        </Show>
                    </button>
                </div>
                <div
                    class="doc-col-updated"
                    role="columnheader"
                    aria-sort=move || (effective_sort.get() == DocumentSortOrder::Updated).then_some("descending")
                >
                    <button
                        type="button"
                        class="col-sort-btn col-sort-right"
                        class:col-sort-active=move || effective_sort.get() == DocumentSortOrder::Updated
                        on:click=move |_| {
                            let _ = on_set_sort.try_run(DocumentSortOrder::Updated);
                        }
                    >
                        <span>"Updated"</span>
                        <Show when=move || effective_sort.get() == DocumentSortOrder::Updated>
                            <span class="col-sort-mark" aria-hidden="true">"\u{2193}"</span>
                        </Show>
                    </button>
                </div>
            </div>

            <For
                each=move || table_entries.get()
                key=DocTableEntry::key
                children=move |entry| match entry {
                    DocTableEntry::Group(label) => {
                        view! { <div class="doc-table-group-row">{label}</div> }.into_any()
                    }
                    DocTableEntry::Doc { doc, is_search, .. } => view! {
                        <RecordRow doc=*doc is_search=is_search filter=filter bulk=bulk actions=actions />
                    }
                    .into_any(),
                }
            />
        </section>
    }
}

#[component]
fn RecordRow(
    doc: ContentDocumentSummary,
    is_search: bool,
    filter: Signal<ListFilter>,
    bulk: BulkSelectState,
    actions: RowActions,
) -> impl IntoView {
    let id = doc.id;
    let kind = doc.kind;
    let is_file = kind == RecordKind::File;
    let title = match doc.page {
        Some(page) => format!("{} \u{00B7} p. {page}", doc.title),
        None => doc.title.clone(),
    };
    let is_archived = doc.archived_at.is_some();
    let archivable = is_archivable_row(&doc);
    let sensitive = doc.sensitive;
    let is_email = doc.is_email_document();
    let file_count = doc.file_count;
    let days_left = doc.days_left;
    let updated_rel = format_relative_past_ts(doc.updated_at);
    let updated_iso = format_ts_iso(doc.updated_at);
    let space_lower = doc.space.to_ascii_lowercase();
    let clean_tags: Vec<String> = doc
        .tags
        .iter()
        .filter(|t| {
            let tl = t.to_ascii_lowercase();
            tl != space_lower && !(is_email && tl == "email")
        })
        .cloned()
        .collect();
    let visible_tags: Vec<String> = clean_tags.iter().take(3).cloned().collect();
    let mobile_tags: Vec<String> = visible_tags.iter().take(2).cloned().collect();
    let extra_tags = clean_tags.len().saturating_sub(visible_tags.len());

    let snippet_view = if let Some(excerpt) = doc.excerpt {
        Some(view! { <span class="doc-row-snippet">{excerpt}</span> }.into_any())
    } else if is_search
        && let Some(segs) = doc.snippet_segments
        && !segs.is_empty()
    {
        Some(
            view! {
                <span class="doc-row-snippet">
                    {segs
                        .into_iter()
                        .map(|seg| {
                            if seg.highlight {
                                view! { <mark class="search-hit">{seg.text}</mark> }.into_any()
                            } else {
                                view! { <span>{seg.text}</span> }.into_any()
                            }
                        })
                        .collect_view()}
                </span>
            }
            .into_any(),
        )
    } else if !doc.snippet.trim().is_empty() {
        let cleaned = clean_browse_snippet(&doc.snippet);
        Some(view! { <span class="doc-row-snippet">{cleaned}</span> }.into_any())
    } else {
        None
    };

    let expiry_info: Option<(String, &'static str)> = match days_left {
        Some(d) if d < 0 => Some(("Expired".to_string(), "exp-cue exp-cue-danger")),
        Some(0) => Some(("Today".to_string(), "exp-cue exp-cue-warn")),
        Some(d) if d <= 30 => Some((format!("{d}d"), "exp-cue exp-cue-warn")),
        Some(d) if d <= 365 => Some((format!("{d}d"), "exp-cue")),
        _ => None,
    };
    let expiry_mobile = expiry_info.clone();
    let place = format_place(&doc.space, &doc.prefix);
    let prefix = (!doc.prefix.is_empty()).then(|| (doc.space.clone(), doc.prefix.clone()));
    let page = doc.page;
    let file_facts = doc.file.as_ref().map(|file| {
        let linked = file.external_uri.is_some();
        let label =
            format_file_type_label(&file.mime_type, &file.filename, file.downloadable, linked);
        match file.size_bytes {
            Some(size) => format!("{label}, {}", format_bytes(size)),
            None => label,
        }
    });
    let has_place = prefix.is_some() || file_facts.is_some() || !doc.attached_to.is_empty();
    let toggle_selected = move || {
        if bulk.bulk_busy.get_untracked() {
            return;
        }
        bulk.set_selected.update(|set| {
            if set.remove(&id) {
                return;
            }
            if set.len() < MAX_BULK_ARCHIVE_IDS {
                set.insert(id);
            } else {
                let _ = actions.on_flash.try_run(FlashMessage::err(format!(
                    "You can select up to {MAX_BULK_ARCHIVE_IDS} records at once."
                )));
            }
        });
    };
    let updated_for_mobile = updated_rel.clone();
    let doc_title_aria = StoredValue::new(doc.title.clone());

    view! {
        <div
            class="doc-table-row"
            class:doc-table-row-checked=move || bulk.select_mode.get() && bulk.selected.get().contains(&id)
            role="row"
        >
            <Show when=move || bulk.select_mode.get()>
                <div class="doc-col-select" role="cell">
                    {if archivable {
                        let aria_label = format!("Select {}", doc_title_aria.get_value());
                        view! {
                            <QuietCheckbox
                                checked=Signal::derive(move || bulk.selected.get().contains(&id))
                                aria_label=Signal::stored(aria_label)
                                disabled=bulk.bulk_busy
                                on_toggle=Callback::new(move |()| toggle_selected())
                            />
                        }
                        .into_any()
                    } else {
                        view! { <span class="item-select-spacer" aria-hidden="true"></span> }.into_any()
                    }}
                </div>
            </Show>

            <div class="doc-col-title" role="cell">
                <div class="doc-row-copy">
                    <span class="doc-row-title-line">
                        {is_file.then(|| view! {
                            <span class="row-cue" title="File" aria-label="File">
                                <Icon name=IconName::Paperclip size=IconSize::Sm />
                            </span>
                        })}
                        <RouteLink
                            route=ConsoleRoute::record(id, kind)
                            on_navigate=Callback::new(move |_| {
                                if !bulk.select_mode.get_untracked() {
                                    let _ = actions.on_open.try_run((id, kind));
                                } else if archivable {
                                    toggle_selected();
                                }
                            })
                            class="doc-row-title doc-row-link"
                        >
                            {title}
                        </RouteLink>
                        {is_archived.then(|| view! {
                            <span class="archived-badge">"Archived"</span>
                        })}
                        {is_email.then(|| view! {
                            <span class="row-cue" title="Imported email" aria-label="Imported email">
                                <Icon name=IconName::Mail size=IconSize::Sm />
                            </span>
                        })}
                        {sensitive.then(|| view! {
                            <span class="row-cue" title="Sensitive" aria-label="Sensitive">
                                <Icon name=IconName::Lock size=IconSize::Sm />
                            </span>
                        })}
                        {(file_count > 0).then(|| view! {
                            <span class="row-cue" title=format!("{file_count} attached file(s)") aria-label="Has attachments">
                                <Icon name=IconName::Paperclip size=IconSize::Sm />
                            </span>
                        })}
                    </span>
                    {snippet_view}
                    {has_place.then(|| view! {
                        <div class="doc-row-where">
                            {prefix.map(|(space, prefix)| {
                                let label = prefix.to_string();
                                view! {
                                    <button
                                        type="button"
                                        class="doc-row-prefix"
                                        title=format!("Show what is in {label}")
                                        on:click=move |_| {
                                            let _ = actions.on_prefix.try_run((space.clone(), prefix.clone()));
                                        }
                                    >
                                        {label.clone()}
                                    </button>
                                }
                            })}
                            {file_facts.map(|facts| view! { <span class="tabular">{facts}</span> })}
                            {doc.attached_to.into_iter().map(|on| view! {
                                <RouteLink
                                    route=ConsoleRoute::document(on.id)
                                    on_navigate=actions.on_navigate
                                    class="doc-row-parent"
                                >
                                    <Icon name=IconName::FileText size=IconSize::Sm />
                                    <span>{on.title}</span>
                                    {on.archived_at.map(|_| view! { <span class="archived-badge">"Archived"</span> })}
                                </RouteLink>
                            }).collect_view()}
                        </div>
                    })}
                </div>
                {doc.file.filter(|file| file.downloadable).map(|file| {
                    let name = file.filename.clone();
                    let href = build_file_download_url(file.id, false, None);
                    let preview = file
                        .preview_kind
                        .is_some()
                        .then(|| PreviewTarget::new(file).with_page(page));
                    view! {
                        <div class="doc-row-actions">
                            {preview.map(|target| view! {
                                <button
                                    type="button"
                                    class="icon-btn"
                                    title="Preview"
                                    aria-label=format!("Preview {name}")
                                    on:click=move |_| {
                                        let _ = actions.on_preview.try_run(target.clone());
                                    }
                                >
                                    <Icon name=IconName::Eye size=IconSize::Sm />
                                </button>
                            })}
                            <a
                                class="icon-btn"
                                href=href
                                download=name.clone()
                                title="Download"
                                aria-label=format!("Download {name}")
                            >
                                <Icon name=IconName::Download size=IconSize::Sm />
                            </a>
                        </div>
                    }
                })}
            </div>

            <div class="doc-col-space" role="cell">
                <code class="doc-space-code" title=place.clone()>{doc.space.into_inner()}</code>
            </div>

            <div class="doc-col-tags" role="cell">
                {if !visible_tags.is_empty() {
                    view! {
                        <div class="doc-row-tags">
                            {visible_tags
                                .into_iter()
                                .map(|t| {
                                    let tag_active = t.clone();
                                    let tag_click = t.clone();
                                    view! {
                                        <button
                                            type="button"
                                            class="doc-tag-token"
                                            class:doc-tag-token-active=move || filter.with(|now| now.tags.contains(&tag_active))
                                            on:click=move |_| {
                                                let _ = actions.on_toggle_tag.try_run(tag_click.clone());
                                            }
                                        >
                                            {format!("#{t}")}
                                        </button>
                                    }
                                })
                                .collect_view()}
                            {(extra_tags > 0).then(|| view! {
                                <span class="tag-overflow tabular">{format!("+{extra_tags}")}</span>
                            })}
                        </div>
                    }
                    .into_any()
                } else {
                    view! { <span class="doc-cell-empty" aria-hidden="true">"\u{2014}"</span> }.into_any()
                }}
            </div>

            <div class="doc-col-expiry tabular" role="cell">
                {match expiry_info {
                    Some((lbl, cls)) => view! { <span class=cls>{lbl}</span> }.into_any(),
                    None => view! { <span class="doc-cell-empty" aria-hidden="true">"\u{2014}"</span> }.into_any(),
                }}
            </div>

            <div class="doc-col-updated tabular" role="cell">
                <span class="doc-updated-text" title=updated_iso>{updated_rel}</span>
            </div>

            <div class="doc-mobile-meta tabular" role="cell">
                <code class="doc-space-code">{place}</code>
                {expiry_mobile.map(|(lbl, cls)| view! {
                    <span class="meta-sep">"\u{00B7}"</span>
                    <span class=cls>{lbl}</span>
                })}
                <span class="meta-sep">"\u{00B7}"</span>
                <span>{updated_for_mobile}</span>
                {(!mobile_tags.is_empty()).then(|| view! {
                    <span class="meta-sep">"\u{00B7}"</span>
                    <span class="doc-mobile-tags">
                        {mobile_tags
                            .into_iter()
                            .map(|t| view! { <span class="doc-mobile-tag">{format!("#{t}")}</span> })
                            .collect_view()}
                    </span>
                })}
            </div>
        </div>
    }
}
