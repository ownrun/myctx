use std::collections::BTreeSet;

use leptos::prelude::*;
use myctx_types::{DocumentSortOrder, DocumentUuid};
use myctx_wire::content::{ContentDocumentSummary, SearchMatch};

use super::bulk::BulkSelectState;
use super::model::{DocTableEntry, MAX_BULK_SELECT, build_doc_table_entries, is_archivable_row};
use crate::routes::FlashMessage;
use crate::ui::{
    Icon, IconName, IconSize, QuietCheckbox, clean_browse_snippet, format_relative_past_ts,
    format_ts_iso,
};

#[component]
pub(super) fn DocumentTable(
    items: ReadSignal<Vec<ContentDocumentSummary>>,
    result_gen: ReadSignal<u64>,
    searching: Memo<bool>,
    effective_sort: Memo<DocumentSortOrder>,
    tags: Signal<Vec<String>>,
    bulk: BulkSelectState,
    expanded_hits: ReadSignal<BTreeSet<DocumentUuid>>,
    set_expanded_hits: WriteSignal<BTreeSet<DocumentUuid>>,
    is_desktop_rail: Signal<bool>,
    on_set_sort: Callback<String>,
    on_toggle_tag: Callback<String>,
    on_open: Callback<(DocumentUuid, Option<SearchMatch>)>,
    on_flash: Callback<FlashMessage>,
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
                    {move || {
                        let count = items.get().len();
                        if count == 1 {
                            "1 document".to_string()
                        } else {
                            format!("{count} documents")
                        }
                    }}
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
            aria-label="Documents"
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
                                    "Deselect all visible documents".to_string()
                                } else {
                                    "Select all visible documents".to_string()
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
                            let _ = on_set_sort.try_run(DocumentSortOrder::Title.as_str().to_string());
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
                    class="doc-col-ver"
                    role="columnheader"
                    aria-sort=move || (effective_sort.get() == DocumentSortOrder::Version).then_some("descending")
                >
                    <button
                        type="button"
                        class="col-sort-btn"
                        class:col-sort-active=move || effective_sort.get() == DocumentSortOrder::Version
                        on:click=move |_| {
                            let _ = on_set_sort.try_run(DocumentSortOrder::Version.as_str().to_string());
                        }
                    >
                        <span>"Ver"</span>
                        <Show when=move || effective_sort.get() == DocumentSortOrder::Version>
                            <span class="col-sort-mark" aria-hidden="true">"\u{2193}"</span>
                        </Show>
                    </button>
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
                            let _ = on_set_sort.try_run(DocumentSortOrder::Expiring.as_str().to_string());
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
                            let _ = on_set_sort.try_run(DocumentSortOrder::Updated.as_str().to_string());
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
                        <DocumentRow
                            doc=*doc
                            is_search=is_search
                            tags=tags
                            bulk=bulk
                            expanded_hits=expanded_hits
                            set_expanded_hits=set_expanded_hits
                            on_toggle_tag=on_toggle_tag
                            on_open=on_open
                            on_flash=on_flash
                        />
                    }
                    .into_any(),
                }
            />
        </section>
    }
}

#[component]
fn DocumentRow(
    doc: ContentDocumentSummary,
    is_search: bool,
    tags: Signal<Vec<String>>,
    bulk: BulkSelectState,
    expanded_hits: ReadSignal<BTreeSet<DocumentUuid>>,
    set_expanded_hits: WriteSignal<BTreeSet<DocumentUuid>>,
    on_toggle_tag: Callback<String>,
    on_open: Callback<(DocumentUuid, Option<SearchMatch>)>,
    on_flash: Callback<FlashMessage>,
) -> impl IntoView {
    let id = doc.id;
    let ver = format!("v{}", doc.version);
    let is_archived = doc.archived_at.is_some();
    let archivable = is_archivable_row(&doc);
    let has_secret = doc.has_secret;
    let is_email = doc.is_email_document();
    let file_count = doc.file_count;
    let days_left = doc.days_left;
    let updated_rel = format_relative_past_ts(doc.updated_at);
    let updated_iso = format_ts_iso(doc.updated_at);
    let parsed_hits = doc.matches.unwrap_or_default();
    let has_parsed_hits = !parsed_hits.is_empty();
    let hit_total = parsed_hits.len();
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

    let snippet_view = if is_search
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

    let has_body_snippet = snippet_view.is_some();
    let expiry_info: Option<(String, &'static str)> = match days_left {
        Some(d) if d < 0 => Some(("Expired".to_string(), "exp-cue exp-cue-danger")),
        Some(0) => Some(("Today".to_string(), "exp-cue exp-cue-warn")),
        Some(d) if d <= 30 => Some((format!("{d}d"), "exp-cue exp-cue-warn")),
        Some(d) if d <= 365 => Some((format!("{d}d"), "exp-cue")),
        _ => None,
    };
    let expiry_mobile = expiry_info.clone();
    let first_hit_for_row = if has_body_snippet {
        None
    } else {
        parsed_hits.first().cloned()
    };
    let doc_space_for_mobile = doc.space.clone();
    let ver_for_mobile = ver.clone();
    let updated_for_mobile = updated_rel.clone();
    let doc_title_aria = StoredValue::new(doc.title.clone());
    let hits_store = StoredValue::new(parsed_hits);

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
                                on_toggle=Callback::new(move |()| {
                                    bulk.set_selected.update(|set| {
                                        if !set.remove(&id) {
                                            if set.len() < MAX_BULK_SELECT {
                                                set.insert(id);
                                            } else {
                                                let _ = on_flash.try_run(FlashMessage::err(format!(
                                                    "You can select up to {MAX_BULK_SELECT} documents at once."
                                                )));
                                            }
                                        }
                                    });
                                })
                            />
                        }
                        .into_any()
                    } else {
                        view! { <span class="item-select-spacer" aria-hidden="true"></span> }.into_any()
                    }}
                </div>
            </Show>

            <div class="doc-col-title" role="cell">
                <button
                    type="button"
                    class="doc-row-open-btn"
                    on:click=move |_| {
                        if bulk.select_mode.get_untracked() {
                            if archivable {
                                bulk.set_selected.update(|set| {
                                    if !set.remove(&id) && set.len() < MAX_BULK_SELECT {
                                        set.insert(id);
                                    }
                                });
                            }
                        } else {
                            let _ = on_open.try_run((id, first_hit_for_row.clone()));
                        }
                    }
                >
                    <span class="doc-row-title-line">
                        <span class="doc-row-title">{doc.title}</span>
                        {is_archived.then(|| view! {
                            <span class="archived-badge">"Archived"</span>
                        })}
                        {is_email.then(|| view! {
                            <span class="row-cue" title="Imported email" aria-label="Imported email">
                                <Icon name=IconName::Mail size=IconSize::Sm />
                            </span>
                        })}
                        {has_secret.then(|| view! {
                            <span class="row-cue" title="Contains hidden vault secrets" aria-label="Hidden vault secrets">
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
                </button>

                <Show when=move || !bulk.select_mode.get() && has_parsed_hits>
                    {move || {
                        let expanded = expanded_hits.get().contains(&id);
                        hits_store.with_value(|hits_all| {
                            let limit = if expanded { hits_all.len() } else { 3 };
                            hits_all
                                .iter()
                                .take(limit)
                                .map(|hit| {
                                    let lbl = hit.label();
                                    let excerpt = hit.excerpt().map(str::to_owned);
                                    let is_file = matches!(hit, SearchMatch::File { .. });
                                    let hit_click = hit.clone();
                                    view! {
                                        <button
                                            type="button"
                                            class="doc-match"
                                            on:click=move |_| {
                                                let _ = on_open.try_run((id, Some(hit_click.clone())));
                                            }
                                        >
                                            <Icon name=if is_file { IconName::Paperclip } else { IconName::Lock } size=IconSize::Sm />
                                            <span>
                                                {match excerpt {
                                                    Some(ex) => format!("{lbl} \u{00B7} {ex}"),
                                                    None => lbl,
                                                }}
                                            </span>
                                        </button>
                                    }
                                })
                                .collect_view()
                        })
                    }}
                    {(hit_total > 3).then(|| view! {
                        <button
                            type="button"
                            class="doc-match"
                            aria-expanded=move || if expanded_hits.get().contains(&id) { "true" } else { "false" }
                            on:click=move |_| {
                                set_expanded_hits.update(|set| {
                                    if !set.remove(&id) {
                                        set.insert(id);
                                    }
                                });
                            }
                        >
                            {move || if expanded_hits.get().contains(&id) {
                                "Show fewer matches".to_string()
                            } else {
                                format!("Show all {hit_total} matches")
                            }}
                        </button>
                    })}
                </Show>
            </div>

            <div class="doc-col-space" role="cell">
                <code class="doc-space-code">{doc.space.into_inner()}</code>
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
                                            class:doc-tag-token-active=move || tags.get().iter().any(|at| at == &tag_active)
                                            on:click=move |_| {
                                                let _ = on_toggle_tag.try_run(tag_click.clone());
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

            <div class="doc-col-ver tabular" role="cell">
                <span class="doc-ver-text">{ver}</span>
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

            <div class="doc-mobile-meta tabular" aria-hidden="true">
                <code class="doc-space-code">{doc_space_for_mobile.into_inner()}</code>
                <span class="meta-sep">"\u{00B7}"</span>
                <span>{ver_for_mobile}</span>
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
