use leptos::ev;
use leptos::prelude::*;
use myctx_ui::{Icon, IconName, IconSize, LoadingBox, QuietCheckbox, format_relative_past};
use myctx_wire::sources::{EmailFeedHitView, EmailImportStatusWire, SourceKindWire, SyncModeWire};

use super::model::{
    FeedListEntry, FeedRouteParams, MAX_BATCH_SELECT, build_feed_list_entries_with, chain_count,
    feed_date_group_label, feed_table_group_label, hit_key, hit_sender_label, is_batch_selectable,
    is_email_chain,
};
use super::state::FeedState;
use super::toolbar::{
    FeedActiveChips, FeedBatchBar, FeedMobileFilterbar, FeedToolbarMenus, FeedWarningsAndError,
};
use crate::routes::FeedStatusFilter;

#[component]
pub(super) fn FeedListPane(
    state: FeedState,
    menus: FeedToolbarMenus,
    is_desktop_rail: Signal<bool>,
) -> impl IntoView {
    let table_entries = Signal::derive(move || {
        build_feed_list_entries_with(state.visible_messages.get(), |date| {
            feed_table_group_label(feed_date_group_label(date))
        })
    });
    let split_entries = Signal::derive(move || {
        build_feed_list_entries_with(state.visible_messages.get(), feed_date_group_label)
    });
    let has_paperless_src = Signal::derive(move || {
        state
            .sources
            .get()
            .iter()
            .any(|s| s.kind.eq_ignore_ascii_case("paperless"))
    });

    view! {
        <section
            class=move || {
                if state.is_split_active.get() {
                    "feed-split-list"
                } else {
                    "collection-canvas"
                }
            }
            class:feed-pane-hidden=move || !state.is_split_active.get() && state.selected_key.get().is_some()
            aria-label="Live emails"
        >
            <FeedMobileFilterbar state=state menus=menus is_desktop_rail=is_desktop_rail />
            <FeedBatchBar state=state />
            <Show when=move || !state.is_split_active.get()>
                <FeedActiveChips state=state menus=menus />
                <FeedWarningsAndError state=state />
            </Show>

            <Show
                when=move || !(state.loading.get() && state.visible_messages.with(Vec::is_empty))
                fallback=|| view! { <LoadingBox message="Loading live mailboxes..." /> }
            >
                <Show
                    when=move || !state.visible_messages.with(Vec::is_empty)
                    fallback=move || view! { <FeedEmptyState state=state menus=menus /> }
                >
                    <Show
                        when=move || !state.is_split_active.get()
                        fallback=move || view! {
                            <div class="feed-split-list-scroll">
                                <For
                                    each=move || split_entries.get()
                                    key=FeedListEntry::key
                                    children=move |entry| match entry {
                                        FeedListEntry::Group(grp, _) => view! {
                                            <div class="feed-split-group-label" role="presentation">{grp}</div>
                                        }
                                        .into_any(),
                                        FeedListEntry::Hit(hit) => view! {
                                            <FeedSplitRow state=state hit=*hit />
                                        }
                                        .into_any(),
                                    }
                                />
                                {move || (state.has_more.get() && state.next_before.get().is_some()).then(|| view! {
                                    <div class="feed-load-more">
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            disabled=move || state.loading_more.get()
                                            on:click=move |_| state.fetch_feed(false, true)
                                        >
                                            {move || if state.loading_more.get() { "Loading older messages..." } else { "Load older messages" }}
                                        </button>
                                    </div>
                                })}
                            </div>
                        }
                    >
                        <div
                            class="feed-table"
                            class:feed-table-selecting=move || state.select_mode.get()
                            role="table"
                            aria-label="Live emails"
                        >
                            <div class="feed-table-head" role="row">
                                <Show when=move || state.select_mode.get()>
                                    <span role="columnheader" aria-label="Select"></span>
                                </Show>
                                <span role="columnheader">
                                    {move || if has_paperless_src.get() { "Source / Title" } else { "Sender / Subject" }}
                                </span>
                                <span role="columnheader">
                                    {move || if has_paperless_src.get() { "Connector" } else { "Mailbox" }}
                                </span>
                                <span role="columnheader">"Attach"</span>
                                <span class="feed-col-right" role="columnheader">"Date"</span>
                            </div>
                            <For
                                each=move || table_entries.get()
                                key=FeedListEntry::key
                                children=move |entry| match entry {
                                    FeedListEntry::Group(grp, _) => view! {
                                        <div class="doc-group-label" role="presentation">{grp}</div>
                                    }
                                    .into_any(),
                                    FeedListEntry::Hit(hit) => view! {
                                        <FeedTableRow state=state hit=*hit />
                                    }
                                    .into_any(),
                                }
                            />
                            {move || (state.has_more.get() && state.next_before.get().is_some()).then(|| view! {
                                <div class="feed-load-more">
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=move || state.loading_more.get()
                                        on:click=move |_| state.fetch_feed(false, true)
                                    >
                                        {move || if state.loading_more.get() { "Loading older messages..." } else { "Load older messages" }}
                                    </button>
                                </div>
                            })}
                        </div>
                    </Show>
                </Show>
            </Show>
        </section>
    }
}

#[component]
fn FeedEmptyState(state: FeedState, menus: FeedToolbarMenus) -> impl IntoView {
    view! {
        {move || {
            let wrap_cls = if state.is_split_active.get() {
                "feed-split-empty"
            } else {
                "flush-empty-action"
            };
            let search_q = state
                .route_query
                .get()
                .unwrap_or_default()
                .trim()
                .to_string();
            let att_only = state.has_attachments_only.get();
            let cur_status = state.status_filter.get();
            let imported_count = state.status_counts.get().imported;
            let active_auto_sources: Vec<String> = state
                .sources
                .get()
                .into_iter()
                .filter(|s| {
                    s.enabled
                        && !s.is_paperless()
                        && s.sync_mode == SyncModeWire::Auto
                        && state
                            .selected_source_id
                            .get()
                            .is_none_or(|id| id == s.id)
                })
                .map(|s| s.name)
                .collect();
            let has_auto = !active_auto_sources.is_empty();
            let (heading, body) = if !search_q.is_empty() {
                (
                    "No matching emails".to_string(),
                    format!("No live headers matched \"{search_q}\"."),
                )
            } else if att_only {
                (
                    "No emails with attachments".to_string(),
                    "Clear the attachments filter to see all messages.".to_string(),
                )
            } else {
                match cur_status {
                    FeedStatusFilter::New => {
                        if has_auto && imported_count > 0 {
                            let names = active_auto_sources.join(", ");
                            let noun = if imported_count == 1 {
                                "email was"
                            } else {
                                "emails were"
                            };
                            let verb = if active_auto_sources.len() == 1 {
                                "uses"
                            } else {
                                "use"
                            };
                            (
                                "Auto-imported to Documents".to_string(),
                                format!(
                                    "{imported_count} recent {noun} auto-imported ({names} {verb} Auto-import). Switch to Triage in Feed to review new emails first."
                                ),
                            )
                        } else if imported_count > 0 {
                            (
                                "All caught up".to_string(),
                                format!(
                                    "No unreviewed emails left ({imported_count} already imported)."
                                ),
                            )
                        } else {
                            (
                                "All caught up".to_string(),
                                "No new messages waiting for review.".to_string(),
                            )
                        }
                    }
                    FeedStatusFilter::Imported => (
                        "No imported emails in this window".to_string(),
                        "Messages you import appear in both your spaces and this view.".to_string(),
                    ),
                    FeedStatusFilter::Dismissed => (
                        "No skipped emails".to_string(),
                        "Messages you skip stay out of New and can be restored anytime."
                            .to_string(),
                    ),
                    FeedStatusFilter::All => (
                        "No recent messages".to_string(),
                        "Try refreshing or selecting another mailbox.".to_string(),
                    ),
                }
            };
            let show_clear = !search_q.is_empty() || menus.has_removable_chips.get();
            view! {
                <div class=wrap_cls>
                    <div class="flush-empty-copy">
                        <strong>{heading}</strong>
                        <p>{body}</p>
                    </div>
                    {if show_clear {
                        view! {
                            <button
                                type="button"
                                class="btn btn-sm"
                                on:click=move |_| state.clear_all_filters()
                            >
                                "Clear all"
                            </button>
                        }
                        .into_any()
                    } else if cur_status == FeedStatusFilter::New && imported_count > 0 {
                        view! {
                            <div class="flush-empty-actions">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| {
                                        let _ = state.on_update_route.try_run(FeedRouteParams {
                                            source: state.selected_source_id.get_untracked(),
                                            status: FeedStatusFilter::Imported,
                                            query: state.route_query.get_untracked(),
                                            link: state.route_link_id.get_untracked(),
                                        });
                                    }
                                >
                                    {format!("View Imported ({imported_count})")}
                                </button>
                                {has_auto.then(|| view! {
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| {
                                            let _ = state.on_open_sources_settings.try_run(());
                                        }
                                    >
                                        "Connectors"
                                    </button>
                                })}
                            </div>
                        }
                        .into_any()
                    } else {
                        ().into_any()
                    }}
                </div>
            }
        }}
    }
}

#[component]
fn FeedTableRow(state: FeedState, hit: EmailFeedHitView) -> impl IntoView {
    let key = hit_key(&hit);
    let key_check = key.clone();
    let key_row_chk = key.clone();
    let key_busy = key.clone();
    let key_toggle = key;
    let selectable = is_batch_selectable(&hit);
    let can_hover_act = hit.import_status == EmailImportStatusWire::New;
    let hit_hover_imp = hit.clone();
    let hit_hover_skip = hit.clone();
    let c_count = chain_count(&hit);
    let sender = hit_sender_label(&hit);
    let subject = if hit.subject.trim().is_empty() {
        "(No subject)".to_string()
    } else {
        hit.subject.clone()
    };
    let is_triaged = hit.import_status != EmailImportStatusWire::New;
    let status_label = match hit.import_status {
        EmailImportStatusWire::Imported => Some("Imported"),
        EmailImportStatusWire::Dismissed => Some("Skipped"),
        EmailImportStatusWire::Archived => Some("Archived"),
        EmailImportStatusWire::New => None,
    };
    let time_label = hit
        .date
        .as_deref()
        .map(|d| format_relative_past(Some(d), d))
        .unwrap_or_else(|| "-".to_string());
    let date_title = hit.date.clone().unwrap_or_default();
    let is_pl = hit.kind == SourceKindWire::Paperless;
    let src_name = hit.source_name.clone();
    let src_name_col = hit.source_name.clone();
    let has_att = hit.has_attachments;
    let subject_aria = format!("Select {subject}");
    let hit_select = hit;

    view! {
        <div
            class="feed-table-row"
            class:feed-table-row-muted=is_triaged
            class:feed-table-row-checked=move || state.batch_keys.get().contains(&key_row_chk)
            role="row"
        >
            <Show when=move || state.select_mode.get()>
                {
                    let key_check = key_check.clone();
                    let key_change = key_check.clone();
                    let aria_lbl = subject_aria.clone();
                    view! {
                        <div class="feed-cell-check" role="cell">
                            {selectable.then(|| view! {
                                <QuietCheckbox
                                    checked=Signal::derive(move || state.batch_keys.get().contains(&key_check))
                                    aria_label=aria_lbl
                                    disabled=state.batch_busy
                                    on_toggle=Callback::new(move |()| {
                                        state.set_batch_keys.update(|set| {
                                            if !set.remove(&key_change) && set.len() < MAX_BATCH_SELECT {
                                                set.insert(key_change.clone());
                                            }
                                        });
                                    })
                                />
                            })}
                        </div>
                    }
                }
            </Show>
            <button
                type="button"
                class="feed-row-trigger"
                on:click=move |_| {
                    if state.select_mode.get_untracked() && selectable {
                        state.set_batch_keys.update(|set| {
                            if !set.remove(&key_toggle) && set.len() < MAX_BATCH_SELECT {
                                set.insert(key_toggle.clone());
                            }
                        });
                    } else {
                        state.select_hit(hit_select.clone());
                    }
                }
            >
                <span class="feed-cell-main">
                    <span class="feed-main-top">
                        <span class="feed-sender-wrap">
                            <span class="feed-sender-text">{sender}</span>
                            {(c_count >= 2).then(|| view! {
                                <span class="feed-thread-count tabular">{format!("({c_count})")}</span>
                            })}
                        </span>
                        <span class="feed-subject-text">{subject}</span>
                    </span>
                    <span class="feed-mobile-meta">
                        {is_pl.then(|| view! {
                            <span class="feed-attach-inline" aria-hidden="true">
                                <Icon name=IconName::FileText size=IconSize::Sm />
                            </span>
                        })}
                        <span>{src_name}</span>
                        {if is_pl {
                            view! {
                                <>
                                    <span aria-hidden="true">"\u{00B7}"</span>
                                    <span>"PDF"</span>
                                </>
                            }
                            .into_any()
                        } else if has_att {
                            view! {
                                <>
                                    <span aria-hidden="true">"\u{00B7}"</span>
                                    <span class="feed-attach-inline">
                                        <Icon name=IconName::Paperclip size=IconSize::Sm />
                                    </span>
                                </>
                            }
                            .into_any()
                        } else {
                            ().into_any()
                        }}
                        {status_label.map(|lbl| view! {
                            <>
                                <span aria-hidden="true">"\u{00B7}"</span>
                                <span>{lbl}</span>
                            </>
                        })}
                    </span>
                </span>
                <span class="feed-cell-mailbox">{src_name_col}</span>
                <span class="feed-cell-attach">
                    {if is_pl {
                        view! {
                            <span class="feed-attach-inline" title="Paperless-ngx PDF">
                                <Icon name=IconName::FileText size=IconSize::Sm />
                                <span>"PDF"</span>
                            </span>
                        }
                        .into_any()
                    } else if has_att {
                        view! {
                            <span class="feed-attach-inline" title="Has attachments">
                                <Icon name=IconName::Paperclip size=IconSize::Sm />
                                <span>"Files"</span>
                            </span>
                        }
                        .into_any()
                    } else {
                        view! { <span class="feed-attach-none">"-"</span> }.into_any()
                    }}
                </span>
            </button>
            <div class="feed-cell-end tabular" role="cell">
                <span class="feed-date-label" title=date_title>
                    {match status_label {
                        Some(lbl) => view! { <span class="feed-status-quiet">{lbl}</span> }.into_any(),
                        None => view! { <span>{time_label}</span> }.into_any(),
                    }}
                </span>
                {can_hover_act.then(|| {
                    let k_row = key_busy;
                    let h_imp = hit_hover_imp;
                    let h_skip = hit_hover_skip;
                    move || {
                        (!state.select_mode.get()).then(|| {
                            let k_imp = k_row.clone();
                            let k_lbl = k_row.clone();
                            let k_skip = k_row.clone();
                            let h_imp_click = h_imp.clone();
                            let h_skip_click = h_skip.clone();
                            view! {
                                <div class="feed-hover-actions">
                                    <button
                                        type="button"
                                        class="btn btn-primary btn-compact"
                                        disabled=move || {
                                            state.batch_busy.get()
                                                || state.row_busy_key.get().as_ref() == Some(&k_imp)
                                        }
                                        on:click=move |ev: ev::MouseEvent| {
                                            ev.stop_propagation();
                                            state.run_import(h_imp_click.clone(), false, false);
                                        }
                                    >
                                        {move || {
                                            if state.row_busy_key.get().as_ref() == Some(&k_lbl) {
                                                "..."
                                            } else {
                                                "Import"
                                            }
                                        }}
                                    </button>
                                    <button
                                        type="button"
                                        class="btn btn-compact"
                                        disabled=move || {
                                            state.batch_busy.get()
                                                || state.row_busy_key.get().as_ref() == Some(&k_skip)
                                        }
                                        on:click=move |ev: ev::MouseEvent| {
                                            ev.stop_propagation();
                                            state.run_dismiss(h_skip_click.clone(), false);
                                        }
                                    >
                                        "Skip"
                                    </button>
                                </div>
                            }
                        })
                    }
                })}
            </div>
        </div>
    }
}

#[component]
fn FeedSplitRow(state: FeedState, hit: EmailFeedHitView) -> impl IntoView {
    let key = hit_key(&hit);
    let key_active = key.clone();
    let key_check = key.clone();
    let key_toggle = key;
    let selectable = is_batch_selectable(&hit);
    let is_chain = is_email_chain(&hit);
    let c_count = chain_count(&hit);
    let thread_matched_count = if is_chain {
        hit.thread_messages.iter().filter(|m| m.matched).count()
    } else {
        0
    };
    let sender = hit_sender_label(&hit);
    let subject = if hit.subject.trim().is_empty() {
        "(No subject)".to_string()
    } else {
        hit.subject.clone()
    };
    let is_triaged = hit.import_status != EmailImportStatusWire::New;
    let time_label = match hit.import_status {
        EmailImportStatusWire::Imported => "Imported".to_string(),
        EmailImportStatusWire::Dismissed => "Skipped".to_string(),
        EmailImportStatusWire::Archived => "Archived".to_string(),
        EmailImportStatusWire::New => hit
            .date
            .as_deref()
            .map(|d| format_relative_past(Some(d), d))
            .unwrap_or_else(|| "-".to_string()),
    };
    let date_title = hit.date.clone().unwrap_or_default();
    let is_pl = hit.kind == SourceKindWire::Paperless;
    let src_name = hit.source_name.clone();
    let has_att = hit.has_attachments;
    let hit_select = hit;

    view! {
        <button
            type="button"
            class="feed-split-row"
            class:feed-split-row-active=move || state.selected_key.get().as_ref() == Some(&key_active)
            class:feed-split-row-muted=is_triaged
            on:click=move |_| {
                if state.select_mode.get_untracked() && selectable {
                    state.set_batch_keys.update(|set| {
                        if !set.remove(&key_toggle) && set.len() < MAX_BATCH_SELECT {
                            set.insert(key_toggle.clone());
                        }
                    });
                } else {
                    state.select_hit(hit_select.clone());
                }
            }
        >
            <span class="feed-split-row-top">
                <span class="feed-split-sender-wrap">
                    <Show when=move || state.select_mode.get() && selectable>
                        {
                            let key_check = key_check.clone();
                            let key_aria = key_check.clone();
                            let key_icon = key_check.clone();
                            let key_change = key_check.clone();
                            view! {
                                <span
                                    role="checkbox"
                                    tabindex="0"
                                    class="quiet-checkbox"
                                    class:quiet-checkbox-checked=move || state.batch_keys.get().contains(&key_check)
                                    aria-checked=move || if state.batch_keys.get().contains(&key_aria) { "true" } else { "false" }
                                    on:click=move |ev| {
                                        ev.stop_propagation();
                                        state.set_batch_keys.update(|set| {
                                            if !set.remove(&key_change) && set.len() < MAX_BATCH_SELECT {
                                                set.insert(key_change.clone());
                                            }
                                        });
                                    }
                                >
                                    <Show when=move || state.batch_keys.get().contains(&key_icon)>
                                        <Icon name=IconName::Check size=IconSize::Sm />
                                    </Show>
                                </span>
                            }
                        }
                    </Show>
                    <span class="feed-split-sender">{sender}</span>
                    {(c_count >= 2).then(|| view! {
                        <span class="feed-thread-count tabular">{format!("({c_count})")}</span>
                    })}
                </span>
                <span class="feed-split-time tabular" title=date_title>{time_label}</span>
            </span>
            <span class="feed-split-subject">{subject}</span>
            <span class="feed-split-meta">
                {if is_pl {
                    view! {
                        <>
                            <span class="feed-attach-inline" aria-hidden="true">
                                <Icon name=IconName::FileText size=IconSize::Sm />
                            </span>
                            <span>{src_name}</span>
                            <span aria-hidden="true">"\u{00B7}"</span>
                            <span>"PDF"</span>
                        </>
                    }
                    .into_any()
                } else {
                    view! {
                        <>
                            <span>{src_name}</span>
                            {has_att.then(|| view! {
                                <span aria-hidden="true">"\u{00B7}"</span>
                                <span class="feed-attach-inline" aria-label="Has attachments">
                                    <Icon name=IconName::Paperclip size=IconSize::Sm />
                                </span>
                            })}
                            {move || {
                                let active_search = state
                                    .route_query
                                    .get()
                                    .is_some_and(|q| !q.trim().is_empty());
                                (active_search && thread_matched_count > 0).then(|| view! {
                                    <span aria-hidden="true">"\u{00B7}"</span>
                                    <span class="feed-thread-match-cue">{format!("{thread_matched_count} matched")}</span>
                                })
                            }}
                        </>
                    }
                    .into_any()
                }}
            </span>
        </button>
    }
}
