use std::collections::HashSet;

use leptos::ev;
use leptos::prelude::*;
use myctx_ui::hooks::focus_inline_filter_input;
use myctx_ui::{
    ActiveFilterChip, DestSplitButton, DropdownAlign, DropdownMenu, DropdownOption,
    DropdownVariant, FlashError, Icon, IconName, IconSize,
};
use myctx_wire::sources::{EmailFeedSourceStatusView, SourceKindWire, SyncModeWire};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use super::model::{FeedItemKey, FeedRouteParams, MAX_BATCH_SELECT, hit_key, is_batch_selectable};
use super::state::FeedState;
use crate::components::{ResolvedShellTopbar, SidebarExpandButton, TopbarSearchButton};
use crate::routes::FeedStatusFilter;

#[derive(Clone, Copy)]
pub(super) struct FeedToolbarMenus {
    pub scope_label: Signal<String>,
    pub scope_menu_options: Signal<Vec<DropdownOption>>,
    pub filter_active: Signal<bool>,
    pub filter_menu_options: Signal<Vec<DropdownOption>>,
    pub show_keyword_input: Signal<bool>,
    pub has_removable_chips: Signal<bool>,
    pub has_non_default_folder: Signal<bool>,
    pub has_failed_sources: Signal<bool>,
    pub on_scope_select: Callback<String>,
    pub on_filter_select: Callback<String>,
}

pub(super) fn build_feed_toolbar_menus(state: FeedState) -> FeedToolbarMenus {
    let scope_label = Signal::derive(move || {
        let srcs = state.sources.get();
        if let Some(id) = state.selected_source_id.get()
            && let Some(found) = srcs.iter().find(|s| s.id == id)
        {
            return found.name.clone();
        }
        if let Some(kind) = state.selected_kind.get() {
            return if kind == SourceKindWire::Paperless {
                "Paperless-ngx".to_string()
            } else {
                "Email".to_string()
            };
        }
        if srcs.iter().any(|s| s.is_paperless()) {
            "All sources".to_string()
        } else {
            "All mailboxes".to_string()
        }
    });

    let scope_menu_options = Signal::derive(move || {
        let cur = state.selected_source_id.get();
        let cur_kind = state.selected_kind.get();
        let srcs = state.sources.get();
        let has_pl = srcs.iter().any(|s| s.is_paperless());
        let has_imap = srcs.iter().any(|s| !s.is_paperless());
        let all_lbl = if has_pl {
            "All sources"
        } else {
            "All mailboxes"
        };
        let mut opts = vec![
            DropdownOption::new("", all_lbl)
                .icon(if has_pl {
                    IconName::Layers
                } else {
                    IconName::Mail
                })
                .checked(cur.is_none() && cur_kind.is_none()),
        ];
        if has_pl && has_imap {
            opts.push(
                DropdownOption::new("kind:imap", "Email")
                    .group("By type")
                    .icon(IconName::Mail)
                    .checked(cur.is_none() && cur_kind == Some(SourceKindWire::Imap)),
            );
            opts.push(
                DropdownOption::new("kind:paperless", "Paperless-ngx")
                    .group("By type")
                    .icon(IconName::FileText)
                    .checked(cur.is_none() && cur_kind == Some(SourceKindWire::Paperless)),
            );
        }
        srcs.into_iter().for_each(|s| {
            let is_pl = s.is_paperless();
            let mut opt = DropdownOption::new(s.id.to_string(), s.name)
                .group("Connectors")
                .icon(if is_pl {
                    IconName::FileText
                } else {
                    IconName::Mail
                })
                .checked(cur == Some(s.id));
            if !s.enabled {
                opt = opt.detail("Paused");
            } else if s.sync_mode == SyncModeWire::Auto {
                opt = opt.detail("Auto-import");
            }
            opts.push(opt);
        });
        opts
    });

    let selected_source_folders = Signal::derive(move || {
        let Some(cur_id) = state.selected_source_id.get() else {
            return Vec::new();
        };
        state
            .sources
            .get()
            .into_iter()
            .find(|s| s.id == cur_id && !s.is_paperless())
            .map(|s| s.folders)
            .unwrap_or_default()
    });
    let show_folder_options = Signal::derive(move || selected_source_folders.get().len() > 1);
    let default_folder = Signal::derive(move || {
        selected_source_folders
            .get()
            .into_iter()
            .next()
            .unwrap_or_default()
    });
    let has_non_default_folder = Signal::derive(move || {
        let f = state.selected_folder.get();
        show_folder_options.get() && !f.is_empty() && f != default_folder.get()
    });

    let active_filter_count = Signal::derive(move || {
        let mut n = 0usize;
        if state.status_filter.get() != FeedStatusFilter::New {
            n += 1;
        }
        if has_non_default_folder.get() {
            n += 1;
        }
        if state.has_attachments_only.get() {
            n += 1;
        }
        n
    });
    let has_removable_chips = Signal::derive(move || {
        state.status_filter.get() != FeedStatusFilter::New
            || state.has_attachments_only.get()
            || has_non_default_folder.get()
    });
    let filter_active = Signal::derive(move || active_filter_count.get() > 0);
    let show_keyword_input = Signal::derive(move || {
        state.keyword_filter_open.get()
            || !state.search_input.get().is_empty()
            || state
                .route_query
                .get()
                .is_some_and(|q| !q.trim().is_empty())
    });
    let has_failed_sources =
        Signal::derive(move || state.source_statuses.get().iter().any(|s| !s.ok));

    let filter_menu_options = Signal::derive(move || {
        let cur_status = state.status_filter.get();
        let att_only = state.has_attachments_only.get();
        let mut opts = vec![
            DropdownOption::new("action:keyword", "Filter by keyword...")
                .icon(IconName::Filter)
                .detail("/"),
            DropdownOption::new("status:new", "New")
                .group("Status")
                .checked(cur_status == FeedStatusFilter::New),
            DropdownOption::new("status:imported", "Imported")
                .group("Status")
                .checked(cur_status == FeedStatusFilter::Imported),
            DropdownOption::new("status:dismissed", "Skipped")
                .group("Status")
                .checked(cur_status == FeedStatusFilter::Dismissed),
            DropdownOption::new("status:all", "All")
                .group("Status")
                .checked(cur_status == FeedStatusFilter::All),
        ];
        if show_folder_options.get() {
            let cur_f = state.selected_folder.get();
            let def_f = default_folder.get();
            let effective_f = if cur_f.is_empty() { &def_f } else { &cur_f };
            selected_source_folders.get().into_iter().for_each(|f| {
                let checked = effective_f == &f;
                opts.push(
                    DropdownOption::new(format!("folder:{f}"), f)
                        .group("Folder")
                        .checked(checked),
                );
            });
        }
        opts.push(
            DropdownOption::new("att:toggle", "Has attachments")
                .group("Attachments")
                .checked(att_only),
        );
        opts
    });

    let on_scope_select = Callback::new(move |val: String| {
        if val == "kind:imap" {
            state.set_selected_kind.set(Some(SourceKindWire::Imap));
            let _ = state.on_update_route.try_run(FeedRouteParams {
                source: None,
                status: state.status_filter.get_untracked(),
                query: state.route_query.get_untracked(),
                link: state.route_link_id.get_untracked(),
            });
            return;
        }
        if val == "kind:paperless" {
            state.set_selected_kind.set(Some(SourceKindWire::Paperless));
            let _ = state.on_update_route.try_run(FeedRouteParams {
                source: None,
                status: state.status_filter.get_untracked(),
                query: state.route_query.get_untracked(),
                link: state.route_link_id.get_untracked(),
            });
            return;
        }
        let next_src = Uuid::parse_str(val.trim()).ok();
        state.set_selected_kind.set(None);
        let _ = state.on_update_route.try_run(FeedRouteParams {
            source: next_src,
            status: state.status_filter.get_untracked(),
            query: state.route_query.get_untracked(),
            link: state.route_link_id.get_untracked(),
        });
    });

    let on_filter_select = Callback::new(move |val: String| {
        if val == "action:keyword" {
            state.set_keyword_filter_open.set(true);
            request_animation_frame(move || {
                let _ = focus_inline_filter_input();
            });
        } else if let Some(st) = val.strip_prefix("status:") {
            let next_st = match st {
                "imported" => FeedStatusFilter::Imported,
                "dismissed" => FeedStatusFilter::Dismissed,
                "all" => FeedStatusFilter::All,
                _ => FeedStatusFilter::New,
            };
            let _ = state.on_update_route.try_run(FeedRouteParams {
                source: state.selected_source_id.get_untracked(),
                status: next_st,
                query: state.route_query.get_untracked(),
                link: state.route_link_id.get_untracked(),
            });
        } else if val == "att:toggle" {
            state.set_has_attachments_only.update(|v| *v = !*v);
        } else if let Some(f) = val.strip_prefix("folder:") {
            if f == default_folder.get_untracked() {
                state.set_selected_folder.set(String::new());
            } else {
                state.set_selected_folder.set(f.to_string());
            }
        }
    });

    FeedToolbarMenus {
        scope_label,
        scope_menu_options,
        filter_active,
        filter_menu_options,
        show_keyword_input,
        has_removable_chips,
        has_non_default_folder,
        has_failed_sources,
        on_scope_select,
        on_filter_select,
    }
}

#[component]
pub(super) fn FeedActiveChips(
    state: FeedState,
    menus: FeedToolbarMenus,
    #[prop(default = "")] extra_class: &'static str,
) -> impl IntoView {
    let chips_cls = if extra_class.is_empty() {
        "collection-active-chips".to_string()
    } else {
        format!("collection-active-chips {extra_class}")
    };

    view! {
        <Show when=move || menus.has_removable_chips.get()>
            <div class=chips_cls.clone() aria-label="Active email filters">
                {move || (state.status_filter.get() != FeedStatusFilter::New).then(|| {
                    let lbl = state.status_filter.get().label();
                    view! {
                        <ActiveFilterChip
                            label=lbl
                            on_remove=Callback::new(move |_| {
                                let _ = state.on_update_route.try_run(FeedRouteParams {
                                    source: state.selected_source_id.get_untracked(),
                                    status: FeedStatusFilter::New,
                                    query: state.route_query.get_untracked(),
                                    link: state.route_link_id.get_untracked(),
                                });
                            })
                        />
                    }
                })}
                {move || menus.has_non_default_folder.get().then(|| {
                    let f = state.selected_folder.get();
                    view! {
                        <ActiveFilterChip
                            label=format!("Folder: {f}")
                            on_remove=Callback::new(move |_| state.set_selected_folder.set(String::new()))
                        />
                    }
                })}
                {move || state.has_attachments_only.get().then(|| view! {
                    <ActiveFilterChip
                        label="Has attachments"
                        on_remove=Callback::new(move |_| state.set_has_attachments_only.set(false))
                    />
                })}
                <button
                    type="button"
                    class="inline-link collection-reset-link"
                    on:click=move |_| state.clear_all_filters()
                >
                    "Clear all"
                </button>
            </div>
        </Show>
    }
}

#[component]
pub(super) fn FeedWarningsAndError(state: FeedState) -> impl IntoView {
    view! {
        {move || {
            let failed_sources: Vec<EmailFeedSourceStatusView> = state
                .source_statuses
                .get()
                .into_iter()
                .filter(|s| !s.ok)
                .collect();
            (!failed_sources.is_empty()).then(|| {
                let names = failed_sources
                    .iter()
                    .map(|s| s.source_name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                view! {
                    <div class="flush-inline-note feed-warn-note" role="status">
                        <span class="access-exposure-icon" aria-hidden="true">
                            <Icon name=IconName::Alert size=IconSize::Sm />
                        </span>
                        <span>{format!("{names} could not connect.")}</span>
                        <button
                            type="button"
                            class="inline-link"
                            on:click=move |_| {
                                let _ = state.on_open_sources_settings.try_run(());
                            }
                        >
                            "Fix in Connectors"
                        </button>
                    </div>
                }
            })
        }}
        {move || state.feed_error.get().map(|err| view! {
            <FlashError
                message=err
                on_retry=Callback::new(move |()| state.fetch_feed(true, false))
                retry_icon=true
            />
        })}
    }
}

#[component]
pub(super) fn FeedTopbar(
    state: FeedState,
    menus: FeedToolbarMenus,
    shell: ResolvedShellTopbar,
) -> impl IntoView {
    let is_desktop_rail = shell.is_desktop_rail;
    let show_rail_expand = shell.show_rail_expand;
    let on_expand_rail = shell.on_expand_rail;
    let on_open_mobile_menu = shell.on_open_mobile_menu;
    let on_open_palette = shell.on_open_palette;

    view! {
        <Show when=move || !state.is_focused_reader.get()>
            <Show
                when=move || is_desktop_rail.get()
                fallback=move || view! {
                    <header class="mobile-topbar">
                        <div class="mobile-topbar-left">
                            <button
                                type="button"
                                class="rail-icon-btn"
                                aria-label="Open navigation menu"
                                on:click=move |_| on_open_mobile_menu.run(())
                            >
                                <Icon name=IconName::Menu size=IconSize::Sm />
                            </button>
                            <span class="mobile-topbar-title">
                                {move || {
                                    if state.sources.get().iter().any(|s| s.kind != SourceKindWire::Imap.as_str()) {
                                        "Feed"
                                    } else {
                                        "Email Feed"
                                    }
                                }}
                            </span>
                        </div>
                        <button
                            type="button"
                            class="rail-icon-btn"
                            aria-label="Search everything and jump"
                            on:click=move |_| on_open_palette.run(())
                        >
                            <Icon name=IconName::Search size=IconSize::Sm />
                        </button>
                    </header>
                }
            >
                <header class="canvas-topbar">
                    <div class="canvas-topbar-inner">
                        <div class="canvas-topbar-left">
                            <SidebarExpandButton show=show_rail_expand on_expand=on_expand_rail />

                            {move || state.link_target_id.get().map(|lid| {
                                let label = state
                                    .link_target_label
                                    .get()
                                    .unwrap_or_else(|| lid.to_string());
                                view! {
                                    <button
                                        type="button"
                                        class="btn btn-ghost btn-sm topbar-back-btn"
                                        on:click=move |_| {
                                            state.set_link_target_id.set(None);
                                            state.set_link_target_label.set(None);
                                            let _ = state.on_update_route.try_run(FeedRouteParams {
                                                source: state.selected_source_id.get_untracked(),
                                                status: state.status_filter.get_untracked(),
                                                query: state.route_query.get_untracked(),
                                                link: None,
                                            });
                                        }
                                    >
                                        <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                        <span>{label}</span>
                                    </button>
                                    <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                }
                            })}

                            <div class="topbar-scope-menu">
                                <DropdownMenu
                                    label=menus.scope_label
                                    aria_label=Signal::derive(move || {
                                        if state.sources.get().iter().any(|s| s.kind.eq_ignore_ascii_case("paperless")) {
                                            "Select source".to_string()
                                        } else {
                                            "Select mailbox".to_string()
                                        }
                                    })
                                    sheet_title=Signal::derive(move || {
                                        if state.sources.get().iter().any(|s| s.kind.eq_ignore_ascii_case("paperless")) {
                                            "Sources".to_string()
                                        } else {
                                            "Mailbox".to_string()
                                        }
                                    })
                                    options=menus.scope_menu_options
                                    variant=DropdownVariant::Ghost
                                    align=DropdownAlign::Left
                                    on_select=menus.on_scope_select
                                />
                            </div>
                        </div>

                        <TopbarSearchButton on_open=on_open_palette />

                        <div class="canvas-topbar-right">
                            <Show when=move || menus.show_keyword_input.get()>
                                <form
                                    class="topbar-search-wrap"
                                    on:submit=move |ev| {
                                        ev.prevent_default();
                                        let q = state.search_input.get().trim().to_string();
                                        let next_q = (!q.is_empty()).then_some(q);
                                        let _ = state.on_update_route.try_run(FeedRouteParams {
                                            source: state.selected_source_id.get_untracked(),
                                            status: state.status_filter.get_untracked(),
                                            query: next_q,
                                            link: state.route_link_id.get_untracked(),
                                        });
                                    }
                                >
                                    <span class="topbar-search-icon" aria-hidden="true">
                                        <Icon name=IconName::Filter size=IconSize::Sm />
                                    </span>
                                    <input
                                        type="text"
                                        class="topbar-search-input"
                                        data-inline-filter="true"
                                        maxlength="200"
                                        placeholder="Filter feed..."
                                        aria-label="Filter feed"
                                        prop:value=move || state.search_input.get()
                                        on:input=move |ev| state.set_search_input.set(event_target_value(&ev))
                                        on:blur=move |_| {
                                            if state.search_input.get_untracked().trim().is_empty()
                                                && state.route_query.get_untracked().is_none()
                                            {
                                                state.set_keyword_filter_open.set(false);
                                            }
                                        }
                                        on:keydown=move |ev: ev::KeyboardEvent| {
                                            if ev.key() == "Escape" {
                                                ev.prevent_default();
                                                ev.stop_propagation();
                                                if !state.search_input.get_untracked().is_empty()
                                                    || state.route_query.get_untracked().is_some()
                                                {
                                                    state.set_search_input.set(String::new());
                                                    let _ = state.on_update_route.try_run(FeedRouteParams {
                                                        source: state.selected_source_id.get_untracked(),
                                                        status: state.status_filter.get_untracked(),
                                                        query: None,
                                                        link: state.route_link_id.get_untracked(),
                                                    });
                                                }
                                                state.set_keyword_filter_open.set(false);
                                                if let Some(el) = ev
                                                    .target()
                                                    .and_then(|t| t.dyn_into::<web_sys::HtmlElement>().ok())
                                                {
                                                    myctx_ui::report_browser_error(
                                                        el.blur(),
                                                        "blur element",
                                                    );
                                                }
                                            }
                                        }
                                    />
                                    <button
                                        type="button"
                                        class="search-clear"
                                        aria-label="Clear filter"
                                        on:mousedown=|ev| ev.prevent_default()
                                        on:click=move |_| {
                                            state.set_search_input.set(String::new());
                                            state.set_keyword_filter_open.set(false);
                                            let _ = state.on_update_route.try_run(FeedRouteParams {
                                                source: state.selected_source_id.get_untracked(),
                                                status: state.status_filter.get_untracked(),
                                                query: None,
                                                link: state.route_link_id.get_untracked(),
                                            });
                                        }
                                    >
                                        <Icon name=IconName::Close size=IconSize::Sm />
                                    </button>
                                </form>
                            </Show>

                            <DropdownMenu
                                label="Filter"
                                icon=IconName::Filter
                                aria_label="Filter emails by keyword, status, folder, or attachments"
                                sheet_title="Filter"
                                options=menus.filter_menu_options
                                variant=DropdownVariant::Secondary
                                align=DropdownAlign::Right
                                active=menus.filter_active
                                on_select=menus.on_filter_select
                            />

                            <Show when=move || state.has_batch_selectable.get() || state.select_mode.get()>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    class:btn-active-subtle=move || state.select_mode.get()
                                    aria-pressed=move || if state.select_mode.get() { "true" } else { "false" }
                                    disabled=move || state.batch_busy.get()
                                    on:click=move |_| {
                                        let next = !state.select_mode.get_untracked();
                                        state.set_select_mode.set(next);
                                        state.set_batch_keys.set(HashSet::new());
                                        if next {
                                            state.clear_preview();
                                        }
                                    }
                                >
                                    {move || if state.select_mode.get() { "Cancel" } else { "Select" }}
                                </button>
                            </Show>

                            <Show when=move || state.is_wide_split_viewport.get() && !state.select_mode.get()>
                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    class:rail-icon-btn-active=move || state.split_preview_enabled.get()
                                    aria-pressed=move || if state.split_preview_enabled.get() { "true" } else { "false" }
                                    aria-label=move || {
                                        if state.split_preview_enabled.get() {
                                            "Switch to full-width table"
                                        } else {
                                            "Show split preview pane"
                                        }
                                    }
                                    title=move || {
                                        if state.split_preview_enabled.get() {
                                            "Hide split preview"
                                        } else {
                                            "Show split preview"
                                        }
                                    }
                                    on:click=move |_| {
                                        let next = !state.split_preview_enabled.get_untracked();
                                        state.set_split_preview_enabled.set(next);
                                        if !next {
                                            state.clear_preview();
                                        }
                                    }
                                >
                                    <Icon name=IconName::Columns size=IconSize::Sm />
                                </button>
                            </Show>

                            <button
                                type="button"
                                class="rail-icon-btn"
                                disabled=move || state.loading.get() || state.refreshing.get()
                                aria-label="Refresh live mailboxes"
                                title="Refresh mailboxes (r)"
                                on:click=move |_| state.fetch_feed(true, false)
                            >
                                <Icon name=IconName::Refresh size=IconSize::Sm />
                            </button>
                        </div>
                    </div>
                </header>
            </Show>
        </Show>

        <Show when=move || {
            state.is_split_active.get()
                && (menus.has_removable_chips.get()
                    || menus.has_failed_sources.get()
                    || state.feed_error.get().is_some())
        }>
            <div class="feed-split-strip">
                <FeedActiveChips state=state menus=menus extra_class="feed-split-chips" />
                <FeedWarningsAndError state=state />
            </div>
        </Show>
    }
}

#[component]
pub(super) fn FeedMobileFilterbar(
    state: FeedState,
    menus: FeedToolbarMenus,
    is_desktop_rail: Signal<bool>,
) -> impl IntoView {
    view! {
        <Show when=move || !is_desktop_rail.get()>
            <div class="collection-filterbar">
                <div class="collection-menus collection-menus-mobile">
                    <DropdownMenu
                        label=menus.scope_label
                        aria_label=Signal::derive(move || {
                            if state.sources.get().iter().any(|s| s.kind.eq_ignore_ascii_case("paperless")) {
                                "Select source".to_string()
                            } else {
                                "Select mailbox".to_string()
                            }
                        })
                        sheet_title=Signal::derive(move || {
                            if state.sources.get().iter().any(|s| s.kind.eq_ignore_ascii_case("paperless")) {
                                "Sources".to_string()
                            } else {
                                "Mailbox".to_string()
                            }
                        })
                        options=menus.scope_menu_options
                        variant=DropdownVariant::Secondary
                        align=DropdownAlign::Left
                        on_select=menus.on_scope_select
                    />
                    <DropdownMenu
                        label="Filter"
                        icon=IconName::Filter
                        aria_label="Filter emails by keyword, status, folder, or attachments"
                        sheet_title="Filter"
                        options=menus.filter_menu_options
                        variant=DropdownVariant::Secondary
                        align=DropdownAlign::Left
                        active=menus.filter_active
                        on_select=menus.on_filter_select
                    />
                    <div class="feed-mobile-right-tools">
                        <Show when=move || state.has_batch_selectable.get() || state.select_mode.get()>
                            <button
                                type="button"
                                class="btn btn-sm"
                                class:btn-active-subtle=move || state.select_mode.get()
                                aria-pressed=move || if state.select_mode.get() { "true" } else { "false" }
                                disabled=move || state.batch_busy.get()
                                on:click=move |_| {
                                    let next = !state.select_mode.get_untracked();
                                    state.set_select_mode.set(next);
                                    state.set_batch_keys.set(HashSet::new());
                                    if next {
                                        state.clear_preview();
                                    }
                                }
                            >
                                {move || if state.select_mode.get() { "Cancel" } else { "Select" }}
                            </button>
                        </Show>
                        <button
                            type="button"
                            class="rail-icon-btn"
                            disabled=move || state.loading.get() || state.refreshing.get()
                            aria-label="Refresh mailboxes"
                            on:click=move |_| state.fetch_feed(true, false)
                        >
                            <Icon name=IconName::Refresh size=IconSize::Sm />
                        </button>
                    </div>
                </div>
                <Show when=move || menus.show_keyword_input.get()>
                    <form
                        class="collection-search-wrap collection-keyword-row"
                        on:submit=move |ev: ev::SubmitEvent| {
                            ev.prevent_default();
                            let q = state.search_input.get().trim().to_string();
                            let next_q = (!q.is_empty()).then_some(q);
                            let _ = state.on_update_route.try_run(FeedRouteParams {
                                source: state.selected_source_id.get_untracked(),
                                status: state.status_filter.get_untracked(),
                                query: next_q,
                                link: state.route_link_id.get_untracked(),
                            });
                        }
                    >
                        <span class="collection-search-icon" aria-hidden="true">
                            <Icon name=IconName::Filter size=IconSize::Sm />
                        </span>
                        <input
                            type="text"
                            class="collection-search-input"
                            data-inline-filter="true"
                            maxlength="200"
                            placeholder="Filter feed..."
                            aria-label="Filter feed"
                            prop:value=move || state.search_input.get()
                            on:input=move |ev| state.set_search_input.set(event_target_value(&ev))
                            on:keydown=move |ev: ev::KeyboardEvent| {
                                if ev.key() == "Escape" {
                                    ev.prevent_default();
                                    ev.stop_propagation();
                                    let had_text = !state.search_input.get_untracked().is_empty()
                                        || state.route_query.get_untracked().is_some();
                                    if had_text {
                                        state.set_search_input.set(String::new());
                                        let _ = state.on_update_route.try_run(FeedRouteParams {
                                            source: state.selected_source_id.get_untracked(),
                                            status: state.status_filter.get_untracked(),
                                            query: None,
                                            link: state.route_link_id.get_untracked(),
                                        });
                                    } else {
                                        state.set_keyword_filter_open.set(false);
                                        if let Some(target) = ev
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
                            }
                        />
                        <button
                            type="button"
                            class="search-clear"
                            aria-label="Clear filter"
                            on:mousedown=|ev| ev.prevent_default()
                            on:click=move |_| {
                                state.set_search_input.set(String::new());
                                state.set_keyword_filter_open.set(false);
                                let _ = state.on_update_route.try_run(FeedRouteParams {
                                    source: state.selected_source_id.get_untracked(),
                                    status: state.status_filter.get_untracked(),
                                    query: None,
                                    link: state.route_link_id.get_untracked(),
                                });
                            }
                        >
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    </form>
                </Show>
            </div>
        </Show>
    }
}

#[component]
pub(super) fn FeedBatchBar(state: FeedState) -> impl IntoView {
    view! {
        <Show when=move || state.select_mode.get()>
            {move || {
                let eligible: Vec<FeedItemKey> = state
                    .visible_messages
                    .get()
                    .iter()
                    .filter(|m| is_batch_selectable(m))
                    .take(MAX_BATCH_SELECT)
                    .map(hit_key)
                    .collect();
                let eligible_count = eligible.len();
                let count = state.selected_visible_hits.get().len();
                let progress = state.batch_progress.get();
                view! {
                    <div class="feed-batch-bar" role="region" aria-label="Batch email actions">
                        <div class="feed-batch-left">
                            <button
                                type="button"
                                class="inline-link"
                                disabled=move || state.batch_busy.get() || eligible_count == 0
                                on:click=move |_| {
                                    if count >= eligible_count {
                                        state.set_batch_keys.set(HashSet::new());
                                    } else {
                                        state.set_batch_keys.set(eligible.iter().cloned().collect());
                                    }
                                }
                            >
                                {if count >= eligible_count && eligible_count > 0 {
                                    "Clear selection".to_string()
                                } else {
                                    format!("Select all ({eligible_count})")
                                }}
                            </button>
                            <span class="feed-batch-count tabular">
                                {if !progress.is_empty() { progress } else { format!("{count} selected") }}
                            </span>
                        </div>
                        <div class="feed-batch-actions">
                            <DestSplitButton
                                label=Signal::derive(move || {
                                    if state.batch_busy.get() {
                                        "Importing...".to_string()
                                    } else {
                                        "Import".to_string()
                                    }
                                })
                                current_space=state.import_space
                                allowed_spaces=state.allowed_spaces
                                personal_space=state.default_space_store.try_get_value().unwrap_or_default()
                                open=state.dest_menu_open
                                primary_disabled=Signal::derive(move || count == 0 || state.batch_busy.get())
                                caret_disabled=Signal::derive(move || count == 0 || state.batch_busy.get())
                                on_primary=Callback::new(move |()| state.run_batch_action(true))
                                on_toggle_menu=Callback::new(move |()| state.set_dest_menu_open.update(|v| *v = !*v))
                                on_select_space=Callback::new(move |sp: String| {
                                    state.set_import_space.set(sp);
                                    state.set_dest_menu_open.set(false);
                                })
                            />
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=move || count == 0 || state.batch_busy.get()
                                on:click=move |_| state.run_batch_action(false)
                            >
                                "Skip"
                            </button>
                            <button
                                type="button"
                                class="btn btn-ghost btn-sm"
                                disabled=move || state.batch_busy.get()
                                on:click=move |_| {
                                    state.set_select_mode.set(false);
                                    state.set_batch_keys.set(HashSet::new());
                                }
                            >
                                "Clear"
                            </button>
                        </div>
                    </div>
                }
            }}
        </Show>
    }
}
