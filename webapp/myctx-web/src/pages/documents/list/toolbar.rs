use std::collections::BTreeSet;

use leptos::ev;
use leptos::prelude::*;
use myctx_types::{SourcePrefix, SpaceName};
use myctx_ui::{
    ActiveFilterChip, DropdownAlign, DropdownMenu, DropdownOption, DropdownVariant, Icon, IconName,
    IconSize,
};
use myctx_wire::content::{ContentOverviewResponse, TagSummary};

use super::bulk::BulkSelectState;
use super::model::MAX_FILTER_TAGS;
use crate::components::{SidebarExpandButton, TopbarSearchButton};
use crate::routes::ConsoleRoute;

#[derive(Clone, Copy)]
pub(super) struct ListRouteSignals {
    pub space: Signal<Option<SpaceName>>,
    pub query: Signal<Option<String>>,
    pub tags: Signal<Vec<String>>,
    pub origin: Signal<Option<String>>,
    pub source_prefix: Signal<Option<SourcePrefix>>,
    pub sort: Signal<Option<String>>,
    pub expiring: Signal<bool>,
    pub archived: Signal<bool>,
    pub searching: Memo<bool>,
    pub effective_sort: Memo<String>,
}

impl ListRouteSignals {
    #[allow(
        clippy::too_many_arguments,
        reason = "constructs all Documents route query parameters"
    )]
    pub(super) fn build_route(
        &self,
        next_space: Option<SpaceName>,
        next_query: Option<String>,
        next_tags: Vec<String>,
        next_origin: Option<String>,
        next_src: Option<SourcePrefix>,
        next_sort: Option<String>,
        next_expiring: bool,
        next_archived: bool,
    ) -> ConsoleRoute {
        ConsoleRoute::Documents {
            space: next_space,
            query: next_query,
            tags: next_tags,
            origin: next_origin,
            source_prefix: next_src,
            sort: next_sort,
            expiring: next_expiring,
            archived: next_archived,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ListToolbarMenus {
    pub scope_label: Signal<String>,
    pub scope_menu_options: Signal<Vec<DropdownOption>>,
    pub filter_active: Signal<bool>,
    pub filter_menu_options: Signal<Vec<DropdownOption>>,
    pub sort_label: Signal<String>,
    pub sort_menu_options: Signal<Vec<DropdownOption>>,
    pub has_removable_chips: Signal<bool>,
    pub filter_placeholder: Signal<String>,
    pub handle_scope_select: Callback<String>,
    pub handle_filter_select: Callback<String>,
}

#[allow(
    clippy::too_many_arguments,
    reason = "bundles reactive toolbar menu inputs across desktop and mobile bars"
)]
pub(super) fn build_toolbar_menus(
    route: ListRouteSignals,
    overview: Signal<Option<ContentOverviewResponse>>,
    related_tags: ReadSignal<Vec<TagSummary>>,
    filter_input_ref: NodeRef<leptos::html::Input>,
    set_keyword_filter_open: WriteSignal<bool>,
    on_emit_route: Callback<(ConsoleRoute, bool)>,
    on_toggle_tag: Callback<String>,
    on_reset_inline_for_expiring: Callback<()>,
) -> ListToolbarMenus {
    let scope_label = Signal::derive(move || {
        route
            .space
            .get()
            .map_or_else(|| "All spaces".to_string(), SpaceName::into_inner)
    });

    let scope_menu_options = Signal::derive(move || {
        let cur_space = route
            .space
            .get()
            .map(SpaceName::into_inner)
            .unwrap_or_default();
        let mut opts = vec![
            DropdownOption::new("", "All spaces")
                .icon(IconName::Layers)
                .checked(cur_space.is_empty()),
        ];
        if let Some(ov) = overview.get() {
            let circles: BTreeSet<String> = ov.circles.into_iter().map(|c| c.circle).collect();
            ov.spaces.into_iter().for_each(|sp| {
                let is_circle = circles.contains(&sp.space);
                let checked = cur_space == sp.space;
                opts.push(
                    DropdownOption::new(sp.space.clone(), sp.space)
                        .detail(if is_circle { "Circle" } else { "Personal" })
                        .icon(if is_circle {
                            IconName::Users
                        } else {
                            IconName::User
                        })
                        .checked(checked),
                );
            });
        }
        opts
    });

    let active_filter_count = Signal::derive(move || {
        let mut n = 0usize;
        if route.origin.get().is_some() {
            n += 1;
        }
        if route.expiring.get() {
            n += 1;
        }
        if route.archived.get() {
            n += 1;
        }
        if route.source_prefix.get().is_some() {
            n += 1;
        }
        n + route.tags.get().len()
    });
    let filter_active = Signal::derive(move || active_filter_count.get() > 0);

    let filter_menu_options = Signal::derive(move || {
        let cur_exp = route.expiring.get();
        let cur_arch = route.archived.get();
        let cur_origin = route.origin.get().unwrap_or_default();
        let selected_tags: BTreeSet<String> = route.tags.get().into_iter().collect();
        let space_lower = route
            .space
            .get()
            .map(|s| s.as_str().to_ascii_lowercase())
            .unwrap_or_default();
        let mut opts = vec![
            DropdownOption::new("action:keyword", "Filter by keyword...")
                .icon(IconName::Filter)
                .detail("/"),
            DropdownOption::new("status:active", "Active")
                .group("Status")
                .checked(!cur_exp && !cur_arch),
            DropdownOption::new("status:expiring", "Expiring soon")
                .group("Status")
                .checked(cur_exp),
            DropdownOption::new("status:archived", "Archived")
                .group("Status")
                .checked(cur_arch),
            DropdownOption::new("origin:", "All origins")
                .group("Origin")
                .checked(cur_origin.is_empty()),
            DropdownOption::new("origin:note", "Notes & docs")
                .group("Origin")
                .checked(cur_origin == "note"),
            DropdownOption::new("origin:email", "From connectors")
                .group("Origin")
                .checked(cur_origin == "email"),
        ];
        if selected_tags.len() < MAX_FILTER_TAGS {
            let facet_source = {
                let rel = related_tags.get();
                if !rel.is_empty() {
                    rel
                } else {
                    overview.get().map(|o| o.tags).unwrap_or_default()
                }
            };
            facet_source.into_iter().for_each(|t| {
                if !selected_tags.contains(&t.tag)
                    && (space_lower.is_empty() || t.tag.to_ascii_lowercase() != space_lower)
                {
                    opts.push(
                        DropdownOption::new(format!("tag:{}", t.tag), format!("#{}", t.tag))
                            .group("Tags"),
                    );
                }
            });
        }
        opts
    });

    let sort_label = Signal::derive(move || match route.effective_sort.get().as_str() {
        "relevance" => "Relevance".to_string(),
        "created" => "Created".to_string(),
        "title" => "Title A-Z".to_string(),
        "expiring" => "Expiring".to_string(),
        "version" => "Most revised".to_string(),
        _ => "Updated".to_string(),
    });

    let sort_menu_options = Signal::derive(move || {
        let cur = route.effective_sort.get();
        let mut opts = Vec::new();
        if route.searching.get() {
            opts.push(DropdownOption::new("relevance", "Relevance").checked(cur == "relevance"));
        }
        opts.push(DropdownOption::new("updated", "Updated").checked(cur == "updated"));
        opts.push(DropdownOption::new("created", "Created").checked(cur == "created"));
        opts.push(DropdownOption::new("title", "Title A-Z").checked(cur == "title"));
        opts.push(DropdownOption::new("expiring", "Expiring soon").checked(cur == "expiring"));
        opts.push(DropdownOption::new("version", "Most revised").checked(cur == "version"));
        opts
    });

    let handle_scope_select = Callback::new(move |val: String| {
        let next_space = (!val.is_empty())
            .then(|| SpaceName::try_new(val).ok())
            .flatten();
        if next_space == route.space.get_untracked() {
            let _ = on_emit_route.try_run((
                route.build_route(
                    next_space,
                    route.query.get_untracked(),
                    Vec::new(),
                    None,
                    None,
                    route.sort.get_untracked(),
                    false,
                    false,
                ),
                false,
            ));
        } else {
            let _ = on_emit_route.try_run((
                route.build_route(next_space, None, Vec::new(), None, None, None, false, false),
                false,
            ));
        }
    });

    let handle_filter_select = Callback::new(move |val: String| {
        if val == "action:keyword" {
            set_keyword_filter_open.set(true);
            request_animation_frame(move || {
                if let Some(el) = filter_input_ref.try_get_untracked().flatten()
                    && myctx_ui::hooks::try_focus(&el)
                {
                    el.select();
                }
            });
        } else if val == "status:active" {
            let _ = on_emit_route.try_run((
                route.build_route(
                    route.space.get_untracked(),
                    route.query.get_untracked(),
                    route.tags.get_untracked(),
                    route.origin.get_untracked(),
                    route.source_prefix.get_untracked(),
                    route.sort.get_untracked(),
                    false,
                    false,
                ),
                true,
            ));
        } else if val == "status:expiring" {
            let next_exp = !route.expiring.get_untracked();
            if next_exp {
                let _ = on_reset_inline_for_expiring.try_run(());
            }
            let _ = on_emit_route.try_run((
                route.build_route(
                    route.space.get_untracked(),
                    if next_exp {
                        None
                    } else {
                        route.query.get_untracked()
                    },
                    route.tags.get_untracked(),
                    route.origin.get_untracked(),
                    route.source_prefix.get_untracked(),
                    None,
                    next_exp,
                    false,
                ),
                true,
            ));
        } else if val == "status:archived" {
            let next_arch = !route.archived.get_untracked();
            let _ = on_emit_route.try_run((
                route.build_route(
                    route.space.get_untracked(),
                    route.query.get_untracked(),
                    route.tags.get_untracked(),
                    route.origin.get_untracked(),
                    route.source_prefix.get_untracked(),
                    route.sort.get_untracked(),
                    false,
                    next_arch,
                ),
                true,
            ));
        } else if let Some(orig) = val.strip_prefix("origin:") {
            let next_origin = (!orig.is_empty()).then(|| orig.to_string());
            let _ = on_emit_route.try_run((
                route.build_route(
                    route.space.get_untracked(),
                    route.query.get_untracked(),
                    route.tags.get_untracked(),
                    next_origin,
                    route.source_prefix.get_untracked(),
                    route.sort.get_untracked(),
                    route.expiring.get_untracked(),
                    route.archived.get_untracked(),
                ),
                true,
            ));
        } else if let Some(tag_name) = val.strip_prefix("tag:") {
            let _ = on_toggle_tag.try_run(tag_name.to_string());
        }
    });

    let has_removable_chips = Signal::derive(move || {
        !route.tags.get().is_empty()
            || route.origin.get().is_some()
            || route.source_prefix.get().is_some()
            || route.expiring.get()
            || route.archived.get()
    });

    let filter_placeholder = Signal::derive(move || match route.space.get() {
        Some(sp) => format!("Filter in {}...", sp.as_str()),
        None => "Search documents, files and secrets...".to_string(),
    });

    ListToolbarMenus {
        scope_label,
        scope_menu_options,
        filter_active,
        filter_menu_options,
        sort_label,
        sort_menu_options,
        has_removable_chips,
        filter_placeholder,
        handle_scope_select,
        handle_filter_select,
    }
}

#[component]
pub(super) fn ListDesktopTopbar(
    is_desktop_rail: Signal<bool>,
    show_rail_expand: Signal<bool>,
    on_expand_rail: Callback<()>,
    on_open_palette: Callback<()>,
    route: ListRouteSignals,
    menus: ListToolbarMenus,
    show_keyword_input: Signal<bool>,
    filter_input: ReadSignal<String>,
    filter_input_ref: NodeRef<leptos::html::Input>,
    set_keyword_filter_open: WriteSignal<bool>,
    on_emit_route: Callback<(ConsoleRoute, bool)>,
    on_inline_input: Callback<String>,
    on_clear_inline: Callback<()>,
) -> impl IntoView {
    view! {
        <Show when=move || is_desktop_rail.get()>
            <div class="canvas-topbar">
                <div class="canvas-topbar-inner">
                    <div class="canvas-topbar-left">
                        <SidebarExpandButton show=show_rail_expand on_expand=on_expand_rail />

                        <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Collection scope">
                            <div
                                class="topbar-scope-menu"
                                class:topbar-scope-menu-muted=move || !route.tags.get().is_empty()
                            >
                                <DropdownMenu
                                    label=menus.scope_label
                                    aria_label="Switch space scope"
                                    options=menus.scope_menu_options
                                    variant=DropdownVariant::Ghost
                                    align=DropdownAlign::Left
                                    on_select=menus.handle_scope_select
                                />
                            </div>
                            {move || {
                                let current_tags = route.tags.get();
                                let total = current_tags.len();
                                current_tags
                                    .into_iter()
                                    .enumerate()
                                    .map(|(idx, tag)| {
                                        let is_last = idx + 1 == total;
                                        let prefix_tags: Vec<String> = route
                                            .tags
                                            .get_untracked()
                                            .into_iter()
                                            .take(idx + 1)
                                            .collect();
                                        view! {
                                            <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                            <button
                                                type="button"
                                                class=if is_last {
                                                    "topbar-crumb-btn topbar-title-crumb"
                                                } else {
                                                    "topbar-crumb-btn"
                                                }
                                                on:click=move |_| {
                                                    let _ = on_emit_route.try_run((
                                                        route.build_route(
                                                            route.space.get_untracked(),
                                                            route.query.get_untracked(),
                                                            prefix_tags.clone(),
                                                            route.origin.get_untracked(),
                                                            route.source_prefix.get_untracked(),
                                                            route.sort.get_untracked(),
                                                            route.expiring.get_untracked(),
                                                            route.archived.get_untracked(),
                                                        ),
                                                        false,
                                                    ));
                                                }
                                            >
                                                {format!("#{tag}")}
                                            </button>
                                        }
                                    })
                                    .collect_view()
                            }}
                        </nav>
                    </div>

                    <TopbarSearchButton on_open=on_open_palette />

                    <div class="canvas-topbar-right">
                        <Show when=move || show_keyword_input.get()>
                            <div class="topbar-search-wrap topbar-filter-wrap">
                                <span class="topbar-search-icon" aria-hidden="true">
                                    <Icon name=IconName::Filter size=IconSize::Sm />
                                </span>
                                <input
                                    node_ref=filter_input_ref
                                    type="text"
                                    class="topbar-search-input"
                                    data-inline-filter="true"
                                    placeholder=move || menus.filter_placeholder.get()
                                    aria-label=move || menus.filter_placeholder.get()
                                    prop:value=move || filter_input.get()
                                    on:focus=move |_| set_keyword_filter_open.set(true)
                                    on:blur=move |_| {
                                        if filter_input.get_untracked().is_empty() {
                                            set_keyword_filter_open.set(false);
                                        }
                                    }
                                    on:input=move |ev| {
                                        let _ = on_inline_input.try_run(event_target_value(&ev));
                                    }
                                    on:keydown=move |ev: ev::KeyboardEvent| {
                                        if ev.key() == "Escape" {
                                            ev.prevent_default();
                                            ev.stop_propagation();
                                            if !filter_input.get_untracked().is_empty() {
                                                let _ = on_clear_inline.try_run(());
                                            } else {
                                                set_keyword_filter_open.set(false);
                                                if let Some(el) = filter_input_ref.get_untracked() {
                                                    myctx_ui::report_browser_error(el.blur(), "blur element");
                                                }
                                            }
                                        }
                                    }
                                />
                                <button
                                    type="button"
                                    class="search-clear"
                                    aria-label=move || {
                                        if filter_input.get().is_empty() {
                                            "Close keyword filter"
                                        } else {
                                            "Clear keyword filter"
                                        }
                                    }
                                    on:mousedown=|ev| ev.prevent_default()
                                    on:click=move |_| {
                                        if !filter_input.get_untracked().is_empty() {
                                            let _ = on_clear_inline.try_run(());
                                        }
                                        set_keyword_filter_open.set(false);
                                    }
                                >
                                    <Icon name=IconName::Close size=IconSize::Sm />
                                </button>
                            </div>
                        </Show>

                        <DropdownMenu
                            label="Filter"
                            icon=IconName::Filter
                            aria_label="Filter documents by keyword, status, origin, or tag"
                            sheet_title="Filter"
                            options=menus.filter_menu_options
                            variant=DropdownVariant::Secondary
                            align=DropdownAlign::Right
                            active=menus.filter_active
                            on_select=menus.handle_filter_select
                        />
                    </div>
                </div>
            </div>
        </Show>
    }
}

#[component]
pub(super) fn ListMobileFilterbar(
    is_desktop_rail: Signal<bool>,
    menus: ListToolbarMenus,
    bulk: BulkSelectState,
    show_keyword_input: Signal<bool>,
    filter_input: ReadSignal<String>,
    filter_input_ref: NodeRef<leptos::html::Input>,
    set_keyword_filter_open: WriteSignal<bool>,
    on_set_sort: Callback<String>,
    on_inline_input: Callback<String>,
    on_clear_inline: Callback<()>,
) -> impl IntoView {
    view! {
        <Show when=move || !is_desktop_rail.get()>
            <div class="collection-filterbar">
                <div class="collection-menus collection-menus-mobile">
                    <DropdownMenu
                        label="Filter"
                        icon=IconName::Filter
                        aria_label="Filter documents by keyword, status, origin, or tag"
                        sheet_title="Filter"
                        options=menus.filter_menu_options
                        variant=DropdownVariant::Secondary
                        align=DropdownAlign::Left
                        active=menus.filter_active
                        on_select=menus.handle_filter_select
                    />
                    <DropdownMenu
                        label=menus.sort_label
                        aria_label="Sort documents"
                        sheet_title="Sort"
                        options=menus.sort_menu_options
                        variant=DropdownVariant::Secondary
                        align=DropdownAlign::Left
                        on_select=on_set_sort
                    />
                    <Show when=move || !bulk.archivable_ids.get().is_empty() || bulk.select_mode.get()>
                        <button
                            type="button"
                            class="btn btn-sm collection-select-btn"
                            class:btn-active-subtle=move || bulk.select_mode.get()
                            aria-pressed=move || if bulk.select_mode.get() { "true" } else { "false" }
                            disabled=move || bulk.bulk_busy.get()
                            on:click=move |_| bulk.toggle_select_mode()
                        >
                            {move || if bulk.select_mode.get() { "Cancel" } else { "Select" }}
                        </button>
                    </Show>
                </div>

                <Show when=move || show_keyword_input.get()>
                    <div class="collection-search-wrap collection-keyword-row">
                        <span class="collection-search-icon" aria-hidden="true">
                            <Icon name=IconName::Filter size=IconSize::Sm />
                        </span>
                        <input
                            node_ref=filter_input_ref
                            type="text"
                            class="collection-search-input"
                            data-inline-filter="true"
                            placeholder=move || menus.filter_placeholder.get()
                            aria-label=move || menus.filter_placeholder.get()
                            prop:value=move || filter_input.get()
                            on:focus=move |_| set_keyword_filter_open.set(true)
                            on:input=move |ev| {
                                let _ = on_inline_input.try_run(event_target_value(&ev));
                            }
                            on:keydown=move |ev: ev::KeyboardEvent| {
                                if ev.key() == "Escape" {
                                    ev.prevent_default();
                                    ev.stop_propagation();
                                    if !filter_input.get_untracked().is_empty() {
                                        let _ = on_clear_inline.try_run(());
                                    } else {
                                        set_keyword_filter_open.set(false);
                                        if let Some(el) = filter_input_ref.get_untracked() {
                                            myctx_ui::report_browser_error(
                                                el.blur(),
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
                            aria-label="Clear keyword filter"
                            on:mousedown=|ev| ev.prevent_default()
                            on:click=move |_| {
                                let _ = on_clear_inline.try_run(());
                                set_keyword_filter_open.set(false);
                            }
                        >
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    </div>
                </Show>
            </div>
        </Show>
    }
}

#[component]
pub(super) fn ActiveFilterChips(
    route: ListRouteSignals,
    has_removable_chips: Signal<bool>,
    on_emit_route: Callback<(ConsoleRoute, bool)>,
    on_toggle_tag: Callback<String>,
    on_clear_all: Callback<()>,
) -> impl IntoView {
    view! {
        <Show when=move || has_removable_chips.get()>
            <div class="collection-active-chips" aria-label="Active filters">
                {move || route.origin.get().map(|orig| {
                    let label = if orig == "email" { "From connectors" } else { "Notes & docs" };
                    view! {
                        <ActiveFilterChip
                            label=label
                            on_remove=Callback::new(move |_| {
                                let _ = on_emit_route.try_run((
                                    route.build_route(
                                        route.space.get_untracked(),
                                        route.query.get_untracked(),
                                        route.tags.get_untracked(),
                                        None,
                                        route.source_prefix.get_untracked(),
                                        route.sort.get_untracked(),
                                        route.expiring.get_untracked(),
                                        route.archived.get_untracked(),
                                    ),
                                    false,
                                ));
                            })
                        />
                    }
                })}
                {move || route.expiring.get().then(|| view! {
                    <ActiveFilterChip
                        label="Expiring soon"
                        on_remove=Callback::new(move |_| {
                            let _ = on_emit_route.try_run((
                                route.build_route(
                                    route.space.get_untracked(),
                                    route.query.get_untracked(),
                                    route.tags.get_untracked(),
                                    route.origin.get_untracked(),
                                    route.source_prefix.get_untracked(),
                                    None,
                                    false,
                                    route.archived.get_untracked(),
                                ),
                                false,
                            ));
                        })
                    />
                })}
                {move || route.archived.get().then(|| view! {
                    <ActiveFilterChip
                        label="Archived"
                        on_remove=Callback::new(move |_| {
                            let _ = on_emit_route.try_run((
                                route.build_route(
                                    route.space.get_untracked(),
                                    route.query.get_untracked(),
                                    route.tags.get_untracked(),
                                    route.origin.get_untracked(),
                                    route.source_prefix.get_untracked(),
                                    route.sort.get_untracked(),
                                    route.expiring.get_untracked(),
                                    false,
                                ),
                                false,
                            ));
                        })
                    />
                })}
                {move || route.source_prefix.get().map(|src| {
                    let label = format!("Source: {src}");
                    view! {
                        <ActiveFilterChip
                            label=label
                            on_remove=Callback::new(move |_| {
                                let _ = on_emit_route.try_run((
                                    route.build_route(
                                        route.space.get_untracked(),
                                        route.query.get_untracked(),
                                        route.tags.get_untracked(),
                                        route.origin.get_untracked(),
                                        None,
                                        route.sort.get_untracked(),
                                        route.expiring.get_untracked(),
                                        route.archived.get_untracked(),
                                    ),
                                    false,
                                ));
                            })
                        />
                    }
                })}
                {move || route.tags.get().into_iter().map(|t| {
                    let label = format!("#{t}");
                    let aria_lbl = format!("Remove tag filter #{t}");
                    let remove_t = t;
                    view! {
                        <ActiveFilterChip
                            label=label
                            aria_label=aria_lbl
                            on_remove=Callback::new(move |_| {
                                let _ = on_toggle_tag.try_run(remove_t.clone());
                            })
                        />
                    }
                }).collect_view()}
                <button
                    type="button"
                    class="inline-link collection-reset-link"
                    on:click=move |_| {
                        let _ = on_clear_all.try_run(());
                    }
                >
                    "Clear all"
                </button>
            </div>
        </Show>
    }
}

#[component]
pub(super) fn ExpiryNoticeBanner(
    show: Signal<bool>,
    expired_count: ReadSignal<usize>,
    expiring_soon_30_count: ReadSignal<usize>,
    route: ListRouteSignals,
    on_emit_route: Callback<(ConsoleRoute, bool)>,
) -> impl IntoView {
    view! {
        <Show when=move || show.get()>
            <button
                type="button"
                class="expiry-notice-strip"
                on:click=move |_| {
                    let _ = on_emit_route.try_run((
                        route.build_route(
                            route.space.get_untracked(),
                            route.query.get_untracked(),
                            route.tags.get_untracked(),
                            route.origin.get_untracked(),
                            route.source_prefix.get_untracked(),
                            None,
                            true,
                            false,
                        ),
                        false,
                    ));
                }
            >
                <span class="expiry-notice-main">
                    <span
                        class="expiry-notice-icon"
                        class:expiry-notice-icon-danger=move || expired_count.get() != 0
                        aria-hidden="true"
                    >
                        <Icon name=IconName::Clock size=IconSize::Sm />
                    </span>
                    <span class="expiry-notice-copy tabular">
                        {move || {
                            let exp = expired_count.get();
                            let soon = expiring_soon_30_count.get();
                            if exp > 0 && soon > 0 {
                                format!("{exp} expired \u{00B7} {soon} expiring within 30 days")
                            } else if exp > 0 {
                                if exp == 1 {
                                    "1 document expired".to_string()
                                } else {
                                    format!("{exp} documents expired")
                                }
                            } else if soon == 1 {
                                "1 document expiring within 30 days".to_string()
                            } else {
                                format!("{soon} documents expiring within 30 days")
                            }
                        }}
                    </span>
                </span>
                <span class="expiry-notice-cta">
                    <span>"Review"</span>
                    <Icon name=IconName::ArrowRight size=IconSize::Sm />
                </span>
            </button>
        </Show>
    }
}
