use std::collections::BTreeSet;

use leptos::prelude::*;
use myctx_console_api::content::{ContentOverviewResponse, TagSummary};
use myctx_types::{DocumentSortOrder, OriginFilter, RecordPrefix, SourcePrefix, SpaceName, Tag};

use super::bulk::BulkSelectState;
use crate::components::{
    KnownPrefixes, RouteLink, SidebarExpandButton, TopbarSearchButton, parse_prefix,
    prefix_menu_options, space_menu_options,
};
use crate::routes::ConsoleRoute;
use crate::ui::{
    ActiveFilterChip, DropdownAlign, DropdownMenu, DropdownOption, DropdownVariant, Icon, IconName,
    IconSize, InlineFilterInput,
};

#[derive(Clone, Copy)]
pub(super) struct ListRouteSignals {
    pub space: Signal<Option<SpaceName>>,
    pub prefix: Signal<Option<RecordPrefix>>,
    pub query: Signal<Option<String>>,
    pub tags: Signal<Vec<String>>,
    pub origin: Signal<Option<OriginFilter>>,
    pub source_prefix: Signal<Option<SourcePrefix>>,
    pub sort: Signal<Option<DocumentSortOrder>>,
    pub expiring: Signal<bool>,
    pub archived: Signal<bool>,
    pub searching: Memo<bool>,
    pub effective_sort: Memo<DocumentSortOrder>,
}

impl ListRouteSignals {
    /// Keeps the prefix as long as the space stays the same.
    #[allow(
        clippy::too_many_arguments,
        reason = "constructs all Documents route query parameters"
    )]
    pub(super) fn build_route(
        &self,
        next_space: Option<SpaceName>,
        next_query: Option<String>,
        next_tags: Vec<String>,
        next_origin: Option<OriginFilter>,
        next_src: Option<SourcePrefix>,
        next_sort: Option<DocumentSortOrder>,
        next_expiring: bool,
        next_archived: bool,
    ) -> ConsoleRoute {
        ConsoleRoute::Documents {
            prefix: self
                .prefix
                .get_untracked()
                .filter(|_| next_space == self.space.get_untracked()),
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

    /// The same list with another prefix.
    fn with_prefix(&self, next: Option<RecordPrefix>) -> ConsoleRoute {
        let mut route = self.build_route(
            self.space.get_untracked(),
            self.query.get_untracked(),
            self.tags.get_untracked(),
            self.origin.get_untracked(),
            self.source_prefix.get_untracked(),
            self.sort.get_untracked(),
            self.expiring.get_untracked(),
            self.archived.get_untracked(),
        );
        if let ConsoleRoute::Documents { prefix, .. } = &mut route {
            *prefix = next;
        }
        route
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
    sources_enabled: bool,
    filter_input_ref: NodeRef<leptos::html::Input>,
    set_keyword_filter_open: WriteSignal<bool>,
    on_emit_route: Callback<(ConsoleRoute, bool)>,
    on_toggle_tag: Callback<String>,
    on_reset_inline_for_expiring: Callback<()>,
) -> ListToolbarMenus {
    let known_prefixes = use_context::<KnownPrefixes>();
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
        space_menu_options(overview.get(), &cur_space)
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
        if route.prefix.get().is_some() {
            n += 1;
        }
        n + route.tags.get().len()
    });
    let filter_active = Signal::derive(move || active_filter_count.get() > 0);

    let filter_menu_options = Signal::derive(move || {
        let cur_exp = route.expiring.get();
        let cur_arch = route.archived.get();
        let cur_origin = route.origin.get();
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
        ];
        let show_origin_group = sources_enabled
            || cur_origin.is_some()
            || overview.get().is_some_and(|o| o.email_count > 0);
        if show_origin_group {
            opts.push(
                DropdownOption::new("origin:", "All origins")
                    .group("Origin")
                    .checked(cur_origin.is_none()),
            );
            opts.push(
                DropdownOption::new("origin:note", "Notes & docs")
                    .group("Origin")
                    .checked(cur_origin == Some(OriginFilter::Note)),
            );
            opts.push(
                DropdownOption::new("origin:email", "From connectors")
                    .group("Origin")
                    .checked(cur_origin == Some(OriginFilter::Email)),
            );
        }
        opts.extend(prefix_menu_options(
            known_prefixes,
            route.space.get().as_ref(),
            route.prefix.get().as_ref(),
        ));
        if selected_tags.len() < Tag::MAX_PER_DOCUMENT {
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

    let sort_label = Signal::derive(move || match route.effective_sort.get() {
        DocumentSortOrder::Relevance => "Relevance".to_string(),
        DocumentSortOrder::Created => "Created".to_string(),
        DocumentSortOrder::Title => "Title A-Z".to_string(),
        DocumentSortOrder::Expiring => "Expiring".to_string(),
        DocumentSortOrder::Version => "Most revised".to_string(),
        DocumentSortOrder::Updated => "Updated".to_string(),
    });

    let sort_menu_options = Signal::derive(move || {
        let cur = route.effective_sort.get();
        let mut opts = Vec::new();
        if route.searching.get() {
            opts.push(
                DropdownOption::new(DocumentSortOrder::Relevance.as_str(), "Relevance")
                    .checked(cur == DocumentSortOrder::Relevance),
            );
        }
        opts.push(
            DropdownOption::new(DocumentSortOrder::Updated.as_str(), "Updated")
                .checked(cur == DocumentSortOrder::Updated),
        );
        opts.push(
            DropdownOption::new(DocumentSortOrder::Created.as_str(), "Created")
                .checked(cur == DocumentSortOrder::Created),
        );
        opts.push(
            DropdownOption::new(DocumentSortOrder::Title.as_str(), "Title A-Z")
                .checked(cur == DocumentSortOrder::Title),
        );
        opts.push(
            DropdownOption::new(DocumentSortOrder::Expiring.as_str(), "Expiring soon")
                .checked(cur == DocumentSortOrder::Expiring),
        );
        opts.push(
            DropdownOption::new(DocumentSortOrder::Version.as_str(), "Most revised")
                .checked(cur == DocumentSortOrder::Version),
        );
        opts
    });

    let handle_scope_select = Callback::new(move |val: String| {
        let next_space = (!val.is_empty())
            .then(|| SpaceName::try_new(val).ok())
            .flatten();
        if next_space == route.space.get_untracked() {
            let _ = on_emit_route.try_run((
                ConsoleRoute::Documents {
                    space: next_space,
                    prefix: None,
                    query: route.query.get_untracked(),
                    tags: Vec::new(),
                    origin: None,
                    source_prefix: None,
                    sort: route.sort.get_untracked(),
                    expiring: false,
                    archived: false,
                },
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
                    && crate::ui::try_focus(&el)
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
            let next_origin = OriginFilter::parse_case_insensitive(orig);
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
        } else if let Some(prefix) = val.strip_prefix("prefix:") {
            let next = parse_prefix(prefix);
            let _ = on_emit_route.try_run((route.with_prefix(next), false));
        } else if let Some(tag_name) = val.strip_prefix("tag:") {
            let _ = on_toggle_tag.try_run(tag_name.to_string());
        }
    });

    let has_removable_chips = Signal::derive(move || {
        !route.tags.get().is_empty()
            || route.prefix.get().is_some()
            || route.origin.get().is_some()
            || route.source_prefix.get().is_some()
            || route.expiring.get()
            || route.archived.get()
    });

    let filter_placeholder = Signal::derive(move || match route.space.get() {
        Some(sp) => format!("Filter in {}...", sp.as_str()),
        None => "Filter documents...".to_string(),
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
    show_space_menu: Signal<bool>,
    show_doc_filters: Signal<bool>,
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
                            <Show
                                when=move || show_space_menu.get()
                                fallback=|| view! {
                                    <span class="topbar-title-crumb">"Documents"</span>
                                }
                            >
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
                            </Show>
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
                            <InlineFilterInput
                                value=filter_input
                                placeholder=menus.filter_placeholder
                                aria_label=menus.filter_placeholder
                                input_ref=filter_input_ref
                                wrap_class="topbar-search-wrap topbar-filter-wrap"
                                icon_class="topbar-search-icon"
                                input_class="topbar-search-input"
                                clear_label=Signal::derive(move || {
                                    if filter_input.get().is_empty() {
                                        "Close keyword filter".to_string()
                                    } else {
                                        "Clear keyword filter".to_string()
                                    }
                                })
                                show_clear_when_empty=true
                                on_focus=Callback::new(move |()| set_keyword_filter_open.set(true))
                                on_blur=Callback::new(move |()| {
                                    if filter_input.get_untracked().is_empty() {
                                        set_keyword_filter_open.set(false);
                                    }
                                })
                                on_escape_empty=Callback::new(move |()| {
                                    set_keyword_filter_open.set(false);
                                })
                                on_input=on_inline_input
                                on_clear=on_clear_inline
                                on_clear_button=Callback::new(move |()| {
                                    if !filter_input.get_untracked().is_empty() {
                                        let _ = on_clear_inline.try_run(());
                                    }
                                    set_keyword_filter_open.set(false);
                                })
                            />
                        </Show>

                        <Show when=move || show_doc_filters.get()>
                            <DropdownMenu
                                label="Filter"
                                icon=IconName::Filter
                                aria_label="Filter documents by keyword, status, origin, prefix, or tag"
                                sheet_title="Filter"
                                options=menus.filter_menu_options
                                variant=DropdownVariant::Secondary
                                align=DropdownAlign::Right
                                active=menus.filter_active
                                on_select=menus.handle_filter_select
                            />
                        </Show>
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
    show_doc_filters: Signal<bool>,
    show_keyword_input: Signal<bool>,
    filter_input: ReadSignal<String>,
    filter_input_ref: NodeRef<leptos::html::Input>,
    set_keyword_filter_open: WriteSignal<bool>,
    on_set_sort: Callback<DocumentSortOrder>,
    on_inline_input: Callback<String>,
    on_clear_inline: Callback<()>,
) -> impl IntoView {
    view! {
        <Show when=move || !is_desktop_rail.get() && show_doc_filters.get()>
            <div class="collection-filterbar">
                <div class="collection-menus collection-menus-mobile">
                    <DropdownMenu
                        label="Filter"
                        icon=IconName::Filter
                        aria_label="Filter documents by keyword, status, origin, prefix, or tag"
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
                        on_select=Callback::new(move |val: String| {
                            if let Some(parsed) = DocumentSortOrder::parse_case_insensitive(&val) {
                                let _ = on_set_sort.try_run(parsed);
                            }
                        })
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
                    <InlineFilterInput
                        value=filter_input
                        placeholder=menus.filter_placeholder
                        aria_label=menus.filter_placeholder
                        input_ref=filter_input_ref
                        wrap_class="collection-search-wrap collection-keyword-row"
                        clear_label=Signal::stored("Clear keyword filter".to_string())
                        show_clear_when_empty=true
                        on_focus=Callback::new(move |()| set_keyword_filter_open.set(true))
                        on_escape_empty=Callback::new(move |()| set_keyword_filter_open.set(false))
                        on_input=on_inline_input
                        on_clear=on_clear_inline
                        on_clear_button=Callback::new(move |()| {
                            let _ = on_clear_inline.try_run(());
                            set_keyword_filter_open.set(false);
                        })
                    />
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
                {move || route.prefix.get().map(|prefix| view! {
                    <ActiveFilterChip
                        label=format!("Prefix: {prefix}")
                        on_remove=Callback::new(move |()| {
                            let _ = on_emit_route.try_run((route.with_prefix(None), false));
                        })
                    />
                    <RouteLink
                        route=ConsoleRoute::files_in(route.space.get(), Some(prefix))
                        on_navigate=Callback::new(move |next| {
                            let _ = on_emit_route.try_run((next, false));
                        })
                        class="inline-link"
                    >
                        "Files with this prefix"
                    </RouteLink>
                })}
                {move || route.origin.get().map(|orig| {
                    let label = match orig {
                        OriginFilter::Email => "From connectors",
                        OriginFilter::Note => "Notes & docs",
                    };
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
                                format!("{exp} expired, {soon} expiring in 30d")
                            } else if exp > 0 {
                                format!("{exp} expired")
                            } else {
                                format!("{soon} expiring in 30d")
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
