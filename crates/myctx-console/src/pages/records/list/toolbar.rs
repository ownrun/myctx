use std::collections::BTreeSet;

use leptos::prelude::*;
use myctx_console_api::search::{ContentOverviewResponse, TagSummary};
use myctx_types::{
    ArchivedFilter, DocumentSortOrder, FileKind, OriginFilter, RecordKind, SpaceName, Tag,
};

use crate::components::{
    KnownPrefixes, SidebarExpandButton, TopbarSearchButton, parse_prefix, prefix_menu_options,
    space_menu_options,
};
use crate::pages::records::list::bulk::BulkSelectState;
use crate::pages::records::list::upload_picker::{UploadPickerState, UploadToggleButton};
use crate::routes::ListFilter;
use crate::ui::{
    ActiveFilterChip, DropdownAlign, DropdownMenu, DropdownOption, DropdownVariant, Icon, IconName,
    IconSize, InlineFilterInput,
};

const FILTER_MENU: &str = "Filter documents and files";

fn kind_label(kind: Option<RecordKind>) -> &'static str {
    match kind {
        None => "Documents and files",
        Some(RecordKind::Document) => "Documents",
        Some(RecordKind::File) => "Files",
    }
}

fn file_type_label(file_type: FileKind) -> &'static str {
    match file_type {
        FileKind::Pdf => "PDFs",
        FileKind::Image => "Images",
        FileKind::Text => "Text files",
        FileKind::Other => "Other files",
    }
}

fn origin_label(origin: OriginFilter) -> &'static str {
    match origin {
        OriginFilter::Email => "From connected accounts",
        OriginFilter::Note => "Notes & docs",
    }
}

fn archived_label(archived: ArchivedFilter) -> &'static str {
    match archived {
        ArchivedFilter::Exclude => "Active",
        ArchivedFilter::Include => "With archived",
        ArchivedFilter::Only => "Archived",
    }
}

/// The filters in use besides the space, each with its label and the list without it.
pub(super) fn filter_chips(now: &ListFilter) -> Vec<(String, ListFilter)> {
    let chip = |label: String, change: &dyn Fn(&mut ListFilter)| {
        let mut rest = now.clone();
        change(&mut rest);
        (label, rest)
    };
    // Without `..`, so a new filter cannot be on without a chip.
    let ListFilter {
        prefix,
        kind,
        file_type,
        unattached,
        sensitive,
        origin,
        expiring,
        archived,
        connected_account_prefix,
        tags,
        // The title, the search field and the menu show these.
        space: _,
        query: _,
        sort: _,
    } = now;
    let mut chips = Vec::new();
    if let Some(prefix) = prefix {
        chips.push(chip(format!("Prefix: {prefix}"), &|f| f.prefix = None));
    }
    if kind.is_some() {
        let label = kind_label(*kind).to_string();
        chips.push((label, now.clone().with_kind(None)));
    }
    if let Some(file_type) = file_type {
        let label = file_type_label(*file_type).to_string();
        chips.push(chip(label, &|f| f.file_type = None));
    }
    if *unattached {
        chips.push(chip("On no document".into(), &|f| f.unattached = false));
    }
    if *sensitive {
        chips.push(chip("Sensitive".into(), &|f| f.sensitive = false));
    }
    if let Some(origin) = origin {
        chips.push(chip(origin_label(*origin).into(), &|f| f.origin = None));
    }
    if *expiring {
        chips.push(chip("Expiring soon".into(), &|f| {
            f.expiring = false;
            f.sort = None;
        }));
    }
    if *archived != ArchivedFilter::Exclude {
        let label = archived_label(*archived).to_string();
        chips.push(chip(label, &|f| f.archived = ArchivedFilter::Exclude));
    }
    if let Some(connected_account) = connected_account_prefix {
        chips.push(chip(
            format!("Connected account: {connected_account}"),
            &|f| {
                f.connected_account_prefix = None;
            },
        ));
    }
    chips.extend(
        tags.iter()
            .map(|tag| chip(format!("#{tag}"), &|f| f.tags.retain(|other| other != tag))),
    );
    chips
}

#[derive(Clone, Copy)]
pub(super) struct ListToolbarMenus {
    pub scope_label: Signal<String>,
    pub scope_menu_options: Signal<Vec<DropdownOption>>,
    pub filter_active: Signal<bool>,
    pub filter_menu_options: Signal<Vec<DropdownOption>>,
    pub sort_label: Signal<String>,
    pub sort_menu_options: Signal<Vec<DropdownOption>>,
    pub filter_placeholder: Signal<String>,
    pub handle_scope_select: Callback<String>,
    pub handle_filter_select: Callback<String>,
}

pub(super) struct ToolbarMenuInputs {
    pub filter: Signal<ListFilter>,
    pub searching: Memo<bool>,
    pub effective_sort: Memo<DocumentSortOrder>,
    pub overview: Signal<Option<ContentOverviewResponse>>,
    pub related_tags: ReadSignal<Vec<TagSummary>>,
    pub connectors_enabled: bool,
    pub filter_input_ref: NodeRef<leptos::html::Input>,
    pub set_keyword_filter_open: WriteSignal<bool>,
    pub on_filter: Callback<(ListFilter, bool)>,
    pub on_toggle_tag: Callback<String>,
    pub on_reset_inline_for_expiring: Callback<()>,
}

pub(super) fn build_toolbar_menus(inputs: ToolbarMenuInputs) -> ListToolbarMenus {
    let ToolbarMenuInputs {
        filter,
        searching,
        effective_sort,
        overview,
        related_tags,
        connectors_enabled,
        filter_input_ref,
        set_keyword_filter_open,
        on_filter,
        on_toggle_tag,
        on_reset_inline_for_expiring,
    } = inputs;
    let known_prefixes = use_context::<KnownPrefixes>();
    let scope_label = Signal::derive(move || {
        filter
            .get()
            .space
            .map_or_else(|| "All spaces".to_string(), SpaceName::into_inner)
    });

    let scope_menu_options = Signal::derive(move || {
        let space = filter.get().space;
        space_menu_options(overview.get(), space.as_ref().map_or("", SpaceName::as_str))
    });

    let filter_active = Signal::derive(move || filter.with(|now| !filter_chips(now).is_empty()));

    let filter_menu_options = Signal::derive(move || {
        let now = filter.get();
        let selected_tags: BTreeSet<String> = now.tags.iter().cloned().collect();
        let space_lower = now
            .space
            .as_ref()
            .map(|s| s.as_str().to_ascii_lowercase())
            .unwrap_or_default();
        let mut opts = vec![
            DropdownOption::new("action:keyword", "Filter by keyword...")
                .icon(IconName::Filter)
                .detail("/"),
        ];
        opts.extend(
            [None, Some(RecordKind::Document), Some(RecordKind::File)].map(|kind| {
                let value = kind.map_or("", RecordKind::as_str);
                DropdownOption::new(format!("kind:{value}"), kind_label(kind))
                    .group("Show")
                    .checked(now.kind == kind)
            }),
        );
        opts.push(
            DropdownOption::new("only:sensitive", "Sensitive")
                .group("Show")
                .checked(now.sensitive),
        );
        if now.kind != Some(RecordKind::Document) {
            opts.push(
                DropdownOption::new("only:unattached", "Files on no document")
                    .group("Show")
                    .checked(now.unattached),
            );
            opts.extend(FileKind::VARIANTS.iter().map(|&file_type| {
                let value = format!("type:{}", file_type.as_str());
                DropdownOption::new(value, file_type_label(file_type))
                    .group("Type of file")
                    .checked(now.file_type == Some(file_type))
            }));
        }
        opts.push(
            DropdownOption::new("archived:exclude", "Active")
                .group("Status")
                .checked(!now.expiring && now.archived == ArchivedFilter::Exclude),
        );
        opts.push(
            DropdownOption::new("status:expiring", "Expiring soon")
                .group("Status")
                .checked(now.expiring),
        );
        opts.extend(
            [ArchivedFilter::Only, ArchivedFilter::Include].map(|archived| {
                let value = format!("archived:{}", archived.as_str());
                DropdownOption::new(value, archived_label(archived))
                    .group("Status")
                    .checked(now.archived == archived)
            }),
        );
        let show_origin_group = now.kind != Some(RecordKind::File)
            && (connectors_enabled
                || now.origin.is_some()
                || overview.get().is_some_and(|o| o.email_count > 0));
        if show_origin_group {
            opts.push(
                DropdownOption::new("origin:", "All origins")
                    .group("Origin")
                    .checked(now.origin.is_none()),
            );
            opts.extend([OriginFilter::Note, OriginFilter::Email].map(|origin| {
                let value = format!("origin:{}", origin.as_str());
                DropdownOption::new(value, origin_label(origin))
                    .group("Origin")
                    .checked(now.origin == Some(origin))
            }));
        }
        opts.extend(prefix_menu_options(
            known_prefixes,
            now.space.as_ref(),
            now.prefix.as_ref(),
        ));
        if selected_tags.len() < Tag::MAX_PER_DOCUMENT {
            let facet_connected_account = {
                let rel = related_tags.get();
                if !rel.is_empty() {
                    rel
                } else {
                    overview.get().map(|o| o.tags).unwrap_or_default()
                }
            };
            facet_connected_account.into_iter().for_each(|t| {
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

    let sort_label = Signal::derive(move || match effective_sort.get() {
        DocumentSortOrder::Relevance => "Relevance".to_string(),
        DocumentSortOrder::Created => "Created".to_string(),
        DocumentSortOrder::Title => "Title A-Z".to_string(),
        DocumentSortOrder::Expiring => "Expiring".to_string(),
        DocumentSortOrder::Version => "Most revised".to_string(),
        DocumentSortOrder::Updated => "Updated".to_string(),
    });

    let sort_menu_options = Signal::derive(move || {
        let cur = effective_sort.get();
        let mut opts = Vec::new();
        if searching.get() {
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
        let next = filter.get_untracked().with_space(next_space);
        let _ = on_filter.try_run((next, false));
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
            return;
        }
        if let Some(tag) = val.strip_prefix("tag:") {
            let _ = on_toggle_tag.try_run(tag.to_string());
            return;
        }
        let now = filter.get_untracked();
        let mut replace = true;
        let next = match val.split_once(':') {
            Some(("kind", kind)) => now.with_kind(kind.parse().ok()),
            Some(("type", file_type)) => {
                let chosen = FileKind::parse_case_insensitive(file_type);
                let file_type = chosen.filter(|_| chosen != now.file_type);
                ListFilter {
                    file_type,
                    ..now.with_kind(Some(RecordKind::File))
                }
            }
            Some(("only", "unattached")) => ListFilter {
                unattached: !now.unattached,
                ..now.with_kind(Some(RecordKind::File))
            },
            Some(("only", "sensitive")) => ListFilter {
                sensitive: !now.sensitive,
                ..now
            },
            Some(("status", "expiring")) => {
                let expiring = !now.expiring;
                if expiring {
                    let _ = on_reset_inline_for_expiring.try_run(());
                }
                ListFilter {
                    query: now.query.clone().filter(|_| !expiring),
                    sort: None,
                    expiring,
                    archived: ArchivedFilter::Exclude,
                    ..now
                }
            }
            Some(("archived", archived)) => {
                let chosen = archived.parse().unwrap_or_default();
                ListFilter {
                    expiring: false,
                    archived: if chosen == now.archived {
                        ArchivedFilter::Exclude
                    } else {
                        chosen
                    },
                    ..now
                }
            }
            Some(("origin", origin)) => ListFilter {
                origin: OriginFilter::parse_case_insensitive(origin),
                ..now
            },
            Some(("prefix", prefix)) => {
                replace = false;
                ListFilter {
                    prefix: parse_prefix(prefix),
                    ..now
                }
            }
            _ => return,
        };
        let _ = on_filter.try_run((next, replace));
    });

    let filter_placeholder = Signal::derive(move || match filter.get().space {
        Some(sp) => format!("Filter in {}...", sp.as_str()),
        None => "Filter records...".to_string(),
    });

    ListToolbarMenus {
        scope_label,
        scope_menu_options,
        filter_active,
        filter_menu_options,
        sort_label,
        sort_menu_options,
        filter_placeholder,
        handle_scope_select,
        handle_filter_select,
    }
}

#[component]
fn NewDocumentButton(upload: UploadPickerState, open_create: Callback<()>) -> impl IntoView {
    let current = upload.upload;
    view! {
        <button type="button" class="btn btn-sm" aria-label="New document" aria-haspopup="dialog"
            disabled=move || current.chosen_in_list.get() || current.pending_choice.with(Option::is_some)
                || current.upload_state.with(|state| state.would_be_lost())
            on:click=move |_| open_create.run(())>
            <Icon name=IconName::Plus size=IconSize::Sm />
            "New"
        </button>
    }
}

#[component]
pub(super) fn ListDesktopTopbar(
    is_desktop_rail: Signal<bool>,
    show_rail_expand: Signal<bool>,
    on_expand_rail: Callback<()>,
    on_open_palette: Callback<()>,
    filter: Signal<ListFilter>,
    menus: ListToolbarMenus,
    show_space_menu: Signal<bool>,
    show_filters: Signal<bool>,
    show_keyword_input: Signal<bool>,
    filter_input: ReadSignal<String>,
    filter_input_ref: NodeRef<leptos::html::Input>,
    set_keyword_filter_open: WriteSignal<bool>,
    upload: UploadPickerState,
    open_create: Callback<()>,
    on_filter: Callback<(ListFilter, bool)>,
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
                                    <span class="topbar-title-crumb">"All records"</span>
                                }
                            >
                                <div
                                    class="topbar-scope-menu"
                                    class:topbar-scope-menu-muted=move || filter.with(|now| !now.tags.is_empty())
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
                                let current_tags = filter.get().tags;
                                let total = current_tags.len();
                                current_tags
                                    .into_iter()
                                    .enumerate()
                                    .map(|(idx, tag)| {
                                        let is_last = idx + 1 == total;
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
                                                    let mut next = filter.get_untracked();
                                                    next.tags.truncate(idx + 1);
                                                    let _ = on_filter.try_run((next, false));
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

                        <Show when=move || show_filters.get()>
                            <DropdownMenu
                                label="Filter"
                                icon=IconName::Filter
                                aria_label=FILTER_MENU
                                sheet_title="Filter"
                                options=menus.filter_menu_options
                                variant=DropdownVariant::Secondary
                                align=DropdownAlign::Right
                                active=menus.filter_active
                                on_select=menus.handle_filter_select
                            />
                        </Show>
                        <NewDocumentButton upload open_create />
                        <UploadToggleButton state=upload />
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
    upload: UploadPickerState,
    open_create: Callback<()>,
    show_space_menu: Signal<bool>,
    show_filters: Signal<bool>,
    show_keyword_input: Signal<bool>,
    filter_input: ReadSignal<String>,
    filter_input_ref: NodeRef<leptos::html::Input>,
    set_keyword_filter_open: WriteSignal<bool>,
    on_set_sort: Callback<DocumentSortOrder>,
    on_inline_input: Callback<String>,
    on_clear_inline: Callback<()>,
) -> impl IntoView {
    view! {
        <Show when=move || !is_desktop_rail.get()>
            <div class="collection-filterbar">
                <div class="collection-menus collection-menus-mobile">
                    <Show when=move || show_space_menu.get()>
                        <DropdownMenu
                            label=menus.scope_label
                            aria_label="Switch space scope"
                            sheet_title="Space"
                            options=menus.scope_menu_options
                            variant=DropdownVariant::Secondary
                            align=DropdownAlign::Left
                            on_select=menus.handle_scope_select
                        />
                    </Show>
                    <Show when=move || show_filters.get()>
                        <DropdownMenu
                            label="Filter"
                            icon=IconName::Filter
                            aria_label=FILTER_MENU
                            sheet_title="Filter"
                            options=menus.filter_menu_options
                            variant=DropdownVariant::Secondary
                            align=DropdownAlign::Left
                            active=menus.filter_active
                            on_select=menus.handle_filter_select
                        />
                        <DropdownMenu
                            label=menus.sort_label
                            aria_label="Sort the list"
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
                    </Show>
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
                    <NewDocumentButton upload open_create />
                    <UploadToggleButton state=upload />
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
    filter: Signal<ListFilter>,
    on_filter: Callback<(ListFilter, bool)>,
    on_clear_all: Callback<()>,
) -> impl IntoView {
    let chips = Memo::new(move |_| filter.with(filter_chips));
    view! {
        <Show when=move || !chips.with(Vec::is_empty)>
            <div class="collection-active-chips" aria-label="Active filters">
                {move || chips.get().into_iter().map(|(label, rest)| {
                    let aria_label = format!("Remove filter {label}");
                    view! {
                        <ActiveFilterChip
                            label=label
                            aria_label=aria_label
                            on_remove=Callback::new(move |()| {
                                let _ = on_filter.try_run((rest.clone(), false));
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
    filter: Signal<ListFilter>,
    on_filter: Callback<(ListFilter, bool)>,
) -> impl IntoView {
    view! {
        <Show when=move || show.get()>
            <button
                type="button"
                class="expiry-notice-strip"
                on:click=move |_| {
                    let next = ListFilter {
                        sort: None,
                        expiring: true,
                        ..filter.get_untracked()
                    };
                    let _ = on_filter.try_run((next, false));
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
