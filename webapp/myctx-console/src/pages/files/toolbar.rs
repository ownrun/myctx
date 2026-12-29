use leptos::prelude::*;
use myctx_console_api::content::ContentOverviewResponse;
use myctx_types::SpaceName;

use super::model::FilesFilter;
use crate::components::{
    KnownPrefixes, RouteLink, SidebarExpandButton, TopbarSearchButton, parse_prefix,
    prefix_menu_options, space_menu_options,
};
use crate::routes::{ConsoleRoute, FileKindFilter, FileShow};
use crate::ui::{
    ActiveFilterChip, DropdownAlign, DropdownMenu, DropdownOption, DropdownVariant, Icon, IconName,
    IconSize, InlineFilterInput,
};

#[derive(Clone, Copy)]
pub(super) struct FilesToolbarState {
    pub space_label: Signal<String>,
    pub space_active: Signal<bool>,
    pub space_menu_options: Signal<Vec<DropdownOption>>,
    pub on_select_space: Callback<String>,
    pub type_label: Signal<String>,
    pub type_active: Signal<bool>,
    pub type_menu_options: Signal<Vec<DropdownOption>>,
    pub on_select_type: Callback<String>,
    pub show_label: Signal<String>,
    pub show_active: Signal<bool>,
    pub show_menu_options: Signal<Vec<DropdownOption>>,
    pub on_select_show: Callback<String>,
    pub can_upload: Signal<bool>,
    pub picking_upload: ReadSignal<bool>,
    pub uploading: Signal<bool>,
    pub on_toggle_upload: Callback<()>,
}

impl FilesToolbarState {
    pub(super) fn new(
        filter: Signal<FilesFilter>,
        on_filter: Callback<FilesFilter>,
        overview: Signal<Option<ContentOverviewResponse>>,
        can_upload: Signal<bool>,
        picking_upload: ReadSignal<bool>,
        uploading: Signal<bool>,
        on_toggle_upload: Callback<()>,
    ) -> Self {
        let space_label = Signal::derive(move || {
            filter
                .get()
                .space
                .map_or_else(|| "All spaces".to_string(), SpaceName::into_inner)
        });
        let space_active = Signal::derive(move || filter.with(|f| f.space.is_some()));
        let space_menu_options = Signal::derive(move || {
            let cur = filter.with(|f| f.space.clone());
            space_menu_options(overview.get(), cur.as_ref().map_or("", SpaceName::as_str))
        });
        let on_select_space = Callback::new(move |val: String| {
            let _ = on_filter.try_run(FilesFilter {
                space: SpaceName::try_new(val).ok(),
                prefix: None,
                ..filter.get_untracked()
            });
        });

        let type_label = Signal::derive(move || {
            let k = filter.with(|f| f.kind);
            if k.is_all() {
                "Type".to_string()
            } else {
                k.label().to_string()
            }
        });
        let type_active =
            Signal::derive(move || filter.with(|f| !f.kind.is_all() || f.prefix.is_some()));
        let known = use_context::<KnownPrefixes>();
        let type_menu_options = Signal::derive(move || {
            let FilesFilter {
                kind: cur,
                space,
                prefix,
                ..
            } = filter.get();
            let prefixes = prefix_menu_options(known, space.as_ref(), prefix.as_ref());
            FileKindFilter::all_options()
                .map(|k| {
                    let val = k.query_value().unwrap_or_default().to_string();
                    let label = if k.is_all() { "All types" } else { k.label() };
                    DropdownOption::new(val, label)
                        .checked(cur == k)
                        .group("Type")
                })
                .chain(prefixes)
                .collect::<Vec<_>>()
        });
        let on_select_type = Callback::new(move |val: String| {
            let now = filter.get_untracked();
            let _ = on_filter.try_run(match val.strip_prefix("prefix:") {
                Some(prefix) => FilesFilter {
                    prefix: parse_prefix(prefix),
                    ..now
                },
                None => FilesFilter {
                    kind: FileKindFilter::from_query(Some(&val)),
                    ..now
                },
            });
        });

        let show_label = Signal::derive(move || filter.with(|f| f.show.label().to_string()));
        let show_active = Signal::derive(move || filter.with(|f| f.show != FileShow::All));
        let show_menu_options = Signal::derive(move || {
            let cur = filter.with(|f| f.show);
            FileShow::VARIANTS
                .into_iter()
                .map(|show| {
                    DropdownOption::new(show.query_value().unwrap_or_default(), show.label())
                        .checked(cur == show)
                })
                .collect::<Vec<_>>()
        });
        let on_select_show = Callback::new(move |val: String| {
            let _ = on_filter.try_run(FilesFilter {
                show: FileShow::from_query(Some(&val)),
                ..filter.get_untracked()
            });
        });

        Self {
            space_label,
            space_active,
            space_menu_options,
            on_select_space,
            type_label,
            type_active,
            type_menu_options,
            on_select_type,
            show_label,
            show_active,
            show_menu_options,
            on_select_show,
            can_upload,
            picking_upload,
            uploading,
            on_toggle_upload,
        }
    }
}

#[component]
fn UploadToggleButton(
    can_upload: Signal<bool>,
    picking_upload: ReadSignal<bool>,
    uploading: Signal<bool>,
    on_toggle_upload: Callback<()>,
) -> impl IntoView {
    view! {
        <Show when=move || can_upload.get()>
            <button
                type="button"
                class="btn btn-sm"
                class:btn-primary=move || !picking_upload.get()
                aria-expanded=move || if picking_upload.get() { "true" } else { "false" }
                disabled=move || uploading.get()
                on:click=move |_| {
                    let _ = on_toggle_upload.try_run(());
                }
            >
                {move || if picking_upload.get() {
                    view! { <Icon name=IconName::Close size=IconSize::Sm /> }.into_any()
                } else {
                    view! { <Icon name=IconName::Upload size=IconSize::Sm /> }.into_any()
                }}
                <span>{move || if picking_upload.get() { "Cancel" } else { "Upload" }}</span>
            </button>
        </Show>
    }
}

#[component]
pub(super) fn FilesDesktopTopbar(
    is_desktop_rail: Signal<bool>,
    show_rail_expand: Signal<bool>,
    on_expand_rail: Callback<()>,
    on_open_palette: Callback<()>,
    show_space_picker: Signal<bool>,
    show_file_filters: Signal<bool>,
    toolbar: FilesToolbarState,
) -> impl IntoView {
    view! {
        <Show when=move || is_desktop_rail.get()>
            <div class="canvas-topbar">
                <div class="canvas-topbar-inner">
                    <div class="canvas-topbar-left">
                        <SidebarExpandButton show=show_rail_expand on_expand=on_expand_rail />

                        <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Files scope">
                            <span class="topbar-title-crumb">"Files"</span>
                            <Show when=move || show_space_picker.get()>
                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                <div class="topbar-scope-menu">
                                    <DropdownMenu
                                        label=toolbar.space_label
                                        aria_label="Switch space scope"
                                        options=toolbar.space_menu_options
                                        variant=DropdownVariant::Ghost
                                        align=DropdownAlign::Left
                                        on_select=toolbar.on_select_space
                                    />
                                </div>
                            </Show>
                        </nav>
                    </div>

                    <TopbarSearchButton on_open=on_open_palette />

                    <div class="canvas-topbar-right">
                        <Show when=move || show_file_filters.get()>
                            <DropdownMenu
                                label=toolbar.show_label
                                aria_label="Choose which files to show"
                                sheet_title="Show"
                                options=toolbar.show_menu_options
                                variant=DropdownVariant::Secondary
                                align=DropdownAlign::Right
                                active=toolbar.show_active
                                on_select=toolbar.on_select_show
                            />
                            <DropdownMenu
                                label=toolbar.type_label
                                icon=IconName::Filter
                                aria_label="Filter files by type or prefix"
                                sheet_title="Filter"
                                options=toolbar.type_menu_options
                                variant=DropdownVariant::Secondary
                                align=DropdownAlign::Right
                                active=toolbar.type_active
                                on_select=toolbar.on_select_type
                            />
                        </Show>
                        <UploadToggleButton
                            can_upload=toolbar.can_upload
                            picking_upload=toolbar.picking_upload
                            uploading=toolbar.uploading
                            on_toggle_upload=toolbar.on_toggle_upload
                        />
                    </div>
                </div>
            </div>
        </Show>
    }
}

#[component]
pub(super) fn FilesMobileFilterbar(
    is_desktop_rail: Signal<bool>,
    show_space_picker: Signal<bool>,
    show_file_filters: Signal<bool>,
    toolbar: FilesToolbarState,
    filter_input: ReadSignal<String>,
    on_inline_input: Callback<String>,
    on_clear_inline: Callback<()>,
) -> impl IntoView {
    view! {
        <Show when=move || {
            !is_desktop_rail.get()
                && (show_file_filters.get() || show_space_picker.get() || toolbar.can_upload.get())
        }>
            <div class="collection-filterbar">
                <div class="collection-menus collection-menus-mobile files-menus">
                    <Show when=move || show_space_picker.get()>
                        <DropdownMenu
                            label=toolbar.space_label
                            aria_label="Switch space scope"
                            sheet_title="Space"
                            options=toolbar.space_menu_options
                            variant=DropdownVariant::Secondary
                            align=DropdownAlign::Left
                            active=toolbar.space_active
                            on_select=toolbar.on_select_space
                        />
                    </Show>
                    <Show when=move || show_file_filters.get()>
                        <DropdownMenu
                            label=toolbar.show_label
                            aria_label="Choose which files to show"
                            sheet_title="Show"
                            options=toolbar.show_menu_options
                            variant=DropdownVariant::Secondary
                            align=DropdownAlign::Left
                            active=toolbar.show_active
                            on_select=toolbar.on_select_show
                        />
                        <DropdownMenu
                            label=toolbar.type_label
                            icon=IconName::Filter
                            aria_label="Filter files by type or prefix"
                            sheet_title="Filter"
                            options=toolbar.type_menu_options
                            variant=DropdownVariant::Secondary
                            align=DropdownAlign::Left
                            active=toolbar.type_active
                            on_select=toolbar.on_select_type
                        />
                    </Show>
                    <UploadToggleButton
                        can_upload=toolbar.can_upload
                        picking_upload=toolbar.picking_upload
                        uploading=toolbar.uploading
                        on_toggle_upload=toolbar.on_toggle_upload
                    />
                </div>
                <Show when=move || show_file_filters.get()>
                    <InlineFilterInput
                        value=filter_input
                        placeholder=Signal::stored("Filter...".to_string())
                        aria_label=Signal::stored("Search files".to_string())
                        wrap_class="collection-search-wrap collection-keyword-row"
                        clear_label=Signal::stored("Clear file search".to_string())
                        on_input=on_inline_input
                        on_clear=on_clear_inline
                    />
                </Show>
            </div>
        </Show>
    }
}

#[component]
pub(super) fn FilesIntroRow(
    is_desktop_rail: Signal<bool>,
    filter_input: ReadSignal<String>,
    on_inline_input: Callback<String>,
    on_clear_inline: Callback<()>,
) -> impl IntoView {
    view! {
        <Show when=move || is_desktop_rail.get()>
            <div class="files-intro-row">
                <InlineFilterInput
                    value=filter_input
                    placeholder=Signal::stored("Filter...".to_string())
                    aria_label=Signal::stored("Search files".to_string())
                    wrap_class="collection-search-wrap files-inline-filter"
                    clear_label=Signal::stored("Clear file search".to_string())
                    clear_refocuses=true
                    on_input=on_inline_input
                    on_clear=on_clear_inline
                />
            </div>
        </Show>
    }
}

#[component]
pub(super) fn FilesActiveChips(
    filter: Signal<FilesFilter>,
    on_filter: Callback<FilesFilter>,
    on_clear_all: Callback<()>,
    on_navigate: Callback<ConsoleRoute>,
) -> impl IntoView {
    // What the chip says, and the filter without it.
    let chips = Signal::derive(move || {
        let now = filter.get();
        [
            now.space.as_ref().map(|space| {
                let rest = FilesFilter {
                    space: None,
                    ..now.clone()
                };
                (format!("Space: {}", space.as_str()), rest)
            }),
            now.prefix.as_ref().map(|prefix| {
                let rest = FilesFilter {
                    prefix: None,
                    ..now.clone()
                };
                (format!("Prefix: {}", prefix.as_str()), rest)
            }),
            (now.show != FileShow::All).then(|| {
                let rest = FilesFilter {
                    show: FileShow::All,
                    ..now.clone()
                };
                (now.show.label().to_string(), rest)
            }),
            (!now.kind.is_all()).then(|| {
                let rest = FilesFilter {
                    kind: FileKindFilter::ALL,
                    ..now.clone()
                };
                (now.kind.label().to_string(), rest)
            }),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
    });

    view! {
        <Show when=move || !chips.with(Vec::is_empty)>
            <div class="collection-active-chips" aria-label="Active filters">
                {move || chips.get().into_iter().map(|(label, rest)| view! {
                    <ActiveFilterChip
                        label=label
                        on_remove=Callback::new(move |()| {
                            let _ = on_filter.try_run(rest.clone());
                        })
                    />
                }).collect_view()}
                {move || {
                    let FilesFilter { space, prefix, .. } = filter.get();
                    prefix.map(|prefix| view! {
                        <RouteLink
                            route=ConsoleRoute::documents_in(space, Some(prefix))
                            on_navigate
                            class="inline-link collection-reset-link"
                        >
                            "Documents with this prefix"
                        </RouteLink>
                    })
                }}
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
