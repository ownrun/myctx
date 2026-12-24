use leptos::ev;
use leptos::prelude::*;
use myctx_types::SpaceName;
use myctx_ui::{
    ActiveFilterChip, DropdownAlign, DropdownMenu, DropdownOption, DropdownVariant, Icon, IconName,
    IconSize,
};
use strum::VariantArray;

use crate::components::{SidebarExpandButton, TopbarSearchButton};
use crate::routes::{ConsoleRoute, FileKindFilter};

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
    pub can_upload: Signal<bool>,
    pub picking_upload: ReadSignal<bool>,
    pub uploading: ReadSignal<bool>,
    pub on_toggle_upload: Callback<()>,
}

impl FilesToolbarState {
    #[allow(
        clippy::too_many_arguments,
        reason = "wires route signals and upload state into toolbar controls"
    )]
    pub(super) fn new(
        kind: Signal<FileKindFilter>,
        space: Signal<Option<SpaceName>>,
        query: Signal<Option<String>>,
        allowed_spaces: Signal<Vec<String>>,
        personal_space_store: StoredValue<String>,
        can_upload: Signal<bool>,
        picking_upload: ReadSignal<bool>,
        uploading: ReadSignal<bool>,
        on_toggle_upload: Callback<()>,
        on_update_route: Callback<(ConsoleRoute, bool)>,
    ) -> Self {
        let space_label = Signal::derive(move || {
            space
                .get()
                .map_or_else(|| "All spaces".to_string(), SpaceName::into_inner)
        });
        let space_active = Signal::derive(move || space.get().is_some());
        let space_menu_options = Signal::derive(move || {
            let cur = space.get().map(SpaceName::into_inner).unwrap_or_default();
            let personal = personal_space_store.try_get_value().unwrap_or_default();
            let mut opts = vec![
                DropdownOption::new("", "All spaces")
                    .icon(IconName::Layers)
                    .checked(cur.is_empty()),
            ];
            allowed_spaces.get().into_iter().for_each(|sp| {
                let checked = cur == sp;
                let is_personal = sp == personal;
                opts.push(
                    DropdownOption::new(sp.clone(), sp)
                        .detail(if is_personal { "Personal" } else { "Circle" })
                        .icon(if is_personal {
                            IconName::User
                        } else {
                            IconName::Users
                        })
                        .checked(checked),
                );
            });
            opts
        });
        let on_select_space = Callback::new(move |val: String| {
            let next_sp = (!val.is_empty())
                .then(|| SpaceName::try_new(val).ok())
                .flatten();
            let _ = on_update_route.try_run((
                ConsoleRoute::Files {
                    kind: kind.get_untracked(),
                    space: next_sp,
                    query: query.get_untracked(),
                },
                false,
            ));
        });

        let type_label = Signal::derive(move || {
            let k = kind.get();
            if k == FileKindFilter::All {
                "Type".to_string()
            } else {
                k.label().to_string()
            }
        });
        let type_active = Signal::derive(move || kind.get() != FileKindFilter::All);
        let type_menu_options = Signal::derive(move || {
            let cur = kind.get();
            FileKindFilter::VARIANTS
                .iter()
                .copied()
                .map(|k| {
                    let val = k.query_value().unwrap_or_default().to_string();
                    let label = if k == FileKindFilter::All {
                        "All types"
                    } else {
                        k.label()
                    };
                    DropdownOption::new(val, label).checked(cur == k)
                })
                .collect::<Vec<_>>()
        });
        let on_select_type = Callback::new(move |val: String| {
            let next_kind = FileKindFilter::from_query(if val.is_empty() {
                None
            } else {
                Some(val.as_str())
            });
            let _ = on_update_route.try_run((
                ConsoleRoute::Files {
                    kind: next_kind,
                    space: space.get_untracked(),
                    query: query.get_untracked(),
                },
                false,
            ));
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
    uploading: ReadSignal<bool>,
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
    can_access_vault: Signal<bool>,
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
                        </nav>
                    </div>

                    <TopbarSearchButton on_open=on_open_palette />

                    <div class="canvas-topbar-right">
                        <Show when=move || can_access_vault.get()>
                            <DropdownMenu
                                label=toolbar.type_label
                                icon=IconName::Filter
                                aria_label="Filter files by type"
                                sheet_title="File type"
                                options=toolbar.type_menu_options
                                variant=DropdownVariant::Secondary
                                align=DropdownAlign::Right
                                active=toolbar.type_active
                                on_select=toolbar.on_select_type
                            />
                            <UploadToggleButton
                                can_upload=toolbar.can_upload
                                picking_upload=toolbar.picking_upload
                                uploading=toolbar.uploading
                                on_toggle_upload=toolbar.on_toggle_upload
                            />
                        </Show>
                    </div>
                </div>
            </div>
        </Show>
    }
}

#[component]
pub(super) fn FilesMobileFilterbar(
    is_desktop_rail: Signal<bool>,
    toolbar: FilesToolbarState,
    filter_input: ReadSignal<String>,
    on_inline_input: Callback<String>,
    on_clear_inline: Callback<()>,
) -> impl IntoView {
    let filter_input_ref = NodeRef::<leptos::html::Input>::new();

    view! {
        <Show when=move || !is_desktop_rail.get()>
            <div class="collection-filterbar">
                <div class="collection-menus collection-menus-mobile">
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
                    <DropdownMenu
                        label=toolbar.type_label
                        icon=IconName::Filter
                        aria_label="Filter files by type"
                        sheet_title="File type"
                        options=toolbar.type_menu_options
                        variant=DropdownVariant::Secondary
                        align=DropdownAlign::Left
                        active=toolbar.type_active
                        on_select=toolbar.on_select_type
                    />
                    <UploadToggleButton
                        can_upload=toolbar.can_upload
                        picking_upload=toolbar.picking_upload
                        uploading=toolbar.uploading
                        on_toggle_upload=toolbar.on_toggle_upload
                    />
                </div>
                <div class="collection-search-wrap collection-keyword-row">
                    <span class="collection-search-icon" aria-hidden="true">
                        <Icon name=IconName::Filter size=IconSize::Sm />
                    </span>
                    <input
                        node_ref=filter_input_ref
                        type="text"
                        data-inline-filter="true"
                        class="collection-search-input"
                        maxlength="200"
                        placeholder="Filter files or indexed text..."
                        aria-label="Search files"
                        prop:value=move || filter_input.get()
                        on:input=move |ev| {
                            let _ = on_inline_input.try_run(event_target_value(&ev));
                        }
                        on:keydown=move |ev: ev::KeyboardEvent| {
                            if ev.key() == "Escape" {
                                ev.prevent_default();
                                ev.stop_propagation();
                                if !filter_input.get_untracked().is_empty() {
                                    let _ = on_clear_inline.try_run(());
                                } else if let Some(el) = filter_input_ref.get_untracked() {
                                    myctx_ui::report_browser_error(el.blur(), "blur element");
                                }
                            }
                        }
                    />
                    <Show when=move || !filter_input.get().is_empty()>
                        <button
                            type="button"
                            class="search-clear"
                            aria-label="Clear file search"
                            on:mousedown=|ev| ev.prevent_default()
                            on:click=move |_| {
                                let _ = on_clear_inline.try_run(());
                            }
                        >
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    </Show>
                </div>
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
    let filter_input_ref = NodeRef::<leptos::html::Input>::new();

    view! {
        <div class="files-intro-row">
            <p class="files-subnote">
                "Attachments across your documents. Files marked secret need your approval before an agent can download them."
            </p>
            <Show when=move || is_desktop_rail.get()>
                <div class="collection-search-wrap files-inline-filter">
                    <span class="collection-search-icon" aria-hidden="true">
                        <Icon name=IconName::Filter size=IconSize::Sm />
                    </span>
                    <input
                        node_ref=filter_input_ref
                        type="text"
                        data-inline-filter="true"
                        class="collection-search-input"
                        maxlength="200"
                        placeholder="Filter files or text..."
                        aria-label="Search files"
                        prop:value=move || filter_input.get()
                        on:input=move |ev| {
                            let _ = on_inline_input.try_run(event_target_value(&ev));
                        }
                        on:keydown=move |ev: ev::KeyboardEvent| {
                            if ev.key() == "Escape" {
                                ev.prevent_default();
                                ev.stop_propagation();
                                if !filter_input.get_untracked().is_empty() {
                                    let _ = on_clear_inline.try_run(());
                                } else if let Some(el) = filter_input_ref.get_untracked() {
                                    myctx_ui::report_browser_error(el.blur(), "blur element");
                                }
                            }
                        }
                    />
                    <Show when=move || !filter_input.get().is_empty()>
                        <button
                            type="button"
                            class="search-clear"
                            aria-label="Clear file search"
                            on:mousedown=|ev| ev.prevent_default()
                            on:click=move |_| {
                                let _ = on_clear_inline.try_run(());
                                if let Some(el) = filter_input_ref.get_untracked() {
                                    myctx_ui::hooks::try_focus(&el);
                                }
                            }
                        >
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    </Show>
                </div>
            </Show>
        </div>
    }
}

#[component]
pub(super) fn FilesActiveChips(
    kind: Signal<FileKindFilter>,
    space: Signal<Option<SpaceName>>,
    query: Signal<Option<String>>,
    on_update_route: Callback<(ConsoleRoute, bool)>,
    on_clear_all: Callback<()>,
) -> impl IntoView {
    let has_removable_chips =
        Signal::derive(move || space.get().is_some() || kind.get() != FileKindFilter::All);

    view! {
        <Show when=move || has_removable_chips.get()>
            <div class="collection-active-chips" aria-label="Active filters">
                {move || space.get().map(|sp| view! {
                    <ActiveFilterChip
                        label=format!("Space: {}", sp.as_str())
                        on_remove=Callback::new(move |()| {
                            let _ = on_update_route.try_run((
                                ConsoleRoute::Files {
                                    kind: kind.get_untracked(),
                                    space: None,
                                    query: query.get_untracked(),
                                },
                                false,
                            ));
                        })
                    />
                })}
                {move || (kind.get() != FileKindFilter::All).then(|| view! {
                    <ActiveFilterChip
                        label=kind.get().label().to_string()
                        on_remove=Callback::new(move |()| {
                            let _ = on_update_route.try_run((
                                ConsoleRoute::Files {
                                    kind: FileKindFilter::All,
                                    space: space.get_untracked(),
                                    query: query.get_untracked(),
                                },
                                false,
                            ));
                        })
                    />
                })}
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
