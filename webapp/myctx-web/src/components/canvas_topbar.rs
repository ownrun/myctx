use leptos::prelude::*;

use crate::app::ShellContext;
use crate::ui::{Icon, IconName, IconSize};

/// Sidebar expand button shown in desktop `.canvas-topbar-left` when the rail is collapsed.
#[component]
pub fn SidebarExpandButton(
    #[prop(into)] show: Signal<bool>,
    on_expand: Callback<()>,
) -> impl IntoView {
    view! {
        <Show when=move || show.get()>
            <button
                type="button"
                class="rail-icon-btn"
                aria-label="Show navigation sidebar"
                title="Show sidebar ([)"
                on:click=move |_| {
                    let _ = on_expand.try_run(());
                }
            >
                <Icon name=IconName::Sidebar size=IconSize::Sm />
            </button>
        </Show>
    }
}

/// Centered "Search or jump..." command palette trigger inside a `.canvas-topbar`.
#[component]
pub fn TopbarSearchButton(on_open: Callback<()>) -> impl IntoView {
    view! {
        <div class="canvas-topbar-center">
            <button
                type="button"
                class="topbar-center-search-btn"
                aria-label="Search everything and jump"
                title="Search everything & jump (\u{2318}K)"
                on:click=move |_| {
                    let _ = on_open.try_run(());
                }
            >
                <span class="topbar-center-search-left">
                    <Icon name=IconName::Search size=IconSize::Sm />
                    <span>"Search or jump..."</span>
                </span>
                <kbd class="global-search-kbd" aria-hidden="true">"\u{2318}K"</kbd>
            </button>
        </div>
    }
}

/// Resolved shell-topbar signals pulled once from [`ShellContext`].
#[derive(Clone, Copy)]
pub struct ResolvedShellTopbar {
    pub is_desktop_rail: Signal<bool>,
    pub show_rail_expand: Signal<bool>,
    pub on_expand_rail: Callback<()>,
    pub on_open_mobile_menu: Callback<()>,
    pub on_open_palette: Callback<()>,
}

impl ResolvedShellTopbar {
    pub fn from_context() -> Self {
        let shell = use_context::<ShellContext>();
        Self {
            is_desktop_rail: Signal::derive(move || shell.is_none_or(|s| s.is_desktop_rail.get())),
            show_rail_expand: Signal::derive(move || {
                shell.is_some_and(|s| s.show_rail_expand.get())
            }),
            on_expand_rail: Callback::new(move |()| {
                if let Some(s) = shell {
                    let _ = s.on_expand_rail.try_run(());
                }
            }),
            on_open_mobile_menu: Callback::new(move |()| {
                if let Some(s) = shell {
                    let _ = s.on_open_mobile_menu.try_run(());
                }
            }),
            on_open_palette: Callback::new(move |()| {
                if let Some(s) = shell {
                    let _ = s.on_open_command_palette.try_run(());
                }
            }),
        }
    }
}
