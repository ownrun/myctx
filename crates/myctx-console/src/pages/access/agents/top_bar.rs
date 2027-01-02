use leptos::ev;
use leptos::prelude::*;

use crate::app::ShellContext;
use crate::components::{SidebarExpandButton, TopbarSearchButton};
use crate::pages::access::agents::model::display_agent_name;
use crate::pages::access::agents::state::AgentsState;
use crate::routes::SettingsRoute;
use crate::ui::{Icon, IconName, IconSize, consume_spa_click};

/// With a side rail.
#[component]
pub(super) fn AgentsTopBar(state: AgentsState) -> impl IntoView {
    let shell = use_context::<ShellContext>();

    view! {
        <div class="canvas-topbar">
            <div class="canvas-topbar-inner">
                <div class="canvas-topbar-left">
                    {shell.map(|s| view! {
                        <SidebarExpandButton
                            show=s.show_rail_expand
                            on_expand=s.on_expand_rail
                        />
                    })}
                    <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Agents scope">
                        {move || match state.selected_agent_id.get() {
                            Some(sel_id) => {
                                let crumb_name = state.agents
                                    .with(|list| {
                                        list.iter()
                                            .find(|a| a.id == sel_id)
                                            .map(display_agent_name)
                                    })
                                    .unwrap_or_else(|| "Assistant".to_string());
                                view! {
                                    <>
                                        <a
                                            class="topbar-crumb-btn"
                                            href="/?tab=agents"
                                            on:click=move |ev: ev::MouseEvent| {
                                                if !consume_spa_click(&ev) {
                                                    return;
                                                }
                                                let _ = state.on_select_route.try_run(SettingsRoute::agents(None));
                                            }
                                        >
                                            "Assistants"
                                        </a>
                                        <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                        <span class="topbar-crumb-title">{crumb_name}</span>
                                    </>
                                }.into_any()
                            }
                            None => view! {
                                <span class="topbar-title-crumb">"Assistants"</span>
                            }.into_any(),
                        }}
                    </nav>
                </div>

                {shell.map(|s| view! {
                    <TopbarSearchButton on_open=s.on_open_command_palette />
                })}

                <div class="canvas-topbar-right">
                    <button
                        type="button"
                        class="rail-icon-btn"
                        aria-label="Refresh assistants"
                        title="Refresh"
                        disabled=move || state.loading.get() || state.saving.get()
                        on:click=move |_| state.load_agents()
                    >
                        <Icon name=IconName::Refresh size=IconSize::Sm />
                    </button>
                </div>
            </div>
        </div>
    }
}

/// Without a side rail.
#[component]
pub(super) fn AgentsMobileHeader(state: AgentsState) -> impl IntoView {
    view! {
        <header>
            {move || if state.selected_agent_id.get().is_some() {
                view! {
                    <a
                        href="/?tab=agents"
                        on:click=move |ev: ev::MouseEvent| {
                            if !consume_spa_click(&ev) {
                                return;
                            }
                            let _ = state.on_select_route.try_run(SettingsRoute::agents(None));
                        }
                    >
                        "All assistants"
                    </a>
                }.into_any()
            } else {
                view! {
                    <div class="heading-copy">
                        <h1>"Assistants"</h1>
                    </div>
                }.into_any()
            }}
            <button
                type="button"
                class="icon-btn"
                aria-label="Refresh"
                title="Refresh"
                disabled=move || state.loading.get() || state.saving.get()
                on:click=move |_| state.load_agents()
            >
                <Icon name=IconName::Refresh size=IconSize::Sm />
            </button>
        </header>
    }
}
