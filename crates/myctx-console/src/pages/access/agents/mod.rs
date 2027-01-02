mod actions;
mod approvals;
mod defaults;
mod directory;
mod effects;
mod levels;
mod model;
mod name;
mod questions;
mod reach;
mod records;
mod sign_in;
mod state;
#[cfg(test)]
mod tests;
mod top_bar;

use std::collections::HashSet;

use leptos::prelude::*;
use myctx_console_api::access::InactiveAgentView;
use myctx_types::AgentId;

use self::approvals::AgentApprovals;
use self::defaults::NewAgentLimit;
use self::directory::{AgentDirectory, SavedNames};
use self::effects::install_agents_effects;
use self::levels::AgentLevels;
use self::model::{display_agent_name, is_agent_connected};
use self::name::AgentHeading;
use self::questions::AgentQuestions;
use self::reach::AgentReach;
use self::records::AgentRecords;
use self::sign_in::AgentSignIn;
use self::state::{AgentsInputs, AgentsState};
use self::top_bar::{AgentsMobileHeader, AgentsTopBar};
use crate::api::{ApiClientError, ConsoleApi};
use crate::app::ShellContext;
use crate::components::RouteLink;
use crate::routes::{ConsoleRoute, FlashMessage, SettingsRoute, is_auth_redirect_error};
use crate::ui::{ConfirmModal, EmptyState, FlashError, LoadingBox};

#[component]
pub fn AgentsSettingsView(
    api: ConsoleApi,
    connectors_enabled: bool,
    route: Signal<SettingsRoute>,
    on_pending_count: Callback<usize>,
    on_select_route: Callback<SettingsRoute>,
    on_navigate: Callback<ConsoleRoute>,
    on_unsaved: Callback<bool>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let state = AgentsState::new(AgentsInputs {
        api,
        route,
        on_pending_count,
        on_select_route,
        on_navigate,
        on_unsaved,
        on_flash,
        on_auth_err,
    });
    install_agents_effects(state);

    let shell = use_context::<ShellContext>();
    let confirm_busy = Signal::derive(move || state.saving.get());
    let is_desktop_rail = move || shell.is_none_or(|s| s.is_desktop_rail.get());
    let detail_id = Memo::new(move |_| {
        state
            .selected_agent_id
            .get()
            .filter(|id| state.agents.with(|list| list.iter().any(|a| &a.id == id)))
    });
    let approvals_page = Memo::new(move |_| route.get().approvals);

    view! {
        <>
            <Show when=is_desktop_rail>
                <AgentsTopBar state />
            </Show>

            <section class="agents">
                <Show when=move || !is_desktop_rail()>
                    <AgentsMobileHeader state />
                </Show>

                {move || state.load_error.get().map(|err| view! {
                    <FlashError
                        message=format!("Could not load assistants: {}", err.message)
                        on_retry=Callback::new(move |()| {
                            if !state.loading.get_untracked() && !state.saving.get_untracked() {
                                state.load_agents();
                            }
                        })
                    />
                })}

                <AgentQuestions state />

                {move || state.selected_agent_id.get().is_none().then(|| state.inactive_error.get().map(|msg| view! {
                    <FlashError
                        message=format!("Could not load the inactive assistants: {msg}")
                        on_retry=Callback::new(move |()| {
                            if !state.loading.get_untracked() && !state.saving.get_untracked() {
                                state.load_agents();
                            }
                        })
                    />
                }))}

                {move || {
                    let assistant = state.selected_agent_id.get();
                    let label = if assistant.is_some() { "What it did" } else { "What assistants did" };
                    let route = ConsoleRoute::Actions { assistant, access_only: false };
                    view! { <p><RouteLink route on_navigate class="inline-link">{label}</RouteLink></p> }
                }}

                <Show when=move || state.selected_agent_id.get().is_none()>
                    {move || state.api_store.try_get_value().map(|api| view! { <NewAgentLimit api on_auth_err /> })}
                </Show>

                {move || state.action_error.get().map(|err| view! {
                    <FlashError
                        message=err
                        on_dismiss=Callback::new(move |()| state.set_action_error.set(None))
                    />
                })}

                {move || detail_id.get().map(|agent_id| {
                    let api = state.api_store.try_get_value()?;
                    let name_id = agent_id.clone();
                    let agent_name = Signal::derive(move || {
                        state.agents.with(|list| {
                            list.iter().find(|a| a.id == name_id).map(display_agent_name).unwrap_or_default()
                        })
                    });
                    let all = approvals_page.get();
                    let approvals = view! {
                        <AgentApprovals
                            api=api.clone()
                            agent_id=agent_id.clone()
                            agent_name
                            all
                            refresh=state.refreshes.into()
                            on_navigate
                            on_auth_err
                        />
                    };
                    if all {
                        return Some(approvals.into_any());
                    }
                    let header_id = agent_id.clone();
                    Some(view! {
                        {move || state.agents
                            .with(|list| list.iter().find(|a| a.id == header_id).cloned())
                            .map(|agent| {
                                let connected = is_agent_connected(&agent, state.now_ms.get());
                                view! { <AgentHeading state agent connected /> }
                            })}
                        <AgentLevels
                            api
                            agent_id
                            agents=state.agents
                            set_agents=state.set_agents
                            connectors_enabled
                            now_ms=state.now_ms
                            saving=state.saving
                            set_saving=state.set_saving
                            disabled=Signal::derive(move || state.editing.get() || state.loading.get())
                            on_saved=Callback::new(move |()| {
                                let _ = state.on_flash.try_run(FlashMessage::ok("Access updated."));
                            })
                            on_failed=Callback::new(move |err: ApiClientError| {
                                if is_auth_redirect_error(&err) {
                                    let _ = state.on_auth_err.try_run(err);
                                    return;
                                }
                                if err.ambiguous || err.status == 409 {
                                    state.load_agents();
                                }
                                state.set_action_error.set(Some(err.message));
                            })
                        />
                        {approvals}
                    }.into_any())
                })}

                {move || {
                    // Read here and not in the parts, because the body of a component does not run again.
                    let _ = state.connected_agent_ids.get();
                    let cur_now = state.now_ms.get_untracked();
                    let all_agents = state.agents.get();
                    let all_inactive = state.inactive.get();
                    let inactive_ids: HashSet<AgentId> =
                        all_inactive.iter().map(|i| i.agent_id.clone()).collect();

                    // Agent detail view
                    if let Some(sel_id) = state.selected_agent_id.get() {
                        let maybe_agent = all_agents.into_iter().find(|a| a.id == sel_id);
                        let Some(agent) = maybe_agent else {
                            return if !state.loaded.get() || state.loading.get() {
                                view! { <LoadingBox message="Loading access..." /> }.into_any()
                            } else {
                                view! {
                                    <EmptyState title="Assistant unavailable" />
                                }.into_any()
                            };
                        };

                        if approvals_page.get() {
                            return ().into_any();
                        }

                        let connected = is_agent_connected(&agent, cur_now);
                        return view! {
                            <>
                                <AgentReach state agent=agent.clone() connected connectors_enabled />
                                <AgentRecords state agent=agent.clone() connected cur_now />
                                <AgentSignIn agent cur_now />
                            </>
                        }.into_any();
                    }

                    // Directory view
                    let directory = all_agents;
                    if !state.loaded.get() && directory.is_empty() {
                        return view! { <LoadingBox message="Loading access..." /> }.into_any();
                    }

                    let dir_ids: HashSet<AgentId> = directory.iter().map(|e| e.id.clone()).collect();
                    let older_inactive: Vec<InactiveAgentView> = all_inactive
                        .into_iter()
                        .filter(|row| !dir_ids.contains(&row.agent_id))
                        .collect();

                    view! {
                        <>
                            {if !directory.is_empty() {
                                view! { <AgentDirectory state directory inactive_ids cur_now /> }.into_any()
                            } else if !state.loading.get() && state.load_error.get().is_none() {
                                view! {
                                    <EmptyState title="No assistants yet" />
                                }.into_any()
                            } else {
                                ().into_any()
                            }}
                            <SavedNames state older_inactive />
                        </>
                    }.into_any()
                }}

                {move || state.confirm_forget.get().map(|pending| view! {
                    <ConfirmModal
                        spec=pending.spec
                        busy=confirm_busy
                        on_confirm=Callback::new(move |()| state.execute_forget())
                        on_cancel=Callback::new(move |()| state.set_confirm_forget.set(None))
                    />
                })}
            </section>
        </>
    }
}
