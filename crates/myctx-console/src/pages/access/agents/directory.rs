use std::collections::HashSet;

use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::access::{AgentView, InactiveAgentView};
use myctx_types::AgentId;

use crate::pages::access::agents::model::{display_agent_name, is_agent_connected};
use crate::pages::access::agents::state::AgentsState;
use crate::routes::SettingsRoute;
use crate::ui::{
    EmptyState, InlineFilterInput, consume_spa_click, format_relative_past_ts, format_ts_iso,
};

/// All assistants, with a filter.
#[component]
pub(super) fn AgentDirectory(
    state: AgentsState,
    directory: Vec<AgentView>,
    /// Those whose name can be forgotten.
    inactive_ids: HashSet<AgentId>,
    cur_now: f64,
) -> impl IntoView {
    let dir_store = StoredValue::new(directory);
    let inactive_store = StoredValue::new(inactive_ids);
    let filtered_agents = Memo::new(move |_| {
        let q = state.dir_query.get().trim().to_ascii_lowercase();
        dir_store.with_value(|dir| {
            dir.iter()
                .filter(|agent| {
                    q.is_empty()
                        || display_agent_name(agent).to_ascii_lowercase().contains(&q)
                        || agent.client.to_ascii_lowercase().contains(&q)
                        || agent.issuer.to_ascii_lowercase().contains(&q)
                })
                .cloned()
                .collect::<Vec<_>>()
        })
    });

    view! {
        <div class="agents-filter-bar">
            <InlineFilterInput
                value=Signal::derive(move || state.dir_query.get())
                placeholder=Signal::stored("Filter...".to_string())
                aria_label=Signal::stored("Filter assistants".to_string())
                wrap_class="collection-search-wrap agents-filter-wrap"
                on_input=Callback::new(move |val| state.set_dir_query.set(val))
                on_clear=Callback::new(move |()| state.set_dir_query.set(String::new()))
            />
        </div>
        <table>
            <thead>
                <tr>
                    <th>"Assistant"</th>
                    <th>"Access"</th>
                    <th class="wide">"Last seen"</th>
                </tr>
            </thead>
            <tbody>
                <For
                    each=move || filtered_agents.get()
                    key=move |agent| (
                        agent.id.clone(),
                        agent.name.clone(),
                        agent.revision,
                        agent.seen,
                        is_agent_connected(agent, cur_now),
                        inactive_store.with_value(|s| s.contains(&agent.id)),
                    )
                    children=move |agent| {
                        let is_inactive = inactive_store
                            .with_value(|s| s.contains(&agent.id));
                        let dup_name = dir_store.with_value(|dir| {
                            dir.iter().any(|other| {
                                other.id != agent.id && display_agent_name(other) == display_agent_name(&agent)
                            })
                        });
                        let connected = is_agent_connected(&agent, cur_now);
                        view! { <DirectoryRow state agent connected is_inactive dup_name /> }
                    }
                />
            </tbody>
        </table>
        {move || filtered_agents.with(Vec::is_empty).then(|| view! {
            <EmptyState title="No matching assistants.">
                <button
                    type="button"
                    class="btn btn-sm"
                    on:click=move |_| state.set_dir_query.set(String::new())
                >
                    "Clear filter"
                </button>
            </EmptyState>
        })}
    }
}

#[component]
fn DirectoryRow(
    state: AgentsState,
    agent: AgentView,
    connected: bool,
    is_inactive: bool,
    /// Another assistant has the same name.
    dup_name: bool,
) -> impl IntoView {
    let aid_open = agent.id.clone();
    let aid_forget = agent.id.clone();
    let name = display_agent_name(&agent);
    let name_forget = name.clone();
    let href = format!("/?tab=agents&agent={}", agent.id.as_str());
    let limit_label = if !agent.selected {
        "Everything"
    } else if !agent.records.is_empty() || !agent.circles.is_empty() {
        "Selected"
    } else {
        "None"
    };
    let dup_sub = dup_name.then(|| {
        if agent.client == "external-as" {
            agent.issuer.as_str().to_string()
        } else {
            agent.client.clone()
        }
    });
    let seen_label = format_relative_past_ts(agent.seen);
    let seen_raw = format_ts_iso(agent.seen);
    view! {
        <tr>
            <td>
                <a
                    href=href
                    on:click=move |ev: ev::MouseEvent| {
                        if !consume_spa_click(&ev) {
                            return;
                        }
                        let _ = state.on_select_route.try_run(SettingsRoute::agents(Some(aid_open.clone())));
                    }
                >
                    <strong><bdi>{name}</bdi></strong>
                </a>
                {(!connected).then(|| view! {
                    <small>"Disconnected"</small>
                })}
                {dup_sub.map(|sub| view! {
                    <small>{sub}</small>
                })}
                {is_inactive.then(|| view! {
                    <button
                        type="button"
                        class="btn btn-ghost btn-sm"
                        disabled=move || state.saving.get()
                        on:click=move |_| state.open_forget(aid_forget.clone(), name_forget.clone())
                    >
                        "Forget"
                    </button>
                })}
            </td>
            <td>{limit_label}</td>
            <td class="wide" title=seen_raw>{seen_label}</td>
        </tr>
    }
}

/// Names of assistants that are in the list no longer.
#[component]
pub(super) fn SavedNames(
    state: AgentsState,
    older_inactive: Vec<InactiveAgentView>,
) -> impl IntoView {
    (!older_inactive.is_empty()).then(|| {
        view! {
            <details>
                <summary>{format!("Saved names ({})", older_inactive.len())}</summary>
                {older_inactive.into_iter().map(|saved| {
                    let aid = saved.agent_id;
                    let name = saved.name;
                    let name_btn = name.clone();
                    view! {
                        <p>
                            <bdi>{name}</bdi>
                            " "
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=move || state.saving.get()
                                on:click=move |_| state.open_forget(aid.clone(), name_btn.clone())
                            >
                                "Forget"
                            </button>
                        </p>
                    }
                }).collect_view()}
            </details>
        }
    })
}
