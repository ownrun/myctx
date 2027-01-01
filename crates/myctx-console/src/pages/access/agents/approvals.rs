use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::Timestamp;
use myctx_console_api::access::{
    AgentApprovalView, AgentApprovalsQuery, DeniedRequestView, EndedApprovalsResponse,
};
use myctx_types::{AgentId, RecordKind, RecordLevel};

use crate::api::{ApiCall, ApiClientError, ConsoleApi};
use crate::components::{Loaded, RouteLink};
use crate::routes::{ConsoleRoute, SettingsRoute};
use crate::ui::{
    AliveGuard, FlashError, format_day_time_ts, format_relative_past_ts, format_ts_iso, try_focus,
};

/// How many approvals the page of an agent shows.
const RECENT: u32 = 3;

/// What the person allowed one agent: on its page those used last and what was denied, or `all` as a page.
#[component]
pub(super) fn AgentApprovals(
    api: ConsoleApi,
    agent_id: AgentId,
    #[prop(into)] agent_name: Signal<String>,
    all: bool,
    /// Loads again when this changes.
    refresh: Signal<u32>,
    on_navigate: Callback<ConsoleRoute>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let busy = RwSignal::new(false);
    let error = RwSignal::new(Option::<String>::None);
    let changed = RwSignal::new(0u32);
    let section = NodeRef::<leptos::html::Section>::new();
    let client = StoredValue::new((api, agent_id.clone()));

    let run = move |call: ApiCall<EndedApprovalsResponse>| {
        let Some(alive) = alive.token().filter(|_| !busy.get_untracked()) else {
            return;
        };
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            let done = call.await;
            if !alive.load(Ordering::Acquire) {
                return;
            }
            busy.set(false);
            match done {
                Ok(_) => {
                    // The button goes away with what it ended.
                    if let Some(section) = section.get_untracked() {
                        try_focus(&section);
                    }
                    changed.update(|n| *n += 1);
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => error.set(Some(err.message)),
            }
        });
    };
    let name = move |approval: &AgentApprovalView, used: String| {
        let route = ConsoleRoute::record(approval.record_id, approval.kind);
        let title = approval.title.clone();
        view! {
            <span class="approval-name">
                <RouteLink route on_navigate>
                    <bdi>{title}</bdi>
                </RouteLink>
                <small title=approval.last_read_at.map(format_ts_iso)>{used}</small>
            </span>
        }
    };
    let row = move |approval: AgentApprovalView| {
        let record = approval.record_id;
        let read = approval.last_read_at.map_or_else(
            || "Never read".to_string(),
            |at| format!("Read {}", format_relative_past_ts(at)),
        );
        let ends = approval.ends_at.map_or_else(
            || "Until you end it".to_string(),
            |at| format!("Until {}", format_day_time_ts(at)),
        );
        view! {
            <li>
                {name(&approval, format!("{read} \u{00B7} {}", place(&approval)))}
                <span class="approval-level">{level_words(approval.kind, approval.level)}</span>
                <span class="approval-ends">{ends}</span>
                <button
                    type="button"
                    class="btn btn-danger"
                    aria-label=format!("End access to {}", approval.title)
                    disabled=move || busy.get()
                    on:click=move |_| client.with_value(|(api, agent)| run(api.end_approval(agent, record)))
                >
                    "End"
                </button>
            </li>
        }
    };
    // During a pause no denial ends anything.
    let ask_again = |at: Timestamp, paused: Option<Timestamp>| {
        let at = paused.map_or(at, |until| until.max(at));
        format!("Can ask again {}", format_day_time_ts(at))
    };
    let denied_row = move |denied: AgentApprovalView, paused: Option<Timestamp>| {
        let asked = level_words(denied.kind, denied.level).to_lowercase();
        view! {
            <li>
                {name(&denied, place(&denied))}
                <span class="approval-level">{format!("Asked to {asked}")}</span>
                <span class="approval-ends">{denied.ends_at.map(|at| ask_again(at, paused))}</span>
            </li>
        }
    };
    let denied_request = move |denied: DeniedRequestView, paused: Option<Timestamp>| {
        view! {
            <li>
                <span class="approval-name"><bdi>{denied.about}</bdi></span>
                <span class="approval-level">"Asked you to allow it"</span>
                <span class="approval-ends">{ask_again(denied.ends_at, paused)}</span>
            </li>
        }
    };

    view! {
        <section class="approvals" tabindex="-1" node_ref=section>
            {if all {
                let back = ConsoleRoute::Settings(SettingsRoute::agents(Some(agent_id)));
                view! {
                    <RouteLink route=back on_navigate>"Back to "<bdi>{agent_name}</bdi></RouteLink>
                    <h1>"What "<bdi>{agent_name}</bdi>" is allowed to open"</h1>
                    <p>"Records you approved. What it may do without asking is on its page."</p>
                }.into_any()
            } else {
                view! { <h2>"Recently used approvals"</h2> }.into_any()
            }}
            {move || error.get().map(|message| view! { <FlashError message /> })}
            <Loaded
                load=move || {
                    refresh.track();
                    changed.track();
                    client.with_value(|(api, agent)| {
                        api.agent_approvals(agent, AgentApprovalsQuery { limit: (!all).then_some(RECENT) })
                    })
                }
                on_auth_err=on_auth_err
                show=move |list| {
                    let empty = list.approvals.is_empty();
                    let every = client.with_value(|(_, agent)| {
                        ConsoleRoute::Settings(SettingsRoute::agent_approvals(agent.clone()))
                    });
                    let can_ask = all || list.denied.is_empty() && list.denied_requests.is_empty() && list.paused_until.is_none();
                    view! {
                        {if empty {
                            view! { <p>"Nothing. It asks when it needs a record."</p> }.into_any()
                        } else {
                            view! {
                                <ul class="approval-list">
                                    {list.approvals.into_iter().map(row).collect_view()}
                                </ul>
                            }.into_any()
                        }}
                        {if !all {
                            view! {
                                <p>
                                    <RouteLink route=every on_navigate>
                                        "Everything "<bdi>{agent_name}</bdi>
                                        {format!(" is allowed to open ({})", list.total)}
                                    </RouteLink>
                                </p>
                            }.into_any()
                        } else if !empty {
                            view! {
                                <button
                                    type="button"
                                    class="btn btn-danger"
                                    disabled=move || busy.get()
                                    on:click=move |_| client.with_value(|(api, agent)| run(api.end_all_approvals(agent)))
                                >
                                    "End all"
                                </button>
                            }.into_any()
                        } else {
                            ().into_any()
                        }}
                        {(!can_ask).then(|| view! {
                            <h2>"Not allowed"</h2>
                            {list.paused_until.map(|until| view! {
                                <p>
                                    {format!("You denied 5 of its requests in one day, so it cannot ask for anything until {}.", format_day_time_ts(until))}
                                </p>
                            })}
                            <ul class="approval-list">
                                {list.denied.into_iter().map(|denied| denied_row(denied, list.paused_until)).collect_view()}
                                {list.denied_requests.into_iter().map(|denied| denied_request(denied, list.paused_until)).collect_view()}
                            </ul>
                            <button
                                type="button"
                                class="btn"
                                disabled=move || busy.get()
                                on:click=move |_| client.with_value(|(api, agent)| run(api.let_ask_again(agent)))
                            >
                                "Let it ask again"
                            </button>
                        })}
                    }
                }
            />
        </section>
    }
}

fn place(approval: &AgentApprovalView) -> String {
    if approval.sensitive {
        format!("{} \u{00B7} Sensitive", approval.space)
    } else {
        approval.space.to_string()
    }
}

fn level_words(kind: RecordKind, level: RecordLevel) -> &'static str {
    match (level, kind) {
        (RecordLevel::Edit, RecordKind::Document) => "Read and edit",
        (RecordLevel::Edit, RecordKind::File) => "Read and replace",
        _ => "Read",
    }
}
