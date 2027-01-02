use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::access::AgentView;

use crate::pages::access::agents::model::display_agent_name;
use crate::pages::access::agents::state::AgentsState;
use crate::ui::{format_day_time_ts, format_ts_iso};

/// The name of an assistant, which the person can change, and when it was last used.
#[component]
pub(super) fn AgentHeading(state: AgentsState, agent: AgentView, connected: bool) -> impl IntoView {
    let shared = agent.client == "external-as";
    let initial_name = agent.name.clone();
    let on_rename_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        state.submit_rename(state.rename_value.get_untracked());
    };

    view! {
        <div class="row">
            <h1><bdi>{display_agent_name(&agent)}</bdi></h1>
            {move || (!shared && !state.editing.get() && !state.renaming.get()).then(|| {
                let initial_name = initial_name.clone();
                view! {
                    <button
                        type="button"
                        class="btn btn-ghost"
                        disabled=move || state.loading.get() || state.saving.get()
                        on:click=move |_| {
                            state.set_rename_initial.set(initial_name.clone());
                            state.set_rename_value.set(initial_name.clone());
                            state.set_renaming.set(true);
                        }
                    >
                        "Rename"
                    </button>
                }
            })}
        </div>

        {move || state.renaming.get().then(|| {
            view! {
                <form class="row" on:submit=on_rename_submit>
                    <input
                        type="text"
                        aria-label="Assistant name"
                        maxlength="80"
                        disabled=move || state.saving.get()
                        prop:value=move || state.rename_value.get()
                        on:input=move |ev| state.set_rename_value.set(event_target_value(&ev))
                    />
                    <button
                        type="submit"
                        class="btn"
                        disabled=move || state.saving.get() || state.rename_value.get().trim().is_empty()
                    >
                        "Save name"
                    </button>
                    <button
                        type="button"
                        class="btn"
                        disabled=move || state.saving.get()
                        on:click=move |_| {
                            state.set_renaming.set(false);
                            state.set_action_error.set(None);
                            let _ = state.on_unsaved.try_run(false);
                        }
                    >
                        "Cancel"
                    </button>
                </form>
            }
        })}

        <p title=format_ts_iso(agent.seen)>
            {(!connected).then(|| view! { <strong>"Disconnected"</strong>". " })}
            {format!("Last used {}", format_day_time_ts(agent.seen))}
            {(!connected).then_some(". Limits apply on reconnect.")}
            {shared.then_some(". Applies to all unidentified apps.")}
        </p>
    }
}
