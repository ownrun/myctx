use leptos::ev;
use leptos::prelude::*;

use crate::pages::access::agents::state::AgentsState;
use crate::routes::ConsoleRoute;
use crate::ui::{FlashError, consume_spa_click, format_relative_past_ts};

/// What assistants ask. Only beside the list of all assistants.
#[component]
pub(super) fn AgentQuestions(state: AgentsState) -> impl IntoView {
    view! {
        {move || state.selected_agent_id.get().is_none().then(|| state.questions_error.get().map(|msg| view! {
            <FlashError
                message=format!("Could not load questions: {msg}")
                on_retry=Callback::new(move |()| {
                    if !state.loading.get_untracked() && !state.saving.get_untracked() {
                        state.load_agents();
                    }
                })
            />
        }))}

        {move || {
            let open = if state.selected_agent_id.get().is_none() { state.questions.get() } else { Vec::new() };
            (!open.is_empty()).then(|| view! {
                <h2>"Questions"</h2>
                <ul class="approval-list agent-questions">
                    {open.into_iter().map(|question| {
                        let route = ConsoleRoute::Question { id: question.id };
                        let asks = match question.records {
                            None => " asks for a change".to_string(),
                            Some(1) => " asks for 1 record".to_string(),
                            Some(count) => format!(" asks for {count} records"),
                        };
                        view! {
                            <li>
                                <a
                                    href=route.to_href()
                                    on:click=move |ev: ev::MouseEvent| {
                                        if consume_spa_click(&ev) {
                                            let _ = state.on_navigate.try_run(route.clone());
                                        }
                                    }
                                >
                                    <bdi>{question.agent_name}</bdi>
                                    {asks}
                                </a>
                                " "
                                <small>{format_relative_past_ts(question.asked_at)}</small>
                            </li>
                        }
                    }).collect_view()}
                </ul>
            })
        }}
    }
}
