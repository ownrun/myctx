use leptos::prelude::*;
use myctx_types::QuestionUuid;

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{Loaded, PageFrame, RouteLink};
use crate::routes::{ConsoleRoute, SettingsRoute};
use crate::ui::{format_relative_future_ts, record_level_label};

/// What an agent asks to do, for the person who decides.
#[component]
pub fn QuestionView(
    api: ConsoleApi,
    id: QuestionUuid,
    on_navigate: Callback<ConsoleRoute>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    view! {
        <PageFrame title=Signal::stored("Question".to_string())>
            <Loaded
                load=move || api.question(id)
                missing="This question is no longer open. The agent can ask again."
                on_auth_err=on_auth_err
                show=move |question| {
                    let agent = ConsoleRoute::Settings(SettingsRoute::agents(Some(question.agent_id)));
                    let closed = question.records.is_empty();
                    view! {
                        <h2><bdi>{question.agent_name}</bdi>" asks for access"</h2>
                        {question.why.map(|why| view! { <p><bdi>{why}</bdi></p> })}
                        <p class="muted">
                            {if closed {
                                "This question is no longer open. The agent can ask again.".to_string()
                            } else {
                                format!("You can answer until {}.", format_relative_future_ts(question.answer_until))
                            }}
                        </p>
                        <div class="flush-list">
                            {question.records.into_iter().map(|record| view! {
                                <div class="flush-row">
                                    <div class="row-main">
                                        <RouteLink
                                            route=ConsoleRoute::record(record.id, record.kind)
                                            on_navigate=on_navigate
                                            class="row-title"
                                        >
                                            {record.title}
                                        </RouteLink>
                                        <span class="row-sub">
                                            {record.space.into_inner()}
                                            {record.sensitive.then_some(" \u{00B7} Sensitive")}
                                        </span>
                                    </div>
                                    <span>{record_level_label(record.asked)}</span>
                                </div>
                            }).collect_view()}
                        </div>
                        <p>
                            <RouteLink route=agent on_navigate=on_navigate>"Access of this agent"</RouteLink>
                        </p>
                    }
                }
            />
        </PageFrame>
    }
}
