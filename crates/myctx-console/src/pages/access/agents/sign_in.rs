use leptos::prelude::*;
use myctx_console_api::access::AgentView;

use crate::ui::{
    Icon, IconName, IconSize, format_relative_future_ts, format_relative_past_ts, format_ts_iso,
};

/// Where an assistant signed in, and what its tokens permit until they end.
#[component]
pub(super) fn AgentSignIn(agent: AgentView, cur_now: f64) -> impl IntoView {
    let seen_rel = format_relative_past_ts(agent.seen);
    let seen_raw = format_ts_iso(agent.seen);

    view! {
        <details class="agent-details">
            <summary>
                <span class="agent-details-chevron" aria-hidden="true">
                    <Icon name=IconName::Chevron size=IconSize::Sm />
                </span>
                <span>"Sign-in and permissions"</span>
            </summary>
            <div class="agent-details-body">
            <p>{format!("{} / {}", agent.issuer, agent.client)}</p>
            <p title=seen_raw>
                {format!("Last seen {seen_rel}. Based on active tokens until expiry.")}
            </p>
            {agent
                .tokens
                .iter()
                .filter(|t| (t.until.as_millisecond() as f64) > cur_now)
                .map(|tok| {
                    let scope_line = if tok.scopes.is_empty() {
                        "No permissions".to_string()
                    } else {
                        tok.scopes
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    let exp_rel = format_relative_future_ts(tok.until);
                    let exp_raw = format_ts_iso(tok.until);
                    view! {
                        <p>
                            <code>{scope_line}</code>
                            <small title=exp_raw>{format!("Expires {exp_rel}")}</small>
                        </p>
                    }
                })
                .collect_view()}
            </div>
        </details>
    }
}
