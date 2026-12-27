use leptos::prelude::*;
use myctx_types::AgentId;
use myctx_wire::agents::AgentApprovalsQuery;

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{Loaded, RouteLink};
use crate::routes::ConsoleRoute;
use crate::ui::{EmptyState, format_relative_future_ts, format_ts_iso, record_level_label};

/// Everything that the person allowed one agent and that did not end.
#[component]
pub(super) fn AgentApprovalsList(
    api: ConsoleApi,
    agent_id: AgentId,
    on_navigate: Callback<ConsoleRoute>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    view! {
        <Loaded
            load=move || api.agent_approvals(&agent_id, AgentApprovalsQuery::default())
            on_auth_err=on_auth_err
            show=move |list| {
                if list.approvals.is_empty() {
                    return view! { <EmptyState title="No approvals" /> }.into_any();
                }
                view! {
                    <table>
                        <thead>
                            <tr>
                                <th>"Name"</th>
                                <th>"Access"</th>
                                <th>"Ends"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {list.approvals.into_iter().map(|approval| {
                                let ends = approval.ends_at.map_or_else(
                                    || "When you end it".to_string(),
                                    format_relative_future_ts,
                                );
                                view! {
                                    <tr>
                                        <td>
                                            <RouteLink
                                                route=ConsoleRoute::record(approval.record_id, approval.kind)
                                                on_navigate=on_navigate
                                            >
                                                {approval.title}
                                            </RouteLink>
                                            <small>
                                                {approval.space.into_inner()}
                                                {approval.sensitive.then_some(" / Sensitive")}
                                            </small>
                                        </td>
                                        <td>{record_level_label(approval.level)}</td>
                                        <td title=approval.ends_at.map(format_ts_iso)>{ends}</td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                }
                .into_any()
            }
        />
    }
}
