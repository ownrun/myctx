use leptos::prelude::*;

use crate::pages::access::circles::model::format_circle_summary;
use crate::pages::access::circles::refresh_error::RefreshError;
use crate::pages::access::circles::state::CirclesState;
use crate::routes::CircleRouteTarget;
use crate::ui::{EmptyState, Icon, IconName, IconSize, LoadingBox, MascotScene};

/// All circles of the person.
#[component]
pub(super) fn CirclesList(state: CirclesState) -> impl IntoView {
    let list_state = Memo::new(move |_| {
        state.coordinator.list_data.with(|opt| match opt {
            None => 0u8,
            Some(resp) if resp.circles.is_empty() => 1u8,
            Some(_) => 2u8,
        })
    });
    let circles_list = Memo::new(move |_| {
        state
            .coordinator
            .list_data
            .with(|opt| opt.as_ref().map(|r| r.circles.clone()).unwrap_or_default())
    });

    view! {
        <div class="settings-d2-pane-head circles-pane-head">
            <div class="settings-d2-pane-copy">
                <h1>"Circles"</h1>
            </div>
            <div class="section-head-actions">
                <button
                    type="button"
                    class="btn btn-primary btn-sm"
                    on:click=move |_| state.navigate_target(Some(CircleRouteTarget::New))
                >
                    <Icon name=IconName::Plus size=IconSize::Sm />
                    <span>"New circle"</span>
                </button>
            </div>
        </div>

        <RefreshError state />

        {move || match list_state.get() {
            0 => {
                if state.load_error.get().is_some() {
                    ().into_any()
                } else {
                    view! { <LoadingBox message="Loading circles..." /> }.into_any()
                }
            }
            1 => view! {
                <EmptyState
                    title="No shared circles yet"
                    scene=MascotScene::Shared
                />
            }.into_any(),
            _ => view! {
                <div class="surface-box" aria-label="Shared circles">
                    <For
                        each=move || circles_list.get()
                        key=|c| (
                            c.name.clone(),
                            c.description.clone(),
                            c.members.len(),
                            c.my_role,
                            c.archived_at.is_some(),
                            format_circle_summary(c),
                        )
                        children=move |c| {
                            let is_archived = c.archived_at.is_some();
                            let summary = format_circle_summary(&c);
                            let target_open = Some(CircleRouteTarget::Detail(c.name.clone()));
                            let role_label = c.my_role.as_str();
                            view! {
                                <button
                                    type="button"
                                    class="settings-dir-row"
                                    class:circle-row-archived=is_archived
                                    on:click=move |_| {
                                        state.navigate_target(target_open.clone());
                                    }
                                >
                                    <span class="settings-dir-left">
                                        <span class="settings-dir-text">
                                            <span class="row-title-line">
                                                <span class="row-title">{c.name.into_inner()}</span>
                                                <span class="role-static">{role_label}</span>
                                                {is_archived.then(|| view! {
                                                    <span class="archived-badge">"Archived"</span>
                                                })}
                                            </span>
                                            <span class="settings-dir-sub">{summary}</span>
                                        </span>
                                    </span>
                                    <span class="settings-dir-right">
                                        <Icon name=IconName::Chevron size=IconSize::Sm />
                                    </span>
                                </button>
                            }
                        }
                    />
                </div>
            }.into_any(),
        }}

        <div class="circles-footer-toggle">
            <button
                type="button"
                class="inline-link"
                disabled=move || state.loading.get()
                on:click=move |_| state.coordinator.include_archived.update(|v| *v = !*v)
            >
                {move || if state.coordinator.include_archived.get() {
                    "Hide archived circles"
                } else {
                    "Show archived circles"
                }}
            </button>
        </div>
    }
}
