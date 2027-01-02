use leptos::prelude::*;
use myctx_types::CircleName;

use crate::pages::access::circles::danger_zone::DangerZone;
use crate::pages::access::circles::members::CircleMembers;
use crate::pages::access::circles::overview::CircleOverview;
use crate::pages::access::circles::refresh_error::RefreshError;
use crate::pages::access::circles::state::{CirclesState, ShownCircle};
use crate::ui::{EmptyState, FlashError, Icon, IconName, IconSize, LoadingBox};

/// One circle: its settings, its members, and leaving or archiving it.
#[component]
pub(super) fn CircleDetail(
    state: CirclesState,
    name: CircleName,
    is_desktop_rail: Signal<bool>,
) -> impl IntoView {
    let circle = ShownCircle::new(state, name);
    let has_selected_circle = Memo::new(move |_| state.selected_circle.with(Option::is_some));
    let reconciling_note = Signal::derive(move || {
        circle.target_store.with_value(|cname| {
            state
                .coordinator
                .state
                .with(|m| m.reconciling_note(cname).map(str::to_string))
        })
    });

    view! {
        <Show
            when=move || has_selected_circle.get()
            fallback=move || view! { <MissingCircle state circle is_desktop_rail /> }
        >
            <Show when=move || is_desktop_rail.get()>
                <div class="settings-d2-editor-crumb">
                    <button
                        type="button"
                        class="settings-d2-back-btn"
                        on:click=move |_| state.navigate_target(None)
                    >
                        <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                        <span>"Circles"</span>
                    </button>
                    <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                    <span class="topbar-crumb-title">{circle.target_store.get_value().into_inner()}</span>
                    {move || circle.is_archived.get().then(|| view! {
                        <span class="archived-badge">"Archived"</span>
                    })}
                </div>
            </Show>

            <RefreshError state />

            {move || reconciling_note.get().map(|note| view! {
                <div class="flash" role="status">
                    <span class="flash-content">
                        <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                        <span>{note}</span>
                    </span>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || state.loading.get()
                        on:click=move |_| state.load_circles(state.coordinator.include_archived.get_untracked())
                    >
                        "Refresh now"
                    </button>
                </div>
            })}

            {move || state.member_error.get().map(|err| view! {
                <FlashError message=err />
            })}

            <CircleOverview state circle />
            <CircleMembers state circle />
            <DangerZone state circle />
        </Show>
    }
}

/// The list has no such circle, or it is still loading.
#[component]
fn MissingCircle(
    state: CirclesState,
    circle: ShownCircle,
    is_desktop_rail: Signal<bool>,
) -> impl IntoView {
    view! {
        <Show when=move || is_desktop_rail.get()>
            <div class="settings-d2-editor-crumb">
                <button
                    type="button"
                    class="settings-d2-back-btn"
                    on:click=move |_| state.navigate_target(None)
                >
                    <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                    <span>"Circles"</span>
                </button>
                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                <span class="topbar-crumb-title">{circle.target_store.get_value().into_inner()}</span>
            </div>
        </Show>
        <RefreshError state />
        {move || {
            let name = circle.target_store.get_value();
            if state.loading.get() {
                view! { <LoadingBox message=format!("Loading circle \"{name}\"...") /> }.into_any()
            } else {
                let show_archived_btn = !state.coordinator.include_archived.get();
                view! {
                    <EmptyState
                        title=format!("Circle \"{name}\" not found")
                    >
                        <div class="quick-starts">
                            {show_archived_btn.then(|| view! {
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| state.coordinator.include_archived.set(true)
                                >
                                    "Show archived circles"
                                </button>
                            })}
                            <button
                                type="button"
                                class="btn btn-sm"
                                on:click=move |_| state.navigate_target(None)
                            >
                                "Back to Circles"
                            </button>
                        </div>
                    </EmptyState>
                }
                .into_any()
            }
        }}
    }
}
