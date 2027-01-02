use leptos::ev;
use leptos::prelude::*;
use myctx_types::SpaceName;

use crate::components::RouteLink;
use crate::pages::access::circles::model::CircleChange;
use crate::pages::access::circles::state::{CirclesState, ShownCircle};
use crate::routes::ConsoleRoute;
use crate::ui::{FlashError, Icon, IconName, IconSize, SectionHead, ToggleSwitch};

/// The settings of a circle, and the ways to what is in it.
#[component]
pub(super) fn CircleOverview(state: CirclesState, circle: ShownCircle) -> impl IntoView {
    let orig_desc = Memo::new(move |_| {
        state.selected_circle.with(|c| {
            c.as_ref()
                .map(|c| c.description.clone())
                .unwrap_or_default()
        })
    });
    let orig_co_own = Memo::new(move |_| {
        state
            .selected_circle
            .with(|c| c.as_ref().is_some_and(|c| c.joint_ownership))
    });
    let settings_dirty = move || {
        circle.can_edit_settings.get()
            && (state.edit_desc.get().trim() != orig_desc.get().trim()
                || state.edit_joint_ownership.get() != orig_co_own.get())
    };

    view! {
        <section class="section-block" aria-label="Circle overview">
            <SectionHead title="Overview">
                {move || (!circle.is_archived.get()).then(|| {
                    let space_parsed = circle.target_store
                        .with_value(|c| SpaceName::try_new(c.as_str()).ok());
                    space_parsed.map(|sp| view! {
                        <div class="section-head-actions">
                            <RouteLink
                                route=ConsoleRoute::Shared { with: Some(sp.clone()) }
                                on_navigate=state.on_navigate
                                class="btn btn-sm"
                            >
                                <Icon name=IconName::Eye size=IconSize::Sm />
                                <span>"What it can see"</span>
                            </RouteLink>
                            <RouteLink
                                route=ConsoleRoute::records_in(Some(sp), None)
                                on_navigate=state.on_navigate
                                class="btn btn-sm"
                            >
                                <Icon name=IconName::FileText size=IconSize::Sm />
                                <span>"View records"</span>
                            </RouteLink>
                        </div>
                    })
                })}
            </SectionHead>

            <form class="surface-box" on:submit=move |ev: ev::SubmitEvent| {
                ev.prevent_default();
                state.save_settings();
            }>
                {move || state.settings_error.get().map(|err| view! {
                    <div class="circles-inline-flash">
                        <FlashError message=err />
                    </div>
                })}

                <div class="circles-detail-form">
                    <div class="field">
                        <label for="circle-desc-input">"Description"</label>
                        <input
                            id="circle-desc-input"
                            type="text"
                            placeholder="Optional description"
                            maxlength="300"
                            disabled=move || !circle.can_edit_settings.get() || circle.is_circle_busy.get()
                            prop:value=move || {
                                if circle.can_edit_settings.get() {
                                    state.edit_desc.get()
                                } else {
                                    orig_desc.get()
                                }
                            }
                            on:input=move |ev| {
                                if circle.can_edit_settings.get_untracked() {
                                    state.set_edit_desc.set(event_target_value(&ev));
                                }
                            }
                        />
                    </div>
                </div>

                <div class="toggle-row">
                    <div class="row-main">
                        <div class="row-title">"Joint ownership"</div>
                        <div class="row-sub">
                            "Circle owners co-own new documents and files."
                        </div>
                    </div>
                    <ToggleSwitch
                        checked=Signal::derive(move || {
                            if circle.can_edit_settings.get() {
                                state.edit_joint_ownership.get()
                            } else {
                                orig_co_own.get()
                            }
                        })
                        aria_label="Toggle joint ownership"
                        disabled=Signal::derive(move || !circle.can_edit_settings.get() || circle.is_circle_busy.get())
                        on_toggle=Callback::new(move |()| {
                            if circle.can_edit_settings.get_untracked() {
                                state.set_edit_joint_ownership.update(|v| *v = !*v);
                            }
                        })
                    />
                </div>

                <Show when=settings_dirty>
                    <div class="circles-form-footer">
                        <span class="hint">"Unsaved changes"</span>
                        <div class="circles-form-actions">
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=move || circle.is_circle_busy.get()
                                on:click=move |_| {
                                    state.set_edit_desc.set(orig_desc.get_untracked());
                                    state.set_edit_joint_ownership.set(orig_co_own.get_untracked());
                                    state.set_settings_error.set(None);
                                }
                            >
                                "Reset"
                            </button>
                            <button
                                type="submit"
                                class="btn btn-primary btn-sm"
                                disabled=move || circle.is_circle_busy.get()
                            >
                                {move || if circle.running_here.with(|now| matches!(now, Some(CircleChange::Save(_)))) { "Saving..." } else { "Save" }}
                            </button>
                        </div>
                    </div>
                </Show>
            </form>
        </section>
    }
}
