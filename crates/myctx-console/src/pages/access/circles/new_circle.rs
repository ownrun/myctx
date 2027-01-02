use leptos::ev;
use leptos::prelude::*;

use crate::pages::access::circles::state::CirclesState;
use crate::ui::{FlashError, Icon, IconName, IconSize, ToggleSwitch};

/// The form for a new circle.
#[component]
pub(super) fn NewCircleForm(state: CirclesState, is_desktop_rail: Signal<bool>) -> impl IntoView {
    view! {
        <Show when=move || is_desktop_rail.get()>
            <div class="settings-d2-editor-crumb">
                <button
                    type="button"
                    class="settings-d2-back-btn"
                    disabled=move || state.creating.get()
                    on:click=move |_| state.navigate_target(None)
                >
                    <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                    <span>"Circles"</span>
                </button>
                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                <span class="topbar-crumb-title">"New circle"</span>
            </div>
        </Show>

        <form class="surface-box" on:submit=move |ev: ev::SubmitEvent| {
            ev.prevent_default();
            state.create_circle();
        }>
            <div class="circles-detail-form">
                {move || state.create_error.get().map(|err| view! {
                    <FlashError message=err />
                })}

                <div class="field">
                    <label for="new-circle-name">"Circle name"</label>
                    <input
                        id="new-circle-name"
                        type="text"
                        placeholder="e.g. kids, tax-2026, cabin"
                        maxlength="63"
                        required=true
                        disabled=move || state.creating.get()
                        prop:value=move || state.create_name.get()
                        on:input=move |ev| state.set_create_name.set(event_target_value(&ev))
                    />
                    <span class="hint">"Lowercase letters, numbers, - or _"</span>
                </div>

                <div class="field">
                    <label for="new-circle-desc">"Description"</label>
                    <input
                        id="new-circle-desc"
                        type="text"
                        placeholder="Optional description"
                        maxlength="300"
                        disabled=move || state.creating.get()
                        prop:value=move || state.create_desc.get()
                        on:input=move |ev| state.set_create_desc.set(event_target_value(&ev))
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
                    checked=state.create_joint_ownership
                    aria_label="Toggle joint ownership"
                    disabled=state.creating
                    on_toggle=Callback::new(move |()| state.set_create_joint_ownership.update(|v| *v = !*v))
                />
            </div>

            <div class="circles-form-footer">
                <div class="circles-form-actions">
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || state.creating.get()
                        on:click=move |_| {
                            state.set_create_name.set(String::new());
                            state.set_create_desc.set(String::new());
                            state.set_create_joint_ownership.set(false);
                            state.set_create_error.set(None);
                            let _ = state.on_unsaved.try_run(false);
                            state.navigate_target(None);
                        }
                    >
                        "Cancel"
                    </button>
                    <button
                        type="submit"
                        class="btn btn-primary btn-sm"
                        disabled=move || state.creating.get()
                    >
                        {move || if state.creating.get() { "Creating..." } else { "Create circle" }}
                    </button>
                </div>
            </div>
        </form>
    }
}
