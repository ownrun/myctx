use leptos::prelude::*;

use crate::icon::{Icon, IconName, IconSize};

/// Minimal hairline checkbox rendered as a `role="checkbox"` button.
#[component]
pub fn QuietCheckbox(
    #[prop(into)] checked: Signal<bool>,
    #[prop(into)] aria_label: String,
    #[prop(optional, into)] disabled: Signal<bool>,
    on_toggle: Callback<()>,
) -> impl IntoView {
    view! {
        <button
            type="button"
            role="checkbox"
            class="quiet-checkbox"
            class:quiet-checkbox-checked=move || checked.get()
            aria-checked=move || if checked.get() { "true" } else { "false" }
            aria-label=aria_label
            disabled=move || disabled.get()
            on:click=move |_| {
                let _ = on_toggle.try_run(());
            }
        >
            <Show when=move || checked.get()>
                <Icon name=IconName::Check size=IconSize::Sm />
            </Show>
        </button>
    }
}

/// Accessible pill toggle switch (`role="switch"`).
#[component]
pub fn ToggleSwitch(
    #[prop(into)] checked: Signal<bool>,
    #[prop(into)] aria_label: String,
    #[prop(optional, into)] disabled: Signal<bool>,
    on_toggle: Callback<()>,
) -> impl IntoView {
    view! {
        <button
            type="button"
            role="switch"
            class="toggle-switch"
            class:toggle-switch-off=move || !checked.get()
            aria-checked=move || if checked.get() { "true" } else { "false" }
            aria-label=aria_label
            disabled=move || disabled.get()
            on:click=move |_| {
                let _ = on_toggle.try_run(());
            }
        ></button>
    }
}

/// Checkbox + inline explanation for marking an uploaded file as secret.
#[component]
pub fn SecretFileOption(
    #[prop(into)] checked: Signal<bool>,
    #[prop(optional, into)] disabled: Signal<bool>,
    on_change: Callback<bool>,
) -> impl IntoView {
    view! {
        <>
            <label class="secret-file-opt">
                <input
                    type="checkbox"
                    prop:checked=move || checked.get()
                    disabled=move || disabled.get()
                    on:change=move |ev| {
                        let _ = on_change.try_run(event_target_checked(&ev));
                    }
                />
                <span>"Secret file"</span>
            </label>
            <Show when=move || checked.get()>
                <small>
                    "Agents see the filename and need your approval to download. Document readers can still open it."
                </small>
            </Show>
        </>
    }
}
