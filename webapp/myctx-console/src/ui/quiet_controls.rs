use leptos::prelude::*;

use crate::ui::icon::{Icon, IconName, IconSize};

/// Minimal hairline checkbox rendered as a `role="checkbox"` button.
#[component]
pub fn QuietCheckbox(
    #[prop(into)] checked: Signal<bool>,
    #[prop(into)] aria_label: Signal<String>,
    #[prop(optional, into)] disabled: Signal<bool>,
    #[prop(optional, into)] indeterminate: Signal<bool>,
    on_toggle: Callback<()>,
) -> impl IntoView {
    view! {
        <button
            type="button"
            role="checkbox"
            class="quiet-checkbox"
            class:quiet-checkbox-checked=move || checked.get() || indeterminate.get()
            class:quiet-checkbox-indeterminate=move || !checked.get() && indeterminate.get()
            aria-checked=move || {
                if checked.get() {
                    "true"
                } else if indeterminate.get() {
                    "mixed"
                } else {
                    "false"
                }
            }
            aria-label=move || aria_label.get()
            disabled=move || disabled.get()
            on:click=move |_| {
                let _ = on_toggle.try_run(());
            }
        >
            {move || {
                if checked.get() {
                    Some(view! { <Icon name=IconName::Check size=IconSize::Sm /> }.into_any())
                } else if indeterminate.get() {
                    Some(
                        view! {
                            <svg
                                class="icon icon-sm"
                                viewBox="0 0 16 16"
                                fill="none"
                                stroke="currentColor"
                                stroke-width="2"
                                stroke-linecap="round"
                                aria-hidden="true"
                            >
                                <path d="M4 8h8" />
                            </svg>
                        }
                        .into_any(),
                    )
                } else {
                    None
                }
            }}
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

/// Checkbox + inline explanation for marking an uploaded file as sensitive.
#[component]
pub fn SensitiveFileOption(
    #[prop(into)] checked: Signal<bool>,
    #[prop(optional, into)] disabled: Signal<bool>,
    on_change: Callback<bool>,
) -> impl IntoView {
    view! {
        <>
            <label class="sensitive-file-opt">
                <input
                    type="checkbox"
                    prop:checked=move || checked.get()
                    disabled=move || disabled.get()
                    on:change=move |ev| {
                        let _ = on_change.try_run(event_target_checked(&ev));
                    }
                />
                <span>"Sensitive"</span>
            </label>
            <Show when=move || checked.get()>
                <small>
                    "Assistants see its name and have to ask you before they read it. People it is shared with can open it. Whoever runs this server can read it."
                </small>
            </Show>
        </>
    }
}

/// Quiet radio option rendered inside a `.flush-list[role="radiogroup"]`.
#[component]
pub fn FlushRadioRow(
    #[prop(into)] selected: Signal<bool>,
    #[prop(optional, into)] subtitle: Option<String>,
    #[prop(optional, into)] disabled: Signal<bool>,
    on_select: Callback<()>,
    children: Children,
) -> impl IntoView {
    let subtitle = subtitle.filter(|s| !s.is_empty());
    view! {
        <button
            type="button"
            role="radio"
            class="flush-row flush-radio-row"
            aria-checked=move || if selected.get() { "true" } else { "false" }
            disabled=move || disabled.get()
            on:click=move |_| {
                let _ = on_select.try_run(());
            }
        >
            <span class="flush-radio-left">
                <span
                    class="quiet-radio"
                    class:quiet-radio-checked=move || selected.get()
                    aria-hidden="true"
                ></span>
                <span class="row-main">
                    <span class="row-title">{children()}</span>
                    {subtitle.map(|sub| view! { <span class="row-sub">{sub}</span> })}
                </span>
            </span>
        </button>
    }
}

/// One line of radio buttons after what they decide, such as `For: 10 minutes | One day`.
#[component]
pub fn RadioLine<T>(
    legend: &'static str,
    /// Ties the buttons together, so no other line of the page may have it.
    #[prop(into)]
    name: String,
    options: Vec<(T, &'static str)>,
    /// Options that are shown, but that nobody can choose.
    #[prop(optional)]
    off: Vec<T>,
    #[prop(into)] value: Signal<T>,
    #[prop(into)] disabled: Signal<bool>,
    on_pick: Callback<T>,
) -> impl IntoView
where
    T: Copy + PartialEq + Send + Sync + 'static,
{
    view! {
        <fieldset class="radio-line" disabled=move || disabled.get()>
            <legend>{legend}</legend>
            <div>
                {options.into_iter().map(|(option, label)| view! {
                    <label>
                        <input
                            type="radio"
                            name=name.clone()
                            disabled=off.contains(&option)
                            prop:checked=move || value.get() == option
                            on:change=move |_| {
                                let _ = on_pick.try_run(option);
                            }
                        />
                        <span>{label}</span>
                    </label>
                }).collect_view()}
            </div>
        </fieldset>
    }
}
