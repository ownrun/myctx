use leptos::ev;
use leptos::prelude::*;

use crate::hooks::{try_blur, try_focus};
use crate::icon::{Icon, IconName, IconSize};

/// Removable active filter pill rendered inside `.collection-active-chips`.
#[component]
pub fn ActiveFilterChip(
    #[prop(into)] label: String,
    #[prop(optional, into)] aria_label: Option<String>,
    on_remove: Callback<()>,
) -> impl IntoView {
    view! {
        <button
            type="button"
            class="active-filter-pill"
            aria-label=aria_label
            on:click=move |_| {
                let _ = on_remove.try_run(());
            }
        >
            <span>{label}</span>
            <Icon name=IconName::Close size=IconSize::Sm />
        </button>
    }
}

/// Inline keyword filter input with filter icon, Escape-to-clear/close/blur handling, and clear button.
#[component]
pub fn InlineFilterInput(
    #[prop(into)] value: Signal<String>,
    #[prop(into)] placeholder: Signal<String>,
    #[prop(into)] aria_label: Signal<String>,
    #[prop(optional)] input_ref: Option<NodeRef<leptos::html::Input>>,
    #[prop(optional, default = "collection-search-wrap")] wrap_class: &'static str,
    #[prop(optional, default = "collection-search-icon")] icon_class: &'static str,
    #[prop(optional, default = "collection-search-input")] input_class: &'static str,
    #[prop(optional)] maxlength: Option<&'static str>,
    #[prop(optional, default = false)] always_show_clear: bool,
    #[prop(optional, default = false)] focus_after_clear: bool,
    #[prop(optional, into)] clear_aria_label: Option<Signal<String>>,
    on_input: Callback<String>,
    on_clear: Callback<()>,
    #[prop(optional)] on_focus: Option<Callback<()>>,
    #[prop(optional)] on_blur: Option<Callback<()>>,
    #[prop(optional)] on_escape_empty: Option<Callback<()>>,
) -> impl IntoView {
    let internal_ref = input_ref.unwrap_or_default();
    let default_clear_label = Signal::derive(|| "Clear filter".to_string());
    let clear_label = clear_aria_label.unwrap_or(default_clear_label);

    view! {
        <div class=wrap_class>
            <span class=icon_class aria-hidden="true">
                <Icon name=IconName::Filter size=IconSize::Sm />
            </span>
            <input
                node_ref=internal_ref
                type="text"
                data-inline-filter="true"
                class=input_class
                maxlength=maxlength
                placeholder=move || placeholder.get()
                aria-label=move || aria_label.get()
                prop:value=move || value.get()
                on:focus=move |_| {
                    if let Some(cb) = on_focus {
                        let _ = cb.try_run(());
                    }
                }
                on:blur=move |_| {
                    if let Some(cb) = on_blur {
                        let _ = cb.try_run(());
                    }
                }
                on:input=move |ev| {
                    let _ = on_input.try_run(event_target_value(&ev));
                }
                on:keydown=move |ev: ev::KeyboardEvent| {
                    if ev.key() == "Escape" {
                        ev.prevent_default();
                        ev.stop_propagation();
                        if !value.get_untracked().is_empty() {
                            let _ = on_clear.try_run(());
                        } else {
                            if let Some(cb) = on_escape_empty {
                                let _ = cb.try_run(());
                            }
                            if let Some(el) = internal_ref.get_untracked() {
                                try_blur(&el);
                            }
                        }
                    }
                }
            />
            <Show when=move || always_show_clear || !value.get().is_empty()>
                <button
                    type="button"
                    class="search-clear"
                    aria-label=move || clear_label.get()
                    on:mousedown=|ev| ev.prevent_default()
                    on:click=move |_| {
                        if !value.get_untracked().is_empty() {
                            let _ = on_clear.try_run(());
                        } else if let Some(cb) = on_escape_empty {
                            let _ = cb.try_run(());
                        }
                        if focus_after_clear && let Some(el) = internal_ref.get_untracked() {
                            try_focus(&el);
                        }
                    }
                >
                    <Icon name=IconName::Close size=IconSize::Sm />
                </button>
            </Show>
        </div>
    }
}
