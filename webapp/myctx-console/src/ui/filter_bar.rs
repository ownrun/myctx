use leptos::ev;
use leptos::prelude::*;

use crate::ui::icon::{Icon, IconName, IconSize};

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

/// Shared inline keyword filter input with filter icon, Escape-to-clear/blur handling,
/// optional form submission wrapper, and clear button.
#[component]
pub fn InlineFilterInput(
    #[prop(into)] value: Signal<String>,
    #[prop(into)] placeholder: Signal<String>,
    #[prop(into)] aria_label: Signal<String>,
    #[prop(optional)] input_ref: Option<NodeRef<leptos::html::Input>>,
    #[prop(optional, default = "collection-search-wrap")] wrap_class: &'static str,
    #[prop(optional, default = "collection-search-icon")] icon_class: &'static str,
    #[prop(optional, default = "collection-search-input")] input_class: &'static str,
    #[prop(optional, into)] clear_label: Option<Signal<String>>,
    #[prop(optional, default = false)] show_clear_when_empty: bool,
    #[prop(optional, default = true)] show_clear_button: bool,
    #[prop(optional, default = "text")] input_type: &'static str,
    #[prop(optional, default = false)] clear_refocuses: bool,
    #[prop(optional)] on_focus: Option<Callback<()>>,
    #[prop(optional)] on_blur: Option<Callback<()>>,
    #[prop(optional)] on_escape_empty: Option<Callback<()>>,
    #[prop(optional)] on_submit: Option<Callback<()>>,
    #[prop(optional)] on_clear_button: Option<Callback<()>>,
    on_input: Callback<String>,
    on_clear: Callback<()>,
) -> impl IntoView {
    let internal_ref = input_ref.unwrap_or_default();

    let inner = view! {
        <span class=icon_class aria-hidden="true">
            <Icon name=IconName::Filter size=IconSize::Sm />
        </span>
        <input
            node_ref=internal_ref
            type=input_type
            class=input_class
            data-inline-filter="true"
            maxlength=crate::routes::MAX_QUERY_LEN.to_string()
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
                            crate::ui::report_browser_error(el.blur(), "blur element");
                        }
                    }
                }
            }
        />
        <Show when=move || show_clear_button && (show_clear_when_empty || !value.get().is_empty())>
            <button
                type="button"
                class="search-clear"
                aria-label=move || {
                    clear_label.map_or_else(|| "Clear filter".to_string(), |s| s.get())
                }
                on:mousedown=|ev| ev.prevent_default()
                on:click=move |_| {
                    if let Some(cb) = on_clear_button {
                        let _ = cb.try_run(());
                    } else {
                        let _ = on_clear.try_run(());
                    }
                    if clear_refocuses
                        && let Some(el) = internal_ref.get_untracked()
                    {
                        crate::ui::hooks::try_focus(&el);
                    }
                }
            >
                <Icon name=IconName::Close size=IconSize::Sm />
            </button>
        </Show>
    };

    if let Some(submit_cb) = on_submit {
        view! {
            <form
                class=wrap_class
                on:submit=move |ev: ev::SubmitEvent| {
                    ev.prevent_default();
                    let _ = submit_cb.try_run(());
                }
            >
                {inner}
            </form>
        }
        .into_any()
    } else {
        view! {
            <div class=wrap_class>
                {inner}
            </div>
        }
        .into_any()
    }
}
