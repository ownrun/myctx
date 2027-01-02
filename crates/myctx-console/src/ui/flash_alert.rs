use leptos::prelude::*;

use crate::ui::icon::{Icon, IconName, IconSize};

/// Inline error flash banner with an alert icon, optional retry button, and optional dismiss button.
#[component]
pub fn FlashError(
    #[prop(into)] message: String,
    #[prop(optional)] extra_class: &'static str,
    #[prop(optional)] on_retry: Option<Callback<()>>,
    #[prop(optional)] retry_icon: bool,
    #[prop(optional)] on_dismiss: Option<Callback<()>>,
    #[prop(optional, default = "Dismiss")] dismiss_label: &'static str,
) -> impl IntoView {
    let cls = if extra_class.is_empty() {
        "flash flash-err".to_string()
    } else {
        format!("flash flash-err {extra_class}")
    };

    let has_actions = on_retry.is_some() || on_dismiss.is_some();

    view! {
        <div class=cls role="alert">
            <span class="flash-content">
                <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                <span>{message}</span>
            </span>
            {has_actions.then(|| view! {
                <div class="u-flex u-gap-8 u-items-center">
                    {on_retry.map(|cb| view! {
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                let _ = cb.try_run(());
                            }
                        >
                            {retry_icon.then(|| view! { <Icon name=IconName::Refresh size=IconSize::Sm /> })}
                            <span>"Retry"</span>
                        </button>
                    })}
                    {on_dismiss.map(|cb| view! {
                        <button
                            type="button"
                            class="icon-btn"
                            aria-label=dismiss_label
                            on:click=move |_| {
                                let _ = cb.try_run(());
                            }
                        >
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    })}
                </div>
            })}
        </div>
    }
}

/// The words that Bitwarden on the phone shows for a request of this server.
#[component]
pub fn PhoneWords(words: String) -> impl IntoView {
    view! {
        <div class="flash">
            <span class="flash-content">
                <span class="flash-icon"><Icon name=IconName::Key size=IconSize::Sm /></span>
                <span>
                    "Open Bitwarden on your phone. Approve only if it shows these words: "
                    <strong>{words}</strong>
                </span>
            </span>
        </div>
    }
}
