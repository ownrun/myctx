use leptos::prelude::*;

use crate::icon::{Icon, IconName, IconSize};

/// Inline error flash banner with an alert icon and optional retry button.
#[component]
pub fn FlashError(
    #[prop(into)] message: String,
    #[prop(optional)] extra_class: &'static str,
    #[prop(optional)] on_retry: Option<Callback<()>>,
) -> impl IntoView {
    let cls = if extra_class.is_empty() {
        "flash flash-err".to_string()
    } else {
        format!("flash flash-err {extra_class}")
    };

    view! {
        <div class=cls role="alert">
            <span class="flash-content">
                <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                <span>{message}</span>
            </span>
            {on_retry.map(|cb| view! {
                <button
                    type="button"
                    class="btn btn-sm"
                    on:click=move |_| {
                        let _ = cb.try_run(());
                    }
                >
                    "Retry"
                </button>
            })}
        </div>
    }
}
