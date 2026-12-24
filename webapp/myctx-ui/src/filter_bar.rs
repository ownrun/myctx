use leptos::prelude::*;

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
