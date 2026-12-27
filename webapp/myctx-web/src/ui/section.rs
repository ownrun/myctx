use leptos::prelude::*;
use myctx_wire::content::ContentOverviewResponse;

use crate::ui::mascot::{FolderMascot, MascotScene};

/// Under a search, so that nobody thinks a sensitive note is gone. Only for people who can find a sensitive record.
#[component]
pub fn SensitiveSearchNote(overview: Signal<Option<ContentOverviewResponse>>) -> impl IntoView {
    view! {
        <Show when=move || overview.with(|o| o.as_ref().is_some_and(|o| o.has_sensitive))>
            <p class="hint">
                "The texts of sensitive documents and files are not searched. Look for their title or tags."
            </p>
        </Show>
    }
}

/// Inline status loading box (`<div class="loading-box" role="status">`).
#[component]
pub fn LoadingBox(#[prop(into)] message: String) -> impl IntoView {
    view! {
        <div class="loading-box" role="status">{message}</div>
    }
}

/// Section header row (`.section-head` with `<h2>` and optional trailing state/actions).
#[component]
pub fn SectionHead(
    #[prop(into)] title: String,
    #[prop(optional)] children: Option<Children>,
) -> impl IntoView {
    view! {
        <div class="section-head">
            <h2>{title}</h2>
            {children.map(|c| c())}
        </div>
    }
}

/// Empty state card inside `.surface-box.empty-state` with optional mascot and action slot.
#[component]
pub fn EmptyState(
    #[prop(into)] title: String,
    #[prop(optional, into)] description: Option<String>,
    #[prop(optional)] scene: Option<MascotScene>,
    #[prop(optional)] children: Option<Children>,
) -> impl IntoView {
    view! {
        <div class="surface-box empty-state">
            {scene.map(|s| view! { <FolderMascot scene=s /> })}
            <h2>{title}</h2>
            {description.map(|desc| view! { <p>{desc}</p> })}
            {children.map(|c| c())}
        </div>
    }
}
