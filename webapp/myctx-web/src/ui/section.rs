use leptos::prelude::*;

use crate::ui::mascot::{FolderMascot, MascotScene};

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
