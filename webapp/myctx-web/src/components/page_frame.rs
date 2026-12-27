use leptos::prelude::*;

use super::canvas_topbar::{ResolvedShellTopbar, SidebarExpandButton, TopbarSearchButton};
use crate::api::ApiClientError;
use crate::routes::ConsoleRoute;
use crate::ui::{EmptyState, FlashError, LoadingBox, consume_spa_click};

/// Topbar with a title and search, and the canvas below it.
#[component]
pub fn PageFrame(#[prop(into)] title: Signal<String>, children: Children) -> impl IntoView {
    let shell = ResolvedShellTopbar::from_context();
    view! {
        <div class="collection-view">
            <Show when=move || shell.is_desktop_rail.get()>
                <div class="canvas-topbar">
                    <div class="canvas-topbar-inner">
                        <div class="canvas-topbar-left">
                            <SidebarExpandButton
                                show=shell.show_rail_expand
                                on_expand=shell.on_expand_rail
                            />
                            <h1 class="topbar-title">{move || title.get()}</h1>
                        </div>
                        <TopbarSearchButton on_open=shell.on_open_palette />
                    </div>
                </div>
            </Show>
            <div class="collection-canvas">{children()}</div>
        </div>
    }
}

/// Loads the data of a page, again when a signal that `load` reads changes, and shows it.
#[component]
pub fn Loaded<C, T, V>(
    load: impl Fn() -> C + 'static,
    show: impl Fn(T) -> V + Send + 'static,
    /// The title to show if the server does not find it.
    #[prop(optional)]
    missing: &'static str,
    /// The server does not find it.
    #[prop(optional)]
    on_missing: Option<Callback<()>>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView
where
    C: IntoFuture<Output = Result<T, ApiClientError>, IntoFuture: 'static> + 'static,
    T: Clone + 'static,
    V: IntoView + 'static,
{
    let retry = RwSignal::new(0u32);
    let loaded = LocalResource::new(move || {
        retry.track();
        load().into_future()
    });
    Effect::new(move || {
        let Some(Err(err)) = loaded.get() else {
            return;
        };
        if err.requires_auth_redirect() {
            let _ = on_auth_err.try_run(err);
        } else if err.status == 404
            && let Some(on_missing) = on_missing
        {
            let _ = on_missing.try_run(());
        }
    });
    move || match loaded.get() {
        None => view! { <LoadingBox message="Loading..." /> }.into_any(),
        Some(Ok(data)) => show(data).into_any(),
        Some(Err(err)) if err.status == 404 && !missing.is_empty() => {
            view! { <EmptyState title=missing /> }.into_any()
        }
        Some(Err(err)) => view! {
            <FlashError
                message=err.message
                on_retry=Callback::new(move |()| retry.update(|n| *n += 1))
            />
        }
        .into_any(),
    }
}

/// A link inside the console that also opens in a new tab.
#[component]
pub fn RouteLink(
    route: ConsoleRoute,
    on_navigate: Callback<ConsoleRoute>,
    #[prop(optional)] class: &'static str,
    children: Children,
) -> impl IntoView {
    view! {
        <a
            href=route.to_href()
            class=class
            on:click=move |ev: web_sys::MouseEvent| {
                if consume_spa_click(&ev) {
                    let _ = on_navigate.try_run(route.clone());
                }
            }
        >
            {children()}
        </a>
    }
}
