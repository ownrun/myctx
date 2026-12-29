mod actions;
mod list;
mod model;
mod previews;
mod reader;
mod shortcuts;
mod state;
#[cfg(test)]
mod tests;
mod toolbar;

use leptos::prelude::*;
use myctx_console_api::sources::SourceView;
use myctx_types::{RecordUuid, SourceUuid, SpaceName};

use self::list::FeedListPane;
pub use self::model::*;
use self::reader::{FeedReaderPane, FeedToastBanner};
use self::shortcuts::install_feed_listeners;
use self::state::{FeedInputs, FeedState};
use self::toolbar::{FeedTopbar, build_feed_toolbar_menus};
use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{ResolvedShellTopbar, SidebarExpandButton, TopbarSearchButton};
use crate::routes::{FeedStatusFilter, FlashMessage};
use crate::ui::{EmptyState, Icon, IconName, IconSize};

#[component]
pub fn FeedView(
    api: ConsoleApi,
    sources: ReadSignal<Vec<SourceView>>,
    selected_source_id: Signal<Option<SourceUuid>>,
    status_filter: Signal<FeedStatusFilter>,
    route_query: Signal<Option<String>>,
    route_link_id: Signal<Option<RecordUuid>>,
    allowed_spaces: Signal<Vec<SpaceName>>,
    target_space: SpaceName,
    on_update_route: Callback<FeedRouteParams>,
    on_open_doc: Callback<RecordUuid>,
    on_open_sources_settings: Callback<()>,
    on_imported_doc: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let state = FeedState::new(FeedInputs {
        api,
        sources,
        selected_source_id,
        status_filter,
        route_query,
        route_link_id,
        allowed_spaces,
        target_space,
        on_update_route,
        on_open_doc,
        on_open_sources_settings,
        on_imported_doc,
        on_flash,
        on_auth_err: Callback::new(on_auth_err),
    });

    install_feed_listeners(state);
    let shell = ResolvedShellTopbar::from_context();
    let menus = build_feed_toolbar_menus(state);

    view! {
        <div class="feed-m2-shell" class:feed-m2-split=move || state.is_split_active.get()>
            <Show
                when=move || !state.sources.get().is_empty()
                fallback=move || view! {
                    <Show when=move || shell.is_desktop_rail.get()>
                        <div class="canvas-topbar">
                            <div class="canvas-topbar-inner">
                                <div class="canvas-topbar-left">
                                    <SidebarExpandButton
                                        show=shell.show_rail_expand
                                        on_expand=shell.on_expand_rail
                                    />
                                    <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Feed scope">
                                        <span class="topbar-title-crumb">"Feed"</span>
                                    </nav>
                                </div>
                                <TopbarSearchButton on_open=shell.on_open_palette />
                                <div class="canvas-topbar-right"></div>
                            </div>
                        </div>
                    </Show>
                    <div class="collection-canvas">
                        <EmptyState title="No connectors">
                            <button
                                type="button"
                                class="btn btn-primary btn-sm"
                                on:click=move |_| {
                                    let _ = state.on_open_sources_settings.try_run(());
                                }
                            >
                                <Icon name=IconName::Plus size=IconSize::Sm />
                                <span>"Open Connectors"</span>
                            </button>
                        </EmptyState>
                    </div>
                }
            >
                <FeedTopbar state=state menus=menus shell=shell />

                <div
                    class=move || {
                        if !state.is_split_active.get() {
                            "u-contents"
                        } else {
                            "feed-split-body"
                        }
                    }
                >
                    <FeedListPane
                        state=state
                        menus=menus
                        is_desktop_rail=shell.is_desktop_rail
                    />

                    <FeedReaderPane state=state shell=shell />
                </div>

                <FeedToastBanner state=state is_desktop_rail=shell.is_desktop_rail />
            </Show>
        </div>
    }
}
