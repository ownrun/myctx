use leptos::prelude::*;
use myctx_console_api::search::ContentOverviewResponse;
use myctx_types::{
    DocumentSortOrder, OriginFilter, PluginPrefix, PluginUuid, RecordPrefix, RecordUuid, SpaceName,
};

use super::auth_views::FlashBanner;
use super::state::{ActivePage, AppState, SignedInSession};
use crate::components::{CommandPalette, ShortcutsModal};
use crate::pages::access::actions::ActionsView;
use crate::pages::access::circles::{CirclesCoordinator, CirclesView};
use crate::pages::access::question::QuestionView;
use crate::pages::documents::{DocumentReaderView, DocumentsView};
use crate::pages::feed::{FeedRouteParams, FeedView};
use crate::pages::files::{FilePageView, FilesFilter, FilesView};
use crate::pages::records::trash::TrashView;
use crate::pages::settings::SettingsView;
use crate::pages::shared::SharedView;
use crate::routes::{
    CircleRouteTarget, ConsoleRoute, DocPanel, FeedStatusFilter, FlashMessage, HistoryMode,
    SettingsRoute,
};
use crate::ui::EmptyState;

#[component]
pub(super) fn SignedInRouteView(
    state: AppState,
    session: SignedInSession,
    active_page: Memo<ActivePage>,
    is_settings_rail: Memo<bool>,
    overview_ok: Signal<Option<ContentOverviewResponse>>,
    allowed_spaces: Signal<Vec<SpaceName>>,
    can_import: Signal<bool>,
    on_signed_out: Callback<Option<String>>,
) -> impl IntoView {
    let circles_coordinator = CirclesCoordinator::new();
    let on_circles_mutated = Callback::new({
        let token = session.csrf_token.clone();
        move |()| state.load_overview(token.clone())
    });
    let on_plugins_mutated = Callback::new({
        let token = session.csrf_token.clone();
        move |()| state.load_overview(token.clone())
    });

    // What a person did on another page can change the counts and prefixes of the list.
    let token = session.csrf_token.clone();
    Effect::new(move |previous: Option<ActivePage>| {
        let page = active_page.get();
        if page == ActivePage::Documents && previous.is_some_and(|previous| previous != page) {
            state.load_overview(token.clone());
        }
        page
    });

    // Reactive Memo route slices so in-place filter/tab changes never remount views.
    let doc_space: Signal<Option<SpaceName>> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Documents { space, .. } => space,
        _ => None,
    })
    .into();
    let doc_prefix: Signal<Option<RecordPrefix>> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Documents { prefix, .. } => prefix,
        _ => None,
    })
    .into();
    let doc_query: Signal<Option<String>> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Documents { query, .. } => query,
        _ => None,
    })
    .into();
    let doc_tags: Signal<Vec<String>> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Documents { tags, .. } => tags,
        _ => Vec::new(),
    })
    .into();
    let doc_origin: Signal<Option<OriginFilter>> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Documents { origin, .. } => origin,
        _ => None,
    })
    .into();
    let doc_plugin_prefix: Signal<Option<PluginPrefix>> =
        Memo::new(move |_| match state.route.get() {
            ConsoleRoute::Documents { plugin_prefix, .. } => plugin_prefix,
            _ => None,
        })
        .into();
    let doc_sort: Signal<Option<DocumentSortOrder>> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Documents { sort, .. } => sort,
        _ => None,
    })
    .into();
    let doc_expiring: Signal<bool> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Documents { expiring, .. } => expiring,
        _ => false,
    })
    .into();
    let doc_archived: Signal<bool> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Documents { archived, .. } => archived,
        _ => false,
    })
    .into();

    let files_filter: Signal<FilesFilter> =
        Memo::new(move |_| FilesFilter::from_route(state.route.get())).into();

    let feed_plugin_id: Signal<Option<PluginUuid>> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Feed { plugin, .. } => plugin,
        _ => None,
    })
    .into();
    let feed_status: Signal<FeedStatusFilter> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Feed { status, .. } => status,
        _ => FeedStatusFilter::New,
    })
    .into();
    let feed_query: Signal<Option<String>> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Feed { query, .. } => query,
        _ => None,
    })
    .into();
    let feed_link_id: Signal<Option<RecordUuid>> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Feed { link, .. } => link,
        _ => None,
    })
    .into();

    let file_view = Signal::derive(move || match state.route.get() {
        ConsoleRoute::File { view, .. } => view,
        _ => DocPanel::Reader,
    });
    let shared_with = Signal::derive(move || match state.route.get() {
        ConsoleRoute::Shared { with } => with,
        _ => None,
    });
    // Without a memo, the page would load again on each change of the route that leaves these as they are.
    let actions_filter = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Actions {
            assistant,
            access_only,
        } => (assistant, access_only),
        _ => (None, false),
    });
    let on_navigate = Callback::new(move |next| state.navigate(next));

    let on_select_circle_target = Callback::new(move |circle: Option<CircleRouteTarget>| {
        state.navigate(ConsoleRoute::Circles { circle });
    });
    let circle_target = Signal::derive(move || match state.route.get() {
        ConsoleRoute::Circles { circle } => circle,
        _ => None,
    });
    let on_select_settings = Callback::new(move |next: SettingsRoute| {
        state.navigate(ConsoleRoute::Settings(next));
    });
    let settings_route = Signal::derive(move || match state.route.get() {
        ConsoleRoute::Settings(s) => s,
        _ => SettingsRoute::account(),
    });
    // Only for filters of a list. They keep the page, so an upload there goes on.
    let update_route_cb = Callback::new(move |(next, replace): (ConsoleRoute, bool)| {
        if replace {
            state.replace_with(next);
        } else {
            state.go_to(next);
        }
    });
    let app_on_flash = Callback::new(move |msg: FlashMessage| state.show_flash_message(msg));
    let app_on_auth_err = Callback::new(move |err| state.handle_auth_error(err));
    let app_on_unsaved = Callback::new(move |dirty| state.set_editor_unsaved.set(dirty));

    view! {
        {move || {
            let api = session.api.clone();
            let inner = match active_page.get() {
                ActivePage::Documents => view! {
                    <DocumentsView
                        api=api
                        overview=overview_ok
                        plugins_enabled=session.plugins_enabled
                        space=doc_space
                        prefix=doc_prefix
                        query=doc_query
                        tags=doc_tags
                        origin=doc_origin
                        plugin_prefix=doc_plugin_prefix
                        sort=doc_sort
                        expiring=doc_expiring
                        archived=doc_archived
                        preview_handoff=state.preview_handoff
                        on_update_route=update_route_cb
                        on_open=Callback::new(move |pair| state.open_record(pair))
                        on_recent_loaded=Callback::new(move |docs| state.set_recent_documents.set(docs))
                        on_flash=app_on_flash
                        on_auth_err=app_on_auth_err
                    />
                }
                .into_any(),
                ActivePage::Document { id } => {
                    let doc_subview = Signal::derive(move || match state.route.get() {
                        ConsoleRoute::Document {
                            id: route_id,
                            view,
                            hmode,
                            version,
                            compare_from,
                        } if route_id == id => crate::pages::documents::reader::DocSubviewRoute {
                            view,
                            hmode,
                            version,
                            compare_from,
                        },
                        _ => crate::pages::documents::reader::DocSubviewRoute {
                            view: DocPanel::Reader,
                            hmode: HistoryMode::Diff,
                            version: None,
                            compare_from: None,
                        },
                    });
                    let prev_doc_sig =
                        Signal::derive(move || state.doc_traversal_stack.get().last().cloned());
                    view! {
                        <DocumentReaderView
                            api=api
                            id=id
                            user_id=session.user_id
                            current_username=session.username.clone()
                            can_import_email=can_import
                            uploads=session.uploads.clone()
                            allowed_spaces=allowed_spaces
                            home=session.target_space.clone()
                            route_subview=doc_subview
                            previous_doc=prev_doc_sig
                            on_open_related_doc=Callback::new(
                                move |(from_id, to_id, from_title): (
                                    RecordUuid,
                                    RecordUuid,
                                    String,
                                )| {
                                    state.set_doc_traversal_stack.update(|stack| {
                                        if stack.len() >= 10 {
                                            stack.remove(0);
                                        }
                                        stack.push((from_id, from_title));
                                    });
                                    state.navigate(ConsoleRoute::document(to_id));
                                },
                            )
                            on_pop_previous_doc=Callback::new(move |()| {
                                let mut prev_id = None;
                                state.set_doc_traversal_stack.update(|stack| {
                                    prev_id = stack.pop().map(|(pid, _)| pid);
                                });
                                if let Some(pid) = prev_id {
                                    state.navigate(ConsoleRoute::document(pid));
                                }
                            })
                            on_navigate=Callback::new(move |r| state.navigate(r))
                            on_replace_route=Callback::new(move |r| state.replace_route(r))
                            on_back=move |space| {
                                state.set_doc_traversal_stack.set(Vec::new());
                                state.navigate(ConsoleRoute::documents_in(space, None));
                            }
                            on_flash=app_on_flash
                            on_unsaved=move |dirty| app_on_unsaved.run(dirty)
                            on_auth_err=app_on_auth_err
                        />
                    }
                    .into_any()
                }
                ActivePage::File { id } => view! {
                    <FilePageView
                        api
                        id
                        view=file_view
                        user_id=session.user_id
                        username=session.username.clone()
                        uploads=session.uploads.clone()
                        home=session.target_space.clone()
                        spaces=allowed_spaces
                        on_navigate
                        on_replace_route=Callback::new(move |next| state.replace_route(next))
                        on_unsaved=app_on_unsaved
                        on_flash=app_on_flash
                        on_auth_err=app_on_auth_err
                    />
                }
                .into_any(),
                ActivePage::Trash => view! {
                    <TrashView
                        api
                        on_changed=on_circles_mutated
                        on_flash=app_on_flash
                        on_auth_err=app_on_auth_err
                    />
                }.into_any(),
                ActivePage::Shared => view! {
                    <SharedView api with=shared_with me=session.target_space.clone() on_navigate on_auth_err=app_on_auth_err />
                }
                .into_any(),
                ActivePage::Actions => view! {
                    <ActionsView
                        api
                        assistant=Signal::derive(move || actions_filter.get().0)
                        access_only=Signal::derive(move || actions_filter.get().1)
                        on_changed=on_circles_mutated
                        on_navigate
                        on_flash=app_on_flash
                        on_auth_err=app_on_auth_err
                    />
                }
                .into_any(),
                ActivePage::Question { id } => view! {
                    <QuestionView
                        api
                        id
                        username=session.username.clone()
                        on_navigate
                        on_pending_count=Callback::new(move |count| state.set_open_question_count.set(count))
                        on_auth_err=app_on_auth_err
                    />
                }
                .into_any(),
                ActivePage::Files => view! {
                    <FilesView
                        api=api
                        filter=files_filter
                        overview=overview_ok
                        uploads=session.uploads.clone()
                        user_id=session.user_id
                        home=session.target_space.clone()
                        spaces=allowed_spaces
                        on_update_route=update_route_cb
                        on_navigate
                        on_unsaved=app_on_unsaved
                        on_flash=app_on_flash
                        on_auth_err=move |err| state.handle_auth_error(err)
                    />
                }
                .into_any(),
                ActivePage::Feed => {
                    if !session.plugins_enabled {
                        return view! {
                            <div class="collection-canvas">
                                <EmptyState
                                    title="Plugins are disabled"
                                    description="Plugins are not enabled on this server."
                                >
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| state.navigate(ConsoleRoute::documents_all())
                                    >
                                        "Back to Documents"
                                    </button>
                                </EmptyState>
                            </div>
                        }
                        .into_any();
                    }
                    view! {
                        <FeedView
                            api=api
                            plugins=state.plugins
                            selected_plugin_id=feed_plugin_id
                            status_filter=feed_status
                            route_query=feed_query
                            route_link_id=feed_link_id
                            allowed_spaces=allowed_spaces
                            target_space=session.target_space.clone()
                            on_update_route=Callback::new(move |params: FeedRouteParams| {
                                state.replace_route(ConsoleRoute::Feed {
                                    plugin: params.plugin,
                                    status: params.status,
                                    query: params.query,
                                    link: params.link,
                                });
                            })
                            on_open_doc=Callback::new(move |id| state.navigate(ConsoleRoute::document(id)))
                            on_open_plugins_settings=Callback::new(move |()| {
                                state.navigate(ConsoleRoute::Settings(SettingsRoute::plugins(None)));
                            })
                            on_imported_doc=on_plugins_mutated
                            on_flash=app_on_flash
                            on_auth_err=move |err| state.handle_auth_error(err)
                        />
                    }
                    .into_any()
                }
                ActivePage::Circles => view! {
                    <CirclesView
                        api=api
                        current_user=session.username.clone()
                        coordinator=circles_coordinator
                        target=circle_target
                        on_select_target=on_select_circle_target
                        on_navigate=on_navigate
                        on_mutated=on_circles_mutated
                        on_unsaved=app_on_unsaved
                        on_flash=app_on_flash
                        on_auth_err=move |err| state.handle_auth_error(err)
                    />
                }
                .into_any(),
                ActivePage::Settings => view! {
                    <SettingsView
                        api=api
                        username=session.username.clone()
                        display_name=session.raw_display_name.clone()
                        plugins_enabled=session.plugins_enabled
                        plugins=state.plugins
                        set_plugins=state.set_plugins
                        plugin_defaults=session.plugin_defaults.clone()
                        target_space=session.target_space.clone()
                        pending_draft=state.pending_draft
                        set_pending_draft=state.set_pending_draft
                        route=settings_route
                        on_select_route=on_select_settings
                        on_replace_route=Callback::new(move |next: SettingsRoute| {
                            state.replace_route(ConsoleRoute::Settings(next));
                        })
                        on_navigate=on_navigate
                        on_open_feed_plugin=Callback::new(move |plugin| {
                            state.navigate(ConsoleRoute::Feed {
                                plugin,
                                status: FeedStatusFilter::New,
                                query: None,
                                link: None,
                            });
                        })
                        on_plugins_synced=on_plugins_mutated
                        on_signed_out=on_signed_out
                        on_pending_count=Callback::new(move |count| state.set_open_question_count.set(count))
                        theme=state.theme
                        set_theme=state.set_theme
                        on_unsaved=app_on_unsaved
                        on_flash=app_on_flash
                        on_auth_err=move |err| state.handle_auth_error(err)
                    />
                }
                .into_any(),
            };
            if is_settings_rail.get() {
                view! {
                    <div class="settings-d2-frame">
                        <div class="settings-d2-content">
                            <Show when=move || state.flash.get().is_some()>
                                <div class="settings-flash-wrap">
                                    <FlashBanner state=state />
                                </div>
                            </Show>
                            {inner}
                        </div>
                    </div>
                }
                .into_any()
            } else {
                inner
            }
        }}
    }
}

#[component]
pub(super) fn AppOverlays(
    state: AppState,
    session: SignedInSession,
    overview_ok: Signal<Option<ContentOverviewResponse>>,
    can_import: Signal<bool>,
) -> impl IntoView {
    let api_for_palette = session.api;
    let plugins_enabled = session.plugins_enabled;

    view! {
        <Show when=move || state.palette_open.get()>
            <CommandPalette
                api=api_for_palette.clone()
                overview=overview_ok
                recent_documents=state.recent_documents.into()
                plugins_enabled=plugins_enabled
                can_import=can_import
                preview_handoff=state.preview_handoff
                on_close=Callback::new(move |()| state.set_palette_open.set(false))
                on_open_record=Callback::new(move |pair| state.open_record(pair))
                on_search_all=Callback::new(move |q: String| {
                    state.navigate_checked(ConsoleRoute::Documents {
                        space: None,
                        prefix: None,
                        query: Some(q),
                        tags: Vec::new(),
                        origin: None,
                        plugin_prefix: None,
                        sort: None,
                        expiring: false,
                        archived: false,
                    })
                })
                on_search_email=Callback::new(move |q: String| {
                    state.navigate(ConsoleRoute::Feed {
                        plugin: None,
                        status: FeedStatusFilter::All,
                        query: Some(q),
                        link: None,
                    });
                })
                on_navigate=Callback::new(move |r| state.navigate(r))
                on_auth_err=Callback::new(move |err| state.handle_auth_error(err))
            />
        </Show>

        <Show when=move || state.shortcuts_open.get()>
            <ShortcutsModal
                on_close=Callback::new(move |()| state.set_shortcuts_open.set(false))
            />
        </Show>
    }
}
