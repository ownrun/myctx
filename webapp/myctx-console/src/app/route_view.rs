use leptos::prelude::*;
use myctx_console_api::connected_accounts::ConnectedAccountView;
use myctx_console_api::search::ContentOverviewResponse;
use myctx_types::{ConnectedAccountUuid, RecordUuid, SpaceName};

use super::auth_views::FlashBanner;
use super::state::{ActivePage, AppState, SignedInSession};
use crate::components::{CommandPalette, ShortcutsModal};
use crate::pages::access::actions::ActionsView;
use crate::pages::access::circles::{CirclesCoordinator, CirclesView};
use crate::pages::access::question::QuestionView;
use crate::pages::feed::{FeedRouteParams, FeedView};
use crate::pages::records::list::RecordsView;
use crate::pages::records::page::RecordPageView;
use crate::pages::records::trash::TrashView;
use crate::pages::settings::SettingsView;
use crate::pages::shared::SharedView;
use crate::routes::{
    CircleRouteTarget, ConsoleRoute, DocPanel, FeedStatusFilter, FlashMessage, HistoryMode,
    ListFilter, SettingsRoute,
};
use crate::systems::feed_of;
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
    let on_connected_accounts_mutated = Callback::new({
        let token = session.csrf_token.clone();
        move |()| state.load_overview(token.clone())
    });

    // A change can end after the person left its page, so this belongs to all pages.
    let records_changed = RwSignal::new(0u32);
    let on_records_changed = Callback::new(move |()| {
        records_changed.update(|n| *n += 1);
        state.forget_recent_documents();
        on_circles_mutated.run(());
    });

    // What a person did on another page can change the counts and prefixes of the list.
    let token = session.csrf_token.clone();
    Effect::new(move |previous: Option<ActivePage>| {
        let page = active_page.get();
        if page == ActivePage::Records && previous.is_some_and(|previous| previous != page) {
            state.load_overview(token.clone());
        }
        page
    });

    // Reactive Memo route slices so in-place filter/tab changes never remount views.
    let list_filter: Signal<ListFilter> = Memo::new(move |_| match state.route.get() {
        ConsoleRoute::Records(now) => now,
        _ => ListFilter::default(),
    })
    .into();

    let feed_connected_account_id: Signal<Option<ConnectedAccountUuid>> =
        Memo::new(move |_| match state.route.get() {
            // The feed has nothing of a password manager, so its ID in the address shows everything.
            ConsoleRoute::Feed {
                connected_account, ..
            } => connected_account.filter(|id| {
                let in_feed = |connected_account: &ConnectedAccountView| {
                    connected_account.id != *id || feed_of(connected_account.kind()).is_some()
                };
                state
                    .connected_accounts
                    .with(|connected_accounts| connected_accounts.iter().all(in_feed))
            }),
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
                ActivePage::Records => view! {
                    <RecordsView
                        api=api
                        overview=overview_ok
                        connectors_enabled=session.connectors_enabled
                        filter=list_filter
                        uploads=session.uploads.clone()
                        user_id=session.user_id
                        home=session.target_space.clone()
                        spaces=allowed_spaces
                        preview_handoff=state.preview_handoff
                        on_update_route=update_route_cb
                        on_navigate
                        on_open=Callback::new(move |pair| state.open_record(pair))
                        on_unsaved=app_on_unsaved
                        on_recent_loaded=Callback::new(move |docs| state.set_recent_documents.set(docs))
                        on_changed=on_records_changed
                        changed=records_changed.into()
                        on_flash=app_on_flash
                        on_auth_err=app_on_auth_err
                    />
                }
                .into_any(),
                ActivePage::Record { id, kind } => {
                    let doc_subview = Signal::derive(move || match state.route.get() {
                        ConsoleRoute::Record {
                            id: route_id,
                            view,
                            hmode,
                            version,
                            compare_from,
                            ..
                        } if route_id == id => crate::pages::records::page::DocSubviewRoute {
                            view,
                            hmode,
                            version,
                            compare_from,
                        },
                        _ => crate::pages::records::page::DocSubviewRoute {
                            view: DocPanel::Reader,
                            hmode: HistoryMode::Diff,
                            version: None,
                            compare_from: None,
                        },
                    });
                    let previous_title = Signal::derive(move || {
                        state
                            .doc_traversal_stack
                            .with(|stack| stack.last().map(|(_, title)| title.clone()))
                    });
                    view! {
                        <RecordPageView
                            api=api
                            id=id
                            kind=kind
                            user_id=session.user_id
                            current_username=session.username.clone()
                            can_import_email=can_import
                            uploads=session.uploads.clone()
                            allowed_spaces=allowed_spaces
                            home=session.target_space.clone()
                            route_subview=doc_subview
                            previous_title=previous_title
                            on_follow_link=Callback::new(move |(next, title)| state.follow_link(next, title))
                            on_follow_back=Callback::new(move |()| {
                                let _ = state.follow_back();
                            })
                            on_navigate=Callback::new(move |r| state.navigate(r))
                            on_replace_route=Callback::new(move |r| state.replace_route(r))
                            on_back=move |space| {
                                state.navigate(ConsoleRoute::records_in(space, None));
                            }
                            on_changed=on_records_changed
                            on_flash=app_on_flash
                            on_unsaved=move |dirty| app_on_unsaved.run(dirty)
                            on_auth_err=app_on_auth_err
                        />
                    }
                    .into_any()
                }
                ActivePage::Trash => view! {
                    <TrashView
                        api
                        on_changed=on_records_changed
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
                        on_changed=on_records_changed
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
                ActivePage::Feed => {
                    if !session.connectors_enabled {
                        return view! {
                            <div class="collection-canvas">
                                <EmptyState
                                    title="Connected accounts are disabled"
                                    description="Connected accounts are not enabled on this server."
                                >
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| state.navigate(ConsoleRoute::all_records())
                                    >
                                        "Back to all records"
                                    </button>
                                </EmptyState>
                            </div>
                        }
                        .into_any();
                    }
                    view! {
                        <FeedView
                            api=api
                            connected_accounts=Signal::derive(move || state.feed_connected_accounts())
                            selected_connected_account_id=feed_connected_account_id
                            status_filter=feed_status
                            route_query=feed_query
                            route_link_id=feed_link_id
                            allowed_spaces=allowed_spaces
                            target_space=session.target_space.clone()
                            on_update_route=Callback::new(move |params: FeedRouteParams| {
                                state.replace_route(ConsoleRoute::Feed {
                                    connected_account: params.connected_account,
                                    status: params.status,
                                    query: params.query,
                                    link: params.link,
                                });
                            })
                            on_open_doc=Callback::new(move |id| state.navigate(ConsoleRoute::document(id)))
                            on_open_connected_accounts_settings=Callback::new(move |()| {
                                state.navigate(ConsoleRoute::Settings(SettingsRoute::connected_accounts(None)));
                            })
                            on_imported_doc=on_connected_accounts_mutated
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
                        connectors_enabled=session.connectors_enabled
                        connected_accounts=state.connected_accounts
                        set_connected_accounts=state.set_connected_accounts
                        account_work=state.account_work
                        connected_account_defaults=session.connected_account_defaults.clone()
                        target_space=session.target_space.clone()
                        pending_draft=state.pending_draft
                        set_pending_draft=state.set_pending_draft
                        route=settings_route
                        on_select_route=on_select_settings
                        on_replace_route=Callback::new(move |next: SettingsRoute| {
                            state.replace_route(ConsoleRoute::Settings(next));
                        })
                        on_navigate=on_navigate
                        on_open_feed_connected_account=Callback::new(move |connected_account| {
                            state.navigate(ConsoleRoute::Feed {
                                connected_account,
                                status: FeedStatusFilter::New,
                                query: None,
                                link: None,
                            });
                        })
                        on_connected_accounts_synced=on_connected_accounts_mutated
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
    let connectors_enabled = session.connectors_enabled;

    view! {
        <Show when=move || state.palette_open.get()>
            <CommandPalette
                api=api_for_palette.clone()
                overview=overview_ok
                recent_documents=state.recent_documents.into()
                connectors_enabled=connectors_enabled
                can_import=can_import
                preview_handoff=state.preview_handoff
                on_close=Callback::new(move |()| state.set_palette_open.set(false))
                on_open_record=Callback::new(move |pair| state.open_record(pair))
                on_search_all=Callback::new(move |q: String| {
                    state.navigate_checked(ConsoleRoute::Records(ListFilter {
                        query: Some(q),
                        ..ListFilter::default()
                    }))
                })
                on_search_email=Callback::new(move |q: String| {
                    state.navigate(ConsoleRoute::Feed {
                        connected_account: None,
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
