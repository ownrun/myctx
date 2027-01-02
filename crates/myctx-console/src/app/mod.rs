mod auth_views;
mod browser;
mod mobile_chrome;
mod rail;
mod route_view;
mod state;

use leptos::prelude::*;
use myctx_console_api::auth::MeResponse;
use myctx_console_api::connected_accounts::ConnectedAccountDefaultsView;
use myctx_types::{ArchivedFilter, RecordKind, SpaceName};

use self::auth_views::{
    AuthErrorShell, AuthLoadingShell, FlashBanner, SignedOutShell, UpdateNotice,
};
pub use self::browser::apply_saved_theme_sync;
use self::browser::apply_theme;
use self::mobile_chrome::{MobileSettingsDirectory, MobileSettingsTopbar, MobileTopbar};
use self::rail::{PrimaryRail, SettingsRail, make_rail_logout_callback};
use self::route_view::{AppOverlays, SignedInRouteView};
use self::state::{ActivePage, AppState, SignedInSession};
pub use self::state::{AppOverlayState, ShellContext};
use crate::api::{ApiClientError, ConsoleApi};
use crate::components::KnownPrefixes;
use crate::pages::records::trash::TrashDays;
use crate::routes::{ConsoleRoute, ListFilter, SettingsRoute, SettingsTab};
use crate::systems::feed_icon;
use crate::ui::{
    capture_active_element, has_blocking_dialog, remember_focus, restore_focus_deferred,
};

#[component]
pub fn App() -> impl IntoView {
    let state = AppState::new();
    // Made here, because an answer can arrive after its page is gone.
    let on_auth_err = Callback::new(move |err| state.handle_auth_error(err));

    provide_context(AppOverlayState {
        search_open: state.overlay_open,
    });

    // Manage focus when opening/closing the mobile navigation drawer.
    Effect::new(move || {
        let open = state.mobile_drawer_open.get();
        let prev = state.drawer_was_open.get_value();
        state.drawer_was_open.set_value(open);
        if open && !prev {
            let _ = state
                .drawer_previous_focus
                .try_set_value(capture_active_element());
            request_animation_frame(move || {
                if state
                    .mobile_drawer_open
                    .try_get_untracked()
                    .unwrap_or(false)
                    && let Some(btn) = state.drawer_close_ref.get_untracked()
                {
                    crate::ui::try_focus(&btn);
                }
            });
        } else if !open && prev && !state.modal_open.get_untracked() {
            let mut prev_el = None;
            let _ = state.drawer_previous_focus.try_update_value(|slot| {
                prev_el = slot.take();
            });
            let target = prev_el.or_else(|| {
                state
                    .mobile_menu_btn_ref
                    .get_untracked()
                    .map(std::convert::Into::into)
            });
            restore_focus_deferred(target);
        }
    });

    // Close the mobile drawer and mobile settings root automatically if viewport widens back to desktop.
    Effect::new(move || {
        if !state.is_mobile.get() {
            if state.mobile_drawer_open.get_untracked() {
                state.set_mobile_drawer_open.set(false);
            }
            if state.mobile_settings_root.get_untracked() {
                state.set_mobile_settings_root.set(false);
            }
        }
    });

    Effect::new(move || {
        apply_theme(state.theme.get());
    });

    // Auto-expand connected accounts in the rail when navigating to a specific feed connected account.
    Effect::new(move || {
        if matches!(
            state.route.get(),
            ConsoleRoute::Feed {
                connected_account: Some(_),
                ..
            }
        ) {
            state.set_feed_expanded.set(true);
        }
    });

    // Clear a bound setup draft automatically whenever the user navigates away from its target
    // (including sidebar clicks, settings-tab switches, and browser Back/Forward).
    Effect::new(move || {
        let cur = state.route.get();
        if let Some(bound) = state.pending_draft.get_untracked() {
            let still_matches = matches!(
                cur,
                ConsoleRoute::Settings(SettingsRoute {
                    tab: SettingsTab::ConnectedAccounts,
                    connected_account: Some(target),
                    ..
                }) if target == bound.target
            );
            if !still_matches {
                state.set_pending_draft.set(None);
            }
        }
    });

    Effect::new(move || {
        state.load_session();
    });

    state.install_listeners();
    remember_focus();

    view! {
        {move || match state.me.get() {
            None => view! { <AuthLoadingShell /> }.into_any(),
            Some(Err(err)) => view! { <AuthErrorShell state=state err=err /> }.into_any(),
            Some(Ok(MeResponse::SignedOut { oidc_display_name, .. })) => {
                view! { <SignedOutShell state=state fallback_name=oidc_display_name /> }.into_any()
            }
            Some(Ok(MeResponse::SignedIn {
                user_id,
                user,
                display_name,
                target_space,
                csrf_token,
                connectors_enabled,
                oidc_display_name,
                uploads,
                trash_days,
                defaults,
                ..
            })) => {
                let raw_display_name = display_name.trim().to_string();
                let account_initial = (if raw_display_name.is_empty() {
                    user.as_str()
                } else {
                    raw_display_name.as_str()
                })
                .trim()
                .chars()
                .next()
                .map(|c| c.to_uppercase().to_string())
                .unwrap_or_else(|| "?".to_string());
                let session = SignedInSession {
                    user_id,
                    account_label: user.as_str().to_string(),
                    username: user,
                    raw_display_name,
                    account_initial,
                    target_space,
                    api: ConsoleApi::new(csrf_token.clone()),
                    csrf_token,
                    connectors_enabled,
                    oidc_display_name,
                    uploads,
                    trash_days: TrashDays(trash_days),
                    connected_account_defaults: defaults.unwrap_or(ConnectedAccountDefaultsView {
                        max_initial_messages: 50,
                        poll_interval: std::time::Duration::from_secs(300),
                    }),
                };
                view! { <SignedInWorkspace state=state session=session on_auth_err /> }.into_any()
            }
        }}
    }
}

#[component]
fn SignedInWorkspace(
    state: AppState,
    session: SignedInSession,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let on_signed_out = Callback::new({
        let connectors_enabled = session.connectors_enabled;
        let oidc_name = session.oidc_display_name.clone();
        move |logout_url: Option<String>| {
            state.complete_sign_out(connectors_enabled, oidc_name.clone(), logout_url);
        }
    });
    let handle_rail_logout = make_rail_logout_callback(state, session.api.clone(), on_signed_out);

    let active_page = Memo::new(move |_| ActivePage::from_route(&state.route.get()));
    let overview_ok = Signal::derive(move || state.overview.get().and_then(Result::ok));
    // The person can add records there. Not to a circle that they only read.
    let allowed_spaces: Signal<Vec<SpaceName>> = Signal::derive(move || {
        let Some(overview) = overview_ok.get() else {
            return Vec::new();
        };
        let read_only = |space: &SpaceName| {
            overview
                .circles
                .iter()
                .any(|c| c.circle.as_str() == space.as_str() && !c.role.can_write())
        };
        overview
            .allowed_spaces
            .into_iter()
            .filter(|space| !read_only(space))
            .collect()
    });
    let connectors_enabled = session.connectors_enabled;
    let can_import =
        Signal::derive(move || connectors_enabled && !state.feed_connected_accounts().is_empty());
    let has_connected_account_errors = Signal::derive(move || {
        state
            .connected_accounts
            .get()
            .iter()
            .any(|s| s.last_error.is_some())
    });
    let is_settings_rail = Memo::new(move |_| state.route.get().is_settings_rail_route());
    let feed_icon = Signal::derive(move || feed_icon(&state.feed_connected_accounts()));

    let is_desktop_rail = Signal::derive(move || !state.is_mobile.get());
    let show_rail_expand =
        Signal::derive(move || !state.is_mobile.get() && state.sidebar_collapsed.get());
    let prefix_token = session.csrf_token.clone();
    provide_context(KnownPrefixes {
        list: Memo::new(move |_| match state.overview.get() {
            Some(Ok(overview)) => overview.prefixes,
            _ => Vec::new(),
        })
        .into(),
        reload: Callback::new(move |()| state.load_overview(prefix_token.clone())),
    });
    provide_context(session.trash_days);
    provide_context(ShellContext {
        is_desktop_rail,
        show_rail_expand,
        on_expand_rail: Callback::new(move |()| state.set_sidebar_collapsed.set(false)),
        on_open_mobile_menu: Callback::new(move |()| state.set_mobile_drawer_open.set(true)),
        on_open_command_palette: Callback::new(move |()| {
            if !has_blocking_dialog() && !state.shortcuts_open.get_untracked() {
                state.open_palette_checked();
            }
        }),
    });

    let home = session.target_space.clone();
    let mobile_bar_title = Signal::derive(move || match state.route.get() {
        ConsoleRoute::Records(now) => match now {
            ListFilter {
                space: Some(space), ..
            } => space.into_inner(),
            ListFilter { expiring: true, .. } => "Expiring soon".to_string(),
            ListFilter {
                archived: ArchivedFilter::Only,
                ..
            } => "Archived".to_string(),
            ListFilter {
                connected_account_prefix: Some(pref),
                ..
            } => state
                .connected_accounts
                .get()
                .into_iter()
                .find(|s| {
                    s.id.as_uuid()
                        .simple()
                        .to_string()
                        .starts_with(pref.as_str())
                })
                .map_or_else(|| "Connected mailbox".to_string(), |s| s.name),
            ListFilter { kind, .. } => match kind {
                None => "All spaces".to_string(),
                Some(RecordKind::Document) => "Documents".to_string(),
                Some(RecordKind::File) => "Files".to_string(),
            },
        },
        ConsoleRoute::Record { kind, .. } => match kind {
            RecordKind::Document => "Document".to_string(),
            RecordKind::File => "File".to_string(),
        },
        ConsoleRoute::Trash => "Trash".to_string(),
        ConsoleRoute::Shared { with: Some(name) } if name != home => {
            format!("What {name} can see")
        }
        ConsoleRoute::Shared { .. } => "Shared with me".to_string(),
        ConsoleRoute::Actions { .. } => "What assistants did".to_string(),
        ConsoleRoute::Question { .. } => "Question".to_string(),
        ConsoleRoute::Feed { .. } => "Feed".to_string(),
        ConsoleRoute::Circles { .. } => "Circles".to_string(),
        ConsoleRoute::Settings(s) => match s.tab {
            SettingsTab::Account => "Account".to_string(),
            SettingsTab::ConnectedAccounts => "Connected accounts".to_string(),
            SettingsTab::Agents => "Assistants".to_string(),
        },
    });
    let show_mobile_topbar = Signal::derive(move || {
        state.is_mobile.get()
            && !is_settings_rail.get()
            && !matches!(
                active_page.get(),
                ActivePage::Feed | ActivePage::Record { .. }
            )
    });
    let show_mobile_settings_dir = Memo::new(move |_| {
        is_settings_rail.get() && !is_desktop_rail.get() && state.mobile_settings_root.get()
    });

    let session_desktop_rail = session.clone();
    let session_mobile_dir = session.clone();
    let session_routes = session.clone();
    let session_drawer = session.clone();

    view! {
        <div class="app-shell" inert=move || state.modal_open.get()>
            <div class="workspace-shell">
                {move || if is_desktop_rail.get() && is_settings_rail.get() {
                    view! {
                        <SettingsRail
                            state=state
                            connectors_enabled=connectors_enabled
                            has_connected_account_errors=has_connected_account_errors
                            on_logout=handle_rail_logout
                        />
                    }
                    .into_any()
                } else if is_desktop_rail.get()
                    && !state.sidebar_collapsed.get()
                    && !is_settings_rail.get()
                {
                    view! {
                        <PrimaryRail
                            state=state
                            session=session_desktop_rail.clone()
                            drawer_mode=false
                            is_settings_rail=is_settings_rail
                            can_import=can_import
                            has_connected_account_errors=has_connected_account_errors
                            feed_icon=feed_icon
                        />
                    }
                    .into_any()
                } else {
                    view! { <span class="u-hidden"></span> }.into_any()
                }}

                <div class="workspace-body" inert=move || state.mobile_drawer_open.get()>
                    <MobileTopbar
                        state=state
                        show=show_mobile_topbar
                        mobile_bar_title=mobile_bar_title
                    />

                    <UpdateNotice />
                    <Show when=move || !is_settings_rail.get() && state.flash.get().is_some()>
                        <div class="flash-inset">
                            <FlashBanner state=state />
                        </div>
                    </Show>

                    <main
                        class="canvas-pane"
                        class:feed-canvas-pane=move || active_page.get() == ActivePage::Feed
                        class:settings-d2-shell=move || is_settings_rail.get()
                    >
                        <MobileSettingsTopbar
                            state=state
                            is_settings_rail=is_settings_rail
                            is_desktop_rail=is_desktop_rail
                            mobile_bar_title=mobile_bar_title
                        />

                        <Show
                            when=move || show_mobile_settings_dir.get()
                            fallback=move || view! {
                                <SignedInRouteView
                                    state=state
                                    session=session_routes.clone()
                                    active_page=active_page
                                    is_settings_rail=is_settings_rail
                                    overview_ok=overview_ok
                                    allowed_spaces=allowed_spaces
                                    can_import=can_import
                                    on_signed_out=on_signed_out
                                    on_auth_err
                                />
                            }
                        >
                            <MobileSettingsDirectory
                                state=state
                                session=session_mobile_dir.clone()
                                has_connected_account_errors=has_connected_account_errors
                                on_logout=handle_rail_logout
                            />
                        </Show>
                    </main>
                </div>
            </div>

            <Show when=move || state.is_mobile.get() && state.mobile_drawer_open.get()>
                <div class="drawer-layer">
                    <button
                        type="button"
                        class="scrim"
                        tabindex="-1"
                        aria-label="Close navigation menu"
                        on:click=move |_| state.set_mobile_drawer_open.set(false)
                    ></button>
                    <div
                        class="drawer-panel"
                        role="dialog"
                        aria-modal="true"
                        aria-label="Navigation menu"
                    >
                        <PrimaryRail
                            state=state
                            session=session_drawer.clone()
                            drawer_mode=true
                            is_settings_rail=is_settings_rail
                            can_import=can_import
                            has_connected_account_errors=has_connected_account_errors
                            feed_icon=feed_icon
                        />
                    </div>
                </div>
            </Show>
        </div>

        <AppOverlays
            state=state
            session=session
            overview_ok=overview_ok
            can_import=can_import
        />
    }
}
