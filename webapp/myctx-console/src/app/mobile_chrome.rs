use leptos::prelude::*;

use super::auth_views::FlashBanner;
use super::state::{AppState, SignedInSession};
use crate::routes::{
    CircleRouteTarget, ConnectedAccountRouteTarget, ConsoleRoute, SettingsRoute, SettingsTab,
};
use crate::ui::{Icon, IconName, IconSize, has_blocking_dialog};

#[component]
pub(super) fn MobileTopbar(
    state: AppState,
    show: Signal<bool>,
    mobile_bar_title: Signal<String>,
) -> impl IntoView {
    view! {
        <Show when=move || show.get()>
            <header class="mobile-topbar">
                <div class="mobile-topbar-left">
                    <button
                        node_ref=state.mobile_menu_btn_ref
                        type="button"
                        class="rail-icon-btn"
                        aria-label="Open navigation menu"
                        aria-expanded=move || if state.mobile_drawer_open.get() { "true" } else { "false" }
                        on:click=move |_| state.set_mobile_drawer_open.set(true)
                    >
                        <Icon name=IconName::Menu size=IconSize::Sm />
                    </button>
                    <span class="mobile-topbar-title">{move || mobile_bar_title.get()}</span>
                </div>
                <button
                    type="button"
                    class="rail-icon-btn"
                    aria-label="Search everything and jump"
                    title="Search everything & jump (\u{2318}K)"
                    on:click=move |_| {
                        if !has_blocking_dialog() && !state.shortcuts_open.get_untracked() {
                            state.open_palette_checked();
                        }
                    }
                >
                    <Icon name=IconName::Search size=IconSize::Sm />
                </button>
            </header>
        </Show>
    }
}

#[component]
pub(super) fn MobileSettingsTopbar(
    state: AppState,
    is_settings_rail: Memo<bool>,
    is_desktop_rail: Signal<bool>,
    mobile_bar_title: Signal<String>,
) -> impl IntoView {
    view! {
        <Show when=move || is_settings_rail.get() && !is_desktop_rail.get()>
            <header class="canvas-topbar settings-d2-mobile-topbar">
                <div class="canvas-topbar-inner settings-d2-mobile-topbar-inner">
                    <div class="canvas-topbar-left">
                        {move || {
                            if state.mobile_settings_root.get() {
                                view! {
                                    <>
                                        <button
                                            type="button"
                                            class="btn btn-ghost btn-sm settings-back-btn"
                                            on:click=move |_| {
                                                state.set_mobile_settings_root.set(false);
                                                let back = state.settings_return_route.get_value();
                                                state.navigate(if back.is_settings_rail_route() {
                                                    ConsoleRoute::all_records()
                                                } else {
                                                    back
                                                });
                                            }
                                        >
                                            <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                            <span>"Back"</span>
                                        </button>
                                        <span class="topbar-divider" aria-hidden="true"></span>
                                        <h1 class="topbar-title">"Settings"</h1>
                                    </>
                                }
                                .into_any()
                            } else {
                                match state.route.get() {
                                    ConsoleRoute::Settings(SettingsRoute {
                                        tab: SettingsTab::ConnectedAccounts,
                                        connected_account: Some(src_target),
                                        ..
                                    }) => {
                                        let sub_title = match src_target {
                                            ConnectedAccountRouteTarget::New => "Add connected account".to_string(),
                                            ConnectedAccountRouteTarget::Edit(id) => state
                                                .connected_accounts
                                                .get()
                                                .into_iter()
                                                .find(|s| s.id == id)
                                                .map_or_else(
                                                    || "Edit connected account".to_string(),
                                                    |s| s.name,
                                                ),
                                        };
                                        view! {
                                            <>
                                                <button
                                                    type="button"
                                                    class="btn btn-ghost btn-sm settings-back-btn"
                                                    on:click=move |_| {
                                                        state.navigate(ConsoleRoute::Settings(
                                                            SettingsRoute::connected_accounts(None),
                                                        ));
                                                    }
                                                >
                                                    <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                    <span>"Connected accounts"</span>
                                                </button>
                                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                <span class="topbar-crumb-title">{sub_title}</span>
                                            </>
                                        }
                                        .into_any()
                                    }
                                    ConsoleRoute::Circles {
                                        circle: Some(c_target),
                                    } => {
                                        let sub_title = match c_target {
                                            CircleRouteTarget::New => "New circle".to_string(),
                                            CircleRouteTarget::Detail(name) => name.into_inner(),
                                        };
                                        view! {
                                            <>
                                                <button
                                                    type="button"
                                                    class="btn btn-ghost btn-sm settings-back-btn"
                                                    on:click=move |_| {
                                                        state.navigate(ConsoleRoute::Circles {
                                                            circle: None,
                                                        });
                                                    }
                                                >
                                                    <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                    <span>"Circles"</span>
                                                </button>
                                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                <span class="topbar-crumb-title">{sub_title}</span>
                                            </>
                                        }
                                        .into_any()
                                    }
                                    _ => view! {
                                        <>
                                            <button
                                                type="button"
                                                class="btn btn-ghost btn-sm settings-back-btn"
                                                on:click=move |_| {
                                                    state.set_mobile_settings_root.set(true);
                                                }
                                            >
                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                <span>"Settings"</span>
                                            </button>
                                            <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                            <span class="topbar-crumb-title">{move || mobile_bar_title.get()}</span>
                                        </>
                                    }
                                    .into_any(),
                                }
                            }
                        }}
                    </div>
                </div>
            </header>
        </Show>
    }
}

#[component]
pub(super) fn MobileSettingsDirectory(
    state: AppState,
    session: SignedInSession,
    has_connected_account_errors: Signal<bool>,
    on_logout: Callback<()>,
) -> impl IntoView {
    let m_initial = session.account_initial;
    let m_label = session.account_label;
    let m_space = session.target_space;
    let connectors_enabled = session.connectors_enabled;

    view! {
        <div class="settings-d2-frame">
            <div class="settings-d2-content">
                <Show when=move || state.flash.get().is_some()>
                    <div class="settings-flash-wrap">
                        <FlashBanner state=state />
                    </div>
                </Show>
                <div class="settings-mobile-dir">
                    <section class="section-block" aria-label="Account">
                        <div class="surface-box">
                            <button
                                type="button"
                                class="settings-dir-row"
                                on:click=move |_| {
                                    state.set_mobile_settings_root.set(false);
                                    state.navigate(ConsoleRoute::Settings(SettingsRoute::account()));
                                }
                            >
                                <span class="settings-dir-left">
                                    <span class="account-avatar" aria-hidden="true">{m_initial}</span>
                                    <span class="settings-dir-text">
                                        <span class="settings-dir-title">{m_label}</span>
                                        <span class="settings-dir-sub">
                                            "Personal space: "
                                            <code>{m_space.into_inner()}</code>
                                        </span>
                                    </span>
                                </span>
                                <span class="settings-dir-right">
                                    <Icon name=IconName::Chevron size=IconSize::Sm />
                                </span>
                            </button>
                        </div>
                    </section>

                    <section class="section-block" aria-label="Settings sections">
                        <div class="surface-box">
                            {connectors_enabled.then(|| view! {
                                <button
                                    type="button"
                                    class="settings-dir-row"
                                    on:click=move |_| {
                                        state.set_mobile_settings_root.set(false);
                                        state.navigate(ConsoleRoute::Settings(SettingsRoute::connected_accounts(None)));
                                    }
                                >
                                    <span class="settings-dir-left">
                                        <span class="settings-dir-icon" aria-hidden="true">
                                            <Icon name=IconName::Mail size=IconSize::Sm />
                                        </span>
                                        <span class="settings-dir-text">
                                            <span class="settings-dir-title">"Connected accounts"</span>
                                            <span class="settings-dir-sub">
                                                {move || {
                                                    let list = state.connected_accounts.get();
                                                    if list.is_empty() {
                                                        "Connect email, Paperless-ngx or Bitwarden".to_string()
                                                    } else {
                                                        list.into_iter().map(|s| s.name).collect::<Vec<_>>().join(", ")
                                                    }
                                                }}
                                            </span>
                                        </span>
                                    </span>
                                    <span class="settings-dir-right">
                                        <Show when=move || has_connected_account_errors.get()>
                                            <span class="status-dot status-dot-err" aria-label="Connected account has sync error"></span>
                                        </Show>
                                        <Icon name=IconName::Chevron size=IconSize::Sm />
                                    </span>
                                </button>
                            })}
                            <button
                                type="button"
                                class="settings-dir-row"
                                on:click=move |_| {
                                    state.set_mobile_settings_root.set(false);
                                    state.navigate(ConsoleRoute::Circles { circle: None });
                                }
                            >
                                <span class="settings-dir-left">
                                    <span class="settings-dir-icon" aria-hidden="true">
                                        <Icon name=IconName::Users size=IconSize::Sm />
                                    </span>
                                    <span class="settings-dir-text">
                                        <span class="settings-dir-title">"Circles"</span>
                                        <span class="settings-dir-sub">
                                            {move || {
                                                let names: Vec<myctx_types::CircleName> = state
                                                    .overview
                                                    .get()
                                                    .and_then(Result::ok)
                                                    .map(|o| {
                                                        o.circles
                                                            .into_iter()
                                                            .map(|c| c.circle)
                                                            .collect()
                                                    })
                                                    .unwrap_or_default();
                                                if names.is_empty() {
                                                    "Manage shared spaces".to_string()
                                                } else {
                                                    names
                                                        .iter()
                                                        .map(myctx_types::CircleName::as_str)
                                                        .collect::<Vec<_>>()
                                                        .join(", ")
                                                }
                                            }}
                                        </span>
                                    </span>
                                </span>
                                <span class="settings-dir-right">
                                    <Icon name=IconName::Chevron size=IconSize::Sm />
                                </span>
                            </button>
                        </div>
                    </section>

                    <section class="section-block" aria-label="Preferences">
                        <div class="surface-box">
                            <button
                                type="button"
                                class="settings-dir-row"
                                on:click=move |_| state.open_shortcuts_checked()
                            >
                                <span class="settings-dir-left">
                                    <span class="settings-dir-icon" aria-hidden="true">
                                        <Icon name=IconName::Help size=IconSize::Sm />
                                    </span>
                                    <span class="settings-dir-text">
                                        <span class="settings-dir-title">"Keyboard shortcuts"</span>
                                    </span>
                                </span>
                                <span class="settings-dir-right">
                                    <Icon name=IconName::Chevron size=IconSize::Sm />
                                </span>
                            </button>
                        </div>
                    </section>

                    <section class="section-block" aria-label="Session">
                        <div class="surface-box">
                            <button
                                type="button"
                                class="settings-dir-row settings-dir-row-danger"
                                disabled=move || state.signing_out.get()
                                on:click=move |_| on_logout.run(())
                            >
                                <span class="settings-dir-left">
                                    <span class="settings-dir-icon" aria-hidden="true">
                                        <Icon name=IconName::Logout size=IconSize::Sm />
                                    </span>
                                    <span class="settings-dir-text">
                                        <span class="settings-dir-title">
                                            {move || if state.signing_out.get() { "Signing out..." } else { "Sign out" }}
                                        </span>
                                    </span>
                                </span>
                            </button>
                        </div>
                    </section>
                </div>
            </div>
        </div>
    }
}
