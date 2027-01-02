pub mod connected_accounts;

use leptos::prelude::*;
use myctx_console_api::connected_accounts::{ConnectedAccountDefaultsView, ConnectedAccountView};
use myctx_types::{ConnectedAccountUuid, SpaceName, Username};

use self::connected_accounts::{
    AccountWork, BoundConnectedAccountDraft, ConnectedAccountsSettingsView,
};
use super::access::agents::AgentsSettingsView;
use super::auth::AccountSettingsView;
use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::{ConsoleRoute, FlashMessage, SettingsRoute, SettingsTab, ThemeMode};

#[component]
pub fn SettingsView(
    api: ConsoleApi,
    username: Username,
    display_name: String,
    connectors_enabled: bool,
    connected_accounts: ReadSignal<Vec<ConnectedAccountView>>,
    set_connected_accounts: WriteSignal<Vec<ConnectedAccountView>>,
    account_work: AccountWork,
    connected_account_defaults: ConnectedAccountDefaultsView,
    target_space: SpaceName,
    pending_draft: ReadSignal<Option<BoundConnectedAccountDraft>>,
    set_pending_draft: WriteSignal<Option<BoundConnectedAccountDraft>>,
    route: Signal<SettingsRoute>,
    on_select_route: Callback<SettingsRoute>,
    on_replace_route: Callback<SettingsRoute>,
    on_navigate: Callback<ConsoleRoute>,
    on_open_feed_connected_account: Callback<Option<ConnectedAccountUuid>>,
    on_connected_accounts_synced: Callback<()>,
    on_signed_out: Callback<Option<String>>,
    on_pending_count: Callback<usize>,
    theme: ReadSignal<ThemeMode>,
    set_theme: WriteSignal<ThemeMode>,
    on_unsaved: Callback<bool>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let active_tab = Memo::new(move |_| route.get().tab);
    let defaults_store = StoredValue::new_local(connected_account_defaults);
    let display_name_store = StoredValue::new_local(display_name);

    on_cleanup(move || {
        let _ = on_unsaved.try_run(false);
    });

    Effect::new(move || match active_tab.get() {
        SettingsTab::Account => {
            let _ = on_unsaved.try_run(false);
        }
        SettingsTab::ConnectedAccounts if !connectors_enabled => {
            let _ = on_unsaved.try_run(false);
        }
        SettingsTab::ConnectedAccounts | SettingsTab::Agents => {}
    });

    view! {
        <>
            {move || match active_tab.get() {
                SettingsTab::Account => view! {
                    <AccountSettingsView
                        api=api.clone()
                        username=username.clone()
                        display_name=display_name_store.try_get_value().unwrap_or_default()
                        target_space=target_space.clone()
                        route=route
                        on_select_route=on_select_route
                        on_replace_route=on_replace_route
                        theme=theme
                        set_theme=set_theme
                        on_signed_out=on_signed_out
                        on_flash=on_flash
                        on_auth_err=move |err| { let _ = on_auth_err.try_run(err); }
                    />
                }.into_any(),
                SettingsTab::ConnectedAccounts => {
                    if !connectors_enabled {
                        return view! {
                            <div class="surface-box surface-pad">
                                <h2 class="u-mt-0">"Connected accounts are disabled"</h2>
                                <p class="muted">"Connected accounts are not enabled on this server."</p>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| {
                                        let _ = on_select_route.try_run(SettingsRoute::account());
                                    }
                                >
                                    "Back to Account"
                                </button>
                            </div>
                        }.into_any();
                    }
                    view! {
                        <ConnectedAccountsSettingsView
                            api=api.clone()
                            connected_accounts=connected_accounts
                            set_connected_accounts=set_connected_accounts
                            account_work=account_work
                            on_pending_count=on_pending_count
                            defaults=defaults_store.try_get_value().unwrap_or(ConnectedAccountDefaultsView {
                                max_initial_messages: 50,
                                poll_interval: std::time::Duration::from_secs(300),
                            })
                            target_space=target_space.clone()
                            pending_draft=pending_draft
                            set_pending_draft=set_pending_draft
                            route=route
                            on_select_route=on_select_route
                            on_replace_route=on_replace_route
                            on_open_feed_connected_account=on_open_feed_connected_account
                            on_connected_accounts_synced=on_connected_accounts_synced
                            on_unsaved=on_unsaved
                            on_flash=on_flash
                            on_auth_err=move |err| { let _ = on_auth_err.try_run(err); }
                        />
                    }.into_any()
                }
                SettingsTab::Agents => view! {
                    <AgentsSettingsView
                        api=api.clone()
                        connectors_enabled=connectors_enabled
                        route=route
                        on_pending_count=on_pending_count
                        on_select_route=on_select_route
                        on_navigate=on_navigate
                        on_unsaved=on_unsaved
                        on_flash=on_flash
                        on_auth_err=move |err| { let _ = on_auth_err.try_run(err); }
                    />
                }.into_any(),
            }}
        </>
    }
}
