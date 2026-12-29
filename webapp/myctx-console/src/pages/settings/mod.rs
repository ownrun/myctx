pub mod plugins;

use leptos::prelude::*;
use myctx_console_api::plugins::{PluginDefaultsView, PluginView};
use myctx_types::{PluginUuid, SpaceName, Username};

use self::plugins::{BoundPluginDraft, PluginsSettingsView};
use super::access::agents::AgentsSettingsView;
use super::auth::AccountSettingsView;
use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::{ConsoleRoute, FlashMessage, SettingsRoute, SettingsTab, ThemeMode};

#[component]
pub fn SettingsView(
    api: ConsoleApi,
    username: Username,
    display_name: String,
    plugins_enabled: bool,
    plugins: ReadSignal<Vec<PluginView>>,
    set_plugins: WriteSignal<Vec<PluginView>>,
    plugin_defaults: PluginDefaultsView,
    target_space: SpaceName,
    pending_draft: ReadSignal<Option<BoundPluginDraft>>,
    set_pending_draft: WriteSignal<Option<BoundPluginDraft>>,
    route: Signal<SettingsRoute>,
    on_select_route: Callback<SettingsRoute>,
    on_replace_route: Callback<SettingsRoute>,
    on_navigate: Callback<ConsoleRoute>,
    on_open_feed_plugin: Callback<Option<PluginUuid>>,
    on_plugins_synced: Callback<()>,
    on_signed_out: Callback<Option<String>>,
    on_pending_count: Callback<usize>,
    theme: ReadSignal<ThemeMode>,
    set_theme: WriteSignal<ThemeMode>,
    on_unsaved: Callback<bool>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let active_tab = Memo::new(move |_| route.get().tab);
    let defaults_store = StoredValue::new_local(plugin_defaults);
    let display_name_store = StoredValue::new_local(display_name);

    on_cleanup(move || {
        let _ = on_unsaved.try_run(false);
    });

    Effect::new(move || match active_tab.get() {
        SettingsTab::Account => {
            let _ = on_unsaved.try_run(false);
        }
        SettingsTab::Plugins if !plugins_enabled => {
            let _ = on_unsaved.try_run(false);
        }
        SettingsTab::Plugins | SettingsTab::Agents => {}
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
                        on_auth_err=on_auth_err
                    />
                }.into_any(),
                SettingsTab::Plugins => {
                    if !plugins_enabled {
                        return view! {
                            <div class="surface-box surface-pad">
                                <h2 class="u-mt-0">"Plugins are disabled"</h2>
                                <p class="muted">"Plugins are not enabled on this server."</p>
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
                        <PluginsSettingsView
                            api=api.clone()
                            plugins=plugins
                            set_plugins=set_plugins
                            defaults=defaults_store.try_get_value().unwrap_or(PluginDefaultsView {
                                max_initial_messages: 50,
                                poll_interval: std::time::Duration::from_secs(300),
                            })
                            target_space=target_space.clone()
                            pending_draft=pending_draft
                            set_pending_draft=set_pending_draft
                            route=route
                            on_select_route=on_select_route
                            on_replace_route=on_replace_route
                            on_open_feed_plugin=on_open_feed_plugin
                            on_plugins_synced=on_plugins_synced
                            on_unsaved=on_unsaved
                            on_flash=on_flash
                            on_auth_err=on_auth_err
                        />
                    }.into_any()
                }
                SettingsTab::Agents => view! {
                    <AgentsSettingsView
                        api=api.clone()
                        plugins_enabled=plugins_enabled
                        route=route
                        on_pending_count=on_pending_count
                        on_select_route=on_select_route
                        on_navigate=on_navigate
                        on_unsaved=on_unsaved
                        on_flash=on_flash
                        on_auth_err=on_auth_err
                    />
                }.into_any(),
            }}
        </>
    }
}
