mod account;
mod agents;
mod approvals;
pub mod sources;

use leptos::prelude::*;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::AgentId;
use myctx_wire::sources::{SourceDefaultsView, SourceView};
use uuid::Uuid;

use self::account::AccountSettingsView;
use self::agents::AgentsSettingsView;
use self::approvals::SecretApprovalsView;
use self::sources::{BoundSourceDraft, SourcesSettingsView};
use crate::routes::{SettingsRoute, SettingsTab, ThemeMode};

#[component]
pub fn SettingsView(
    api: ConsoleApi,
    secrets_enabled: bool,
    sources_enabled: bool,
    sources: ReadSignal<Vec<SourceView>>,
    set_sources: WriteSignal<Vec<SourceView>>,
    source_defaults: SourceDefaultsView,
    target_space: String,
    pending_draft: ReadSignal<Option<BoundSourceDraft>>,
    set_pending_draft: WriteSignal<Option<BoundSourceDraft>>,
    route: Signal<SettingsRoute>,
    on_select_route: Callback<SettingsRoute>,
    on_replace_route: Callback<SettingsRoute>,
    on_open_doc: Callback<Uuid>,
    on_open_feed_source: Callback<Option<Uuid>>,
    on_sources_synced: Callback<()>,
    on_signed_out: Callback<()>,
    theme: ReadSignal<ThemeMode>,
    set_theme: WriteSignal<ThemeMode>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let active_tab = Memo::new(move |_| route.get().tab);
    let no_embedded_agent = Signal::derive(|| Option::<AgentId>::None);
    let defaults_store = StoredValue::new_local(source_defaults);
    let target_space_store = StoredValue::new_local(target_space);

    view! {
        <div class="sheet">
            <div class="filter-bar" style="margin-bottom:18px;">
                <div class="pill-group" role="tablist" aria-label="Settings sections">
                    <button
                        type="button"
                        role="tab"
                        class="btn btn-sm"
                        class:btn-primary=move || active_tab.get() == SettingsTab::Account
                        aria-selected=move || if active_tab.get() == SettingsTab::Account { "true" } else { "false" }
                        on:click=move |_| {
                            let _ = on_select_route.try_run(SettingsRoute::account());
                        }
                    >
                        "Account & Sessions"
                    </button>
                    {sources_enabled.then(|| view! {
                        <button
                            type="button"
                            role="tab"
                            class="btn btn-sm"
                            class:btn-primary=move || active_tab.get() == SettingsTab::Sources
                            aria-selected=move || if active_tab.get() == SettingsTab::Sources { "true" } else { "false" }
                            on:click=move |_| {
                                let _ = on_select_route.try_run(SettingsRoute::sources(None));
                            }
                        >
                            "Connectors"
                        </button>
                    })}
                    <button
                        type="button"
                        role="tab"
                        class="btn btn-sm"
                        class:btn-primary=move || active_tab.get() == SettingsTab::Agents
                        aria-selected=move || if active_tab.get() == SettingsTab::Agents { "true" } else { "false" }
                        on:click=move |_| {
                            let _ = on_select_route.try_run(SettingsRoute::agents(None));
                        }
                    >
                        "Agent Access"
                    </button>
                    {secrets_enabled.then(|| view! {
                        <button
                            type="button"
                            role="tab"
                            class="btn btn-sm"
                            class:btn-primary=move || active_tab.get() == SettingsTab::Secrets
                            aria-selected=move || if active_tab.get() == SettingsTab::Secrets { "true" } else { "false" }
                            on:click=move |_| {
                                let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                            }
                        >
                            "Secret Access"
                        </button>
                    })}
                </div>
            </div>

            {move || match active_tab.get() {
                SettingsTab::Account => view! {
                    <AccountSettingsView
                        api=api.clone()
                        route=route
                        on_select_route=on_select_route
                        theme=theme
                        set_theme=set_theme
                        on_signed_out=on_signed_out
                        on_flash=on_flash
                        on_auth_err=on_auth_err
                    />
                }.into_any(),
                SettingsTab::Sources => {
                    if !sources_enabled {
                        return view! {
                            <div class="section-card">
                                <h3 style="margin-top:0;">"Connectors are disabled"</h3>
                                <p class="muted">"External sources are not enabled on this server."</p>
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
                        <SourcesSettingsView
                            api=api.clone()
                            sources=sources
                            set_sources=set_sources
                            defaults=defaults_store.try_get_value().unwrap_or(SourceDefaultsView {
                                max_initial_messages: 50,
                                poll_interval_secs: 300,
                            })
                            target_space=target_space_store.try_get_value().unwrap_or_default()
                            pending_draft=pending_draft
                            set_pending_draft=set_pending_draft
                            route=route
                            on_select_route=on_select_route
                            on_replace_route=on_replace_route
                            on_open_feed_source=on_open_feed_source
                            on_sources_synced=on_sources_synced
                            on_flash=on_flash
                            on_auth_err=on_auth_err
                        />
                    }.into_any()
                }
                SettingsTab::Agents => view! {
                    <AgentsSettingsView
                        api=api.clone()
                        secrets_enabled=secrets_enabled
                        route=route
                        on_select_route=on_select_route
                        on_replace_route=on_replace_route
                        on_open_doc=on_open_doc
                        on_flash=on_flash
                        on_auth_err=on_auth_err
                    />
                }.into_any(),
                SettingsTab::Secrets => {
                    if !secrets_enabled {
                        return view! {
                            <div class="section-card">
                                <h3 style="margin-top:0;">"Secret access is disabled"</h3>
                                <p class="muted">"Secret storage and approval workflows are disabled on this server."</p>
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
                        <SecretApprovalsView
                            api=api.clone()
                            route=route
                            embedded_agent_id=no_embedded_agent
                            on_select_route=on_select_route
                            on_replace_route=on_replace_route
                            on_open_doc=on_open_doc
                            on_flash=on_flash
                            on_auth_err=on_auth_err
                        />
                    }.into_any()
                }
            }}
        </div>
    }
}
