use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::upload::clear_stored_sessions;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_ui::AliveGuard;
use myctx_wire::auth::AuthInfoResponse;

use crate::routes::{ThemeMode, safe_redirect_href};

#[component]
pub fn SettingsView(
    api: ConsoleApi,
    theme: ReadSignal<ThemeMode>,
    set_theme: WriteSignal<ThemeMode>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let (auth, set_auth) = signal(Option::<Result<AuthInfoResponse, ApiClientError>>::None);

    let api_load = api.clone();
    Effect::new(move || {
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let api = api_load.clone();
        spawn_local(async move {
            let res = api.auth_info().await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(info) => {
                    let _ = set_auth.try_set(Some(Ok(info)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_auth.try_set(Some(Err(err)));
                    }
                }
            }
        });
    });

    let api_logout = StoredValue::new(api);
    let do_logout = move |_| {
        let Some(client) = api_logout.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        spawn_local(async move {
            match client.logout().await {
                Ok(resp) => {
                    clear_stored_sessions();
                    // Always complete the logout navigation even if Settings was unmounted
                    // while the request was in flight, so the OIDC session is never left open.
                    if let Some(window) = web_sys::window() {
                        let target = safe_redirect_href(resp.logout_url.as_deref(), "/");
                        let _ = window.location().assign(&target);
                    }
                }
                Err(err) => {
                    if alive_tok.load(Ordering::Acquire) {
                        on_flash(err.message);
                    }
                }
            }
        });
    };

    view! {
        <div class="sheet">
            <div class="sheet-header">
                <h2 style="margin:0;">"Account & Settings"</h2>
                <button type="button" class="btn btn-sm" on:click=do_logout>
                    "Sign out"
                </button>
            </div>

            <div style="margin-bottom:20px;">
                <div class="nav-label" style="padding-left:0;">"Appearance"</div>
                <div class="pill-group" style="margin-top:6px;">
                    {ThemeMode::ALL.into_iter().map(|mode| view! {
                        <button
                            type="button"
                            class="btn btn-sm"
                            class:btn-primary=move || theme.get() == mode
                            on:click=move |_| set_theme.set(mode)
                        >
                            {mode.label()}
                        </button>
                    }).collect_view()}
                </div>
            </div>

            {move || match auth.get() {
                None => view! { <p class="muted">"Loading account details..."</p> }.into_any(),
                Some(Err(err)) => view! {
                    <div class="banner banner-err"><span>{err.message}</span></div>
                }.into_any(),
                Some(Ok(info)) => view! {
                    <div>
                        <p><strong>"User: "</strong><span class="mono">{info.user}</span></p>
                        <p><strong>"MCP URL: "</strong><span class="mono">{info.mcp_url}</span></p>
                        <p class="muted">
                            {format!("{} active sessions, {} linked identities", info.sessions.len(), info.identities.len())}
                        </p>
                    </div>
                }.into_any(),
            }}
        </div>
    }
}
