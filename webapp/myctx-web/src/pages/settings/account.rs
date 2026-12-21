use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::upload::clear_stored_sessions;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::OidcProviderId;
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter, Icon, IconName, IconSize,
    format_relative_future, format_relative_past,
};
use myctx_wire::auth::{
    AuthAuditEntryView, AuthInfoResponse, AuthProviderView, UserIdentityView, WebSessionView,
};
use strum::VariantArray;
use uuid::Uuid;
use wasm_bindgen_futures::JsFuture;

use crate::app::AppOverlayState;
use crate::routes::{
    AuditFilter, SettingsRoute, ThemeMode, is_auth_redirect_error, is_safe_external_nav_url,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingAccountAction {
    RevokeSession { id: Uuid, is_current: bool },
    LogoutAll,
    UnlinkIdentity { id: String, label: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingAccountConfirm {
    spec: ConfirmDialogSpec,
    action: PendingAccountAction,
}

fn format_audit_details(details: &serde_json::Value) -> String {
    let Some(map) = details.as_object() else {
        return String::new();
    };
    let mut parts: Vec<String> = Vec::new();
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    for key in keys {
        let Some(val) = map.get(key) else {
            continue;
        };
        let rendered = match val {
            serde_json::Value::Null => continue,
            serde_json::Value::String(s) if s.trim().is_empty() => continue,
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            other => other.to_string(),
        };
        parts.push(format!("{key}={rendered}"));
    }
    parts.join(", ")
}

fn identity_display_label(provider_id: Option<&str>, email: &str, subject: &str) -> String {
    let provider = provider_id.unwrap_or("oidc");
    if !email.trim().is_empty() {
        format!("{provider} ({email})")
    } else {
        format!("{provider} ({subject})")
    }
}

/// Filter configured OIDC providers down to ones not already linked to this account.
fn linkable_providers(
    providers: &[AuthProviderView],
    identities: &[UserIdentityView],
) -> Vec<AuthProviderView> {
    let linked: HashSet<&str> = identities
        .iter()
        .filter_map(|i| i.provider_id.as_deref())
        .collect();
    providers
        .iter()
        .filter(|p| !linked.contains(p.id.as_str()))
        .cloned()
        .collect()
}

fn is_audit_error(entry: &AuthAuditEntryView) -> bool {
    let action = entry.action.to_ascii_lowercase();
    action.contains("fail")
        || action.contains("error")
        || entry.details.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
}

fn format_activity_sentence(entry: &AuthAuditEntryView) -> String {
    let provider = entry
        .provider_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match entry.action.as_str() {
        "session.login" | "login" => match provider {
            Some(p) => format!("Signed in via {p}"),
            None => "Signed in".to_string(),
        },
        "session.logout" | "logout" => "Signed out".to_string(),
        "session.revoked" | "session_revoked" => "Signed out a browser session".to_string(),
        "session.revoked_all" => {
            let count = entry
                .details
                .get("revoked_count")
                .or_else(|| entry.details.get("revoked_sessions"))
                .and_then(serde_json::Value::as_u64);
            match count {
                Some(1) => "Signed out 1 browser session".to_string(),
                Some(n) => format!("Signed out {n} browser sessions"),
                None => "Signed out all browser sessions".to_string(),
            }
        }
        "session.backchannel_logout" => match provider {
            Some(p) => format!("Signed out by {p} (back-channel logout)"),
            None => "Signed out by identity provider".to_string(),
        },
        "identity.linked" | "identity_linked" => match provider {
            Some(p) => format!("Linked {p} identity"),
            None => "Linked sign-in identity".to_string(),
        },
        "identity.unlinked" | "identity_unlinked" => match provider {
            Some(p) => format!("Unlinked {p} identity"),
            None => "Unlinked sign-in identity".to_string(),
        },
        "invite.redeemed" => "Redeemed account invite".to_string(),
        "user.provisioned" => match provider {
            Some(p) => format!("Provisioned account via {p}"),
            None => "Provisioned account".to_string(),
        },
        other => other.replace(['.', '_'], " "),
    }
}

fn audit_entry_matches_filter(entry: &AuthAuditEntryView, filter: AuditFilter) -> bool {
    let action = entry.action.to_ascii_lowercase();
    match filter {
        AuditFilter::All => true,
        AuditFilter::Sessions => {
            action.starts_with("session.")
                || action.contains("session")
                || action.contains("login")
                || action.contains("logout")
                || action.contains("reauth")
                || action.contains("auth")
        }
        AuditFilter::Identities => {
            action.starts_with("identity.")
                || action.starts_with("invite.")
                || action.starts_with("user.")
                || action.contains("identit")
                || action.contains("link")
        }
    }
}

#[component]
pub fn AccountSettingsView(
    api: ConsoleApi,
    display_name: String,
    route: Signal<SettingsRoute>,
    on_select_route: Callback<SettingsRoute>,
    theme: ReadSignal<ThemeMode>,
    set_theme: WriteSignal<ThemeMode>,
    on_signed_out: Callback<()>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let load_gen = GenCounter::new();
    let link_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let display_name_store = StoredValue::new_local(display_name);
    let overlay_state = use_context::<AppOverlayState>();
    let copy_timer = StoredValue::new_local(Option::<TimeoutHandle>::None);
    let (copied_mcp, set_copied_mcp) = signal(false);
    on_cleanup(move || {
        copy_timer.update_value(|slot| {
            if let Some(h) = slot.take() {
                h.clear();
            }
        });
    });

    let (auth_info, set_auth_info) = signal(Option::<AuthInfoResponse>::None);
    let (providers, set_providers) = signal(Vec::<AuthProviderView>::new());
    let (providers_error, set_providers_error) = signal(Option::<String>::None);
    let (load_error, set_load_error) = signal(Option::<ApiClientError>::None);
    let (loading, set_loading) = signal(true);

    let (busy_sessions, set_busy_sessions) = signal(HashSet::<Uuid>::new());
    let (unlinking_identity, set_unlinking_identity) = signal(Option::<String>::None);
    let (linking_provider, set_linking_provider) = signal(Option::<OidcProviderId>::None);
    let (logging_out, set_logging_out) = signal(false);
    let (logging_out_all, set_logging_out_all) = signal(false);
    let (confirm_modal, set_confirm_modal) = signal(Option::<PendingAccountConfirm>::None);

    let open_confirm = move |pending: PendingAccountConfirm| {
        if overlay_state.is_some_and(|o| o.search_open.get_untracked()) {
            return;
        }
        set_confirm_modal.set(Some(pending));
    };

    let load_auth = move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = load_gen.next_token() else {
            return;
        };
        set_loading.set(true);
        let auth_call = client.auth_info();
        let providers_call = client.auth_providers();
        spawn_local(async move {
            let (auth_res, providers_res) = (auth_call.await, providers_call.await);
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match auth_res {
                Ok(info) => {
                    let _ = set_load_error.try_set(None);
                    let _ = set_auth_info.try_set(Some(info));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                        let _ = set_loading.try_set(false);
                        return;
                    }
                    let _ = set_load_error.try_set(Some(err));
                }
            }
            match providers_res {
                Ok(prov) => {
                    let _ = set_providers_error.try_set(None);
                    let _ = set_providers.try_set(prov.providers);
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                        let _ = set_loading.try_set(false);
                        return;
                    }
                    let _ = set_providers.try_set(Vec::new());
                    let _ = set_providers_error.try_set(Some(err.message));
                }
            }
            let _ = set_loading.try_set(false);
        });
    };

    Effect::new(move || {
        load_auth();
    });

    let do_logout = move |_| {
        if logging_out.get_untracked() || logging_out_all.get_untracked() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_logging_out.set(true);
        let call = client.logout();
        spawn_local(async move {
            match call.await {
                Ok(resp) => {
                    clear_stored_sessions();
                    if let Some(url) = resp.logout_url.as_deref()
                        && is_safe_external_nav_url(url)
                        && let Some(window) = web_sys::window()
                    {
                        let _ = window.location().assign(url.trim());
                        return;
                    }
                    let _ = on_signed_out.try_run(());
                    on_flash("Signed out.".to_string());
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else if alive_tok.load(Ordering::Acquire) {
                        let _ = set_logging_out.try_set(false);
                        on_flash(err.message);
                    }
                }
            }
        });
    };

    let execute_revoke_session = move |session_id: Uuid, is_current: bool| {
        if logging_out_all.get_untracked()
            || logging_out.get_untracked()
            || busy_sessions.with_untracked(|s| s.contains(&session_id))
        {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_busy_sessions.update(|s| {
            s.insert(session_id);
        });
        let call = client.revoke_auth_session(session_id);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_busy_sessions.try_update(|s| {
                    s.remove(&session_id);
                });
            }
            match res {
                Ok(_) => {
                    if is_current {
                        clear_stored_sessions();
                        let _ = on_signed_out.try_run(());
                        on_flash("Signed out.".to_string());
                    } else {
                        if alive_tok.load(Ordering::Acquire) {
                            let _ = set_auth_info.try_update(|slot| {
                                if let Some(info) = slot.as_mut() {
                                    info.sessions.retain(|s| s.id != session_id);
                                }
                            });
                            load_auth();
                        }
                        on_flash("Signed out browser session.".to_string());
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_auth();
                        }
                        on_flash(format!("Failed to sign out session: {}", err.message));
                    }
                }
            }
        });
    };

    let execute_logout_all = move || {
        if logging_out_all.get_untracked()
            || logging_out.get_untracked()
            || unlinking_identity.get_untracked().is_some()
        {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_logging_out_all.set(true);
        let call = client.logout_all_sessions();
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_logging_out_all.try_set(false);
            }
            match res {
                Ok(resp) => {
                    clear_stored_sessions();
                    let _ = on_signed_out.try_run(());
                    on_flash(format!(
                        "Signed out all browser sessions ({} revoked).",
                        resp.revoked_count
                    ));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_auth();
                        }
                        on_flash(format!("Failed to sign out all sessions: {}", err.message));
                    }
                }
            }
        });
    };

    let execute_link_provider = move |provider_id: OidcProviderId| {
        if linking_provider.get_untracked().is_some()
            || unlinking_identity.get_untracked().is_some()
            || logging_out_all.get_untracked()
            || logging_out.get_untracked()
        {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = link_gen.next_token() else {
            return;
        };
        set_linking_provider.set(Some(provider_id.clone()));
        let call = client.link_auth_identity(&provider_id);
        spawn_local(async move {
            let res = call.await;
            let still_current =
                alive_tok.load(Ordering::Acquire) && gen_arc.load(Ordering::Acquire) == req_gen;
            if alive_tok.load(Ordering::Acquire) && gen_arc.load(Ordering::Acquire) == req_gen {
                let _ = set_linking_provider.try_set(None);
            }
            if !still_current {
                return;
            }
            match res {
                Ok(resp) => {
                    if is_safe_external_nav_url(&resp.authorize_url)
                        && let Some(window) = web_sys::window()
                    {
                        let _ = window.location().assign(resp.authorize_url.trim());
                    } else {
                        on_flash("Server returned an invalid provider redirect URL.".to_string());
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        on_flash(format!("Failed to start provider link: {}", err.message));
                    }
                }
            }
        });
    };

    let execute_unlink_identity = move |identity_id: String, label: String| {
        // Serialize unlink mutations and recheck the remaining identity count right before dispatch.
        if unlinking_identity.get_untracked().is_some()
            || logging_out_all.get_untracked()
            || logging_out.get_untracked()
            || linking_provider.get_untracked().is_some()
        {
            return;
        }
        let remaining_count =
            auth_info.with_untracked(|slot| slot.as_ref().map_or(0, |info| info.identities.len()));
        if remaining_count <= 1 {
            on_flash("At least one sign-in identity is required.".to_string());
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_unlinking_identity.set(Some(identity_id.clone()));
        let call = client.unlink_auth_identity(&identity_id);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_unlinking_identity.try_set(None);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = set_auth_info.try_update(|slot| {
                            if let Some(info) = slot.as_mut() {
                                info.identities.retain(|i| i.id != identity_id);
                            }
                        });
                        load_auth();
                    }
                    on_flash(format!("Unlinked identity {label}."));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_auth();
                        }
                        on_flash(format!("Failed to unlink identity: {}", err.message));
                    }
                }
            }
        });
    };

    let confirm_busy = Signal::derive(|| false);
    let run_confirmed = move |()| {
        let Some(pending) = confirm_modal.get_untracked() else {
            return;
        };
        set_confirm_modal.set(None);
        match pending.action {
            PendingAccountAction::RevokeSession { id, is_current } => {
                execute_revoke_session(id, is_current);
            }
            PendingAccountAction::LogoutAll => execute_logout_all(),
            PendingAccountAction::UnlinkIdentity { id, label } => {
                execute_unlink_identity(id, label);
            }
        }
    };

    let active_audit_filter = Signal::derive(move || route.get().audit_filter);

    view! {
        <div>
            <div class="sheet-header">
                <div>
                    <h2 class="u-m-0">"Account & Security"</h2>
                    <div class="muted">"Manage appearance, active browser sessions, linked sign-in providers, and recent security activity."</div>
                </div>
                <div class="pill-group">
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get()
                        on:click=move |_| load_auth()
                    >
                        {move || if loading.get() { "Refreshing..." } else { "Refresh" }}
                    </button>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || logging_out.get() || logging_out_all.get()
                        on:click=do_logout
                    >
                        {move || if logging_out.get() { "Signing out..." } else { "Sign out" }}
                    </button>
                </div>
            </div>

            {move || load_error.get().map(|err| view! {
                <div class="banner banner-err">
                    <span>{format!("Refresh failed: {}", err.message)}</span>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get()
                        on:click=move |_| load_auth()
                    >
                        "Retry"
                    </button>
                </div>
            })}

            <section class="section-card" aria-label="Appearance">
                <div class="list-row u-border-none u-p-0">
                    <div>
                        <h3 class="u-m-0 u-text-13">"Theme"</h3>
                        <p class="muted u-m-0 u-text-12">"Choose dark, light, or follow your system setting."</p>
                    </div>
                    <div class="theme-segment" role="radiogroup" aria-label="Theme">
                        {ThemeMode::VARIANTS.iter().copied().map(|mode| {
                            let icon = match mode {
                                ThemeMode::System => IconName::Monitor,
                                ThemeMode::Light => IconName::Sun,
                                ThemeMode::Dark => IconName::Moon,
                            };
                            view! {
                                <button
                                    type="button"
                                    role="radio"
                                    aria-checked=move || if theme.get() == mode { "true" } else { "false" }
                                    class="theme-segment-btn"
                                    class:theme-segment-btn-active=move || theme.get() == mode
                                    on:click=move |_| set_theme.set(mode)
                                >
                                    <Icon name=icon size=IconSize::Sm />
                                    <span>{mode.label()}</span>
                                </button>
                            }
                        }).collect_view()}
                    </div>
                </div>
            </section>

            {move || match auth_info.get() {
                None => {
                    if load_error.get().is_some() {
                        view! { <p class="muted">"Could not load account details."</p> }.into_any()
                    } else {
                        view! { <p class="muted">"Loading account details..."</p> }.into_any()
                    }
                }
                Some(info) => {
                    let mcp_url_copy = info.mcp_url.clone();
                    let session_count = info.sessions.len();
                    let identity_count = info.identities.len();
                    let can_unlink = identity_count > 1;
                    let provider_list = linkable_providers(&providers.get(), &info.identities);
                    let prov_err = providers_error.get();
                    let cur_filter = active_audit_filter.get();
                    let recent_audit: Vec<AuthAuditEntryView> =
                        info.audit_log.into_iter().take(50).collect();
                    let total_audit = recent_audit.len();
                    let filtered_audit: Vec<AuthAuditEntryView> = recent_audit
                        .into_iter()
                        .filter(|entry| audit_entry_matches_filter(entry, cur_filter))
                        .collect();
                    let disp_name = display_name_store
                        .try_get_value()
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    let username_str = info.user.as_str().to_string();
                    let primary_name = if disp_name.is_empty() {
                        username_str.clone()
                    } else {
                        disp_name.clone()
                    };
                    let show_at_user = !disp_name.is_empty() && disp_name != username_str;
                    let avatar_initial = primary_name
                        .chars()
                        .next()
                        .map_or_else(|| "?".to_string(), |c| c.to_uppercase().to_string());

                    view! {
                        <div>
                            <section class="section-card" aria-label="Profile and MCP endpoint">
                                <h3 class="u-mt-0">"Profile"</h3>
                                <div class="list-row">
                                    <div class="account-card-id">
                                        <span class="account-avatar" aria-hidden="true">{avatar_initial}</span>
                                        <div>
                                            <div class="pill-group u-items-center">
                                                <strong>{primary_name}</strong>
                                                {show_at_user.then(|| view! {
                                                    <code class="mono muted u-text-12">{format!("@{username_str}")}</code>
                                                })}
                                            </div>
                                            <div class="muted u-text-12">
                                                "Personal space: "<span class="badge">{info.target_space.clone()}</span>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                                <div class="list-row">
                                    <div class="u-min-w-0 u-flex-1">
                                        <div class="muted">"MCP endpoint URL"</div>
                                        <div class="mono u-wrap-anywhere">{info.mcp_url.clone()}</div>
                                    </div>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| {
                                            let url = mcp_url_copy.clone();
                                            let Some(alive_tok) = alive.token() else {
                                                return;
                                            };
                                            let Some(window) = web_sys::window() else {
                                                on_flash("Clipboard is unavailable in this browser.".to_string());
                                                return;
                                            };
                                            let promise = window.navigator().clipboard().write_text(&url);
                                            spawn_local(async move {
                                                let result = JsFuture::from(promise).await;
                                                if !alive_tok.load(Ordering::Acquire) {
                                                    return;
                                                }
                                                match result {
                                                    Ok(_) => {
                                                        let _ = set_copied_mcp.try_set(true);
                                                        copy_timer.update_value(|slot| {
                                                            if let Some(h) = slot.take() {
                                                                h.clear();
                                                            }
                                                            if let Ok(h) = set_timeout_with_handle(
                                                                move || {
                                                                    let _ = set_copied_mcp.try_set(false);
                                                                },
                                                                Duration::from_millis(1500),
                                                            ) {
                                                                *slot = Some(h);
                                                            }
                                                        });
                                                        on_flash("Copied MCP endpoint URL.".to_string());
                                                    }
                                                    Err(_) => on_flash("Could not copy MCP endpoint URL to clipboard.".to_string()),
                                                }
                                            });
                                        }
                                    >
                                        <Icon name=if copied_mcp.get() { IconName::Check } else { IconName::Copy } size=IconSize::Sm />
                                        <span>{move || if copied_mcp.get() { "Copied" } else { "Copy URL" }}</span>
                                    </button>
                                </div>
                                {(!info.external_as_issuer.trim().is_empty()).then(|| view! {
                                    <div class="list-row">
                                        <div>
                                            <div class="muted">"External authorization issuer"</div>
                                            <div class="mono u-wrap-anywhere">{info.external_as_issuer.clone()}</div>
                                        </div>
                                    </div>
                                })}
                                <div class="muted u-mt-8 u-text-12" title=format!("Authenticated at {} | Fresh auth until {}", info.authenticated_at, info.fresh_auth_until)>
                                    {format!(
                                        "Authenticated {} - Fresh auth expires {}",
                                        format_relative_past(Some(&info.authenticated_at), "-"),
                                        format_relative_future(&info.fresh_auth_until),
                                    )}
                                </div>
                            </section>

                            <section class="section-card" aria-label="Active browser sessions">
                                <div class="filter-bar u-mb-10">
                                    <h3 class="u-m-0">{format!("Active browser sessions ({session_count})")}</h3>
                                    {(session_count > 1).then(|| view! {
                                        <button
                                            type="button"
                                            class="btn btn-sm btn-danger"
                                            disabled=move || {
                                                logging_out_all.get()
                                                    || logging_out.get()
                                                    || unlinking_identity.get().is_some()
                                                    || busy_sessions.with(|s| !s.is_empty())
                                            }
                                            on:click=move |_| {
                                                open_confirm(PendingAccountConfirm {
                                                    spec: ConfirmDialogSpec {
                                                        title: "Sign out all browser sessions?".to_string(),
                                                        body: "Every active browser session for your account, including this one, will be signed out immediately. You may be asked to re-verify your sign-in first.".to_string(),
                                                        confirm_label: "Sign out all".to_string(),
                                                        danger: true,
                                                    },
                                                    action: PendingAccountAction::LogoutAll,
                                                });
                                            }
                                        >
                                            {move || if logging_out_all.get() { "Signing out..." } else { "Sign out all sessions" }}
                                        </button>
                                    })}
                                </div>

                                {if info.sessions.is_empty() {
                                    view! { <p class="muted">"No active sessions reported."</p> }.into_any()
                                } else {
                                    view! {
                                        <div>
                                            {info.sessions.into_iter().map(|s: WebSessionView| {
                                                let sid = s.id;
                                                let is_current = s.is_current;
                                                let ua = if s.user_agent.trim().is_empty() {
                                                    "Browser session".to_string()
                                                } else {
                                                    s.user_agent.clone()
                                                };
                                                let ua_confirm = ua.clone();
                                                let session_tooltip = format!(
                                                    "Last seen {} | Idle expires {} | Created {}",
                                                    s.last_seen_at, s.idle_expires_at, s.created_at
                                                );
                                                let session_meta = format!(
                                                    "Active {} - Expires {}",
                                                    format_relative_past(Some(&s.last_seen_at), "never"),
                                                    format_relative_future(&s.idle_expires_at),
                                                );
                                                view! {
                                                    <div class="list-row">
                                                        <div class="u-min-w-0 u-flex-1">
                                                            <div class="pill-group u-items-center">
                                                                <strong class="u-wrap-anywhere">{ua}</strong>
                                                                {is_current.then(|| view! {
                                                                    <span class="badge">"Current"</span>
                                                                })}
                                                                {(!s.provider_id.is_empty()).then(|| view! {
                                                                    <span class="badge">{s.provider_id.clone()}</span>
                                                                })}
                                                            </div>
                                                            <div class="muted u-text-12" title=session_tooltip>
                                                                {session_meta}
                                                            </div>
                                                        </div>
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            class:btn-danger=is_current
                                                            disabled=move || {
                                                                logging_out_all.get()
                                                                    || logging_out.get()
                                                                    || busy_sessions.with(|set| set.contains(&sid))
                                                            }
                                                            on:click=move |_| {
                                                                if is_current {
                                                                    open_confirm(PendingAccountConfirm {
                                                                        spec: ConfirmDialogSpec {
                                                                            title: "Sign out this browser session?".to_string(),
                                                                            body: "You will be signed out of this browser and need to sign in again.".to_string(),
                                                                            confirm_label: "Sign out".to_string(),
                                                                            danger: true,
                                                                        },
                                                                        action: PendingAccountAction::RevokeSession {
                                                                            id: sid,
                                                                            is_current: true,
                                                                        },
                                                                    });
                                                                } else {
                                                                    open_confirm(PendingAccountConfirm {
                                                                        spec: ConfirmDialogSpec {
                                                                            title: format!("Sign out {ua_confirm}?"),
                                                                            body: "This browser session will be signed out immediately.".to_string(),
                                                                            confirm_label: "Sign out".to_string(),
                                                                            danger: true,
                                                                        },
                                                                        action: PendingAccountAction::RevokeSession {
                                                                            id: sid,
                                                                            is_current: false,
                                                                        },
                                                                    });
                                                                }
                                                            }
                                                        >
                                                            {move || if busy_sessions.with(|set| set.contains(&sid)) {
                                                                "Signing out..."
                                                            } else {
                                                                "Sign out"
                                                            }}
                                                        </button>
                                                    </div>
                                                }
                                            }).collect_view()}
                                        </div>
                                    }.into_any()
                                }}
                            </section>

                            <section class="section-card" aria-label="Linked sign-in identities">
                                <h3 class="u-mt-0">{format!("Linked sign-in identities ({identity_count})")}</h3>
                                {if info.identities.is_empty() {
                                    view! { <p class="muted">"No linked identities found."</p> }.into_any()
                                } else {
                                    view! {
                                        <div>
                                            {info.identities.into_iter().map(|ident| {
                                                let ident_id = ident.id.clone();
                                                let ident_id_label = ident.id.clone();
                                                let label = identity_display_label(
                                                    ident.provider_id.as_deref(),
                                                    &ident.email,
                                                    &ident.subject,
                                                );
                                                let label_confirm = label.clone();
                                                view! {
                                                    <div class="list-row">
                                                        <div class="u-min-w-0 u-flex-1">
                                                            <div class="pill-group u-items-center">
                                                                <strong>{label}</strong>
                                                                {ident.email_verified.then(|| view! {
                                                                    <span class="badge">"Verified"</span>
                                                                })}
                                                            </div>
                                                            <div class="muted mono u-text-12 u-wrap-anywhere">
                                                                {format!(
                                                                    "{} - sub={}{}",
                                                                    ident.issuer,
                                                                    ident.subject,
                                                                    ident.last_login_at
                                                                        .as_deref()
                                                                        .map(|ts| format!(" - Last login {ts}"))
                                                                        .unwrap_or_default()
                                                                )}
                                                            </div>
                                                        </div>
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm btn-danger"
                                                            disabled=move || {
                                                                !can_unlink
                                                                    || loading.get()
                                                                    || unlinking_identity.get().is_some()
                                                                    || linking_provider.get().is_some()
                                                                    || logging_out_all.get()
                                                                    || logging_out.get()
                                                            }
                                                            title=if can_unlink { "Unlink sign-in identity" } else { "At least one sign-in identity is required" }
                                                            on:click=move |_| {
                                                                open_confirm(PendingAccountConfirm {
                                                                    spec: ConfirmDialogSpec {
                                                                        title: format!("Unlink {label_confirm}?"),
                                                                        body: "You will no longer be able to sign in with this identity unless you link it again. Requires fresh authentication.".to_string(),
                                                                        confirm_label: "Unlink".to_string(),
                                                                        danger: true,
                                                                    },
                                                                    action: PendingAccountAction::UnlinkIdentity {
                                                                        id: ident_id.clone(),
                                                                        label: label_confirm.clone(),
                                                                    },
                                                                });
                                                            }
                                                        >
                                                            {move || if unlinking_identity.get().as_deref() == Some(ident_id_label.as_str()) {
                                                                "Unlinking..."
                                                            } else {
                                                                "Unlink"
                                                            }}
                                                        </button>
                                                    </div>
                                                }
                                            }).collect_view()}
                                        </div>
                                    }.into_any()
                                }}

                                {prov_err.map(|msg| view! {
                                    <div class="banner banner-warn u-mt-12">
                                        <span>{format!("Could not load sign-in providers: {msg}")}</span>
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            disabled=move || loading.get()
                                            on:click=move |_| load_auth()
                                        >
                                            "Retry"
                                        </button>
                                    </div>
                                })}

                                {(!provider_list.is_empty()).then(|| view! {
                                    <div class="u-mt-14 u-pt-12 u-border-t">
                                        <div class="muted u-mb-8 u-text-12">
                                            "Link another sign-in provider (requires fresh authentication):"
                                        </div>
                                        <div class="pill-group">
                                            {provider_list.into_iter().map(|prov| {
                                                let pid = prov.id.clone();
                                                let pid_busy = prov.id.clone();
                                                let pid_label = prov.id.clone();
                                                let display = prov.display_name;
                                                view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        disabled=move || {
                                                            linking_provider.get().is_some()
                                                                || unlinking_identity.get().is_some()
                                                                || logging_out_all.get()
                                                                || logging_out.get()
                                                        }
                                                        on:click=move |_| execute_link_provider(pid.clone())
                                                    >
                                                        {move || if linking_provider.get().as_ref() == Some(&pid_busy) {
                                                            format!("Redirecting to {display}...")
                                                        } else {
                                                            format!("Link {display} ({pid_label})")
                                                        }}
                                                    </button>
                                                }
                                            }).collect_view()}
                                        </div>
                                    </div>
                                })}
                            </section>

                            <section class="section-card" aria-label="Recent security activity">
                                <div class="filter-bar u-mb-10">
                                    <h3 class="u-m-0">
                                        {format!("Recent security activity ({total_audit})")}
                                    </h3>
                                    {(total_audit > 0).then(|| view! {
                                        <div class="pill-group" role="group" aria-label="Filter security activity">
                                            {AuditFilter::VARIANTS.iter().copied().map(|filter| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    class:btn-primary=move || active_audit_filter.get() == filter
                                                    on:click=move |_| {
                                                        let _ = on_select_route.try_run(SettingsRoute::account_with_audit(filter));
                                                    }
                                                >
                                                    {filter.label()}
                                                </button>
                                            }).collect_view()}
                                        </div>
                                    })}
                                </div>
                                {if filtered_audit.is_empty() {
                                    view! {
                                        <p class="muted">
                                            {if total_audit == 0 {
                                                "No recent security events recorded."
                                            } else {
                                                "No activity matches this filter."
                                            }}
                                        </p>
                                    }.into_any()
                                } else {
                                    view! {
                                        <div class="table-card">
                                            <table>
                                                <thead>
                                                    <tr>
                                                        <th>"Time"</th>
                                                        <th>"Action"</th>
                                                        <th>"Actor"</th>
                                                        <th>"Provider / Session"</th>
                                                        <th>"Details"</th>
                                                    </tr>
                                                </thead>
                                                <tbody>
                                                    {filtered_audit.into_iter().map(|entry| {
                                                        let summary = format_audit_details(&entry.details);
                                                        let failed = is_audit_error(&entry);
                                                        let sentence = format_activity_sentence(&entry);
                                                        let rel_time = format_relative_past(Some(&entry.occurred_at), "-");
                                                        let raw_time = entry.occurred_at.clone();
                                                        let session_short = entry.session_id.map(|id| {
                                                            let full = id.to_string();
                                                            full.chars().take(8).collect::<String>()
                                                        });
                                                        view! {
                                                            <tr>
                                                                <td class="muted u-nowrap" title=raw_time>{rel_time}</td>
                                                                <td>
                                                                    <div class="pill-group u-items-center">
                                                                        {failed.then(|| view! {
                                                                            <span class="status-dot status-dot-err" aria-hidden="true"></span>
                                                                        })}
                                                                        <span class:text-danger=failed>{sentence}</span>
                                                                        <span class="badge mono">{entry.action}</span>
                                                                    </div>
                                                                </td>
                                                                <td class="mono">{entry.actor}</td>
                                                                <td class="mono muted u-nowrap">
                                                                    {entry.provider_id.map(|p| view! {
                                                                        <span class="badge u-mr-4">{p}</span>
                                                                    })}
                                                                    {session_short.map(|short| view! {
                                                                        <span>{format!("sid:{short}")}</span>
                                                                    })}
                                                                </td>
                                                                <td class="muted u-wrap-anywhere">
                                                                    {if summary.is_empty() { "-".to_string() } else { summary }}
                                                                </td>
                                                            </tr>
                                                        }
                                                    }).collect_view()}
                                                </tbody>
                                            </table>
                                        </div>
                                    }.into_any()
                                }}
                            </section>
                        </div>
                    }.into_any()
                }
            }}

            {move || confirm_modal.get().map(|pending| view! {
                <ConfirmModal
                    spec=pending.spec
                    busy=confirm_busy
                    on_confirm=Callback::new(run_confirmed)
                    on_cancel=Callback::new(move |()| set_confirm_modal.set(None))
                />
            })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_audit_details_and_identity_labels() {
        let details = serde_json::json!({
            "documents": 3,
            "provider": "dex",
            "empty": "   ",
            "ignored": null,
            "ok": true
        });
        assert_eq!(
            format_audit_details(&details),
            "documents=3, ok=true, provider=dex"
        );
        assert_eq!(format_audit_details(&serde_json::json!({})), "");

        assert_eq!(
            identity_display_label(Some("dex"), "alice@example.com", "sub-1"),
            "dex (alice@example.com)"
        );
        assert_eq!(identity_display_label(None, "   ", "sub-1"), "oidc (sub-1)");
    }

    #[test]
    fn filters_linkable_providers_and_audit_entries() -> Result<(), Box<dyn std::error::Error>> {
        let providers = vec![
            AuthProviderView {
                id: OidcProviderId::try_new("dex")?,
                display_name: "Demo".to_string(),
                registration: "open".to_string(),
            },
            AuthProviderView {
                id: OidcProviderId::try_new("github")?,
                display_name: "GitHub".to_string(),
                registration: "open".to_string(),
            },
        ];
        let identities = vec![UserIdentityView {
            id: "id-1".to_string(),
            provider_id: Some("dex".to_string()),
            issuer: "https://idp.example.com".to_string(),
            subject: "sub-1".to_string(),
            email: "alice@example.com".to_string(),
            email_verified: true,
            created_at: "2026-12-20T00:00:00Z".to_string(),
            last_login_at: None,
        }];
        let linkable = linkable_providers(&providers, &identities);
        assert_eq!(linkable.len(), 1);
        assert_eq!(linkable[0].id.as_str(), "github");

        let login_entry = AuthAuditEntryView {
            id: 1,
            occurred_at: "2026-12-20T00:00:00Z".to_string(),
            action: "session_revoked".to_string(),
            actor: "alice".to_string(),
            provider_id: Some("dex".to_string()),
            session_id: Some(Uuid::from_u128(1)),
            details: serde_json::json!({}),
        };
        let link_entry = AuthAuditEntryView {
            id: 2,
            occurred_at: "2026-12-20T00:00:00Z".to_string(),
            action: "identity_linked".to_string(),
            actor: "alice".to_string(),
            provider_id: Some("github".to_string()),
            session_id: None,
            details: serde_json::json!({}),
        };
        assert!(audit_entry_matches_filter(&login_entry, AuditFilter::All));
        assert!(audit_entry_matches_filter(
            &login_entry,
            AuditFilter::Sessions
        ));
        assert!(!audit_entry_matches_filter(
            &login_entry,
            AuditFilter::Identities
        ));
        assert!(audit_entry_matches_filter(
            &link_entry,
            AuditFilter::Identities
        ));
        assert!(!audit_entry_matches_filter(
            &link_entry,
            AuditFilter::Sessions
        ));

        let invite_entry = AuthAuditEntryView {
            id: 3,
            occurred_at: "2026-12-20T00:00:00Z".to_string(),
            action: "invite.redeemed".to_string(),
            actor: "alice".to_string(),
            provider_id: None,
            session_id: None,
            details: serde_json::json!({}),
        };
        let provisioned_entry = AuthAuditEntryView {
            id: 4,
            occurred_at: "2026-12-20T00:00:00Z".to_string(),
            action: "user.provisioned".to_string(),
            actor: "alice".to_string(),
            provider_id: Some("dex".to_string()),
            session_id: None,
            details: serde_json::json!({"ok": false}),
        };
        assert!(audit_entry_matches_filter(
            &invite_entry,
            AuditFilter::Identities
        ));
        assert!(audit_entry_matches_filter(
            &provisioned_entry,
            AuditFilter::Identities
        ));
        assert_eq!(
            format_activity_sentence(&invite_entry),
            "Redeemed account invite"
        );
        assert_eq!(
            format_activity_sentence(&provisioned_entry),
            "Provisioned account via dex"
        );
        assert!(!is_audit_error(&invite_entry));
        assert!(is_audit_error(&provisioned_entry));
        Ok(())
    }
}
