mod model;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::auth::{
    AuthAuditEntryView, AuthInfoResponse, AuthProviderView, WebSessionView,
};
use myctx_types::{OidcProviderId, SessionUuid, SpaceName, Username};
use strum::VariantArray;

use self::model::*;
use crate::api::{ApiClientError, ConsoleApi};
use crate::app::AppOverlayState;
use crate::routes::{
    AuditFilter, FlashMessage, SettingsRoute, ThemeMode, is_auth_redirect_error,
    is_safe_external_nav_url,
};
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, CopyButton, CopyFeedback, DropdownAlign,
    DropdownMenu, DropdownOption, DropdownSize, DropdownVariant, FlashError, GenCounter, Icon,
    IconName, IconSize, LoadingBox, SectionHead, format_relative_future_ts,
    format_relative_past_ts, format_ts_iso,
};

#[component]
pub fn AccountSettingsView(
    api: ConsoleApi,
    username: Username,
    display_name: String,
    target_space: SpaceName,
    route: Signal<SettingsRoute>,
    on_select_route: Callback<SettingsRoute>,
    on_replace_route: Callback<SettingsRoute>,
    theme: ReadSignal<ThemeMode>,
    set_theme: WriteSignal<ThemeMode>,
    on_signed_out: Callback<Option<String>>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let load_gen = GenCounter::new();
    let link_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let display_name_store = StoredValue::new_local(display_name);
    let _ = on_select_route;
    let overlay_state = use_context::<AppOverlayState>();
    let mcp_copy = CopyFeedback::new();

    let (auth_info, set_auth_info) = signal(Option::<AuthInfoResponse>::None);
    let (providers, set_providers) = signal(Vec::<AuthProviderView>::new());
    let (providers_error, set_providers_error) = signal(Option::<String>::None);
    let (load_error, set_load_error) = signal(Option::<ApiClientError>::None);
    let (_loading, set_loading) = signal(true);

    let (busy_sessions, set_busy_sessions) = signal(HashSet::<SessionUuid>::new());
    let (unlinking_identity, set_unlinking_identity) = signal(Option::<String>::None);
    let (linking_provider, set_linking_provider) = signal(Option::<OidcProviderId>::None);
    let (selected_link_provider, set_selected_link_provider) =
        signal(Option::<OidcProviderId>::None);
    let (activity_open, set_activity_open) = signal(false);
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

    let execute_revoke_session = move |session_id: SessionUuid, is_current: bool| {
        if logging_out_all.get_untracked()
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
                let _ = set_confirm_modal.try_set(None);
            }
            match res {
                Ok(_) => {
                    if is_current {
                        let _ = on_signed_out.try_run(None);
                        let _ = on_flash.try_run(FlashMessage::ok("Signed out."));
                    } else {
                        if alive_tok.load(Ordering::Acquire) {
                            let _ = set_auth_info.try_update(|slot| {
                                if let Some(info) = slot.as_mut() {
                                    info.sessions.retain(|s| s.id != session_id);
                                }
                            });
                            load_auth();
                        }
                        let _ = on_flash.try_run(FlashMessage::ok("Signed out browser session."));
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_auth();
                        }
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Failed to sign out session: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    };

    let execute_logout_all = move || {
        if logging_out_all.get_untracked() || unlinking_identity.get_untracked().is_some() {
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
                let _ = set_confirm_modal.try_set(None);
            }
            match res {
                Ok(resp) => {
                    let _ = on_signed_out.try_run(None);
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Signed out all browser sessions ({} revoked).",
                        resp.revoked_count
                    )));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_auth();
                        }
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Failed to sign out all sessions: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    };

    let execute_link_provider = move |provider_id: OidcProviderId| {
        if linking_provider.get_untracked().is_some()
            || unlinking_identity.get_untracked().is_some()
            || logging_out_all.get_untracked()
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
                        if window.location().assign(resp.authorize_url.trim()).is_err() {
                            let _ = on_flash.try_run(FlashMessage::err(
                                "Could not open the provider sign-in page.",
                            ));
                        }
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(
                            "Server returned an invalid provider redirect URL.",
                        ));
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Failed to start provider link: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    };

    let execute_unlink_identity = move |identity_id: String, label: String| {
        // Serialize unlink mutations and recheck the remaining identity count right before dispatch.
        if unlinking_identity.get_untracked().is_some()
            || logging_out_all.get_untracked()
            || linking_provider.get_untracked().is_some()
        {
            return;
        }
        let remaining_count =
            auth_info.with_untracked(|slot| slot.as_ref().map_or(0, |info| info.identities.len()));
        if remaining_count <= 1 {
            let _ = on_flash.try_run(FlashMessage::err(
                "At least one sign-in identity is required.",
            ));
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
                let _ = set_confirm_modal.try_set(None);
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
                    let _ =
                        on_flash.try_run(FlashMessage::ok(format!("Unlinked identity {label}.")));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_auth();
                        }
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Failed to unlink identity: {}",
                            err.message
                        )));
                    }
                }
            }
        });
    };

    let confirm_busy = Signal::derive(move || {
        logging_out_all.get()
            || unlinking_identity.get().is_some()
            || busy_sessions.with(|s| !s.is_empty())
    });
    let run_confirmed = move |()| {
        let Some(pending) = confirm_modal.get_untracked() else {
            return;
        };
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

    Effect::new(move || {
        let Some(info) = auth_info.get() else {
            return;
        };
        let all_providers = providers.get();
        let provider_list = linkable_providers(&all_providers, &info.identities);
        let default_link_id = provider_list.first().map(|p| p.id.clone());
        let current_selected = selected_link_provider.get_untracked();
        if current_selected
            .as_ref()
            .is_none_or(|cur| !provider_list.iter().any(|p| p.id == *cur))
        {
            set_selected_link_provider.set(default_link_id);
        }
    });

    let active_audit_filter = Signal::derive(move || route.get().audit_filter);

    view! {
        <>
            <div class="settings-d2-pane-head">
                <div class="settings-d2-pane-copy">
                    <h1>"Account"</h1>
                </div>
            </div>

            {move || {
                let info_opt = auth_info.get();
                let disp_name = display_name_store
                    .try_get_value()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let username_val = info_opt
                    .as_ref()
                    .map(|i| i.user.clone())
                    .unwrap_or_else(|| username.clone());
                let target_sp = info_opt
                    .as_ref()
                    .map(|i| i.target_space.clone())
                    .unwrap_or_else(|| target_space.clone());
                let username_str = username_val.as_str();
                let primary_name = if disp_name.is_empty() {
                    username_str.to_string()
                } else {
                    disp_name.clone()
                };
                let show_at_user = !disp_name.is_empty();
                let show_target_space = target_sp.as_str() != username_str;
                let avatar_initial = primary_name
                    .chars()
                    .next()
                    .map_or_else(|| "?".to_string(), |c| c.to_uppercase().to_string());
                view! {
                    <section class="section-block" aria-label="Account profile and preferences">
                        <div class="surface-box">
                            <div class="list-row account-card-row">
                                <div class="account-card-id">
                                    <span class="account-avatar" aria-hidden="true">{avatar_initial}</span>
                                    <div class="row-main">
                                        <div class="row-title-line">
                                            <span class="row-title">{primary_name}</span>
                                            {show_at_user.then(|| view! {
                                                <code class="micro-mono">{format!("@{username_str}")}</code>
                                            })}
                                        </div>
                                        {show_target_space.then(|| view! {
                                            <div class="row-sub">
                                                "Personal space: "<code>{target_sp.into_inner()}</code>
                                            </div>
                                        })}
                                    </div>
                                </div>
                            </div>

                            {info_opt.map(|info| {
                                let mcp_url_copy = info.mcp_url.clone();
                                view! {
                            <div class="list-row">
                                <div class="row-main">
                                    <div class="row-title">"MCP endpoint"</div>
                                    <code class="row-sub endpoint-url" title=format!("OAuth AS: {}", info.external_as_issuer)>
                                        {info.mcp_url}
                                    </code>
                                </div>
                                <CopyButton
                                    copied=mcp_copy.signal()
                                    on_click=Callback::new(move |()| {
                                        mcp_copy.copy(&mcp_url_copy, move || {
                                            let _ = on_flash.try_run(FlashMessage::err(
                                                "Unable to copy to clipboard.",
                                            ));
                                        });
                                    })
                                />
                            </div>
                                }
                            })}

                            <div class="list-row theme-setting-row">
                                <div class="row-main">
                                    <div class="row-title">"Theme"</div>
                                </div>
                                <div class="theme-segment" role="radiogroup" aria-label="Color theme">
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
                        </div>
                    </section>
                }
            }}

            {move || match auth_info.get() {
                None => {
                    if let Some(err) = load_error.get() {
                        view! {
                            <div class="surface-box surface-pad">
                                <FlashError message=err.message />
                                <button type="button" class="btn btn-primary" on:click=move |_| load_auth()>
                                    <Icon name=IconName::Refresh size=IconSize::Sm />
                                    <span>"Retry"</span>
                                </button>
                            </div>
                        }.into_any()
                    } else {
                        view! { <LoadingBox message="Loading account details..." /> }.into_any()
                    }
                }
                Some(info) => {
                    let all_providers = providers.get();
                    let provider_list = linkable_providers(&all_providers, &info.identities);
                    let prov_err = providers_error.get();
                    let session_count = info.sessions.len();
                    let identity_count = info.identities.len();
                    let can_unlink = identity_count > 1;
                    let recent_audit: Vec<AuthAuditEntryView> =
                        info.audit_log.into_iter().take(50).collect();
                    let total_audit = recent_audit.len();

                    view! {
                        <>
                            {move || load_error.get().map(|err| view! {
                                <FlashError message=err.message />
                            })}

                            <section class="section-block" aria-label="Sign-in">
                                <SectionHead title="Sign-in">
                                    {(!provider_list.is_empty()).then(|| {
                                        let multi = provider_list.len() > 1;
                                        let provs_for_select = provider_list.clone();
                                        let provs_for_click = provider_list.clone();
                                        view! {
                                            <div class="section-head-actions">
                                                {multi.then(|| {
                                                    let provs_opts = provs_for_select.clone();
                                                    let provs_lbl = provs_for_select;
                                                    let provider_options = Signal::derive(move || {
                                                        let cur = selected_link_provider.get();
                                                        provs_opts
                                                            .iter()
                                                            .map(|p| {
                                                                let id_val = p.id.as_str().to_string();
                                                                let lbl = if p.display_name.trim().is_empty() {
                                                                    id_val.clone()
                                                                } else {
                                                                    p.display_name.clone()
                                                                };
                                                                DropdownOption::new(id_val, lbl)
                                                                    .checked(cur.as_ref() == Some(&p.id))
                                                            })
                                                            .collect::<Vec<_>>()
                                                    });
                                                    let provider_label = Signal::derive(move || {
                                                        let cur = selected_link_provider.get();
                                                        cur.as_ref()
                                                            .and_then(|cid| {
                                                                provs_lbl.iter().find(|p| p.id == *cid).map(|p| {
                                                                    if p.display_name.trim().is_empty() {
                                                                        p.id.as_str().to_string()
                                                                    } else {
                                                                        p.display_name.clone()
                                                                    }
                                                                })
                                                            })
                                                            .or_else(|| cur.map(OidcProviderId::into_inner))
                                                            .unwrap_or_default()
                                                    });
                                                    view! {
                                                        <DropdownMenu
                                                            label=provider_label
                                                            aria_label="Provider to link"
                                                            sheet_title="Provider to link"
                                                            options=provider_options
                                                            disabled=Signal::derive(move || linking_provider.get().is_some())
                                                            on_select=Callback::new(move |val: String| {
                                                                if let Ok(pid) = OidcProviderId::try_new(val) {
                                                                    set_selected_link_provider.set(Some(pid));
                                                                }
                                                            })
                                                            variant=DropdownVariant::Select
                                                            size=DropdownSize::Sm
                                                            align=DropdownAlign::Right
                                                        />
                                                    }
                                                })}
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || {
                                                        linking_provider.get().is_some()
                                                            || selected_link_provider.get().is_none()
                                                            || unlinking_identity.get().is_some()
                                                            || logging_out_all.get()
                                                    }
                                                    on:click=move |_| {
                                                        if let Some(chosen) = selected_link_provider.get_untracked()
                                                            && provs_for_click.iter().any(|p| p.id == chosen)
                                                        {
                                                            execute_link_provider(chosen);
                                                        }
                                                    }
                                                >
                                                    <Icon name=IconName::Plus size=IconSize::Sm />
                                                    <span>
                                                        {move || if linking_provider.get().is_some() {
                                                            "Redirecting..."
                                                        } else {
                                                            "Link provider"
                                                        }}
                                                    </span>
                                                </button>
                                            </div>
                                        }
                                    })}
                                </SectionHead>

                                {prov_err.map(|msg| view! {
                                    <FlashError message=format!("Could not load sign-in providers: {msg}") />
                                })}

                                <div class="surface-box">
                                    {if info.identities.is_empty() {
                                        view! { <div class="empty-row">"No sign-in identities linked."</div> }.into_any()
                                    } else {
                                        view! {
                                            <>
                                                {info.identities.into_iter().map(|ident| {
                                                    let ident_id = ident.id.clone();
                                                    let ident_id_label = ident.id.clone();
                                                    let title_name = provider_display_name(
                                                        ident
                                                            .provider_id
                                                            .as_ref()
                                                            .map(OidcProviderId::as_str),
                                                        ident.issuer.as_str(),
                                                        &all_providers,
                                                    );
                                                    let label_confirm = identity_display_label(
                                                        ident
                                                            .provider_id
                                                            .as_ref()
                                                            .map(OidcProviderId::as_str),
                                                        &ident.email,
                                                        ident.subject.as_str(),
                                                    );
                                                    let mut meta_parts: Vec<String> = Vec::new();
                                                    if !ident.email.trim().is_empty() {
                                                        meta_parts.push(ident.email.clone());
                                                    }
                                                    if let Some(last_login) = ident.last_login_at {
                                                        meta_parts.push(format!(
                                                            "Last sign-in {}",
                                                            format_relative_past_ts(last_login)
                                                        ));
                                                    } else {
                                                        meta_parts.push(format!(
                                                            "Linked {}",
                                                            format_relative_past_ts(ident.created_at)
                                                        ));
                                                    }
                                                    let meta_line = meta_parts.join(" \u{00B7} ");
                                                    let tooltip = format!(
                                                        "{} (sub: {})",
                                                        ident.issuer,
                                                        short_subject(ident.subject.as_str())
                                                    );
                                                    view! {
                                                        <div class="list-row">
                                                            <div class="row-main">
                                                                <div class="row-title-line">
                                                                    <span class="row-title">{title_name}</span>
                                                                </div>
                                                                <div class="row-sub tabular" title=tooltip>
                                                                    {meta_line}
                                                                </div>
                                                            </div>
                                                            {can_unlink.then(|| view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm btn-danger"
                                                                    disabled=move || {
                                                                        unlinking_identity.get().is_some()
                                                                            || linking_provider.get().is_some()
                                                                            || logging_out_all.get()
                                                                    }
                                                                    on:click=move |_| {
                                                                        open_confirm(PendingAccountConfirm {
                                                                            spec: ConfirmDialogSpec {
                                                                                title: format!("Unlink {label_confirm}?"),
                                                                                body: "You won't be able to sign in with this identity until re-linked.".to_string(),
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
                                                            })}
                                                        </div>
                                                    }
                                                }).collect_view()}
                                            </>
                                        }.into_any()
                                    }}
                                </div>
                            </section>

                            <section class="section-block" aria-label="Browser sessions">
                                <SectionHead title="Sessions">
                                    {(session_count > 1).then(|| view! {
                                        <div class="section-head-actions">
                                            <button
                                                type="button"
                                                class="btn btn-sm btn-danger"
                                                disabled=move || {
                                                    logging_out_all.get()
                                                        || unlinking_identity.get().is_some()
                                                        || busy_sessions.with(|s| !s.is_empty())
                                                }
                                                on:click=move |_| {
                                                    open_confirm(PendingAccountConfirm {
                                                        spec: ConfirmDialogSpec {
                                                            title: "Sign out all browser sessions?".to_string(),
                                                            body: "Signs out every browser session, including this one.".to_string(),
                                                            confirm_label: "Sign out all".to_string(),
                                                            danger: true,
                                                        },
                                                        action: PendingAccountAction::LogoutAll,
                                                    });
                                                }
                                            >
                                                <span>{move || if logging_out_all.get() { "Signing out..." } else { "Sign out all" }}</span>
                                            </button>
                                        </div>
                                    })}
                                </SectionHead>

                                <div class="surface-box">
                                    {if info.sessions.is_empty() {
                                        view! { <div class="empty-row">"No active browser sessions."</div> }.into_any()
                                    } else {
                                        view! {
                                            <>
                                                {info.sessions.into_iter().map(|s: WebSessionView| {
                                                    let sid = s.id;
                                                    let is_current = s.is_current;
                                                    let ua = format_user_agent_label(&s.user_agent);
                                                    let ua_confirm = ua.clone();
                                                    let prov_name = provider_display_name(
                                                        s.provider_id.as_ref().map(OidcProviderId::as_str),
                                                        s.issuer.as_str(),
                                                        &all_providers,
                                                    );
                                                    let session_tooltip = format!(
                                                        "{prov_name} | Created {} | Max {}",
                                                        format_ts_iso(s.created_at),
                                                        format_relative_future_ts(s.absolute_expires_at),
                                                    );
                                                    let session_meta = if is_current {
                                                        format!(
                                                            "Expires {}",
                                                            format_relative_future_ts(s.idle_expires_at),
                                                        )
                                                    } else {
                                                        format!(
                                                            "Active {} \u{00B7} Expires {}",
                                                            format_relative_past_ts(s.last_seen_at),
                                                            format_relative_future_ts(s.idle_expires_at),
                                                        )
                                                    };
                                                    view! {
                                                        <div class="list-row">
                                                            <div class="row-main">
                                                                <div class="row-title-line">
                                                                    <span class="row-title">{ua}</span>
                                                                    {is_current.then(|| view! {
                                                                        <span class="micro-label">"Current"</span>
                                                                    })}
                                                                </div>
                                                                <div class="row-sub tabular" title=session_tooltip>
                                                                    {session_meta}
                                                                </div>
                                                            </div>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                disabled=move || {
                                                                    logging_out_all.get()
                                                                        || busy_sessions.with(|set| set.contains(&sid))
                                                                }
                                                                on:click=move |_| {
                                                                    if is_current {
                                                                        open_confirm(PendingAccountConfirm {
                                                                            spec: ConfirmDialogSpec {
                                                                                title: "Sign out this browser session?".to_string(),
                                                                                body: "You will need to sign in again.".to_string(),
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
                                                                                body: "Ends this session immediately.".to_string(),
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
                                            </>
                                        }.into_any()
                                    }}
                                </div>
                            </section>

                            <section class="section-block" aria-label="Recent security activity">
                                <div class="section-head">
                                    <button
                                        type="button"
                                        class="activity-toggle"
                                        class:activity-toggle-open=move || activity_open.get()
                                        aria-expanded=move || if activity_open.get() { "true" } else { "false" }
                                        on:click=move |_| set_activity_open.update(|v| *v = !*v)
                                    >
                                        <span class="activity-chevron" aria-hidden="true">
                                            <Icon name=IconName::Chevron size=IconSize::Sm />
                                        </span>
                                        <span>"Recent activity"</span>
                                        {(total_audit > 0).then(|| view! {
                                            <span class="micro-mono">{format!("({total_audit})")}</span>
                                        })}
                                    </button>
                                </div>

                                {move || activity_open.get().then(|| {
                                    let cur_filter = active_audit_filter.get();
                                    let entries: Vec<AuthAuditEntryView> = recent_audit
                                        .iter()
                                        .filter(|entry| audit_entry_matches_filter(entry, cur_filter))
                                        .cloned()
                                        .collect();
                                    view! {
                                        <div class="surface-box">
                                            {(total_audit > 0).then(|| view! {
                                                <div class="activity-toolbar">
                                                    <div class="filter-chips" role="group" aria-label="Filter activity">
                                                        {AuditFilter::VARIANTS.iter().copied().map(|filter| view! {
                                                            <button
                                                                type="button"
                                                                class="filter-chip"
                                                                class:filter-chip-active=move || active_audit_filter.get() == filter
                                                                on:click=move |_| {
                                                                    let _ = on_replace_route.try_run(SettingsRoute::account_with_audit(filter));
                                                                }
                                                            >
                                                                <span>{filter.label()}</span>
                                                            </button>
                                                        }).collect_view()}
                                                    </div>
                                                </div>
                                            })}

                                            {if entries.is_empty() {
                                                view! {
                                                    <div class="empty-row">
                                                        {if total_audit == 0 {
                                                            "No recent activity."
                                                        } else {
                                                            "No activity matches this filter."
                                                        }}
                                                    </div>
                                                }.into_any()
                                            } else {
                                                view! {
                                                    <>
                                                        {entries.into_iter().map(|entry| {
                                                            let failed = is_audit_error(&entry);
                                                            let sentence = format_activity_sentence(&entry);
                                                            let rel_time = format_relative_past_ts(entry.occurred_at);
                                                            let raw_time = format_ts_iso(entry.occurred_at);
                                                            let actor = entry.actor.clone();
                                                            let prov = entry.provider_id;
                                                            view! {
                                                                <div class="list-row activity-row">
                                                                    <div class="row-main">
                                                                        <div class="row-title-line">
                                                                            {failed.then(|| view! {
                                                                                <span class="status-dot status-dot-err" aria-hidden="true"></span>
                                                                            })}
                                                                            <span class="row-title" class:text-danger=failed>
                                                                                {sentence}
                                                                            </span>
                                                                        </div>
                                                                        <div class="row-sub tabular" title=raw_time>
                                                                            {format!("{rel_time} \u{00B7} {actor}")}
                                                                        </div>
                                                                    </div>
                                                                    {prov.map(|p| {
                                                                        let tip = format!("Provider: {p}");
                                                                        view! {
                                                                            <code class="key-chip" title=tip>{p}</code>
                                                                        }
                                                                    })}
                                                                </div>
                                                            }
                                                        }).collect_view()}
                                                    </>
                                                }.into_any()
                                            }}
                                        </div>
                                    }
                                })}
                            </section>
                        </>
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
        </>
    }
}
