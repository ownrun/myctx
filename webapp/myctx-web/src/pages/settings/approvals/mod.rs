mod model;
#[cfg(test)]
mod tests;

use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_types::{AgentId, SecretFieldId};
use myctx_ui::{AliveGuard, ConfirmModal, GenCounter, Icon, IconName, IconSize};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::content::{ApprovalAction, ApprovalDecisionRequest};
use uuid::Uuid;

pub(super) use self::model::TimeoutHandle;
pub use self::model::*;
use crate::app::{AppOverlayState, ShellContext, render_topbar_search_button};
use crate::routes::{SettingsRoute, SettingsTab, is_auth_redirect_error};

#[component]
pub fn SecretApprovalsView(
    api: ConsoleApi,
    route: Signal<SettingsRoute>,
    embedded_agent_id: Signal<Option<AgentId>>,
    #[prop(optional)] shared: Option<SharedApprovals>,
    #[prop(optional)] on_pending_count: Option<Callback<usize>>,
    on_select_route: Callback<SettingsRoute>,
    on_replace_route: Callback<SettingsRoute>,
    on_open_doc: Callback<Uuid>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let load_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let overlay_state = use_context::<AppOverlayState>();
    let shell = use_context::<ShellContext>();
    let is_embedded = shared.is_some() || embedded_agent_id.get_untracked().is_some();

    let (own_rows, set_own_rows) = signal(Vec::<SecretApprovalView>::new());
    let (own_loaded, set_own_loaded) = signal(false);
    let (own_loading, set_own_loading) = signal(!is_embedded);
    let (own_error, set_own_error) = signal(Option::<ApiClientError>::None);
    let (own_now_ms, set_own_now_ms) = signal(js_sys::Date::now());

    let (busy, set_busy) = signal(false);
    let (search, set_search) = signal(String::new());
    let (confirm_revoke, set_confirm_revoke) = signal(Option::<PendingRevokeAll>::None);
    let (expired_focus_id, set_expired_focus_id) = signal(Option::<Uuid>::None);

    let rows: ReadSignal<Vec<SecretApprovalView>> = shared.map_or(own_rows, |s| s.rows);
    let loaded: ReadSignal<bool> = shared.map_or(own_loaded, |s| s.loaded);
    let loading: ReadSignal<bool> = shared.map_or(own_loading, |s| s.loading);
    let load_error: ReadSignal<Option<ApiClientError>> = shared.map_or(own_error, |s| s.error);
    let now_ms: ReadSignal<f64> = shared.map_or(own_now_ms, |s| s.now_ms);
    let live_row_ids = Memo::new(move |_| {
        let cur_now = now_ms.get();
        rows.with(|list| {
            list.iter()
                .filter(|r| !is_expired_iso(r.expires_at.as_deref(), cur_now))
                .map(|r| r.id)
                .collect::<Vec<_>>()
        })
    });

    Effect::new(move || {
        if let Some(cb) = on_pending_count
            && loaded.get()
        {
            let now = now_ms.get();
            let pending = rows
                .get()
                .iter()
                .filter(|a| {
                    a.decision == ApprovalDecision::Pending
                        && a.expires_at
                            .as_deref()
                            .is_none_or(|iso| js_sys::Date::parse(iso) > now)
                })
                .count();
            let _ = cb.try_run(pending);
        }
    });

    // Clear filter text when switching between agents or fields.
    let last_scope = StoredValue::new((
        embedded_agent_id.get_untracked(),
        route.get_untracked().field,
    ));
    Effect::new(move || {
        let next_scope = (embedded_agent_id.get(), route.get().field);
        if last_scope
            .try_get_value()
            .is_none_or(|prev| prev != next_scope)
        {
            last_scope.set_value(next_scope);
            set_search.set(String::new());
        }
    });

    let load_own_approvals = move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = load_gen.next_token() else {
            return;
        };
        set_own_loading.set(true);
        let call = client.secret_approvals(None);
        spawn_local(async move {
            let res = call.await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            let _ = set_own_now_ms.try_set(js_sys::Date::now());
            match res {
                Ok(list) => {
                    let _ = set_own_error.try_set(None);
                    let _ = set_own_rows.try_set(list);
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = set_own_error.try_set(Some(err));
                    }
                }
            }
            let _ = set_own_loaded.try_set(true);
            let _ = set_own_loading.try_set(false);
        });
    };

    let trigger_refresh = move || {
        if let Some(s) = shared {
            let _ = s.refresh.try_run(());
        } else {
            load_own_approvals();
        }
    };

    // Standalone mount: initial load, window focus refresh, and reactive expiry clock.
    if shared.is_none() {
        Effect::new(move || {
            load_own_approvals();
        });

        let focus_handle = window_event_listener(ev::focus, move |_| {
            if !busy.get_untracked() && !own_loading.get_untracked() {
                load_own_approvals();
            }
        });
        on_cleanup(move || focus_handle.remove());

        // Schedule nearest-expiry / 10s countdown timer whenever any approval has `expires_at`.
        let timer_slot = StoredValue::new_local(Option::<TimeoutHandle>::None);
        Effect::new(move || {
            let cur_now = own_now_ms.get();
            let list = own_rows.get();
            timer_slot.update_value(|slot| {
                *slot = None;
            });
            let deadlines: Vec<f64> = list
                .iter()
                .filter_map(|r| r.expires_at.as_deref())
                .map(js_sys::Date::parse)
                .collect();
            if let Some(delay) = next_deadline_delay_ms(deadlines, cur_now, 10_000) {
                let handle = TimeoutHandle::schedule(delay, move || {
                    let next_now = js_sys::Date::now();
                    // Check if a currently focused approval just expired.
                    if let Some(fid) = route.get_untracked().focus_approval {
                        let had_live = own_rows.with_untracked(|rs| {
                            rs.iter().any(|r| {
                                r.id == fid && !is_expired_iso(r.expires_at.as_deref(), cur_now)
                            })
                        });
                        let still_live = own_rows.with_untracked(|rs| {
                            rs.iter().any(|r| {
                                r.id == fid && !is_expired_iso(r.expires_at.as_deref(), next_now)
                            })
                        });
                        if had_live && !still_live {
                            let _ = set_expired_focus_id.try_set(Some(fid));
                        }
                    }
                    let _ = set_own_now_ms.try_set(next_now);
                });
                timer_slot.update_value(|slot| {
                    *slot = handle;
                });
            }
        });
        on_cleanup(move || {
            timer_slot.update_value(|slot| {
                *slot = None;
            });
        });

        // Reload when `focus_approval` changes (e.g. via `#approval-<uuid>` hashchange) and the
        // target approval is not yet in our cached collection.
        let last_focus = StoredValue::new(route.get_untracked().focus_approval);
        Effect::new(move || {
            let next_focus = route.get().focus_approval;
            let changed = last_focus
                .try_get_value()
                .is_none_or(|prev| prev != next_focus);
            if changed {
                last_focus.set_value(next_focus);
                set_search.set(String::new());
                set_expired_focus_id.set(None);
                if let Some(fid) = next_focus
                    && own_loaded.get_untracked()
                {
                    let cur_now = js_sys::Date::now();
                    let found = own_rows.with_untracked(|rs| {
                        rs.iter().any(|r| {
                            r.id == fid && !is_expired_iso(r.expires_at.as_deref(), cur_now)
                        })
                    });
                    if !found {
                        load_own_approvals();
                    }
                }
            }
        });

        // Resolve `#shared-<uuid>` links into `?tab=secrets&field=<field_id>` once approvals load.
        let resolved_shared = StoredValue::new(Option::<Uuid>::None);
        Effect::new(move || {
            let target = route.get().shared_grant;
            if !own_loaded.get() {
                return;
            }
            let Some(grant_id) = target else {
                resolved_shared.set_value(None);
                return;
            };
            if resolved_shared.try_get_value().flatten() == Some(grant_id) {
                return;
            }
            resolved_shared.set_value(Some(grant_id));
            let cur_now = own_now_ms.get_untracked();
            let found_field = own_rows.with_untracked(|rs| {
                rs.iter()
                    .find(|r| {
                        r.id == grant_id
                            && !r.decision.is_pending()
                            && !is_expired_iso(r.expires_at.as_deref(), cur_now)
                    })
                    .map(|r| r.field_id.clone())
            });
            match found_field {
                Some(field_id) => {
                    let _ = on_replace_route.try_run(SettingsRoute::secrets(Some(field_id), None));
                }
                None => {
                    on_flash("This grant is no longer available.".to_string());
                    let _ = on_replace_route.try_run(SettingsRoute::secrets(None, None));
                }
            }
        });
    }

    let decide = move |row_id: Uuid, action: ApprovalAction| {
        if busy.get_untracked() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_busy.set(true);
        let call = client.decide_secret_approval(
            row_id,
            &ApprovalDecisionRequest {
                action,
                expected_ids: None,
            },
        );
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_busy.try_set(false);
            }
            match res {
                Ok(_) => {
                    let msg = match action {
                        ApprovalAction::Deny => "Secret request denied.",
                        ApprovalAction::Revoke
                        | ApprovalAction::RevokeAgent
                        | ApprovalAction::RevokeConnection
                        | ApprovalAction::RevokeField => "Secret access revoked.",
                        ApprovalAction::Once | ApprovalAction::Always => {
                            "Approved. Go back to the chat and retry the request."
                        }
                    };
                    on_flash(msg.to_string());
                    if alive_tok.load(Ordering::Acquire) {
                        trigger_refresh();
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            trigger_refresh();
                        }
                        on_flash(format!("Unable to update secret access: {}", err.message));
                    }
                }
            }
        });
    };

    let execute_revoke_all = move |()| {
        let Some(pending) = confirm_revoke.get_untracked() else {
            return;
        };
        if busy.get_untracked() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_busy.set(true);
        let call = client.decide_secret_approval(
            pending.target_id,
            &ApprovalDecisionRequest {
                action: pending.action,
                expected_ids: Some(pending.expected_ids),
            },
        );
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_busy.try_set(false);
                let _ = set_confirm_revoke.try_set(None);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = set_search.try_set(String::new());
                        trigger_refresh();
                    }
                    on_flash("Secret access revoked.".to_string());
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            trigger_refresh();
                        }
                        on_flash(format!("Unable to revoke secret access: {}", err.message));
                    }
                }
            }
        });
    };

    let open_revoke_all = move |pending: PendingRevokeAll| {
        if overlay_state.is_some_and(|o| o.search_open.get_untracked()) || busy.get_untracked() {
            return;
        }
        set_confirm_revoke.set(Some(pending));
    };

    let confirm_busy = Signal::derive(move || busy.get());
    let is_desktop_rail = move || shell.is_none_or(|s| s.is_desktop_rail.get());
    let is_focused = move || {
        !is_embedded
            && route.get().tab == SettingsTab::Secrets
            && route.get().focus_approval.is_some()
    };

    view! {
        <>
            <Show when=move || !is_embedded && is_desktop_rail()>
                <div class="canvas-topbar">
                    <div class="canvas-topbar-inner">
                        <div class="canvas-topbar-left">
                            {move || shell.filter(|s| s.show_rail_expand.get()).map(|s| view! {
                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    aria-label="Show navigation sidebar"
                                    title="Show sidebar ([)"
                                    on:click=move |_| {
                                        let _ = s.on_expand_rail.try_run(());
                                    }
                                >
                                    <Icon name=IconName::Sidebar size=IconSize::Sm />
                                </button>
                            })}
                            <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Secret access scope">
                                {move || match route.get().field {
                                    Some(fid) => {
                                        let cur_now = now_ms.get();
                                        let crumb_label = rows.with(|rs| {
                                            rs.iter()
                                                .find(|r| {
                                                    !is_expired_iso(r.expires_at.as_deref(), cur_now)
                                                        && r.field_id == fid
                                                })
                                                .map(secret_label)
                                        });
                                        match crumb_label {
                                            Some(lbl) => view! {
                                                <>
                                                    <a
                                                        class="topbar-crumb-btn"
                                                        href="/?tab=secrets"
                                                        on:click=move |ev: ev::MouseEvent| {
                                                            if ev.button() != 0
                                                                || ev.meta_key()
                                                                || ev.ctrl_key()
                                                                || ev.shift_key()
                                                                || ev.alt_key()
                                                            {
                                                                return;
                                                            }
                                                            ev.prevent_default();
                                                            set_search.set(String::new());
                                                            let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                                        }
                                                    >
                                                        "Secret access"
                                                    </a>
                                                    <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                    <span class="topbar-crumb-title">{lbl}</span>
                                                </>
                                            }.into_any(),
                                            None => view! {
                                                <span class="topbar-title-crumb">"Secret access"</span>
                                            }.into_any(),
                                        }
                                    }
                                    None => view! {
                                        <span class="topbar-title-crumb">"Secret access"</span>
                                    }.into_any(),
                                }}
                            </nav>
                        </div>

                        {shell.map(|s| render_topbar_search_button(s.on_open_command_palette))}

                        <div class="canvas-topbar-right">
                            <Show when=move || !is_focused() || load_error.get().is_some()>
                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    aria-label="Refresh secret access"
                                    title="Refresh"
                                    disabled=move || loading.get() || busy.get()
                                    on:click=move |_| trigger_refresh()
                                >
                                    <Icon name=IconName::Refresh size=IconSize::Sm />
                                </button>
                            </Show>
                        </div>
                    </div>
                </div>
            </Show>

            <section
                class="approvals"
                class:review=is_focused
                class:embedded=is_embedded
                aria-label="Secret approvals"
            >
                {(!is_embedded).then(|| view! {
                    <header>
                        <div class="heading-copy">
                            <h1>"Secret access"</h1>
                            {move || (!is_focused() && route.get().field.is_none()).then(|| view! {
                                <p class="subtitle">
                                    "Approve or revoke agent access to document secret fields and secret files. Manage secret values inside each document."
                                </p>
                            })}
                        </div>
                        <Show when=move || !is_desktop_rail() && (!is_focused() || load_error.get().is_some())>
                            <button
                                type="button"
                                class="icon-btn"
                                aria-label="Refresh"
                                title="Refresh"
                                disabled=move || loading.get() || busy.get()
                                on:click=move |_| trigger_refresh()
                            >
                                <Icon name=IconName::Refresh size=IconSize::Md />
                            </button>
                        </Show>
                    </header>
                })}

                <div aria-live="polite">
                    {move || load_error.get().map(|err| view! {
                        <p class="warning">{err.message}</p>
                    })}
                </div>

                {move || {
                    let cur_route = route.get();
                    let embedded_id = embedded_agent_id.get();
                    let live_ids = live_row_ids.get();
                    let all_rows: Vec<SecretApprovalView> = rows
                        .get()
                        .into_iter()
                        .filter(|r| live_ids.contains(&r.id))
                        .collect();
                    let connection_filter = if embedded_id.is_some() {
                        cur_route.connection.clone()
                    } else {
                        None
                    };
                    let scoped_rows: Vec<SecretApprovalView> = match embedded_id.as_ref() {
                        Some(agent_id) => all_rows
                            .iter()
                            .filter(|r| access_agent_id(r) == agent_id || &r.agent_id == agent_id)
                            .filter(|r| {
                                connection_filter
                                    .as_ref()
                                    .is_none_or(|conn| &r.connection_id == conn)
                            })
                            .cloned()
                            .collect(),
                        None => all_rows.clone(),
                    };

                    if !loaded.get() && scoped_rows.is_empty() {
                        return view! { <p>"Loading access..."</p> }.into_any();
                    }

                    // Focused approval review card (`?tab=secrets#approval-<uuid>`)
                    if embedded_id.is_none()
                        && cur_route.tab == SettingsTab::Secrets
                        && let Some(focus_id) = cur_route.focus_approval
                    {
                        let Some(row) = all_rows.iter().find(|r| r.id == focus_id).cloned() else {
                            let expired_msg = if expired_focus_id.get() == Some(focus_id) {
                                "This request or approval expired."
                            } else {
                                "This request expired, was already handled or belongs to another account."
                            };
                            return view! {
                                <>
                                    <p class="notice">{expired_msg}</p>
                                    <a
                                        class="back"
                                        href="/?tab=secrets"
                                        on:click=move |ev: ev::MouseEvent| {
                                            if ev.button() != 0
                                                || ev.meta_key()
                                                || ev.ctrl_key()
                                                || ev.shift_key()
                                                || ev.alt_key()
                                            {
                                                return;
                                            }
                                            ev.prevent_default();
                                            let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                        }
                                    >
                                        <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                        " All secrets"
                                    </a>
                                </>
                            }.into_any();
                        };

                        let pending_read = row.decision.is_pending();
                        let row_id = row.id;
                        let doc_id = row.document_id;
                        let agent_id_link = access_agent_id(&row).clone();
                        let agent_href = format!("/?tab=agents&agent={}", agent_id_link.as_str());
                        let field_id_link = row.field_id.clone();
                        let field_href = format!("/?tab=secrets&field={}", field_id_link.as_str());
                        let doc_href = format!("/?document={doc_id}");
                        let conn_agent_link = access_agent_id(&row).clone();
                        let conn_id_link = row.connection_id.clone();
                        let conn_href = format!(
                            "/?tab=agents&agent={}&connection={}",
                            conn_agent_link.as_str(),
                            conn_id_link.as_str()
                        );
                        let label = agent_label(&row);
                        let key_label = field_label(&row.key);
                        let expires_at_for_origin = row.expires_at.clone();
                        let download_href = row
                            .file_id
                            .map(|fid| build_file_download_url(fid, false, None));
                        let file_download_name = row.key.clone();
                        let is_nested = row.nested.unwrap_or(false);
                        let is_file = row.file_id.is_some();
                        let has_same_token_siblings = all_rows.iter().any(|r| {
                            r.id != row.id
                                && r.connection_id == row.connection_id
                                && r.agent_id == row.agent_id
                        });

                        return view! {
                            <>
                                <article class="focused">
                                    {(!pending_read).then(|| view! {
                                        <strong>
                                            {if row.decision == ApprovalDecision::Once {
                                                "One read available"
                                            } else {
                                                "Always allowed"
                                            }}
                                        </strong>
                                    })}
                                    <p>
                                        <a
                                            href=agent_href
                                            on:click=move |ev: ev::MouseEvent| {
                                                if ev.button() != 0
                                                    || ev.meta_key()
                                                    || ev.ctrl_key()
                                                    || ev.shift_key()
                                                    || ev.alt_key()
                                                {
                                                    return;
                                                }
                                                ev.prevent_default();
                                                let _ = on_select_route.try_run(SettingsRoute::agents(Some(agent_id_link.clone())));
                                            }
                                        >
                                            <bdi>{label}</bdi>
                                        </a>
                                        {if is_file {
                                            if pending_read { " wants to download " } else { " can download " }
                                        } else if pending_read {
                                            " wants to read "
                                        } else {
                                            " can read "
                                        }}
                                        {if pending_read {
                                            view! { <code><bdi>{key_label}</bdi></code> }.into_any()
                                        } else {
                                            view! {
                                                <a
                                                    href=field_href
                                                    on:click=move |ev: ev::MouseEvent| {
                                                        if ev.button() != 0
                                                            || ev.meta_key()
                                                            || ev.ctrl_key()
                                                            || ev.shift_key()
                                                            || ev.alt_key()
                                                        {
                                                            return;
                                                        }
                                                        ev.prevent_default();
                                                        let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                            Some(field_id_link.clone()),
                                                            None,
                                                        ));
                                                    }
                                                >
                                                    <code><bdi>{key_label}</bdi></code>
                                                </a>
                                            }.into_any()
                                        }}
                                    </p>

                                    <div class="origin">
                                        {match row.title.clone() {
                                            Some(title) => {
                                                let sp = row.space.clone();
                                                view! {
                                                    <a
                                                        href=doc_href
                                                        on:click=move |ev: ev::MouseEvent| {
                                                            if ev.button() != 0
                                                                || ev.meta_key()
                                                                || ev.ctrl_key()
                                                                || ev.shift_key()
                                                                || ev.alt_key()
                                                            {
                                                                return;
                                                            }
                                                            ev.prevent_default();
                                                            let _ = on_open_doc.try_run(doc_id);
                                                        }
                                                    >
                                                        <bdi>{title}</bdi>
                                                        {sp.map(|s| view! { <>" / "<bdi>{s}</bdi></> })}
                                                    </a>
                                                }.into_any()
                                            }
                                            None => view! { <span>"Document unavailable"</span> }.into_any(),
                                        }}
                                        {move || {
                                            expires_at_for_origin
                                                .as_deref()
                                                .and_then(|ts| time_left_iso(ts, now_ms.get()))
                                                .map(|left| format!(" \u{00B7} {left} left"))
                                        }}
                                    </div>

                                    {if !row.available {
                                        view! {
                                            <p class="warning">"This secret is missing, changed or inaccessible."</p>
                                        }.into_any()
                                    } else if pending_read && is_file {
                                        download_href.map(|href| view! {
                                            <p>
                                                "The agent can keep a copy. "
                                                <a href=href download=file_download_name>"Download to review"</a>
                                            </p>
                                        }).into_any()
                                    } else if pending_read && is_nested {
                                        view! {
                                            <p class="warning">"This includes all values inside the selected field."</p>
                                        }.into_any()
                                    } else {
                                        ().into_any()
                                    }}

                                    <div class="actions">
                                        {if pending_read {
                                            view! {
                                                <>
                                                    {row.available.then(|| view! {
                                                        <>
                                                            <button
                                                                type="button"
                                                                class="btn btn-primary"
                                                                disabled=move || busy.get()
                                                                on:click=move |_| decide(row_id, ApprovalAction::Once)
                                                            >
                                                                "Allow once"
                                                            </button>
                                                            {row.can_remember.then(|| view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn"
                                                                    disabled=move || busy.get()
                                                                    on:click=move |_| decide(row_id, ApprovalAction::Always)
                                                                >
                                                                    "Always allow"
                                                                </button>
                                                            })}
                                                        </>
                                                    })}
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost"
                                                        disabled=move || busy.get()
                                                        on:click=move |_| decide(row_id, ApprovalAction::Deny)
                                                    >
                                                        "Deny"
                                                    </button>
                                                </>
                                            }.into_any()
                                        } else {
                                            view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| decide(row_id, ApprovalAction::Revoke)
                                                >
                                                    "Revoke access"
                                                </button>
                                            }.into_any()
                                        }}
                                    </div>

                                    {(row.decision == ApprovalDecision::Always || (pending_read && row.available && row.can_remember)).then(|| view! {
                                        <small class="scope-note">
                                            {format!(
                                                "Always allow applies to this agent on all devices using this account. It ends if you revoke it, {} changes or you lose document access.",
                                                if is_file { "this file" } else { "this field" }
                                            )}
                                        </small>
                                    })}

                                    <details>
                                        <summary>"Details"</summary>
                                        {row.expires_at.clone().map(|exp| {
                                            let formatted = format_deadline_iso(&exp);
                                            view! {
                                                <div>
                                                    {if pending_read { "Request expires " } else { "Access expires " }}
                                                    <time datetime=exp>{formatted}</time>
                                                </div>
                                            }
                                        })}
                                        {(pending_read && row.available && !row.can_remember).then(|| view! {
                                            <div>"Only one read is available because the provider did not identify a unique OAuth client."</div>
                                        })}
                                        {row.reported_name.clone().filter(|s| !s.trim().is_empty()).map(|rep| view! {
                                            <div>"Reported name "<bdi>{rep}</bdi></div>
                                        })}
                                        {row.can_remember.then(|| view! {
                                            <div>"Client ID "<bdi>{row.client_id.clone()}</bdi></div>
                                        })}
                                        <div>"Provider "<bdi>{row.issuer.clone()}</bdi></div>
                                        {row.granted_at.clone().map(|g| {
                                            let formatted = format_deadline_iso(&g);
                                            view! {
                                                <div>"Approved "<time datetime=g>{formatted}</time></div>
                                            }
                                        })}
                                        <div>
                                            "Requested "
                                            <time datetime=row.requested_at.clone()>
                                                {format_deadline_iso(&row.requested_at)}
                                            </time>
                                        </div>
                                        {has_same_token_siblings.then(|| view! {
                                            <a
                                                href=conn_href
                                                on:click=move |ev: ev::MouseEvent| {
                                                    if ev.button() != 0
                                                        || ev.meta_key()
                                                        || ev.ctrl_key()
                                                        || ev.shift_key()
                                                        || ev.alt_key()
                                                    {
                                                        return;
                                                    }
                                                    ev.prevent_default();
                                                    let _ = on_select_route.try_run(SettingsRoute::agents_connection(
                                                        conn_agent_link.clone(),
                                                        conn_id_link.clone(),
                                                    ));
                                                }
                                            >
                                                "View requests from the same token"
                                            </a>
                                        })}
                                    </details>
                                </article>
                                <a
                                    class="back"
                                    href="/?tab=secrets"
                                    on:click=move |ev: ev::MouseEvent| {
                                        if ev.button() != 0
                                            || ev.meta_key()
                                            || ev.ctrl_key()
                                            || ev.shift_key()
                                            || ev.alt_key()
                                        {
                                            return;
                                        }
                                        ev.prevent_default();
                                        let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                    }
                                >
                                    <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                    " All secrets"
                                </a>
                            </>
                        }.into_any();
                    }

                    let selected_field = if embedded_id.is_none() {
                        cur_route.field
                    } else {
                        None
                    };

                    let pending_rows: Vec<SecretApprovalView> = if selected_field.is_some() {
                        Vec::new()
                    } else {
                        scoped_rows
                            .iter()
                            .filter(|r| r.decision.is_pending())
                            .cloned()
                            .collect()
                    };

                    // Embedded agent secret list OR selected secret field grants detail
                    if embedded_id.is_some() || selected_field.is_some() {
                        let active_grants: Vec<SecretApprovalView> = scoped_rows
                            .iter()
                            .filter(|r| !r.decision.is_pending())
                            .filter(|r| {
                                selected_field
                                    .as_ref()
                                    .is_none_or(|fid| &r.field_id == fid)
                            })
                            .cloned()
                            .collect();
                        let same_agent = active_grants
                            .first()
                            .is_none_or(|first| active_grants.iter().all(|r| r.agent_id == first.agent_id));
                        let can_revoke_all = active_grants.len() > 1 && (embedded_id.is_none() || same_agent);
                        let revoke_target = active_grants.first().cloned();
                        let revoke_ids: Vec<Uuid> = active_grants.iter().map(|r| r.id).collect();
                        let active_count = active_grants.len();
                        let has_connection = connection_filter.is_some();
                        let has_pending = !pending_rows.is_empty();

                        let disambiguate_source: Vec<(AgentId, String)> = active_grants
                            .iter()
                            .map(|r| (r.agent_id.clone(), agent_label(r)))
                            .collect();
                        let active_grants_for_revoke = active_grants.clone();

                        return view! {
                            <>
                                {(is_embedded && has_connection).then(|| {
                                    let aid = embedded_id.clone();
                                    let aid_href = aid
                                        .as_ref()
                                        .map(|a| format!("/?tab=agents&agent={}", a.as_str()))
                                        .unwrap_or_else(|| "/?tab=agents".to_string());
                                    view! {
                                        <>
                                            <a
                                                class="back"
                                                href=aid_href
                                                on:click=move |ev: ev::MouseEvent| {
                                                    if ev.button() != 0
                                                        || ev.meta_key()
                                                        || ev.ctrl_key()
                                                        || ev.shift_key()
                                                        || ev.alt_key()
                                                    {
                                                        return;
                                                    }
                                                    ev.prevent_default();
                                                    let _ = on_select_route.try_run(SettingsRoute::agents(aid.clone()));
                                                }
                                            >
                                                "All approvals for this agent"
                                            </a>
                                            <p>"Showing requests from the same token. Remembered approvals apply across devices on this account."</p>
                                        </>
                                    }
                                })}

                                {has_pending.then(|| view! {
                                    <>
                                        <h3>"Pending requests"</h3>
                                        {pending_rows.into_iter().map(|r| {
                                            let rid = r.id;
                                            let href = format!("/?tab=secrets#approval-{rid}");
                                            let ag = agent_label(&r);
                                            let sec = secret_label(&r);
                                            let title = r.title.unwrap_or_else(|| "Unavailable document".to_string());
                                            view! {
                                                <a
                                                    class="request"
                                                    href=href
                                                    on:click=move |ev: ev::MouseEvent| {
                                                        if ev.button() != 0
                                                            || ev.meta_key()
                                                            || ev.ctrl_key()
                                                            || ev.shift_key()
                                                            || ev.alt_key()
                                                        {
                                                            return;
                                                        }
                                                        ev.prevent_default();
                                                        let _ = on_select_route.try_run(SettingsRoute::secrets(None, Some(rid)));
                                                    }
                                                >
                                                    <span class="request-summary">
                                                        {(!is_embedded).then(|| view! {
                                                            <><bdi>{ag}</bdi>" \u{00B7} "</>
                                                        })}
                                                        <bdi>{sec}</bdi>
                                                        " \u{00B7} "
                                                        {title}
                                                    </span>
                                                    <strong>
                                                        "Review "
                                                        <Icon name=IconName::Chevron size=IconSize::Sm />
                                                    </strong>
                                                </a>
                                            }
                                        }).collect_view()}
                                    </>
                                })}

                                {(!is_embedded).then(|| {
                                    let subject_row = revoke_target.clone();
                                    view! {
                                        <>
                                            <a
                                                class="back"
                                                href="/?tab=secrets"
                                                on:click=move |ev: ev::MouseEvent| {
                                                    if ev.button() != 0
                                                        || ev.meta_key()
                                                        || ev.ctrl_key()
                                                        || ev.shift_key()
                                                        || ev.alt_key()
                                                    {
                                                        return;
                                                    }
                                                    ev.prevent_default();
                                                    set_search.set(String::new());
                                                    let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                                }
                                            >
                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                " All secrets"
                                            </a>
                                            {match subject_row {
                                                Some(first) => {
                                                    let is_file = first.file_id.is_some();
                                                    let doc_id = first.document_id;
                                                    let doc_href = format!("/?document={doc_id}");
                                                    let title = first.title.clone();
                                                    let space = first.space.clone().unwrap_or_default();
                                                    view! {
                                                        <div class="subject">
                                                            <span class="symbol">
                                                                <Icon name=if is_file { IconName::Paperclip } else { IconName::Key } size=IconSize::Md />
                                                            </span>
                                                            <div>
                                                                <h2><bdi class="mono">{secret_label(&first)}</bdi></h2>
                                                                {match title {
                                                                    Some(t) => view! {
                                                                        <>
                                                                            <a
                                                                                class="document"
                                                                                href=doc_href
                                                                                on:click=move |ev: ev::MouseEvent| {
                                                                                    if ev.button() != 0
                                                                                        || ev.meta_key()
                                                                                        || ev.ctrl_key()
                                                                                        || ev.shift_key()
                                                                                        || ev.alt_key()
                                                                                    {
                                                                                        return;
                                                                                    }
                                                                                    ev.prevent_default();
                                                                                    let _ = on_open_doc.try_run(doc_id);
                                                                                }
                                                                            >
                                                                                <bdi>{t}</bdi>
                                                                            </a>
                                                                            <small><bdi>{space}</bdi></small>
                                                                        </>
                                                                    }.into_any(),
                                                                    None => view! { <span>"Document unavailable"</span> }.into_any(),
                                                                }}
                                                            </div>
                                                        </div>
                                                    }.into_any()
                                                }
                                                None => view! {
                                                    <p>"None of your agents have access to this secret."</p>
                                                }.into_any(),
                                            }}
                                        </>
                                    }
                                })}

                                {(is_embedded && scoped_rows.is_empty() && !busy.get() && load_error.get().is_none()).then(|| view! {
                                    <p>"No secret approvals or pending requests."</p>
                                })}

                                {(active_count > 0).then(|| view! {
                                    <>
                                        <Show when=move || { is_embedded || active_count > 1 || has_pending || !search.get().is_empty() }>
                                            <div class="heading">
                                                <h3>{if is_embedded { "Approved secrets" } else { "Your agents with access" }}</h3>
                                                <Show when=move || { active_count > 1 || !search.get().is_empty() }>
                                                    {
                                                        let lbl = if is_embedded { "Filter secrets..." } else { "Filter agents..." };
                                                        view! {
                                                            <label class="search">
                                                                <Icon name=IconName::Filter size=IconSize::Sm />
                                                                <input
                                                                    type="search"
                                                                    aria-label=lbl
                                                                    placeholder=lbl
                                                                    prop:value=move || search.get()
                                                                    on:input=move |ev| set_search.set(event_target_value(&ev))
                                                                />
                                                            </label>
                                                        }
                                                    }
                                                </Show>
                                                {(can_revoke_all && revoke_target.is_some()).then(|| {
                                                    let target = revoke_target.clone();
                                                    let ids = revoke_ids.clone();
                                                    let grants_ref = active_grants_for_revoke.clone();
                                                    view! {
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm btn-danger"
                                                            disabled=move || busy.get()
                                                            on:click=move |_| {
                                                                let Some(ref first) = target else { return; };
                                                                let q = search.get_untracked();
                                                                let vis = grants_ref
                                                                    .iter()
                                                                    .filter(|r| approval_matches_query(r, &q))
                                                                    .count();
                                                                let (action, spec) = build_revoke_all_spec(
                                                                    is_embedded,
                                                                    has_connection,
                                                                    first,
                                                                    active_count,
                                                                    vis,
                                                                );
                                                                open_revoke_all(PendingRevokeAll {
                                                                    spec,
                                                                    target_id: first.id,
                                                                    action,
                                                                    expected_ids: ids.clone(),
                                                                });
                                                            }
                                                        >
                                                            "Revoke all"
                                                        </button>
                                                    }
                                                })}
                                            </div>
                                        </Show>

                                        {move || {
                                            let query = search.get();
                                            let visible_grants: Vec<SecretApprovalView> = active_grants
                                                .iter()
                                                .filter(|r| approval_matches_query(r, &query))
                                                .cloned()
                                                .collect();
                                            if visible_grants.is_empty() {
                                            view! {
                                                <p>
                                                    "No matches. "
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost btn-sm"
                                                        on:click=move |_| set_search.set(String::new())
                                                    >
                                                        "Clear search"
                                                    </button>
                                                </p>
                                            }.into_any()
                                        } else {
                                            view! {
                                                <table aria-label="Granted secret access">
                                                    <thead>
                                                        <tr>
                                                            <th>{if is_embedded { "Secret" } else { "Your agent" }}</th>
                                                            {is_embedded.then(|| view! { <th>"Document"</th> })}
                                                            <th>"Access"</th>
                                                            <th aria-label="Actions"></th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        {visible_grants.into_iter().map(|g| {
                                                            let gid = g.id;
                                                            let doc_id = g.document_id;
                                                            let doc_href = format!("/?document={doc_id}");
                                                            let agent_id_link = access_agent_id(&g).clone();
                                                            let field_id_link = g.field_id.clone();
                                                            let entity_href = if is_embedded {
                                                                format!("/?tab=secrets&field={}", field_id_link.as_str())
                                                            } else {
                                                                format!("/?tab=agents&agent={}", agent_id_link.as_str())
                                                            };
                                                            let status_href = format!("/?tab=secrets#approval-{gid}");
                                                            let exp_opt = g.expires_at.clone();
                                                            let doc_title = g.title.clone();
                                                            let doc_space = g.space.clone().unwrap_or_default();
                                                            let sec_label = secret_label(&g);
                                                            let ag_label = agent_label(&g);
                                                            let is_file = g.file_id.is_some();
                                                            let is_once = g.decision == ApprovalDecision::Once;
                                                            let is_available = g.available;
                                                            let revoke_aria = format!(
                                                                "Revoke {} on {} for {}",
                                                                g.key,
                                                                doc_title.as_deref().unwrap_or("unavailable document"),
                                                                ag_label
                                                            );
                                                            let dup_disambiguator = (!is_embedded
                                                                && disambiguate_source
                                                                    .iter()
                                                                    .any(|(aid, lbl)| aid != &g.agent_id && lbl == &ag_label))
                                                                .then(|| {
                                                                    if g.can_remember {
                                                                        g.client_id.clone()
                                                                    } else {
                                                                        g.issuer.clone()
                                                                    }
                                                                });
                                                            view! {
                                                                <tr>
                                                                    <td>
                                                                        <a
                                                                            class="entity"
                                                                            href=entity_href
                                                                            on:click=move |ev: ev::MouseEvent| {
                                                                                if ev.button() != 0
                                                                                    || ev.meta_key()
                                                                                    || ev.ctrl_key()
                                                                                    || ev.shift_key()
                                                                                    || ev.alt_key()
                                                                                {
                                                                                    return;
                                                                                }
                                                                                ev.prevent_default();
                                                                                if is_embedded {
                                                                                    let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                                                        Some(field_id_link.clone()),
                                                                                        None,
                                                                                    ));
                                                                                } else {
                                                                                    let _ = on_select_route.try_run(SettingsRoute::agents(
                                                                                        Some(agent_id_link.clone()),
                                                                                    ));
                                                                                }
                                                                            }
                                                                        >
                                                                            <span class="symbol">
                                                                                <Icon
                                                                                    name=if is_embedded {
                                                                                        if is_file { IconName::Paperclip } else { IconName::Key }
                                                                                    } else {
                                                                                        IconName::User
                                                                                    }
                                                                                    size=IconSize::Sm
                                                                                />
                                                                            </span>
                                                                            <bdi class:mono=is_embedded>
                                                                                {if is_embedded { sec_label } else { ag_label }}
                                                                            </bdi>
                                                                        </a>
                                                                        {dup_disambiguator.map(|id| view! {
                                                                            <small class="identifier">{id}</small>
                                                                        })}
                                                                        {(!is_available).then(|| view! {
                                                                            <small class="warning">"Currently unavailable"</small>
                                                                        })}
                                                                    </td>
                                                                    {is_embedded.then(|| view! {
                                                                        <td>
                                                                            {match doc_title {
                                                                                Some(t) => view! {
                                                                                    <>
                                                                                        <a
                                                                                            class="document"
                                                                                            href=doc_href
                                                                                            on:click=move |ev: ev::MouseEvent| {
                                                                                                if ev.button() != 0
                                                                                                    || ev.meta_key()
                                                                                                    || ev.ctrl_key()
                                                                                                    || ev.shift_key()
                                                                                                    || ev.alt_key()
                                                                                                {
                                                                                                    return;
                                                                                                }
                                                                                                ev.prevent_default();
                                                                                                let _ = on_open_doc.try_run(doc_id);
                                                                                            }
                                                                                        >
                                                                                            <bdi>{t}</bdi>
                                                                                        </a>
                                                                                        <small><bdi>{doc_space}</bdi></small>
                                                                                    </>
                                                                                }.into_any(),
                                                                                None => view! { <span>"Document unavailable"</span> }.into_any(),
                                                                            }}
                                                                        </td>
                                                                    })}
                                                                    <td>
                                                                        <a
                                                                            class="status"
                                                                            class:once=is_once
                                                                            href=status_href
                                                                            on:click=move |ev: ev::MouseEvent| {
                                                                                if ev.button() != 0
                                                                                    || ev.meta_key()
                                                                                    || ev.ctrl_key()
                                                                                    || ev.shift_key()
                                                                                    || ev.alt_key()
                                                                                {
                                                                                    return;
                                                                                }
                                                                                ev.prevent_default();
                                                                                let _ = on_select_route.try_run(SettingsRoute::secrets(None, Some(gid)));
                                                                            }
                                                                        >
                                                                            {if is_once { "One read" } else { "Always" }}
                                                                        </a>
                                                                        {exp_opt.map(|exp_raw| {
                                                                            let exp_title = format_deadline_iso(&exp_raw);
                                                                            let exp_for_tick = exp_raw.clone();
                                                                            view! {
                                                                                <small>
                                                                                    <time datetime=exp_raw title=exp_title>
                                                                                        {move || {
                                                                                            let l = time_left_iso(&exp_for_tick, now_ms.get())
                                                                                                .unwrap_or_else(|| "No time".to_string());
                                                                                            format!("{l} left")
                                                                                        }}
                                                                                    </time>
                                                                                </small>
                                                                            }
                                                                        })}
                                                                    </td>
                                                                    <td class="action">
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm btn-danger"
                                                                            disabled=move || busy.get()
                                                                            aria-label=revoke_aria
                                                                            on:click=move |_| decide(gid, ApprovalAction::Revoke)
                                                                        >
                                                                            "Revoke"
                                                                        </button>
                                                                    </td>
                                                                </tr>
                                                            }
                                                        }).collect_view()}
                                                    </tbody>
                                                </table>
                                            }.into_any()
                                        }
                                        }}
                                    </>
                                })}
                            </>
                        }.into_any();
                    }

                    // Top-level Secrets directory (`?tab=secrets`)
                    let groups = group_approvals_by_field(&scoped_rows);
                    let has_groups = !groups.is_empty();

                    view! {
                        <>
                            {(!pending_rows.is_empty()).then(|| view! {
                                <>
                                    <h3>"Pending requests"</h3>
                                    {pending_rows.into_iter().map(|r| {
                                        let rid = r.id;
                                        let href = format!("/?tab=secrets#approval-{rid}");
                                        let ag = agent_label(&r);
                                        let sec = secret_label(&r);
                                        let title = r.title.unwrap_or_else(|| "Unavailable document".to_string());
                                        view! {
                                            <a
                                                class="request"
                                                href=href
                                                on:click=move |ev: ev::MouseEvent| {
                                                    if ev.button() != 0
                                                        || ev.meta_key()
                                                        || ev.ctrl_key()
                                                        || ev.shift_key()
                                                        || ev.alt_key()
                                                    {
                                                        return;
                                                    }
                                                    ev.prevent_default();
                                                    let _ = on_select_route.try_run(SettingsRoute::secrets(None, Some(rid)));
                                                }
                                            >
                                                <span class="request-summary">
                                                    <bdi>{ag}</bdi>
                                                    " \u{00B7} "
                                                    <bdi>{sec}</bdi>
                                                    " \u{00B7} "
                                                    {title}
                                                </span>
                                                <strong>
                                                    "Review "
                                                    <Icon name=IconName::Chevron size=IconSize::Sm />
                                                </strong>
                                            </a>
                                        }
                                    }).collect_view()}
                                </>
                            })}

                            <div class="toolbar">
                                <h3>"Secrets shared with your agents"</h3>
                                <Show when=move || has_groups || !search.get().is_empty()>
                                    <label class="search">
                                        <Icon name=IconName::Filter size=IconSize::Sm />
                                        <input
                                            type="search"
                                            placeholder="Filter shared secrets..."
                                            aria-label="Filter shared secrets"
                                            prop:value=move || search.get()
                                            on:input=move |ev| set_search.set(event_target_value(&ev))
                                        />
                                    </label>
                                </Show>
                            </div>

                            {move || {
                                let query = search.get();
                                let matched_groups: Vec<ApprovalGroup<SecretFieldId>> = groups
                                    .iter()
                                    .filter(|g| g.rows.iter().any(|r| approval_matches_query(r, &query)))
                                    .cloned()
                                    .collect();
                                if !matched_groups.is_empty() {
                                view! {
                                    <table class="directory" aria-label="Secrets shared with your agents">
                                        <thead>
                                            <tr>
                                                <th>"Secret"</th>
                                                <th>"Document"</th>
                                                <th>"Your agents"</th>
                                                <th aria-label="Actions"></th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {matched_groups.into_iter().map(|g| {
                                                let field_id = g.id.clone();
                                                let field_id_ent = g.id.clone();
                                                let field_id_extra = g.id.clone();
                                                let field_href = format!("/?tab=secrets&field={}", field_id.as_str());
                                                let field_href_extra = field_href.clone();
                                                let field_href_open = field_href.clone();
                                                let doc_id = g.first.document_id;
                                                let doc_href = format!("/?document={doc_id}");
                                                let doc_title = g.first.title.clone();
                                                let doc_space = g.first.space.clone().unwrap_or_default();
                                                let is_file = g.first.file_id.is_some();
                                                let extra = g.related.len().saturating_sub(3);
                                                view! {
                                                    <tr>
                                                        <td>
                                                            <a
                                                                class="entity"
                                                                href=field_href
                                                                on:click=move |ev: ev::MouseEvent| {
                                                                    if ev.button() != 0
                                                                        || ev.meta_key()
                                                                        || ev.ctrl_key()
                                                                        || ev.shift_key()
                                                                        || ev.alt_key()
                                                                    {
                                                                        return;
                                                                    }
                                                                    ev.prevent_default();
                                                                    set_search.set(String::new());
                                                                    let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                                        Some(field_id_ent.clone()),
                                                                        None,
                                                                    ));
                                                                }
                                                            >
                                                                <span class="symbol">
                                                                    <Icon name=if is_file { IconName::Paperclip } else { IconName::Key } size=IconSize::Md />
                                                                </span>
                                                                <bdi class="mono">{g.label}</bdi>
                                                            </a>
                                                        </td>
                                                        <td>
                                                            {match doc_title {
                                                                Some(t) => view! {
                                                                    <>
                                                                        <a
                                                                            class="document"
                                                                            href=doc_href
                                                                            on:click=move |ev: ev::MouseEvent| {
                                                                                if ev.button() != 0
                                                                                    || ev.meta_key()
                                                                                    || ev.ctrl_key()
                                                                                    || ev.shift_key()
                                                                                    || ev.alt_key()
                                                                                {
                                                                                    return;
                                                                                }
                                                                                ev.prevent_default();
                                                                                let _ = on_open_doc.try_run(doc_id);
                                                                            }
                                                                        >
                                                                            <bdi>{t}</bdi>
                                                                        </a>
                                                                        <small><bdi>{doc_space}</bdi></small>
                                                                    </>
                                                                }.into_any(),
                                                                None => view! { <span>"Document unavailable"</span> }.into_any(),
                                                            }}
                                                        </td>
                                                        <td>
                                                            <div class="links">
                                                                {g.related.iter().take(3).map(|r| {
                                                                    let aid = access_agent_id(r).clone();
                                                                    let lbl = agent_label(r);
                                                                    let href = format!("/?tab=agents&agent={}", aid.as_str());
                                                                    view! {
                                                                        <a
                                                                            class="tag"
                                                                            href=href
                                                                            on:click=move |ev: ev::MouseEvent| {
                                                                                if ev.button() != 0
                                                                                    || ev.meta_key()
                                                                                    || ev.ctrl_key()
                                                                                    || ev.shift_key()
                                                                                    || ev.alt_key()
                                                                                {
                                                                                    return;
                                                                                }
                                                                                ev.prevent_default();
                                                                                set_search.set(String::new());
                                                                                let _ = on_select_route.try_run(SettingsRoute::agents(Some(aid.clone())));
                                                                            }
                                                                        >
                                                                            <bdi>{lbl}</bdi>
                                                                        </a>
                                                                    }
                                                                }).collect_view()}
                                                                {(extra > 0).then(|| view! {
                                                                    <a
                                                                        href=field_href_extra
                                                                        on:click=move |ev: ev::MouseEvent| {
                                                                            if ev.button() != 0
                                                                                || ev.meta_key()
                                                                                || ev.ctrl_key()
                                                                                || ev.shift_key()
                                                                                || ev.alt_key()
                                                                            {
                                                                                return;
                                                                            }
                                                                            ev.prevent_default();
                                                                            set_search.set(String::new());
                                                                            let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                                                Some(field_id_extra.clone()),
                                                                                None,
                                                                            ));
                                                                        }
                                                                    >
                                                                        {format!("+{extra} more")}
                                                                    </a>
                                                                })}
                                                            </div>
                                                        </td>
                                                        <td class="action">
                                                            <a
                                                                class="open"
                                                                href=field_href_open
                                                                on:click=move |ev: ev::MouseEvent| {
                                                                    if ev.button() != 0
                                                                        || ev.meta_key()
                                                                        || ev.ctrl_key()
                                                                        || ev.shift_key()
                                                                        || ev.alt_key()
                                                                    {
                                                                        return;
                                                                    }
                                                                    ev.prevent_default();
                                                                    set_search.set(String::new());
                                                                    let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                                        Some(field_id.clone()),
                                                                        None,
                                                                    ));
                                                                }
                                                            >
                                                                "View access "
                                                                <Icon name=IconName::Chevron size=IconSize::Sm />
                                                            </a>
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                }.into_any()
                            } else if !groups.is_empty() {
                                view! {
                                    <p>
                                        "No matches. "
                                        <button
                                            type="button"
                                            class="btn btn-ghost btn-sm"
                                            on:click=move |_| set_search.set(String::new())
                                        >
                                            "Clear search"
                                        </button>
                                    </p>
                                }.into_any()
                            } else if !busy.get() && loaded.get() && load_error.get().is_none() {
                                view! {
                                    <p>"None of your agents have approved access to a secret."</p>
                                }.into_any()
                            } else {
                                ().into_any()
                            }
                            }}
                        </>
                    }.into_any()
                }}

                {move || confirm_revoke.get().map(|pending| view! {
                    <ConfirmModal
                        spec=pending.spec
                        busy=confirm_busy
                        on_confirm=Callback::new(execute_revoke_all)
                        on_cancel=Callback::new(move |()| set_confirm_revoke.set(None))
                    />
                })}
            </section>
        </>
    }
}
