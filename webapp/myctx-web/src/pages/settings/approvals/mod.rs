mod model;
#[cfg(test)]
mod tests;

use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_types::{AgentId, SecretFieldId};
use myctx_ui::{
    AliveGuard, ConfirmModal, EmptyState, FlashError, GenCounter, Icon, IconName, IconSize,
    InlineFilterInput, LoadingBox, SectionHead, TimerSlot, consume_spa_click,
};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::content::{ApprovalAction, ApprovalDecisionRequest};
use uuid::Uuid;

pub use self::model::*;
use crate::app::{AppOverlayState, ShellContext};
use crate::components::{SidebarExpandButton, TopbarSearchButton};
use crate::routes::{FlashMessage, SettingsRoute, SettingsTab, is_auth_redirect_error};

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
    on_flash: Callback<FlashMessage>,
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
        let timer_slot = TimerSlot::new();
        Effect::new(move || {
            let cur_now = own_now_ms.get();
            let list = own_rows.get();
            timer_slot.clear();
            let deadlines: Vec<f64> = list
                .iter()
                .filter_map(|r| r.expires_at.as_deref())
                .map(js_sys::Date::parse)
                .collect();
            if let Some(delay) = next_deadline_delay_ms(deadlines, cur_now, 10_000) {
                timer_slot.schedule(delay, move || {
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
            }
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
                    let _ =
                        on_flash.try_run(FlashMessage::err("This grant is no longer available."));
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
                    let _ = on_flash.try_run(FlashMessage::ok(msg));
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
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Unable to update secret access: {}",
                            err.message
                        )));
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
                    let _ = on_flash.try_run(FlashMessage::ok("Secret access revoked."));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            trigger_refresh();
                        }
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Unable to revoke secret access: {}",
                            err.message
                        )));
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
                            {shell.map(|s| view! {
                                <SidebarExpandButton
                                    show=s.show_rail_expand
                                    on_expand=s.on_expand_rail
                                />
                            })}
                            <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Secret access scope">
                                {move || {
                                    let cur_route = route.get();
                                    if let Some(focus_id) = cur_route.focus_approval {
                                        let cur_now = now_ms.get();
                                        let focus_title = rows
                                            .with(|rs| {
                                                rs.iter()
                                                    .find(|r| {
                                                        r.id == focus_id
                                                            && !is_expired_iso(
                                                                r.expires_at.as_deref(),
                                                                cur_now,
                                                            )
                                                    })
                                                    .map(secret_label)
                                            })
                                            .unwrap_or_else(|| "Review".to_string());
                                        view! {
                                            <>
                                                <a
                                                    class="topbar-crumb-btn"
                                                    href="/?tab=secrets"
                                                    on:click=move |ev: ev::MouseEvent| {
                                                        if !consume_spa_click(&ev) {
                                                            return;
                                                        }
                                                        set_search.set(String::new());
                                                        let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                                    }
                                                >
                                                    "Secret access"
                                                </a>
                                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                <span class="topbar-crumb-title">{focus_title}</span>
                                            </>
                                        }.into_any()
                                    } else if let Some(fid) = cur_route.field {
                                        let cur_now = now_ms.get();
                                        let crumb_label = rows
                                            .with(|rs| {
                                                rs.iter()
                                                    .find(|r| {
                                                        !is_expired_iso(r.expires_at.as_deref(), cur_now)
                                                            && r.field_id == fid
                                                    })
                                                    .map(secret_label)
                                            })
                                            .unwrap_or_else(|| "Secret".to_string());
                                        view! {
                                            <>
                                                <a
                                                    class="topbar-crumb-btn"
                                                    href="/?tab=secrets"
                                                    on:click=move |ev: ev::MouseEvent| {
                                                        if !consume_spa_click(&ev) {
                                                            return;
                                                        }
                                                        set_search.set(String::new());
                                                        let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                                    }
                                                >
                                                    "Secret access"
                                                </a>
                                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                <span class="topbar-crumb-title">{crumb_label}</span>
                                            </>
                                        }.into_any()
                                    } else {
                                        view! {
                                            <span class="topbar-title-crumb">"Secret access"</span>
                                        }.into_any()
                                    }
                                }}
                            </nav>
                        </div>

                        {shell.map(|s| view! {
                            <TopbarSearchButton on_open=s.on_open_command_palette />
                        })}

                        <div class="canvas-topbar-right">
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
                <Show when=move || {
                    !is_embedded
                        && (!is_desktop_rail() || (!is_focused() && route.get().field.is_none()))
                }>
                    <header>
                        <div class="heading-copy">
                            <h1>"Secret access"</h1>
                            {move || (!is_focused() && route.get().field.is_none()).then(|| view! {
                                <p class="subtitle">
                                    "Approve or revoke agent access to document secret fields and secret files. Manage secret values inside each document."
                                </p>
                            })}
                        </div>
                        <Show when=move || !is_desktop_rail()>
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
                </Show>

                {move || load_error.get().map(|err| view! {
                    <FlashError
                        message=err.message
                        on_retry=Callback::new(move |()| {
                            if !loading.get_untracked() && !busy.get_untracked() {
                                trigger_refresh();
                            }
                        })
                    />
                })}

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
                        return view! { <LoadingBox message="Loading access..." /> }.into_any();
                    }

                    // Focused approval review card (`?tab=secrets#approval-<uuid>`)
                    if embedded_id.is_none()
                        && cur_route.tab == SettingsTab::Secrets
                        && let Some(focus_id) = cur_route.focus_approval
                    {
                        let Some(row) = all_rows.iter().find(|r| r.id == focus_id).cloned() else {
                            let is_expired_now = expired_focus_id.get() == Some(focus_id);
                            let empty_title = if is_expired_now {
                                "Request expired"
                            } else {
                                "Request unavailable"
                            };
                            let expired_msg = if is_expired_now {
                                "This request or approval expired."
                            } else {
                                "This request expired, was already handled or belongs to another account."
                            };
                            return view! {
                                <EmptyState title=empty_title description=expired_msg>
                                    <a
                                        class="btn btn-sm"
                                        href="/?tab=secrets"
                                        on:click=move |ev: ev::MouseEvent| {
                                            if !myctx_ui::consume_spa_click(&ev) {
                                                return;
                                            }
                                            let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                        }
                                    >
                                        <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                        " All secrets"
                                    </a>
                                </EmptyState>
                            }.into_any();
                        };

                        let pending_read = row.decision.is_pending();
                        let row_id = row.id;
                        let doc_id = row.document_id;
                        let agent_id_link = access_agent_id(&row).clone();
                        let agent_href = format!("/?tab=agents&agent={}", agent_id_link.as_str());
                        let field_id_link = row.field_id.clone();
                        let field_href = format!("/?tab=secrets&field={}", field_id_link.as_str());
                        let field_id_grants = field_id_link.clone();
                        let field_href_grants = field_href.clone();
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
                        let expires_at_for_head = row.expires_at.clone();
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
                                <article class="focused approval-review-card">
                                    <div class="approval-review-head">
                                        <span class="symbol">
                                            <Icon
                                                name=if is_file { IconName::Paperclip } else { IconName::Lock }
                                                size=IconSize::Md
                                            />
                                        </span>
                                        {if pending_read && row.available {
                                            view! { <span class="status status-pending">"Approval required"</span> }.into_any()
                                        } else if pending_read {
                                            view! { <span class="status status-err">"Unavailable"</span> }.into_any()
                                        } else if row.decision == ApprovalDecision::Once {
                                            view! { <span class="status once">"One read available"</span> }.into_any()
                                        } else {
                                            view! { <span class="status">"Always allowed"</span> }.into_any()
                                        }}
                                        {move || {
                                            expires_at_for_head
                                                .as_deref()
                                                .and_then(|ts| time_left_iso(ts, now_ms.get()))
                                                .map(|left| view! {
                                                    <span class="approval-expiry-pill tabular">
                                                        {format!("{left} left")}
                                                    </span>
                                                })
                                        }}
                                    </div>

                                    <p class="approval-headline">
                                        <a
                                            class="approval-agent-link"
                                            href=agent_href
                                            on:click=move |ev: ev::MouseEvent| {
                                                if !myctx_ui::consume_spa_click(&ev) {
                                                    return;
                                                }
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
                                            view! { <code class="approval-key-chip"><bdi>{key_label}</bdi></code> }.into_any()
                                        } else {
                                            view! {
                                                <a
                                                    href=field_href
                                                    on:click=move |ev: ev::MouseEvent| {
                                                        if !myctx_ui::consume_spa_click(&ev) {
                                                            return;
                                                        }
                                                        let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                            Some(field_id_link.clone()),
                                                            None,
                                                        ));
                                                    }
                                                >
                                                    <code class="approval-key-chip"><bdi>{key_label}</bdi></code>
                                                </a>
                                            }.into_any()
                                        }}
                                    </p>

                                    <div class="approval-summary-box">
                                        <div class="approval-origin-row">
                                            <Icon name=IconName::FileText size=IconSize::Sm />
                                            {match row.title.clone() {
                                                Some(title) => {
                                                    let sp = row.space.clone();
                                                    view! {
                                                        <>
                                                            <a
                                                                class="approval-doc-link"
                                                                href=doc_href
                                                                on:click=move |ev: ev::MouseEvent| {
                                                                    if !consume_spa_click(&ev) {
                                                                        return;
                                                                    }
                                                                    let _ = on_open_doc.try_run(doc_id);
                                                                }
                                                            >
                                                                <bdi>{title}</bdi>
                                                            </a>
                                                            {sp.filter(|s| !s.trim().is_empty()).map(|s| view! {
                                                                <code class="approval-space-chip"><bdi>{s}</bdi></code>
                                                            })}
                                                        </>
                                                    }.into_any()
                                                }
                                                None => view! { <span>"Document unavailable"</span> }.into_any(),
                                            }}
                                        </div>
                                    </div>

                                    {if !row.available {
                                        view! {
                                            <div class="banner banner-warn" role="alert">
                                                "This secret is missing, changed or inaccessible."
                                            </div>
                                        }.into_any()
                                    } else if pending_read && is_file {
                                        download_href.map(|href| view! {
                                            <div class="banner">
                                                "The agent can keep a copy. "
                                                <a href=href download=file_download_name>"Download to review"</a>
                                            </div>
                                        }).into_any()
                                    } else if pending_read && is_nested {
                                        view! {
                                            <div class="banner banner-warn">
                                                "This includes all values inside the selected field."
                                            </div>
                                        }.into_any()
                                    } else {
                                        ().into_any()
                                    }}

                                    {(!pending_read && row.available).then(|| view! {
                                        <div class="approval-next-step">
                                            <span class="approval-next-icon" aria-hidden="true">
                                                <Icon name=IconName::Check size=IconSize::Sm />
                                            </span>
                                            <p>
                                                {if row.decision == ApprovalDecision::Once {
                                                    "Approved for one read. Return to your agent and reply to continue."
                                                } else {
                                                    "Always allowed for this agent on all devices using this account. Return to your agent and reply to continue."
                                                }}
                                            </p>
                                        </div>
                                    })}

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
                                                <>
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm btn-danger"
                                                        disabled=move || busy.get()
                                                        on:click=move |_| decide(row_id, ApprovalAction::Revoke)
                                                    >
                                                        "Revoke access"
                                                    </button>
                                                    <a
                                                        class="btn btn-sm btn-ghost"
                                                        href=field_href_grants
                                                        on:click=move |ev: ev::MouseEvent| {
                                                            if !myctx_ui::consume_spa_click(&ev) {
                                                                return;
                                                            }
                                                            let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                                Some(field_id_grants.clone()),
                                                                None,
                                                            ));
                                                        }
                                                    >
                                                        "View all grants"
                                                    </a>
                                                </>
                                            }.into_any()
                                        }}
                                    </div>

                                    {if pending_read && row.available && row.can_remember {
                                        view! {
                                            <small class="scope-note">
                                                {format!(
                                                    "Always allow applies to this agent on all devices using this account. It ends if you revoke it, {} changes or you lose document access.",
                                                    if is_file { "this file" } else { "this field" }
                                                )}
                                            </small>
                                        }.into_any()
                                    } else if row.decision == ApprovalDecision::Always {
                                        view! {
                                            <small class="scope-note">
                                                {format!(
                                                    "Access ends if you revoke it, {} changes or you lose document access.",
                                                    if is_file { "this file" } else { "this field" }
                                                )}
                                            </small>
                                        }.into_any()
                                    } else {
                                        ().into_any()
                                    }}

                                    <details class="disclosure approval-details">
                                        <summary>
                                            <span class="disclosure-chevron" aria-hidden="true">
                                                <Icon name=IconName::Chevron size=IconSize::Sm />
                                            </span>
                                            <span>"Details"</span>
                                        </summary>
                                        <div class="disclosure-body approval-detail-grid">
                                            {row.expires_at.clone().map(|exp| {
                                                let formatted = format_deadline_iso(&exp);
                                                view! {
                                                    <div class="approval-detail-row">
                                                        <span class="approval-detail-key">
                                                            {if pending_read { "Request expires" } else { "Access expires" }}
                                                        </span>
                                                        <span class="approval-detail-val">
                                                            <time datetime=exp>{formatted}</time>
                                                        </span>
                                                    </div>
                                                }
                                            })}
                                            {(pending_read && row.available && !row.can_remember).then(|| view! {
                                                <div class="approval-detail-note">
                                                    "Only one read is available because the provider did not identify a unique OAuth client."
                                                </div>
                                            })}
                                            {row.reported_name.clone().filter(|s| !s.trim().is_empty()).map(|rep| view! {
                                                <div class="approval-detail-row">
                                                    <span class="approval-detail-key">"Reported name"</span>
                                                    <span class="approval-detail-val"><bdi>{rep}</bdi></span>
                                                </div>
                                            })}
                                            {row.can_remember.then(|| view! {
                                                <div class="approval-detail-row">
                                                    <span class="approval-detail-key">"Client ID"</span>
                                                    <span class="approval-detail-val">
                                                        <code class="mono-wrap"><bdi>{row.client_id.clone()}</bdi></code>
                                                    </span>
                                                </div>
                                            })}
                                            <div class="approval-detail-row">
                                                <span class="approval-detail-key">"Provider"</span>
                                                <span class="approval-detail-val mono-wrap"><bdi>{row.issuer.clone()}</bdi></span>
                                            </div>
                                            {row.granted_at.clone().map(|g| {
                                                let formatted = format_deadline_iso(&g);
                                                view! {
                                                    <div class="approval-detail-row">
                                                        <span class="approval-detail-key">"Approved"</span>
                                                        <span class="approval-detail-val">
                                                            <time datetime=g>{formatted}</time>
                                                        </span>
                                                    </div>
                                                }
                                            })}
                                            <div class="approval-detail-row">
                                                <span class="approval-detail-key">"Requested"</span>
                                                <span class="approval-detail-val">
                                                    <time datetime=row.requested_at.clone()>
                                                        {format_deadline_iso(&row.requested_at)}
                                                    </time>
                                                </span>
                                            </div>
                                            {has_same_token_siblings.then(|| view! {
                                                <div class="approval-detail-link-row">
                                                    <a
                                                        href=conn_href
                                                        on:click=move |ev: ev::MouseEvent| {
                                                            if !myctx_ui::consume_spa_click(&ev) {
                                                                return;
                                                            }
                                                            let _ = on_select_route.try_run(SettingsRoute::agents_connection(
                                                                conn_agent_link.clone(),
                                                                conn_id_link.clone(),
                                                            ));
                                                        }
                                                    >
                                                        "View requests from the same token"
                                                    </a>
                                                </div>
                                            })}
                                        </div>
                                    </details>
                                </article>
                                <Show when=move || !is_desktop_rail()>
                                    <a
                                        class="back"
                                        href="/?tab=secrets"
                                        on:click=move |ev: ev::MouseEvent| {
                                            if !myctx_ui::consume_spa_click(&ev) {
                                                return;
                                            }
                                            let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                        }
                                    >
                                        <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                        " All secrets"
                                    </a>
                                </Show>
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
                                                    if !myctx_ui::consume_spa_click(&ev) {
                                                        return;
                                                    }
                                                    let _ = on_select_route.try_run(SettingsRoute::agents(aid.clone()));
                                                }
                                            >
                                                "All approvals for this agent"
                                            </a>
                                            <p>"Showing requests from the same token. Remembered approvals apply across devices on this account."</p>
                                        </>
                                    }
                                })}

                                {has_pending.then(|| render_pending_requests(pending_rows, is_embedded, on_select_route))}

                                {(!is_embedded).then(|| {
                                    let subject_row = revoke_target.clone();
                                    view! {
                                        <>
                                            <Show when=move || !is_desktop_rail()>
                                                <a
                                                    class="back"
                                                    href="/?tab=secrets"
                                                    on:click=move |ev: ev::MouseEvent| {
                                                        if !myctx_ui::consume_spa_click(&ev) {
                                                            return;
                                                        }
                                                        set_search.set(String::new());
                                                        let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                                    }
                                                >
                                                    <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                    " All secrets"
                                                </a>
                                            </Show>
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
                                                                                    if !myctx_ui::consume_spa_click(&ev) {
                                                                                        return;
                                                                                    }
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
                                                    <EmptyState title="None of your agents have access to this secret.">
                                                        <a
                                                            class="btn btn-sm"
                                                            href="/?tab=secrets"
                                                            on:click=move |ev: ev::MouseEvent| {
                                                                if !myctx_ui::consume_spa_click(&ev) {
                                                                    return;
                                                                }
                                                                set_search.set(String::new());
                                                                let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                                            }
                                                        >
                                                            <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                            " All secrets"
                                                        </a>
                                                    </EmptyState>
                                                }.into_any(),
                                            }}
                                        </>
                                    }
                                })}

                                {(is_embedded && scoped_rows.is_empty() && !busy.get() && load_error.get().is_none()).then(|| view! {
                                    <EmptyState title="No secret approvals or pending requests." />
                                })}

                                {(active_count > 0).then(|| {
                                    let active_grants_store = StoredValue::new(active_grants);
                                    let disambiguate_store = StoredValue::new(disambiguate_source);
                                    let revoke_all_store = StoredValue::new(
                                        can_revoke_all
                                            .then_some(revoke_target)
                                            .flatten()
                                            .map(|target| (target, revoke_ids)),
                                    );
                                    let has_revoke_all = revoke_all_store.with_value(Option::is_some);
                                    let visible_grants = Memo::new(move |_| {
                                        let query = search.get();
                                        active_grants_store.with_value(|grants| {
                                            grants
                                                .iter()
                                                .filter(|r| approval_matches_query(r, &query))
                                                .cloned()
                                                .collect::<Vec<_>>()
                                        })
                                    });
                                    let has_visible_grants =
                                        Memo::new(move |_| !visible_grants.with(Vec::is_empty));

                                    view! {
                                    <>
                                        <Show when=move || { is_embedded || active_count > 1 || has_pending || !search.get().is_empty() }>
                                            <div class="section-block approval-grants-head">
                                                <SectionHead title=if is_embedded { "Approved secrets" } else { "Your agents with access" }>
                                                    <div class="section-head-actions approval-grants-actions">
                                                        <Show when=move || { active_count > 1 || !search.get().is_empty() }>
                                                            {
                                                                let placeholder = if is_embedded { "Filter secrets..." } else { "Filter agents..." };
                                                                let aria = if is_embedded { "Filter secrets" } else { "Filter agents" };
                                                                view! {
                                                                    <InlineFilterInput
                                                                        value=Signal::derive(move || search.get())
                                                                        placeholder=Signal::derive(move || placeholder.to_string())
                                                                        aria_label=Signal::derive(move || aria.to_string())
                                                                        wrap_class="collection-search-wrap approval-filter-wrap"
                                                                        on_input=Callback::new(move |val| set_search.set(val))
                                                                        on_clear=Callback::new(move |()| set_search.set(String::new()))
                                                                    />
                                                                }
                                                            }
                                                        </Show>
                                                        {has_revoke_all.then(|| view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm btn-danger"
                                                                disabled=move || busy.get()
                                                                on:click=move |_| {
                                                                    let Some((first, ids)) = revoke_all_store.get_value() else {
                                                                        return;
                                                                    };
                                                                    let q = search.get_untracked();
                                                                    let vis = active_grants_store.with_value(|grants| {
                                                                        grants
                                                                            .iter()
                                                                            .filter(|r| approval_matches_query(r, &q))
                                                                            .count()
                                                                    });
                                                                    let (action, spec) = build_revoke_all_spec(
                                                                        is_embedded,
                                                                        has_connection,
                                                                        &first,
                                                                        active_count,
                                                                        vis,
                                                                    );
                                                                    open_revoke_all(PendingRevokeAll {
                                                                        spec,
                                                                        target_id: first.id,
                                                                        action,
                                                                        expected_ids: ids,
                                                                    });
                                                                }
                                                            >
                                                                "Revoke all"
                                                            </button>
                                                        })}
                                                    </div>
                                                </SectionHead>
                                            </div>
                                        </Show>

                                        <Show
                                            when=move || has_visible_grants.get()
                                            fallback=move || view! {
                                                <EmptyState title="No matches.">
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost btn-sm"
                                                        on:click=move |_| set_search.set(String::new())
                                                    >
                                                        "Clear search"
                                                    </button>
                                                </EmptyState>
                                            }
                                        >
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
                                                    <For
                                                        each=move || visible_grants.get()
                                                        key=|g| (g.id, g.decision, g.expires_at.clone(), g.available)
                                                        children=move |g| {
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
                                                                && disambiguate_store.with_value(|src| {
                                                                    src.iter().any(|(aid, lbl)| {
                                                                        aid != &g.agent_id && lbl == &ag_label
                                                                    })
                                                                }))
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
                                                                                if !myctx_ui::consume_spa_click(&ev) {
                                                                                    return;
                                                                                }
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
                                                                                                if !myctx_ui::consume_spa_click(&ev) {
                                                                                                    return;
                                                                                                }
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
                                                                                if !myctx_ui::consume_spa_click(&ev) {
                                                                                    return;
                                                                                }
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
                                                        }
                                                    />
                                                </tbody>
                                            </table>
                                        </Show>
                                    </>
                                }})}
                            </>
                        }.into_any();
                    }

                    // Top-level Secrets directory (`?tab=secrets`)
                    let groups = group_approvals_by_field(&scoped_rows);
                    let has_groups = !groups.is_empty();
                    let groups_store = StoredValue::new(groups);
                    let matched_groups = Memo::new(move |_| {
                        let query = search.get();
                        groups_store.with_value(|gs| {
                            gs.iter()
                                .filter(|g| g.rows.iter().any(|r| approval_matches_query(r, &query)))
                                .cloned()
                                .collect::<Vec<ApprovalGroup<SecretFieldId>>>()
                        })
                    });
                    let has_matched_groups =
                        Memo::new(move |_| !matched_groups.with(Vec::is_empty));

                    view! {
                        <>
                            {(!pending_rows.is_empty()).then(|| {
                                render_pending_requests(pending_rows, false, on_select_route)
                            })}

                            <div class="section-block">
                                <SectionHead title="Secrets shared with your agents">
                                    <Show when=move || has_groups || !search.get().is_empty()>
                                        <div class="section-head-actions">
                                            <InlineFilterInput
                                                value=Signal::derive(move || search.get())
                                                placeholder=Signal::derive(move || "Filter shared secrets...".to_string())
                                                aria_label=Signal::derive(move || "Filter shared secrets".to_string())
                                                wrap_class="collection-search-wrap approval-filter-wrap"
                                                on_input=Callback::new(move |val| set_search.set(val))
                                                on_clear=Callback::new(move |()| set_search.set(String::new()))
                                            />
                                        </div>
                                    </Show>
                                </SectionHead>

                                <Show
                                    when=move || has_matched_groups.get()
                                    fallback=move || {
                                        if has_groups {
                                            view! {
                                                <EmptyState title="No matches.">
                                                    <button
                                                        type="button"
                                                        class="btn btn-ghost btn-sm"
                                                        on:click=move |_| set_search.set(String::new())
                                                    >
                                                        "Clear search"
                                                    </button>
                                                </EmptyState>
                                            }.into_any()
                                        } else if !busy.get() && loaded.get() && load_error.get().is_none() {
                                            view! {
                                                <EmptyState title="None of your agents have approved access to a secret." />
                                            }.into_any()
                                        } else {
                                            ().into_any()
                                        }
                                    }
                                >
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
                                        <For
                                            each=move || matched_groups.get()
                                            key=|g| (
                                                g.id.clone(),
                                                g.label.clone(),
                                                g.first.title.clone(),
                                                g.first.space.clone(),
                                                g.first.file_id.is_some(),
                                                g.granted,
                                                g.pending,
                                                g.related.len(),
                                                g.related
                                                    .iter()
                                                    .take(3)
                                                    .map(|r| (access_agent_id(r).clone(), agent_label(r)))
                                                    .collect::<Vec<_>>(),
                                            )
                                            children=move |g| {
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
                                                                    if !myctx_ui::consume_spa_click(&ev) {
                                                                        return;
                                                                    }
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
                                                                                if !myctx_ui::consume_spa_click(&ev) {
                                                                                    return;
                                                                                }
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
                                                                                if !myctx_ui::consume_spa_click(&ev) {
                                                                                    return;
                                                                                }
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
                                                                            if !myctx_ui::consume_spa_click(&ev) {
                                                                                return;
                                                                            }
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
                                                                    if !myctx_ui::consume_spa_click(&ev) {
                                                                        return;
                                                                    }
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
                                            }
                                        />
                                    </tbody>
                                </table>
                                </Show>
                            </div>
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

fn render_pending_requests(
    pending_rows: Vec<SecretApprovalView>,
    is_embedded: bool,
    on_select_route: Callback<SettingsRoute>,
) -> impl IntoView {
    view! {
        <div class="section-block">
            <SectionHead title="Pending requests" />
            <div class="approval-request-list">
                {pending_rows
                    .into_iter()
                    .map(|r| {
                        let rid = r.id;
                        let href = format!("/?tab=secrets#approval-{rid}");
                        let ag = agent_label(&r);
                        let sec = secret_label(&r);
                        let title = r
                            .title
                            .unwrap_or_else(|| "Unavailable document".to_string());
                        view! {
                            <a
                                class="request"
                                href=href
                                on:click=move |ev: ev::MouseEvent| {
                                    if !myctx_ui::consume_spa_click(&ev) {
                                        return;
                                    }
                                    let _ = on_select_route
                                        .try_run(SettingsRoute::secrets(None, Some(rid)));
                                }
                            >
                                <span class="approval-request-dot" aria-hidden="true"></span>
                                <span class="approval-request-body">
                                    {(!is_embedded).then(|| view! {
                                        <span class="approval-request-agent"><bdi>{ag}</bdi></span>
                                    })}
                                    <code class="approval-key-chip"><bdi>{sec}</bdi></code>
                                    <span class="approval-request-doc"><bdi>{title}</bdi></span>
                                </span>
                                <span class="approval-request-cta">
                                    "Review "
                                    <Icon name=IconName::Chevron size=IconSize::Sm />
                                </span>
                            </a>
                        }
                    })
                    .collect_view()}
            </div>
        </div>
    }
}
