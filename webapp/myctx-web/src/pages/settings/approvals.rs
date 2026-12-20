use std::collections::HashMap;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter};
use myctx_wire::agents::SecretApprovalView;
use myctx_wire::content::ApprovalDecisionRequest;
use uuid::Uuid;

use crate::app::AppOverlayState;
use crate::routes::{SettingsRoute, SettingsTab};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalGroup {
    pub id: String,
    pub label: String,
    pub first: SecretApprovalView,
    pub rows: Vec<SecretApprovalView>,
    pub pending: usize,
    pub granted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingRevokeAll {
    spec: ConfirmDialogSpec,
    target_id: Uuid,
    action: &'static str,
    expected_ids: Vec<Uuid>,
}

pub fn access_agent_id(row: &SecretApprovalView) -> &str {
    row.access_agent_id.as_deref().unwrap_or(&row.agent_id)
}

pub fn mapped_reported_name(row: &SecretApprovalView) -> Option<&str> {
    let raw = row.reported_name.as_deref()?;
    match raw.to_ascii_lowercase().as_str() {
        "pi" => Some("Pi"),
        "codex-mcp-client" => Some("Codex"),
        _ => Some(raw),
    }
}

pub fn agent_label(row: &SecretApprovalView) -> String {
    if let Some(custom) = row.custom_name.as_deref().filter(|s| !s.is_empty()) {
        return custom.to_string();
    }
    if let Some(default_name) = row.default_name.as_deref().filter(|s| !s.is_empty()) {
        return default_name.to_string();
    }
    if let Some(reported) = mapped_reported_name(row).filter(|s| !s.is_empty()) {
        return reported.to_string();
    }
    if row.client_id == "external-as" {
        return "Unknown app".to_string();
    }
    if row.client_id.starts_with("dyn$") {
        return "Registered app".to_string();
    }
    row.client_id.clone()
}

pub fn field_label(key: &str) -> String {
    let simple = !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if simple {
        key.to_string()
    } else {
        serde_json::to_string(key).unwrap_or_else(|_| key.to_string())
    }
}

pub fn secret_label(row: &SecretApprovalView) -> String {
    if row.file_id.is_some() {
        format!("File: {}", field_label(&row.key))
    } else {
        field_label(&row.key)
    }
}

pub fn approval_matches_query(row: &SecretApprovalView, raw_query: &str) -> bool {
    let query = raw_query.trim().to_ascii_lowercase();
    if query.is_empty() {
        return true;
    }
    let label = agent_label(row).to_ascii_lowercase();
    let doc_id = row.document_id.to_string();
    let candidates = [
        row.title.as_deref(),
        row.space.as_deref(),
        Some(row.key.as_str()),
        Some(row.issuer.as_str()),
        row.reported_name.as_deref(),
        Some(row.client_id.as_str()),
        row.default_name.as_deref(),
        Some(label.as_str()),
        Some(doc_id.as_str()),
    ];
    candidates
        .into_iter()
        .flatten()
        .any(|v| v.to_ascii_lowercase().contains(&query))
}

pub fn group_approvals(rows: &[SecretApprovalView], by_agent: bool) -> Vec<ApprovalGroup> {
    let mut order: Vec<String> = Vec::new();
    let mut buckets: HashMap<String, Vec<SecretApprovalView>> = HashMap::new();
    for row in rows {
        if !by_agent && row.decision == "pending" {
            continue;
        }
        let key = if by_agent {
            access_agent_id(row).to_string()
        } else {
            row.field_id.clone()
        };
        if !buckets.contains_key(&key) {
            order.push(key.clone());
        }
        buckets.entry(key).or_default().push(row.clone());
    }

    let mut groups = Vec::with_capacity(order.len());
    for id in order {
        let Some(members) = buckets.remove(&id) else {
            continue;
        };
        let Some(first) = members.first().cloned() else {
            continue;
        };
        let pending = members.iter().filter(|r| r.decision == "pending").count();
        let granted = members.len().saturating_sub(pending);
        let label = if by_agent {
            agent_label(&first)
        } else {
            secret_label(&first)
        };
        groups.push(ApprovalGroup {
            id,
            label,
            first,
            rows: members,
            pending,
            granted,
        });
    }
    groups
}

/// Round up the smallest displayed unit so remaining access time is never understated.
pub fn format_time_left_ms(remaining_ms: f64) -> Option<String> {
    if !remaining_ms.is_finite() || remaining_ms <= 0.0 {
        return None;
    }
    if remaining_ms < 60_000.0 {
        return Some("less than a minute".to_string());
    }
    let minutes = (remaining_ms / 60_000.0).ceil() as u64;
    if minutes < 60 {
        let unit = if minutes == 1 { "minute" } else { "minutes" };
        return Some(format!("{minutes} {unit}"));
    }
    if minutes < 1_440 {
        let hours = minutes / 60;
        let rem = minutes % 60;
        let unit = if hours == 1 { "hour" } else { "hours" };
        if rem > 0 {
            return Some(format!("{hours} {unit} {rem} min"));
        }
        return Some(format!("{hours} {unit}"));
    }
    let hours = minutes.div_ceil(60);
    let days = hours / 24;
    let rem = hours % 24;
    let unit = if days == 1 { "day" } else { "days" };
    if rem > 0 {
        Some(format!("{days} {unit} {rem} hr"))
    } else {
        Some(format!("{days} {unit}"))
    }
}

fn time_left_iso(expires_at: &str, now_ms: f64) -> Option<String> {
    let target_ms = js_sys::Date::parse(expires_at);
    format_time_left_ms(target_ms - now_ms)
}

fn is_expired_iso(expires_at: Option<&str>, now_ms: f64) -> bool {
    let Some(ts) = expires_at else {
        return false;
    };
    let target_ms = js_sys::Date::parse(ts);
    target_ms.is_finite() && target_ms <= now_ms
}

#[component]
pub fn SecretApprovalsView(
    api: ConsoleApi,
    route: Signal<SettingsRoute>,
    embedded_agent_id: Option<String>,
    on_select_route: Callback<SettingsRoute>,
    on_open_doc: Callback<Uuid>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let load_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let overlay_state = use_context::<AppOverlayState>();
    let embedded_store = StoredValue::new(embedded_agent_id);

    let (rows, set_rows) = signal(Vec::<SecretApprovalView>::new());
    let (loaded, set_loaded) = signal(false);
    let (loading, set_loading) = signal(true);
    let (load_error, set_load_error) = signal(Option::<ApiClientError>::None);
    let (busy, set_busy) = signal(false);
    let (search, set_search) = signal(String::new());
    let (confirm_revoke, set_confirm_revoke) = signal(Option::<PendingRevokeAll>::None);

    let is_embedded = embedded_store.try_get_value().flatten().is_some();

    let load_approvals = move || {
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
        let call = client.secret_approvals(None);
        spawn_local(async move {
            let res = call.await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(list) => {
                    let _ = set_load_error.try_set(None);
                    let _ = set_rows.try_set(list);
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_load_error.try_set(Some(err));
                    }
                }
            }
            let _ = set_loaded.try_set(true);
            let _ = set_loading.try_set(false);
        });
    };

    Effect::new(move || {
        load_approvals();
    });

    let decide = move |row_id: Uuid, action: &'static str| {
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
                action: action.to_string(),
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
                        "deny" => "Secret request denied.",
                        "revoke" => "Secret access revoked.",
                        _ => "Approved. Go back to the chat and retry the request.",
                    };
                    on_flash(msg.to_string());
                    if alive_tok.load(Ordering::Acquire) {
                        load_approvals();
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_approvals();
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
        set_confirm_revoke.set(None);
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
                action: pending.action.to_string(),
                expected_ids: Some(pending.expected_ids),
            },
        );
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_busy.try_set(false);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = set_search.try_set(String::new());
                        load_approvals();
                    }
                    on_flash("Secret access revoked.".to_string());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_approvals();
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

    let confirm_busy = Signal::derive(|| false);

    view! {
        <div>
            {(!is_embedded).then(|| view! {
                <div class="sheet-header">
                    <div>
                        <h2 style="margin:0;">"Secret access"</h2>
                        <div class="muted">"Approve or revoke agent access to document secret fields and secret files."</div>
                    </div>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get() || busy.get()
                        on:click=move |_| load_approvals()
                    >
                        {move || if loading.get() { "Refreshing..." } else { "Refresh" }}
                    </button>
                </div>
            })}

            {move || load_error.get().map(|err| view! {
                <div class="banner banner-err">
                    <span>{format!("Unable to load secret access: {}", err.message)}</span>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get()
                        on:click=move |_| load_approvals()
                    >
                        "Retry"
                    </button>
                </div>
            })}

            {move || {
                let cur_route = route.get();
                let embedded_id = embedded_store.try_get_value().flatten();
                let now_ms = js_sys::Date::now();
                let all_rows: Vec<SecretApprovalView> = rows
                    .get()
                    .into_iter()
                    .filter(|r| !is_expired_iso(r.expires_at.as_deref(), now_ms))
                    .collect();
                let connection_filter = cur_route.connection.as_deref();
                let scoped_rows: Vec<SecretApprovalView> = match embedded_id.as_deref() {
                    Some(agent_id) => all_rows
                        .into_iter()
                        .filter(|r| access_agent_id(r) == agent_id || r.agent_id == agent_id)
                        .filter(|r| {
                            connection_filter.is_none_or(|conn| r.connection_id == conn)
                        })
                        .collect(),
                    None => all_rows,
                };

                if !loaded.get() && scoped_rows.is_empty() {
                    return view! { <p class="muted">"Loading secret access..."</p> }.into_any();
                }

                // Focused approval review card (`?tab=secrets&approval=<uuid>` or `#approval-<uuid>`)
                if embedded_id.is_none()
                    && cur_route.tab == SettingsTab::Secrets
                    && let Some(focus_id) = cur_route.focus_approval
                {
                    let Some(row) = scoped_rows.into_iter().find(|r| r.id == focus_id) else {
                        return view! {
                            <div class="section-card">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    style="margin-bottom:10px;"
                                    on:click=move |_| {
                                        let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                    }
                                >
                                    "All secret access"
                                </button>
                                <p class="muted">"This request expired, was already handled, or belongs to another account."</p>
                            </div>
                        }.into_any();
                    };

                    let pending_read = row.decision == "pending";
                    let row_id = row.id;
                    let doc_id = row.document_id;
                    let agent_id_link = access_agent_id(&row).to_string();
                    let label = agent_label(&row);
                    let key_label = field_label(&row.key);
                    let remaining = row
                        .expires_at
                        .as_deref()
                        .and_then(|ts| time_left_iso(ts, now_ms));
                    let download_href = row
                        .file_id
                        .map(|fid| build_file_download_url(fid, false, None));
                    let file_download_name = row.key.clone();
                    let is_nested = row.nested.unwrap_or(false);

                    return view! {
                        <div class="section-card">
                            <div class="filter-bar" style="margin-bottom:12px;">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| {
                                        let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                    }
                                >
                                    "All secret access"
                                </button>
                                {(!pending_read).then(|| view! {
                                    <span class="badge">
                                        {if row.decision == "once" { "One read available" } else { "Always allowed" }}
                                    </span>
                                })}
                            </div>

                            <p style="margin-top:0;">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    style="margin-right:6px;"
                                    on:click=move |_| {
                                        let _ = on_select_route.try_run(SettingsRoute::agents(Some(agent_id_link.clone())));
                                    }
                                >
                                    {label}
                                </button>
                                {if row.file_id.is_some() {
                                    if pending_read { " wants to download " } else { " can download " }
                                } else if pending_read {
                                    " wants to read "
                                } else {
                                    " can read "
                                }}
                                <code class="mono">{key_label}</code>
                            </p>

                            <div class="muted" style="margin-bottom:12px;font-size:13px;">
                                {match row.title.clone() {
                                    Some(title) => view! {
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| {
                                                let _ = on_open_doc.try_run(doc_id);
                                            }
                                        >
                                            {format!(
                                                "{title}{}",
                                                row.space.as_deref().map(|s| format!(" / {s}")).unwrap_or_default()
                                            )}
                                        </button>
                                    }.into_any(),
                                    None => view! { <span>"Document unavailable"</span> }.into_any(),
                                }}
                                {remaining.map(|left| view! {
                                    <span style="margin-left:8px;">{format!("{left} left")}</span>
                                })}
                            </div>

                            {(!row.available).then(|| view! {
                                <div class="banner banner-warn">
                                    <span>"This secret is missing, changed, or inaccessible."</span>
                                </div>
                            })}

                            {(pending_read && row.available).then(|| download_href.map(|href| view! {
                                <p class="muted" style="font-size:13px;">
                                    "The agent can keep a copy. "
                                    <a href=href download=file_download_name>"Download to review"</a>
                                </p>
                            }))}

                            {(pending_read && row.available && is_nested).then(|| view! {
                                <div class="banner banner-warn">
                                    <span>"This includes all nested values inside the selected field."</span>
                                </div>
                            })}

                            <div class="pill-group" style="margin-top:12px;">
                                {if pending_read {
                                    view! {
                                        <>
                                            {row.available.then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-primary btn-sm"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| decide(row_id, "once")
                                                >
                                                    "Allow once"
                                                </button>
                                            })}
                                            {(row.available && row.can_remember).then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| decide(row_id, "always")
                                                >
                                                    "Always allow"
                                                </button>
                                            })}
                                            <button
                                                type="button"
                                                class="btn btn-sm btn-danger"
                                                disabled=move || busy.get()
                                                on:click=move |_| decide(row_id, "deny")
                                            >
                                                "Deny"
                                            </button>
                                        </>
                                    }.into_any()
                                } else {
                                    view! {
                                        <button
                                            type="button"
                                            class="btn btn-sm btn-danger"
                                            disabled=move || busy.get()
                                            on:click=move |_| decide(row_id, "revoke")
                                        >
                                            "Revoke access"
                                        </button>
                                    }.into_any()
                                }}
                            </div>

                            {(row.decision == "always" || (pending_read && row.available && row.can_remember)).then(|| view! {
                                <p class="muted" style="margin-top:10px;font-size:12px;">
                                    "Always allow applies to this agent across devices on this account. It ends if you revoke it, the secret changes, or you lose document access."
                                </p>
                            })}
                        </div>
                    }.into_any();
                }

                let pending_rows: Vec<SecretApprovalView> = scoped_rows
                    .iter()
                    .filter(|r| r.decision == "pending")
                    .cloned()
                    .collect();

                let selected_field = if embedded_id.is_none() {
                    cur_route.selected.clone()
                } else {
                    None
                };

                // Embedded agent secret list OR selected secret field grants detail
                if embedded_id.is_some() || selected_field.is_some() {
                    let active_grants: Vec<SecretApprovalView> = scoped_rows
                        .iter()
                        .filter(|r| r.decision != "pending")
                        .filter(|r| {
                            selected_field
                                .as_deref()
                                .is_none_or(|fid| r.field_id == fid)
                        })
                        .cloned()
                        .collect();
                    let query = search.get();
                    let visible_grants: Vec<SecretApprovalView> = active_grants
                        .iter()
                        .filter(|r| approval_matches_query(r, &query))
                        .cloned()
                        .collect();
                    let same_agent = active_grants
                        .first()
                        .is_none_or(|first| active_grants.iter().all(|r| r.agent_id == first.agent_id));
                    let can_revoke_all = active_grants.len() > 1 && (embedded_id.is_none() || same_agent);
                    let revoke_target = active_grants.first().cloned();
                    let revoke_ids: Vec<Uuid> = active_grants.iter().map(|r| r.id).collect();
                    let hidden_count = active_grants.len().saturating_sub(visible_grants.len());
                    let revoke_action = if embedded_id.is_some() {
                        if connection_filter.is_some() {
                            "revoke_connection"
                        } else {
                            "revoke_agent"
                        }
                    } else {
                        "revoke_field"
                    };

                    return view! {
                        <div>
                            {(!is_embedded).then(|| view! {
                                <div class="filter-bar">
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| {
                                            set_search.set(String::new());
                                            let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                        }
                                    >
                                        "All secrets"
                                    </button>
                                </div>
                            })}

                            {(!pending_rows.is_empty()).then(|| view! {
                                <section class="section-card" aria-label="Pending secret requests">
                                    <h3 style="margin-top:0;">{format!("Pending requests ({})", pending_rows.len())}</h3>
                                    {pending_rows.into_iter().map(|r| {
                                        let rid = r.id;
                                        let summary = format!(
                                            "{} - {} - {}",
                                            agent_label(&r),
                                            secret_label(&r),
                                            r.title.as_deref().unwrap_or("Unavailable document")
                                        );
                                        view! {
                                            <div class="list-row">
                                                <span>{summary}</span>
                                                <button
                                                    type="button"
                                                    class="btn btn-primary btn-sm"
                                                    on:click=move |_| {
                                                        let _ = on_select_route.try_run(SettingsRoute::secrets(None, Some(rid)));
                                                    }
                                                >
                                                    "Review"
                                                </button>
                                            </div>
                                        }
                                    }).collect_view()}
                                </section>
                            })}

                            <section class="section-card" aria-label="Approved secret grants">
                                <div class="filter-bar">
                                    <h3 style="margin:0;">
                                        {if is_embedded {
                                            format!("Approved secret access ({})", active_grants.len())
                                        } else {
                                            revoke_target
                                                .as_ref()
                                                .map(secret_label)
                                                .unwrap_or_else(|| "Secret access".to_string())
                                        }}
                                    </h3>
                                    <div class="pill-group">
                                        {(active_grants.len() > 1 || !query.is_empty()).then(|| view! {
                                            <input
                                                type="search"
                                                class="text-input"
                                                placeholder=if is_embedded { "Filter secrets..." } else { "Filter agents..." }
                                                prop:value=move || search.get()
                                                on:input=move |ev| set_search.set(event_target_value(&ev))
                                            />
                                        })}
                                        {(can_revoke_all && revoke_target.is_some()).then(|| {
                                            let target = revoke_target.clone();
                                            let ids = revoke_ids.clone();
                                            let count = ids.len();
                                            view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm btn-danger"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| {
                                                        let Some(ref first) = target else { return; };
                                                        let hidden_note = if hidden_count > 0 {
                                                            format!(" This includes {hidden_count} hidden by search.")
                                                        } else {
                                                            String::new()
                                                        };
                                                        let title = if is_embedded {
                                                            format!("Revoke all secret access for {}?", agent_label(first))
                                                        } else {
                                                            format!("Stop sharing {}?", secret_label(first))
                                                        };
                                                        open_revoke_all(PendingRevokeAll {
                                                            spec: ConfirmDialogSpec {
                                                                title,
                                                                body: format!(
                                                                    "Remove {count} secret grants.{hidden_note} Pending requests stay unchanged."
                                                                ),
                                                                confirm_label: "Revoke all".to_string(),
                                                                danger: true,
                                                            },
                                                            target_id: first.id,
                                                            action: revoke_action,
                                                            expected_ids: ids.clone(),
                                                        });
                                                    }
                                                >
                                                    "Revoke all"
                                                </button>
                                            }
                                        })}
                                    </div>
                                </div>

                                {if visible_grants.is_empty() {
                                    view! {
                                        <p class="muted">
                                            {if active_grants.is_empty() {
                                                "No approved secret grants."
                                            } else {
                                                "No matching grants."
                                            }}
                                        </p>
                                    }.into_any()
                                } else {
                                    view! {
                                        <div>
                                            {visible_grants.into_iter().map(|g| {
                                                let gid = g.id;
                                                let doc_id = g.document_id;
                                                let agent_id_link = access_agent_id(&g).to_string();
                                                let left = g
                                                    .expires_at
                                                    .as_deref()
                                                    .and_then(|ts| time_left_iso(ts, now_ms));
                                                let has_title = g.title.is_some();
                                                let doc_title = g
                                                    .title
                                                    .clone()
                                                    .unwrap_or_else(|| "Unavailable document".to_string());
                                                let sec_label = secret_label(&g);
                                                let ag_label = agent_label(&g);
                                                let is_once = g.decision == "once";
                                                let is_available = g.available;
                                                view! {
                                                    <div class="list-row">
                                                        <div>
                                                            <div class="pill-group" style="align-items:center;">
                                                                {if is_embedded {
                                                                    view! { <strong class="mono">{sec_label}</strong> }.into_any()
                                                                } else {
                                                                    view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm"
                                                                            on:click=move |_| {
                                                                                let _ = on_select_route.try_run(SettingsRoute::agents(Some(agent_id_link.clone())));
                                                                            }
                                                                        >
                                                                            {ag_label}
                                                                        </button>
                                                                    }.into_any()
                                                                }}
                                                                <span class="badge">
                                                                    {if is_once { "Once" } else { "Always" }}
                                                                </span>
                                                                {(!is_available).then(|| view! {
                                                                    <span class="badge badge-warn">"Unavailable"</span>
                                                                })}
                                                            </div>
                                                            <div class="muted" style="font-size:12px;">
                                                                {doc_title}
                                                                {left.map(|l| format!(" - {l} left")).unwrap_or_default()}
                                                            </div>
                                                        </div>
                                                        <div class="pill-group">
                                                            {has_title.then(|| view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| {
                                                                        let _ = on_open_doc.try_run(doc_id);
                                                                    }
                                                                >
                                                                    "Open doc"
                                                                </button>
                                                            })}
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm btn-danger"
                                                                disabled=move || busy.get()
                                                                on:click=move |_| decide(gid, "revoke")
                                                            >
                                                                "Revoke"
                                                            </button>
                                                        </div>
                                                    </div>
                                                }
                                            }).collect_view()}
                                        </div>
                                    }.into_any()
                                }}
                            </section>
                        </div>
                    }.into_any();
                }

                // Top-level Secrets directory (`?tab=secrets`)
                let groups = group_approvals(&scoped_rows, false);
                let query = search.get();
                let matched_groups: Vec<ApprovalGroup> = groups
                    .iter()
                    .filter(|g| g.rows.iter().any(|r| approval_matches_query(r, &query)))
                    .cloned()
                    .collect();

                view! {
                    <div>
                        {(!pending_rows.is_empty()).then(|| view! {
                            <section class="section-card" aria-label="Pending secret requests">
                                <h3 style="margin-top:0;">{format!("Pending requests ({})", pending_rows.len())}</h3>
                                {pending_rows.into_iter().map(|r| {
                                    let rid = r.id;
                                    let summary = format!(
                                        "{} - {} - {}",
                                        agent_label(&r),
                                        secret_label(&r),
                                        r.title.as_deref().unwrap_or("Unavailable document")
                                    );
                                    view! {
                                        <div class="list-row">
                                            <span>{summary}</span>
                                            <button
                                                type="button"
                                                class="btn btn-primary btn-sm"
                                                on:click=move |_| {
                                                    let _ = on_select_route.try_run(SettingsRoute::secrets(None, Some(rid)));
                                                }
                                            >
                                                "Review"
                                            </button>
                                        </div>
                                    }
                                }).collect_view()}
                            </section>
                        })}

                        <section class="section-card" aria-label="Secrets shared with agents">
                            <div class="filter-bar">
                                <h3 style="margin:0;">"Secrets shared with your agents"</h3>
                                {(!groups.is_empty()).then(|| view! {
                                    <input
                                        type="search"
                                        class="text-input"
                                        placeholder="Filter shared secrets..."
                                        aria-label="Filter shared secrets"
                                        prop:value=move || search.get()
                                        on:input=move |ev| set_search.set(event_target_value(&ev))
                                    />
                                })}
                            </div>

                            {if matched_groups.is_empty() {
                                view! {
                                    <p class="muted">
                                        {if groups.is_empty() {
                                            "None of your agents have approved access to a secret."
                                        } else {
                                            "No matching secrets."
                                        }}
                                    </p>
                                }.into_any()
                            } else {
                                view! {
                                    <div class="table-card">
                                        <table>
                                            <thead>
                                                <tr>
                                                    <th>"Secret"</th>
                                                    <th>"Document"</th>
                                                    <th>"Agents"</th>
                                                    <th>"Actions"</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {matched_groups.into_iter().map(|group| {
                                                    let field_id = group.id.clone();
                                                    let doc_id = group.first.document_id;
                                                    let doc_title = group.first.title.clone();
                                                    let agents_count = group.granted;
                                                    view! {
                                                        <tr>
                                                            <td class="mono"><strong>{group.label}</strong></td>
                                                            <td>
                                                                {match doc_title {
                                                                    Some(title) => view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm"
                                                                            on:click=move |_| {
                                                                                let _ = on_open_doc.try_run(doc_id);
                                                                            }
                                                                        >
                                                                            {title}
                                                                        </button>
                                                                    }.into_any(),
                                                                    None => view! { <span class="muted">"Unavailable"</span> }.into_any(),
                                                                }}
                                                            </td>
                                                            <td class="muted">{format!("{agents_count} granted")}</td>
                                                            <td>
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| {
                                                                        set_search.set(String::new());
                                                                        let _ = on_select_route.try_run(SettingsRoute::secrets(Some(field_id.clone()), None));
                                                                    }
                                                                >
                                                                    "View access"
                                                                </button>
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
            }}

            {move || confirm_revoke.get().map(|pending| view! {
                <ConfirmModal
                    spec=pending.spec
                    busy=confirm_busy
                    on_confirm=Callback::new(execute_revoke_all)
                    on_cancel=Callback::new(move |()| set_confirm_revoke.set(None))
                />
            })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_approval(decision: &str, key: &str, agent_id: &str) -> SecretApprovalView {
        SecretApprovalView {
            id: Uuid::now_v7(),
            document_id: Uuid::from_u128(10),
            title: Some("Bank Login".to_string()),
            space: Some("personal".to_string()),
            key: key.to_string(),
            file_id: None,
            issuer: "https://idp.example.com".to_string(),
            client_id: "dyn$abc".to_string(),
            connection_id: "conn-1".to_string(),
            agent_id: agent_id.to_string(),
            access_agent_id: None,
            default_name: None,
            custom_name: None,
            reported_name: Some("codex-mcp-client".to_string()),
            field_id: format!("field-{key}"),
            can_remember: true,
            decision: decision.to_string(),
            requested_at: "2026-12-20T00:00:00Z".to_string(),
            granted_at: (decision != "pending").then(|| "2026-12-20T00:01:00Z".to_string()),
            expires_at: None,
            available: true,
            nested: Some(false),
        }
    }

    #[test]
    fn formats_agent_and_field_labels_and_groups_approvals() {
        let mut r1 = sample_approval("always", "api_key", "agent-1");
        assert_eq!(agent_label(&r1), "Codex");
        r1.custom_name = Some("Work Laptop".to_string());
        assert_eq!(agent_label(&r1), "Work Laptop");

        let mut r2 = sample_approval("pending", "pin code", "agent-2");
        r2.reported_name = None;
        assert_eq!(agent_label(&r2), "Registered app");
        assert_eq!(field_label("api_key"), "api_key");
        assert_eq!(field_label("pin code"), "\"pin code\"");
        r2.file_id = Some(Uuid::from_u128(5));
        assert_eq!(secret_label(&r2), "File: \"pin code\"");

        // Field directory skips pending rows; agent directory includes both pending and granted.
        let field_groups = group_approvals(&[r1.clone(), r2.clone()], false);
        assert_eq!(field_groups.len(), 1);
        assert_eq!(field_groups[0].granted, 1);

        let agent_groups = group_approvals(&[r1, r2], true);
        assert_eq!(agent_groups.len(), 2);
        assert_eq!(agent_groups[1].pending, 1);
    }

    #[test]
    fn rounds_up_remaining_approval_time() {
        assert_eq!(format_time_left_ms(-1.0), None);
        assert_eq!(format_time_left_ms(0.0), None);
        assert_eq!(
            format_time_left_ms(12_000.0).as_deref(),
            Some("less than a minute")
        );
        assert_eq!(format_time_left_ms(61_000.0).as_deref(), Some("2 minutes"));
        assert_eq!(
            format_time_left_ms(5_400_000.0).as_deref(),
            Some("1 hour 30 min")
        );
        assert_eq!(
            format_time_left_ms(90_000_000.0).as_deref(),
            Some("1 day 1 hr")
        );
    }
}
