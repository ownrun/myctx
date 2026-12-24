use std::collections::HashMap;
use std::hash::Hash;
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_types::{AgentId, SecretFieldId};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter, Icon, IconName, IconSize,
    format_relative_past,
};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::content::{ApprovalAction, ApprovalDecisionRequest};
use uuid::Uuid;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};

use crate::app::AppOverlayState;
use crate::routes::{SettingsRoute, SettingsTab, is_auth_redirect_error};

/// Shared approval collection owned by `AgentsSettingsView` and passed into an embedded
/// `SecretApprovalsView` so both stay synchronized without duplicate fetches.
#[derive(Clone, Copy)]
pub struct SharedApprovals {
    pub rows: ReadSignal<Vec<SecretApprovalView>>,
    pub loaded: ReadSignal<bool>,
    pub loading: ReadSignal<bool>,
    pub error: ReadSignal<Option<ApiClientError>>,
    pub now_ms: ReadSignal<f64>,
    pub refresh: Callback<()>,
}

/// Lifecycle-safe browser `setTimeout` guard preserving the opaque JS timer handle so
/// >32-bit synthetic clock IDs (such as Playwright `page.clock`) are never truncated.
pub(super) struct TimeoutHandle {
    handle: Option<JsValue>,
    _callback: Option<Closure<dyn FnMut()>>,
}

impl TimeoutHandle {
    pub(super) fn schedule(delay_ms: u32, callback: impl FnOnce() + 'static) -> Option<Self> {
        let window = web_sys::window()?;
        let set_timeout = js_sys::Reflect::get(&window, &JsValue::from_str("setTimeout")).ok()?;
        let set_fn = set_timeout.dyn_into::<js_sys::Function>().ok()?;
        let mut cb_opt = Some(callback);
        let closure = Closure::wrap(Box::new(move || {
            if let Some(cb) = cb_opt.take() {
                cb();
            }
        }) as Box<dyn FnMut()>);
        let handle = set_fn
            .call2(
                &window,
                closure.as_ref().unchecked_ref(),
                &JsValue::from_f64(f64::from(delay_ms)),
            )
            .ok()?;
        Some(Self {
            handle: Some(handle),
            _callback: Some(closure),
        })
    }

    pub(super) fn cancel(&mut self) {
        if let Some(handle) = self.handle.take()
            && let Some(window) = web_sys::window()
            && let Ok(clear_val) = js_sys::Reflect::get(&window, &JsValue::from_str("clearTimeout"))
            && let Ok(clear_fn) = clear_val.dyn_into::<js_sys::Function>()
        {
            myctx_ui::report_browser_error(
                clear_fn.call1(&window, &handle),
                "clear approval timer",
            );
        }
        self._callback = None;
    }
}

impl Drop for TimeoutHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Compute the delay in milliseconds until the next clock update given future expiry timestamps
/// (in ms since epoch) and `now_ms`. Returns `None` when no future expiry exists.
pub(super) fn next_deadline_delay_ms(
    deadlines_ms: impl IntoIterator<Item = f64>,
    now_ms: f64,
    max_interval_ms: u32,
) -> Option<u32> {
    let mut soonest: Option<f64> = None;
    for target in deadlines_ms {
        if target.is_finite() && target > now_ms {
            let delta = target - now_ms;
            soonest = Some(match soonest {
                Some(prev) => prev.min(delta),
                None => delta,
            });
        }
    }
    let delta = soonest?;
    // Add 50ms cushion so `Date::now()` is strictly past the deadline when the timer fires.
    let target_delay = (delta.ceil() + 50.0).clamp(50.0, f64::from(max_interval_ms));
    Some(target_delay as u32)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingRevokeAll {
    spec: ConfirmDialogSpec,
    target_id: Uuid,
    action: ApprovalAction,
    expected_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalGroup<Id> {
    pub id: Id,
    pub label: String,
    pub first: SecretApprovalView,
    pub rows: Vec<SecretApprovalView>,
    pub related: Vec<SecretApprovalView>,
    pub granted: usize,
    pub pending: usize,
}

pub fn access_agent_id(row: &SecretApprovalView) -> &AgentId {
    row.access_agent_id.as_ref().unwrap_or(&row.agent_id)
}

pub fn normalized_reported_name(row: &SecretApprovalView) -> Option<&str> {
    let reported = row.reported_name.as_deref()?.trim();
    if reported.is_empty() {
        return None;
    }
    if reported.eq_ignore_ascii_case("pi") {
        return Some("Pi");
    }
    if reported.eq_ignore_ascii_case("codex-mcp-client") {
        return Some("Codex");
    }
    Some(reported)
}

pub fn mapped_reported_name(row: &SecretApprovalView) -> Option<&str> {
    let reported = normalized_reported_name(row)?;
    let default = row.default_name.as_deref().unwrap_or("").trim();
    if !default.is_empty() && reported.eq_ignore_ascii_case(default) {
        return None;
    }
    Some(reported)
}

pub fn agent_label(row: &SecretApprovalView) -> String {
    if let Some(custom) = row
        .custom_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return custom.to_string();
    }
    if let Some(default) = row
        .default_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return match mapped_reported_name(row) {
            Some(reported) => format!("{default} ({reported})"),
            None => default.to_string(),
        };
    }
    if let Some(reported) = normalized_reported_name(row) {
        return reported.to_string();
    }
    if row.client_id == "external-as" || !row.can_remember {
        "Unknown app".to_string()
    } else if row.client_id.starts_with("dyn$") {
        "Registered app".to_string()
    } else {
        row.client_id.clone()
    }
}

pub fn field_label(key: &str) -> String {
    let stripped = key.strip_prefix("secret.").unwrap_or(key);
    let safe_plain = !stripped.is_empty()
        && stripped
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if safe_plain {
        stripped.to_string()
    } else {
        serde_json::to_string(stripped).unwrap_or_else(|_| stripped.to_string())
    }
}

pub fn secret_label(row: &SecretApprovalView) -> String {
    if row.file_id.is_some() {
        format!("File: {}", field_label(&row.key))
    } else {
        field_label(&row.key)
    }
}

pub fn approval_matches_query(row: &SecretApprovalView, query: &str) -> bool {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return true;
    }
    let fields = [
        agent_label(row),
        secret_label(row),
        row.title.clone().unwrap_or_default(),
        row.space.clone().unwrap_or_default(),
        row.issuer.clone(),
        row.client_id.clone(),
        row.reported_name.clone().unwrap_or_default(),
    ];
    fields
        .iter()
        .any(|f| f.to_ascii_lowercase().contains(&needle))
}

fn build_approval_groups<Id, RelId>(
    rows: &[SecretApprovalView],
    include_pending_only: bool,
    key_fn: impl Fn(&SecretApprovalView) -> Id,
    rel_key_fn: impl Fn(&SecretApprovalView) -> RelId,
    label_fn: impl Fn(&SecretApprovalView) -> String,
) -> Vec<ApprovalGroup<Id>>
where
    Id: Clone + Eq + Hash,
    RelId: PartialEq,
{
    let mut order: Vec<Id> = Vec::new();
    let mut buckets: HashMap<Id, Vec<SecretApprovalView>> = HashMap::new();

    for row in rows {
        // For the shared-secrets field directory, ignore pending rows before grouping so
        // `first` always represents a granted secret key rather than a pending request.
        if !include_pending_only && row.decision.is_pending() {
            continue;
        }
        let key = key_fn(row);
        if !buckets.contains_key(&key) {
            order.push(key.clone());
        }
        buckets.entry(key).or_default().push(row.clone());
    }

    let mut out = Vec::new();
    for key in order {
        let Some(group_rows) = buckets.remove(&key) else {
            continue;
        };
        let Some(first) = group_rows.first().cloned() else {
            continue;
        };
        let mut granted = 0usize;
        let mut pending = 0usize;
        let mut related: Vec<SecretApprovalView> = Vec::new();
        let mut seen_related: Vec<RelId> = Vec::new();

        for row in &group_rows {
            if row.decision.is_pending() {
                pending += 1;
            } else {
                granted += 1;
                let rel_key = rel_key_fn(row);
                if !seen_related.contains(&rel_key) {
                    seen_related.push(rel_key);
                    related.push(row.clone());
                }
            }
        }
        if !include_pending_only && granted == 0 {
            continue;
        }
        out.push(ApprovalGroup {
            id: key,
            label: label_fn(&first),
            first,
            rows: group_rows,
            related,
            granted,
            pending,
        });
    }
    out
}

pub fn group_approvals_by_agent(rows: &[SecretApprovalView]) -> Vec<ApprovalGroup<AgentId>> {
    build_approval_groups(
        rows,
        true,
        |r| access_agent_id(r).clone(),
        |r| r.field_id.clone(),
        agent_label,
    )
}

pub fn group_approvals_by_field(rows: &[SecretApprovalView]) -> Vec<ApprovalGroup<SecretFieldId>> {
    build_approval_groups(
        rows,
        false,
        |r| r.field_id.clone(),
        |r| access_agent_id(r).clone(),
        secret_label,
    )
}

pub fn format_time_left_ms(delta_ms: f64) -> Option<String> {
    if !delta_ms.is_finite() || delta_ms <= 0.0 {
        return None;
    }
    let total_minutes = (delta_ms / 60_000.0).ceil() as u64;
    if total_minutes <= 1 {
        return Some("<1 min".to_string());
    }
    if total_minutes < 60 {
        return Some(format!("{total_minutes} min"));
    }
    let hours = total_minutes.div_ceil(60);
    if hours < 24 {
        let unit = if hours == 1 { "hr" } else { "hrs" };
        return Some(format!("{hours} {unit}"));
    }
    let days = hours / 24;
    let rem = hours % 24;
    let unit = if days == 1 { "day" } else { "days" };
    if rem > 0 {
        Some(format!("{days} {unit} {rem} hr"))
    } else {
        Some(format!("{days} {unit}"))
    }
}

pub(super) fn is_expired_iso(expires_at: Option<&str>, now_ms: f64) -> bool {
    let Some(ts) = expires_at else {
        return false;
    };
    let target_ms = js_sys::Date::parse(ts);
    target_ms.is_finite() && target_ms <= now_ms
}

fn time_left_iso(expires_at: &str, now_ms: f64) -> Option<String> {
    let target_ms = js_sys::Date::parse(expires_at);
    format_time_left_ms(target_ms - now_ms)
}

/// Build the exact action name and confirmation copy for bulk secret-grant revocation.
fn build_revoke_all_spec(
    is_embedded: bool,
    has_connection: bool,
    target: &SecretApprovalView,
    active_count: usize,
    visible_count: usize,
) -> (ApprovalAction, ConfirmDialogSpec) {
    let action = if !is_embedded {
        ApprovalAction::RevokeField
    } else if has_connection {
        ApprovalAction::RevokeConnection
    } else {
        ApprovalAction::RevokeAgent
    };
    let name = agent_label(target);
    let hidden = active_count.saturating_sub(visible_count);
    let hidden_note = if hidden > 0 {
        format!(" This includes {hidden} hidden by search.")
    } else {
        String::new()
    };
    let grant_word = if active_count == 1 { "grant" } else { "grants" };
    let title = if is_embedded {
        format!("Revoke secret access for {name}?")
    } else {
        "Stop sharing this secret?".to_string()
    };
    let scope = if !is_embedded {
        let doc_title = target.title.as_deref().unwrap_or("this document");
        format!("to \"{}\" on {doc_title}", secret_label(target))
    } else if has_connection {
        format!("for {name} requested with this token")
    } else {
        format!("for {name} on all devices using this account")
    };
    (
        action,
        ConfirmDialogSpec {
            title,
            body: format!(
                "Remove {active_count} {grant_word} {scope}.{hidden_note} Pending requests stay unchanged."
            ),
            confirm_label: "Revoke all".to_string(),
            danger: true,
        },
    )
}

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
                action: pending.action,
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

    let confirm_busy = Signal::derive(|| false);

    view! {
        <div>
            {(!is_embedded).then(|| view! {
                <div class="sheet-header">
                    <div>
                        <h2 class="u-m-0">"Secret access"</h2>
                        <div class="muted">"Approve or revoke agent access to document secret fields and secret files."</div>
                    </div>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get() || busy.get()
                        on:click=move |_| trigger_refresh()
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
                        on:click=move |_| trigger_refresh()
                    >
                        "Retry"
                    </button>
                </div>
            })}

            {move || {
                let cur_route = route.get();
                let embedded_id = embedded_agent_id.get();
                let cur_now = now_ms.get();
                let all_rows: Vec<SecretApprovalView> = rows
                    .get()
                    .into_iter()
                    .filter(|r| !is_expired_iso(r.expires_at.as_deref(), cur_now))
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
                    return view! { <p class="muted">"Loading secret access..."</p> }.into_any();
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
                            "This request expired, was already handled, or belongs to another account."
                        };
                        return view! {
                            <div class="section-card">
                                <button
                                    type="button"
                                    class="btn btn-sm u-mb-10"
                                    on:click=move |_| {
                                        let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                    }
                                >
                                    "All secret access"
                                </button>
                                <p class="muted">{expired_msg}</p>
                            </div>
                        }.into_any();
                    };

                    let pending_read = row.decision.is_pending();
                    let row_id = row.id;
                    let doc_id = row.document_id;
                    let agent_id_link = access_agent_id(&row).clone();
                    let field_id_link = row.field_id.clone();
                    let conn_agent_link = access_agent_id(&row).clone();
                    let conn_id_link = row.connection_id.clone();
                    let label = agent_label(&row);
                    let key_label = secret_label(&row);
                    let remaining = row
                        .expires_at
                        .as_deref()
                        .and_then(|ts| time_left_iso(ts, cur_now));
                    let download_href = row
                        .file_id
                        .map(|fid| build_file_download_url(fid, false, None));
                    let file_download_name = row.key.clone();
                    let is_nested = row.nested.unwrap_or(false);
                    let has_same_token_siblings = all_rows.iter().any(|r| {
                        r.id != row.id
                            && r.connection_id == row.connection_id
                            && r.agent_id == row.agent_id
                    });

                    return view! {
                        <div class="section-card">
                            <div class="filter-bar u-mb-12">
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
                                        {if row.decision == ApprovalDecision::Once { "One read available" } else { "Always allowed" }}
                                    </span>
                                })}
                            </div>

                            <p class="u-mt-0">
                                <button
                                    type="button"
                                    class="btn btn-sm u-mr-6"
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
                                {if pending_read {
                                    view! { <code class="mono">{key_label}</code> }.into_any()
                                } else {
                                    view! {
                                        <button
                                            type="button"
                                            class="btn btn-sm mono"
                                            on:click=move |_| {
                                                let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                    Some(field_id_link.clone()),
                                                    None,
                                                ));
                                            }
                                        >
                                            {key_label}
                                        </button>
                                    }.into_any()
                                }}
                            </p>

                            <div class="muted u-mb-12 u-text-13">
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
                                    <span class="u-ml-8">{format!("{left} left")}</span>
                                })}
                            </div>

                            {(!row.available).then(|| view! {
                                <div class="banner banner-warn">
                                    <span>"This secret is missing, changed, or inaccessible."</span>
                                </div>
                            })}

                            {(pending_read && row.available).then(|| download_href.map(|href| view! {
                                <p class="muted u-text-13">
                                    "The agent can keep a copy. "
                                    <a href=href download=file_download_name>"Download to review"</a>
                                </p>
                            }))}

                            {(pending_read && row.available && is_nested).then(|| view! {
                                <div class="banner banner-warn">
                                    <span>"This includes all nested values inside the selected field."</span>
                                </div>
                            })}

                            <div class="pill-group u-mt-12">
                                {if pending_read {
                                    view! {
                                        <>
                                            {row.available.then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-primary btn-sm"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| decide(row_id, ApprovalAction::Once)
                                                >
                                                    "Allow once"
                                                </button>
                                            })}
                                            {(row.available && row.can_remember).then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| decide(row_id, ApprovalAction::Always)
                                                >
                                                    "Always allow"
                                                </button>
                                            })}
                                            <button
                                                type="button"
                                                class="btn btn-sm btn-danger"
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
                                            class="btn btn-sm btn-danger"
                                            disabled=move || busy.get()
                                            on:click=move |_| decide(row_id, ApprovalAction::Revoke)
                                        >
                                            "Revoke access"
                                        </button>
                                    }.into_any()
                                }}
                            </div>

                            {(row.decision == ApprovalDecision::Always || (pending_read && row.available && row.can_remember)).then(|| view! {
                                <p class="muted u-mt-10 u-text-12">
                                    "Always allow applies to this agent across devices on this account. It ends if you revoke it, the secret changes, or you lose document access."
                                </p>
                            })}

                            <details class="u-mt-12">
                                <summary class="muted u-pointer u-text-13">"Details"</summary>
                                <div class="muted u-mt-8 u-text-12 u-flex u-flex-col u-gap-4">
                                    {row.expires_at.clone().map(|exp| view! {
                                        <div>
                                            {if pending_read { "Request expires: " } else { "Access expires: " }}
                                            <span class="mono">{exp}</span>
                                        </div>
                                    })}
                                    {(pending_read && row.available && !row.can_remember).then(|| view! {
                                        <div>"Only one read is available because the provider did not identify a unique OAuth client."</div>
                                    })}
                                    {row.reported_name.clone().filter(|s| !s.trim().is_empty()).map(|rep| view! {
                                        <div>"Reported name: "<span class="mono">{rep}</span></div>
                                    })}
                                    {row.can_remember.then(|| view! {
                                        <div>"Client ID: "<span class="mono">{row.client_id.clone()}</span></div>
                                    })}
                                    <div>"Provider: "<span class="mono">{row.issuer.clone()}</span></div>
                                    {row.granted_at.clone().map(|g| {
                                        let rel = format_relative_past(Some(&g), "-");
                                        view! {
                                            <div>"Approved: "<span title=g>{rel}</span></div>
                                        }
                                    })}
                                    <div>
                                        "Requested: "
                                        <span title=row.requested_at.clone()>
                                            {format_relative_past(Some(&row.requested_at), "-")}
                                        </span>
                                    </div>
                                    {has_same_token_siblings.then(|| view! {
                                        <div class="u-mt-4">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                on:click=move |_| {
                                                    let _ = on_select_route.try_run(SettingsRoute::agents_connection(
                                                        conn_agent_link.clone(),
                                                        conn_id_link.clone(),
                                                    ));
                                                }
                                            >
                                                "View requests from the same token"
                                            </button>
                                        </div>
                                    })}
                                </div>
                            </details>
                        </div>
                    }.into_any();
                }

                let selected_field = if embedded_id.is_none() {
                    cur_route.field
                } else {
                    None
                };

                // Scope pending rows consistently with the active agent/connection or selected field.
                let pending_rows: Vec<SecretApprovalView> = scoped_rows
                    .iter()
                    .filter(|r| r.decision.is_pending())
                    .filter(|r| {
                        selected_field
                            .as_ref()
                            .is_none_or(|fid| &r.field_id == fid)
                    })
                    .cloned()
                    .collect();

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
                    let active_count = active_grants.len();
                    let visible_count = visible_grants.len();
                    let has_connection = connection_filter.is_some();

                    // Precompute duplicate agent labels on field detail so identical names are disambiguated.
                    let disambiguate_source: Vec<(AgentId, String)> = active_grants
                        .iter()
                        .map(|r| (r.agent_id.clone(), agent_label(r)))
                        .collect();

                    return view! {
                        <div>
                            {(!is_embedded).then(|| {
                                let subject_row = revoke_target.clone();
                                view! {
                                    <div>
                                        <div class="filter-bar">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                on:click=move |_| {
                                                    set_search.set(String::new());
                                                    let _ = on_select_route.try_run(SettingsRoute::secrets(None, None));
                                                }
                                            >
                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                <span>"All secrets"</span>
                                            </button>
                                        </div>
                                        {subject_row.map(|first| {
                                            let is_file = first.file_id.is_some();
                                            let doc_id = first.document_id;
                                            let title = first.title.clone();
                                            let space = first.space.clone();
                                            view! {
                                                <div class="approval-subject u-mb-12">
                                                    <span class="approval-symbol">
                                                        <Icon name=if is_file { IconName::Paperclip } else { IconName::Key } size=IconSize::Sm />
                                                    </span>
                                                    <div>
                                                        <h3 class="u-m-0 mono">{secret_label(&first)}</h3>
                                                        <div class="muted u-text-12">
                                                            {match title {
                                                                Some(t) => view! {
                                                                    <button
                                                                        type="button"
                                                                        class="inline-link"
                                                                        on:click=move |_| {
                                                                            let _ = on_open_doc.try_run(doc_id);
                                                                        }
                                                                    >
                                                                        {format!("{t}{}", space.as_deref().map(|s| format!(" / {s}")).unwrap_or_default())}
                                                                    </button>
                                                                }.into_any(),
                                                                None => view! { <span>"Document unavailable"</span> }.into_any(),
                                                            }}
                                                        </div>
                                                    </div>
                                                </div>
                                            }
                                        })}
                                    </div>
                                }
                            })}

                            {(is_embedded && has_connection).then(|| {
                                let aid = embedded_id.clone();
                                view! {
                                    <div class="banner banner-warn u-mb-12">
                                        <span>"Showing requests from the same token. Remembered approvals apply across devices on this account."</span>
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| {
                                                let _ = on_select_route.try_run(SettingsRoute::agents(aid.clone()));
                                            }
                                        >
                                            "All approvals for this agent"
                                        </button>
                                    </div>
                                }
                            })}

                            {(!pending_rows.is_empty()).then(|| view! {
                                <section class="section-card" aria-label="Pending secret requests">
                                    <h3 class="u-mt-0">{format!("Pending requests ({})", pending_rows.len())}</h3>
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
                                    <h3 class="u-m-0">
                                        {if is_embedded {
                                            format!("Approved secret access ({active_count})")
                                        } else {
                                            revoke_target
                                                .as_ref()
                                                .map(secret_label)
                                                .unwrap_or_else(|| "Secret access".to_string())
                                        }}
                                    </h3>
                                    <div class="pill-group">
                                        {(active_count > 1 || !query.is_empty()).then(|| view! {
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
                                            view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm btn-danger"
                                                    disabled=move || busy.get()
                                                    on:click=move |_| {
                                                        let Some(ref first) = target else { return; };
                                                        let (action, spec) = build_revoke_all_spec(
                                                            is_embedded,
                                                            has_connection,
                                                            first,
                                                            active_count,
                                                            visible_count,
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
                                </div>

                                {if visible_grants.is_empty() {
                                    view! {
                                        <p class="muted">
                                            {if active_count == 0 {
                                                view! { <span>"No approved secret grants."</span> }.into_any()
                                            } else {
                                                view! {
                                                    <span>
                                                        "No matching grants. "
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| set_search.set(String::new())
                                                        >
                                                            "Clear search"
                                                        </button>
                                                    </span>
                                                }.into_any()
                                            }}
                                        </p>
                                    }.into_any()
                                } else {
                                    view! {
                                        <div>
                                            {visible_grants.into_iter().map(|g| {
                                                let gid = g.id;
                                                let doc_id = g.document_id;
                                                let agent_id_link = access_agent_id(&g).clone();
                                                let field_id_link = g.field_id.clone();
                                                let left = g
                                                    .expires_at
                                                    .as_deref()
                                                    .and_then(|ts| time_left_iso(ts, cur_now));
                                                let has_title = g.title.is_some();
                                                let doc_title = g
                                                    .title
                                                    .clone()
                                                    .unwrap_or_else(|| "Unavailable document".to_string());
                                                let sec_label = secret_label(&g);
                                                let ag_label = agent_label(&g);
                                                let is_once = g.decision == ApprovalDecision::Once;
                                                let is_available = g.available;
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
                                                    <div class="list-row">
                                                        <div>
                                                            <div class="pill-group u-items-center">
                                                                {if is_embedded {
                                                                    view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm mono"
                                                                            on:click=move |_| {
                                                                                let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                                                    Some(field_id_link.clone()),
                                                                                    None,
                                                                                ));
                                                                            }
                                                                        >
                                                                            {sec_label}
                                                                        </button>
                                                                    }.into_any()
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
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| {
                                                                        let _ = on_select_route.try_run(SettingsRoute::secrets(None, Some(gid)));
                                                                    }
                                                                >
                                                                    {if is_once { "One read" } else { "Always" }}
                                                                </button>
                                                                {(!is_available).then(|| view! {
                                                                    <span class="badge badge-warn">"Unavailable"</span>
                                                                })}
                                                            </div>
                                                            {dup_disambiguator.map(|id| view! {
                                                                <div class="muted mono u-text-11">{id}</div>
                                                            })}
                                                            <div class="muted u-text-12">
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
                                                                on:click=move |_| decide(gid, ApprovalAction::Revoke)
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
                let groups = group_approvals_by_field(&scoped_rows);
                let query = search.get();
                let matched_groups: Vec<ApprovalGroup<SecretFieldId>> = groups
                    .iter()
                    .filter(|g| g.rows.iter().any(|r| approval_matches_query(r, &query)))
                    .cloned()
                    .collect();

                view! {
                    <div>
                        {(!pending_rows.is_empty()).then(|| view! {
                            <section class="section-card" aria-label="Pending secret requests">
                                <h3 class="u-mt-0">{format!("Pending requests ({})", pending_rows.len())}</h3>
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

                        <section class="section-card" aria-label="Shared secrets directory">
                            <div class="filter-bar">
                                <h3 class="u-m-0">"Secrets shared with your agents"</h3>
                                {(!groups.is_empty() || !query.is_empty()).then(|| view! {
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

                            {if groups.is_empty() {
                                view! {
                                    <p class="muted">"None of your agents have approved access to a secret."</p>
                                }.into_any()
                            } else if matched_groups.is_empty() {
                                view! {
                                    <p class="muted">
                                        "No shared secrets match your filter. "
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| set_search.set(String::new())
                                        >
                                            "Clear search"
                                        </button>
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
                                                    <th>"Your agents"</th>
                                                    <th>"Action"</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {matched_groups.into_iter().map(|g| {
                                                    let field_id = g.id.clone();
                                                    let field_id_extra = g.id.clone();
                                                    let doc_id = g.first.document_id;
                                                    let doc_title = g.first.title.clone();
                                                    let is_file = g.first.file_id.is_some();
                                                    let extra = g.related.len().saturating_sub(3);
                                                    view! {
                                                        <tr>
                                                            <td>
                                                                <span class="u-flex u-items-center u-gap-6">
                                                                    <Icon name=if is_file { IconName::Paperclip } else { IconName::Key } size=IconSize::Sm />
                                                                    <strong class="mono">{g.label}</strong>
                                                                </span>
                                                            </td>
                                                            <td>
                                                                {match doc_title {
                                                                    Some(t) => view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm"
                                                                            on:click=move |_| {
                                                                                let _ = on_open_doc.try_run(doc_id);
                                                                            }
                                                                        >
                                                                            {t}
                                                                        </button>
                                                                    }.into_any(),
                                                                    None => view! { <span class="muted">"Unavailable"</span> }.into_any(),
                                                                }}
                                                            </td>
                                                            <td>
                                                                <div class="pill-group">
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
                                                                                {lbl}
                                                                            </a>
                                                                        }
                                                                    }).collect_view()}
                                                                    {(extra > 0).then(|| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="inline-link"
                                                                            on:click=move |_| {
                                                                                set_search.set(String::new());
                                                                                let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                                                    Some(field_id_extra.clone()),
                                                                                    None,
                                                                                ));
                                                                            }
                                                                        >
                                                                            {format!("+{extra} more")}
                                                                        </button>
                                                                    })}
                                                                </div>
                                                            </td>
                                                            <td>
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| {
                                                                        set_search.set(String::new());
                                                                        let _ = on_select_route.try_run(SettingsRoute::secrets(
                                                                            Some(field_id.clone()),
                                                                            None,
                                                                        ));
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
    use myctx_types::ConnectionId;

    use super::*;

    const AGENT_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const ACCESS_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const CONN_A: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const FIELD_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FIELD_2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn sample_approval(
        id: u128,
        decision: ApprovalDecision,
        field_id: &str,
    ) -> Result<SecretApprovalView, Box<dyn std::error::Error>> {
        Ok(SecretApprovalView {
            id: Uuid::from_u128(id),
            document_id: Uuid::from_u128(100),
            title: Some("Home Network".to_string()),
            space: Some("family".to_string()),
            key: "secret.wifi_password".to_string(),
            file_id: None,
            issuer: "https://idp.example.com".to_string(),
            client_id: "dyn$abc".to_string(),
            connection_id: ConnectionId::try_new(CONN_A)?,
            agent_id: AgentId::try_new(AGENT_A)?,
            access_agent_id: Some(AgentId::try_new(ACCESS_A)?),
            default_name: Some("Assistant".to_string()),
            custom_name: None,
            reported_name: Some("Claude Desktop".to_string()),
            field_id: SecretFieldId::try_new(field_id)?,
            can_remember: true,
            decision,
            requested_at: "2026-12-20T00:00:00Z".to_string(),
            granted_at: None,
            expires_at: None,
            available: true,
            nested: Some(false),
        })
    }

    #[test]
    fn formats_agent_and_field_labels_and_groups_approvals()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut row = sample_approval(1, ApprovalDecision::Always, FIELD_1)?;
        assert_eq!(agent_label(&row), "Assistant (Claude Desktop)");
        assert_eq!(secret_label(&row), "wifi_password");
        assert_eq!(access_agent_id(&row).as_str(), ACCESS_A);

        row.custom_name = Some("Work Laptop".to_string());
        assert_eq!(agent_label(&row), "Work Laptop");

        let pending = sample_approval(2, ApprovalDecision::Pending, FIELD_2)?;
        let field_groups = group_approvals_by_field(&[row.clone(), pending.clone()]);
        assert_eq!(field_groups.len(), 1);
        assert_eq!(field_groups[0].id.as_str(), FIELD_1);
        assert_eq!(field_groups[0].granted, 1);

        let agent_groups = group_approvals_by_agent(&[row.clone(), pending]);
        assert_eq!(agent_groups.len(), 1);
        assert_eq!(agent_groups[0].granted, 1);
        assert_eq!(agent_groups[0].pending, 1);

        // When a pending row and a granted row share the same field_id, the shared-secrets
        // field directory must pick the granted row's key, never the pending row's key.
        let mut pending_same_field = sample_approval(3, ApprovalDecision::Pending, FIELD_1)?;
        pending_same_field.key = "policy_number".to_string();
        let mut granted_same_field = sample_approval(4, ApprovalDecision::Always, FIELD_1)?;
        granted_same_field.key = "agent_pin".to_string();
        let shared_groups = group_approvals_by_field(&[pending_same_field, granted_same_field]);
        assert_eq!(shared_groups.len(), 1);
        assert_eq!(shared_groups[0].label, "agent_pin");
        assert_eq!(shared_groups[0].first.key, "agent_pin");

        // File secrets get "File: " prefix and unusual keys with spaces/control chars are JSON-escaped.
        let mut file_row = row;
        file_row.file_id = Some(Uuid::from_u128(99));
        file_row.key = "tax return\n2026.pdf".to_string();
        assert_eq!(secret_label(&file_row), "File: \"tax return\\n2026.pdf\"");

        // Reported names normalize known MCP clients; dyn$/external-as fall back cleanly.
        let mut norm = sample_approval(5, ApprovalDecision::Always, FIELD_1)?;
        norm.default_name = None;
        norm.reported_name = Some("codex-mcp-client".to_string());
        assert_eq!(agent_label(&norm), "Codex");
        norm.reported_name = Some("pi".to_string());
        assert_eq!(agent_label(&norm), "Pi");
        norm.reported_name = None;
        assert_eq!(agent_label(&norm), "Registered app");
        norm.client_id = "external-as".to_string();
        assert_eq!(agent_label(&norm), "Unknown app");
        Ok(())
    }

    #[test]
    fn rounds_up_remaining_approval_time_and_schedules_nearest_deadline() {
        assert_eq!(format_time_left_ms(-1.0), None);
        assert_eq!(format_time_left_ms(0.0), None);
        assert_eq!(format_time_left_ms(30_000.0).as_deref(), Some("<1 min"));
        assert_eq!(format_time_left_ms(90_000.0).as_deref(), Some("2 min"));
        assert_eq!(format_time_left_ms(3_600_000.0).as_deref(), Some("1 hr"));
        assert_eq!(
            format_time_left_ms(90_000_000.0).as_deref(),
            Some("1 day 1 hr")
        );

        assert_eq!(next_deadline_delay_ms([], 1_000.0, 10_000), None);
        assert_eq!(
            next_deadline_delay_ms([500.0, 1_000.0], 1_000.0, 10_000),
            None
        );
        assert_eq!(
            next_deadline_delay_ms([4_000.0, 50_000.0], 1_000.0, 10_000),
            Some(3_050)
        );
        assert_eq!(
            next_deadline_delay_ms([50_000.0], 1_000.0, 10_000),
            Some(10_000)
        );
    }

    #[test]
    fn builds_explicit_bulk_revoke_scope_and_actions() -> Result<(), Box<dyn std::error::Error>> {
        let row = sample_approval(1, ApprovalDecision::Always, FIELD_1)?;
        let (action, spec) = build_revoke_all_spec(false, false, &row, 3, 2);
        assert_eq!(action, ApprovalAction::RevokeField);
        assert!(spec.body.contains("wifi_password"));
        assert!(spec.body.contains("Home Network"));
        assert!(spec.body.contains("1 hidden by search"));

        let (action, spec) = build_revoke_all_spec(true, true, &row, 2, 2);
        assert_eq!(action, ApprovalAction::RevokeConnection);
        assert!(spec.body.contains("requested with this token"));

        let (action, spec) = build_revoke_all_spec(true, false, &row, 2, 2);
        assert_eq!(action, ApprovalAction::RevokeAgent);
        assert!(spec.body.contains("on all devices using this account"));
        Ok(())
    }
}
