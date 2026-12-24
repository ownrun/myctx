use std::collections::HashMap;
use std::hash::Hash;

use leptos::prelude::*;
use myctx_http_client::ApiClientError;
use myctx_types::{AgentId, SecretFieldId};
use myctx_ui::ConfirmDialogSpec;
use myctx_wire::agents::SecretApprovalView;
use myctx_wire::content::ApprovalAction;
use uuid::Uuid;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};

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
pub struct TimeoutHandle {
    pub(super) handle: Option<JsValue>,
    pub(super) _callback: Option<Closure<dyn FnMut()>>,
}

impl TimeoutHandle {
    pub fn schedule(delay_ms: u32, callback: impl FnOnce() + 'static) -> Option<Self> {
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
pub fn next_deadline_delay_ms(
    deadlines_ms: impl IntoIterator<Item = f64>,
    now_ms: f64,
    max_interval_ms: u32,
) -> Option<u32> {
    let mut soonest: Option<f64> = None;
    deadlines_ms.into_iter().for_each(|target| {
        if target.is_finite() && target > now_ms {
            let delta = target - now_ms;
            soonest = Some(match soonest {
                Some(prev) => prev.min(delta),
                None => delta,
            });
        }
    });
    let delta = soonest?;
    // Add 50ms cushion so `Date::now()` is strictly past the deadline when the timer fires.
    let target_delay = (delta.ceil() + 50.0).clamp(50.0, f64::from(max_interval_ms));
    Some(target_delay as u32)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingRevokeAll {
    pub(super) spec: ConfirmDialogSpec,
    pub(super) target_id: Uuid,
    pub(super) action: ApprovalAction,
    pub(super) expected_ids: Vec<Uuid>,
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

pub fn agent_label_with_reported(row: &SecretApprovalView, reported: Option<&str>) -> String {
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
        return default.to_string();
    }
    if let Some(name) = reported.map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_string();
    }
    if row.client_id == "external-as" {
        "Unknown app".to_string()
    } else if row.client_id.starts_with("dyn$") {
        "Registered app".to_string()
    } else {
        row.client_id.clone()
    }
}

pub fn agent_label(row: &SecretApprovalView) -> String {
    agent_label_with_reported(row, normalized_reported_name(row))
}

pub fn field_label(key: &str) -> String {
    let safe_plain = !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if safe_plain {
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

pub fn approval_matches_query(row: &SecretApprovalView, query: &str) -> bool {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return true;
    }
    let fields = [
        agent_label(row),
        row.key.clone(),
        row.title.clone().unwrap_or_default(),
        row.space.clone().unwrap_or_default(),
        row.issuer.clone(),
        row.client_id.clone(),
        row.reported_name.clone().unwrap_or_default(),
        row.default_name.clone().unwrap_or_default(),
        row.document_id.to_string(),
    ];
    fields
        .iter()
        .any(|f| f.to_ascii_lowercase().contains(&needle))
}

pub(super) fn build_approval_groups<Id, RelId>(
    rows: &[SecretApprovalView],
    include_pending_only: bool,
    key_fn: impl Fn(&SecretApprovalView) -> Id,
    rel_key_fn: impl Fn(&SecretApprovalView) -> RelId,
    label_fn: impl Fn(&[SecretApprovalView], &SecretApprovalView) -> String,
) -> Vec<ApprovalGroup<Id>>
where
    Id: Clone + Eq + Hash,
    RelId: PartialEq,
{
    let mut order: Vec<Id> = Vec::new();
    let mut buckets: HashMap<Id, Vec<SecretApprovalView>> = HashMap::new();

    rows.iter().for_each(|row| {
        // For the shared-secrets field directory, ignore pending rows before grouping so
        // `first` always represents a granted secret key rather than a pending request.
        if !include_pending_only && row.decision.is_pending() {
            return;
        }
        let key = key_fn(row);
        if !buckets.contains_key(&key) {
            order.push(key.clone());
        }
        buckets.entry(key).or_default().push(row.clone());
    });

    let mut out = Vec::new();
    order.into_iter().for_each(|key| {
        let Some(group_rows) = buckets.remove(&key) else {
            return;
        };
        let Some(first) = group_rows.first().cloned() else {
            return;
        };
        let mut granted = 0usize;
        let mut pending = 0usize;
        let mut related: Vec<SecretApprovalView> = Vec::new();
        let mut seen_related: Vec<RelId> = Vec::new();

        group_rows.iter().for_each(|row| {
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
        });
        if !include_pending_only && granted == 0 {
            return;
        }
        let label = label_fn(&group_rows, &first);
        out.push(ApprovalGroup {
            id: key,
            label,
            first,
            rows: group_rows,
            related,
            granted,
            pending,
        });
    });
    out
}

pub fn group_approvals_by_agent(rows: &[SecretApprovalView]) -> Vec<ApprovalGroup<AgentId>> {
    build_approval_groups(
        rows,
        true,
        |r| access_agent_id(r).clone(),
        |r| r.field_id.clone(),
        |members, first| {
            // A label from one sign-in must never identify a different sign-in.
            let first_name = normalized_reported_name(first);
            let shared_reported = if first_name.is_some()
                && members
                    .iter()
                    .all(|r| normalized_reported_name(r) == first_name)
            {
                first_name
            } else {
                None
            };
            agent_label_with_reported(first, shared_reported)
        },
    )
}

pub fn group_approvals_by_field(rows: &[SecretApprovalView]) -> Vec<ApprovalGroup<SecretFieldId>> {
    build_approval_groups(
        rows,
        false,
        |r| r.field_id.clone(),
        |r| r.agent_id.clone(),
        |_, first| secret_label(first),
    )
}

pub fn format_time_left_ms(delta_ms: f64) -> Option<String> {
    if !delta_ms.is_finite() || delta_ms <= 0.0 {
        return None;
    }
    if delta_ms < 60_000.0 {
        return Some("less than a minute".to_string());
    }
    let minutes = (delta_ms / 60_000.0).ceil() as u64;
    if minutes < 60 {
        let unit = if minutes == 1 { "minute" } else { "minutes" };
        return Some(format!("{minutes} {unit}"));
    }
    if minutes < 1440 {
        let hours = minutes / 60;
        let rem = minutes % 60;
        let unit = if hours == 1 { "hour" } else { "hours" };
        return if rem > 0 {
            Some(format!("{hours} {unit} {rem} min"))
        } else {
            Some(format!("{hours} {unit}"))
        };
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

pub(super) fn format_deadline_iso(raw: &str) -> String {
    let ms = js_sys::Date::parse(raw);
    if !ms.is_finite() {
        return raw.to_string();
    }
    let date = js_sys::Date::new(&JsValue::from_f64(ms));
    let opts = js_sys::Object::new();
    [("dateStyle", "medium"), ("timeStyle", "medium")]
        .into_iter()
        .for_each(|(key, val)| {
            myctx_ui::report_browser_error(
                js_sys::Reflect::set(&opts, &JsValue::from_str(key), &JsValue::from_str(val)),
                "format deadline option",
            );
        });
    date.to_locale_string("default", &opts)
        .as_string()
        .unwrap_or_else(|| raw.to_string())
}

pub fn is_expired_iso(expires_at: Option<&str>, now_ms: f64) -> bool {
    let Some(ts) = expires_at else {
        return false;
    };
    let target_ms = js_sys::Date::parse(ts);
    target_ms.is_finite() && target_ms <= now_ms
}

pub(super) fn time_left_iso(expires_at: &str, now_ms: f64) -> Option<String> {
    let target_ms = js_sys::Date::parse(expires_at);
    format_time_left_ms(target_ms - now_ms)
}

/// Build the exact action name and confirmation copy for bulk secret-grant revocation.
pub(super) fn build_revoke_all_spec(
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
        let quoted_key =
            serde_json::to_string(&target.key).unwrap_or_else(|_| format!("\"{}\"", target.key));
        format!("to {quoted_key} on {doc_title}")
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
