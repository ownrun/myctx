use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{AgentId, AgentName, CircleName};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter, format_relative_future,
    format_relative_past,
};
use myctx_wire::agents::{
    AgentDocumentView, AgentDocumentsPage, AgentDocumentsQuery, AgentLimitsRequest, AgentView,
    ApprovalDecision, InactiveAgentView, SecretApprovalView,
};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use super::approvals::{
    SecretApprovalsView, SharedApprovals, TimeoutHandle, access_agent_id, agent_label,
    group_approvals_by_agent, is_expired_iso, next_deadline_delay_ms,
};
use crate::app::AppOverlayState;
use crate::routes::{SettingsRoute, is_auth_redirect_error};

const AGENTS_PER_PAGE: u32 = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingForget {
    spec: ConfirmDialogSpec,
    agent_id: AgentId,
    label: String,
}

/// Immutable snapshot captured when entering edit mode so directory refreshes cannot silently
/// bind an older draft to a newer server revision.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AgentEditSnapshot {
    agent_id: AgentId,
    revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirectoryEntry {
    id: AgentId,
    name: String,
    agent: Option<AgentView>,
}

fn toggle_item<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if let Some(pos) = list.iter().position(|x| x == &item) {
        list.remove(pos);
    } else {
        list.push(item);
    }
}

fn is_agent_connected(agent: &AgentView, now_ms: f64) -> bool {
    agent
        .tokens
        .iter()
        .any(|t| js_sys::Date::parse(&t.until) > now_ms)
}

fn active_agent_scopes(agent: &AgentView, now_ms: f64) -> HashSet<String> {
    agent
        .tokens
        .iter()
        .filter(|t| js_sys::Date::parse(&t.until) > now_ms)
        .flat_map(|t| t.scopes.iter().cloned())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum EditSaveError {
    #[error("Not currently editing agent access.")]
    NotEditing,
    #[error("Agent is no longer available. Refresh and try again.")]
    Unavailable,
    #[error("Access changed in another session. Refresh and review before saving.")]
    Stale,
    #[error("Document list failed to load. Retry before saving.")]
    BrowseFailed,
    #[error("Wait for the document list to finish loading before saving.")]
    Loading,
}

/// Validate that an edit snapshot may be saved against the current agent and loaded browse page.
/// Fails closed if the agent changed revision, disappeared, or the browse page is missing/stale.
fn validate_edit_save(
    snapshot: Option<&AgentEditSnapshot>,
    current_agent: Option<&AgentView>,
    page: Option<&AgentDocumentsPage>,
    has_browse_error: bool,
) -> Result<(AgentId, i64), EditSaveError> {
    let Some(snap) = snapshot else {
        return Err(EditSaveError::NotEditing);
    };
    let Some(agent) = current_agent else {
        return Err(EditSaveError::Unavailable);
    };
    if agent.id != snap.agent_id || agent.revision != snap.revision {
        return Err(EditSaveError::Stale);
    }
    if has_browse_error {
        return Err(EditSaveError::BrowseFailed);
    }
    let Some(loaded_page) = page else {
        return Err(EditSaveError::Loading);
    };
    if loaded_page.revision != snap.revision {
        return Err(EditSaveError::Stale);
    }
    Ok((snap.agent_id.clone(), snap.revision))
}

/// Compute draft-aware inclusion labels during edit mode (circle memberships + independent direct
/// selection), keeping direct selection distinct from circle membership.
fn format_edit_inclusion(
    doc_id: Uuid,
    doc_circles: &[CircleName],
    selected_docs: &[Uuid],
    selected_circles: &[CircleName],
) -> String {
    let mut parts: Vec<String> = doc_circles
        .iter()
        .filter(|c| selected_circles.contains(c))
        .map(|c| c.as_str().to_string())
        .collect();
    if selected_docs.contains(&doc_id) {
        parts.push("Direct".to_string());
    }
    if parts.is_empty() {
        "Excluded".to_string()
    } else {
        parts.join(", ")
    }
}

fn merge_directory_entries(
    agents: &[AgentView],
    live_approvals: &[SecretApprovalView],
) -> Vec<DirectoryEntry> {
    let existing: HashSet<&AgentId> = agents.iter().map(|a| &a.id).collect();
    let mut list: Vec<DirectoryEntry> = agents
        .iter()
        .map(|a| DirectoryEntry {
            id: a.id.clone(),
            name: a.name.clone(),
            agent: Some(a.clone()),
        })
        .collect();
    for group in group_approvals_by_agent(live_approvals) {
        if !existing.contains(&group.id) {
            list.push(DirectoryEntry {
                id: group.id,
                name: group.label,
                agent: None,
            });
        }
    }
    list
}

fn format_document_access(
    agent: &AgentView,
    active_scopes: &HashSet<String>,
    row: &AgentDocumentView,
    secrets_enabled: bool,
    has_approved_secret: bool,
    connected: bool,
) -> String {
    if !connected {
        return "Disconnected".to_string();
    }
    let empty_selection = agent.selected && agent.documents.is_empty() && agent.circles.is_empty();
    if empty_selection {
        return "No access".to_string();
    }
    let notes = active_scopes.contains("context:read");
    let downloads = active_scopes.contains("vault:read");
    let secrets = secrets_enabled && (notes || downloads);

    let mut labels: Vec<&'static str> = Vec::new();
    let can_write = row.role != "read";
    if notes {
        labels.push(if can_write && active_scopes.contains("context:write") {
            "Edit"
        } else {
            "Read"
        });
    }
    if downloads && !row.archived && can_write && active_scopes.contains("vault:write") {
        labels.push("Upload");
    }
    if active_scopes.contains("sharing:write") && row.role == "owner" {
        labels.push("Share");
    }
    if secrets && !row.archived && row.has_secret {
        labels.push(if has_approved_secret {
            "Approved secrets"
        } else {
            "Ask first"
        });
    }
    if !labels.is_empty() {
        labels.join(" / ")
    } else if downloads && !row.archived && !row.files.is_empty() {
        "Files only".to_string()
    } else {
        "No access".to_string()
    }
}

#[component]
pub fn AgentsSettingsView(
    api: ConsoleApi,
    secrets_enabled: bool,
    sources_enabled: bool,
    route: Signal<SettingsRoute>,
    #[prop(optional)] on_pending_count: Option<Callback<usize>>,
    on_select_route: Callback<SettingsRoute>,
    on_replace_route: Callback<SettingsRoute>,
    on_open_doc: Callback<Uuid>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let list_gen = GenCounter::new();
    let approvals_gen = GenCounter::new();
    let browse_gen = GenCounter::new();
    let api_store = StoredValue::new(api.clone());
    let overlay_state = use_context::<AppOverlayState>();

    let (agents, set_agents) = signal(Vec::<AgentView>::new());
    let (approvals, set_approvals) = signal(Vec::<SecretApprovalView>::new());
    let (approvals_loaded, set_approvals_loaded) = signal(!secrets_enabled);
    let (approvals_loading, set_approvals_loading) = signal(secrets_enabled);
    let (approvals_error, set_approvals_error) = signal(Option::<ApiClientError>::None);
    let (inactive, set_inactive) = signal(Vec::<InactiveAgentView>::new());
    let (inactive_error, set_inactive_error) = signal(Option::<String>::None);
    let (loaded, set_loaded) = signal(false);
    let (loading, set_loading) = signal(true);
    let (load_error, set_load_error) = signal(Option::<ApiClientError>::None);
    let (now_ms, set_now_ms) = signal(js_sys::Date::now());

    Effect::new(move || {
        if let Some(cb) = on_pending_count
            && secrets_enabled
            && approvals_loaded.get()
        {
            let now = now_ms.get();
            let pending = approvals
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

    // Directory search
    let (dir_query, set_dir_query) = signal(String::new());

    // Agent detail browse/edit state
    let (page, set_page) = signal(Option::<AgentDocumentsPage>::None);
    let (browse_loading, set_browse_loading) = signal(false);
    let (browse_error, set_browse_error) = signal(Option::<String>::None);
    let (doc_query, set_doc_query) = signal(String::new());
    let (doc_offset, set_doc_offset) = signal(0u32);

    // Immutable edit snapshot (holds agent_id + revision; `Some` == editing mode).
    let (edit_snapshot, set_edit_snapshot) = signal(Option::<AgentEditSnapshot>::None);
    let (edit_selected_only, set_edit_selected_only) = signal(false);
    let (edit_files, set_edit_files) = signal(true);
    let (edit_documents, set_edit_documents) = signal(Vec::<Uuid>::new());
    let (edit_circles, set_edit_circles) = signal(Vec::<CircleName>::new());

    let (renaming, set_renaming) = signal(false);
    let (rename_value, set_rename_value) = signal(String::new());
    let (saving, set_saving) = signal(false);
    let (action_error, set_action_error) = signal(Option::<String>::None);
    let (confirm_forget, set_confirm_forget) = signal(Option::<PendingForget>::None);

    let selected_agent_id = Signal::derive(move || route.get().agent);
    let editing = Signal::derive(move || edit_snapshot.get().is_some());

    // Centralized browse cancellation and reset so `browse_loading` can never stay stranded.
    let reset_browse = move || {
        browse_gen.bump();
        set_browse_loading.set(false);
        set_browse_error.set(None);
        set_doc_query.set(String::new());
        set_doc_offset.set(0);
        set_page.set(None);
    };

    let browse_agent_docs =
        move |agent_id: AgentId, expected_rev: i64, q: String, offset: u32, edit_mode: bool| {
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = alive.token() else {
                return;
            };
            let Some((req_gen, gen_arc)) = browse_gen.next_token() else {
                return;
            };
            set_browse_loading.set(true);
            set_browse_error.set(None);
            let call = client.agent_documents(
                &agent_id,
                &AgentDocumentsQuery {
                    q,
                    offset,
                    edit: edit_mode,
                },
            );
            spawn_local(async move {
                let res = call.await;
                if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen
                {
                    return;
                }
                match res {
                    Ok(p) => {
                        let current_rev = agents.with_untracked(|list| {
                            list.iter().find(|a| a.id == agent_id).map(|a| a.revision)
                        });
                        let snapshot_rev = edit_snapshot.with_untracked(|snap| {
                            snap.as_ref()
                                .filter(|s| s.agent_id == agent_id)
                                .map(|s| s.revision)
                        });
                        let mismatch = p.revision != expected_rev
                            || current_rev.is_some_and(|r| r != p.revision)
                            || (edit_mode && snapshot_rev != Some(p.revision));
                        if mismatch {
                            // Discard the mismatched page immediately so `edit=true` rows never leak
                            // into read-only view and stale snapshots cannot be saved.
                            let _ = set_page.try_set(None);
                            let _ = set_edit_snapshot.try_set(None);
                            let _ = set_browse_error.try_set(Some(
                                "Access changed in another session. Refresh to review it."
                                    .to_string(),
                            ));
                        } else {
                            let _ = set_doc_offset.try_set(offset);
                            let _ = set_page.try_set(Some(p));
                        }
                    }
                    Err(err) => {
                        if is_auth_redirect_error(&err) {
                            on_auth_err(err);
                        } else {
                            let _ = set_page.try_set(None);
                            let _ = set_browse_error.try_set(Some(err.message));
                        }
                    }
                }
                let _ = set_browse_loading.try_set(false);
            });
        };

    let refresh_approvals_only = move || {
        if !secrets_enabled {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = approvals_gen.next_token() else {
            return;
        };
        set_approvals_loading.set(true);
        let call = client.secret_approvals(None);
        spawn_local(async move {
            let res = call.await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            let _ = set_now_ms.try_set(js_sys::Date::now());
            match res {
                Ok(list) => {
                    let _ = set_approvals_error.try_set(None);
                    let _ = set_approvals.try_set(list);
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        let _ = set_approvals.try_set(Vec::new());
                        let _ = set_approvals_error.try_set(Some(err));
                    }
                }
            }
            let _ = set_approvals_loaded.try_set(true);
            let _ = set_approvals_loading.try_set(false);
        });
    };

    let load_agents = move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = list_gen.next_token() else {
            return;
        };
        let approvals_tok = if secrets_enabled {
            approvals_gen.next_token()
        } else {
            None
        };
        reset_browse();
        set_edit_snapshot.set(None);
        set_loading.set(true);
        if secrets_enabled {
            set_approvals_loading.set(true);
        }
        set_renaming.set(false);
        set_action_error.set(None);
        let agents_call = client.agents();
        let approvals_call = secrets_enabled.then(|| client.secret_approvals(None));
        let inactive_call = secrets_enabled.then(|| client.inactive_agents());
        spawn_local(async move {
            let agents_res = agents_call.await;
            let approvals_res = match approvals_call {
                Some(call) => Some(call.await),
                None => None,
            };
            let inactive_res = match inactive_call {
                Some(call) => Some(call.await),
                None => None,
            };
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            let cur_now = js_sys::Date::now();
            let _ = set_now_ms.try_set(cur_now);

            // Handle approvals result explicitly (never swallow errors or keep stale grants).
            if let Some(ap_res) = approvals_res
                && approvals_tok
                    .as_ref()
                    .is_none_or(|(ag, arc)| arc.load(Ordering::Acquire) == *ag)
            {
                match ap_res {
                    Ok(ap) => {
                        let _ = set_approvals_error.try_set(None);
                        let _ = set_approvals.try_set(ap);
                    }
                    Err(err) => {
                        if is_auth_redirect_error(&err) {
                            on_auth_err(err);
                            let _ = set_approvals_loading.try_set(false);
                            let _ = set_loading.try_set(false);
                            return;
                        }
                        let _ = set_approvals.try_set(Vec::new());
                        let _ = set_approvals_error.try_set(Some(err));
                    }
                }
                let _ = set_approvals_loaded.try_set(true);
                let _ = set_approvals_loading.try_set(false);
            }

            // Handle inactive saved names explicitly.
            if let Some(inact_res) = inactive_res {
                match inact_res {
                    Ok(inact) => {
                        let _ = set_inactive_error.try_set(None);
                        let _ = set_inactive.try_set(inact);
                    }
                    Err(err) => {
                        if is_auth_redirect_error(&err) {
                            on_auth_err(err);
                            let _ = set_loading.try_set(false);
                            return;
                        }
                        let _ = set_inactive.try_set(Vec::new());
                        let _ = set_inactive_error.try_set(Some(err.message));
                    }
                }
            }

            match agents_res {
                Ok(list) => {
                    let _ = set_load_error.try_set(None);
                    // If an edit snapshot somehow remained active across refresh, invalidate it
                    // if the authoritative revision changed or the agent vanished.
                    if let Some(snap) = edit_snapshot.get_untracked() {
                        let still_matching = list
                            .iter()
                            .find(|a| a.id == snap.agent_id)
                            .is_some_and(|a| a.revision == snap.revision);
                        if !still_matching {
                            let _ = set_edit_snapshot.try_set(None);
                            let _ = set_action_error.try_set(Some(
                                "Access changed in another session. Review the updated limits before editing again."
                                    .to_string(),
                            ));
                        }
                    }
                    let sel = selected_agent_id.get_untracked();
                    let should_browse = if edit_snapshot.get_untracked().is_none() {
                        sel.as_ref().and_then(|id| {
                            list.iter()
                                .find(|a| &a.id == id && is_agent_connected(a, cur_now))
                                .map(|a| (a.id.clone(), a.revision))
                        })
                    } else {
                        None
                    };
                    let _ = set_agents.try_set(list);
                    if let Some((aid, rev)) = should_browse {
                        browse_agent_docs(aid, rev, String::new(), 0, false);
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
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
        load_agents();
    });

    // Lifecycle-managed reactive expiry clock across token expiries and approval expiries.
    let timer_slot = StoredValue::new_local(Option::<TimeoutHandle>::None);
    Effect::new(move || {
        let cur_now = now_ms.get();
        let ag_list = agents.get();
        let ap_list = approvals.get();
        timer_slot.update_value(|slot| {
            *slot = None;
        });
        let deadlines = ag_list
            .iter()
            .flat_map(|a| a.tokens.iter().map(|t| js_sys::Date::parse(&t.until)))
            .chain(
                ap_list
                    .iter()
                    .filter_map(|r| r.expires_at.as_deref())
                    .map(js_sys::Date::parse),
            );
        if let Some(delay) = next_deadline_delay_ms(deadlines, cur_now, 10_000) {
            let handle = TimeoutHandle::schedule(delay, move || {
                let _ = set_now_ms.try_set(js_sys::Date::now());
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

    // Refresh directory on window focus when idle.
    let focus_handle = window_event_listener(ev::focus, move |_| {
        if !loading.get_untracked()
            && !saving.get_untracked()
            && !browse_loading.get_untracked()
            && edit_snapshot.get_untracked().is_none()
            && !renaming.get_untracked()
            && selected_agent_id.get_untracked().is_none()
            && dir_query.get_untracked().trim().is_empty()
        {
            load_agents();
        }
    });
    on_cleanup(move || focus_handle.remove());

    // React to URL selection changes (directory <-> detail or switching agent).
    let last_selected = StoredValue::new(selected_agent_id.get_untracked());
    Effect::new(move || {
        let next = selected_agent_id.get();
        let changed = last_selected
            .try_get_value()
            .is_none_or(|prev| prev != next);
        if changed {
            last_selected.set_value(next.clone());
            reset_browse();
            set_edit_snapshot.set(None);
            set_renaming.set(false);
            set_action_error.set(None);
            if let Some(aid) = next {
                let cur_now = js_sys::Date::now();
                let target = agents.with_untracked(|list| {
                    list.iter()
                        .find(|a| a.id == aid)
                        .map(|a| (is_agent_connected(a, cur_now), a.revision))
                });
                if let Some((true, rev)) = target {
                    browse_agent_docs(aid, rev, String::new(), 0, false);
                }
            }
        }
    });

    let submit_rename = move |raw: String| {
        if saving.get_untracked() || loading.get_untracked() {
            return;
        }
        let Some(agent_id) = selected_agent_id.get_untracked() else {
            return;
        };
        let next_name = match AgentName::try_new(raw) {
            Ok(n) => n,
            Err(err) => {
                set_action_error.set(Some(err.to_string()));
                return;
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_saving.set(true);
        set_action_error.set(None);
        let call = client.rename_agent(&agent_id, &next_name);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_saving.try_set(false);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = set_renaming.try_set(false);
                        load_agents();
                    }
                    on_flash(format!("Renamed agent to \"{next_name}\"."));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else if alive_tok.load(Ordering::Acquire) {
                        if err.ambiguous {
                            load_agents();
                        }
                        let _ = set_action_error.try_set(Some(err.message));
                    } else {
                        on_flash(format!("Could not rename agent: {}", err.message));
                    }
                }
            }
        });
    };

    let on_rename_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        submit_rename(rename_value.get_untracked());
    };

    let save_access = move || {
        if saving.get_untracked() || loading.get_untracked() || browse_loading.get_untracked() {
            return;
        }
        let snap = edit_snapshot.get_untracked();
        let current_agent = snap.as_ref().and_then(|s| {
            agents.with_untracked(|list| list.iter().find(|a| a.id == s.agent_id).cloned())
        });
        let loaded_page = page.get_untracked();
        let has_err = browse_error.get_untracked().is_some();
        let (agent_id, revision) = match validate_edit_save(
            snap.as_ref(),
            current_agent.as_ref(),
            loaded_page.as_ref(),
            has_err,
        ) {
            Ok(pair) => pair,
            Err(msg) => {
                set_action_error.set(Some(msg.to_string()));
                return;
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let selected_only = edit_selected_only.get_untracked();
        let req = AgentLimitsRequest {
            revision,
            selected: selected_only,
            files: edit_files.get_untracked(),
            documents: if selected_only {
                edit_documents.get_untracked()
            } else {
                Vec::new()
            },
            circles: if selected_only {
                edit_circles.get_untracked()
            } else {
                Vec::new()
            },
        };
        set_saving.set(true);
        set_action_error.set(None);
        let call = client.update_agent_access(&agent_id, &req);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_saving.try_set(false);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        let _ = set_edit_snapshot.try_set(None);
                        load_agents();
                    }
                    on_flash("Agent access updated.".to_string());
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else if alive_tok.load(Ordering::Acquire) {
                        if err.status == 409 {
                            // Server rejected stale revision: discard stale snapshot and force fresh edit.
                            let _ = set_edit_snapshot.try_set(None);
                            let _ = set_page.try_set(None);
                        }
                        if err.ambiguous || err.status == 409 {
                            load_agents();
                        }
                        let _ = set_action_error.try_set(Some(err.message));
                    } else {
                        on_flash(format!("Could not update agent access: {}", err.message));
                    }
                }
            }
        });
    };

    let execute_forget = move |()| {
        let Some(pending) = confirm_forget.get_untracked() else {
            return;
        };
        set_confirm_forget.set(None);
        if saving.get_untracked() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_saving.set(true);
        let call = client.forget_agent(&pending.agent_id);
        spawn_local(async move {
            let res = call.await;
            if alive_tok.load(Ordering::Acquire) {
                let _ = set_saving.try_set(false);
            }
            match res {
                Ok(_) => {
                    if alive_tok.load(Ordering::Acquire) {
                        load_agents();
                    }
                    on_flash(format!("Forgot saved agent name \"{}\".", pending.label));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        if err.ambiguous && alive_tok.load(Ordering::Acquire) {
                            load_agents();
                        }
                        on_flash(format!("Could not forget agent: {}", err.message));
                    }
                }
            }
        });
    };

    let open_forget = move |agent_id: AgentId, label: String| {
        if overlay_state.is_some_and(|o| o.search_open.get_untracked()) || saving.get_untracked() {
            return;
        }
        set_confirm_forget.set(Some(PendingForget {
            spec: ConfirmDialogSpec {
                title: format!("Forget {label}?"),
                body: "This releases the saved name. Audit history stays available.".to_string(),
                confirm_label: "Forget".to_string(),
                danger: true,
            },
            agent_id,
            label,
        }));
    };

    let shared_approvals = SharedApprovals {
        rows: approvals,
        loaded: approvals_loaded,
        loading: approvals_loading,
        error: approvals_error,
        now_ms,
        refresh: Callback::new(move |()| refresh_approvals_only()),
    };

    let show_embedded_approvals = Memo::new(move |_| {
        if !secrets_enabled || editing.get() {
            return false;
        }
        let Some(sel_id) = selected_agent_id.get() else {
            return false;
        };
        let has_agent = agents.with(|list| list.iter().any(|a| a.id == sel_id));
        if has_agent {
            return true;
        }
        let cur_now = now_ms.get();
        approvals.with(|list| {
            list.iter().any(|r| {
                !is_expired_iso(r.expires_at.as_deref(), cur_now)
                    && (access_agent_id(r) == &sel_id || r.agent_id == sel_id)
            })
        })
    });

    let confirm_busy = Signal::derive(|| false);

    view! {
        <div>
            <div class="sheet-header">
                <div>
                    <h2 class="u-m-0">"Agent access"</h2>
                    <div class="muted">"Control which documents, ordinary files, and circles each connected AI assistant can access."</div>
                </div>
                <button
                    type="button"
                    class="btn btn-sm"
                    disabled=move || loading.get() || saving.get()
                    on:click=move |_| load_agents()
                >
                    {move || if loading.get() { "Refreshing..." } else { "Refresh" }}
                </button>
            </div>

            {move || load_error.get().map(|err| view! {
                <div class="banner banner-err">
                    <span>{format!("Could not load agents: {}", err.message)}</span>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get()
                        on:click=move |_| load_agents()
                    >
                        "Retry"
                    </button>
                </div>
            })}

            {move || (secrets_enabled && selected_agent_id.get().is_none()).then(|| approvals_error.get().map(|err| view! {
                <div class="banner banner-warn">
                    <span>{format!("Could not load secret approvals: {}", err.message)}</span>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get() || approvals_loading.get()
                        on:click=move |_| refresh_approvals_only()
                    >
                        "Retry"
                    </button>
                </div>
            }))}

            {move || (secrets_enabled && selected_agent_id.get().is_none()).then(|| inactive_error.get().map(|msg| view! {
                <div class="banner banner-warn">
                    <span>{format!("Could not load saved agent names: {msg}")}</span>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get()
                        on:click=move |_| load_agents()
                    >
                        "Retry"
                    </button>
                </div>
            }))}

            {move || action_error.get().map(|err| view! {
                <div class="banner banner-err"><span>{err}</span></div>
            })}

            {move || {
                let cur_now = now_ms.get();
                let all_agents = agents.get();
                let live_approvals: Vec<SecretApprovalView> = approvals
                    .get()
                    .into_iter()
                    .filter(|r| !is_expired_iso(r.expires_at.as_deref(), cur_now))
                    .collect();
                let all_inactive = inactive.get();
                let has_approvals_error = approvals_error.get().is_some();
                let by_agent: HashMap<AgentId, _> = group_approvals_by_agent(&live_approvals)
                    .into_iter()
                    .map(|g| (g.id.clone(), g))
                    .collect();
                let inactive_ids: HashSet<AgentId> =
                    all_inactive.iter().map(|i| i.agent_id.clone()).collect();

                // Agent detail view
                if let Some(sel_id) = selected_agent_id.get() {
                    let maybe_agent = all_agents.into_iter().find(|a| a.id == sel_id);
                    let fallback_approval = by_agent
                        .get(&sel_id)
                        .map(|g| g.first.clone())
                        .or_else(|| live_approvals.iter().find(|r| r.agent_id == sel_id).cloned());

                    let Some(agent) = maybe_agent else {
                        if let Some(fallback) = fallback_approval.filter(|_| secrets_enabled) {
                            return view! {
                                <div>
                                    <div class="filter-bar">
                                        <div class="pill-group u-items-center">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                on:click=move |_| {
                                                    let _ = on_select_route.try_run(SettingsRoute::agents(None));
                                                }
                                            >
                                                "All agents"
                                            </button>
                                            <h3 class="u-m-0">{agent_label(&fallback)}</h3>
                                            <span class="badge">"Approvals only"</span>
                                        </div>
                                    </div>
                                    <p class="muted">
                                        "This agent has historical secret approvals without a recent MCP connection record."
                                    </p>
                                </div>
                            }.into_any();
                        }
                        return view! {
                            <div class="section-card">
                                <button
                                    type="button"
                                    class="btn btn-sm u-mb-10"
                                    on:click=move |_| {
                                        let _ = on_select_route.try_run(SettingsRoute::agents(None));
                                    }
                                >
                                    "All agents"
                                </button>
                                <p class="muted">
                                    {if !loaded.get() || loading.get() {
                                        "Loading agent details..."
                                    } else {
                                        "This agent is unavailable."
                                    }}
                                </p>
                            </div>
                        }.into_any();
                    };

                    let connected = is_agent_connected(&agent, cur_now);
                    let active_scopes = active_agent_scopes(&agent, cur_now);
                    let agent_id_edit = agent.id.clone();
                    let agent_id_search = agent.id.clone();
                    let agent_id_prev = agent.id.clone();
                    let agent_id_next = agent.id.clone();
                    let agent_id_cancel = agent.id.clone();
                    let agent_name_init = agent.name.clone();
                    let agent_revision = agent.revision;
                    let is_external_as = agent.client == "external-as";
                    let can_rename = !is_external_as;

                    let init_selected = agent.selected;
                    let init_files = agent.files;
                    let init_docs = agent.documents.clone();
                    let init_circles = agent.circles.clone();

                    let approved_doc_ids: HashSet<Uuid> = live_approvals
                        .iter()
                        .filter(|r| {
                            (access_agent_id(r) == &agent.id || r.agent_id == agent.id)
                                && r.available
                                && !r.decision.is_pending()
                        })
                        .map(|r| r.document_id)
                        .collect();

                    let agent_for_rows = agent.clone();
                    let scopes_for_rows = active_scopes.clone();
                    let empty_selection =
                        agent.selected && agent.documents.is_empty() && agent.circles.is_empty();
                    let has_notes = !empty_selection && active_scopes.contains("context:read");
                    let has_downloads = !empty_selection && active_scopes.contains("vault:read");
                    let has_secrets_cap = secrets_enabled && (has_notes || has_downloads);
                    let granted_secrets_count = live_approvals
                        .iter()
                        .filter(|r| {
                            (access_agent_id(r) == &agent.id || r.agent_id == agent.id)
                                && r.available
                                && !r.decision.is_pending()
                        })
                        .count();
                    let docs_cap_label = if has_notes && active_scopes.contains("context:write") {
                        "Read and edit"
                    } else if has_notes {
                        "Read"
                    } else {
                        "No access"
                    };
                    let files_cap_label = if has_downloads && active_scopes.contains("vault:write") {
                        "Read and upload"
                    } else if has_downloads {
                        "Read"
                    } else {
                        "No access"
                    };
                    let secrets_cap_label = if !has_secrets_cap {
                        "No access".to_string()
                    } else if granted_secrets_count > 0 {
                        format!("{granted_secrets_count} approved")
                    } else {
                        "Ask first".to_string()
                    };
                    let sources_notice = (sources_enabled && active_scopes.contains("sources:read"))
                        .then(|| {
                            if active_scopes.contains("sources:write") {
                                "Connected sources can be read and managed."
                            } else {
                                "Connected sources can be read."
                            }
                        });
                    let scope_summary_text = if empty_selection {
                        "No documents or circles selected. This agent cannot access your documents."
                            .to_string()
                    } else if agent.selected {
                        if agent.circles.is_empty() {
                            "Selected documents only.".to_string()
                        } else {
                            let cnames: Vec<&str> =
                                agent.circles.iter().map(CircleName::as_str).collect();
                            format!(
                                "Selected documents only. Included through {}.",
                                cnames.join(", ")
                            )
                        }
                    } else {
                        "All documents you can access, subject to your role on each one."
                            .to_string()
                    };
                    let reset_default_name = fallback_approval
                        .as_ref()
                        .filter(|fb| {
                            fb.custom_name
                                .as_deref()
                                .is_some_and(|c| !c.trim().is_empty())
                        })
                        .and_then(|fb| {
                            fb.default_name
                                .as_deref()
                                .map(str::trim)
                                .filter(|d| !d.is_empty())
                                .map(str::to_string)
                        });
                    let seen_rel = format_relative_past(Some(&agent.seen), "-");
                    let seen_raw = agent.seen.clone();

                    return view! {
                        <div>
                            <div class="filter-bar">
                                <div class="pill-group u-items-center">
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| {
                                            let _ = on_select_route.try_run(SettingsRoute::agents(None));
                                        }
                                    >
                                        "All agents"
                                    </button>
                                    <h3 class="u-m-0">{agent.name.clone()}</h3>
                                    <span class="badge">
                                        {if connected { "Connected" } else { "Disconnected" }}
                                    </span>
                                </div>
                                <div class="pill-group">
                                    {(can_rename && !editing.get() && !renaming.get()).then(|| {
                                        let initial = agent_name_init.clone();
                                        view! {
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || loading.get() || saving.get()
                                                on:click=move |_| {
                                                    set_rename_value.set(initial.clone());
                                                    set_renaming.set(true);
                                                }
                                            >
                                                "Rename"
                                            </button>
                                        }
                                    })}
                                    {(!editing.get() && !renaming.get()).then(|| {
                                        let aid = agent_id_edit.clone();
                                        let docs = init_docs.clone();
                                        let circs = init_circles.clone();
                                        view! {
                                            <button
                                                type="button"
                                                class="btn btn-primary btn-sm"
                                                disabled=move || {
                                                    loading.get()
                                                        || saving.get()
                                                        || browse_loading.get()
                                                        || load_error.get().is_some()
                                                }
                                                on:click=move |_| {
                                                    if loading.get_untracked()
                                                        || saving.get_untracked()
                                                        || browse_loading.get_untracked()
                                                    {
                                                        return;
                                                    }
                                                    set_action_error.set(None);
                                                    set_edit_snapshot.set(Some(AgentEditSnapshot {
                                                        agent_id: aid.clone(),
                                                        revision: agent_revision,
                                                    }));
                                                    set_edit_selected_only.set(init_selected);
                                                    set_edit_files.set(init_files);
                                                    set_edit_documents.set(docs.clone());
                                                    set_edit_circles.set(circs.clone());
                                                    reset_browse();
                                                    browse_agent_docs(
                                                        aid.clone(),
                                                        agent_revision,
                                                        String::new(),
                                                        0,
                                                        true,
                                                    );
                                                }
                                            >
                                                "Edit access"
                                            </button>
                                        }
                                    })}
                                </div>
                            </div>

                            {move || renaming.get().then(|| {
                                let reset_name = reset_default_name.clone();
                                view! {
                                    <form class="section-card inline-form" on:submit=on_rename_submit>
                                        <input
                                            type="text"
                                            class="text-input"
                                            aria-label="Agent display name"
                                            maxlength="80"
                                            disabled=move || saving.get()
                                            prop:value=move || rename_value.get()
                                            on:input=move |ev| set_rename_value.set(event_target_value(&ev))
                                        />
                                        <button
                                            type="submit"
                                            class="btn btn-primary btn-sm"
                                            disabled=move || saving.get() || rename_value.get().trim().is_empty()
                                        >
                                            "Save name"
                                        </button>
                                        {reset_name.map(|def_name| {
                                            let def_click = def_name.clone();
                                            view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    disabled=move || saving.get()
                                                    on:click=move |_| {
                                                        set_rename_value.set(def_click.clone());
                                                        submit_rename(def_click.clone());
                                                    }
                                                >
                                                    {format!("Reset to {def_name}")}
                                                </button>
                                            }
                                        })}
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            disabled=move || saving.get()
                                            on:click=move |_| set_renaming.set(false)
                                        >
                                            "Cancel"
                                        </button>
                                    </form>
                                }
                            })}

                            {is_external_as.then(|| view! {
                                <p class="muted u-text-13">
                                    "These limits apply to all unidentified apps on this account."
                                </p>
                            })}

                            <details class="section-card" aria-label="Sign-in and permissions">
                                <summary class="u-pointer muted u-text-13">"Sign-in and permissions"</summary>
                                <div class="muted u-text-12 u-mt-8 u-flex u-flex-col u-gap-4">
                                    <div class="mono">{format!("{} / {}", agent.issuer, agent.client)}</div>
                                    <div title=seen_raw>
                                        {format!(
                                            "Last seen {seen_rel}. Permissions reflect tokens seen here until their expiry. Signing out or revoking a token can end access sooner."
                                        )}
                                    </div>
                                    {agent
                                        .tokens
                                        .iter()
                                        .filter(|t| js_sys::Date::parse(&t.until) > cur_now)
                                        .map(|tok| {
                                            let scope_line = if tok.scopes.is_empty() {
                                                "No permissions".to_string()
                                            } else {
                                                tok.scopes.join(", ")
                                            };
                                            let exp_rel = format_relative_future(&tok.until);
                                            let exp_raw = tok.until.clone();
                                            view! {
                                                <div class="u-mt-4">
                                                    <code class="mono">{scope_line}</code>
                                                    <span class="u-ml-8" title=exp_raw>{format!("Expires {exp_rel}")}</span>
                                                </div>
                                            }
                                        })
                                        .collect_view()}
                                </div>
                            </details>

                            {move || (!editing.get()).then(|| {
                                let seen_r = seen_rel.clone();
                                let sec_lbl = secrets_cap_label.clone();
                                let scope_txt = scope_summary_text.clone();
                                view! {
                                    <section class="section-card" aria-label="Agent capability summary">
                                        {if !connected {
                                            view! {
                                                <div>
                                                    <p class="u-mt-0">
                                                        <strong>"Disconnected"</strong>
                                                        {format!(" - Last seen {seen_r}")}
                                                    </p>
                                                    <p class="muted u-text-13 u-mb-0">
                                                        "Saved limits and approvals apply when this agent reconnects."
                                                    </p>
                                                </div>
                                            }.into_any()
                                        } else {
                                            view! {
                                                <div>
                                                    <div class="agent-summary-grid">
                                                        <div class="agent-summary-cell">
                                                            <span class="muted u-text-12">"Documents"</span>
                                                            <strong>{docs_cap_label}</strong>
                                                        </div>
                                                        <div class="agent-summary-cell">
                                                            <span class="muted u-text-12">"Ordinary files"</span>
                                                            <strong>{files_cap_label}</strong>
                                                        </div>
                                                        {secrets_enabled.then(|| view! {
                                                            <div class="agent-summary-cell">
                                                                <span class="muted u-text-12">"Secrets"</span>
                                                                <strong>{sec_lbl}</strong>
                                                            </div>
                                                        })}
                                                    </div>
                                                    {sources_notice.map(|msg| view! {
                                                        <p class="muted u-text-13 u-mt-8 u-mb-0">{msg}</p>
                                                    })}
                                                </div>
                                            }.into_any()
                                        }}
                                        <p class="muted u-text-13 u-mt-8 u-mb-0">{scope_txt}</p>
                                    </section>
                                }
                            })}

                            {move || editing.get().then(|| {
                                let aid_cancel = agent_id_cancel.clone();
                                let available_circles = page.get().map(|p| p.circles).unwrap_or_default();
                                let snap_rev = edit_snapshot.get().map(|s| s.revision);
                                let page_ready = page.get().is_some_and(|p| Some(p.revision) == snap_rev);
                                view! {
                                    <section class="section-card" aria-label="Edit agent access limits">
                                        <h3 class="u-mt-0">"Access scope"</h3>
                                        {(!is_external_as).then(|| view! {
                                            <p class="muted u-mt-0 u-text-13">
                                                "Changes apply to this agent on all devices using this account."
                                            </p>
                                        })}
                                        <div class="pill-group u-mb-10">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                class:btn-primary=move || !edit_selected_only.get()
                                                disabled=move || saving.get()
                                                on:click=move |_| set_edit_selected_only.set(false)
                                            >
                                                "All documents"
                                            </button>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                class:btn-primary=move || edit_selected_only.get()
                                                disabled=move || saving.get()
                                                on:click=move |_| set_edit_selected_only.set(true)
                                            >
                                                "Selected documents & circles"
                                            </button>
                                        </div>

                                        {move || edit_selected_only.get().then(|| {
                                            let doc_count = edit_documents.with(Vec::len);
                                            let circ_count = edit_circles.with(Vec::len);
                                            let doc_word = if doc_count == 1 { "document" } else { "documents" };
                                            let circ_word = if circ_count == 1 { "circle" } else { "circles" };
                                            view! {
                                                <div class="u-mb-12">
                                                    <p class="muted u-mb-8-only u-text-12">
                                                        "Includes future documents in selected circles. The agent cannot create documents, change sharing, or use external sources."
                                                    </p>
                                                    {(!available_circles.is_empty()).then(|| view! {
                                                        <div class="u-mb-8">
                                                            <div class="muted u-text-12 u-mb-6">
                                                                "Include circles:"
                                                            </div>
                                                            <div class="pill-group">
                                                                {available_circles.clone().into_iter().map(|cname| {
                                                                    let c_check = cname.clone();
                                                                    let c_toggle = cname.clone();
                                                                    let c_label = cname.as_str().to_string();
                                                                    view! {
                                                                        <label class="checkbox-label">
                                                                            <input
                                                                                type="checkbox"
                                                                                disabled=move || saving.get()
                                                                                prop:checked=move || edit_circles.with(|list| list.contains(&c_check))
                                                                                on:change=move |_| {
                                                                                    set_edit_circles.update(|list| toggle_item(list, c_toggle.clone()));
                                                                                }
                                                                            />
                                                                            <span>{c_label}</span>
                                                                        </label>
                                                                    }
                                                                }).collect_view()}
                                                            </div>
                                                        </div>
                                                    })}
                                                    <div class="u-text-13 u-mb-6">
                                                        {format!("{doc_count} {doc_word} and {circ_count} {circ_word} selected.")}
                                                        {(doc_count == 0 && circ_count == 0).then(|| view! {
                                                            <strong class="u-ml-6">"No documents will be accessible."</strong>
                                                        })}
                                                    </div>
                                                    <div class="banner banner-warn u-mb-8">
                                                        <span>"Saving removes secret approvals and pending requests for excluded documents."</span>
                                                    </div>
                                                </div>
                                            }
                                        })}

                                        <label class="checkbox-label u-mb-4">
                                            <input
                                                type="checkbox"
                                                disabled=move || saving.get()
                                                prop:checked=move || edit_files.get()
                                                on:change=move |ev| {
                                                    if let Some(target) = ev.target()
                                                        && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                    {
                                                        set_edit_files.set(input.checked());
                                                    }
                                                }
                                            />
                                            <span>"Allow ordinary file access"</span>
                                        </label>
                                        <div class="muted u-text-12 u-mb-12">
                                            "Secret files and fields still require your approval."
                                        </div>

                                        <div class="pill-group">
                                            <button
                                                type="button"
                                                class="btn btn-primary btn-sm"
                                                disabled=move || {
                                                    loading.get()
                                                        || saving.get()
                                                        || browse_loading.get()
                                                        || browse_error.get().is_some()
                                                        || !page_ready
                                                }
                                                on:click=move |_| save_access()
                                            >
                                                {move || if saving.get() { "Saving..." } else { "Save access" }}
                                            </button>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || saving.get()
                                                on:click=move |_| {
                                                    set_edit_snapshot.set(None);
                                                    reset_browse();
                                                    if connected {
                                                        browse_agent_docs(
                                                            aid_cancel.clone(),
                                                            agent_revision,
                                                            String::new(),
                                                            0,
                                                            false,
                                                        );
                                                    }
                                                }
                                            >
                                                "Cancel"
                                            </button>
                                        </div>
                                    </section>
                                }
                            })}

                            {move || {
                                let show_section = if editing.get() {
                                    edit_selected_only.get()
                                } else {
                                    connected
                                };
                                let has_browse_err = browse_error.get().is_some();
                                if !show_section && !has_browse_err {
                                    return ().into_any();
                                }
                                let aid_s = agent_id_search.clone();
                                let aid_p = agent_id_prev.clone();
                                let aid_n = agent_id_next.clone();
                                let agent_rows = agent_for_rows.clone();
                                let scopes_rows = scopes_for_rows.clone();
                                let approved_ids = approved_doc_ids.clone();
                                view! {
                                    <section class="section-card" aria-label="Accessible documents">
                                        <div class="filter-bar">
                                            <h3 class="u-m-0">
                                                {move || if editing.get() { "Select documents" } else { "Documents in scope" }}
                                            </h3>
                                            {show_section.then(|| view! {
                                                <form
                                                    class="inline-form u-m-0"
                                                    on:submit=move |ev: ev::SubmitEvent| {
                                                        ev.prevent_default();
                                                        let exp_rev = edit_snapshot
                                                            .get_untracked()
                                                            .map_or(agent_revision, |s| s.revision);
                                                        browse_agent_docs(
                                                            aid_s.clone(),
                                                            exp_rev,
                                                            doc_query.get_untracked(),
                                                            0,
                                                            editing.get_untracked(),
                                                        );
                                                    }
                                                >
                                                    <input
                                                        type="search"
                                                        class="text-input"
                                                        placeholder="Filter documents..."
                                                        aria-label="Filter documents"
                                                        prop:value=move || doc_query.get()
                                                        on:input=move |ev| set_doc_query.set(event_target_value(&ev))
                                                    />
                                                    <button type="submit" class="btn btn-sm" disabled=move || browse_loading.get()>
                                                        "Filter"
                                                    </button>
                                                </form>
                                            })}
                                        </div>

                                        {move || browse_error.get().map(|err| view! {
                                            <div class="banner banner-err"><span>{err}</span></div>
                                        })}

                                        {move || {
                                            if !show_section {
                                                return ().into_any();
                                            }
                                            if browse_loading.get() && page.get().is_none() {
                                                return view! { <p class="muted">"Loading documents..."</p> }.into_any();
                                            }
                                            let Some(p) = page.get() else {
                                                return view! { <p class="muted">"No documents loaded."</p> }.into_any();
                                            };
                                            let has_more = p.documents.len() > AGENTS_PER_PAGE as usize;
                                            let visible_docs: Vec<AgentDocumentView> = p
                                                .documents
                                                .into_iter()
                                                .take(AGENTS_PER_PAGE as usize)
                                                .collect();
                                            let cur_offset = doc_offset.get();
                                            let aid_prev_btn = aid_p.clone();
                                            let aid_next_btn = aid_n.clone();
                                            let is_edit = editing.get();
                                            let show_checkboxes = is_edit && edit_selected_only.get();

                                            view! {
                                                <div>
                                                    {if visible_docs.is_empty() {
                                                        view! { <p class="muted">"No documents match the current view."</p> }.into_any()
                                                    } else {
                                                        view! {
                                                            <div class="table-card">
                                                                <table>
                                                                    <thead>
                                                                        <tr>
                                                                            {show_checkboxes.then(|| view! { <th>"Direct"</th> })}
                                                                            <th>"Document"</th>
                                                                            <th>"Space"</th>
                                                                            <th>{if is_edit { "Included by" } else { "Access" }}</th>
                                                                        </tr>
                                                                    </thead>
                                                                    <tbody>
                                                                        {visible_docs.into_iter().map(|row| {
                                                                            let doc_id = row.id;
                                                                            let row_circles = row.circles.clone();
                                                                            let row_files = row.files.clone();
                                                                            let row_archived = row.archived;
                                                                            let access_text = format_document_access(
                                                                                &agent_rows,
                                                                                &scopes_rows,
                                                                                &row,
                                                                                secrets_enabled,
                                                                                approved_ids.contains(&doc_id),
                                                                                connected,
                                                                            );
                                                                            let doc_href = format!("/?document={doc_id}");
                                                                            view! {
                                                                                <tr>
                                                                                    {show_checkboxes.then(|| view! {
                                                                                        <td>
                                                                                            <input
                                                                                                type="checkbox"
                                                                                                aria-label=format!("Include {}", row.title)
                                                                                                disabled=move || saving.get()
                                                                                                prop:checked=move || {
                                                                                                    edit_documents.with(|list| list.contains(&doc_id))
                                                                                                }
                                                                                                on:change=move |_| {
                                                                                                    set_edit_documents.update(|list| toggle_item(list, doc_id));
                                                                                                }
                                                                                            />
                                                                                        </td>
                                                                                    })}
                                                                                    <td>
                                                                                        {if is_edit {
                                                                                            view! {
                                                                                                <a
                                                                                                    href=doc_href
                                                                                                    target="_blank"
                                                                                                    rel="noopener noreferrer"
                                                                                                    class="inline-link"
                                                                                                >
                                                                                                    {row.title}
                                                                                                </a>
                                                                                            }.into_any()
                                                                                        } else {
                                                                                            view! {
                                                                                                <button
                                                                                                    type="button"
                                                                                                    class="btn btn-sm"
                                                                                                    on:click=move |_| {
                                                                                                        let _ = on_open_doc.try_run(doc_id);
                                                                                                    }
                                                                                                >
                                                                                                    {row.title}
                                                                                                </button>
                                                                                            }.into_any()
                                                                                        }}
                                                                                    </td>
                                                                                    <td>
                                                                                        <span class="badge">{row.space}</span>
                                                                                        {row_archived.then(|| view! {
                                                                                            <span class="badge badge-warn u-ml-4">"Archived"</span>
                                                                                        })}
                                                                                    </td>
                                                                                    <td class="muted">
                                                                                        {if is_edit {
                                                                                            view! {
                                                                                                <span>
                                                                                                    {move || {
                                                                                                        if !edit_selected_only.get() {
                                                                                                            "All documents".to_string()
                                                                                                        } else {
                                                                                                            format_edit_inclusion(
                                                                                                                doc_id,
                                                                                                                &row_circles,
                                                                                                                &edit_documents.get(),
                                                                                                                &edit_circles.get(),
                                                                                                            )
                                                                                                        }
                                                                                                    }}
                                                                                                </span>
                                                                                            }.into_any()
                                                                                        } else {
                                                                                            let show_files = has_downloads && !row_archived && !row_files.is_empty();
                                                                                            let fcount = row_files.len();
                                                                                            view! {
                                                                                                <div>
                                                                                                    <span>{access_text}</span>
                                                                                                    {show_files.then(|| view! {
                                                                                                        <details class="u-mt-4">
                                                                                                            <summary class="u-pointer u-text-12">
                                                                                                                {format!("{fcount} {}", if fcount == 1 { "file" } else { "files" })}
                                                                                                            </summary>
                                                                                                            <div class="u-flex u-flex-col u-gap-2 u-mt-4">
                                                                                                                {row_files.into_iter().map(|fname| view! {
                                                                                                                    <small class="mono">{fname}</small>
                                                                                                                }).collect_view()}
                                                                                                            </div>
                                                                                                        </details>
                                                                                                    })}
                                                                                                </div>
                                                                                            }.into_any()
                                                                                        }}
                                                                                    </td>
                                                                                </tr>
                                                                            }
                                                                        }).collect_view()}
                                                                    </tbody>
                                                                </table>
                                                            </div>
                                                        }.into_any()
                                                    }}

                                                    {(cur_offset > 0 || has_more).then(|| view! {
                                                        <div class="pill-group u-mt-10">
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                disabled=move || browse_loading.get() || cur_offset == 0
                                                                on:click=move |_| {
                                                                    let prev_offset = cur_offset.saturating_sub(AGENTS_PER_PAGE);
                                                                    let exp_rev = edit_snapshot
                                                                        .get_untracked()
                                                                        .map_or(agent_revision, |s| s.revision);
                                                                    browse_agent_docs(
                                                                        aid_prev_btn.clone(),
                                                                        exp_rev,
                                                                        doc_query.get_untracked(),
                                                                        prev_offset,
                                                                        editing.get_untracked(),
                                                                    );
                                                                }
                                                            >
                                                                "Previous"
                                                            </button>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                disabled=move || browse_loading.get() || !has_more
                                                                on:click=move |_| {
                                                                    let exp_rev = edit_snapshot
                                                                        .get_untracked()
                                                                        .map_or(agent_revision, |s| s.revision);
                                                                    browse_agent_docs(
                                                                        aid_next_btn.clone(),
                                                                        exp_rev,
                                                                        doc_query.get_untracked(),
                                                                        cur_offset.saturating_add(AGENTS_PER_PAGE),
                                                                        editing.get_untracked(),
                                                                    );
                                                                }
                                                            >
                                                                "Next"
                                                            </button>
                                                        </div>
                                                    })}
                                                </div>
                                            }.into_any()
                                        }}
                                    </section>
                                }.into_any()
                            }}
                        </div>
                    }.into_any();
                }

                // Directory view (merges connected/seen agents + approval-only agents)
                let directory = merge_directory_entries(&all_agents, &live_approvals);
                if !loaded.get() && directory.is_empty() {
                    return view! { <p class="muted">"Loading connected agents..."</p> }.into_any();
                }

                let q = dir_query.get().trim().to_ascii_lowercase();
                let filtered: Vec<DirectoryEntry> = directory
                    .iter()
                    .filter(|entry| {
                        q.is_empty()
                            || entry.name.to_ascii_lowercase().contains(&q)
                            || entry.agent.as_ref().is_some_and(|a| {
                                a.client.to_ascii_lowercase().contains(&q)
                                    || a.issuer.to_ascii_lowercase().contains(&q)
                            })
                            || by_agent
                                .get(&entry.id)
                                .and_then(|g| g.first.default_name.as_deref())
                                .is_some_and(|d| d.to_ascii_lowercase().contains(&q))
                    })
                    .cloned()
                    .collect();

                let dir_ids: HashSet<&AgentId> = directory.iter().map(|e| &e.id).collect();
                let older_inactive: Vec<InactiveAgentView> = all_inactive
                    .into_iter()
                    .filter(|row| !dir_ids.contains(&row.agent_id))
                    .collect();

                view! {
                    <div>
                        {(!directory.is_empty()).then(|| view! {
                            <div class="filter-bar">
                                <input
                                    type="search"
                                    class="text-input"
                                    placeholder="Filter agents..."
                                    aria-label="Filter agents"
                                    prop:value=move || dir_query.get()
                                    on:input=move |ev| set_dir_query.set(event_target_value(&ev))
                                />
                            </div>
                        })}

                        {if directory.is_empty() {
                            view! {
                                <div class="section-card">
                                    <p class="muted u-m-0">
                                        "Connected agents appear here after their first MCP request."
                                    </p>
                                </div>
                            }.into_any()
                        } else if filtered.is_empty() {
                            view! { <p class="muted">"No matching agents."</p> }.into_any()
                        } else {
                            view! {
                                <div class="table-card">
                                    <table>
                                        <thead>
                                            <tr>
                                                <th>"Agent"</th>
                                                <th>"Document limit"</th>
                                                {secrets_enabled.then(|| view! { <th>"Secrets"</th> })}
                                                <th>"Last seen"</th>
                                                <th>"Actions"</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            {filtered.into_iter().map(|entry| {
                                                let aid_open = entry.id.clone();
                                                let aid_manage = entry.id.clone();
                                                let aid_forget = entry.id.clone();
                                                let name_forget = entry.name.clone();
                                                let is_inactive = inactive_ids.contains(&entry.id);
                                                let (connected, subtitle, limit_label, seen_label, seen_raw) = match entry.agent {
                                                    Some(ref a) => {
                                                        let conn = is_agent_connected(a, cur_now);
                                                        let limit = if !a.selected {
                                                            "All documents"
                                                        } else if !a.documents.is_empty() || !a.circles.is_empty() {
                                                            "Selected"
                                                        } else {
                                                            "None"
                                                        };
                                                        let sub = if a.client == "external-as" {
                                                            a.issuer.clone()
                                                        } else {
                                                            a.client.clone()
                                                        };
                                                        (
                                                            conn,
                                                            sub,
                                                            limit,
                                                            format_relative_past(Some(&a.seen), "-"),
                                                            a.seen.clone(),
                                                        )
                                                    }
                                                    None => (
                                                        false,
                                                        "Approvals only".to_string(),
                                                        "-",
                                                        "-".to_string(),
                                                        String::new(),
                                                    ),
                                                };
                                                let group = by_agent.get(&entry.id);
                                                let secrets_summary = if has_approvals_error {
                                                    "Unavailable".to_string()
                                                } else {
                                                    match group {
                                                        Some(g) if g.pending > 0 => format!("{} pending", g.pending),
                                                        Some(g) if g.granted > 0 => format!("{} approved", g.granted),
                                                        _ => "None".to_string(),
                                                    }
                                                };
                                                view! {
                                                    <tr
                                                        class="clickable"
                                                        on:click=move |_| {
                                                            let _ = on_select_route.try_run(SettingsRoute::agents(Some(aid_open.clone())));
                                                        }
                                                    >
                                                        <td>
                                                            <div class="pill-group u-items-center">
                                                                <strong>{entry.name}</strong>
                                                                {(!connected).then(|| view! {
                                                                    <span class="badge">"Disconnected"</span>
                                                                })}
                                                            </div>
                                                            <div class="muted u-text-12">{subtitle}</div>
                                                        </td>
                                                        <td class="muted">{limit_label}</td>
                                                        {secrets_enabled.then(|| view! {
                                                            <td class="muted">{secrets_summary}</td>
                                                        })}
                                                        <td class="muted" title=seen_raw>{seen_label}</td>
                                                        <td on:click=|ev| ev.stop_propagation()>
                                                            <div class="pill-group">
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| {
                                                                        let _ = on_select_route.try_run(SettingsRoute::agents(Some(aid_manage.clone())));
                                                                    }
                                                                >
                                                                    "Manage"
                                                                </button>
                                                                {is_inactive.then(|| view! {
                                                                    <button
                                                                        type="button"
                                                                        class="btn btn-sm btn-danger"
                                                                        disabled=move || saving.get()
                                                                        on:click=move |_| open_forget(aid_forget.clone(), name_forget.clone())
                                                                    >
                                                                        "Forget"
                                                                    </button>
                                                                })}
                                                            </div>
                                                        </td>
                                                    </tr>
                                                }
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                </div>
                            }.into_any()
                        }}

                        {(!older_inactive.is_empty()).then(|| view! {
                            <section class="section-card u-mt-16" aria-label="Saved inactive agent names">
                                <h3 class="u-mt-0">{format!("Saved names ({})", older_inactive.len())}</h3>
                                {older_inactive.into_iter().map(|saved| {
                                    let aid = saved.agent_id;
                                    let name = saved.name;
                                    let name_btn = name.clone();
                                    view! {
                                        <div class="list-row">
                                            <span>{name}</span>
                                            <button
                                                type="button"
                                                class="btn btn-sm btn-danger"
                                                disabled=move || saving.get()
                                                on:click=move |_| open_forget(aid.clone(), name_btn.clone())
                                            >
                                                "Forget"
                                            </button>
                                        </div>
                                    }
                                }).collect_view()}
                            </section>
                        })}
                    </div>
                }.into_any()
            }}

            <Show when=move || show_embedded_approvals.get()>
                <SecretApprovalsView
                    api=api.clone()
                    route=route
                    embedded_agent_id=selected_agent_id
                    shared=shared_approvals
                    on_select_route=on_select_route
                    on_replace_route=on_replace_route
                    on_open_doc=on_open_doc
                    on_flash=on_flash
                    on_auth_err=on_auth_err
                />
            </Show>

            {move || confirm_forget.get().map(|pending| view! {
                <ConfirmModal
                    spec=pending.spec
                    busy=confirm_busy
                    on_confirm=Callback::new(execute_forget)
                    on_cancel=Callback::new(move |()| set_confirm_forget.set(None))
                />
            })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::{ConnectionId, SecretFieldId};

    use super::*;

    fn sample_agent(selected: bool) -> Result<AgentView, Box<dyn std::error::Error>> {
        Ok(AgentView {
            id: AgentId::try_new(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )?,
            name: "Assistant".to_string(),
            client: "dyn$123".to_string(),
            issuer: "https://idp.example.com".to_string(),
            seen: "2026-12-20T00:00:00Z".to_string(),
            revision: 2,
            selected,
            files: true,
            documents: Vec::new(),
            circles: Vec::new(),
            tokens: Vec::new(),
        })
    }

    fn sample_doc(
        role: &str,
        has_secret: bool,
    ) -> Result<AgentDocumentView, Box<dyn std::error::Error>> {
        Ok(AgentDocumentView {
            id: Uuid::from_u128(1),
            title: "Taxes".to_string(),
            space: "personal".to_string(),
            role: role.to_string(),
            archived: false,
            has_secret,
            files: vec!["form.pdf".to_string()],
            circles: Vec::new(),
        })
    }

    #[test]
    fn validates_agent_names_and_toggles_selection_items() -> Result<(), Box<dyn std::error::Error>>
    {
        assert_eq!(
            AgentName::try_new("  My Assistant  ")?.as_str(),
            "My Assistant"
        );
        assert!(AgentName::try_new("   ").is_err());
        assert!(AgentName::try_new("line1\nline2").is_err());
        assert!(AgentName::try_new("a".repeat(81)).is_err());

        let family = CircleName::try_new("family")?;
        let cabin = CircleName::try_new("cabin")?;
        let mut list = vec![family.clone()];
        toggle_item(&mut list, cabin.clone());
        assert_eq!(list, vec![family.clone(), cabin.clone()]);
        toggle_item(&mut list, family);
        assert_eq!(list, vec![cabin]);
        Ok(())
    }

    #[test]
    fn computes_effective_document_access_summary() -> Result<(), Box<dyn std::error::Error>> {
        let agent = sample_agent(false)?;
        let scopes: HashSet<String> = [
            "context:read",
            "context:write",
            "vault:read",
            "vault:write",
            "sharing:write",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let doc = sample_doc("owner", true)?;

        assert_eq!(
            format_document_access(&agent, &scopes, &doc, true, false, true),
            "Edit / Upload / Share / Ask first"
        );
        assert_eq!(
            format_document_access(&agent, &scopes, &doc, true, true, true),
            "Edit / Upload / Share / Approved secrets"
        );
        assert_eq!(
            format_document_access(&agent, &scopes, &doc, true, true, false),
            "Disconnected"
        );
        let empty_selected = sample_agent(true)?;
        assert_eq!(
            format_document_access(&empty_selected, &scopes, &doc, true, true, true),
            "No access"
        );
        Ok(())
    }

    #[test]
    fn validates_edit_snapshot_optimistic_lock_and_browse_page_consistency()
    -> Result<(), Box<dyn std::error::Error>> {
        let agent = sample_agent(false)?;
        let snap = AgentEditSnapshot {
            agent_id: agent.id.clone(),
            revision: 2,
        };
        let matching_page = AgentDocumentsPage {
            revision: 2,
            circles: vec![CircleName::try_new("family")?],
            documents: Vec::new(),
        };
        assert_eq!(
            validate_edit_save(Some(&snap), Some(&agent), Some(&matching_page), false),
            Ok((agent.id.clone(), 2))
        );

        // Newer agent revision rejects stale snapshot.
        let mut newer_agent = agent.clone();
        newer_agent.revision = 3;
        assert!(
            validate_edit_save(Some(&snap), Some(&newer_agent), Some(&matching_page), false)
                .is_err()
        );

        // Missing page or browse error or mismatched page revision fails closed.
        assert!(validate_edit_save(Some(&snap), Some(&agent), None, false).is_err());
        assert!(validate_edit_save(Some(&snap), Some(&agent), Some(&matching_page), true).is_err());
        let stale_page = AgentDocumentsPage {
            revision: 1,
            circles: Vec::new(),
            documents: Vec::new(),
        };
        assert!(validate_edit_save(Some(&snap), Some(&agent), Some(&stale_page), false).is_err());
        Ok(())
    }

    #[test]
    fn formats_independent_direct_and_circle_inclusion_and_merges_approval_only_agents()
    -> Result<(), Box<dyn std::error::Error>> {
        let doc_id = Uuid::from_u128(7);
        let family = CircleName::try_new("family")?;
        let cabin = CircleName::try_new("cabin")?;
        let doc_circles = vec![family.clone(), cabin];
        assert_eq!(
            format_edit_inclusion(
                doc_id,
                &doc_circles,
                &[doc_id],
                std::slice::from_ref(&family)
            ),
            "family, Direct"
        );
        assert_eq!(
            format_edit_inclusion(doc_id, &doc_circles, &[], std::slice::from_ref(&family)),
            "family"
        );
        assert_eq!(
            format_edit_inclusion(doc_id, &doc_circles, &[doc_id], &[]),
            "Direct"
        );
        assert_eq!(
            format_edit_inclusion(doc_id, &doc_circles, &[], &[]),
            "Excluded"
        );

        let agent = sample_agent(false)?;
        let approval_only = SecretApprovalView {
            id: Uuid::from_u128(10),
            document_id: doc_id,
            title: Some("Doc".to_string()),
            space: Some("alice".to_string()),
            key: "secret.pin".to_string(),
            file_id: None,
            issuer: "https://idp.example.com".to_string(),
            client_id: "dyn$old".to_string(),
            connection_id: ConnectionId::try_new(
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            )?,
            agent_id: AgentId::try_new(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )?,
            access_agent_id: None,
            default_name: Some("Historical Bot".to_string()),
            custom_name: None,
            reported_name: None,
            field_id: SecretFieldId::try_new(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            )?,
            can_remember: true,
            decision: myctx_wire::agents::ApprovalDecision::Always,
            requested_at: "2026-12-20T00:00:00Z".to_string(),
            granted_at: None,
            expires_at: None,
            available: true,
            nested: None,
        };
        let merged = merge_directory_entries(&[agent], &[approval_only]);
        assert_eq!(merged.len(), 2);
        assert!(merged[0].agent.is_some());
        assert!(merged[1].agent.is_none());
        assert_eq!(merged[1].name, "Historical Bot");
        Ok(())
    }
}
