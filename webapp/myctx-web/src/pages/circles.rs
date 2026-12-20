use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{CircleName, ShortDescription, SpaceName, Username};
use myctx_ui::{AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter};
use myctx_wire::circles::{
    CircleMemberView, CircleView, CirclesListResponse, CreateCircleRequest,
    InviteCircleMemberRequest, SetRoleRequest, UpdateCircleRequest,
};
use wasm_bindgen::JsCast;

use crate::app::AppOverlayState;
use crate::routes::CircleRouteTarget;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CircleSelection {
    List,
    Creating,
    Detail(String),
}

impl CircleSelection {
    fn from_target(target: Option<CircleRouteTarget>) -> Self {
        match target {
            None => Self::List,
            Some(CircleRouteTarget::New) => Self::Creating,
            Some(CircleRouteTarget::Detail(name)) => Self::Detail(name.into_inner()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingCircleAction {
    InviteOwner {
        circle: String,
        member: String,
    },
    ChangeRole {
        circle: String,
        member: String,
        next_role: String,
    },
    RemoveMember {
        circle: String,
        member: String,
        is_self: bool,
    },
    ArchiveCircle {
        circle: String,
    },
}

impl PendingCircleAction {
    fn circle_name(&self) -> &str {
        match self {
            Self::InviteOwner { circle, .. }
            | Self::ChangeRole { circle, .. }
            | Self::RemoveMember { circle, .. }
            | Self::ArchiveCircle { circle } => circle,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingConfirm {
    spec: ConfirmDialogSpec,
    action: PendingCircleAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MemberControls {
    can_change_role_to_any: bool,
    can_self_step_down: bool,
    can_remove: bool,
}

/// Per-circle mutation coordinator preventing overlapping mutations on the same circle,
/// stale envelope application, and unlocked edits during ambiguous-failure reconciliation.
#[derive(Debug, Default, Clone)]
struct CircleMutationState {
    locked: HashSet<String>,
    epochs: HashMap<String, u64>,
    reconciling: HashSet<String>,
}

impl CircleMutationState {
    fn try_lock(&mut self, circle: &str) -> Option<u64> {
        if self.locked.contains(circle) {
            return None;
        }
        self.locked.insert(circle.to_string());
        let entry = self.epochs.entry(circle.to_string()).or_insert(0);
        *entry += 1;
        Some(*entry)
    }

    fn bump_epoch(&mut self, circle: &str) {
        let entry = self.epochs.entry(circle.to_string()).or_insert(0);
        *entry += 1;
    }

    fn is_locked(&self, circle: &str) -> bool {
        self.locked.contains(circle)
    }

    fn is_reconciling(&self, circle: &str) -> bool {
        self.reconciling.contains(circle)
    }

    fn finish_success(&mut self, circle: &str, epoch: u64) -> bool {
        if self.epochs.get(circle).copied() != Some(epoch) {
            return false;
        }
        self.locked.remove(circle);
        self.reconciling.remove(circle);
        true
    }

    fn finish_definitive_error(&mut self, circle: &str, epoch: u64) {
        if self.epochs.get(circle).copied() == Some(epoch) {
            self.locked.remove(circle);
            self.reconciling.remove(circle);
        }
    }

    fn mark_ambiguous(&mut self, circle: &str, epoch: u64) {
        if self.epochs.get(circle).copied() == Some(epoch) {
            self.locked.insert(circle.to_string());
            self.reconciling.insert(circle.to_string());
        }
    }

    fn snapshot_epochs(&self) -> HashMap<String, u64> {
        self.epochs.clone()
    }

    /// Reconcile a fetched list against local per-circle epochs:
    /// - Unlocks reconciling circles whose epoch did not advance after the GET started.
    /// - Preserves newer local state for any circle whose epoch advanced after the GET started.
    fn reconcile_fetched_list(
        &mut self,
        started_epochs: &HashMap<String, u64>,
        mut fetched: CirclesListResponse,
        current: Option<&CirclesListResponse>,
    ) -> CirclesListResponse {
        let reconciled: Vec<String> = self
            .reconciling
            .iter()
            .filter(|name| {
                let cur = self.epochs.get(*name).copied().unwrap_or(0);
                let started = started_epochs.get(*name).copied().unwrap_or(0);
                cur == started
            })
            .cloned()
            .collect();
        for name in reconciled {
            self.reconciling.remove(&name);
            self.locked.remove(&name);
        }

        let Some(prev) = current else {
            return fetched;
        };
        let prev_by_name: HashMap<&str, &CircleView> =
            prev.circles.iter().map(|c| (c.name.as_str(), c)).collect();

        for (name, &cur_epoch) in &self.epochs {
            let started_epoch = started_epochs.get(name).copied().unwrap_or(0);
            if cur_epoch > started_epoch && !self.reconciling.contains(name) {
                fetched.circles.retain(|c| c.name != *name);
                if let Some(local) = prev_by_name.get(name.as_str()) {
                    fetched.circles.push((*local).clone());
                }
            }
        }
        fetched.circles.sort_by(|a, b| a.name.cmp(&b.name));
        fetched
    }
}

fn member_controls(
    is_selected_owner: bool,
    is_archived: bool,
    owner_count: usize,
    is_self: bool,
    target_role: &str,
) -> MemberControls {
    if !is_selected_owner || is_archived {
        return MemberControls {
            can_change_role_to_any: false,
            can_self_step_down: false,
            can_remove: false,
        };
    }
    let is_target_owner = target_role == "owner";
    MemberControls {
        can_change_role_to_any: !is_target_owner,
        can_self_step_down: is_target_owner && is_self && owner_count > 1,
        can_remove: !is_target_owner && !is_self,
    }
}

fn format_circle_summary(circle: &CircleView) -> String {
    let names: Vec<&str> = circle.members.iter().map(|m| m.member.as_str()).collect();
    let shown = if names.len() <= 3 {
        names.join(", ")
    } else {
        format!("{} +{}", names[..3].join(", "), names.len() - 3)
    };
    let mut parts = Vec::new();
    if !shown.is_empty() {
        parts.push(shown);
    }
    if circle.auto_co_own {
        parts.push("Joint ownership".to_string());
    }
    if parts.is_empty() {
        if !circle.description.trim().is_empty() {
            circle.description.clone()
        } else {
            "Shared space".to_string()
        }
    } else {
        parts.join(" - ")
    }
}

fn member_subtitle(member: &CircleMemberView, current_user: &str) -> String {
    match member.role.as_str() {
        "owner" => {
            if member.member == current_user {
                "Circle owner - Can invite members and archive circle".to_string()
            } else {
                format!(
                    "Co-owner - Only {} can step down from ownership",
                    member.member
                )
            }
        }
        "write" => "Can edit documents and upload files in this circle".to_string(),
        _ => "Read-only access to documents in this circle".to_string(),
    }
}

fn available_invitees(circle: &CircleView, known_users: &[String]) -> Vec<String> {
    let existing: HashSet<&str> = circle.members.iter().map(|m| m.member.as_str()).collect();
    known_users
        .iter()
        .filter(|u| !existing.contains(u.as_str()))
        .cloned()
        .collect()
}

fn validate_create_inputs(raw_name: &str, raw_desc: &str) -> Result<(String, String), String> {
    let normalized = raw_name.trim().to_ascii_lowercase();
    let name = CircleName::try_new(normalized)
        .map(CircleName::into_inner)
        .map_err(|e| e.to_string())?;
    let desc = ShortDescription::try_new(raw_desc)
        .map(ShortDescription::into_inner)
        .map_err(|e| e.to_string())?;
    Ok((name, desc))
}

fn build_circle_update_request(
    orig_desc: &str,
    orig_auto_co_own: bool,
    next_desc: &str,
    next_auto_co_own: bool,
) -> Option<UpdateCircleRequest> {
    let description = (next_desc.trim() != orig_desc.trim()).then(|| next_desc.to_string());
    let auto_co_own = (next_auto_co_own != orig_auto_co_own).then_some(next_auto_co_own);
    if description.is_none() && auto_co_own.is_none() {
        return None;
    }
    Some(UpdateCircleRequest {
        description,
        auto_co_own,
        reason: None,
    })
}

fn upsert_circle_in_list(
    circles: &mut Vec<CircleView>,
    updated: CircleView,
    include_archived: bool,
) {
    if updated.archived_at.is_some() && !include_archived {
        circles.retain(|c| c.name != updated.name);
        return;
    }
    if let Some(existing) = circles.iter_mut().find(|c| c.name == updated.name) {
        *existing = updated;
    } else {
        circles.push(updated);
        circles.sort_by(|a, b| a.name.cmp(&b.name));
    }
}

fn remove_circle_from_list(circles: &mut Vec<CircleView>, name: &str) {
    circles.retain(|c| c.name != name);
}

fn reconcile_invitee_selection(
    current: &str,
    available: &[String],
    known_users: &[String],
) -> String {
    if known_users.is_empty() {
        return current.to_string();
    }
    if available.iter().any(|u| u == current) {
        current.to_string()
    } else {
        String::new()
    }
}

fn hydration_key_for_circle(c: &CircleView) -> String {
    let can_edit = c.my_role == "owner" && c.archived_at.is_none();
    format!(
        "{}:{}:{}:{}",
        c.name,
        c.description,
        if c.auto_co_own { "1" } else { "0" },
        if can_edit { "1" } else { "0" },
    )
}

fn is_typing_target(target: Option<web_sys::EventTarget>) -> bool {
    let Some(el) = target.and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else {
        return false;
    };
    let tag = el.tag_name();
    if tag.eq_ignore_ascii_case("INPUT")
        || tag.eq_ignore_ascii_case("TEXTAREA")
        || tag.eq_ignore_ascii_case("SELECT")
    {
        return true;
    }
    el.get_attribute("contenteditable")
        .is_some_and(|v| !v.eq_ignore_ascii_case("false"))
}

#[component]
pub fn CirclesView(
    api: ConsoleApi,
    current_user: String,
    target: Signal<Option<CircleRouteTarget>>,
    on_select_target: Callback<Option<CircleRouteTarget>>,
    on_open_space: impl Fn(SpaceName) + Copy + Send + Sync + 'static,
    on_mutated: Callback<()>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let load_gen = GenCounter::new();
    let selection_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let current_user_store = StoredValue::new(current_user);
    let overlay_state = use_context::<AppOverlayState>();

    let (list_data, set_list_data) = signal(Option::<CirclesListResponse>::None);
    let (load_error, set_load_error) = signal(Option::<ApiClientError>::None);
    let (loading, set_loading) = signal(true);
    let (include_archived, set_include_archived) = signal(false);
    let (mutations, set_mutations) = signal(CircleMutationState::default());

    let selection = Signal::derive(move || CircleSelection::from_target(target.get()));

    // Create circle form state
    let (create_name, set_create_name) = signal(String::new());
    let (create_desc, set_create_desc) = signal(String::new());
    let (create_auto_co_own, set_create_auto_co_own) = signal(false);
    let (creating, set_creating) = signal(false);
    let (create_error, set_create_error) = signal(Option::<String>::None);

    // Selected circle settings form state
    let (edit_desc, set_edit_desc) = signal(String::new());
    let (edit_auto_co_own, set_edit_auto_co_own) = signal(false);
    let (settings_error, set_settings_error) = signal(Option::<String>::None);
    let last_hydrated_key = StoredValue::new(String::new());

    // Member management & archive state
    let (invite_member, set_invite_member) = signal(String::new());
    let (invite_role, set_invite_role) = signal("write".to_string());
    let (member_error, set_member_error) = signal(Option::<String>::None);
    let (confirm_modal, set_confirm_modal) = signal(Option::<PendingConfirm>::None);

    let navigate_target = move |next: Option<CircleRouteTarget>| {
        let _ = on_select_target.try_run(next);
    };

    // Reset local transient state whenever the URL-selected circle target changes (including Back/Forward).
    let last_target = StoredValue::new(target.get_untracked());
    Effect::new(move || {
        let cur = target.get();
        let changed = last_target.try_get_value().is_none_or(|prev| prev != cur);
        if changed {
            last_target.set_value(cur);
            selection_gen.bump();
            let _ = set_confirm_modal.try_set(None);
            let _ = set_settings_error.try_set(None);
            let _ = set_member_error.try_set(None);
            let _ = set_create_error.try_set(None);
            let _ = set_invite_member.try_set(String::new());
            let _ = set_invite_role.try_set("write".to_string());
        }
    });

    // Escape returns from circle detail or create view back to the circles list when no modal/input is active.
    let keydown_handle = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        if ev.key() != "Escape" {
            return;
        }
        if confirm_modal.get_untracked().is_some()
            || overlay_state.is_some_and(|o| o.search_open.get_untracked())
            || is_typing_target(ev.target())
        {
            return;
        }
        if target.get_untracked().is_some() {
            ev.prevent_default();
            navigate_target(None);
        }
    });
    on_cleanup(move || keydown_handle.remove());

    let open_confirm = move |pending: PendingConfirm| {
        if overlay_state.is_some_and(|o| o.search_open.get_untracked()) {
            return;
        }
        let cname = pending.action.circle_name();
        if mutations.with_untracked(|m| m.is_locked(cname)) {
            return;
        }
        set_confirm_modal.set(Some(pending));
    };

    let apply_circle_update = move |updated: CircleView| {
        let with_archived = include_archived.get_untracked();
        let _ = set_list_data.try_update(|slot| {
            if let Some(resp) = slot.as_mut() {
                upsert_circle_in_list(&mut resp.circles, updated, with_archived);
            }
        });
    };

    let apply_circle_removal = move |circle_name: &str| {
        let _ = set_list_data.try_update(|slot| {
            if let Some(resp) = slot.as_mut() {
                remove_circle_from_list(&mut resp.circles, circle_name);
            }
        });
    };

    let load_circles = move |with_archived: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = load_gen.next_token() else {
            return;
        };
        let started_epochs = mutations.with_untracked(CircleMutationState::snapshot_epochs);
        set_loading.set(true);
        spawn_local(async move {
            let res = client.circles(with_archived).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_load_error.try_set(None);
                    let current = list_data.get_untracked();
                    let mut merged = None;
                    let _ = set_mutations.try_update(|m| {
                        merged =
                            Some(m.reconcile_fetched_list(&started_epochs, resp, current.as_ref()));
                    });
                    if let Some(next) = merged {
                        let _ = set_list_data.try_set(Some(next));
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_load_error.try_set(Some(err));
                    }
                }
            }
            let _ = set_loading.try_set(false);
        });
    };

    Effect::new(move || {
        load_circles(include_archived.get());
    });

    let selected_circle = Signal::derive(move || {
        let CircleSelection::Detail(name) = selection.get() else {
            return None;
        };
        list_data
            .get()
            .and_then(|resp| resp.circles.into_iter().find(|c| c.name == name))
    });

    Effect::new(move || {
        let key = selected_circle
            .get()
            .map_or_else(String::new, |c| hydration_key_for_circle(&c));
        let changed = last_hydrated_key
            .try_get_value()
            .is_none_or(|prev| prev != key);
        if changed {
            last_hydrated_key.set_value(key);
            if let Some(c) = selected_circle.get_untracked() {
                set_edit_desc.set(c.description);
                set_edit_auto_co_own.set(c.auto_co_own);
                set_settings_error.set(None);
            }
        }
    });

    Effect::new(move || {
        let Some(circle) = selected_circle.get() else {
            return;
        };
        let known_users = list_data.get().map(|d| d.known_users).unwrap_or_default();
        let available = available_invitees(&circle, &known_users);
        let current = invite_member.get_untracked();
        let reconciled = reconcile_invitee_selection(&current, &available, &known_users);
        if reconciled != current {
            set_invite_member.set(reconciled);
        }
    });

    let try_lock_circle = move |circle_name: &str| -> Option<u64> {
        let mut locked_epoch = None;
        let _ = set_mutations.try_update(|m| {
            locked_epoch = m.try_lock(circle_name);
        });
        if locked_epoch.is_some() {
            load_gen.bump();
        }
        locked_epoch
    };

    let handle_mutation_error = move |circle_name: &str,
                                      epoch: u64,
                                      err: ApiClientError,
                                      same_selection: bool,
                                      inline_error: WriteSignal<Option<String>>,
                                      context_label: &str| {
        if err.is_unauthorized() || err.reauth_url.is_some() {
            let _ = set_mutations.try_update(|m| m.finish_definitive_error(circle_name, epoch));
            on_auth_err(err);
            return;
        }
        if err.ambiguous {
            let _ = set_mutations.try_update(|m| m.mark_ambiguous(circle_name, epoch));
            let msg = format!(
                "{context_label} outcome is uncertain ({}). Refreshing circle state...",
                err.message
            );
            if same_selection {
                let _ = inline_error.try_set(Some(msg.clone()));
            }
            on_flash(msg);
            let _ = on_mutated.try_run(());
            load_circles(include_archived.get_untracked());
            return;
        }
        let _ = set_mutations.try_update(|m| m.finish_definitive_error(circle_name, epoch));
        if same_selection {
            let _ = inline_error.try_set(Some(err.message));
        } else {
            on_flash(format!("{context_label} failed: {}", err.message));
        }
    };

    let execute_invite = move |circle_name: String, member: String, role: String| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((sel_gen, sel_arc)) = selection_gen.current_token() else {
            return;
        };
        let Some(epoch) = try_lock_circle(&circle_name) else {
            return;
        };
        set_member_error.set(None);
        spawn_local(async move {
            let res = client
                .invite_circle_member(
                    &circle_name,
                    &InviteCircleMemberRequest {
                        member: member.clone(),
                        role: role.clone(),
                        reason: None,
                    },
                )
                .await;
            if res.is_ok() || res.as_ref().is_err_and(|e| e.ambiguous) {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    let mut should_apply = false;
                    let _ = set_mutations.try_update(|m| {
                        should_apply = m.finish_success(&circle_name, epoch);
                    });
                    if should_apply {
                        apply_circle_update(env.circle);
                    }
                    if same_selection {
                        let _ = set_invite_member.try_set(String::new());
                        let _ = set_invite_role.try_set("write".to_string());
                    }
                    load_circles(include_archived.get_untracked());
                    on_flash(format!("Added {member} to \"{circle_name}\" as {role}."));
                }
                Err(err) => {
                    handle_mutation_error(
                        &circle_name,
                        epoch,
                        err,
                        same_selection,
                        set_member_error,
                        &format!("Inviting {member} to \"{circle_name}\""),
                    );
                }
            }
        });
    };

    let execute_role_change = move |circle_name: String, member: String, next_role: String| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((sel_gen, sel_arc)) = selection_gen.current_token() else {
            return;
        };
        let Some(epoch) = try_lock_circle(&circle_name) else {
            return;
        };
        set_member_error.set(None);
        spawn_local(async move {
            let res = client
                .set_circle_member_role(
                    &circle_name,
                    &member,
                    &SetRoleRequest {
                        role: next_role.clone(),
                        reason: None,
                    },
                )
                .await;
            if res.is_ok() || res.as_ref().is_err_and(|e| e.ambiguous) {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    let mut should_apply = false;
                    let _ = set_mutations.try_update(|m| {
                        should_apply = m.finish_success(&circle_name, epoch);
                    });
                    if should_apply {
                        apply_circle_update(env.circle);
                    }
                    load_circles(include_archived.get_untracked());
                    on_flash(format!(
                        "Updated {member}'s role in \"{circle_name}\" to {next_role}."
                    ));
                }
                Err(err) => {
                    handle_mutation_error(
                        &circle_name,
                        epoch,
                        err,
                        same_selection,
                        set_member_error,
                        &format!("Updating {member}'s role in \"{circle_name}\""),
                    );
                }
            }
        });
    };

    let execute_remove_member = move |circle_name: String, member: String, is_self: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((sel_gen, sel_arc)) = selection_gen.current_token() else {
            return;
        };
        let Some(epoch) = try_lock_circle(&circle_name) else {
            return;
        };
        set_member_error.set(None);
        spawn_local(async move {
            let res = client
                .remove_circle_member(&circle_name, &member, None)
                .await;
            if res.is_ok() || res.as_ref().is_err_and(|e| e.ambiguous) {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(resp) => {
                    let mut should_apply = false;
                    let _ = set_mutations.try_update(|m| {
                        should_apply = m.finish_success(&circle_name, epoch);
                    });
                    if should_apply {
                        if is_self {
                            apply_circle_removal(&circle_name);
                        } else if let Some(updated) = resp.circle {
                            apply_circle_update(updated);
                        } else {
                            apply_circle_removal(&circle_name);
                        }
                    }
                    load_circles(include_archived.get_untracked());
                    if is_self {
                        if same_selection {
                            navigate_target(None);
                        }
                        let detached = if resp.detached_document_count > 0 {
                            let noun = if resp.detached_document_count == 1 {
                                "document"
                            } else {
                                "documents"
                            };
                            format!(
                                " ({} {noun} detached from this circle)",
                                resp.detached_document_count
                            )
                        } else {
                            String::new()
                        };
                        on_flash(format!("Left circle \"{circle_name}\"{detached}."));
                    } else {
                        on_flash(format!("Removed {member} from \"{circle_name}\"."));
                    }
                }
                Err(err) => {
                    let label = if is_self {
                        format!("Leaving circle \"{circle_name}\"")
                    } else {
                        format!("Removing {member} from \"{circle_name}\"")
                    };
                    handle_mutation_error(
                        &circle_name,
                        epoch,
                        err,
                        same_selection,
                        set_member_error,
                        &label,
                    );
                }
            }
        });
    };

    let execute_archive_toggle = move |circle_name: String, archive: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((sel_gen, sel_arc)) = selection_gen.current_token() else {
            return;
        };
        let Some(epoch) = try_lock_circle(&circle_name) else {
            return;
        };
        set_member_error.set(None);
        spawn_local(async move {
            let res = if archive {
                client.archive_circle(&circle_name, None).await
            } else {
                client.restore_circle(&circle_name, None).await
            };
            if res.is_ok() || res.as_ref().is_err_and(|e| e.ambiguous) {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    let mut should_apply = false;
                    let _ = set_mutations.try_update(|m| {
                        should_apply = m.finish_success(&circle_name, epoch);
                    });
                    if should_apply {
                        apply_circle_update(env.circle);
                    }
                    load_circles(include_archived.get_untracked());
                    if archive && !include_archived.get_untracked() && same_selection {
                        navigate_target(None);
                    }
                    on_flash(if archive {
                        format!("Archived circle \"{circle_name}\".")
                    } else {
                        format!("Restored circle \"{circle_name}\".")
                    });
                }
                Err(err) => {
                    let verb = if archive { "Archiving" } else { "Restoring" };
                    handle_mutation_error(
                        &circle_name,
                        epoch,
                        err,
                        same_selection,
                        set_member_error,
                        &format!("{verb} circle \"{circle_name}\""),
                    );
                }
            }
        });
    };

    let confirm_busy = Signal::derive(|| false);

    let run_confirmed_action = move |()| {
        let Some(pending) = confirm_modal.get_untracked() else {
            return;
        };
        set_confirm_modal.set(None);
        match pending.action {
            PendingCircleAction::InviteOwner { circle, member } => {
                execute_invite(circle, member, "owner".to_string());
            }
            PendingCircleAction::ChangeRole {
                circle,
                member,
                next_role,
            } => {
                execute_role_change(circle, member, next_role);
            }
            PendingCircleAction::RemoveMember {
                circle,
                member,
                is_self,
            } => {
                execute_remove_member(circle, member, is_self);
            }
            PendingCircleAction::ArchiveCircle { circle } => {
                execute_archive_toggle(circle, true);
            }
        }
    };

    let on_create_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if creating.get_untracked() {
            return;
        }
        let raw_name = create_name.get_untracked();
        let raw_desc = create_desc.get_untracked();
        let (name, description) = match validate_create_inputs(&raw_name, &raw_desc) {
            Ok(v) => v,
            Err(msg) => {
                set_create_error.set(Some(msg));
                return;
            }
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((sel_gen, sel_arc)) = selection_gen.current_token() else {
            return;
        };
        let auto_co_own = create_auto_co_own.get_untracked();
        set_creating.set(true);
        set_create_error.set(None);
        load_gen.bump();
        spawn_local(async move {
            let res = client
                .create_circle(&CreateCircleRequest {
                    name,
                    description: Some(description),
                    auto_co_own: Some(auto_co_own),
                    reason: None,
                })
                .await;
            if res.is_ok() || res.as_ref().is_err_and(|e| e.ambiguous) {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    let created_name = env.circle.name.clone();
                    let _ = set_mutations.try_update(|m| m.bump_epoch(&created_name));
                    apply_circle_update(env.circle);
                    let _ = set_creating.try_set(false);
                    let _ = set_create_name.try_set(String::new());
                    let _ = set_create_desc.try_set(String::new());
                    let _ = set_create_auto_co_own.try_set(false);
                    if same_selection {
                        let next_target = CircleName::try_new(created_name.clone())
                            .ok()
                            .map(CircleRouteTarget::Detail);
                        navigate_target(next_target);
                    }
                    load_circles(include_archived.get_untracked());
                    on_flash(format!("Created circle \"{created_name}\"."));
                }
                Err(err) => {
                    let _ = set_creating.try_set(false);
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else if err.ambiguous {
                        let msg = format!(
                            "Circle creation outcome is uncertain ({}). Refreshing circles...",
                            err.message
                        );
                        if same_selection {
                            let _ = set_create_error.try_set(Some(msg.clone()));
                        }
                        on_flash(msg);
                        load_circles(include_archived.get_untracked());
                    } else if same_selection {
                        let _ = set_create_error.try_set(Some(err.message));
                    } else {
                        on_flash(format!("Failed to create circle: {}", err.message));
                    }
                }
            }
        });
    };

    let on_save_settings = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let Some(circle) = selected_circle.get_untracked() else {
            return;
        };
        if circle.my_role != "owner" || circle.archived_at.is_some() {
            return;
        }
        let raw_desc = edit_desc.get_untracked();
        let desc = match ShortDescription::try_new(&raw_desc) {
            Ok(d) => d.into_inner(),
            Err(err) => {
                set_settings_error.set(Some(err.to_string()));
                return;
            }
        };
        let auto_co_own = edit_auto_co_own.get_untracked();
        let Some(req) = build_circle_update_request(
            &circle.description,
            circle.auto_co_own,
            &desc,
            auto_co_own,
        ) else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((sel_gen, sel_arc)) = selection_gen.current_token() else {
            return;
        };
        let cname = circle.name;
        let Some(epoch) = try_lock_circle(&cname) else {
            return;
        };
        set_settings_error.set(None);
        spawn_local(async move {
            let res = client.update_circle(&cname, &req).await;
            if res.is_ok() || res.as_ref().is_err_and(|e| e.ambiguous) {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    let mut should_apply = false;
                    let _ = set_mutations.try_update(|m| {
                        should_apply = m.finish_success(&cname, epoch);
                    });
                    if should_apply {
                        apply_circle_update(env.circle);
                    }
                    load_circles(include_archived.get_untracked());
                    on_flash(format!("Saved settings for \"{cname}\"."));
                }
                Err(err) => {
                    handle_mutation_error(
                        &cname,
                        epoch,
                        err,
                        same_selection,
                        set_settings_error,
                        &format!("Saving settings for \"{cname}\""),
                    );
                }
            }
        });
    };

    let on_invite_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let Some(circle) = selected_circle.get_untracked() else {
            return;
        };
        if circle.my_role != "owner"
            || circle.archived_at.is_some()
            || mutations.with_untracked(|m| m.is_locked(&circle.name))
        {
            return;
        }
        let raw_member = invite_member.get_untracked();
        let member = match Username::try_new(raw_member.trim().to_ascii_lowercase()) {
            Ok(u) => u.into_inner(),
            Err(_) => {
                set_member_error.set(Some(
                    "Select or enter a valid username to invite.".to_string(),
                ));
                return;
            }
        };
        if circle.members.iter().any(|m| m.member == member) {
            set_member_error.set(Some(format!(
                "{member} is already a member of this circle."
            )));
            return;
        }
        let role = invite_role.get_untracked();
        if role == "owner" {
            let cname = circle.name;
            open_confirm(PendingConfirm {
                spec: ConfirmDialogSpec {
                    title: format!("Make {member} a co-owner of \"{cname}\"?"),
                    body: "Co-owners have full control over circle membership and settings. Under the Iron Ownership Rule, another owner cannot be demoted or removed - only self-deassigned.".to_string(),
                    confirm_label: "Add as Owner".to_string(),
                    danger: true,
                },
                action: PendingCircleAction::InviteOwner {
                    circle: cname,
                    member,
                },
            });
        } else {
            execute_invite(circle.name, member, role);
        }
    };

    let render_refresh_error = move || {
        load_error.get().map(|err| {
            view! {
                <div class="banner banner-err">
                    <span>{format!("Refresh failed: {}", err.message)}</span>
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || loading.get()
                        on:click=move |_| load_circles(include_archived.get_untracked())
                    >
                        "Retry"
                    </button>
                </div>
            }
        })
    };

    view! {
        {move || match selection.get() {
            CircleSelection::Creating => view! {
                <div class="sheet">
                    <div class="sheet-header">
                        <div class="pill-group" style="align-items:center;">
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=move || creating.get()
                                on:click=move |_| navigate_target(None)
                            >
                                "Back to circles"
                            </button>
                            <h2 style="margin:0;">"New circle"</h2>
                        </div>
                    </div>

                    {move || create_error.get().map(|err| view! {
                        <div class="banner banner-err"><span>{err}</span></div>
                    })}

                    <form class="section-card" on:submit=on_create_submit>
                        <div class="form-field">
                            <label for="new-circle-name">"Circle name"</label>
                            <input
                                id="new-circle-name"
                                type="text"
                                class="text-input"
                                placeholder="e.g. kids, tax-2026, cabin"
                                maxlength="63"
                                required=true
                                disabled=move || creating.get()
                                prop:value=move || create_name.get()
                                on:input=move |ev| set_create_name.set(event_target_value(&ev))
                            />
                            <span class="muted">"Lowercase letters, digits, hyphens, or underscores."</span>
                        </div>

                        <div class="form-field">
                            <label for="new-circle-desc">"Description"</label>
                            <input
                                id="new-circle-desc"
                                type="text"
                                class="text-input"
                                placeholder="What belongs in this shared space?"
                                maxlength=ShortDescription::MAX_CHARS.to_string()
                                disabled=move || creating.get()
                                prop:value=move || create_desc.get()
                                on:input=move |ev| set_create_desc.set(event_target_value(&ev))
                            />
                        </div>

                        <label class="checkbox-label" style="margin-bottom:14px;">
                            <input
                                type="checkbox"
                                disabled=move || creating.get()
                                prop:checked=move || create_auto_co_own.get()
                                on:change=move |ev| {
                                    if let Some(target) = ev.target()
                                        && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                    {
                                        set_create_auto_co_own.set(input.checked());
                                    }
                                }
                            />
                            <span>"Joint ownership (new write links to this circle automatically add all circle owners as document co-owners; turning this off keeps existing direct ownership)"</span>
                        </label>

                        <div class="filter-bar" style="margin-bottom:0;">
                            <span class="muted">"You will be created as the first owner."</span>
                            <div class="pill-group">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || creating.get()
                                    on:click=move |_| navigate_target(None)
                                >
                                    "Cancel"
                                </button>
                                <button
                                    type="submit"
                                    class="btn btn-primary btn-sm"
                                    disabled=move || creating.get()
                                >
                                    {move || if creating.get() { "Creating..." } else { "Create circle" }}
                                </button>
                            </div>
                        </div>
                    </form>
                </div>
            }.into_any(),

            CircleSelection::Detail(target_name) => {
                let maybe_circle = selected_circle.get();
                let Some(circle) = maybe_circle else {
                    return view! {
                        <div class="sheet">
                            <div class="sheet-header">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| navigate_target(None)
                                >
                                    "Back to circles"
                                </button>
                            </div>
                            {render_refresh_error}
                            <p class="muted">
                                {if loading.get() {
                                    format!("Loading circle \"{target_name}\"...")
                                } else {
                                    format!("Circle \"{target_name}\" is not visible in the current list.")
                                }}
                            </p>
                            <Show when=move || !loading.get() && !include_archived.get()>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| set_include_archived.set(true)
                                >
                                    "Show archived circles"
                                </button>
                            </Show>
                        </div>
                    }.into_any();
                };

                let me = current_user_store.try_get_value().unwrap_or_default();
                let is_owner = circle.my_role == "owner";
                let is_archived = circle.archived_at.is_some();
                let can_edit_settings = is_owner && !is_archived;
                let owner_count = circle.members.iter().filter(|m| m.role == "owner").count();
                let cannot_leave = is_owner && owner_count <= 1;
                let known_users = list_data
                    .get()
                    .map(|d| d.known_users)
                    .unwrap_or_default();
                let invitees = available_invitees(&circle, &known_users);
                let space_parsed = SpaceName::try_new(circle.name.clone()).ok();

                let orig_desc = circle.description.clone();
                let orig_desc_for_input = circle.description.clone();
                let orig_desc_for_reset = circle.description.clone();
                let orig_co_own = circle.auto_co_own;
                let settings_dirty = move || {
                    can_edit_settings
                        && (edit_desc.get().trim() != orig_desc.trim()
                            || edit_auto_co_own.get() != orig_co_own)
                };

                let cname_leave = circle.name.clone();
                let cname_archive = circle.name.clone();
                let cname_restore = circle.name.clone();
                let me_for_leave = me.clone();

                let cname_locked = circle.name.clone();
                let is_circle_busy = Signal::derive(move || {
                    mutations.with(|m| m.is_locked(&cname_locked))
                });
                let cname_reconciling = circle.name.clone();
                let is_circle_reconciling = Signal::derive(move || {
                    mutations.with(|m| m.is_reconciling(&cname_reconciling))
                });

                view! {
                    <div class="sheet">
                        <div class="sheet-header">
                            <div class="pill-group" style="align-items:center;">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| navigate_target(None)
                                >
                                    "Back to circles"
                                </button>
                                <h2 style="margin:0;">{circle.name.clone()}</h2>
                                {(!circle.my_role.is_empty()).then(|| view! {
                                    <span class="badge">{circle.my_role.clone()}</span>
                                })}
                                {is_archived.then(|| view! {
                                    <span class="badge badge-warn">"Archived"</span>
                                })}
                            </div>
                            {(!is_archived).then(|| space_parsed.map(|sp| view! {
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| on_open_space(sp.clone())
                                >
                                    {format!("View documents ({})", circle.document_count)}
                                </button>
                            }))}
                        </div>

                        {render_refresh_error}

                        <Show when=move || is_circle_reconciling.get()>
                            <div class="banner banner-warn">
                                <span>"Verifying circle state after an uncertain response. Controls are paused until refresh succeeds."</span>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || loading.get()
                                    on:click=move |_| load_circles(include_archived.get_untracked())
                                >
                                    "Refresh now"
                                </button>
                            </div>
                        </Show>

                        {move || member_error.get().map(|err| view! {
                            <div class="banner banner-err"><span>{err}</span></div>
                        })}

                        <section class="section-card" aria-label="Circle overview">
                            <h3 style="margin-top:0;">"Overview"</h3>
                            {move || settings_error.get().map(|err| view! {
                                <div class="banner banner-err"><span>{err}</span></div>
                            })}
                            <form on:submit=on_save_settings>
                                <div class="form-field">
                                    <label for="circle-desc-input">"Description"</label>
                                    <input
                                        id="circle-desc-input"
                                        type="text"
                                        class="text-input"
                                        placeholder="Short description of this shared space"
                                        maxlength=ShortDescription::MAX_CHARS.to_string()
                                        disabled=move || !can_edit_settings || is_circle_busy.get()
                                        prop:value=move || {
                                            if can_edit_settings {
                                                edit_desc.get()
                                            } else {
                                                orig_desc_for_input.clone()
                                            }
                                        }
                                        on:input=move |ev| {
                                            if can_edit_settings {
                                                set_edit_desc.set(event_target_value(&ev));
                                            }
                                        }
                                    />
                                </div>
                                <label class="checkbox-label" style="margin-bottom:10px;">
                                    <input
                                        type="checkbox"
                                        disabled=move || !can_edit_settings || is_circle_busy.get()
                                        prop:checked=move || {
                                            if can_edit_settings {
                                                edit_auto_co_own.get()
                                            } else {
                                                orig_co_own
                                            }
                                        }
                                        on:change=move |ev| {
                                            if can_edit_settings
                                                && let Some(target) = ev.target()
                                                && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                            {
                                                set_edit_auto_co_own.set(input.checked());
                                            }
                                        }
                                    />
                                    <span>"Joint ownership (new write links to this circle automatically add all circle owners as document co-owners; turning this off keeps existing direct ownership)"</span>
                                </label>

                                <Show when=settings_dirty>
                                    <div class="filter-bar" style="margin-top:10px;margin-bottom:0;">
                                        <span class="muted">"Unsaved changes"</span>
                                        <div class="pill-group">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || is_circle_busy.get()
                                                on:click={
                                                    let reset_desc = orig_desc_for_reset.clone();
                                                    move |_| {
                                                        set_edit_desc.set(reset_desc.clone());
                                                        set_edit_auto_co_own.set(orig_co_own);
                                                        set_settings_error.set(None);
                                                    }
                                                }
                                            >
                                                "Reset"
                                            </button>
                                            <button
                                                type="submit"
                                                class="btn btn-primary btn-sm"
                                                disabled=move || is_circle_busy.get()
                                            >
                                                {move || if is_circle_busy.get() { "Saving..." } else { "Save" }}
                                            </button>
                                        </div>
                                    </div>
                                </Show>
                            </form>
                        </section>

                        <section class="section-card" aria-label="Circle members">
                            <h3 style="margin-top:0;">
                                {format!("Members ({})", circle.members.len())}
                            </h3>
                            <div>
                                {circle.members.into_iter().map(|m| {
                                    let is_self = m.member == me;
                                    let controls = member_controls(
                                        is_owner,
                                        is_archived,
                                        owner_count,
                                        is_self,
                                        &m.role,
                                    );
                                    let subtitle = member_subtitle(&m, &me);
                                    let member_name = m.member.clone();
                                    let member_for_role = m.member.clone();
                                    let member_for_step = m.member.clone();
                                    let member_for_remove = m.member.clone();
                                    let current_role = m.role.clone();
                                    let cname_role = circle.name.clone();
                                    let cname_step = circle.name.clone();
                                    let cname_remove = circle.name.clone();

                                    view! {
                                        <div class="list-row">
                                            <div>
                                                <div class="pill-group" style="align-items:center;">
                                                    <strong>{member_name}</strong>
                                                    {is_self.then(|| view! {
                                                        <span class="badge">"You"</span>
                                                    })}
                                                </div>
                                                <div class="muted">{subtitle}</div>
                                            </div>

                                            <div class="pill-group" style="align-items:center;">
                                                {if controls.can_change_role_to_any {
                                                    let role_cur = current_role.clone();
                                                    view! {
                                                        <select
                                                            class="text-input"
                                                            aria-label=format!("Role for {member_for_role}")
                                                            disabled=move || is_circle_busy.get()
                                                            prop:value=role_cur.clone()
                                                            on:change=move |ev| {
                                                                let next_role = event_target_value(&ev);
                                                                if let Some(target) = ev.target()
                                                                    && let Ok(sel) = target.dyn_into::<web_sys::HtmlSelectElement>()
                                                                {
                                                                    sel.set_value(&role_cur);
                                                                }
                                                                if next_role == role_cur {
                                                                    return;
                                                                }
                                                                if next_role == "owner" {
                                                                    open_confirm(PendingConfirm {
                                                                        spec: ConfirmDialogSpec {
                                                                            title: format!(
                                                                                "Promote {member_for_role} to owner of \"{cname_role}\"?"
                                                                            ),
                                                                            body: "Once promoted, owners cannot be demoted or removed by another owner - they can only step down themselves.".to_string(),
                                                                            confirm_label: "Promote to Owner".to_string(),
                                                                            danger: true,
                                                                        },
                                                                        action: PendingCircleAction::ChangeRole {
                                                                            circle: cname_role.clone(),
                                                                            member: member_for_role.clone(),
                                                                            next_role,
                                                                        },
                                                                    });
                                                                } else {
                                                                    execute_role_change(
                                                                        cname_role.clone(),
                                                                        member_for_role.clone(),
                                                                        next_role,
                                                                    );
                                                                }
                                                            }
                                                        >
                                                            <option value="read" selected=current_role == "read">"read"</option>
                                                            <option value="write" selected=current_role == "write">"write"</option>
                                                            <option value="owner" selected=current_role == "owner">"owner"</option>
                                                        </select>
                                                    }.into_any()
                                                } else if controls.can_self_step_down {
                                                    view! {
                                                        <select
                                                            class="text-input"
                                                            aria-label="Step down from owner role"
                                                            disabled=move || is_circle_busy.get()
                                                            prop:value="owner"
                                                            on:change=move |ev| {
                                                                let next_role = event_target_value(&ev);
                                                                if let Some(target) = ev.target()
                                                                    && let Ok(sel) = target.dyn_into::<web_sys::HtmlSelectElement>()
                                                                {
                                                                    sel.set_value("owner");
                                                                }
                                                                if next_role == "owner" {
                                                                    return;
                                                                }
                                                                open_confirm(PendingConfirm {
                                                                    spec: ConfirmDialogSpec {
                                                                        title: format!(
                                                                            "Step down from owner of \"{cname_step}\"?"
                                                                        ),
                                                                        body: format!(
                                                                            "Your role will change from owner to {next_role}. You will no longer be able to manage members or archive this circle unless another owner promotes you again."
                                                                        ),
                                                                        confirm_label: format!("Change to {next_role}"),
                                                                        danger: true,
                                                                    },
                                                                    action: PendingCircleAction::ChangeRole {
                                                                        circle: cname_step.clone(),
                                                                        member: member_for_step.clone(),
                                                                        next_role,
                                                                    },
                                                                });
                                                            }
                                                        >
                                                            <option value="owner" selected=true>"owner"</option>
                                                            <option value="write">"write (step down)"</option>
                                                            <option value="read">"read (step down)"</option>
                                                        </select>
                                                    }.into_any()
                                                } else {
                                                    view! { <span class="badge">{current_role}</span> }.into_any()
                                                }}

                                                {controls.can_remove.then(|| view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm btn-danger"
                                                        disabled=move || is_circle_busy.get()
                                                        on:click=move |_| {
                                                            open_confirm(PendingConfirm {
                                                                spec: ConfirmDialogSpec {
                                                                    title: format!(
                                                                        "Remove {member_for_remove} from \"{cname_remove}\"?"
                                                                    ),
                                                                    body: format!(
                                                                        "{member_for_remove} will immediately lose access to documents shared exclusively through \"{cname_remove}\". Any documents left without an owner in this circle will be detached from it."
                                                                    ),
                                                                    confirm_label: "Remove Member".to_string(),
                                                                    danger: true,
                                                                },
                                                                action: PendingCircleAction::RemoveMember {
                                                                    circle: cname_remove.clone(),
                                                                    member: member_for_remove.clone(),
                                                                    is_self: false,
                                                                },
                                                            });
                                                        }
                                                    >
                                                        "Remove"
                                                    </button>
                                                })}
                                            </div>
                                        </div>
                                    }
                                }).collect_view()}
                            </div>

                            {can_edit_settings.then(|| {
                                let has_invitees = !invitees.is_empty();
                                let has_known_users = !known_users.is_empty();
                                if !has_invitees && has_known_users {
                                    return view! {
                                        <p class="muted" style="margin:12px 0 0 0;">
                                            "All known users are already members of this circle."
                                        </p>
                                    }.into_any();
                                }
                                view! {
                                    <form
                                        class="inline-form"
                                        style="margin-top:12px;margin-bottom:0;"
                                        on:submit=on_invite_submit
                                    >
                                        {if has_invitees {
                                            view! {
                                                <select
                                                    class="text-input"
                                                    aria-label="Select user to invite"
                                                    disabled=move || is_circle_busy.get()
                                                    prop:value=move || invite_member.get()
                                                    on:change=move |ev| set_invite_member.set(event_target_value(&ev))
                                                >
                                                    <option value="">"Invite member..."</option>
                                                    {invitees.into_iter().map(|u| {
                                                        let val = u.clone();
                                                        view! { <option value=val>{u}</option> }
                                                    }).collect_view()}
                                                </select>
                                            }.into_any()
                                        } else {
                                            view! {
                                                <input
                                                    type="text"
                                                    class="text-input"
                                                    placeholder="Username to invite..."
                                                    maxlength="63"
                                                    disabled=move || is_circle_busy.get()
                                                    prop:value=move || invite_member.get()
                                                    on:input=move |ev| set_invite_member.set(event_target_value(&ev))
                                                />
                                            }.into_any()
                                        }}

                                        <select
                                            class="text-input"
                                            aria-label="Role for invited member"
                                            disabled=move || is_circle_busy.get()
                                            prop:value=move || invite_role.get()
                                            on:change=move |ev| set_invite_role.set(event_target_value(&ev))
                                        >
                                            <option value="read">"read"</option>
                                            <option value="write">"write"</option>
                                            <option value="owner">"owner"</option>
                                        </select>

                                        <button
                                            type="submit"
                                            class="btn btn-primary btn-sm"
                                            disabled=move || is_circle_busy.get() || invite_member.get().trim().is_empty()
                                        >
                                            {move || if is_circle_busy.get() { "Working..." } else { "Invite" }}
                                        </button>
                                    </form>
                                }.into_any()
                            })}
                        </section>

                        <section class="section-card danger-card" aria-label="Danger zone">
                            <h3 style="margin-top:0;">"Danger zone"</h3>
                            {(!is_archived).then(|| {
                                let cname_text = cname_leave.clone();
                                let cname_action = cname_leave.clone();
                                let self_user = me_for_leave.clone();
                                view! {
                                    <div class="list-row">
                                        <div>
                                            <strong>"Leave circle"</strong>
                                            <div class="muted">
                                                {if cannot_leave {
                                                    "Promote another member to owner before leaving this circle.".to_string()
                                                } else {
                                                    format!(
                                                        "Step down from {cname_text}. Documents left without an owner in this circle will be detached from it."
                                                    )
                                                }}
                                            </div>
                                        </div>
                                        <button
                                            type="button"
                                            class="btn btn-sm btn-danger"
                                            disabled=move || is_circle_busy.get() || cannot_leave
                                            on:click=move |_| {
                                                open_confirm(PendingConfirm {
                                                    spec: ConfirmDialogSpec {
                                                        title: format!("Leave circle \"{cname_action}\"?"),
                                                        body: format!(
                                                            "You will lose access to documents shared exclusively through \"{cname_action}\". Any documents left without an owner in this circle will be detached from it."
                                                        ),
                                                        confirm_label: "Leave Circle".to_string(),
                                                        danger: true,
                                                    },
                                                    action: PendingCircleAction::RemoveMember {
                                                        circle: cname_action.clone(),
                                                        member: self_user.clone(),
                                                        is_self: true,
                                                    },
                                                });
                                            }
                                        >
                                            "Leave"
                                        </button>
                                    </div>
                                }
                            })}

                            {is_owner.then(|| view! {
                                <div class="list-row">
                                    <div>
                                        <strong>{if is_archived { "Restore circle" } else { "Archive circle" }}</strong>
                                        <div class="muted">
                                            {if is_archived {
                                                "Make this circle active again for browsing and new shares."
                                            } else {
                                                "Hide from active spaces, suspend access granted through this circle, and block new shares. Restorable anytime."
                                            }}
                                        </div>
                                    </div>
                                    {if is_archived {
                                        view! {
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || is_circle_busy.get()
                                                on:click=move |_| execute_archive_toggle(cname_restore.clone(), false)
                                            >
                                                {move || if is_circle_busy.get() { "Working..." } else { "Restore" }}
                                            </button>
                                        }.into_any()
                                    } else {
                                        view! {
                                            <button
                                                type="button"
                                                class="btn btn-sm btn-danger"
                                                disabled=move || is_circle_busy.get()
                                                on:click=move |_| {
                                                    open_confirm(PendingConfirm {
                                                        spec: ConfirmDialogSpec {
                                                            title: format!("Archive circle \"{cname_archive}\"?"),
                                                            body: "Archiving hides this circle from active spaces, suspends access granted exclusively through it, and blocks new shares into it. Existing owners can restore it anytime.".to_string(),
                                                            confirm_label: "Archive Circle".to_string(),
                                                            danger: true,
                                                        },
                                                        action: PendingCircleAction::ArchiveCircle {
                                                            circle: cname_archive.clone(),
                                                        },
                                                    });
                                                }
                                            >
                                                {move || if is_circle_busy.get() { "Working..." } else { "Archive" }}
                                            </button>
                                        }.into_any()
                                    }}
                                </div>
                            })}
                        </section>
                    </div>
                }.into_any()
            }

            CircleSelection::List => view! {
                <div>
                    <div class="filter-bar">
                        <div>
                            <h2 style="margin:0;">"Circles"</h2>
                            <div class="muted">"Shared spaces with joint ownership and role-based access."</div>
                        </div>
                        <div class="pill-group">
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=move || loading.get()
                                on:click=move |_| set_include_archived.update(|v| *v = !*v)
                            >
                                {move || if include_archived.get() { "Hide archived" } else { "Show archived" }}
                            </button>
                            <button
                                type="button"
                                class="btn btn-primary btn-sm"
                                on:click=move |_| navigate_target(Some(CircleRouteTarget::New))
                            >
                                "New circle"
                            </button>
                        </div>
                    </div>

                    {render_refresh_error}

                    {move || match list_data.get() {
                        None => {
                            if load_error.get().is_some() {
                                view! { <p class="muted">"Could not load circles."</p> }.into_any()
                            } else {
                                view! { <p class="muted">"Loading circles..."</p> }.into_any()
                            }
                        }
                        Some(resp) if resp.circles.is_empty() => view! {
                            <div class="section-card" style="text-align:center;padding:28px;">
                                <h3 style="margin-top:0;">"No shared circles yet"</h3>
                                <p class="muted" style="margin-bottom:16px;">
                                    "Create a circle (for example family or home) to share documents with joint ownership and role-based access."
                                </p>
                                <button
                                    type="button"
                                    class="btn btn-primary btn-sm"
                                    on:click=move |_| navigate_target(Some(CircleRouteTarget::New))
                                >
                                    "Create your first circle"
                                </button>
                            </div>
                        }.into_any(),
                        Some(resp) => view! {
                            <div class="table-card">
                                <table>
                                    <thead>
                                        <tr>
                                            <th>"Circle"</th>
                                            <th>"Role"</th>
                                            <th>"Members"</th>
                                            <th>"Documents"</th>
                                            <th>"Actions"</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {resp.circles.into_iter().map(|c| {
                                            let is_archived = c.archived_at.is_some();
                                            let summary = format_circle_summary(&c);
                                            let target_open = CircleName::try_new(c.name.clone())
                                                .ok()
                                                .map(CircleRouteTarget::Detail);
                                            let target_manage = target_open.clone();
                                            let space_parsed = SpaceName::try_new(c.name.clone()).ok();
                                            view! {
                                                <tr
                                                    class="clickable"
                                                    on:click=move |_| {
                                                        navigate_target(target_open.clone());
                                                    }
                                                >
                                                    <td>
                                                        <div class="pill-group" style="align-items:center;">
                                                            <strong>{c.name.clone()}</strong>
                                                            {is_archived.then(|| view! {
                                                                <span class="badge badge-warn">"Archived"</span>
                                                            })}
                                                        </div>
                                                        <div class="muted">{summary}</div>
                                                    </td>
                                                    <td><span class="badge">{c.my_role}</span></td>
                                                    <td class="muted">{c.members.len()}</td>
                                                    <td class="muted">{c.document_count}</td>
                                                    <td on:click=|ev| ev.stop_propagation()>
                                                        <div class="pill-group">
                                                            {(!is_archived).then(|| space_parsed.map(|sp| view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    on:click=move |_| on_open_space(sp.clone())
                                                                >
                                                                    "View documents"
                                                                </button>
                                                            }))}
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| {
                                                                    navigate_target(target_manage.clone());
                                                                }
                                                            >
                                                                "Manage"
                                                            </button>
                                                        </div>
                                                    </td>
                                                </tr>
                                            }
                                        }).collect_view()}
                                    </tbody>
                                </table>
                            </div>
                        }.into_any(),
                    }}
                </div>
            }.into_any(),
        }}

        {move || confirm_modal.get().map(|pending| view! {
            <ConfirmModal
                spec=pending.spec
                busy=confirm_busy
                on_confirm=Callback::new(run_confirmed_action)
                on_cancel=Callback::new(move |()| set_confirm_modal.set(None))
            />
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_circle_named(name: &str, members: &[(&str, &str)], auto_co_own: bool) -> CircleView {
        CircleView {
            name: name.to_string(),
            description: "Shared household docs".to_string(),
            auto_co_own,
            my_role: "owner".to_string(),
            document_count: 3,
            members: members
                .iter()
                .map(|(u, r)| CircleMemberView {
                    member: (*u).to_string(),
                    role: (*r).to_string(),
                    joined_at: "2026-12-20T00:00:00Z".to_string(),
                })
                .collect(),
            created_at: "2026-12-20T00:00:00Z".to_string(),
            archived_at: None,
        }
    }

    fn sample_circle(members: &[(&str, &str)], auto_co_own: bool) -> CircleView {
        sample_circle_named("family", members, auto_co_own)
    }

    #[test]
    fn enforces_iron_ownership_rule_and_last_owner_guards() {
        // Sole owner cannot demote self or remove self via member row.
        assert_eq!(
            member_controls(true, false, 1, true, "owner"),
            MemberControls {
                can_change_role_to_any: false,
                can_self_step_down: false,
                can_remove: false,
            }
        );
        // Co-owner can self-step-down when another owner exists, but cannot demote or remove other owner.
        assert_eq!(
            member_controls(true, false, 2, true, "owner"),
            MemberControls {
                can_change_role_to_any: false,
                can_self_step_down: true,
                can_remove: false,
            }
        );
        assert_eq!(
            member_controls(true, false, 2, false, "owner"),
            MemberControls {
                can_change_role_to_any: false,
                can_self_step_down: false,
                can_remove: false,
            }
        );
        // Owner can change role or remove non-owner members, unless archived.
        assert_eq!(
            member_controls(true, false, 1, false, "write"),
            MemberControls {
                can_change_role_to_any: true,
                can_self_step_down: false,
                can_remove: true,
            }
        );
        assert_eq!(
            member_controls(true, true, 1, false, "write"),
            MemberControls {
                can_change_role_to_any: false,
                can_self_step_down: false,
                can_remove: false,
            }
        );
        // Non-owner has no member management controls.
        assert_eq!(
            member_controls(false, false, 2, false, "read"),
            MemberControls {
                can_change_role_to_any: false,
                can_self_step_down: false,
                can_remove: false,
            }
        );
    }

    #[test]
    fn formats_summary_filters_invitees_and_validates_create_inputs() {
        let c = sample_circle(
            &[
                ("alice", "owner"),
                ("bob", "write"),
                ("lee", "read"),
                ("harvey", "read"),
            ],
            true,
        );
        assert_eq!(
            format_circle_summary(&c),
            "alice, bob, lee +1 - Joint ownership"
        );
        let known = vec![
            "alice".to_string(),
            "bob".to_string(),
            "mom".to_string(),
            "dad".to_string(),
        ];
        assert_eq!(available_invitees(&c, &known), vec!["mom", "dad"]);

        let (name, desc) =
            validate_create_inputs(" Tax-2026 ", "Household taxes").unwrap_or_default();
        assert_eq!(name, "tax-2026");
        assert_eq!(desc, "Household taxes");
        assert!(validate_create_inputs("1invalid", "").is_err());
        assert!(validate_create_inputs("family", "line1\nline2").is_err());
    }

    #[test]
    fn builds_partial_circle_update_requests() {
        // No-op returns None.
        assert!(build_circle_update_request("Shared", false, "Shared", false).is_none());

        // Changing description alone omits auto_co_own so concurrent toggles are preserved.
        let desc_only = build_circle_update_request("Shared", false, "Updated", false);
        assert_eq!(
            desc_only.as_ref().and_then(|r| r.description.as_deref()),
            Some("Updated")
        );
        assert_eq!(desc_only.as_ref().and_then(|r| r.auto_co_own), None);

        // Changing auto_co_own alone omits description.
        let co_own_only = build_circle_update_request("Shared", false, "Shared", true);
        assert_eq!(
            co_own_only.as_ref().and_then(|r| r.description.as_deref()),
            None
        );
        assert_eq!(co_own_only.as_ref().and_then(|r| r.auto_co_own), Some(true));

        // Changing both sends both.
        let both = build_circle_update_request("Shared", false, "Updated", true);
        assert_eq!(
            both.as_ref().and_then(|r| r.description.as_deref()),
            Some("Updated")
        );
        assert_eq!(both.as_ref().and_then(|r| r.auto_co_own), Some(true));
    }

    #[test]
    fn reconciles_circle_list_and_invitee_selection() {
        let mut list = vec![sample_circle(&[("alice", "owner")], false)];
        let mut updated = sample_circle(&[("alice", "owner"), ("bob", "write")], true);
        upsert_circle_in_list(&mut list, updated.clone(), false);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].members.len(), 2);
        assert!(list[0].auto_co_own);

        // Archiving removes the circle when archived items are hidden, keeps it when shown.
        updated.archived_at = Some("2026-12-20T01:00:00Z".to_string());
        upsert_circle_in_list(&mut list, updated.clone(), false);
        assert!(list.is_empty());
        upsert_circle_in_list(&mut list, updated, true);
        assert_eq!(list.len(), 1);

        remove_circle_from_list(&mut list, "family");
        assert!(list.is_empty());

        let known = vec!["alice".to_string(), "bob".to_string(), "lee".to_string()];
        let available = vec!["lee".to_string()];
        assert_eq!(
            reconcile_invitee_selection("lee", &available, &known),
            "lee"
        );
        assert_eq!(reconcile_invitee_selection("bob", &available, &known), "");
        // Free-text fallback when known_users is empty keeps typed input.
        assert_eq!(reconcile_invitee_selection("harvey", &[], &[]), "harvey");
    }

    #[test]
    fn mutation_state_serializes_per_circle_and_rejects_stale_envelopes_and_gets() {
        let mut state = CircleMutationState::default();

        // Locking circle A prevents any second concurrent mutation on A,
        // while circle B can still mutate independently without overwriting A's lock.
        let epoch_a1 = state.try_lock("family");
        assert_eq!(epoch_a1, Some(1));
        assert!(state.try_lock("family").is_none());

        let epoch_b1 = state.try_lock("cabin");
        assert_eq!(epoch_b1, Some(1));
        assert!(state.is_locked("family"));
        assert!(state.is_locked("cabin"));

        // Finishing B leaves A locked.
        assert!(state.finish_success("cabin", 1));
        assert!(!state.is_locked("cabin"));
        assert!(state.is_locked("family"));

        // A stale GET started before family mutated must not overwrite family's newer local state.
        let stale_get_epochs = HashMap::new();
        assert!(state.finish_success("family", 1));
        let local_after_mutation = CirclesListResponse {
            circles: vec![sample_circle(
                &[("alice", "owner"), ("bob", "write")],
                false,
            )],
            known_users: vec!["alice".to_string(), "bob".to_string()],
        };
        let stale_fetched = CirclesListResponse {
            circles: vec![sample_circle(&[("alice", "owner"), ("bob", "read")], false)],
            known_users: vec!["alice".to_string(), "bob".to_string()],
        };
        let merged = state.reconcile_fetched_list(
            &stale_get_epochs,
            stale_fetched,
            Some(&local_after_mutation),
        );
        assert_eq!(merged.circles[0].members[1].role, "write");

        // A stale completion with an older epoch is ignored.
        let epoch_a2 = state.try_lock("family");
        assert_eq!(epoch_a2, Some(2));
        assert!(!state.finish_success("family", 1));
        assert!(state.is_locked("family"));
        assert!(state.finish_success("family", 2));
        assert!(!state.is_locked("family"));
    }

    #[test]
    fn ambiguous_failure_locks_circle_until_post_failure_refresh_reconciles() {
        let mut state = CircleMutationState::default();
        let pre_failure_epochs = state.snapshot_epochs();
        let epoch = state.try_lock("family");
        assert_eq!(epoch, Some(1));

        state.mark_ambiguous("family", 1);
        assert!(state.is_locked("family"));
        assert!(state.is_reconciling("family"));
        // Conflicting mutations stay blocked until reconciled.
        assert!(state.try_lock("family").is_none());

        // A GET started before the failure must NOT unlock reconciliation.
        let authoritative = CirclesListResponse {
            circles: vec![sample_circle(
                &[("alice", "owner"), ("bob", "owner")],
                false,
            )],
            known_users: vec!["alice".to_string(), "bob".to_string()],
        };
        let _ = state.reconcile_fetched_list(&pre_failure_epochs, authoritative.clone(), None);
        assert!(state.is_locked("family"));
        assert!(state.is_reconciling("family"));

        // A GET started AFTER mark_ambiguous reconciles and unlocks the circle.
        let post_failure_epochs = state.snapshot_epochs();
        let merged = state.reconcile_fetched_list(&post_failure_epochs, authoritative, None);
        assert!(!state.is_locked("family"));
        assert!(!state.is_reconciling("family"));
        assert_eq!(merged.circles[0].members[1].role, "owner");
    }

    #[test]
    fn hydration_key_changes_when_editability_changes() {
        let mut c = sample_circle(&[("alice", "owner"), ("bob", "owner")], false);
        let owner_key = hydration_key_for_circle(&c);

        c.my_role = "write".to_string();
        let write_key = hydration_key_for_circle(&c);
        assert_ne!(owner_key, write_key);

        c.my_role = "owner".to_string();
        c.archived_at = Some("2026-12-20T02:00:00Z".to_string());
        let archived_key = hydration_key_for_circle(&c);
        assert_ne!(owner_key, archived_key);
    }
}
