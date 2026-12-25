use std::collections::{HashMap, HashSet};

use leptos::prelude::*;
use myctx_types::{CircleName, ShortDescription};
use myctx_ui::DropdownOption;
use myctx_wire::circles::{CircleMemberView, CircleView, CirclesListResponse, UpdateCircleRequest};

use crate::routes::CircleRouteTarget;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CircleSelection {
    List,
    Creating,
    Detail(String),
}

impl CircleSelection {
    pub(super) fn from_target(target: Option<CircleRouteTarget>) -> Self {
        match target {
            None => Self::List,
            Some(CircleRouteTarget::New) => Self::Creating,
            Some(CircleRouteTarget::Detail(name)) => Self::Detail(name.into_inner()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PendingCircleAction {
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
    InviteWithSecret {
        circle: String,
        member: String,
        role: String,
    },
    RestoreWithSecret {
        circle: String,
    },
}

impl PendingCircleAction {
    pub(super) fn circle_name(&self) -> &str {
        match self {
            Self::InviteOwner { circle, .. }
            | Self::ChangeRole { circle, .. }
            | Self::RemoveMember { circle, .. }
            | Self::ArchiveCircle { circle }
            | Self::InviteWithSecret { circle, .. }
            | Self::RestoreWithSecret { circle } => circle,
        }
    }
}

pub(super) type PendingConfirm = myctx_ui::PendingConfirm<PendingCircleAction>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct MemberControls {
    pub(super) can_change_role_to_any: bool,
    pub(super) can_self_step_down: bool,
    pub(super) can_remove: bool,
}

/// Per-circle mutation coordinator preventing overlapping mutations on the same circle,
/// stale envelope application, stale GET overwrites, and unlocked edits during
/// ambiguous-failure reconciliation.
#[derive(Debug, Default, Clone)]
pub struct CircleMutationState {
    pub(super) locked: HashSet<String>,
    pub(super) active_epochs: HashMap<String, u64>,
    pub(super) applied_epochs: HashMap<String, u64>,
    pub(super) reconciling: HashMap<String, String>,
}

impl CircleMutationState {
    pub(super) fn try_lock(&mut self, circle: &str) -> Option<u64> {
        if self.locked.contains(circle) {
            return None;
        }
        self.locked.insert(circle.to_string());
        let entry = self.active_epochs.entry(circle.to_string()).or_insert(0);
        *entry += 1;
        Some(*entry)
    }

    pub(super) fn is_locked(&self, circle: &str) -> bool {
        self.locked.contains(circle)
    }

    pub(super) fn reconciling_note(&self, circle: &str) -> Option<&str> {
        self.reconciling.get(circle).map(String::as_str)
    }

    /// Complete a successful mutation. Advances `active_epochs` and `applied_epochs` so any
    /// GET started before completion cannot overwrite the freshly applied authoritative envelope.
    pub(super) fn finish_success(&mut self, circle: &str, epoch: u64) -> bool {
        if self.active_epochs.get(circle).copied() != Some(epoch) {
            return false;
        }
        let next = epoch + 1;
        self.active_epochs.insert(circle.to_string(), next);
        self.applied_epochs.insert(circle.to_string(), next);
        self.locked.remove(circle);
        self.reconciling.remove(circle);
        true
    }

    pub(super) fn finish_definitive_error(&mut self, circle: &str, epoch: u64) {
        if self.active_epochs.get(circle).copied() == Some(epoch) {
            self.locked.remove(circle);
            self.reconciling.remove(circle);
        }
    }

    /// Keep the circle locked and advance `active_epochs` so only a GET started *after*
    /// the ambiguous failure can reconcile and unlock it.
    pub(super) fn mark_ambiguous(&mut self, circle: &str, epoch: u64, note: String) {
        if self.active_epochs.get(circle).copied() == Some(epoch) {
            let next = epoch + 1;
            self.active_epochs.insert(circle.to_string(), next);
            self.locked.insert(circle.to_string());
            self.reconciling.insert(circle.to_string(), note);
        }
    }

    pub(super) fn snapshot_epochs(&self) -> HashMap<String, u64> {
        self.active_epochs.clone()
    }

    /// Reconcile a fetched list against per-circle mutation epochs:
    /// - Unlocks reconciling circles whose active epoch did not advance after the GET started.
    /// - Preserves newer local state for any circle whose `applied_epochs` advanced after the GET started.
    pub(super) fn reconcile_fetched_list(
        &mut self,
        started_epochs: &HashMap<String, u64>,
        mut fetched: CirclesListResponse,
        current: Option<&CirclesListResponse>,
    ) -> CirclesListResponse {
        self.reconciling.retain(|name, _| {
            let cur = self.active_epochs.get(name).copied().unwrap_or(0);
            let started = started_epochs.get(name).copied().unwrap_or(0);
            let reconciled = cur == started;
            if reconciled {
                self.locked.remove(name);
            }
            !reconciled
        });

        let Some(prev) = current else {
            return fetched;
        };
        let prev_by_name: HashMap<&str, &CircleView> =
            prev.circles.iter().map(|c| (c.name.as_str(), c)).collect();

        self.applied_epochs
            .iter()
            .for_each(|(name, &applied_epoch)| {
                let started_epoch = started_epochs.get(name).copied().unwrap_or(0);
                if applied_epoch > started_epoch && !self.reconciling.contains_key(name) {
                    fetched.circles.retain(|c| c.name != *name);
                    if let Some(local) = prev_by_name.get(name.as_str()) {
                        fetched.circles.push((*local).clone());
                    }
                }
            });
        fetched.circles.sort_by(|a, b| a.name.cmp(&b.name));
        fetched
    }
}

/// Signed-in application-scoped coordinator for Circles state and mutations.
/// Lives outside `CirclesView` so locks, snapshots, reconciliation notes, and invalidations
/// survive navigating away from and back to the Circles tab.
#[derive(Clone, Copy)]
pub struct CirclesCoordinator {
    pub state: RwSignal<CircleMutationState>,
    pub list_data: RwSignal<Option<CirclesListResponse>>,
    pub include_archived: RwSignal<bool>,
    pub invalidation_rev: RwSignal<u64>,
}

impl CirclesCoordinator {
    pub fn new() -> Self {
        Self {
            state: RwSignal::new(CircleMutationState::default()),
            list_data: RwSignal::new(None),
            include_archived: RwSignal::new(false),
            invalidation_rev: RwSignal::new(0),
        }
    }

    pub(super) fn apply_circle_update(self, updated: CircleView) {
        let with_archived = self.include_archived.get_untracked();
        let _ = self.list_data.try_update(|slot| {
            upsert_or_seed_circle_list(slot, updated, with_archived);
        });
    }

    pub(super) fn apply_circle_removal(self, circle_name: &str) {
        let _ = self.list_data.try_update(|slot| {
            if let Some(resp) = slot.as_mut() {
                remove_circle_from_list(&mut resp.circles, circle_name);
            }
        });
    }

    pub(super) fn notify_changed(self) {
        let _ = self
            .invalidation_rev
            .try_update(|rev| *rev = rev.wrapping_add(1));
    }
}

impl Default for CirclesCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) fn member_controls(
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

pub(super) fn format_circle_summary(circle: &CircleView) -> String {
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
        parts.join(" \u{00B7} ")
    }
}

pub(super) fn member_subtitle(member: &CircleMemberView, current_user: &str) -> String {
    match member.role.as_str() {
        "owner" => {
            if member.member == current_user {
                "Circle owner \u{00B7} Can invite members and archive circle".to_string()
            } else {
                format!(
                    "Co-owner \u{00B7} Only {} can step down from ownership",
                    member.member
                )
            }
        }
        "write" => "Can edit documents and upload files in this circle".to_string(),
        _ => "Read-only access to documents in this circle".to_string(),
    }
}

pub(super) fn circle_role_options(current: &str) -> Vec<DropdownOption> {
    [
        ("read", "Read-only access to shared documents"),
        ("write", "Can edit documents and upload files"),
        ("owner", "Full control including members & settings"),
    ]
    .into_iter()
    .map(|(val, hint)| {
        DropdownOption::new(val, val)
            .hint(hint)
            .checked(current == val)
    })
    .collect()
}

pub(super) fn self_step_down_options() -> Vec<DropdownOption> {
    [
        ("owner", "owner", "Keep full control as circle owner"),
        (
            "write",
            "write (step down)",
            "Step down from owner to write",
        ),
        (
            "read",
            "read (step down)",
            "Step down from owner to read-only",
        ),
    ]
    .into_iter()
    .map(|(val, label, hint)| {
        DropdownOption::new(val, label)
            .hint(hint)
            .checked(val == "owner")
    })
    .collect()
}

pub(super) fn available_invitees(circle: &CircleView, known_users: &[String]) -> Vec<String> {
    let existing: HashSet<&str> = circle.members.iter().map(|m| m.member.as_str()).collect();
    known_users
        .iter()
        .filter(|u| !existing.contains(u.as_str()))
        .cloned()
        .collect()
}

pub(super) fn validate_create_inputs(
    raw_name: &str,
    raw_desc: &str,
) -> Result<(CircleName, ShortDescription), myctx_types::ValidationError> {
    let name = CircleName::try_new(raw_name)?;
    let desc = ShortDescription::try_new(raw_desc)?;
    Ok((name, desc))
}

pub(super) fn build_circle_update_request(
    orig_desc: &str,
    orig_auto_co_own: bool,
    next_desc: &ShortDescription,
    next_auto_co_own: bool,
) -> Option<UpdateCircleRequest> {
    let description = (next_desc.as_str() != orig_desc.trim()).then(|| next_desc.clone());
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

pub(super) fn upsert_circle_in_list(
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

pub(super) fn upsert_or_seed_circle_list(
    slot: &mut Option<CirclesListResponse>,
    updated: CircleView,
    include_archived: bool,
) {
    if let Some(resp) = slot.as_mut() {
        upsert_circle_in_list(&mut resp.circles, updated, include_archived);
    } else if updated.archived_at.is_none() || include_archived {
        *slot = Some(CirclesListResponse {
            circles: vec![updated],
            known_users: Vec::new(),
        });
    }
}

pub(super) fn remove_circle_from_list(circles: &mut Vec<CircleView>, name: &str) {
    circles.retain(|c| c.name != name);
}

pub(super) fn reconcile_invitee_selection(
    current: &str,
    available: &[String],
    _known_users: &[String],
) -> String {
    // When no known-user suggestions remain, the invite input falls back to free text,
    // so preserve whatever unlisted username the user typed.
    if available.is_empty() {
        return current.to_string();
    }
    if available.iter().any(|u| u == current) {
        current.to_string()
    } else {
        String::new()
    }
}

pub(super) fn hydration_key_for_circle(c: &CircleView) -> String {
    let can_edit = c.my_role == "owner" && c.archived_at.is_none();
    format!(
        "{}:{}:{}:{}",
        c.name,
        c.description,
        if c.auto_co_own { "1" } else { "0" },
        if can_edit { "1" } else { "0" },
    )
}
