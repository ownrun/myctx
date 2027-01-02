use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{AclRole, CreateCircleRequest};
use myctx_types::{CircleName, Sha256Hex, ShortDescription, Username};

use crate::api::ApiClientError;
use crate::pages::access::circles::model::{
    CircleChange, CircleMutationState, PendingConfirm, build_circle_update_request,
    validate_create_inputs,
};
use crate::pages::access::circles::state::CirclesState;
use crate::pages::access::sharing::{LOOK_AGAIN, confirm_spec, not_confirmed};
use crate::routes::{CircleRouteTarget, FlashMessage};

impl CirclesState {
    pub(super) fn navigate_target(self, next: Option<CircleRouteTarget>) {
        let _ = self.on_select_target.try_run(next);
    }

    pub(super) fn open_confirm(self, pending: PendingConfirm) {
        if self
            .overlay_state
            .is_some_and(|o| o.search_open.get_untracked())
        {
            return;
        }
        if self
            .coordinator
            .state
            .with_untracked(|m| m.is_locked(&pending.circle))
        {
            return;
        }
        self.set_confirm_modal.set(Some(pending));
    }

    pub(super) fn load_circles(self, with_archived: bool) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = self.load_gen.next_token() else {
            return;
        };
        let started_epochs = self
            .coordinator
            .state
            .with_untracked(CircleMutationState::snapshot_epochs);
        self.set_loading.set(true);
        spawn_local(async move {
            let res = client.circles(with_archived).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = self.set_load_error.try_set(None);
                    let current = self.coordinator.list_data.get_untracked();
                    let mut merged = None;
                    let _ = self.coordinator.state.try_update(|m| {
                        merged =
                            Some(m.reconcile_fetched_list(&started_epochs, resp, current.as_ref()));
                    });
                    if let Some(next) = merged {
                        let _ = self.coordinator.list_data.try_set(Some(next));
                    }
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.set_load_error.try_set(Some(err));
                    }
                }
            }
            let _ = self.set_loading.try_set(false);
        });
    }

    fn try_lock_circle(self, circle_name: &CircleName) -> Option<u64> {
        let mut locked_epoch = None;
        let _ = self.coordinator.state.try_update(|m| {
            locked_epoch = m.try_lock(circle_name);
        });
        locked_epoch
    }

    fn handle_mutation_error(
        self,
        circle_name: &CircleName,
        epoch: u64,
        err: ApiClientError,
        same_selection: bool,
        inline_error: WriteSignal<Option<String>>,
        context_label: &str,
    ) {
        if err.requires_auth_redirect() {
            let _ = self
                .coordinator
                .state
                .try_update(|m| m.finish_definitive_error(circle_name, epoch));
            let _ = self.on_auth_err.try_run(err);
            return;
        }
        if err.ambiguous {
            let msg = format!(
                "{context_label} outcome is uncertain ({}). Verifying authoritative circle state...",
                err.message
            );
            let _ = self
                .coordinator
                .state
                .try_update(|m| m.mark_ambiguous(circle_name, epoch, msg.clone()));
            let _ = self.on_mutated.try_run(());
            self.coordinator.notify_changed();
            let _ = self.on_flash.try_run(FlashMessage::err(msg));
            return;
        }
        let _ = self
            .coordinator
            .state
            .try_update(|m| m.finish_definitive_error(circle_name, epoch));
        if same_selection {
            let _ = inline_error.try_set(Some(err.message));
        } else {
            let _ = self.on_flash.try_run(FlashMessage::err(format!(
                "{context_label} failed: {}",
                err.message
            )));
        }
    }

    /// The first time without `seen`. If the server asks something, the person sees it and confirms it.
    pub(super) fn send(self, circle: CircleName, change: CircleChange, seen: Option<Sha256Hex>) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((sel_gen, sel_arc)) = self.selection_gen.current_token() else {
            return;
        };
        let Some(epoch) = self.try_lock_circle(&circle) else {
            return;
        };
        let set_error = if matches!(change, CircleChange::Save(_)) {
            self.set_settings_error
        } else {
            self.set_member_error
        };
        set_error.set(None);
        self.running.update(|all| {
            all.insert(circle.clone(), change.clone());
        });
        let confirmed = seen.is_some();
        spawn_local(async move {
            let res = change.clone().send(&client, &circle, seen).await;
            let is_alive = alive_tok.load(Ordering::Acquire);
            if is_alive {
                self.running.update(|all| {
                    all.remove(&circle);
                });
                let its_dialog = |open: &PendingConfirm| open.circle == circle;
                if self
                    .confirm_modal
                    .with_untracked(|open| open.as_ref().is_some_and(its_dialog))
                {
                    self.set_confirm_modal.set(None);
                }
            }
            let same_selection = is_alive && sel_arc.load(Ordering::Acquire) == sel_gen;
            let err = match res {
                Ok(now) => {
                    let mut should_apply = false;
                    let _ = self.coordinator.state.try_update(|m| {
                        should_apply = m.finish_success(&circle, epoch);
                    });
                    if should_apply {
                        match now {
                            Some(now) => self.coordinator.apply_circle_update(now),
                            None => self.coordinator.apply_circle_removal(&circle),
                        }
                    }
                    let _ = self.on_mutated.try_run(());
                    self.coordinator.notify_changed();
                    let gone = match change {
                        CircleChange::Leave(_) => true,
                        CircleChange::Archive => !self.coordinator.include_archived.get_untracked(),
                        _ => false,
                    };
                    if same_selection && gone {
                        let _ = self.on_unsaved.try_run(false);
                        self.navigate_target(None);
                    }
                    if same_selection && matches!(change, CircleChange::Invite(..)) {
                        self.set_invite_member.set(String::new());
                        self.set_invite_role.set(AclRole::Write);
                    }
                    let _ = self
                        .on_flash
                        .try_run(FlashMessage::ok(change.done(&circle)));
                    return;
                }
                Err(err) => err,
            };
            if let Some(look) = err.to_confirm() {
                let _ = self
                    .coordinator
                    .state
                    .try_update(|m| m.finish_definitive_error(&circle, epoch));
                if !same_selection {
                    let _ = self
                        .on_flash
                        .try_run(FlashMessage::err(not_confirmed(&look)));
                    return;
                }
                if confirmed {
                    let _ = self.on_flash.try_run(FlashMessage::err(LOOK_AGAIN));
                }
                self.set_confirm_modal.set(Some(PendingConfirm {
                    spec: confirm_spec(&look, change.confirm_label()),
                    look: Some(look),
                    circle,
                    change,
                }));
                return;
            }
            self.handle_mutation_error(
                &circle,
                epoch,
                err,
                same_selection,
                set_error,
                &change.attempt(&circle),
            );
        });
    }

    pub(super) fn run_confirmed_action(self) {
        if let Some(asked) = self.confirm_modal.get_untracked() {
            let seen = asked.look.and_then(|look| look.change.seen);
            self.send(asked.circle, asked.change, seen);
        }
    }

    pub(super) fn create_circle(self) {
        if self.creating.get_untracked() {
            return;
        }
        let raw_name = self.create_name.get_untracked();
        let raw_desc = self.create_desc.get_untracked();
        let (name, description) = match validate_create_inputs(&raw_name, &raw_desc) {
            Ok(v) => v,
            Err(msg) => {
                self.set_create_error.set(Some(msg.to_string()));
                return;
            }
        };
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((sel_gen, sel_arc)) = self.selection_gen.current_token() else {
            return;
        };
        let Some(epoch) = self.try_lock_circle(&name) else {
            self.set_create_error.set(Some(format!(
                "An operation for circle \"{name}\" is already in progress."
            )));
            return;
        };
        let joint_ownership = self.create_joint_ownership.get_untracked();
        self.set_creating.set(true);
        self.set_create_error.set(None);
        spawn_local(async move {
            let res = client
                .create_circle(&CreateCircleRequest {
                    name: name.clone(),
                    description: Some(description),
                    joint_ownership: Some(joint_ownership),
                    reason: None,
                })
                .await;
            let is_alive = alive_tok.load(Ordering::Acquire);
            let same_selection = is_alive && sel_arc.load(Ordering::Acquire) == sel_gen;
            if is_alive {
                let _ = self.set_creating.try_set(false);
            }
            match res {
                Ok(env) => {
                    let created_name = env.circle.name.clone();
                    let mut should_apply = false;
                    let _ = self.coordinator.state.try_update(|m| {
                        should_apply = m.finish_success(&name, epoch);
                    });
                    if should_apply {
                        self.coordinator.apply_circle_update(env.circle);
                    }
                    let _ = self.on_mutated.try_run(());
                    self.coordinator.notify_changed();
                    if is_alive {
                        let _ = self.set_create_name.try_set(String::new());
                        let _ = self.set_create_desc.try_set(String::new());
                        let _ = self.set_create_joint_ownership.try_set(false);
                        let _ = self.on_unsaved.try_run(false);
                        if same_selection {
                            self.navigate_target(Some(CircleRouteTarget::Detail(
                                created_name.clone(),
                            )));
                        }
                    }
                    let _ = self.on_flash.try_run(FlashMessage::ok(format!(
                        "Created circle \"{created_name}\"."
                    )));
                }
                Err(err) => {
                    self.handle_mutation_error(
                        &name,
                        epoch,
                        err,
                        same_selection,
                        self.set_create_error,
                        &format!("Creating circle \"{name}\""),
                    );
                }
            }
        });
    }

    pub(super) fn save_settings(self) {
        let Some(circle) = self.selected_circle.get_untracked() else {
            return;
        };
        if !circle.my_role.is_owner() || circle.archived_at.is_some() {
            return;
        }
        let raw_desc = self.edit_desc.get_untracked();
        let desc = match ShortDescription::try_new(&raw_desc) {
            Ok(d) => d,
            Err(err) => {
                self.set_settings_error.set(Some(err.to_string()));
                return;
            }
        };
        let joint_ownership = self.edit_joint_ownership.get_untracked();
        let Some(req) = build_circle_update_request(
            &circle.description,
            circle.joint_ownership,
            &desc,
            joint_ownership,
        ) else {
            return;
        };
        self.send(circle.name, CircleChange::Save(req), None);
    }

    pub(super) fn send_invite(self) {
        let Some(circle) = self.selected_circle.get_untracked() else {
            return;
        };
        if !circle.my_role.is_owner()
            || circle.archived_at.is_some()
            || self
                .coordinator
                .state
                .with_untracked(|m| m.is_locked(&circle.name))
        {
            return;
        }
        let raw_member = self.invite_member.get_untracked();
        let Ok(member) = Username::parse_normalized(&raw_member) else {
            self.set_member_error
                .set(Some("Enter a valid username.".to_string()));
            return;
        };
        if circle.members.iter().any(|m| m.member == member) {
            self.set_member_error.set(Some(format!(
                "{member} is already a member of this circle."
            )));
            return;
        }
        let role = self.invite_role.get_untracked();
        self.send(circle.name, CircleChange::Invite(member, role), None);
    }
}
