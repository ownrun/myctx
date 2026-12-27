mod model;
#[cfg(test)]
mod tests;

use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_types::{CircleName, ShortDescription, SpaceName, Username};
use myctx_wire::circles::{
    AclRole, CreateCircleRequest, InviteCircleMemberRequest, RestoreCircleRequest, SetRoleRequest,
};

pub use self::model::CirclesCoordinator;
use self::model::*;
use crate::api::{ApiClientError, ConsoleApi};
use crate::app::{AppOverlayState, ShellContext};
use crate::components::RouteLink;
use crate::routes::{CircleRouteTarget, ConsoleRoute, FlashMessage};
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, DropdownAlign, DropdownMenu, DropdownOption,
    DropdownSize, DropdownVariant, EmptyState, FlashError, GenCounter, Icon, IconName, IconSize,
    LoadingBox, MascotScene, SectionHead, ToggleSwitch,
};

#[component]
pub fn CirclesView(
    api: ConsoleApi,
    current_user: Username,
    coordinator: CirclesCoordinator,
    target: Signal<Option<CircleRouteTarget>>,
    on_select_target: Callback<Option<CircleRouteTarget>>,
    on_navigate: Callback<ConsoleRoute>,
    on_mutated: Callback<()>,
    on_unsaved: Callback<bool>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let load_gen = GenCounter::new();
    let selection_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let current_user_store = StoredValue::new(current_user);
    let overlay_state = use_context::<AppOverlayState>();
    let shell = use_context::<ShellContext>();

    let (load_error, set_load_error) = signal(Option::<ApiClientError>::None);
    let (loading, set_loading) = signal(true);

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
    let (invite_role, set_invite_role) = signal(AclRole::Write);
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
            let _ = set_invite_role.try_set(AclRole::Write);
        }
    });

    let open_confirm = move |pending: PendingConfirm| {
        if overlay_state.is_some_and(|o| o.search_open.get_untracked()) {
            return;
        }
        let cname = pending.action.circle_name();
        if coordinator.state.with_untracked(|m| m.is_locked(cname)) {
            return;
        }
        set_confirm_modal.set(Some(pending));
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
        let started_epochs = coordinator
            .state
            .with_untracked(CircleMutationState::snapshot_epochs);
        set_loading.set(true);
        spawn_local(async move {
            let res = client.circles(with_archived).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_load_error.try_set(None);
                    let current = coordinator.list_data.get_untracked();
                    let mut merged = None;
                    let _ = coordinator.state.try_update(|m| {
                        merged =
                            Some(m.reconcile_fetched_list(&started_epochs, resp, current.as_ref()));
                    });
                    if let Some(next) = merged {
                        let _ = coordinator.list_data.try_set(Some(next));
                    }
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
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
        let with_archived = coordinator.include_archived.get();
        let _rev = coordinator.invalidation_rev.get();
        load_circles(with_archived);
    });

    let selected_circle = Signal::derive(move || {
        let CircleSelection::Detail(name) = selection.get() else {
            return None;
        };
        coordinator
            .list_data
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

    on_cleanup(move || {
        let _ = on_unsaved.try_run(false);
    });

    Effect::new(move || {
        let dirty = match selection.get() {
            CircleSelection::Creating => {
                !create_name.get().trim().is_empty()
                    || !create_desc.get().trim().is_empty()
                    || create_auto_co_own.get()
            }
            CircleSelection::Detail(_) => selected_circle.with(|opt| {
                opt.as_ref().is_some_and(|c| {
                    c.my_role.is_owner()
                        && c.archived_at.is_none()
                        && (edit_desc.get().trim() != c.description.trim()
                            || edit_auto_co_own.get() != c.auto_co_own)
                })
            }),
            CircleSelection::List => false,
        };
        let _ = on_unsaved.try_run(dirty);
    });

    Effect::new(move || {
        let Some(circle) = selected_circle.get() else {
            return;
        };
        let known_users: Vec<Username> = coordinator
            .list_data
            .get()
            .map(|d| d.known_users)
            .unwrap_or_default();
        let available = available_invitees(&circle, &known_users);
        let current = invite_member.get_untracked();
        let reconciled = reconcile_invitee_selection(&current, &available, &known_users);
        if reconciled != current {
            set_invite_member.set(reconciled);
        }
    });

    let try_lock_circle = move |circle_name: &CircleName| -> Option<u64> {
        let mut locked_epoch = None;
        let _ = coordinator.state.try_update(|m| {
            locked_epoch = m.try_lock(circle_name);
        });
        locked_epoch
    };

    let handle_mutation_error = move |circle_name: &CircleName,
                                      epoch: u64,
                                      err: ApiClientError,
                                      is_alive: bool,
                                      same_selection: bool,
                                      inline_error: WriteSignal<Option<String>>,
                                      context_label: &str| {
        if err.requires_auth_redirect() {
            let _ = coordinator
                .state
                .try_update(|m| m.finish_definitive_error(circle_name, epoch));
            on_auth_err(err);
            return;
        }
        if err.ambiguous {
            let msg = format!(
                "{context_label} outcome is uncertain ({}). Verifying authoritative circle state...",
                err.message
            );
            let _ = coordinator
                .state
                .try_update(|m| m.mark_ambiguous(circle_name, epoch, msg.clone()));
            let _ = on_mutated.try_run(());
            coordinator.notify_changed();
            let _ = on_flash.try_run(FlashMessage::err(msg));
            return;
        }
        let _ = coordinator
            .state
            .try_update(|m| m.finish_definitive_error(circle_name, epoch));
        if is_alive && same_selection {
            let _ = inline_error.try_set(Some(err.message));
        } else {
            let _ = on_flash.try_run(FlashMessage::err(format!(
                "{context_label} failed: {}",
                err.message
            )));
        }
    };

    // The server asks before a circle with a sensitive record opens to more people.
    let ask_about_sensitive = move |epoch: u64, show: bool, pending: PendingConfirm| {
        let _ = coordinator
            .state
            .try_update(|m| m.finish_definitive_error(pending.action.circle_name(), epoch));
        if show {
            let _ = set_confirm_modal.try_set(Some(pending));
        }
    };

    let execute_invite = move |typed_circle: CircleName,
                               typed_member: Username,
                               typed_role: AclRole,
                               confirm_share_sensitive: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((sel_gen, sel_arc)) = selection_gen.current_token() else {
            return;
        };
        let Some(epoch) = try_lock_circle(&typed_circle) else {
            return;
        };
        set_member_error.set(None);
        spawn_local(async move {
            let res = client
                .invite_circle_member(
                    &typed_circle,
                    &InviteCircleMemberRequest {
                        member: typed_member.clone(),
                        role: typed_role,
                        confirm_share_sensitive: confirm_share_sensitive.then_some(true),
                        reason: None,
                    },
                )
                .await;
            let is_alive = alive_tok.load(Ordering::Acquire);
            if is_alive {
                let _ = set_confirm_modal.try_set(None);
            }
            let same_selection = is_alive && sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    let mut should_apply = false;
                    let _ = coordinator.state.try_update(|m| {
                        should_apply = m.finish_success(&typed_circle, epoch);
                    });
                    if should_apply {
                        coordinator.apply_circle_update(env.circle);
                    }
                    let _ = on_mutated.try_run(());
                    coordinator.notify_changed();
                    if same_selection {
                        let _ = set_invite_member.try_set(String::new());
                        let _ = set_invite_role.try_set(AclRole::Write);
                    }
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Added {typed_member} to \"{typed_circle}\" as {typed_role}."
                    )));
                }
                Err(err) if err.requires_sensitive_share_confirm() && !confirm_share_sensitive => {
                    ask_about_sensitive(
                        epoch,
                        same_selection,
                        PendingConfirm {
                            spec: ConfirmDialogSpec {
                                title: format!("Share sensitive records with {typed_member}?"),
                                body: format!(
                                    "\"{typed_circle}\" contains sensitive records. {typed_member} will be able to read them."
                                ),
                                confirm_label: "Invite & share".to_string(),
                                danger: true,
                            },
                            action: PendingCircleAction::InviteWithSensitive {
                                circle: typed_circle,
                                member: typed_member,
                                role: typed_role,
                            },
                        },
                    );
                }
                Err(err) => {
                    handle_mutation_error(
                        &typed_circle,
                        epoch,
                        err,
                        is_alive,
                        same_selection,
                        set_member_error,
                        &format!("Inviting {typed_member} to \"{typed_circle}\""),
                    );
                }
            }
        });
    };

    let execute_role_change =
        move |typed_circle: CircleName, typed_member: Username, typed_role: AclRole| {
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = alive.token() else {
                return;
            };
            let Some((sel_gen, sel_arc)) = selection_gen.current_token() else {
                return;
            };
            let Some(epoch) = try_lock_circle(&typed_circle) else {
                return;
            };
            set_member_error.set(None);
            spawn_local(async move {
                let res = client
                    .set_circle_member_role(
                        &typed_circle,
                        &typed_member,
                        &SetRoleRequest {
                            role: typed_role,
                            reason: None,
                        },
                    )
                    .await;
                let is_alive = alive_tok.load(Ordering::Acquire);
                if is_alive {
                    let _ = set_confirm_modal.try_set(None);
                }
                let same_selection = is_alive && sel_arc.load(Ordering::Acquire) == sel_gen;
                match res {
                    Ok(env) => {
                        let mut should_apply = false;
                        let _ = coordinator.state.try_update(|m| {
                            should_apply = m.finish_success(&typed_circle, epoch);
                        });
                        if should_apply {
                            coordinator.apply_circle_update(env.circle);
                        }
                        let _ = on_mutated.try_run(());
                        coordinator.notify_changed();
                        let _ = on_flash.try_run(FlashMessage::ok(format!(
                            "Updated {typed_member}'s role in \"{typed_circle}\" to {typed_role}."
                        )));
                    }
                    Err(err) => {
                        handle_mutation_error(
                            &typed_circle,
                            epoch,
                            err,
                            is_alive,
                            same_selection,
                            set_member_error,
                            &format!("Updating {typed_member}'s role in \"{typed_circle}\""),
                        );
                    }
                }
            });
        };

    let execute_remove_member =
        move |typed_circle: CircleName, typed_member: Username, is_self: bool| {
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = alive.token() else {
                return;
            };
            let Some((sel_gen, sel_arc)) = selection_gen.current_token() else {
                return;
            };
            let Some(epoch) = try_lock_circle(&typed_circle) else {
                return;
            };
            set_member_error.set(None);
            spawn_local(async move {
                let res = client
                    .remove_circle_member(&typed_circle, &typed_member, None)
                    .await;
                let is_alive = alive_tok.load(Ordering::Acquire);
                if is_alive {
                    let _ = set_confirm_modal.try_set(None);
                }
                let same_selection = is_alive && sel_arc.load(Ordering::Acquire) == sel_gen;
                match res {
                    Ok(resp) => {
                        let mut should_apply = false;
                        let _ = coordinator.state.try_update(|m| {
                            should_apply = m.finish_success(&typed_circle, epoch);
                        });
                        if should_apply {
                            if is_self {
                                coordinator.apply_circle_removal(&typed_circle);
                            } else if let Some(updated) = resp.circle {
                                coordinator.apply_circle_update(updated);
                            } else {
                                coordinator.apply_circle_removal(&typed_circle);
                            }
                        }
                        let _ = on_mutated.try_run(());
                        coordinator.notify_changed();
                        if is_self {
                            if same_selection {
                                let _ = on_unsaved.try_run(false);
                                navigate_target(None);
                            }
                            let detached = detached_note(
                                resp.detached_document_count,
                                resp.detached_file_count,
                            );
                            let _ = on_flash.try_run(FlashMessage::ok(format!(
                                "Left circle \"{typed_circle}\"{detached}."
                            )));
                        } else {
                            let _ = on_flash.try_run(FlashMessage::ok(format!(
                                "Removed {typed_member} from \"{typed_circle}\"."
                            )));
                        }
                    }
                    Err(err) => {
                        let label = if is_self {
                            format!("Leaving circle \"{typed_circle}\"")
                        } else {
                            format!("Removing {typed_member} from \"{typed_circle}\"")
                        };
                        handle_mutation_error(
                            &typed_circle,
                            epoch,
                            err,
                            is_alive,
                            same_selection,
                            set_member_error,
                            &label,
                        );
                    }
                }
            });
        };

    let execute_archive_toggle =
        move |typed_circle: CircleName, archive: bool, confirm_share_sensitive: bool| {
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = alive.token() else {
                return;
            };
            let Some((sel_gen, sel_arc)) = selection_gen.current_token() else {
                return;
            };
            let Some(epoch) = try_lock_circle(&typed_circle) else {
                return;
            };
            set_member_error.set(None);
            spawn_local(async move {
                let res = if archive {
                    client.archive_circle(&typed_circle, None).await
                } else {
                    let req = RestoreCircleRequest {
                        confirm_share_sensitive: confirm_share_sensitive.then_some(true),
                        reason: None,
                    };
                    client.restore_circle(&typed_circle, &req).await
                };
                let is_alive = alive_tok.load(Ordering::Acquire);
                if is_alive {
                    let _ = set_confirm_modal.try_set(None);
                }
                let same_selection = is_alive && sel_arc.load(Ordering::Acquire) == sel_gen;
                match res {
                    Ok(env) => {
                        let mut should_apply = false;
                        let _ = coordinator.state.try_update(|m| {
                            should_apply = m.finish_success(&typed_circle, epoch);
                        });
                        if should_apply {
                            coordinator.apply_circle_update(env.circle);
                        }
                        let _ = on_mutated.try_run(());
                        coordinator.notify_changed();
                        if archive
                            && !coordinator.include_archived.get_untracked()
                            && same_selection
                        {
                            let _ = on_unsaved.try_run(false);
                            navigate_target(None);
                        }
                        let _ = on_flash.try_run(FlashMessage::ok(if archive {
                            format!("Archived circle \"{typed_circle}\".")
                        } else {
                            format!("Restored circle \"{typed_circle}\".")
                        }));
                    }
                    Err(err) if err.requires_sensitive_share_confirm() && !confirm_share_sensitive => {
                        ask_about_sensitive(
                        epoch,
                        same_selection,
                        PendingConfirm {
                            spec: ConfirmDialogSpec {
                                title: format!("Restore \"{typed_circle}\" and its sensitive records?"),
                                body: "This circle contains sensitive records. Members will be able to read them again.".to_string(),
                                confirm_label: "Restore & share".to_string(),
                                danger: true,
                            },
                            action: PendingCircleAction::RestoreWithSensitive {
                                circle: typed_circle,
                            },
                        },
                    );
                    }
                    Err(err) => {
                        let verb = if archive { "Archiving" } else { "Restoring" };
                        handle_mutation_error(
                            &typed_circle,
                            epoch,
                            err,
                            is_alive,
                            same_selection,
                            set_member_error,
                            &format!("{verb} circle \"{typed_circle}\""),
                        );
                    }
                }
            });
        };

    let confirm_busy = Signal::derive(move || {
        confirm_modal.get().is_some_and(|pending| {
            coordinator
                .state
                .with(|m| m.is_locked(pending.action.circle_name()))
        })
    });

    let run_confirmed_action = move |()| {
        let Some(pending) = confirm_modal.get_untracked() else {
            return;
        };
        match pending.action {
            PendingCircleAction::InviteOwner { circle, member } => {
                execute_invite(circle, member, AclRole::Owner, false);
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
                execute_archive_toggle(circle, true, false);
            }
            PendingCircleAction::InviteWithSensitive {
                circle,
                member,
                role,
            } => {
                execute_invite(circle, member, role, true);
            }
            PendingCircleAction::RestoreWithSensitive { circle } => {
                execute_archive_toggle(circle, false, true);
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
                set_create_error.set(Some(msg.to_string()));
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
        let Some(epoch) = try_lock_circle(&name) else {
            set_create_error.set(Some(format!(
                "An operation for circle \"{name}\" is already in progress."
            )));
            return;
        };
        let auto_co_own = create_auto_co_own.get_untracked();
        set_creating.set(true);
        set_create_error.set(None);
        spawn_local(async move {
            let res = client
                .create_circle(&CreateCircleRequest {
                    name: name.clone(),
                    description: Some(description),
                    auto_co_own: Some(auto_co_own),
                    reason: None,
                })
                .await;
            let is_alive = alive_tok.load(Ordering::Acquire);
            if is_alive {
                let _ = set_confirm_modal.try_set(None);
            }
            let same_selection = is_alive && sel_arc.load(Ordering::Acquire) == sel_gen;
            if is_alive {
                let _ = set_creating.try_set(false);
            }
            match res {
                Ok(env) => {
                    let created_name = env.circle.name.clone();
                    let mut should_apply = false;
                    let _ = coordinator.state.try_update(|m| {
                        should_apply = m.finish_success(&name, epoch);
                    });
                    if should_apply {
                        coordinator.apply_circle_update(env.circle);
                    }
                    let _ = on_mutated.try_run(());
                    coordinator.notify_changed();
                    if is_alive {
                        let _ = set_create_name.try_set(String::new());
                        let _ = set_create_desc.try_set(String::new());
                        let _ = set_create_auto_co_own.try_set(false);
                        let _ = on_unsaved.try_run(false);
                        if same_selection {
                            navigate_target(Some(CircleRouteTarget::Detail(created_name.clone())));
                        }
                    }
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Created circle \"{created_name}\"."
                    )));
                }
                Err(err) => {
                    handle_mutation_error(
                        &name,
                        epoch,
                        err,
                        is_alive,
                        same_selection,
                        set_create_error,
                        &format!("Creating circle \"{name}\""),
                    );
                }
            }
        });
    };

    let on_save_settings = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let Some(circle) = selected_circle.get_untracked() else {
            return;
        };
        if !circle.my_role.is_owner() || circle.archived_at.is_some() {
            return;
        }
        let raw_desc = edit_desc.get_untracked();
        let desc = match ShortDescription::try_new(&raw_desc) {
            Ok(d) => d,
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
            let is_alive = alive_tok.load(Ordering::Acquire);
            if is_alive {
                let _ = set_confirm_modal.try_set(None);
            }
            let same_selection = is_alive && sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    let mut should_apply = false;
                    let _ = coordinator.state.try_update(|m| {
                        should_apply = m.finish_success(&cname, epoch);
                    });
                    if should_apply {
                        coordinator.apply_circle_update(env.circle);
                    }
                    let _ = on_mutated.try_run(());
                    coordinator.notify_changed();
                    let _ = on_flash
                        .try_run(FlashMessage::ok(format!("Saved settings for \"{cname}\".")));
                }
                Err(err) => {
                    handle_mutation_error(
                        &cname,
                        epoch,
                        err,
                        is_alive,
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
        if !circle.my_role.is_owner()
            || circle.archived_at.is_some()
            || coordinator
                .state
                .with_untracked(|m| m.is_locked(&circle.name))
        {
            return;
        }
        let raw_member = invite_member.get_untracked();
        let Ok(member) = Username::parse_normalized(&raw_member) else {
            set_member_error.set(Some("Enter a valid username.".to_string()));
            return;
        };
        if circle.members.iter().any(|m| m.member == member) {
            set_member_error.set(Some(format!(
                "{member} is already a member of this circle."
            )));
            return;
        }
        let role = invite_role.get_untracked();
        if role.is_owner() {
            let cname = circle.name;
            open_confirm(PendingConfirm {
                spec: ConfirmDialogSpec {
                    title: format!("Make {member} a co-owner of \"{cname}\"?"),
                    body: "Owners have full control and can only step down themselves.".to_string(),
                    confirm_label: "Add as Owner".to_string(),
                    danger: true,
                },
                action: PendingCircleAction::InviteOwner {
                    circle: cname,
                    member,
                },
            });
        } else {
            execute_invite(circle.name, member, role, false);
        }
    };

    let render_refresh_error = move || {
        load_error.get().map(|err| {
            view! {
                <FlashError
                    message=format!("Refresh failed: {}", err.message)
                    on_retry=Callback::new(move |()| {
                        if !loading.get_untracked() {
                            load_circles(coordinator.include_archived.get_untracked());
                        }
                    })
                />
            }
        })
    };

    let is_desktop_rail = move || shell.is_none_or(|s| s.is_desktop_rail.get());

    view! {
        <div class="circles-view">
        {move || match selection.get() {
            CircleSelection::Creating => view! {
                <>
                    <Show when=is_desktop_rail>
                        <div class="settings-d2-editor-crumb">
                            <button
                                type="button"
                                class="settings-d2-back-btn"
                                disabled=move || creating.get()
                                on:click=move |_| navigate_target(None)
                            >
                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                <span>"Circles"</span>
                            </button>
                            <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                            <span class="topbar-crumb-title">"New circle"</span>
                        </div>
                    </Show>

                    <form class="surface-box" on:submit=on_create_submit>
                        <div class="circles-detail-form">
                            {move || create_error.get().map(|err| view! {
                                <FlashError message=err />
                            })}

                            <div class="field">
                                <label for="new-circle-name">"Circle name"</label>
                                <input
                                    id="new-circle-name"
                                    type="text"
                                    placeholder="e.g. kids, tax-2026, cabin"
                                    maxlength="63"
                                    required=true
                                    disabled=move || creating.get()
                                    prop:value=move || create_name.get()
                                    on:input=move |ev| set_create_name.set(event_target_value(&ev))
                                />
                                <span class="hint">"Lowercase letters, numbers, - or _"</span>
                            </div>

                            <div class="field">
                                <label for="new-circle-desc">"Description"</label>
                                <input
                                    id="new-circle-desc"
                                    type="text"
                                    placeholder="Optional description"
                                    maxlength="300"
                                    disabled=move || creating.get()
                                    prop:value=move || create_desc.get()
                                    on:input=move |ev| set_create_desc.set(event_target_value(&ev))
                                />
                            </div>
                        </div>

                        <div class="toggle-row">
                            <div class="row-main">
                                <div class="row-title">"Joint ownership"</div>
                                <div class="row-sub">
                                    "Circle owners co-own new documents and files."
                                </div>
                            </div>
                            <ToggleSwitch
                                checked=create_auto_co_own
                                aria_label="Toggle joint ownership"
                                disabled=creating
                                on_toggle=Callback::new(move |()| set_create_auto_co_own.update(|v| *v = !*v))
                            />
                        </div>

                        <div class="circles-form-footer">
                            <div class="circles-form-actions">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || creating.get()
                                    on:click=move |_| {
                                        set_create_name.set(String::new());
                                        set_create_desc.set(String::new());
                                        set_create_auto_co_own.set(false);
                                        set_create_error.set(None);
                                        let _ = on_unsaved.try_run(false);
                                        navigate_target(None);
                                    }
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
                </>
            }.into_any(),

            CircleSelection::Detail(target_name) => {
                let target_store = StoredValue::new(target_name);
                let has_selected_circle =
                    Memo::new(move |_| selected_circle.with(Option::is_some));
                let is_owner = Memo::new(move |_| {
                    selected_circle.with(|c| c.as_ref().is_some_and(|c| c.my_role.is_owner()))
                });
                let is_archived = Memo::new(move |_| {
                    selected_circle.with(|c| c.as_ref().is_some_and(|c| c.archived_at.is_some()))
                });
                let can_edit_settings = Memo::new(move |_| is_owner.get() && !is_archived.get());
                let owner_count = Memo::new(move |_| {
                    selected_circle.with(|c| {
                        c.as_ref().map_or(0, |c| {
                            c.members.iter().filter(|m| m.role.is_owner()).count()
                        })
                    })
                });
                let cannot_leave = Memo::new(move |_| is_owner.get() && owner_count.get() <= 1);
                let members_list = Memo::new(move |_| {
                    selected_circle.with(|c| c.as_ref().map(|c| c.members.clone()).unwrap_or_default())
                });
                let orig_desc = Memo::new(move |_| {
                    selected_circle.with(|c| {
                        c.as_ref()
                            .map(|c| c.description.clone())
                            .unwrap_or_default()
                    })
                });
                let orig_co_own = Memo::new(move |_| {
                    selected_circle.with(|c| c.as_ref().is_some_and(|c| c.auto_co_own))
                });
                let settings_dirty = move || {
                    can_edit_settings.get()
                        && (edit_desc.get().trim() != orig_desc.get().trim()
                            || edit_auto_co_own.get() != orig_co_own.get())
                };
                let is_circle_busy = Signal::derive(move || {
                    target_store.with_value(|cname| coordinator.state.with(|m| m.is_locked(cname)))
                });
                let reconciling_note = Signal::derive(move || {
                    target_store.with_value(|cname| {
                        coordinator
                            .state
                            .with(|m| m.reconciling_note(cname).map(str::to_string))
                    })
                });

                view! {
                    <Show
                        when=move || has_selected_circle.get()
                        fallback=move || {
                            view! {
                                <>
                                    <Show when=is_desktop_rail>
                                        <div class="settings-d2-editor-crumb">
                                            <button
                                                type="button"
                                                class="settings-d2-back-btn"
                                                on:click=move |_| navigate_target(None)
                                            >
                                                <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                                <span>"Circles"</span>
                                            </button>
                                            <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                            <span class="topbar-crumb-title">{target_store.get_value().into_inner()}</span>
                                        </div>
                                    </Show>
                                    {render_refresh_error}
                                    {move || {
                                        let name = target_store.get_value();
                                        if loading.get() {
                                            view! { <LoadingBox message=format!("Loading circle \"{name}\"...") /> }.into_any()
                                        } else {
                                            let show_archived_btn = !coordinator.include_archived.get();
                                            view! {
                                                <EmptyState
                                                    title=format!("Circle \"{name}\" not found")
                                                >
                                                    <div class="quick-starts">
                                                        {show_archived_btn.then(|| view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| coordinator.include_archived.set(true)
                                                            >
                                                                "Show archived circles"
                                                            </button>
                                                        })}
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| navigate_target(None)
                                                        >
                                                            "Back to Circles"
                                                        </button>
                                                    </div>
                                                </EmptyState>
                                            }
                                            .into_any()
                                        }
                                    }}
                                </>
                            }
                        }
                    >
                        <Show when=is_desktop_rail>
                            <div class="settings-d2-editor-crumb">
                                <button
                                    type="button"
                                    class="settings-d2-back-btn"
                                    on:click=move |_| navigate_target(None)
                                >
                                    <Icon name=IconName::ArrowLeft size=IconSize::Sm />
                                    <span>"Circles"</span>
                                </button>
                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                <span class="topbar-crumb-title">{target_store.get_value().into_inner()}</span>
                                {move || is_archived.get().then(|| view! {
                                    <span class="archived-badge">"Archived"</span>
                                })}
                            </div>
                        </Show>

                        {render_refresh_error}

                        {move || reconciling_note.get().map(|note| view! {
                            <div class="flash" role="status">
                                <span class="flash-content">
                                    <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                    <span>{note}</span>
                                </span>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || loading.get()
                                    on:click=move |_| load_circles(coordinator.include_archived.get_untracked())
                                >
                                    "Refresh now"
                                </button>
                            </div>
                        })}

                        {move || member_error.get().map(|err| view! {
                            <FlashError message=err />
                        })}

                        <section class="section-block" aria-label="Circle overview">
                            <SectionHead title="Overview">
                                {move || (!is_archived.get()).then(|| {
                                    let space_parsed = target_store
                                        .with_value(|c| SpaceName::try_new(c.as_str()).ok());
                                    space_parsed.map(|sp| view! {
                                        <div class="section-head-actions">
                                            <RouteLink
                                                route=ConsoleRoute::Shared { with: Some(sp.clone()) }
                                                on_navigate
                                                class="btn btn-sm"
                                            >
                                                <Icon name=IconName::Eye size=IconSize::Sm />
                                                <span>"What it can see"</span>
                                            </RouteLink>
                                            <RouteLink
                                                route=ConsoleRoute::documents_in(Some(sp), None)
                                                on_navigate
                                                class="btn btn-sm"
                                            >
                                                <Icon name=IconName::FileText size=IconSize::Sm />
                                                <span>"View documents"</span>
                                            </RouteLink>
                                        </div>
                                    })
                                })}
                            </SectionHead>

                            <form class="surface-box" on:submit=on_save_settings>
                                {move || settings_error.get().map(|err| view! {
                                    <div class="circles-inline-flash">
                                        <FlashError message=err />
                                    </div>
                                })}

                                <div class="circles-detail-form">
                                    <div class="field">
                                        <label for="circle-desc-input">"Description"</label>
                                        <input
                                            id="circle-desc-input"
                                            type="text"
                                            placeholder="Optional description"
                                            maxlength="300"
                                            disabled=move || !can_edit_settings.get() || is_circle_busy.get()
                                            prop:value=move || {
                                                if can_edit_settings.get() {
                                                    edit_desc.get()
                                                } else {
                                                    orig_desc.get()
                                                }
                                            }
                                            on:input=move |ev| {
                                                if can_edit_settings.get_untracked() {
                                                    set_edit_desc.set(event_target_value(&ev));
                                                }
                                            }
                                        />
                                    </div>
                                </div>

                                <div class="toggle-row">
                                    <div class="row-main">
                                        <div class="row-title">"Joint ownership"</div>
                                        <div class="row-sub">
                                            "Circle owners co-own new documents and files."
                                        </div>
                                    </div>
                                    <ToggleSwitch
                                        checked=Signal::derive(move || {
                                            if can_edit_settings.get() {
                                                edit_auto_co_own.get()
                                            } else {
                                                orig_co_own.get()
                                            }
                                        })
                                        aria_label="Toggle joint ownership"
                                        disabled=Signal::derive(move || !can_edit_settings.get() || is_circle_busy.get())
                                        on_toggle=Callback::new(move |()| {
                                            if can_edit_settings.get_untracked() {
                                                set_edit_auto_co_own.update(|v| *v = !*v);
                                            }
                                        })
                                    />
                                </div>

                                <Show when=settings_dirty>
                                    <div class="circles-form-footer">
                                        <span class="hint">"Unsaved changes"</span>
                                        <div class="circles-form-actions">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || is_circle_busy.get()
                                                on:click=move |_| {
                                                    set_edit_desc.set(orig_desc.get_untracked());
                                                    set_edit_auto_co_own.set(orig_co_own.get_untracked());
                                                    set_settings_error.set(None);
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

                        <section class="section-block" aria-label="Circle members">
                            <SectionHead title="Members" />
                            <div class="surface-box">
                                <For
                                    each=move || members_list.get()
                                    key=|m| (m.member.clone(), m.role)
                                    children=move |m| {
                                        let (is_self, subtitle) = current_user_store
                                            .try_with_value(|me| {
                                                (m.member == *me, member_subtitle(&m, me))
                                            })
                                            .unwrap_or((false, None));
                                        let member_name = m.member.clone();
                                        let member_store = StoredValue::new(m.member);
                                        let role_store = StoredValue::new(m.role);
                                        let row_controls = Memo::new(move |_| {
                                            role_store.with_value(|&r| {
                                                member_controls(
                                                    is_owner.get(),
                                                    is_archived.get(),
                                                    owner_count.get(),
                                                    is_self,
                                                    r,
                                                )
                                            })
                                        });

                                        view! {
                                            <div class="list-row">
                                                <div class="row-main">
                                                    <div class="row-title-line">
                                                        <span class="row-title">{member_name.into_inner()}</span>
                                                        {is_self.then(|| view! {
                                                            <span class="micro-label">"You"</span>
                                                        })}
                                                    </div>
                                                    {subtitle.map(|sub| view! { <div class="row-sub">{sub}</div> })}
                                                    {(!is_self).then(|| SpaceName::try_new(member_store.get_value().as_str()).ok()).flatten().map(|name| {
                                                        let label = format!("What {name} can see");
                                                        view! {
                                                            <div class="row-sub">
                                                                <RouteLink
                                                                    route=ConsoleRoute::Shared { with: Some(name) }
                                                                    on_navigate
                                                                    class="inline-link"
                                                                >
                                                                    {label}
                                                                </RouteLink>
                                                            </div>
                                                        }
                                                    })}
                                                </div>

                                                <div class="member-row-controls">
                                                    {move || {
                                                        let controls = row_controls.get();
                                                        let current_role = role_store.get_value();
                                                        if controls.can_change_role_to_any {
                                                            let role_cur = current_role;
                                                            let role_opts = circle_role_options(current_role);
                                                            let member_for_role = member_store.get_value();
                                                            let cname_role = target_store.get_value();
                                                            let aria = format!("Role for {member_for_role}");
                                                            let sheet = format!("Role for {member_for_role}");
                                                            view! {
                                                                <DropdownMenu
                                                                    label=current_role.as_str()
                                                                    aria_label=aria
                                                                    sheet_title=sheet
                                                                    variant=DropdownVariant::Select
                                                                    size=DropdownSize::Sm
                                                                    align=DropdownAlign::Right
                                                                    options=role_opts
                                                                    disabled=is_circle_busy
                                                                    on_select=Callback::new(move |val: String| {
                                                                        let Some(next_role) = AclRole::parse_case_insensitive(&val) else {
                                                                            return;
                                                                        };
                                                                        if next_role == role_cur {
                                                                            return;
                                                                        }
                                                                        if next_role.is_owner() {
                                                                            open_confirm(PendingConfirm {
                                                                                spec: ConfirmDialogSpec {
                                                                                    title: format!(
                                                                                        "Promote {member_for_role} to owner of \"{cname_role}\"?"
                                                                                    ),
                                                                                    body: "Owners have full control and can only step down themselves.".to_string(),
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
                                                                    })
                                                                />
                                                            }.into_any()
                                                        } else if controls.can_self_step_down {
                                                            let step_opts = self_step_down_options();
                                                            let member_for_step = member_store.get_value();
                                                            let cname_step = target_store.get_value();
                                                            view! {
                                                                <DropdownMenu
                                                                    label=AclRole::Owner.as_str()
                                                                    aria_label="Step down from owner role".to_string()
                                                                    sheet_title="Step down from owner".to_string()
                                                                    variant=DropdownVariant::Select
                                                                    size=DropdownSize::Sm
                                                                    align=DropdownAlign::Right
                                                                    options=step_opts
                                                                    disabled=is_circle_busy
                                                                    on_select=Callback::new(move |val: String| {
                                                                        let Some(next_role) = AclRole::parse_case_insensitive(&val) else {
                                                                            return;
                                                                        };
                                                                        if next_role.is_owner() {
                                                                            return;
                                                                        }
                                                                        open_confirm(PendingConfirm {
                                                                            spec: ConfirmDialogSpec {
                                                                                title: format!(
                                                                                    "Step down from owner of \"{cname_step}\"?"
                                                                                ),
                                                                                body: format!(
                                                                                    "Your role becomes {next_role}. Another owner must promote you to regain control."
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
                                                                    })
                                                                />
                                                            }.into_any()
                                                        } else {
                                                            view! { <span class="role-static">{current_role.as_str()}</span> }.into_any()
                                                        }
                                                    }}

                                                    {move || row_controls.get().can_remove.then(|| {
                                                        let member_for_remove = member_store.get_value();
                                                        let cname_remove = target_store.get_value();
                                                        view! {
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
                                                                                "{member_for_remove} loses access to documents and files shared only in \"{cname_remove}\"."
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
                                                        }
                                                    })}
                                                </div>
                                            </div>
                                        }
                                    }
                                />

                                {move || can_edit_settings.get().then(|| {
                                    let invitees_memo = Memo::new(move |_| {
                                        let known_users: Vec<Username> = coordinator
                                            .list_data
                                            .get()
                                            .map(|d| d.known_users)
                                            .unwrap_or_default();
                                        selected_circle.with(|opt| {
                                            opt.as_ref()
                                                .map(|c| available_invitees(c, &known_users))
                                                .unwrap_or_default()
                                        })
                                    });
                                    let has_invitees = Memo::new(move |_| !invitees_memo.get().is_empty());
                                    let invitee_opts = Signal::derive(move || {
                                        let cur = invite_member.get();
                                        invitees_memo
                                            .get()
                                            .iter()
                                            .map(|u| {
                                                DropdownOption::new(u.as_str(), u.as_str())
                                                    .checked(cur == u.as_str())
                                            })
                                            .collect::<Vec<_>>()
                                    });
                                    let invitee_label = Signal::derive(move || {
                                        let cur = invite_member.get();
                                        if cur.is_empty() {
                                            "Invite member...".to_string()
                                        } else {
                                            cur
                                        }
                                    });
                                    let invite_role_opts = Signal::derive(move || {
                                        circle_role_options(invite_role.get())
                                    });
                                    view! {
                                        <form class="invite-inline-row" on:submit=on_invite_submit>
                                            <Show
                                                when=move || has_invitees.get()
                                                fallback=move || view! {
                                                    <input
                                                        type="text"
                                                        class="invite-text-input invite-grow"
                                                        aria-label="Username to invite"
                                                        placeholder="Username to invite..."
                                                        maxlength="63"
                                                        disabled=move || is_circle_busy.get()
                                                        prop:value=move || invite_member.get()
                                                        on:input=move |ev| set_invite_member.set(event_target_value(&ev))
                                                    />
                                                }
                                            >
                                                <div class="invite-grow">
                                                    <DropdownMenu
                                                        label=invitee_label
                                                        aria_label="Select user to invite".to_string()
                                                        sheet_title="Invite member".to_string()
                                                        variant=DropdownVariant::Select
                                                        size=DropdownSize::Md
                                                        full_width=true
                                                        placeholder=Signal::derive(move || invite_member.get().is_empty())
                                                        align=DropdownAlign::Left
                                                        options=invitee_opts
                                                        disabled=is_circle_busy
                                                        on_select=Callback::new(move |val: String| {
                                                            set_invite_member.set(val);
                                                        })
                                                    />
                                                </div>
                                            </Show>

                                            <DropdownMenu
                                                label=Signal::derive(move || invite_role.get().as_str().to_string())
                                                aria_label="Role for invited member".to_string()
                                                sheet_title="Member role".to_string()
                                                variant=DropdownVariant::Select
                                                size=DropdownSize::Md
                                                align=DropdownAlign::Right
                                                options=invite_role_opts
                                                disabled=is_circle_busy
                                                on_select=Callback::new(move |val: String| {
                                                    if let Some(role) = AclRole::parse_case_insensitive(&val) {
                                                        set_invite_role.set(role);
                                                    }
                                                })
                                            />

                                            <button
                                                type="submit"
                                                class="btn btn-primary btn-sm"
                                                disabled=move || is_circle_busy.get() || invite_member.get().trim().is_empty()
                                            >
                                                {move || if is_circle_busy.get() { "Adding..." } else { "Invite" }}
                                            </button>
                                        </form>
                                    }.into_any()
                                })}
                            </div>
                        </section>

                        <section class="section-block" aria-label="Danger zone">
                            <SectionHead title="Danger zone" />
                            <div class="surface-box danger-box">
                                {move || (!is_archived.get()).then(|| {
                                    let cname_action = target_store.try_get_value()?;
                                    let self_user = current_user_store.try_get_value()?;
                                    Some(view! {
                                        <div class="list-row">
                                            <div class="row-main">
                                                <div class="row-title">"Leave circle"</div>
                                                <div class="row-sub">
                                                    {move || if cannot_leave.get() {
                                                        "Add another owner before leaving."
                                                    } else {
                                                        "Documents and files that only you own return to your personal space."
                                                    }}
                                                </div>
                                            </div>
                                            <button
                                                type="button"
                                                class="btn btn-sm btn-danger"
                                                disabled=move || is_circle_busy.get() || cannot_leave.get()
                                                title=move || cannot_leave.get().then_some("Cannot leave as the last owner")
                                                on:click=move |_| {
                                                    open_confirm(PendingConfirm {
                                                        spec: ConfirmDialogSpec {
                                                            title: format!("Leave circle \"{cname_action}\"?"),
                                                            body: format!(
                                                                "You lose access to documents and files shared only in \"{cname_action}\". Those that only you own return to your personal space."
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
                                    })
                                })}

                                {move || is_owner.get().then(|| {
                                    let archived = is_archived.get();
                                    let cname_restore = target_store.get_value();
                                    let cname_archive = target_store.get_value();
                                    view! {
                                        <div class="list-row">
                                            <div class="row-main">
                                                <div class="row-title">
                                                    {if archived { "Restore circle" } else { "Archive circle" }}
                                                </div>
                                                <div class="row-sub">
                                                    {if archived {
                                                        "Restore access and sharing."
                                                    } else {
                                                        "Hide and block new shares. Restorable anytime."
                                                    }}
                                                </div>
                                            </div>
                                            {if archived {
                                                view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        disabled=move || is_circle_busy.get()
                                                        on:click=move |_| execute_archive_toggle(cname_restore.clone(), false, false)
                                                    >
                                                        {move || if is_circle_busy.get() { "Restoring..." } else { "Restore" }}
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
                                                                    body: "Hides this circle and blocks new shares. Owners can restore it anytime.".to_string(),
                                                                    confirm_label: "Archive Circle".to_string(),
                                                                    danger: true,
                                                                },
                                                                action: PendingCircleAction::ArchiveCircle {
                                                                    circle: cname_archive.clone(),
                                                                },
                                                            });
                                                        }
                                                    >
                                                        {move || if is_circle_busy.get() { "Archiving..." } else { "Archive" }}
                                                    </button>
                                                }.into_any()
                                            }}
                                        </div>
                                    }
                                })}
                            </div>
                        </section>
                    </Show>
                }.into_any()
            }

            CircleSelection::List => {
                let list_state = Memo::new(move |_| {
                    coordinator.list_data.with(|opt| match opt {
                        None => 0u8,
                        Some(resp) if resp.circles.is_empty() => 1u8,
                        Some(_) => 2u8,
                    })
                });
                let circles_list = Memo::new(move |_| {
                    coordinator
                        .list_data
                        .with(|opt| opt.as_ref().map(|r| r.circles.clone()).unwrap_or_default())
                });

                view! {
                <>
                    <div class="settings-d2-pane-head circles-pane-head">
                        <div class="settings-d2-pane-copy">
                            <h1>"Circles"</h1>
                        </div>
                        <div class="section-head-actions">
                            <button
                                type="button"
                                class="btn btn-primary btn-sm"
                                on:click=move |_| navigate_target(Some(CircleRouteTarget::New))
                            >
                                <Icon name=IconName::Plus size=IconSize::Sm />
                                <span>"New circle"</span>
                            </button>
                        </div>
                    </div>

                    {render_refresh_error}

                    {move || match list_state.get() {
                        0 => {
                            if load_error.get().is_some() {
                                ().into_any()
                            } else {
                                view! { <LoadingBox message="Loading circles..." /> }.into_any()
                            }
                        }
                        1 => view! {
                            <EmptyState
                                title="No shared circles yet"
                                scene=MascotScene::Shared
                            />
                        }.into_any(),
                        _ => view! {
                            <div class="surface-box" aria-label="Shared circles">
                                <For
                                    each=move || circles_list.get()
                                    key=|c| (
                                        c.name.clone(),
                                        c.description.clone(),
                                        c.members.len(),
                                        c.my_role,
                                        c.archived_at.is_some(),
                                        format_circle_summary(c),
                                    )
                                    children=move |c| {
                                        let is_archived = c.archived_at.is_some();
                                        let summary = format_circle_summary(&c);
                                        let target_open = Some(CircleRouteTarget::Detail(c.name.clone()));
                                        let role_label = c.my_role.as_str();
                                        view! {
                                            <button
                                                type="button"
                                                class="settings-dir-row"
                                                class:circle-row-archived=is_archived
                                                on:click=move |_| {
                                                    navigate_target(target_open.clone());
                                                }
                                            >
                                                <span class="settings-dir-left">
                                                    <span class="settings-dir-text">
                                                        <span class="row-title-line">
                                                            <span class="row-title">{c.name.into_inner()}</span>
                                                            <span class="role-static">{role_label}</span>
                                                            {is_archived.then(|| view! {
                                                                <span class="archived-badge">"Archived"</span>
                                                            })}
                                                        </span>
                                                        <span class="settings-dir-sub">{summary}</span>
                                                    </span>
                                                </span>
                                                <span class="settings-dir-right">
                                                    <Icon name=IconName::Chevron size=IconSize::Sm />
                                                </span>
                                            </button>
                                        }
                                    }
                                />
                            </div>
                        }.into_any(),
                    }}

                    <div class="circles-footer-toggle">
                        <button
                            type="button"
                            class="inline-link"
                            disabled=move || loading.get()
                            on:click=move |_| coordinator.include_archived.update(|v| *v = !*v)
                        >
                            {move || if coordinator.include_archived.get() {
                                "Hide archived circles"
                            } else {
                                "Show archived circles"
                            }}
                        </button>
                    </div>
                </>
            }.into_any()
            }
        }}

        {move || confirm_modal.get().map(|pending| view! {
            <ConfirmModal
                spec=pending.spec
                busy=confirm_busy
                on_confirm=Callback::new(run_confirmed_action)
                on_cancel=Callback::new(move |()| set_confirm_modal.set(None))
            />
        })}
        </div>
    }
}
