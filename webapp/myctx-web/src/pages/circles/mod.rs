mod model;
#[cfg(test)]
mod tests;

use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{CircleName, ShortDescription, SpaceName, Username};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, DropdownAlign, DropdownMenu, DropdownOption,
    DropdownSize, DropdownVariant, EmptyState, FlashError, GenCounter, Icon, IconName, IconSize,
    LoadingBox, MascotScene, SectionHead, ToggleSwitch,
};
use myctx_wire::circles::{
    AclRole, CreateCircleRequest, InviteCircleMemberRequest, RestoreCircleRequest, SetRoleRequest,
};

pub use self::model::CirclesCoordinator;
use self::model::*;
use crate::app::{AppOverlayState, ShellContext};
use crate::routes::{CircleRouteTarget, FlashMessage};

#[component]
pub fn CirclesView(
    api: ConsoleApi,
    current_user: String,
    coordinator: CirclesCoordinator,
    target: Signal<Option<CircleRouteTarget>>,
    on_select_target: Callback<Option<CircleRouteTarget>>,
    on_open_space: impl Fn(SpaceName) + Copy + Send + Sync + 'static,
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
                    c.my_role == "owner"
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
        let known_users = coordinator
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

    let try_lock_circle = move |circle_name: &str| -> Option<u64> {
        let mut locked_epoch = None;
        let _ = coordinator.state.try_update(|m| {
            locked_epoch = m.try_lock(circle_name);
        });
        locked_epoch
    };

    let handle_mutation_error = move |circle_name: &str,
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

    // The server asks before a circle with a secret opens to more people.
    let ask_about_secret = move |epoch: u64, show: bool, pending: PendingConfirm| {
        let _ = coordinator
            .state
            .try_update(|m| m.finish_definitive_error(pending.action.circle_name(), epoch));
        if show {
            let _ = set_confirm_modal.try_set(Some(pending));
        }
    };

    let execute_invite = move |circle_name: String,
                               member: String,
                               role: String,
                               confirm_share_secret: bool| {
        let Ok(typed_circle) = CircleName::try_new(&circle_name) else {
            set_member_error.set(Some("Invalid circle name.".to_string()));
            return;
        };
        let Ok(typed_member) = Username::parse_normalized(&member) else {
            set_member_error.set(Some("Invalid username.".to_string()));
            return;
        };
        let Some(typed_role) = AclRole::parse_case_insensitive(&role) else {
            set_member_error.set(Some("Invalid role.".to_string()));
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
        let Some(epoch) = try_lock_circle(typed_circle.as_str()) else {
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
                        confirm_share_secret: confirm_share_secret.then_some(true),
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
                        should_apply = m.finish_success(typed_circle.as_str(), epoch);
                    });
                    if should_apply {
                        coordinator.apply_circle_update(env.circle);
                    }
                    let _ = on_mutated.try_run(());
                    coordinator.notify_changed();
                    if same_selection {
                        let _ = set_invite_member.try_set(String::new());
                        let _ = set_invite_role.try_set("write".to_string());
                    }
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Added {typed_member} to \"{typed_circle}\" as {typed_role}."
                    )));
                }
                Err(err) if err.requires_secret_share_confirm() && !confirm_share_secret => {
                    ask_about_secret(
                        epoch,
                        same_selection,
                        PendingConfirm {
                            spec: ConfirmDialogSpec {
                                title: format!("Share secrets with {typed_member}?"),
                                body: format!(
                                    "\"{typed_circle}\" holds a document with a vault secret. Adding {typed_member} will allow them to reveal it."
                                ),
                                confirm_label: "Invite & share secrets".to_string(),
                                danger: true,
                            },
                            action: PendingCircleAction::InviteWithSecret {
                                circle: typed_circle.to_string(),
                                member: typed_member.to_string(),
                                role: typed_role.to_string(),
                            },
                        },
                    );
                }
                Err(err) => {
                    handle_mutation_error(
                        typed_circle.as_str(),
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

    let execute_role_change = move |circle_name: String, member: String, next_role: String| {
        let Ok(typed_circle) = CircleName::try_new(&circle_name) else {
            set_member_error.set(Some("Invalid circle name.".to_string()));
            return;
        };
        let Ok(typed_member) = Username::parse_normalized(&member) else {
            set_member_error.set(Some("Invalid username.".to_string()));
            return;
        };
        let Some(typed_role) = AclRole::parse_case_insensitive(&next_role) else {
            set_member_error.set(Some("Invalid role.".to_string()));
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
        let Some(epoch) = try_lock_circle(typed_circle.as_str()) else {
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
                        should_apply = m.finish_success(typed_circle.as_str(), epoch);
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
                        typed_circle.as_str(),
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

    let execute_remove_member = move |circle_name: String, member: String, is_self: bool| {
        let Ok(typed_circle) = CircleName::try_new(&circle_name) else {
            set_member_error.set(Some("Invalid circle name.".to_string()));
            return;
        };
        let Ok(typed_member) = Username::parse_normalized(&member) else {
            set_member_error.set(Some("Invalid username.".to_string()));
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
        let Some(epoch) = try_lock_circle(typed_circle.as_str()) else {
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
                        should_apply = m.finish_success(typed_circle.as_str(), epoch);
                    });
                    if should_apply {
                        if is_self {
                            coordinator.apply_circle_removal(typed_circle.as_str());
                        } else if let Some(updated) = resp.circle {
                            coordinator.apply_circle_update(updated);
                        } else {
                            coordinator.apply_circle_removal(typed_circle.as_str());
                        }
                    }
                    let _ = on_mutated.try_run(());
                    coordinator.notify_changed();
                    if is_self {
                        if same_selection {
                            let _ = on_unsaved.try_run(false);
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
                        typed_circle.as_str(),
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
        move |circle_name: String, archive: bool, confirm_share_secret: bool| {
            let Ok(typed_circle) = CircleName::try_new(&circle_name) else {
                set_member_error.set(Some("Invalid circle name.".to_string()));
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
            let Some(epoch) = try_lock_circle(typed_circle.as_str()) else {
                return;
            };
            set_member_error.set(None);
            spawn_local(async move {
                let res = if archive {
                    client.archive_circle(&typed_circle, None).await
                } else {
                    let req = RestoreCircleRequest {
                        confirm_share_secret: confirm_share_secret.then_some(true),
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
                            should_apply = m.finish_success(typed_circle.as_str(), epoch);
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
                    Err(err) if err.requires_secret_share_confirm() && !confirm_share_secret => {
                        ask_about_secret(
                        epoch,
                        same_selection,
                        PendingConfirm {
                            spec: ConfirmDialogSpec {
                                title: format!("Restore \"{typed_circle}\" and its secrets?"),
                                body: "This circle holds a document with a vault secret. Restoring the circle will allow its members to reveal it again.".to_string(),
                                confirm_label: "Restore & share secrets".to_string(),
                                danger: true,
                            },
                            action: PendingCircleAction::RestoreWithSecret {
                                circle: typed_circle.to_string(),
                            },
                        },
                    );
                    }
                    Err(err) => {
                        let verb = if archive { "Archiving" } else { "Restoring" };
                        handle_mutation_error(
                            typed_circle.as_str(),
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
                execute_invite(circle, member, "owner".to_string(), false);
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
            PendingCircleAction::InviteWithSecret {
                circle,
                member,
                role,
            } => {
                execute_invite(circle, member, role, true);
            }
            PendingCircleAction::RestoreWithSecret { circle } => {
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
        let Some(epoch) = try_lock_circle(name.as_str()) else {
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
                        should_apply = m.finish_success(name.as_str(), epoch);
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
                            let next_target = CircleName::try_new(created_name.clone())
                                .ok()
                                .map(CircleRouteTarget::Detail);
                            navigate_target(next_target);
                        }
                    }
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Created circle \"{created_name}\"."
                    )));
                }
                Err(err) => {
                    handle_mutation_error(
                        name.as_str(),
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
        if circle.my_role != "owner" || circle.archived_at.is_some() {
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
        let Ok(cname) = CircleName::try_new(&circle.name) else {
            set_settings_error.set(Some("Invalid circle name.".to_string()));
            return;
        };
        let Some(epoch) = try_lock_circle(cname.as_str()) else {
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
                        should_apply = m.finish_success(cname.as_str(), epoch);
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
                        cname.as_str(),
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
        if circle.my_role != "owner"
            || circle.archived_at.is_some()
            || coordinator
                .state
                .with_untracked(|m| m.is_locked(&circle.name))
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
                                <span class="hint">"Lowercase letters, digits, hyphens, or underscores."</span>
                            </div>

                            <div class="field">
                                <label for="new-circle-desc">"Description"</label>
                                <input
                                    id="new-circle-desc"
                                    type="text"
                                    placeholder="What belongs in this shared space?"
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
                                    "Every circle owner automatically co-owns new documents added here."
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
                            <span class="hint">"You will be created as the first owner."</span>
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
                    selected_circle.with(|c| c.as_ref().is_some_and(|c| c.my_role == "owner"))
                });
                let is_archived = Memo::new(move |_| {
                    selected_circle.with(|c| c.as_ref().is_some_and(|c| c.archived_at.is_some()))
                });
                let can_edit_settings = Memo::new(move |_| is_owner.get() && !is_archived.get());
                let owner_count = Memo::new(move |_| {
                    selected_circle.with(|c| {
                        c.as_ref().map_or(0, |c| {
                            c.members.iter().filter(|m| m.role == "owner").count()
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
                                            <span class="topbar-crumb-title">{target_store.get_value()}</span>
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
                                                    title=format!("Circle \"{name}\" is not visible in the current list.")
                                                    description="It may be archived, removed, or unavailable to this account."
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
                                <span class="topbar-crumb-title">{target_store.get_value()}</span>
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
                                    let space_parsed = SpaceName::try_new(target_store.get_value()).ok();
                                    space_parsed.map(|sp| {
                                        let href = format!("/?space={}", sp.as_str());
                                        view! {
                                            <a
                                                href=href
                                                class="btn btn-sm"
                                                on:click=move |ev: ev::MouseEvent| {
                                                    if !myctx_ui::consume_spa_click(&ev) {
                                                        return;
                                                    }
                                                    on_open_space(sp.clone());
                                                }
                                            >
                                                <Icon name=IconName::FileText size=IconSize::Sm />
                                                <span>"View documents"</span>
                                            </a>
                                        }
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
                                            placeholder="Short description of this shared space"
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
                                            "Every circle owner automatically co-owns new documents added here."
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
                                    key=|m| (m.member.clone(), m.role.clone())
                                    children=move |m| {
                                        let me = current_user_store.try_get_value().unwrap_or_default();
                                        let is_self = m.member == me;
                                        let subtitle = member_subtitle(&m, &me);
                                        let member_name = m.member.clone();
                                        let member_store = StoredValue::new(m.member);
                                        let role_store = StoredValue::new(m.role);
                                        let row_controls = Memo::new(move |_| {
                                            role_store.with_value(|r| {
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
                                                        <span class="row-title">{member_name}</span>
                                                        {is_self.then(|| view! {
                                                            <span class="micro-label">"You"</span>
                                                        })}
                                                    </div>
                                                    <div class="row-sub">{subtitle}</div>
                                                </div>

                                                <div class="member-row-controls">
                                                    {move || {
                                                        let controls = row_controls.get();
                                                        let current_role = role_store.get_value();
                                                        if controls.can_change_role_to_any {
                                                            let role_cur = current_role.clone();
                                                            let role_opts = circle_role_options(&current_role);
                                                            let member_for_role = member_store.get_value();
                                                            let cname_role = target_store.get_value();
                                                            let aria = format!("Role for {member_for_role}");
                                                            let sheet = format!("Role for {member_for_role}");
                                                            view! {
                                                                <DropdownMenu
                                                                    label=current_role
                                                                    aria_label=aria
                                                                    sheet_title=sheet
                                                                    variant=DropdownVariant::Select
                                                                    size=DropdownSize::Sm
                                                                    align=DropdownAlign::Right
                                                                    options=role_opts
                                                                    disabled=is_circle_busy
                                                                    on_select=Callback::new(move |next_role: String| {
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
                                                                    })
                                                                />
                                                            }.into_any()
                                                        } else if controls.can_self_step_down {
                                                            let step_opts = self_step_down_options();
                                                            let member_for_step = member_store.get_value();
                                                            let cname_step = target_store.get_value();
                                                            view! {
                                                                <DropdownMenu
                                                                    label="owner".to_string()
                                                                    aria_label="Step down from owner role".to_string()
                                                                    sheet_title="Step down from owner".to_string()
                                                                    variant=DropdownVariant::Select
                                                                    size=DropdownSize::Sm
                                                                    align=DropdownAlign::Right
                                                                    options=step_opts
                                                                    disabled=is_circle_busy
                                                                    on_select=Callback::new(move |next_role: String| {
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
                                                                    })
                                                                />
                                                            }.into_any()
                                                        } else {
                                                            view! { <span class="role-static">{current_role}</span> }.into_any()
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
                                                                                "{member_for_remove} will immediately lose access to documents shared exclusively through \"{cname_remove}\"."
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
                                        let known_users = coordinator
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
                                                DropdownOption::new(u.clone(), u.clone())
                                                    .checked(cur == *u)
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
                                        circle_role_options(&invite_role.get())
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
                                                label=invite_role
                                                aria_label="Role for invited member".to_string()
                                                sheet_title="Member role".to_string()
                                                variant=DropdownVariant::Select
                                                size=DropdownSize::Md
                                                align=DropdownAlign::Right
                                                options=invite_role_opts
                                                disabled=is_circle_busy
                                                on_select=Callback::new(move |val: String| {
                                                    set_invite_role.set(val);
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
                                    let cname_text = target_store.get_value();
                                    let cname_action = target_store.get_value();
                                    let self_user = current_user_store.try_get_value().unwrap_or_default();
                                    view! {
                                        <div class="list-row">
                                            <div class="row-main">
                                                <div class="row-title">"Leave circle"</div>
                                                <div class="row-sub">
                                                    {move || if cannot_leave.get() {
                                                        "Promote another member to owner before leaving this circle.".to_string()
                                                    } else {
                                                        format!(
                                                            "Step down from {cname_text}. Sole-owned documents return to your personal space."
                                                        )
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
                                                        "Make this circle active again for browsing and new shares."
                                                    } else {
                                                        "Hide from active spaces and block new shares. Restorable anytime."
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
                                                                    body: "Archiving hides this circle from active spaces and blocks new shares into it. Existing owners can restore it anytime.".to_string(),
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
                            <p class="settings-d2-pane-sub">
                                "Shared spaces with joint ownership and role-based access."
                            </p>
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
                            >
                                <p>
                                    "Create a circle (for example "<code>"family"</code>" or "<code>"home"</code>") to share documents with joint ownership and role-based access."
                                </p>
                                <button
                                    type="button"
                                    class="btn btn-primary"
                                    on:click=move |_| navigate_target(Some(CircleRouteTarget::New))
                                >
                                    <Icon name=IconName::Plus size=IconSize::Sm />
                                    <span>"Create your first circle"</span>
                                </button>
                            </EmptyState>
                        }.into_any(),
                        _ => view! {
                            <div class="surface-box" aria-label="Shared circles">
                                <For
                                    each=move || circles_list.get()
                                    key=|c| (
                                        c.name.clone(),
                                        c.description.clone(),
                                        c.members.len(),
                                        c.document_count,
                                        c.my_role.clone(),
                                        c.archived_at.is_some(),
                                        format_circle_summary(c),
                                    )
                                    children=move |c| {
                                        let is_archived = c.archived_at.is_some();
                                        let summary = format_circle_summary(&c);
                                        let target_open = CircleName::try_new(c.name.clone())
                                            .ok()
                                            .map(CircleRouteTarget::Detail);
                                        let role_label = c.my_role.clone();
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
                                                            <span class="row-title">{c.name}</span>
                                                            {(!role_label.is_empty()).then(|| view! {
                                                                <span class="role-static">{role_label}</span>
                                                            })}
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
