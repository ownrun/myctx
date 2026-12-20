use std::collections::HashSet;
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum CircleSelection {
    List,
    Creating,
    Detail(String),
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

#[component]
pub fn CirclesView(
    api: ConsoleApi,
    current_user: String,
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

    let (data, set_data) = signal(Option::<Result<CirclesListResponse, ApiClientError>>::None);
    let (loading, set_loading) = signal(true);
    let (include_archived, set_include_archived) = signal(false);
    let (selection, set_selection) = signal(CircleSelection::List);

    // Create circle form state
    let (create_name, set_create_name) = signal(String::new());
    let (create_desc, set_create_desc) = signal(String::new());
    let (create_auto_co_own, set_create_auto_co_own) = signal(false);
    let (creating, set_creating) = signal(false);
    let (create_error, set_create_error) = signal(Option::<String>::None);

    // Selected circle settings form state
    let (edit_desc, set_edit_desc) = signal(String::new());
    let (edit_auto_co_own, set_edit_auto_co_own) = signal(false);
    let (saving_settings, set_saving_settings) = signal(Option::<String>::None);
    let (settings_error, set_settings_error) = signal(Option::<String>::None);
    let last_hydrated_key = StoredValue::new(String::new());

    // Member management & archive state (scoped to circle name)
    let (invite_member, set_invite_member) = signal(String::new());
    let (invite_role, set_invite_role) = signal("write".to_string());
    let (inviting, set_inviting) = signal(Option::<String>::None);
    let (member_error, set_member_error) = signal(Option::<String>::None);
    let (busy_member, set_busy_member) = signal(Option::<(String, String)>::None);
    let (busy_archive, set_busy_archive) = signal(Option::<String>::None);
    let (confirm_modal, set_confirm_modal) = signal(Option::<PendingConfirm>::None);

    let select_view = move |next: CircleSelection| {
        selection_gen.bump();
        let _ = set_confirm_modal.try_set(None);
        let _ = set_settings_error.try_set(None);
        let _ = set_member_error.try_set(None);
        let _ = set_create_error.try_set(None);
        let _ = set_invite_member.try_set(String::new());
        let _ = set_invite_role.try_set("write".to_string());
        let _ = set_selection.try_set(next);
    };

    let apply_circle_update = move |updated: CircleView| {
        let with_archived = include_archived.get_untracked();
        let _ = set_data.try_update(|slot| {
            if let Some(Ok(resp)) = slot.as_mut() {
                upsert_circle_in_list(&mut resp.circles, updated, with_archived);
            }
        });
    };

    let apply_circle_removal = move |circle_name: &str| {
        let _ = set_data.try_update(|slot| {
            if let Some(Ok(resp)) = slot.as_mut() {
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
        set_loading.set(true);
        spawn_local(async move {
            let res = client.circles(with_archived).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_data.try_set(Some(Ok(resp)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_data.try_set(Some(Err(err)));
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
        data.get()
            .and_then(Result::ok)
            .and_then(|resp| resp.circles.into_iter().find(|c| c.name == name))
    });

    Effect::new(move || {
        let key = selected_circle.get().map_or_else(String::new, |c| {
            format!(
                "{}:{}:{}",
                c.name,
                c.description,
                if c.auto_co_own { "1" } else { "0" }
            )
        });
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
        let known_users = data
            .get()
            .and_then(Result::ok)
            .map(|d| d.known_users)
            .unwrap_or_default();
        let available = available_invitees(&circle, &known_users);
        let current = invite_member.get_untracked();
        let reconciled = reconcile_invitee_selection(&current, &available, &known_users);
        if reconciled != current {
            set_invite_member.set(reconciled);
        }
    });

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
        set_inviting.set(Some(circle_name.clone()));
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
            if res.is_ok() {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    apply_circle_update(env.circle);
                    let _ = set_inviting.try_update(|cur| {
                        if cur.as_deref() == Some(circle_name.as_str()) {
                            *cur = None;
                        }
                    });
                    if same_selection {
                        let _ = set_invite_member.try_set(String::new());
                        let _ = set_invite_role.try_set("write".to_string());
                    }
                    load_circles(include_archived.get_untracked());
                    on_flash(format!("Added {member} to \"{circle_name}\" as {role}."));
                }
                Err(err) => {
                    let _ = set_inviting.try_update(|cur| {
                        if cur.as_deref() == Some(circle_name.as_str()) {
                            *cur = None;
                        }
                    });
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else if same_selection {
                        let _ = set_member_error.try_set(Some(err.message));
                    } else {
                        on_flash(format!(
                            "Failed to invite {member} to \"{circle_name}\": {}",
                            err.message
                        ));
                    }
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
        set_busy_member.set(Some((circle_name.clone(), member.clone())));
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
            if res.is_ok() {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    apply_circle_update(env.circle);
                    let _ = set_busy_member.try_update(|cur| {
                        if cur
                            .as_ref()
                            .is_some_and(|(c, m)| c == &circle_name && m == &member)
                        {
                            *cur = None;
                        }
                    });
                    load_circles(include_archived.get_untracked());
                    on_flash(format!(
                        "Updated {member}'s role in \"{circle_name}\" to {next_role}."
                    ));
                }
                Err(err) => {
                    let _ = set_busy_member.try_update(|cur| {
                        if cur
                            .as_ref()
                            .is_some_and(|(c, m)| c == &circle_name && m == &member)
                        {
                            *cur = None;
                        }
                    });
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else if same_selection {
                        let _ = set_member_error.try_set(Some(err.message));
                    } else {
                        on_flash(format!(
                            "Failed to update {member}'s role in \"{circle_name}\": {}",
                            err.message
                        ));
                    }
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
        set_busy_member.set(Some((circle_name.clone(), member.clone())));
        set_member_error.set(None);
        spawn_local(async move {
            let res = client
                .remove_circle_member(&circle_name, &member, None)
                .await;
            if res.is_ok() {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(resp) => {
                    if is_self {
                        apply_circle_removal(&circle_name);
                    } else if let Some(updated) = resp.circle {
                        apply_circle_update(updated);
                    } else {
                        apply_circle_removal(&circle_name);
                    }
                    let _ = set_busy_member.try_update(|cur| {
                        if cur
                            .as_ref()
                            .is_some_and(|(c, m)| c == &circle_name && m == &member)
                        {
                            *cur = None;
                        }
                    });
                    load_circles(include_archived.get_untracked());
                    if is_self {
                        if same_selection {
                            select_view(CircleSelection::List);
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
                    let _ = set_busy_member.try_update(|cur| {
                        if cur
                            .as_ref()
                            .is_some_and(|(c, m)| c == &circle_name && m == &member)
                        {
                            *cur = None;
                        }
                    });
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else if same_selection {
                        let _ = set_member_error.try_set(Some(err.message));
                    } else if is_self {
                        on_flash(format!(
                            "Failed to leave circle \"{circle_name}\": {}",
                            err.message
                        ));
                    } else {
                        on_flash(format!(
                            "Failed to remove {member} from \"{circle_name}\": {}",
                            err.message
                        ));
                    }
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
        set_busy_archive.set(Some(circle_name.clone()));
        set_member_error.set(None);
        spawn_local(async move {
            let res = if archive {
                client.archive_circle(&circle_name, None).await
            } else {
                client.restore_circle(&circle_name, None).await
            };
            if res.is_ok() {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    apply_circle_update(env.circle);
                    let _ = set_busy_archive.try_update(|cur| {
                        if cur.as_deref() == Some(circle_name.as_str()) {
                            *cur = None;
                        }
                    });
                    load_circles(include_archived.get_untracked());
                    if archive && !include_archived.get_untracked() && same_selection {
                        select_view(CircleSelection::List);
                    }
                    on_flash(if archive {
                        format!("Archived circle \"{circle_name}\".")
                    } else {
                        format!("Restored circle \"{circle_name}\".")
                    });
                }
                Err(err) => {
                    let _ = set_busy_archive.try_update(|cur| {
                        if cur.as_deref() == Some(circle_name.as_str()) {
                            *cur = None;
                        }
                    });
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else if same_selection {
                        let _ = set_member_error.try_set(Some(err.message));
                    } else {
                        let verb = if archive { "archive" } else { "restore" };
                        on_flash(format!(
                            "Failed to {verb} circle \"{circle_name}\": {}",
                            err.message
                        ));
                    }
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
        spawn_local(async move {
            let res = client
                .create_circle(&CreateCircleRequest {
                    name,
                    description: Some(description),
                    auto_co_own: Some(auto_co_own),
                    reason: None,
                })
                .await;
            if res.is_ok() {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    let created_name = env.circle.name.clone();
                    apply_circle_update(env.circle);
                    let _ = set_creating.try_set(false);
                    let _ = set_create_name.try_set(String::new());
                    let _ = set_create_desc.try_set(String::new());
                    let _ = set_create_auto_co_own.try_set(false);
                    if same_selection {
                        select_view(CircleSelection::Detail(created_name.clone()));
                    }
                    load_circles(include_archived.get_untracked());
                    on_flash(format!("Created circle \"{created_name}\"."));
                }
                Err(err) => {
                    let _ = set_creating.try_set(false);
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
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
        if saving_settings.get_untracked().as_deref() == Some(circle.name.as_str()) {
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
        set_saving_settings.set(Some(cname.clone()));
        set_settings_error.set(None);
        spawn_local(async move {
            let res = client.update_circle(&cname, &req).await;
            if res.is_ok() {
                let _ = on_mutated.try_run(());
            }
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let same_selection = sel_arc.load(Ordering::Acquire) == sel_gen;
            match res {
                Ok(env) => {
                    apply_circle_update(env.circle);
                    let _ = set_saving_settings.try_update(|cur| {
                        if cur.as_deref() == Some(cname.as_str()) {
                            *cur = None;
                        }
                    });
                    load_circles(include_archived.get_untracked());
                    on_flash(format!("Saved settings for \"{cname}\"."));
                }
                Err(err) => {
                    let _ = set_saving_settings.try_update(|cur| {
                        if cur.as_deref() == Some(cname.as_str()) {
                            *cur = None;
                        }
                    });
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else if same_selection {
                        let _ = set_settings_error.try_set(Some(err.message));
                    } else {
                        on_flash(format!(
                            "Failed to save settings for \"{cname}\": {}",
                            err.message
                        ));
                    }
                }
            }
        });
    };

    let on_invite_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let Some(circle) = selected_circle.get_untracked() else {
            return;
        };
        if inviting.get_untracked().as_deref() == Some(circle.name.as_str()) {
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
            set_confirm_modal.set(Some(PendingConfirm {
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
            }));
        } else {
            execute_invite(circle.name, member, role);
        }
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
                                on:click=move |_| select_view(CircleSelection::List)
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
                            <span>"Joint ownership (every circle owner automatically co-owns new documents added here)"</span>
                        </label>

                        <div class="filter-bar" style="margin-bottom:0;">
                            <span class="muted">"You will be created as the first owner."</span>
                            <div class="pill-group">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || creating.get()
                                    on:click=move |_| select_view(CircleSelection::List)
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
                                    on:click=move |_| select_view(CircleSelection::List)
                                >
                                    "Back to circles"
                                </button>
                            </div>
                            <p class="muted">
                                {if loading.get() {
                                    format!("Loading circle \"{target_name}\"...")
                                } else {
                                    format!("Circle \"{target_name}\" is not visible in the current list.")
                                }}
                            </p>
                        </div>
                    }.into_any();
                };

                let me = current_user_store.try_get_value().unwrap_or_default();
                let is_owner = circle.my_role == "owner";
                let is_archived = circle.archived_at.is_some();
                let owner_count = circle.members.iter().filter(|m| m.role == "owner").count();
                let cannot_leave = is_owner && owner_count <= 1;
                let known_users = data
                    .get()
                    .and_then(Result::ok)
                    .map(|d| d.known_users)
                    .unwrap_or_default();
                let invitees = available_invitees(&circle, &known_users);
                let space_parsed = SpaceName::try_new(circle.name.clone()).ok();

                let orig_desc = circle.description.clone();
                let orig_desc_for_reset = circle.description.clone();
                let orig_co_own = circle.auto_co_own;
                let settings_dirty = move || {
                    edit_desc.get().trim() != orig_desc.trim()
                        || edit_auto_co_own.get() != orig_co_own
                };

                let cname_leave = circle.name.clone();
                let cname_archive = circle.name.clone();
                let cname_restore = circle.name.clone();
                let me_for_leave = me.clone();

                let cname_saving = circle.name.clone();
                let is_saving_this = Signal::derive(move || {
                    saving_settings.get().as_deref() == Some(cname_saving.as_str())
                });
                let cname_inviting = circle.name.clone();
                let is_inviting_this = Signal::derive(move || {
                    inviting.get().as_deref() == Some(cname_inviting.as_str())
                });
                let cname_member_busy = circle.name.clone();
                let is_member_busy_this = Signal::derive(move || {
                    busy_member
                        .get()
                        .is_some_and(|(c, _)| c == cname_member_busy)
                });
                let cname_archive_busy = circle.name.clone();
                let is_archive_busy_this = Signal::derive(move || {
                    busy_archive.get().as_deref() == Some(cname_archive_busy.as_str())
                });

                view! {
                    <div class="sheet">
                        <div class="sheet-header">
                            <div class="pill-group" style="align-items:center;">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| select_view(CircleSelection::List)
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
                                        disabled=move || !is_owner || is_archived || is_saving_this.get()
                                        prop:value=move || edit_desc.get()
                                        on:input=move |ev| set_edit_desc.set(event_target_value(&ev))
                                    />
                                </div>
                                <label class="checkbox-label" style="margin-bottom:10px;">
                                    <input
                                        type="checkbox"
                                        disabled=move || !is_owner || is_archived || is_saving_this.get()
                                        prop:checked=move || edit_auto_co_own.get()
                                        on:change=move |ev| {
                                            if let Some(target) = ev.target()
                                                && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                            {
                                                set_edit_auto_co_own.set(input.checked());
                                            }
                                        }
                                    />
                                    <span>"Joint ownership (every circle owner automatically co-owns new documents added here)"</span>
                                </label>

                                <Show when=move || is_owner && !is_archived && settings_dirty()>
                                    <div class="filter-bar" style="margin-top:10px;margin-bottom:0;">
                                        <span class="muted">"Unsaved changes"</span>
                                        <div class="pill-group">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || is_saving_this.get()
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
                                                disabled=move || is_saving_this.get()
                                            >
                                                {move || if is_saving_this.get() { "Saving..." } else { "Save" }}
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
                                                            disabled=move || is_member_busy_this.get()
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
                                                                    set_confirm_modal.set(Some(PendingConfirm {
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
                                                                    }));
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
                                                            disabled=move || is_member_busy_this.get()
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
                                                                set_confirm_modal.set(Some(PendingConfirm {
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
                                                                }));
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
                                                        disabled=move || is_member_busy_this.get()
                                                        on:click=move |_| {
                                                            set_confirm_modal.set(Some(PendingConfirm {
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
                                                            }));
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

                            {(is_owner && !is_archived).then(|| {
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
                                                    disabled=move || is_inviting_this.get()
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
                                                    disabled=move || is_inviting_this.get()
                                                    prop:value=move || invite_member.get()
                                                    on:input=move |ev| set_invite_member.set(event_target_value(&ev))
                                                />
                                            }.into_any()
                                        }}

                                        <select
                                            class="text-input"
                                            aria-label="Role for invited member"
                                            disabled=move || is_inviting_this.get()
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
                                            disabled=move || is_inviting_this.get() || invite_member.get().trim().is_empty()
                                        >
                                            {move || if is_inviting_this.get() { "Adding..." } else { "Invite" }}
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
                                                        "Step down from {cname_text}. Any documents you solely own in this circle will be detached from it."
                                                    )
                                                }}
                                            </div>
                                        </div>
                                        <button
                                            type="button"
                                            class="btn btn-sm btn-danger"
                                            disabled=move || is_member_busy_this.get() || cannot_leave
                                            on:click=move |_| {
                                                set_confirm_modal.set(Some(PendingConfirm {
                                                    spec: ConfirmDialogSpec {
                                                        title: format!("Leave circle \"{cname_action}\"?"),
                                                        body: format!(
                                                            "You will lose access to documents shared exclusively through \"{cname_action}\". Any documents you solely own will be detached from this circle."
                                                        ),
                                                        confirm_label: "Leave Circle".to_string(),
                                                        danger: true,
                                                    },
                                                    action: PendingCircleAction::RemoveMember {
                                                        circle: cname_action.clone(),
                                                        member: self_user.clone(),
                                                        is_self: true,
                                                    },
                                                }));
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
                                                "Hide from active spaces and block new shares. Restorable anytime."
                                            }}
                                        </div>
                                    </div>
                                    {if is_archived {
                                        view! {
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || is_archive_busy_this.get()
                                                on:click=move |_| execute_archive_toggle(cname_restore.clone(), false)
                                            >
                                                {move || if is_archive_busy_this.get() { "Restoring..." } else { "Restore" }}
                                            </button>
                                        }.into_any()
                                    } else {
                                        view! {
                                            <button
                                                type="button"
                                                class="btn btn-sm btn-danger"
                                                disabled=move || is_archive_busy_this.get()
                                                on:click=move |_| {
                                                    set_confirm_modal.set(Some(PendingConfirm {
                                                        spec: ConfirmDialogSpec {
                                                            title: format!("Archive circle \"{cname_archive}\"?"),
                                                            body: "Archiving hides this circle from active spaces and blocks new shares into it. Existing owners can restore it anytime.".to_string(),
                                                            confirm_label: "Archive Circle".to_string(),
                                                            danger: true,
                                                        },
                                                        action: PendingCircleAction::ArchiveCircle {
                                                            circle: cname_archive.clone(),
                                                        },
                                                    }));
                                                }
                                            >
                                                {move || if is_archive_busy_this.get() { "Archiving..." } else { "Archive" }}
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
                                on:click=move |_| select_view(CircleSelection::Creating)
                            >
                                "New circle"
                            </button>
                        </div>
                    </div>

                    {move || match data.get() {
                        None => view! { <p class="muted">"Loading circles..."</p> }.into_any(),
                        Some(Err(err)) => view! {
                            <div class="banner banner-err">
                                <span>{err.message}</span>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| load_circles(include_archived.get_untracked())
                                >
                                    "Retry"
                                </button>
                            </div>
                        }.into_any(),
                        Some(Ok(resp)) if resp.circles.is_empty() => view! {
                            <div class="section-card" style="text-align:center;padding:28px;">
                                <h3 style="margin-top:0;">"No shared circles yet"</h3>
                                <p class="muted" style="margin-bottom:16px;">
                                    "Create a circle (for example family or home) to share documents with joint ownership and role-based access."
                                </p>
                                <button
                                    type="button"
                                    class="btn btn-primary btn-sm"
                                    on:click=move |_| select_view(CircleSelection::Creating)
                                >
                                    "Create your first circle"
                                </button>
                            </div>
                        }.into_any(),
                        Some(Ok(resp)) => view! {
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
                                            let cname_open = c.name.clone();
                                            let space_parsed = SpaceName::try_new(c.name.clone()).ok();
                                            view! {
                                                <tr
                                                    class="clickable"
                                                    on:click=move |_| {
                                                        select_view(CircleSelection::Detail(cname_open.clone()));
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
                                                                on:click={
                                                                    let cname_manage = c.name.clone();
                                                                    move |_| {
                                                                        select_view(CircleSelection::Detail(cname_manage.clone()));
                                                                    }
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

    fn sample_circle(members: &[(&str, &str)], auto_co_own: bool) -> CircleView {
        CircleView {
            name: "family".to_string(),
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
}
