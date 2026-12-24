use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{CircleName, SpaceName, Username};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, DropdownAlign, DropdownMenu, DropdownOption,
    DropdownSize, DropdownVariant, Icon, IconName, IconSize,
};
use myctx_wire::circles::{
    AclRole, AddDocumentMemberRequest, CircleAccess, CircleView, LinkDocumentCircleRequest,
    MoveDocumentSpaceRequest, OptionalReasonRequest, SetCircleAccessRequest, SetRoleRequest,
};
use myctx_wire::content::ContentDocumentDetailResponse;

fn role_rank(role: &str) -> u8 {
    match role {
        "owner" => 3,
        "write" => 2,
        "read" => 1,
        _ => 0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EffectivePerson {
    username: String,
    effective_role: String,
    direct_role: Option<String>,
    direct_from_version: Option<i32>,
    via_circles: Vec<(String, String)>,
}

fn merge_effective_people(
    doc: &ContentDocumentDetailResponse,
    all_circles: &[CircleView],
    current_username: &str,
) -> Vec<EffectivePerson> {
    let mut map: BTreeMap<String, EffectivePerson> = BTreeMap::new();
    doc.members.iter().for_each(|m| {
        map.insert(
            m.member.clone(),
            EffectivePerson {
                username: m.member.clone(),
                effective_role: m.role.clone(),
                direct_role: Some(m.role.clone()),
                direct_from_version: Some(m.from_version),
                via_circles: Vec::new(),
            },
        );
    });

    doc.circles.iter().for_each(|linked| {
        let Some(circle_info) = all_circles.iter().find(|c| c.name == linked.circle) else {
            return;
        };
        let circle_cap = if linked.access == "write" {
            "write"
        } else {
            "read"
        };
        circle_info.members.iter().for_each(|cm| {
            let inherited = if cm.role == "read" {
                "read"
            } else {
                circle_cap
            };
            let entry = map
                .entry(cm.member.clone())
                .or_insert_with(|| EffectivePerson {
                    username: cm.member.clone(),
                    effective_role: inherited.to_string(),
                    direct_role: None,
                    direct_from_version: None,
                    via_circles: Vec::new(),
                });
            if role_rank(inherited) > role_rank(&entry.effective_role) {
                entry.effective_role = inherited.to_string();
            }
            entry
                .via_circles
                .push((linked.circle.clone(), inherited.to_string()));
        });
    });

    let mut out: Vec<EffectivePerson> = map.into_values().collect();
    out.sort_by(|a, b| {
        role_rank(&b.effective_role)
            .cmp(&role_rank(&a.effective_role))
            .then_with(|| {
                let a_self = a.username.eq_ignore_ascii_case(current_username);
                let b_self = b.username.eq_ignore_ascii_case(current_username);
                b_self.cmp(&a_self)
            })
            .then_with(|| a.username.cmp(&b.username))
    });
    out
}

#[derive(Debug, Clone)]
enum PendingAccessAction {
    ConfirmMoveSpace {
        space: SpaceName,
    },
    ConfirmAddMember {
        member: Username,
        role: AclRole,
        has_secret: bool,
    },
    ConfirmLinkCircle {
        circle: CircleName,
        access: CircleAccess,
    },
    PromoteOrDemoteMember {
        member: String,
        new_role: AclRole,
        is_self_step_down: bool,
    },
    RemoveMember {
        member: String,
        is_self: bool,
    },
    UnlinkCircle {
        circle: String,
    },
}

#[component]
pub fn AccessPanel(
    api: ConsoleApi,
    doc: Signal<ContentDocumentDetailResponse>,
    current_username: String,
    allowed_spaces: Signal<Vec<String>>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let current_user_store = StoredValue::new(current_username);

    let (known_users, set_known_users) = signal(Vec::<String>::new());
    let (all_circles, set_all_circles) = signal(Vec::<CircleView>::new());
    let (target_space, set_target_space) = signal(String::new());
    let (moving_space, set_moving_space) = signal(false);
    let (panel_error, set_panel_error) = signal(Option::<String>::None);
    let last_space_doc_key = StoredValue::new_local(Option::<(uuid::Uuid, String)>::None);
    let (member_name, set_member_name) = signal(String::new());
    let (member_role, set_member_role) = signal("read".to_string());
    let (circle_name, set_circle_name) = signal(String::new());
    let (circle_access, set_circle_access) = signal("write".to_string());
    let (busy, set_busy) = signal(false);
    let (busy_row, set_busy_row) = signal(Option::<String>::None);
    let (pending_action, set_pending_action) = signal(Option::<PendingAccessAction>::None);

    // Load known_users and active circles (with member lists for circle-inherited people view).
    Effect::new(move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        spawn_local(async move {
            match client.circles(false).await {
                Ok(resp) if alive_tok.load(Ordering::Acquire) => {
                    let _ = set_known_users.try_set(resp.known_users);
                    let _ = set_all_circles.try_set(resp.circles);
                }
                Ok(_) => {}
                Err(_) => {
                    let _ = on_flash.try_run(
                        "Could not load circles. People with access through circles may be missing."
                            .to_string(),
                    );
                }
            }
        });
    });

    // Initialize target_space and clear inline error only when (doc.id, doc.space) changes.
    Effect::new(move || {
        let d = doc.get();
        let next_key = (d.id, d.space.clone());
        let changed = last_space_doc_key
            .try_with_value(|prev| prev.as_ref() != Some(&next_key))
            .unwrap_or(true);
        if changed {
            last_space_doc_key.set_value(Some(next_key));
            set_target_space.set(d.space);
            set_panel_error.set(None);
        }
    });

    let is_archived = Memo::new(move |_| doc.get().archived_at.is_some());
    let is_owner = Memo::new(move |_| doc.get().my_access == "owner");
    let can_manage = Memo::new(move |_| is_owner.get() && !is_archived.get());
    let has_secret = Memo::new(move |_| doc.get().has_secret);
    let owner_count = Memo::new(move |_| {
        doc.get()
            .members
            .iter()
            .filter(|m| m.role == "owner")
            .count()
    });

    let merged_people = Memo::new(move |_| {
        merge_effective_people(
            &doc.get(),
            &all_circles.get(),
            &current_user_store.get_value(),
        )
    });

    let available_users = Memo::new(move |_| {
        let direct: Vec<String> = doc.get().members.into_iter().map(|m| m.member).collect();
        known_users
            .get()
            .into_iter()
            .filter(|u| !direct.iter().any(|d| d.eq_ignore_ascii_case(u)))
            .collect::<Vec<_>>()
    });

    let available_circles = Memo::new(move |_| {
        let linked: Vec<String> = doc.get().circles.into_iter().map(|c| c.circle).collect();
        all_circles
            .get()
            .into_iter()
            .filter(|c| c.archived_at.is_none() && !linked.iter().any(|l| l == &c.name))
            .collect::<Vec<_>>()
    });

    let execute_move_space = move |sp: SpaceName, confirm_share_secret: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let sp_retry = sp.clone();
        let req = MoveDocumentSpaceRequest {
            space: sp,
            confirm_share_secret: confirm_share_secret.then_some(true),
            reason: None,
        };
        set_busy.set(true);
        set_moving_space.set(true);
        set_panel_error.set(None);
        spawn_local(async move {
            let res = client.move_document_space(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_busy.try_set(false);
            let _ = set_moving_space.try_set(false);
            let _ = set_pending_action.try_set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run("Moved document to new space.".to_string());
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_secret_share_confirm() && !confirm_share_secret {
                        let _ = set_pending_action.try_set(Some(
                            PendingAccessAction::ConfirmMoveSpace { space: sp_retry },
                        ));
                    } else {
                        let _ = set_panel_error.try_set(Some(err.message));
                    }
                }
            }
        });
    };

    let move_space = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_manage.get_untracked() {
            return;
        }
        let sp = match SpaceName::try_new(target_space.get()) {
            Ok(sp) => sp,
            Err(err) => {
                set_panel_error.set(Some(err.to_string()));
                return;
            }
        };
        let doc_now = doc.get_untracked();
        if sp.as_str() == doc_now.space {
            set_panel_error.set(Some("Document is already in that space.".to_string()));
            return;
        }
        if doc_now.has_secret
            && !sp
                .as_str()
                .eq_ignore_ascii_case(&current_user_store.get_value())
        {
            set_pending_action.set(Some(PendingAccessAction::ConfirmMoveSpace { space: sp }));
        } else {
            execute_move_space(sp, false);
        }
    };

    let execute_add_member = move |member: Username, role: AclRole, confirm_share_secret: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let member_retry = member.clone();
        let req = AddDocumentMemberRequest {
            member,
            role,
            confirm_share_secret: confirm_share_secret.then_some(true),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.add_document_member(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                myctx_ui::report_browser_error(res, "change document access");
                return;
            }
            let _ = set_busy.try_set(false);
            let _ = set_pending_action.try_set(None);
            match res {
                Ok(_) => {
                    let _ = set_member_name.try_set(String::new());
                    let _ = set_member_role.try_set("read".to_string());
                    let _ = on_flash.try_run("Member added.".to_string());
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_secret_share_confirm() && !confirm_share_secret {
                        let _ = set_pending_action.try_set(Some(
                            PendingAccessAction::ConfirmAddMember {
                                member: member_retry,
                                role,
                                has_secret: true,
                            },
                        ));
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
        });
    };

    let add_member = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_manage.get_untracked() {
            return;
        }
        let member = match Username::parse_normalized(&member_name.get()) {
            Ok(m) => m,
            Err(err) => {
                let _ = on_flash.try_run(err.to_string());
                return;
            }
        };
        let Some(role) = AclRole::parse_case_insensitive(&member_role.get()) else {
            let _ = on_flash.try_run("Invalid member role.".to_string());
            return;
        };
        let doc_now = doc.get_untracked();
        if doc_now.has_secret || role == AclRole::Owner {
            set_pending_action.set(Some(PendingAccessAction::ConfirmAddMember {
                member,
                role,
                has_secret: doc_now.has_secret,
            }));
        } else {
            execute_add_member(member, role, false);
        }
    };

    let execute_link_circle =
        move |circle: CircleName, access: CircleAccess, confirm_share_secret: bool| {
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = alive.token() else {
                return;
            };
            let doc_now = doc.get_untracked();
            let circle_retry = circle.clone();
            let req = LinkDocumentCircleRequest {
                circle,
                access: Some(access),
                confirm_share_secret: confirm_share_secret.then_some(true),
                reason: None,
            };
            set_busy.set(true);
            spawn_local(async move {
                let res = client.link_document_circle(doc_now.id, &req).await;
                if !alive_tok.load(Ordering::Acquire) {
                    myctx_ui::report_browser_error(res, "change document access");
                    return;
                }
                let _ = set_busy.try_set(false);
                let _ = set_pending_action.try_set(None);
                match res {
                    Ok(_) => {
                        let _ = set_circle_name.try_set(String::new());
                        let _ = set_circle_access.try_set("write".to_string());
                        let _ = on_flash.try_run("Circle linked.".to_string());
                        let _ = on_reload_doc.try_run(());
                    }
                    Err(err) => {
                        if err.is_unauthorized() || err.reauth_url.is_some() {
                            let _ = on_auth_err.try_run(err);
                        } else if err.requires_secret_share_confirm() && !confirm_share_secret {
                            let _ = set_pending_action.try_set(Some(
                                PendingAccessAction::ConfirmLinkCircle {
                                    circle: circle_retry,
                                    access,
                                },
                            ));
                        } else {
                            let _ = on_flash.try_run(err.message);
                        }
                    }
                }
            });
        };

    let link_circle = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_manage.get_untracked() {
            return;
        }
        let circle = match CircleName::try_new(circle_name.get()) {
            Ok(c) => c,
            Err(err) => {
                let _ = on_flash.try_run(err.to_string());
                return;
            }
        };
        let Some(access) = CircleAccess::parse_case_insensitive(&circle_access.get()) else {
            let _ = on_flash.try_run("Invalid circle access level selected.".to_string());
            return;
        };
        if doc.get_untracked().has_secret {
            set_pending_action.set(Some(PendingAccessAction::ConfirmLinkCircle {
                circle,
                access,
            }));
        } else {
            execute_link_circle(circle, access, false);
        }
    };

    let execute_role_change = move |member_raw: String, new_role: AclRole| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Ok(member) = Username::parse_normalized(&member_raw) else {
            return;
        };
        let doc_id = doc.get_untracked().id;
        set_busy_row.set(Some(format!("member:{member_raw}")));
        spawn_local(async move {
            let res = client
                .set_document_member_role(
                    doc_id,
                    &member,
                    &SetRoleRequest {
                        role: new_role,
                        reason: None,
                    },
                )
                .await;
            if !alive_tok.load(Ordering::Acquire) {
                myctx_ui::report_browser_error(res, "change document access");
                return;
            }
            let _ = set_busy_row.try_set(None);
            let _ = set_pending_action.try_set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run("Updated member role.".to_string());
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
        });
    };

    let confirm_pending_action = Callback::new(move |()| {
        if busy.get_untracked() || busy_row.get_untracked().is_some() {
            return;
        }
        let Some(action) = pending_action.get_untracked() else {
            return;
        };
        match action {
            PendingAccessAction::ConfirmMoveSpace { space } => {
                execute_move_space(space, true);
            }
            PendingAccessAction::ConfirmAddMember {
                member,
                role,
                has_secret,
            } => {
                execute_add_member(member, role, has_secret);
            }
            PendingAccessAction::ConfirmLinkCircle { circle, access } => {
                execute_link_circle(circle, access, true);
            }
            PendingAccessAction::PromoteOrDemoteMember {
                member, new_role, ..
            } => {
                execute_role_change(member, new_role);
            }
            PendingAccessAction::RemoveMember { member, is_self } => {
                let Some(client) = api_store.try_get_value() else {
                    return;
                };
                let Some(alive_tok) = alive.token() else {
                    return;
                };
                let Ok(uname) = Username::parse_normalized(&member) else {
                    return;
                };
                let doc_id = doc.get_untracked().id;
                set_busy_row.set(Some(format!("member:{member}")));
                spawn_local(async move {
                    let res = client
                        .remove_document_member(doc_id, &uname, &OptionalReasonRequest::default())
                        .await;
                    if !alive_tok.load(Ordering::Acquire) {
                        myctx_ui::report_browser_error(res, "change document access");
                        return;
                    }
                    let _ = set_busy_row.try_set(None);
                    let _ = set_pending_action.try_set(None);
                    match res {
                        Ok(_) => {
                            let _ = on_flash.try_run(if is_self {
                                "Left document.".to_string()
                            } else {
                                "Removed member.".to_string()
                            });
                            let _ = on_reload_doc.try_run(());
                        }
                        Err(err) => {
                            if err.is_unauthorized() || err.reauth_url.is_some() {
                                let _ = on_auth_err.try_run(err);
                            } else {
                                let _ = on_flash.try_run(err.message);
                            }
                        }
                    }
                });
            }
            PendingAccessAction::UnlinkCircle { circle } => {
                let Some(client) = api_store.try_get_value() else {
                    return;
                };
                let Some(alive_tok) = alive.token() else {
                    return;
                };
                let Ok(cname) = CircleName::try_new(&circle) else {
                    return;
                };
                let doc_id = doc.get_untracked().id;
                set_busy_row.set(Some(format!("circle:{circle}")));
                spawn_local(async move {
                    let res = client
                        .unlink_document_circle(doc_id, &cname, &OptionalReasonRequest::default())
                        .await;
                    if !alive_tok.load(Ordering::Acquire) {
                        myctx_ui::report_browser_error(res, "change document access");
                        return;
                    }
                    let _ = set_busy_row.try_set(None);
                    let _ = set_pending_action.try_set(None);
                    match res {
                        Ok(_) => {
                            let _ = on_flash.try_run("Unlinked circle.".to_string());
                            let _ = on_reload_doc.try_run(());
                        }
                        Err(err) => {
                            if err.is_unauthorized() || err.reauth_url.is_some() {
                                let _ = on_auth_err.try_run(err);
                            } else {
                                let _ = on_flash.try_run(err.message);
                            }
                        }
                    }
                });
            }
        }
    });

    let confirm_modal_spec = Signal::derive(move || {
        pending_action.get().map(|act| match act {
            PendingAccessAction::ConfirmMoveSpace { space } => ConfirmDialogSpec {
                title: format!("Move secret document to \"{}\"?", space.as_str()),
                body: format!(
                    "This document contains a vault secret. Moving it to \"{}\" will allow members of that space to reveal the secret.",
                    space.as_str()
                ),
                confirm_label: "Move & share secret".to_string(),
                danger: true,
            },
            PendingAccessAction::ConfirmAddMember {
                member,
                role,
                has_secret,
            } => {
                if role == AclRole::Owner {
                    ConfirmDialogSpec {
                        title: format!("Add {} as joint owner?", member.as_str()),
                        body: if has_secret {
                            format!(
                                "Joint owners cannot be removed or demoted by another owner, and {} will gain full access to this document's vault secret.",
                                member.as_str()
                            )
                        } else {
                            format!(
                                "Joint owners have full control over this document and cannot be removed or demoted by another owner. Add {} as owner?",
                                member.as_str()
                            )
                        },
                        confirm_label: "Add owner".to_string(),
                        danger: true,
                    }
                } else {
                    ConfirmDialogSpec {
                        title: format!("Share secret document with {}?", member.as_str()),
                        body: format!(
                            "This document contains a vault secret. Granting {} {} access will allow them to reveal the secret.",
                            member.as_str(),
                            role.as_str()
                        ),
                        confirm_label: "Share secret".to_string(),
                        danger: true,
                    }
                }
            }
            PendingAccessAction::ConfirmLinkCircle { circle, access } => ConfirmDialogSpec {
                title: format!("Share secret document with \"{}\"?", circle.as_str()),
                body: format!(
                    "This document contains a vault secret. Linking \"{}\" with {} access will allow circle members to reveal the secret.",
                    circle.as_str(),
                    access.as_str()
                ),
                confirm_label: "Link & share secret".to_string(),
                danger: true,
            },
            PendingAccessAction::PromoteOrDemoteMember {
                member,
                new_role,
                is_self_step_down,
            } => {
                if is_self_step_down {
                    ConfirmDialogSpec {
                        title: "Step down as owner?".to_string(),
                        body: format!(
                            "Change your own role to \"{}\"? You will no longer be able to manage sharing or archive this document.",
                            new_role.as_str()
                        ),
                        confirm_label: "Step down".to_string(),
                        danger: true,
                    }
                } else {
                    ConfirmDialogSpec {
                        title: format!("Make {member} an owner?"),
                        body: format!(
                            "Owners have full control to share, move, archive, and manage secrets on this document. Promote {member} to owner?"
                        ),
                        confirm_label: "Make owner".to_string(),
                        danger: true,
                    }
                }
            }
            PendingAccessAction::RemoveMember { member, is_self } => ConfirmDialogSpec {
                title: if is_self {
                    "Leave this document?".to_string()
                } else {
                    format!("Remove {member}'s direct access?")
                },
                body: if is_self {
                    "You will lose direct access to this document (any linked circle access may still apply).".to_string()
                } else {
                    format!("{member} will lose direct access to this document.")
                },
                confirm_label: if is_self {
                    "Leave Document".to_string()
                } else {
                    "Remove Access".to_string()
                },
                danger: true,
            },
            PendingAccessAction::UnlinkCircle { circle } => ConfirmDialogSpec {
                title: format!("Unlink circle \"{circle}\"?"),
                body: format!(
                    "Members who only had access through \"{circle}\" will lose access to this document."
                ),
                confirm_label: "Unlink Circle".to_string(),
                danger: true,
            },
        })
    });

    let space_move_options = Signal::derive(move || {
        let cur = doc.get().space;
        let me = current_user_store.get_value();
        let circles_list = all_circles.get();
        let _ = allowed_spaces.get();
        let cur_target = target_space.get();
        let is_checked = |sp: &str| cur_target == sp || (cur_target.is_empty() && sp == cur);
        let mut opts = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        if !me.is_empty() && seen.insert(me.clone()) {
            opts.push(
                DropdownOption::new(me.clone(), me.clone())
                    .hint("Personal space")
                    .icon(IconName::User)
                    .checked(is_checked(&me)),
            );
        }
        circles_list.iter().for_each(|c| {
            if c.archived_at.is_none()
                && (matches!(c.my_role.as_str(), "owner" | "write") || c.name == cur)
                && seen.insert(c.name.clone())
            {
                let hint = if c.auto_co_own {
                    "Shared circle \u{00B7} Joint ownership"
                } else {
                    "Shared circle"
                };
                opts.push(
                    DropdownOption::new(c.name.clone(), c.name.clone())
                        .hint(hint)
                        .icon(IconName::Users)
                        .checked(is_checked(&c.name)),
                );
            }
        });
        if !cur.is_empty() && seen.insert(cur.clone()) {
            opts.push(
                DropdownOption::new(cur.clone(), cur.clone())
                    .icon(IconName::Users)
                    .checked(is_checked(&cur)),
            );
        }
        opts
    });
    let member_role_opts_for = |cur: &'static str| {
        Signal::derive(move || {
            vec![
                DropdownOption::new("read", "read")
                    .hint("Read-only access")
                    .checked(cur == "read"),
                DropdownOption::new("write", "write")
                    .hint("Can edit content & files")
                    .checked(cur == "write"),
                DropdownOption::new("owner", "owner")
                    .hint("Full control & sharing")
                    .checked(cur == "owner"),
            ]
        })
    };
    let add_member_role_options = Signal::derive(move || {
        let cur = member_role.get();
        vec![
            DropdownOption::new("read", "read")
                .hint("Read-only access")
                .checked(cur == "read"),
            DropdownOption::new("write", "write")
                .hint("Can edit content & files")
                .checked(cur == "write"),
            DropdownOption::new("owner", "owner")
                .hint("Full control & sharing")
                .checked(cur == "owner"),
        ]
    });
    let add_circle_access_options = Signal::derive(move || {
        let cur = circle_access.get();
        vec![
            DropdownOption::new("read", "read")
                .hint("Cap circle members to read-only")
                .checked(cur == "read"),
            DropdownOption::new("write", "write")
                .hint("Allow up to write (per circle role)")
                .checked(cur == "write"),
        ]
    });
    let available_user_options = Signal::derive(move || {
        let cur = member_name.get();
        available_users
            .get()
            .into_iter()
            .map(|u| {
                let checked = cur == u;
                DropdownOption::new(u.clone(), u).checked(checked)
            })
            .collect::<Vec<_>>()
    });
    let available_circle_options = Signal::derive(move || {
        let cur = circle_name.get();
        available_circles
            .get()
            .into_iter()
            .map(|c| {
                let checked = cur == c.name;
                let opt = DropdownOption::new(c.name.clone(), c.name).checked(checked);
                if c.auto_co_own {
                    opt.hint("Joint ownership")
                } else {
                    opt
                }
            })
            .collect::<Vec<_>>()
    });

    view! {
        <div class="access-panel">
            {move || panel_error.get().map(|err| view! {
                <div class="flash flash-err" role="alert">
                    <span class="flash-content">
                        <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                        <span>{err}</span>
                    </span>
                </div>
            })}

            <Show when=move || is_archived.get()>
                <p class="flush-note">
                    "This document is archived. Restore it before moving spaces or changing access."
                </p>
            </Show>

            <section class="section-block" aria-label="Space">
                <div class="section-head">
                    <h2>"Space"</h2>
                </div>
                <div class="flush-list">
                    <div class="flush-row access-space-row">
                        <div class="row-main">
                            <div class="row-title-line">
                                <span class="row-cue" aria-hidden="true">
                                    {move || {
                                        let is_personal = doc.get().space == current_user_store.get_value();
                                        view! {
                                            <Icon
                                                name=if is_personal { IconName::User } else { IconName::Users }
                                                size=IconSize::Sm
                                            />
                                        }
                                    }}
                                </span>
                                <span class="row-title"><code>{move || doc.get().space}</code></span>
                            </div>
                            <div class="access-space-desc">
                                "Controls where this document lives. Moving to a shared circle redacts pre-share drafts."
                            </div>
                        </div>

                        <Show when=move || can_manage.get()>
                            <form on:submit=move_space class="access-space-controls">
                                <DropdownMenu
                                    label=Signal::derive(move || {
                                        let t = target_space.get();
                                        if t.is_empty() { doc.get().space } else { t }
                                    })
                                    aria_label="Move document to space"
                                    sheet_title="Move to space"
                                    variant=DropdownVariant::Select
                                    size=DropdownSize::Sm
                                    align=DropdownAlign::Right
                                    options=space_move_options
                                    disabled=Signal::derive(move || busy.get())
                                    on_select=Callback::new(move |val: String| set_target_space.set(val))
                                />
                                <button
                                    type="submit"
                                    class="btn btn-sm"
                                    disabled=move || {
                                        let t = target_space.get();
                                        busy.get() || t.is_empty() || t == doc.get().space
                                    }
                                >
                                    {move || if moving_space.get() { "Moving..." } else { "Move" }}
                                </button>
                            </form>
                        </Show>
                    </div>
                </div>
            </section>

            <section class="section-block" aria-label="People with access">
                <div class="section-head">
                    <h2>"People with access"</h2>
                    <span class="section-head-state">
                        {move || {
                            if merged_people.get().len() <= 1 && doc.get().circles.is_empty() {
                                "Private \u{00B7} Only you"
                            } else {
                                "Shared"
                            }
                        }}
                    </span>
                </div>

                <div class="flush-list">
                    {move || {
                        let manage = can_manage.get();
                        let cur_user = current_user_store.get_value();
                        let owners = owner_count.get();
                        let people = merged_people.get();
                        if people.is_empty() {
                            return view! { <div class="flush-empty">"No people listed."</div> }.into_any();
                        }
                        people.into_iter().map(|p| {
                            let uname = p.username.clone();
                            let is_self = uname.eq_ignore_ascii_case(&cur_user);
                            let is_direct_owner = p.direct_role.as_deref() == Some("owner");
                            let is_sole_owner = is_self && is_direct_owner && owners <= 1;
                            let can_change_role = p.direct_role.is_some() && manage && !is_direct_owner;
                            let can_remove = p.direct_role.is_some() && manage && (!is_direct_owner || (is_self && owners > 1));
                            let row_key = format!("member:{uname}");
                            let row_key_btn = row_key.clone();
                            let name_role = uname.clone();
                            let name_rm = uname.clone();
                            let direct_role = p.direct_role.clone();
                            let via_names: Vec<String> = p.via_circles.iter().map(|(c, _)| c.clone()).collect();
                            let subtitle = match direct_role.as_deref() {
                                Some("owner") if owners > 1 && !via_names.is_empty() => format!("Joint owner \u{00B7} Also in {}", via_names.join(", ")),
                                Some("owner") if owners > 1 => "Joint owner".to_string(),
                                Some("owner") if !via_names.is_empty() => format!("Direct owner \u{00B7} Also in {}", via_names.join(", ")),
                                Some("owner") => "Direct owner".to_string(),
                                Some(_) if !via_names.is_empty() => format!("Direct share \u{00B7} Also in {}", via_names.join(", ")),
                                Some(_) => "Direct share".to_string(),
                                None if !via_names.is_empty() => format!("Via {}", via_names.join(", ")),
                                None => "Inherited".to_string(),
                            };
                            view! {
                                <div class="flush-row">
                                    <div class="row-main">
                                        <div class="row-title-line">
                                            <span class="row-title">{uname}</span>
                                            {is_self.then(|| view! { <span class="micro-label">"You"</span> })}
                                        </div>
                                        <div class="row-sub">{subtitle}</div>
                                    </div>
                                    <div class="member-row-controls">
                                        {if let Some(cur_r) = direct_role && can_change_role {
                                            let prev_role = cur_r.clone();
                                            let cur_static: &'static str = match cur_r.as_str() {
                                                "owner" => "owner",
                                                "write" => "write",
                                                _ => "read",
                                            };
                                            let role_label = format!("Access role for {name_role}");
                                            view! {
                                                <DropdownMenu
                                                    label=cur_r
                                                    aria_label=role_label
                                                    variant=DropdownVariant::Select
                                                    size=DropdownSize::Sm
                                                    align=DropdownAlign::Right
                                                    options=member_role_opts_for(cur_static)
                                                    disabled=Signal::derive(move || {
                                                        busy_row.get().as_deref() == Some(row_key.as_str()) || is_sole_owner
                                                    })
                                                    on_select=Callback::new(move |val: String| {
                                                        let Some(new_role) = AclRole::parse_case_insensitive(&val) else {
                                                            return;
                                                        };
                                                        if new_role.as_str() == prev_role {
                                                            return;
                                                        }
                                                        let needs_confirm = new_role == AclRole::Owner
                                                            || (is_self && prev_role == "owner");
                                                        if needs_confirm {
                                                            set_pending_action.set(Some(
                                                                PendingAccessAction::PromoteOrDemoteMember {
                                                                    member: name_role.clone(),
                                                                    new_role,
                                                                    is_self_step_down: is_self && prev_role == "owner",
                                                                },
                                                            ));
                                                        } else {
                                                            execute_role_change(name_role.clone(), new_role);
                                                        }
                                                    })
                                                />
                                            }.into_any()
                                        } else {
                                            view! { <span class="role-static">{p.effective_role}</span> }.into_any()
                                        }}
                                        {can_remove.then(|| view! {
                                            <button
                                                type="button"
                                                class=if is_self { "btn btn-sm btn-ghost" } else { "btn btn-sm btn-danger" }
                                                disabled=move || busy_row.get().as_deref() == Some(row_key_btn.as_str()) || is_sole_owner
                                                on:click=move |_| {
                                                    set_pending_action.set(Some(
                                                        PendingAccessAction::RemoveMember {
                                                            member: name_rm.clone(),
                                                            is_self,
                                                        },
                                                    ));
                                                }
                                            >
                                                {if is_self { "Leave" } else { "Remove" }}
                                            </button>
                                        })}
                                    </div>
                                </div>
                            }
                        }).collect_view().into_any()
                    }}
                </div>

                <Show when=move || has_secret.get()>
                    <div class="flush-inline-note">
                        <span class="access-exposure-icon" aria-hidden="true">
                            <Icon name=IconName::Lock size=IconSize::Sm />
                        </span>
                        <span>"Everyone above can open secret fields and files on this document."</span>
                    </div>
                </Show>

                <Show when=move || can_manage.get()>
                    <form on:submit=add_member class="flush-inline-bar">
                        {move || {
                            let candidates = available_users.get();
                            if !candidates.is_empty() {
                                view! {
                                    <div class="invite-grow">
                                        <DropdownMenu
                                            label=Signal::derive(move || {
                                                let cur = member_name.get();
                                                if cur.is_empty() { "Add person...".to_string() } else { cur }
                                            })
                                            aria_label="Select person to share with"
                                            sheet_title="Add person"
                                            variant=DropdownVariant::Select
                                            size=DropdownSize::Md
                                            full_width=true
                                            placeholder=Signal::derive(move || member_name.get().is_empty())
                                            align=DropdownAlign::Left
                                            options=available_user_options
                                            disabled=Signal::derive(move || busy.get())
                                            on_select=Callback::new(move |val: String| set_member_name.set(val))
                                        />
                                    </div>
                                }.into_any()
                            } else {
                                view! {
                                    <input
                                        type="text"
                                        placeholder="Username..."
                                        aria-label="Username to add"
                                        class="invite-text-input invite-grow"
                                        maxlength="63"
                                        disabled=move || busy.get()
                                        prop:value=move || member_name.get()
                                        on:input=move |ev| set_member_name.set(event_target_value(&ev))
                                    />
                                }.into_any()
                            }
                        }}
                        <DropdownMenu
                            label=Signal::derive(move || member_role.get())
                            aria_label="Role for new member"
                            sheet_title="Access role"
                            variant=DropdownVariant::Select
                            size=DropdownSize::Md
                            align=DropdownAlign::Right
                            options=add_member_role_options
                            disabled=Signal::derive(move || busy.get())
                            on_select=Callback::new(move |val: String| set_member_role.set(val))
                        />
                        <button
                            type="submit"
                            class="btn btn-sm"
                            disabled=move || busy.get() || member_name.get().trim().is_empty()
                        >
                            "Add"
                        </button>
                    </form>
                </Show>
            </section>

            <section class="section-block" aria-label="Shared circles">
                <div class="section-head">
                    <h2>"Shared circles"</h2>
                </div>

                {move || {
                    let d = doc.get();
                    if d.circles.is_empty() {
                        return view! { <div class="flush-empty">"Not shared with any circle."</div> }.into_any();
                    }
                    let doc_id = d.id;
                    let doc_space = d.space;
                    let manage = can_manage.get();
                    view! {
                        <div class="flush-list">
                            {d.circles.into_iter().map(|c| {
                                let cname_acc = c.circle.clone();
                                let cname_rm = c.circle.clone();
                                let cur_acc = c.access.clone();
                                let cur_acc_display = c.access.clone();
                                let is_home = c.circle == doc_space;
                                let row_key = format!("circle:{}", c.circle);
                                let row_key_rm = row_key.clone();
                                let acc_opts = Signal::derive({
                                    let ca = cur_acc.clone();
                                    move || {
                                        vec![
                                            DropdownOption::new("read", "read")
                                                .hint("Cap circle members to read-only")
                                                .checked(ca == "read"),
                                            DropdownOption::new("write", "write")
                                                .hint("Allow up to write (per circle role)")
                                                .checked(ca == "write"),
                                        ]
                                    }
                                });
                                let aria_circle = format!("Access cap for circle {}", c.circle);
                                view! {
                                    <div class="flush-row">
                                        <div class="row-main">
                                            <div class="row-title-line">
                                                <span class="row-title">{c.circle}</span>
                                                {is_home.then(|| view! {
                                                    <span class="micro-label">"Home circle"</span>
                                                })}
                                            </div>
                                            <div class="row-sub">
                                                {format!("Members inherit up to {cur_acc_display} access (capped by their circle role).")}
                                            </div>
                                        </div>
                                        <div class="member-row-controls">
                                            {if manage {
                                                view! {
                                                    <>
                                                        <DropdownMenu
                                                            label=cur_acc
                                                            aria_label=aria_circle
                                                            variant=DropdownVariant::Select
                                                            size=DropdownSize::Sm
                                                            align=DropdownAlign::Right
                                                            options=acc_opts
                                                            disabled=Signal::derive(move || busy_row.get().as_deref() == Some(row_key.as_str()))
                                                            on_select=Callback::new(move |val: String| {
                                                                let Some(client) = api_store.try_get_value() else {
                                                                    return;
                                                                };
                                                                let Some(alive_tok) = alive.token() else {
                                                                    return;
                                                                };
                                                                let Some(new_acc) = CircleAccess::parse_case_insensitive(&val) else {
                                                                    return;
                                                                };
                                                                let Ok(circle) = CircleName::try_new(&cname_acc) else {
                                                                    return;
                                                                };
                                                                let key_busy = format!("circle:{cname_acc}");
                                                                set_busy_row.set(Some(key_busy));
                                                                spawn_local(async move {
                                                                    let res = client.set_document_circle_access(
                                                                        doc_id,
                                                                        &circle,
                                                                        &SetCircleAccessRequest { access: new_acc, reason: None },
                                                                    ).await;
                                                                    if !alive_tok.load(Ordering::Acquire) {
                                                                        return;
                                                                    }
                                                                    let _ = set_busy_row.try_set(None);
                                                                    match res {
                                                                        Ok(_) => {
                                                                            let _ = on_flash.try_run("Updated circle access.".to_string());
                                                                            let _ = on_reload_doc.try_run(());
                                                                        }
                                                                        Err(err) => {
                                                                            if err.is_unauthorized() || err.reauth_url.is_some() {
                                                                                let _ = on_auth_err.try_run(err);
                                                                            } else {
                                                                                let _ = on_flash.try_run(err.message);
                                                                            }
                                                                        }
                                                                    }
                                                                });
                                                            })
                                                        />
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm btn-danger"
                                                            disabled=move || busy_row.get().as_deref() == Some(row_key_rm.as_str())
                                                            on:click=move |_| {
                                                                set_pending_action.set(Some(
                                                                    PendingAccessAction::UnlinkCircle {
                                                                        circle: cname_rm.clone(),
                                                                    },
                                                                ));
                                                            }
                                                        >
                                                            "Unlink"
                                                        </button>
                                                    </>
                                                }.into_any()
                                            } else {
                                                view! { <span class="role-static">{cur_acc}</span> }.into_any()
                                            }}
                                        </div>
                                    </div>
                                }
                            }).collect_view()}
                        </div>
                    }.into_any()
                }}

                <Show when=move || can_manage.get()>
                    <form on:submit=link_circle class="flush-inline-bar">
                        {move || {
                            let circles = available_circles.get();
                            if !circles.is_empty() {
                                view! {
                                    <div class="invite-grow">
                                        <DropdownMenu
                                            label=Signal::derive(move || {
                                                let cur = circle_name.get();
                                                if cur.is_empty() { "Link circle...".to_string() } else { cur }
                                            })
                                            aria_label="Select circle to link"
                                            sheet_title="Link circle"
                                            variant=DropdownVariant::Select
                                            size=DropdownSize::Md
                                            full_width=true
                                            placeholder=Signal::derive(move || circle_name.get().is_empty())
                                            align=DropdownAlign::Left
                                            options=available_circle_options
                                            disabled=Signal::derive(move || busy.get())
                                            on_select=Callback::new(move |val: String| set_circle_name.set(val))
                                        />
                                    </div>
                                }.into_any()
                            } else {
                                view! {
                                    <input
                                        type="text"
                                        placeholder="Circle name..."
                                        aria-label="Circle name to link"
                                        class="invite-text-input invite-grow"
                                        maxlength="63"
                                        disabled=move || busy.get()
                                        prop:value=move || circle_name.get()
                                        on:input=move |ev| set_circle_name.set(event_target_value(&ev))
                                    />
                                }.into_any()
                            }
                        }}
                        <DropdownMenu
                            label=Signal::derive(move || circle_access.get())
                            aria_label="Circle access level"
                            sheet_title="Circle access cap"
                            variant=DropdownVariant::Select
                            size=DropdownSize::Md
                            align=DropdownAlign::Right
                            options=add_circle_access_options
                            disabled=Signal::derive(move || busy.get())
                            on_select=Callback::new(move |val: String| set_circle_access.set(val))
                        />
                        <button
                            type="submit"
                            class="btn btn-sm"
                            disabled=move || busy.get() || circle_name.get().trim().is_empty()
                        >
                            "Link"
                        </button>
                    </form>
                </Show>
            </section>

            {move || confirm_modal_spec.get().map(|spec| view! {
                <ConfirmModal
                    spec=spec
                    busy=Signal::derive(move || busy.get() || busy_row.get().is_some())
                    on_confirm=confirm_pending_action
                    on_cancel=Callback::new(move |()| set_pending_action.set(None))
                />
            })}
        </div>
    }
}
