mod assistants;
mod model;
mod offer;
#[cfg(test)]
mod tests;

use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{
    AclRole, AddDocumentMemberRequest, CircleAccess, CircleView, LinkDocumentCircleRequest,
    MoveRecordsRequest, OptionalReasonRequest, SetCircleAccessRequest, SetRoleRequest,
    UnsharedFilesQuery,
};
use myctx_console_api::records::{AttachedRecordView, ContentDocumentDetailResponse};
use myctx_types::{CircleName, RecordKind, RecordUuid, SpaceName, Username};

use self::assistants::AssistantAccess;
use self::model::{PendingAccessAction, merge_effective_people};
use self::offer::ShareTarget;
pub(crate) use self::offer::{SharingOffer, SharingOfferDialog};
use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::records::attachments::{AlsoFiles, shown};
use crate::routes::{ConsoleRoute, FlashMessage};
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, DropdownAlign, DropdownMenu, DropdownOption,
    DropdownSize, DropdownVariant, FlashError, Icon, IconName, IconSize, SectionHead,
};

/// Who can see a document or file, and which assistants can open it.
#[component]
pub fn AccessPanel(
    api: ConsoleApi,
    doc: Signal<ContentDocumentDetailResponse>,
    current_username: Username,
    allowed_spaces: Signal<Vec<SpaceName>>,
    on_navigate: Callback<ConsoleRoute>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let current_user_store = StoredValue::new(current_username);

    let (known_users, set_known_users) = signal(Vec::<Username>::new());
    let (all_circles, set_all_circles) = signal(Vec::<CircleView>::new());
    let (target_space, set_target_space) = signal(Option::<SpaceName>::None);
    let (moving_space, set_moving_space) = signal(false);
    let (panel_error, set_panel_error) = signal(Option::<String>::None);
    let last_space_doc_key = StoredValue::new_local(Option::<(RecordUuid, SpaceName)>::None);
    let (member_name, set_member_name) = signal(String::new());
    let (member_role, set_member_role) = signal(AclRole::Read);
    let (circle_name, set_circle_name) = signal(String::new());
    let (circle_access, set_circle_access) = signal(CircleAccess::Write);
    let (busy, set_busy) = signal(false);
    let (busy_row, set_busy_row) = signal(Option::<String>::None);
    let (pending_action, set_pending_action) = signal(Option::<PendingAccessAction>::None);
    let offer = RwSignal::new(Option::<SharingOffer>::None);
    // The files that move with the document.
    let also = RwSignal::new(Vec::<AttachedRecordView>::new());
    let noun = move || doc.with(|d| d.kind.as_str());

    // After a document is no longer shared, ask about the files that the other side still sees.
    let offer_to_stop = move |with: ShareTarget| {
        let doc_now = doc.get_untracked();
        let (Some(client), Some(alive_tok)) = (api_store.try_get_value(), alive.token()) else {
            return;
        };
        if doc_now.kind == RecordKind::File {
            return;
        }
        spawn_local(async move {
            let (member, circle) = match with.clone() {
                ShareTarget::Member(member) => (Some(member), None),
                ShareTarget::Circle(circle) => (None, Some(circle)),
            };
            let query = UnsharedFilesQuery { member, circle };
            let res = client.unshared_files(doc_now.id, &query).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(found) => offer.set(SharingOffer::stop_files(&with, found.files)),
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => {
                    let _ = on_flash.try_run(FlashMessage::err(format!(
                        "Could not check who can still see its files: {}",
                        err.message
                    )));
                }
            }
        });
    };

    // Load known_users and active circles (with member lists for circle-inherited people view).
    Effect::new(move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        spawn_local(async move {
            let res = client.circles(false).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_known_users.try_set(resp.known_users);
                    let _ = set_all_circles.try_set(resp.circles);
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                        return;
                    }
                    let _ = on_flash.try_run(FlashMessage::err(
                        "Could not load circles. People with access through circles may be missing.",
                    ));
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
            set_target_space.set(Some(d.space));
            set_panel_error.set(None);
        }
    });

    let is_archived = Memo::new(move |_| doc.get().archived_at.is_some());
    let is_owner = Memo::new(move |_| doc.get().my_access.is_owner());
    // Sharing it with somebody new and moving it need a restore first. Shares that are there can change.
    let can_share = Memo::new(move |_| is_owner.get() && !is_archived.get());
    let owner_count = Memo::new(move |_| {
        doc.get()
            .members
            .iter()
            .filter(|m| m.role.is_owner())
            .count()
    });

    let merged_people = Memo::new(move |_| {
        current_user_store
            .with_value(|me| merge_effective_people(&doc.get(), &all_circles.get(), me))
    });

    let available_users = Memo::new(move |_| {
        let direct: Vec<Username> = doc.get().members.into_iter().map(|m| m.member).collect();
        known_users
            .get()
            .into_iter()
            .filter(|u| !direct.contains(u))
            .collect::<Vec<_>>()
    });

    let available_circles = Memo::new(move |_| {
        let linked: Vec<CircleName> = doc.get().circles.into_iter().map(|c| c.circle).collect();
        all_circles
            .get()
            .into_iter()
            .filter(|c| c.archived_at.is_none() && !linked.contains(&c.name))
            .collect::<Vec<_>>()
    });

    let execute_move_space = move |sp: SpaceName, revision: i32, confirm_share_sensitive: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let ticked = also.get_untracked();
        set_busy.set(true);
        set_moving_space.set(true);
        set_panel_error.set(None);
        spawn_local(async move {
            let (ids, expected_revisions) = shown((doc_now.id, revision), &ticked);
            let req = MoveRecordsRequest {
                ids,
                expected_revisions,
                space: sp.clone(),
                confirm_share_sensitive: confirm_share_sensitive.then_some(true),
                reason: None,
            };
            let res = client.move_records(&req).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_busy.try_set(false);
            let _ = set_moving_space.try_set(false);
            let _ = set_pending_action.try_set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Moved {} to new space.",
                        doc_now.kind.as_str()
                    )));
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    let out_of_date = err.is_out_of_date();
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_sensitive_share_confirm() && !confirm_share_sensitive {
                        let _ = set_pending_action.try_set(Some(
                            PendingAccessAction::ConfirmMoveSpace {
                                space: sp,
                                revision,
                                sensitive: true,
                            },
                        ));
                    } else {
                        let _ = set_panel_error.try_set(Some(err.message));
                        if out_of_date {
                            let _ = on_reload_doc.try_run(());
                        }
                    }
                }
            }
        });
    };

    let move_space = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_share.get_untracked() {
            return;
        }
        let Some(sp) = target_space.get() else {
            return;
        };
        let doc_now = doc.get_untracked();
        if sp == doc_now.space {
            set_panel_error.set(Some(format!(
                "This {} is already in that space.",
                doc_now.kind.as_str()
            )));
            return;
        }
        let is_own_personal = current_user_store.with_value(|me| sp.as_str() == me.as_str());
        let sensitive = doc_now.sensitive && !is_own_personal;
        if sensitive || !doc_now.files.is_empty() {
            set_pending_action.set(Some(PendingAccessAction::ConfirmMoveSpace {
                space: sp,
                revision: doc_now.revision,
                sensitive,
            }));
        } else {
            also.set(Vec::new());
            execute_move_space(sp, doc_now.revision, false);
        }
    };

    let execute_add_member = move |member: Username,
                                   role: AclRole,
                                   confirm_share_sensitive: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let member_retry = member.clone();
        let with = ShareTarget::Member(member.clone());
        let req = AddDocumentMemberRequest {
            member,
            role,
            confirm_share_sensitive: confirm_share_sensitive.then_some(true),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.add_document_member(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                crate::ui::report_browser_error(res, "change document access");
                return;
            }
            let _ = set_busy.try_set(false);
            let _ = set_pending_action.try_set(None);
            match res {
                Ok(shared) => {
                    offer.set(SharingOffer::share_files(&with, shared.files_not_shared));
                    let _ = set_member_name.try_set(String::new());
                    let _ = set_member_role.try_set(AclRole::Read);
                    let _ = on_flash.try_run(FlashMessage::ok("Member added."));
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    let out_of_date = err.is_out_of_date();
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_sensitive_share_confirm() && !confirm_share_sensitive {
                        let _ = set_pending_action.try_set(Some(
                            PendingAccessAction::ConfirmAddMember {
                                member: member_retry,
                                role,
                                sensitive: true,
                            },
                        ));
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(err.message));
                        if out_of_date {
                            let _ = on_reload_doc.try_run(());
                        }
                    }
                }
            }
        });
    };

    let add_member = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_share.get_untracked() {
            return;
        }
        let member = match Username::parse_normalized(&member_name.get()) {
            Ok(m) => m,
            Err(err) => {
                let _ = on_flash.try_run(FlashMessage::err(err.to_string()));
                return;
            }
        };
        let role = member_role.get();
        let doc_now = doc.get_untracked();
        if doc_now.sensitive || role == AclRole::Owner {
            set_pending_action.set(Some(PendingAccessAction::ConfirmAddMember {
                member,
                role,
                sensitive: doc_now.sensitive,
            }));
        } else {
            execute_add_member(member, role, false);
        }
    };

    let execute_link_circle = move |circle: CircleName,
                                    access: CircleAccess,
                                    confirm_share_sensitive: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let circle_retry = circle.clone();
        let with = ShareTarget::Circle(circle.clone());
        let req = LinkDocumentCircleRequest {
            circle,
            access: Some(access),
            confirm_share_sensitive: confirm_share_sensitive.then_some(true),
            reason: None,
        };
        set_busy.set(true);
        spawn_local(async move {
            let res = client.link_document_circle(doc_now.id, &req).await;
            if !alive_tok.load(Ordering::Acquire) {
                crate::ui::report_browser_error(res, "change document access");
                return;
            }
            let _ = set_busy.try_set(false);
            let _ = set_pending_action.try_set(None);
            match res {
                Ok(shared) => {
                    offer.set(SharingOffer::share_files(&with, shared.files_not_shared));
                    let _ = set_circle_name.try_set(String::new());
                    let _ = set_circle_access.try_set(CircleAccess::Write);
                    let _ = on_flash.try_run(FlashMessage::ok("Circle linked."));
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    let out_of_date = err.is_out_of_date();
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else if err.requires_sensitive_share_confirm() && !confirm_share_sensitive {
                        let _ = set_pending_action.try_set(Some(
                            PendingAccessAction::ConfirmLinkCircle {
                                circle: circle_retry,
                                access,
                            },
                        ));
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(err.message));
                        if out_of_date {
                            let _ = on_reload_doc.try_run(());
                        }
                    }
                }
            }
        });
    };

    let link_circle = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_share.get_untracked() {
            return;
        }
        let circle = match CircleName::try_new(circle_name.get()) {
            Ok(c) => c,
            Err(err) => {
                let _ = on_flash.try_run(FlashMessage::err(err.to_string()));
                return;
            }
        };
        let access = circle_access.get();
        if doc.get_untracked().sensitive {
            set_pending_action.set(Some(PendingAccessAction::ConfirmLinkCircle {
                circle,
                access,
            }));
        } else {
            execute_link_circle(circle, access, false);
        }
    };

    let execute_role_change = move |member: Username, new_role: AclRole| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let doc_id = doc.get_untracked().id;
        set_busy_row.set(Some(format!("member:{member}")));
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
                crate::ui::report_browser_error(res, "change document access");
                return;
            }
            let _ = set_busy_row.try_set(None);
            let _ = set_pending_action.try_set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run(FlashMessage::ok("Updated member role."));
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    let out_of_date = err.is_out_of_date();
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(err.message));
                        if out_of_date {
                            let _ = on_reload_doc.try_run(());
                        }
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
            PendingAccessAction::ConfirmMoveSpace {
                space,
                revision,
                sensitive,
            } => {
                let sensitive =
                    sensitive || also.with(|files| files.iter().any(|f| f.record.sensitive));
                execute_move_space(space, revision, sensitive);
            }
            PendingAccessAction::ConfirmAddMember {
                member,
                role,
                sensitive,
            } => {
                execute_add_member(member, role, sensitive);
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
                let doc_id = doc.get_untracked().id;
                set_busy_row.set(Some(format!("member:{member}")));
                spawn_local(async move {
                    let res = client
                        .remove_document_member(doc_id, &member, &OptionalReasonRequest::default())
                        .await;
                    if !alive_tok.load(Ordering::Acquire) {
                        crate::ui::report_browser_error(res, "change document access");
                        return;
                    }
                    let _ = set_busy_row.try_set(None);
                    let _ = set_pending_action.try_set(None);
                    match res {
                        Ok(_) => {
                            let _ = on_flash.try_run(FlashMessage::ok(if is_self {
                                "You left."
                            } else {
                                "Removed member."
                            }));
                            if !is_self {
                                offer_to_stop(ShareTarget::Member(member));
                            }
                            let _ = on_reload_doc.try_run(());
                        }
                        Err(err) => {
                            let out_of_date = err.is_out_of_date();
                            if err.requires_auth_redirect() {
                                let _ = on_auth_err.try_run(err);
                            } else {
                                let _ = on_flash.try_run(FlashMessage::err(err.message));
                                if out_of_date {
                                    let _ = on_reload_doc.try_run(());
                                }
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
                let doc_id = doc.get_untracked().id;
                set_busy_row.set(Some(format!("circle:{circle}")));
                spawn_local(async move {
                    let res = client
                        .unlink_document_circle(doc_id, &circle, &OptionalReasonRequest::default())
                        .await;
                    if !alive_tok.load(Ordering::Acquire) {
                        crate::ui::report_browser_error(res, "change document access");
                        return;
                    }
                    let _ = set_busy_row.try_set(None);
                    let _ = set_pending_action.try_set(None);
                    match res {
                        Ok(_) => {
                            let _ = on_flash.try_run(FlashMessage::ok("Unlinked circle."));
                            offer_to_stop(ShareTarget::Circle(circle));
                            let _ = on_reload_doc.try_run(());
                        }
                        Err(err) => {
                            let out_of_date = err.is_out_of_date();
                            if err.requires_auth_redirect() {
                                let _ = on_auth_err.try_run(err);
                            } else {
                                let _ = on_flash.try_run(FlashMessage::err(err.message));
                                if out_of_date {
                                    let _ = on_reload_doc.try_run(());
                                }
                            }
                        }
                    }
                });
            }
        }
    });

    let confirm_modal_spec = Signal::derive(move || {
        pending_action.get().map(|act| match act {
            PendingAccessAction::ConfirmMoveSpace {
                space, sensitive, ..
            } => {
                let own = current_user_store.with_value(|me| space.as_str() == me.as_str());
                ConfirmDialogSpec {
                    title: format!(
                        "Move {}{} to \"{space}\"?",
                        if sensitive { "sensitive " } else { "" },
                        noun()
                    ),
                    body: match (own, doc.with(|d| d.files.is_empty())) {
                        (true, _) => "Its files stay where they are, unless you tick them.".to_string(),
                        (false, true) => {
                            format!("Members of \"{space}\" will be able to read this {}.", noun())
                        }
                        (false, false) => format!(
                            "Members of \"{space}\" will be able to read this {}. Its files stay where they are, unless you tick them.",
                            noun()
                        ),
                    },
                    confirm_label: if sensitive { "Move & share" } else { "Move" }.to_string(),
                    danger: sensitive,
                }
            }
            PendingAccessAction::ConfirmAddMember {
                member,
                role,
                sensitive,
            } => {
                if role == AclRole::Owner {
                    ConfirmDialogSpec {
                        title: format!("Add {} as joint owner?", member.as_str()),
                        body: if sensitive {
                            format!(
                                "Joint owners cannot be removed by another owner, and {} can read this sensitive {}. So can whoever runs this server.",
                                member.as_str(),
                                noun()
                            )
                        } else {
                            "Joint owners have full control and cannot be removed by another owner."
                                .to_string()
                        },
                        confirm_label: "Add owner".to_string(),
                        danger: true,
                    }
                } else {
                    ConfirmDialogSpec {
                        title: format!("Share sensitive {} with {}?", noun(), member.as_str()),
                        body: format!(
                            "With {1} access, {0} will be able to read this {2}. So can whoever runs this server.",
                            member.as_str(),
                            role.as_str(),
                            noun()
                        ),
                        confirm_label: "Share".to_string(),
                        danger: true,
                    }
                }
            }
            PendingAccessAction::ConfirmLinkCircle { circle, access } => ConfirmDialogSpec {
                title: format!("Share sensitive {} with \"{}\"?", noun(), circle.as_str()),
                body: format!(
                    "Members of \"{}\" ({}) will be able to read this {}. So can whoever runs this server.",
                    circle.as_str(),
                    access.as_str(),
                    noun()
                ),
                confirm_label: "Link & share".to_string(),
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
                            "Switch your role to \"{}\"? You will no longer manage sharing, archiving or deleting.",
                            new_role.as_str()
                        ),
                        confirm_label: "Step down".to_string(),
                        danger: true,
                    }
                } else {
                    ConfirmDialogSpec {
                        title: format!("Make {member} an owner?"),
                        body: format!(
                            "Owners can share, move, archive and delete this {}, and choose whether it is sensitive.",
                            noun()
                        ),
                        confirm_label: "Make owner".to_string(),
                        danger: true,
                    }
                }
            }
            PendingAccessAction::RemoveMember { member, is_self } => ConfirmDialogSpec {
                title: if is_self {
                    format!("Leave this {}?", noun())
                } else {
                    format!("Remove {member}'s direct access?")
                },
                body: if is_self {
                    "You will lose direct access (linked circle access still applies).".to_string()
                } else {
                    format!("{member} will lose direct access.")
                },
                confirm_label: if is_self {
                    "Leave".to_string()
                } else {
                    "Remove".to_string()
                },
                danger: true,
            },
            PendingAccessAction::UnlinkCircle { circle } => ConfirmDialogSpec {
                title: format!("Unlink circle \"{circle}\"?"),
                body: format!("Members with access only via \"{circle}\" will lose access."),
                confirm_label: "Unlink".to_string(),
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
        let is_checked = |sp: &str| {
            cur_target
                .as_ref()
                .map_or_else(|| sp == cur.as_str(), |t| t.as_str() == sp)
        };
        let mut opts = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        if seen.insert(me.as_str().to_string()) {
            opts.push(
                DropdownOption::new(me.as_str(), me.as_str())
                    .hint("Personal space")
                    .icon(IconName::User)
                    .checked(is_checked(me.as_str())),
            );
        }
        circles_list.iter().for_each(|c| {
            if c.archived_at.is_none()
                && (c.my_role.can_write() || c.name.as_str() == cur.as_str())
                && seen.insert(c.name.as_str().to_string())
            {
                let hint = if c.auto_co_own {
                    "Shared circle \u{00B7} Joint ownership"
                } else {
                    "Shared circle"
                };
                opts.push(
                    DropdownOption::new(c.name.as_str(), c.name.as_str())
                        .hint(hint)
                        .icon(IconName::Users)
                        .checked(is_checked(c.name.as_str())),
                );
            }
        });
        if seen.insert(cur.as_str().to_string()) {
            opts.push(
                DropdownOption::new(cur.as_str(), cur.as_str())
                    .icon(IconName::Users)
                    .checked(is_checked(cur.as_str())),
            );
        }
        opts
    });
    let member_role_opts_for = |cur: AclRole| {
        Signal::derive(move || {
            vec![
                DropdownOption::new(AclRole::Read.as_str(), AclRole::Read.as_str())
                    .hint("Read only")
                    .checked(cur == AclRole::Read),
                DropdownOption::new(AclRole::Write.as_str(), AclRole::Write.as_str())
                    .hint("Edit content & files")
                    .checked(cur == AclRole::Write),
                DropdownOption::new(AclRole::Owner.as_str(), AclRole::Owner.as_str())
                    .hint("Full control")
                    .checked(cur == AclRole::Owner),
            ]
        })
    };
    let add_member_role_options = Signal::derive(move || {
        let cur = member_role.get();
        vec![
            DropdownOption::new(AclRole::Read.as_str(), AclRole::Read.as_str())
                .hint("Read only")
                .checked(cur == AclRole::Read),
            DropdownOption::new(AclRole::Write.as_str(), AclRole::Write.as_str())
                .hint("Edit content & files")
                .checked(cur == AclRole::Write),
            DropdownOption::new(AclRole::Owner.as_str(), AclRole::Owner.as_str())
                .hint("Full control")
                .checked(cur == AclRole::Owner),
        ]
    });
    let add_circle_access_options = Signal::derive(move || {
        let cur = circle_access.get();
        vec![
            DropdownOption::new(CircleAccess::Read.as_str(), CircleAccess::Read.as_str())
                .hint("Read-only cap")
                .checked(cur == CircleAccess::Read),
            DropdownOption::new(CircleAccess::Write.as_str(), CircleAccess::Write.as_str())
                .hint("Up to write")
                .checked(cur == CircleAccess::Write),
        ]
    });
    let available_user_options = Signal::derive(move || {
        let cur = member_name.get();
        available_users
            .get()
            .into_iter()
            .map(|u| {
                let checked = cur == u.as_str();
                DropdownOption::new(u.as_str(), u.as_str()).checked(checked)
            })
            .collect::<Vec<_>>()
    });
    let available_circle_options = Signal::derive(move || {
        let cur = circle_name.get();
        available_circles
            .get()
            .into_iter()
            .map(|c| {
                let checked = cur == c.name.as_str();
                let opt = DropdownOption::new(c.name.as_str(), c.name.as_str()).checked(checked);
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
                <FlashError message=err />
            })}

            <Show when=move || is_archived.get()>
                <p class="flush-note">
                    {move || format!("Restore this {} to move it or share it with somebody new.", noun())}
                </p>
            </Show>

            <section class="section-block" aria-label="Space">
                <SectionHead title="Space" />
                <div class="flush-list">
                    <div class="flush-row access-space-row">
                        <div class="row-main">
                            <div class="row-title-line">
                                <span class="row-cue" aria-hidden="true">
                                    {move || {
                                        let is_personal = current_user_store.with_value(|me| {
                                            doc.get().space.as_str() == me.as_str()
                                        });
                                        view! {
                                            <Icon
                                                name=if is_personal { IconName::User } else { IconName::Users }
                                                size=IconSize::Sm
                                            />
                                        }
                                    }}
                                </span>
                                <span class="row-title"><code>{move || doc.get().space.into_inner()}</code></span>
                            </div>
                            <Show when=move || can_share.get()>
                                <div class="access-space-desc">
                                    "If you move it, people in the new space see it only from its current version on. It keeps its prefix."
                                </div>
                            </Show>
                        </div>

                        <Show when=move || can_share.get()>
                            <form on:submit=move_space class="access-space-controls">
                                <DropdownMenu
                                    label=Signal::derive(move || {
                                        target_space
                                            .get()
                                            .unwrap_or_else(|| doc.get().space)
                                            .into_inner()
                                    })
                                    aria_label="Move to space"
                                    sheet_title="Move to space"
                                    variant=DropdownVariant::Select
                                    size=DropdownSize::Sm
                                    align=DropdownAlign::Right
                                    options=space_move_options
                                    disabled=Signal::derive(move || busy.get())
                                    on_select=Callback::new(move |val: String| {
                                        if let Ok(sp) = SpaceName::try_new(val) {
                                            set_target_space.set(Some(sp));
                                        }
                                    })
                                />
                                <button
                                    type="submit"
                                    class="btn btn-sm"
                                    disabled=move || {
                                        let t = target_space.get();
                                        busy.get()
                                            || t.as_ref().is_none_or(|sp| *sp == doc.get().space)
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
                <SectionHead title="People with access">
                    <span class="section-head-state">
                        {move || {
                            if merged_people.get().len() <= 1 && doc.get().circles.is_empty() {
                                "Private"
                            } else {
                                "Shared"
                            }
                        }}
                    </span>
                </SectionHead>

                <div class="flush-list">
                    {move || {
                        let manage = is_owner.get();
                        let cur_user = current_user_store.get_value();
                        let owners = owner_count.get();
                        let people = merged_people.get();
                        if people.is_empty() {
                            return view! { <div class="flush-empty">"No people."</div> }.into_any();
                        }
                        people.into_iter().map(|p| {
                            let uname = p.username;
                            let is_self = uname == cur_user;
                            let is_direct_owner = p.direct_role == Some(AclRole::Owner);
                            let is_sole_owner = is_self && is_direct_owner && owners <= 1;
                            let can_change_role = p.direct_role.is_some() && manage && !is_direct_owner;
                            let can_remove = p.direct_role.is_some() && manage && (!is_direct_owner || (is_self && owners > 1));
                            let row_key = format!("member:{uname}");
                            let row_key_btn = row_key.clone();
                            let name_role = uname.clone();
                            let name_rm = uname.clone();
                            let direct_role = p.direct_role;
                            let via_names: Vec<&str> = p.via_circles.iter().map(|(c, _)| c.as_str()).collect();
                            let subtitle = match direct_role {
                                Some(AclRole::Owner) if owners > 1 && !via_names.is_empty() => format!("Joint owner \u{00B7} Also in {}", via_names.join(", ")),
                                Some(AclRole::Owner) if owners > 1 => "Joint owner".to_string(),
                                Some(AclRole::Owner) if !via_names.is_empty() => format!("Direct owner \u{00B7} Also in {}", via_names.join(", ")),
                                Some(AclRole::Owner) => "Direct owner".to_string(),
                                Some(_) if !via_names.is_empty() => format!("Direct share \u{00B7} Also in {}", via_names.join(", ")),
                                Some(_) => "Direct share".to_string(),
                                None if !via_names.is_empty() => format!("Via {}", via_names.join(", ")),
                                None => "Inherited".to_string(),
                            };
                            view! {
                                <div class="flush-row">
                                    <div class="row-main">
                                        <div class="row-title-line">
                                            <span class="row-title">{uname.into_inner()}</span>
                                            {is_self.then(|| view! { <span class="micro-label">"You"</span> })}
                                        </div>
                                        <div class="row-sub">{subtitle}</div>
                                    </div>
                                    <div class="member-row-controls">
                                        {if let Some(cur_r) = direct_role && can_change_role {
                                            let prev_role = cur_r;
                                            let role_label = format!("Access role for {name_role}");
                                            view! {
                                                <DropdownMenu
                                                    label=cur_r.as_str()
                                                    aria_label=role_label
                                                    variant=DropdownVariant::Select
                                                    size=DropdownSize::Sm
                                                    align=DropdownAlign::Right
                                                    options=member_role_opts_for(cur_r)
                                                    disabled=Signal::derive(move || {
                                                        busy_row.get().as_deref() == Some(row_key.as_str()) || is_sole_owner
                                                    })
                                                    on_select=Callback::new(move |val: String| {
                                                        let Some(new_role) = AclRole::parse_case_insensitive(&val) else {
                                                            return;
                                                        };
                                                        if new_role == prev_role {
                                                            return;
                                                        }
                                                        let needs_confirm = new_role.is_owner()
                                                            || (is_self && prev_role.is_owner());
                                                        if needs_confirm {
                                                            set_pending_action.set(Some(
                                                                PendingAccessAction::PromoteOrDemoteMember {
                                                                    member: name_role.clone(),
                                                                    new_role,
                                                                    is_self_step_down: is_self && prev_role.is_owner(),
                                                                },
                                                            ));
                                                        } else {
                                                            execute_role_change(name_role.clone(), new_role);
                                                        }
                                                    })
                                                />
                                            }.into_any()
                                        } else {
                                            view! { <span class="role-static">{p.effective_role.as_str()}</span> }.into_any()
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

                <Show when=move || can_share.get() && doc.with(|d| !d.prefix.as_str().is_empty())>
                    <div class="flush-inline-note">
                        {move || format!(
                            "Everybody you share it with also sees its prefix: {}",
                            doc.with(|d| d.prefix.to_string())
                        )}
                    </div>
                </Show>

                <Show when=move || can_share.get()>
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
                            label=Signal::derive(move || member_role.get().as_str().to_string())
                            aria_label="Role for new member"
                            sheet_title="Access role"
                            variant=DropdownVariant::Select
                            size=DropdownSize::Md
                            align=DropdownAlign::Right
                            options=add_member_role_options
                            disabled=Signal::derive(move || busy.get())
                            on_select=Callback::new(move |val: String| {
                                if let Some(role) = AclRole::parse_case_insensitive(&val) {
                                    set_member_role.set(role);
                                }
                            })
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
                <SectionHead title="Shared circles" />

                {move || {
                    let d = doc.get();
                    if d.circles.is_empty() {
                        return view! { <div class="flush-empty">"No circles."</div> }.into_any();
                    }
                    let doc_id = d.id;
                    let doc_space = d.space;
                    let manage = is_owner.get();
                    view! {
                        <div class="flush-list">
                            {d.circles.into_iter().map(|c| {
                                let cname_acc = c.circle.clone();
                                let cname_rm = c.circle.clone();
                                let cur_acc = c.access;
                                let is_home = c.circle.as_str() == doc_space.as_str();
                                let row_key = format!("circle:{}", c.circle);
                                let row_key_rm = row_key.clone();
                                let acc_opts = Signal::derive(move || {
                                    vec![
                                        DropdownOption::new(CircleAccess::Read.as_str(), CircleAccess::Read.as_str())
                                            .hint("Read-only cap")
                                            .checked(cur_acc == CircleAccess::Read),
                                        DropdownOption::new(CircleAccess::Write.as_str(), CircleAccess::Write.as_str())
                                            .hint("Up to write")
                                            .checked(cur_acc == CircleAccess::Write),
                                    ]
                                });
                                let aria_circle = format!("Access cap for circle {}", c.circle);
                                view! {
                                    <div class="flush-row">
                                        <div class="row-main">
                                            <div class="row-title-line">
                                                <span class="row-title">{c.circle.into_inner()}</span>
                                                {is_home.then(|| view! {
                                                    <span class="micro-label">"Home circle"</span>
                                                })}
                                            </div>
                                        </div>
                                        <div class="member-row-controls">
                                            {if manage {
                                                view! {
                                                    <>
                                                        <DropdownMenu
                                                            label=cur_acc.as_str()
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
                                                                let circle = cname_acc.clone();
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
                                                                            let _ = on_flash.try_run(FlashMessage::ok("Updated circle access."));
                                                                            let _ = on_reload_doc.try_run(());
                                                                        }
                                                                        Err(err) => {
                                                                            let out_of_date = err.is_out_of_date();
                                                                            if err.requires_auth_redirect() {
                                                                                let _ = on_auth_err.try_run(err);
                                                                            } else {
                                                                                let _ = on_flash.try_run(FlashMessage::err(err.message));
                                                                                if out_of_date {
                                                                                    let _ = on_reload_doc.try_run(());
                                                                                }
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
                                                view! { <span class="role-static">{cur_acc.as_str()}</span> }.into_any()
                                            }}
                                        </div>
                                    </div>
                                }
                            }).collect_view()}
                        </div>
                    }.into_any()
                }}

                <Show when=move || can_share.get()>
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
                            label=Signal::derive(move || circle_access.get().as_str().to_string())
                            aria_label="Circle access level"
                            sheet_title="Circle access cap"
                            variant=DropdownVariant::Select
                            size=DropdownSize::Md
                            align=DropdownAlign::Right
                            options=add_circle_access_options
                            disabled=Signal::derive(move || busy.get())
                            on_select=Callback::new(move |val: String| {
                                if let Some(acc) = CircleAccess::parse_case_insensitive(&val) {
                                    set_circle_access.set(acc);
                                }
                            })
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

            <AssistantAccess
                api_store=api_store
                doc=doc
                on_navigate=on_navigate
                on_reload_doc=on_reload_doc
                on_flash=on_flash
                on_auth_err=on_auth_err
            />

            {move || confirm_modal_spec.get().map(|spec| {
                let moves = matches!(
                    pending_action.get_untracked(),
                    Some(PendingAccessAction::ConfirmMoveSpace { .. })
                );
                let with_files = moves && doc.with_untracked(|d| !d.files.is_empty());
                also.set(Vec::new());
                view! {
                    <ConfirmModal
                        spec=spec
                        busy=Signal::derive(move || busy.get() || busy_row.get().is_some())
                        on_confirm=confirm_pending_action
                        on_cancel=Callback::new(move |()| set_pending_action.set(None))
                    >
                        {with_files.then(|| view! {
                            <AlsoFiles
                                api_store=api_store
                                document_id=doc.get_untracked().id
                                legend="Move its files too"
                                keep=|found| !found.archived
                                also=also
                                busy=Signal::derive(move || busy.get() || busy_row.get().is_some())
                                on_auth_err=on_auth_err
                            />
                        })}
                    </ConfirmModal>
                }
            })}
            <SharingOfferDialog
                api_store=api_store
                offer=offer
                on_done=on_reload_doc
                on_flash=on_flash
                on_auth_err=on_auth_err
            />
        </div>
    }
}
