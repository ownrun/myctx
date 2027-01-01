mod assistants;
mod change;
mod model;
mod offer;
#[cfg(test)]
mod tests;

use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::{AccessChangedResponse, AclRole, CircleAccess, CircleView};
use myctx_console_api::records::{AttachedRecordView, ContentDocumentDetailResponse};
use myctx_types::{CircleName, RecordKind, RecordUuid, Sha256Hex, SpaceName, Username};

use self::assistants::AssistantAccess;
use self::change::{AccessChange, Call, ShareTarget};
pub(crate) use self::change::{LOOK_AGAIN, confirm_spec, not_confirmed};
use self::model::{Pending, merge_effective_people};
pub(crate) use self::offer::{SharingOffer, SharingOfferDialog};
use crate::api::{ApiClientError, ConsoleApi};
use crate::pages::access::change_details::ConfirmDetails;
use crate::pages::records::attachments::{AlsoFiles, shown};
use crate::pages::records::change::Questions;
use crate::routes::{ConsoleRoute, FlashMessage};
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, DropdownAlign, DropdownMenu, DropdownOption,
    DropdownSize, DropdownVariant, FlashError, Icon, IconName, IconSize, SectionHead,
    active_element, try_focus,
};

const fn role_of(access: CircleAccess) -> AclRole {
    match access {
        CircleAccess::Read => AclRole::Read,
        CircleAccess::Write => AclRole::Write,
    }
}

/// Who can see a document or file, and which assistants can open it.
#[component]
pub fn AccessPanel(
    api: ConsoleApi,
    doc: Signal<ContentDocumentDetailResponse>,
    current_username: Username,
    allowed_spaces: Signal<Vec<SpaceName>>,
    on_navigate: Callback<ConsoleRoute>,
    on_reload_doc: Callback<()>,
    /// The person lost the record, so the page has to forget it.
    on_lost: Callback<()>,
    /// Lists show something else now.
    on_changed: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let current_user_store = StoredValue::new(current_username);

    let (known_users, set_known_users) = signal(Vec::<Username>::new());
    let (all_circles, set_all_circles) = signal(Vec::<CircleView>::new());
    let (target_space, set_target_space) = signal(Option::<SpaceName>::None);
    let (panel_error, set_panel_error) = signal(Option::<String>::None);
    let last_space_doc_key = StoredValue::new_local(Option::<(RecordUuid, SpaceName)>::None);
    let (member_name, set_member_name) = signal(String::new());
    let (member_role, set_member_role) = signal(AclRole::Read);
    let (circle_name, set_circle_name) = signal(String::new());
    let (circle_access, set_circle_access) = signal(CircleAccess::Write);
    // One at a time, because each changes who else can do what.
    let running = RwSignal::new(Option::<AccessChange>::None);
    let questions = Questions::of_page();
    questions.add(move || running.with(Option::is_some));
    let busy = Signal::derive(move || questions.any());
    let pending = RwSignal::new(Option::<Pending>::None);
    let offer = RwSignal::new(Option::<SharingOffer>::None);
    // The files that move with the document.
    let also = RwSignal::new(Vec::<AttachedRecordView>::new());
    let noun = move || doc.with(|d| d.kind.as_str());
    // A change can take away the control that has the focus, but only when the page shows its result.
    let people_section = NodeRef::<leptos::html::Section>::new();
    let changed = StoredValue::new(false);
    Effect::new(move || {
        doc.track();
        if !changed.get_value() {
            return;
        }
        changed.set_value(false);
        request_animation_frame(move || {
            if active_element().is_none()
                && let Some(section) = people_section.try_get_untracked().flatten()
            {
                try_focus(&section);
            }
        });
    });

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

    let finished = move |change: AccessChange,
                         answer: AccessChangedResponse,
                         open: (RecordUuid, RecordKind),
                         here: bool| {
        let AccessChangedResponse {
            records,
            files_left_out,
            ..
        } = answer;
        let (id, kind) = open;
        let done = match &change {
            AccessChange::Share(ShareTarget::Member(_), _) => "Member added.".to_string(),
            AccessChange::Share(ShareTarget::Circle(_), _) => "Circle linked.".to_string(),
            AccessChange::SetRole(ShareTarget::Member(_), _) => "Updated member role.".to_string(),
            AccessChange::SetRole(ShareTarget::Circle(_), _) => {
                "Updated circle access.".to_string()
            }
            AccessChange::Stop(ShareTarget::Member(_)) => "Removed member.".to_string(),
            AccessChange::Stop(ShareTarget::Circle(_)) => "Unlinked circle.".to_string(),
            AccessChange::Leave => "You left.".to_string(),
            AccessChange::Move(_) => format!("Moved {} to new space.", kind.as_str()),
        };
        let _ = on_flash.try_run(FlashMessage::ok(done));
        let _ = on_changed.try_run(());
        if records
            .iter()
            .any(|record| record.id == id && record.revision.is_none())
        {
            let _ = on_lost.try_run(());
            return;
        }
        let _ = changed.try_set_value(true);
        let _ = on_reload_doc.try_run(());
        if !here {
            return;
        }
        match change {
            AccessChange::Share(with, _) => {
                offer.set(SharingOffer::share_files(&with, files_left_out));
                match with {
                    ShareTarget::Member(_) => {
                        set_member_name.set(String::new());
                        set_member_role.set(AclRole::Read);
                    }
                    ShareTarget::Circle(_) => {
                        set_circle_name.set(String::new());
                        set_circle_access.set(CircleAccess::Write);
                    }
                }
            }
            AccessChange::Stop(with) => offer.set(SharingOffer::stop_files(&with, files_left_out)),
            _ => {}
        }
    };

    // The first time without `seen`. If the server asks something, the person sees it and confirms it.
    let send = move |call: Call, seen: Option<Sha256Hex>| {
        if busy.get_untracked() {
            return;
        }
        let (Some(client), Some(alive_tok)) = (api_store.try_get_value(), alive.token()) else {
            return;
        };
        running.set(Some(call.change.clone()));
        set_panel_error.set(None);
        let confirmed = seen.is_some();
        let open = doc.with_untracked(|d| (d.id, d.kind));
        spawn_local(async move {
            let res = call.clone().send(&client, seen).await;
            // Who left the panel still learns what came of it, and the page and the lists show it.
            let here = alive_tok.load(Ordering::Acquire);
            if here {
                running.set(None);
                pending.set(None);
            }
            let err = match res {
                Ok(answer) => return finished(call.change, answer, open, here),
                Err(err) => err,
            };
            if let Some(look) = err.to_confirm() {
                if !here {
                    let _ = on_flash.try_run(FlashMessage::err(not_confirmed(&look)));
                    return;
                }
                if confirmed {
                    let _ = on_flash.try_run(FlashMessage::err(LOOK_AGAIN));
                }
                pending.set(Some(Pending::Confirm(call, Box::new(look))));
                return;
            }
            if err.requires_auth_redirect() {
                let _ = on_auth_err.try_run(err);
                return;
            }
            let out_of_date = err.is_out_of_date() || err.ambiguous;
            if here && matches!(call.change, AccessChange::Move(_)) {
                set_panel_error.set(Some(err.message));
            } else {
                let _ = on_flash.try_run(FlashMessage::err(err.message));
            }
            if out_of_date {
                let _ = on_changed.try_run(());
                let _ = on_reload_doc.try_run(());
            }
        });
    };
    let change_one = move |change: AccessChange| {
        send(Call::new(change, vec![doc.with_untracked(|d| d.id)]), None);
    };
    let move_all = move |space: SpaceName, revision: i32, files: &[AttachedRecordView]| {
        let (ids, expected_revisions) = shown((doc.with_untracked(|d| d.id), revision), files);
        let call = Call {
            change: AccessChange::Move(space),
            ids,
            expected_revisions,
        };
        send(call, None);
    };

    let move_space = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_share.get_untracked() {
            return;
        }
        let Some(space) = target_space.get_untracked() else {
            return;
        };
        let doc_now = doc.get_untracked();
        let revision = doc_now.revision;
        if space == doc_now.space {
            set_panel_error.set(Some(format!(
                "This {} is already in that space.",
                doc_now.kind.as_str()
            )));
        } else if doc_now.files.is_empty() {
            move_all(space, revision, &[]);
        } else {
            pending.set(Some(Pending::MoveWithFiles { space, revision }));
        }
    };

    let add_member = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_share.get_untracked() {
            return;
        }
        match Username::parse_normalized(&member_name.get_untracked()) {
            Ok(member) => change_one(AccessChange::Share(
                ShareTarget::Member(member),
                member_role.get_untracked(),
            )),
            Err(err) => {
                let _ = on_flash.try_run(FlashMessage::err(err.to_string()));
            }
        }
    };

    let link_circle = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        if !can_share.get_untracked() {
            return;
        }
        match CircleName::try_new(circle_name.get_untracked()) {
            Ok(circle) => change_one(AccessChange::Share(
                ShareTarget::Circle(circle),
                role_of(circle_access.get_untracked()),
            )),
            Err(err) => {
                let _ = on_flash.try_run(FlashMessage::err(err.to_string()));
            }
        }
    };

    let confirm_pending = Callback::new(move |()| match pending.get_untracked() {
        Some(Pending::MoveWithFiles { space, revision }) => {
            also.with_untracked(|files| move_all(space, revision, files));
        }
        Some(Pending::Stop(with)) => change_one(AccessChange::Stop(with)),
        Some(Pending::Confirm(call, look)) => send(call, look.change.seen),
        None => {}
    });

    let dialog = move |asked: &Pending| match asked {
        Pending::MoveWithFiles { space, .. } => {
            let noun = doc.with_untracked(|d| d.kind.as_str());
            let own = current_user_store.with_value(|me| space.as_str() == me.as_str());
            let files = "Its files stay where they are, unless you tick them.";
            ConfirmDialogSpec {
                title: format!("Move {noun} to \"{space}\"?"),
                body: if own {
                    files.to_string()
                } else {
                    format!("Members of \"{space}\" will be able to read this {noun}. {files}")
                },
                confirm_label: "Move".to_string(),
                danger: false,
            }
        }
        Pending::Stop(ShareTarget::Member(member)) => ConfirmDialogSpec {
            title: format!("Remove {member}'s direct access?"),
            body: format!("{member} will lose direct access."),
            confirm_label: "Remove".to_string(),
            danger: true,
        },
        Pending::Stop(ShareTarget::Circle(circle)) => ConfirmDialogSpec {
            title: format!("Unlink circle \"{circle}\"?"),
            body: format!("Members with access only via \"{circle}\" will lose access."),
            confirm_label: "Unlink".to_string(),
            danger: true,
        },
        Pending::Confirm(call, look) => {
            let label = match call.change {
                AccessChange::Share(..) => "Share",
                AccessChange::SetRole(..) => "Change role",
                AccessChange::Stop(_) => "Stop sharing",
                AccessChange::Leave => "Leave",
                AccessChange::Move(_) => "Move",
            };
            confirm_spec(look, label)
        }
    };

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
                let hint = if c.joint_ownership {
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
                if c.joint_ownership {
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
                                    disabled=busy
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
                                    {move || running.with(|now| match now {
                                        Some(AccessChange::Move(_)) => "Moving...",
                                        _ => "Move",
                                    })}
                                </button>
                            </form>
                        </Show>
                    </div>
                </div>
            </section>

            <section class="section-block" aria-label="People with access" tabindex="-1" node_ref=people_section>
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
                            let can_leave = is_self && p.direct_role.is_some() && !is_sole_owner;
                            // Nobody changes or removes another owner.
                            let can_manage = p.direct_role.is_some() && manage && !is_direct_owner;
                            let can_change_role = can_manage || (can_leave && is_direct_owner);
                            let can_remove = can_manage || can_leave;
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
                                                    disabled=Signal::derive(move || busy.get() || is_sole_owner)
                                                    on_select=Callback::new(move |val: String| {
                                                        let Some(new_role) = AclRole::parse_case_insensitive(&val) else {
                                                            return;
                                                        };
                                                        if new_role == prev_role {
                                                            return;
                                                        }
                                                        let member = ShareTarget::Member(name_role.clone());
                                                        change_one(AccessChange::SetRole(member, new_role));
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
                                                disabled=move || busy.get() || is_sole_owner
                                                on:click=move |_| {
                                                    if is_self {
                                                        change_one(AccessChange::Leave);
                                                    } else {
                                                        let member = ShareTarget::Member(name_rm.clone());
                                                        pending.set(Some(Pending::Stop(member)));
                                                    }
                                                }
                                            >
                                                {move || match (is_self, running.with(|now| *now == Some(AccessChange::Leave))) {
                                                    (true, true) => "Leaving...",
                                                    (true, false) => "Leave",
                                                    (false, _) => "Remove",
                                                }}
                                            </button>
                                        })}
                                    </div>
                                </div>
                            }
                        }).collect_view().into_any()
                    }}
                </div>

                <Show when=move || {
                    is_owner.get()
                        && owner_count.get() == 1
                        && (merged_people.with(|people| people.len() > 1)
                            || doc.with(|d| !d.circles.is_empty()))
                }>
                    <div class="flush-inline-note">
                        {move || format!(
                            "You are the only owner. To leave or take a lower role, make somebody else an owner first. If nobody needs this {} any more, delete it.",
                            noun()
                        )}
                    </div>
                </Show>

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
                                            disabled=busy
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
                            disabled=busy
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
                            {move || running.with(|now| match now {
                                Some(AccessChange::Share(ShareTarget::Member(_), _)) => "Adding...",
                                _ => "Add",
                            })}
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
                    let doc_space = d.space;
                    let manage = is_owner.get();
                    view! {
                        <div class="flush-list">
                            {d.circles.into_iter().map(|c| {
                                // An owner of a circle in use can take out what others put in.
                                let owns_circle = all_circles.with(|all| all.iter().any(|circle| {
                                    circle.name == c.circle && circle.my_role.is_owner() && circle.archived_at.is_none()
                                }));
                                let cname_acc = c.circle.clone();
                                let cname_rm = c.circle.clone();
                                let stop = AccessChange::Stop(ShareTarget::Circle(c.circle.clone()));
                                let cur_acc = c.access;
                                let is_home = c.circle.as_str() == doc_space.as_str();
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
                                                    <DropdownMenu
                                                        label=cur_acc.as_str()
                                                        aria_label=aria_circle
                                                        variant=DropdownVariant::Select
                                                        size=DropdownSize::Sm
                                                        align=DropdownAlign::Right
                                                        options=acc_opts
                                                        disabled=busy
                                                        on_select=Callback::new(move |val: String| {
                                                            let Some(access) = CircleAccess::parse_case_insensitive(&val) else {
                                                                return;
                                                            };
                                                            let circle = ShareTarget::Circle(cname_acc.clone());
                                                            change_one(AccessChange::SetRole(circle, role_of(access)));
                                                        })
                                                    />
                                                }.into_any()
                                            } else {
                                                view! { <span class="role-static">{cur_acc.as_str()}</span> }.into_any()
                                            }}
                                            {(manage || owns_circle).then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm btn-danger"
                                                    disabled=busy
                                                    on:click=move |_| {
                                                        let circle = ShareTarget::Circle(cname_rm.clone());
                                                        if manage {
                                                            pending.set(Some(Pending::Stop(circle)));
                                                        } else {
                                                            // The server always asks who does not own the record.
                                                            change_one(AccessChange::Stop(circle));
                                                        }
                                                    }
                                                >
                                                    {move || if running.with(|now| now.as_ref() == Some(&stop)) {
                                                        "Checking..."
                                                    } else {
                                                        "Unlink"
                                                    }}
                                                </button>
                                            })}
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
                                            disabled=busy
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
                            disabled=busy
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
                            {move || running.with(|now| match now {
                                Some(AccessChange::Share(ShareTarget::Circle(_), _)) => "Linking...",
                                _ => "Link",
                            })}
                        </button>
                    </form>
                </Show>
            </section>

            <AssistantAccess
                api_store=api_store
                doc=doc
                busy=busy
                on_navigate=on_navigate
                on_reload_doc=on_reload_doc
                on_flash=on_flash
                on_auth_err=on_auth_err
            />

            {move || pending.get().map(|asked| {
                let with_files = matches!(asked, Pending::MoveWithFiles { .. });
                also.set(Vec::new());
                let spec = dialog(&asked);
                let look = match asked {
                    Pending::Confirm(_, look) => Some(look),
                    _ => None,
                };
                view! {
                    <ConfirmModal
                        spec=spec
                        busy=busy
                        on_confirm=confirm_pending
                        on_cancel=Callback::new(move |()| pending.set(None))
                    >
                        {with_files.then(|| view! {
                            <AlsoFiles
                                api_store=api_store
                                document_id=doc.get_untracked().id
                                legend="Move its files too"
                                keep=|found| !found.archived
                                also=also
                                busy=busy
                                on_auth_err=on_auth_err
                            />
                        })}
                        {look.map(|look| view! { <ConfirmDetails look=*look /> })}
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
