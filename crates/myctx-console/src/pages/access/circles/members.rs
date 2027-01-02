use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::access::{AclRole, CircleMemberView};
use myctx_types::{SpaceName, Username};

use crate::components::RouteLink;
use crate::pages::access::circles::model::{
    CircleChange, available_invitees, circle_role_options, member_controls, member_subtitle,
    self_step_down_options,
};
use crate::pages::access::circles::state::{CirclesState, ShownCircle};
use crate::routes::ConsoleRoute;
use crate::ui::{
    DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant, SectionHead,
};

/// Who is in a circle. An owner changes it here.
#[component]
pub(super) fn CircleMembers(state: CirclesState, circle: ShownCircle) -> impl IntoView {
    let members_list = Memo::new(move |_| {
        state
            .selected_circle
            .with(|c| c.as_ref().map(|c| c.members.clone()).unwrap_or_default())
    });

    view! {
        <section class="section-block" aria-label="Circle members">
            <SectionHead title="Members" />
            <div class="surface-box">
                <For
                    each=move || members_list.get()
                    key=|m| (m.member.clone(), m.role)
                    children=move |member| view! { <MemberRow state circle member /> }
                />

                {move || circle.can_edit_settings.get().then(|| view! { <InviteForm state circle /> })}
            </div>
        </section>
    }
}

#[component]
fn MemberRow(state: CirclesState, circle: ShownCircle, member: CircleMemberView) -> impl IntoView {
    let (is_self, subtitle) = state
        .current_user_store
        .try_with_value(|me| (member.member == *me, member_subtitle(&member, me)))
        .unwrap_or((false, None));
    let member_name = member.member.clone();
    let member_store = StoredValue::new(member.member);
    let role_store = StoredValue::new(member.role);
    let saves_role = Signal::derive(move || {
        circle.running_here.with(|change| {
            matches!(
                change,
                Some(CircleChange::SetRole(member, _))
                    if member_store.with_value(|this| this == member)
            )
        })
    });
    let role_label = move |now: AclRole| {
        Signal::derive(move || {
            if saves_role.get() {
                "Saving...".to_string()
            } else {
                now.to_string()
            }
        })
    };
    let row_controls = Memo::new(move |_| {
        role_store.with_value(|&r| {
            member_controls(
                circle.is_owner.get(),
                circle.is_archived.get(),
                circle.owner_count.get(),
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
                                on_navigate=state.on_navigate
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
                        let cname_role = circle.target_store.get_value();
                        let aria = format!("Role for {member_for_role}");
                        let sheet = format!("Role for {member_for_role}");
                        view! {
                            <DropdownMenu
                                label=role_label(current_role)
                                aria_label=aria
                                sheet_title=sheet
                                variant=DropdownVariant::Select
                                size=DropdownSize::Sm
                                align=DropdownAlign::Right
                                options=role_opts
                                disabled=circle.is_circle_busy
                                busy=saves_role
                                on_select=Callback::new(move |val: String| {
                                    let Some(next_role) = AclRole::parse_case_insensitive(&val) else {
                                        return;
                                    };
                                    if next_role == role_cur {
                                        return;
                                    }
                                    state.send(
                                        cname_role.clone(),
                                        CircleChange::SetRole(member_for_role.clone(), next_role),
                                        None,
                                    );
                                })
                            />
                        }.into_any()
                    } else if controls.can_self_step_down {
                        let step_opts = self_step_down_options();
                        let member_for_step = member_store.get_value();
                        let cname_step = circle.target_store.get_value();
                        view! {
                            <DropdownMenu
                                label=role_label(AclRole::Owner)
                                aria_label="Step down from owner role".to_string()
                                sheet_title="Step down from owner".to_string()
                                variant=DropdownVariant::Select
                                size=DropdownSize::Sm
                                align=DropdownAlign::Right
                                options=step_opts
                                disabled=circle.is_circle_busy
                                busy=saves_role
                                on_select=Callback::new(move |val: String| {
                                    let Some(next_role) = AclRole::parse_case_insensitive(&val) else {
                                        return;
                                    };
                                    if next_role.is_owner() {
                                        return;
                                    }
                                    state.send(
                                        cname_step.clone(),
                                        CircleChange::SetRole(member_for_step.clone(), next_role),
                                        None,
                                    );
                                })
                            />
                        }.into_any()
                    } else {
                        view! { <span class="role-static">{current_role.as_str()}</span> }.into_any()
                    }
                }}

                {move || row_controls.get().can_remove.then(|| {
                    let change = CircleChange::Remove(member_store.get_value());
                    let asked = change.clone();
                    let cname_remove = circle.target_store.get_value();
                    view! {
                        <button
                            type="button"
                            class="btn btn-sm btn-danger"
                            disabled=move || circle.is_circle_busy.get()
                            on:click=move |_| state.send(cname_remove.clone(), change.clone(), None)
                        >
                            {move || if circle.running_here.with(|now| now.as_ref() == Some(&asked)) {
                                "Checking..."
                            } else {
                                "Remove"
                            }}
                        </button>
                    }
                })}
            </div>
        </div>
    }
}

#[component]
fn InviteForm(state: CirclesState, circle: ShownCircle) -> impl IntoView {
    let invitees_memo = Memo::new(move |_| {
        let known_users: Vec<Username> = state
            .coordinator
            .list_data
            .get()
            .map(|d| d.known_users)
            .unwrap_or_default();
        state.selected_circle.with(|opt| {
            opt.as_ref()
                .map(|c| available_invitees(c, &known_users))
                .unwrap_or_default()
        })
    });
    let has_invitees = Memo::new(move |_| !invitees_memo.get().is_empty());
    let invitee_opts = Signal::derive(move || {
        let cur = state.invite_member.get();
        invitees_memo
            .get()
            .iter()
            .map(|u| DropdownOption::new(u.as_str(), u.as_str()).checked(cur == u.as_str()))
            .collect::<Vec<_>>()
    });
    let invitee_label = Signal::derive(move || {
        let cur = state.invite_member.get();
        if cur.is_empty() {
            "Invite member...".to_string()
        } else {
            cur
        }
    });
    let invite_role_opts = Signal::derive(move || circle_role_options(state.invite_role.get()));
    view! {
        <form class="invite-inline-row" on:submit=move |ev: ev::SubmitEvent| {
            ev.prevent_default();
            state.send_invite();
        }>
            <Show
                when=move || has_invitees.get()
                fallback=move || view! {
                    <input
                        type="text"
                        class="invite-text-input invite-grow"
                        aria-label="Username to invite"
                        placeholder="Username to invite..."
                        maxlength="63"
                        disabled=move || circle.is_circle_busy.get()
                        prop:value=move || state.invite_member.get()
                        on:input=move |ev| state.set_invite_member.set(event_target_value(&ev))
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
                        placeholder=Signal::derive(move || state.invite_member.get().is_empty())
                        align=DropdownAlign::Left
                        options=invitee_opts
                        disabled=circle.is_circle_busy
                        on_select=Callback::new(move |val: String| {
                            state.set_invite_member.set(val);
                        })
                    />
                </div>
            </Show>

            <DropdownMenu
                label=Signal::derive(move || state.invite_role.get().as_str().to_string())
                aria_label="Role for invited member".to_string()
                sheet_title="Member role".to_string()
                variant=DropdownVariant::Select
                size=DropdownSize::Md
                align=DropdownAlign::Right
                options=invite_role_opts
                disabled=circle.is_circle_busy
                on_select=Callback::new(move |val: String| {
                    if let Some(role) = AclRole::parse_case_insensitive(&val) {
                        state.set_invite_role.set(role);
                    }
                })
            />

            <button
                type="submit"
                class="btn btn-primary btn-sm"
                disabled=move || circle.is_circle_busy.get() || state.invite_member.get().trim().is_empty()
            >
                {move || if circle.running_here.with(|now| matches!(now, Some(CircleChange::Invite(..)))) { "Adding..." } else { "Invite" }}
            </button>
        </form>
    }
}
