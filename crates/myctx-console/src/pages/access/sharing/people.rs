use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::access::AclRole;
use myctx_types::Username;

use crate::pages::access::sharing::change::{AccessChange, ShareTarget};
use crate::pages::access::sharing::model::{EffectivePerson, Pending};
use crate::pages::access::sharing::state::AccessState;
use crate::ui::{
    DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant, SectionHead,
    active_element, try_focus,
};

/// Who has access, also through a circle. An owner shares it with more people here.
#[component]
pub(super) fn AccessPeople(state: AccessState) -> impl IntoView {
    let people_section = NodeRef::<leptos::html::Section>::new();
    Effect::new(move || {
        state.doc.track();
        if !state.changed.get_value() {
            return;
        }
        state.changed.set_value(false);
        request_animation_frame(move || {
            if active_element().is_none()
                && let Some(section) = people_section.try_get_untracked().flatten()
            {
                try_focus(&section);
            }
        });
    });

    view! {
        <section class="section-block" aria-label="People with access" tabindex="-1" node_ref=people_section>
            <SectionHead title="People with access">
                <span class="section-head-state">
                    {move || {
                        if state.merged_people.get().len() <= 1 && state.doc.get().circles.is_empty() {
                            "Private"
                        } else {
                            "Shared"
                        }
                    }}
                </span>
            </SectionHead>

            <div class="flush-list">
                {move || {
                    let manage = state.is_owner.get();
                    let cur_user = state.current_user_store.get_value();
                    let owners = state.owner_count.get();
                    let people = state.merged_people.get();
                    if people.is_empty() {
                        return view! { <div class="flush-empty">"No people."</div> }.into_any();
                    }
                    people
                        .into_iter()
                        .map(|person| view! { <PersonRow state person cur_user=cur_user.clone() manage owners /> })
                        .collect_view()
                        .into_any()
                }}
            </div>

            <Show when=move || {
                state.is_owner.get()
                    && state.owner_count.get() == 1
                    && (state.merged_people.with(|people| people.len() > 1)
                        || state.doc.with(|d| !d.circles.is_empty()))
            }>
                <div class="flush-inline-note">
                    {move || format!(
                        "You are the only owner. To leave or take a lower role, make somebody else an owner first. If nobody needs this {} any more, delete it.",
                        state.noun()
                    )}
                </div>
            </Show>

            <Show when=move || state.can_share.get() && state.doc.with(|d| !d.prefix.as_str().is_empty())>
                <div class="flush-inline-note">
                    {move || format!(
                        "Everybody you share it with also sees its prefix: {}",
                        state.doc.with(|d| d.prefix.to_string())
                    )}
                </div>
            </Show>

            <Show when=move || state.can_share.get()>
                <AddPerson state />
            </Show>
        </section>
    }
}

#[component]
fn PersonRow(
    state: AccessState,
    person: EffectivePerson,
    cur_user: Username,
    /// The reader owns it.
    manage: bool,
    owners: usize,
) -> impl IntoView {
    let uname = person.username;
    let is_self = uname == cur_user;
    let is_direct_owner = person.direct_role == Some(AclRole::Owner);
    let is_sole_owner = is_self && is_direct_owner && owners <= 1;
    let can_leave = is_self && person.direct_role.is_some() && !is_sole_owner;
    // Nobody changes or removes another owner.
    let can_manage = person.direct_role.is_some() && manage && !is_direct_owner;
    let can_change_role = can_manage || (can_leave && is_direct_owner);
    let can_remove = can_manage || can_leave;
    let name_role = uname.clone();
    let name_rm = uname.clone();
    let direct_role = person.direct_role;
    let via_names: Vec<&str> = person.via_circles.iter().map(|(c, _)| c.as_str()).collect();
    let subtitle = match direct_role {
        Some(AclRole::Owner) if owners > 1 && !via_names.is_empty() => {
            format!("Joint owner \u{00B7} Also in {}", via_names.join(", "))
        }
        Some(AclRole::Owner) if owners > 1 => "Joint owner".to_string(),
        Some(AclRole::Owner) if !via_names.is_empty() => {
            format!("Direct owner \u{00B7} Also in {}", via_names.join(", "))
        }
        Some(AclRole::Owner) => "Direct owner".to_string(),
        Some(_) if !via_names.is_empty() => {
            format!("Direct share \u{00B7} Also in {}", via_names.join(", "))
        }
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
                            options=Signal::derive(move || role_options(cur_r))
                            disabled=Signal::derive(move || state.busy.get() || is_sole_owner)
                            on_select=Callback::new(move |val: String| {
                                let Some(new_role) = AclRole::parse_case_insensitive(&val) else {
                                    return;
                                };
                                if new_role == prev_role {
                                    return;
                                }
                                let member = ShareTarget::Member(name_role.clone());
                                state.change_one(AccessChange::SetRole(member, new_role));
                            })
                        />
                    }.into_any()
                } else {
                    view! { <span class="role-static">{person.effective_role.as_str()}</span> }.into_any()
                }}
                {can_remove.then(|| view! {
                    <button
                        type="button"
                        class=if is_self { "btn btn-sm btn-ghost" } else { "btn btn-sm btn-danger" }
                        disabled=move || state.busy.get() || is_sole_owner
                        on:click=move |_| {
                            if is_self {
                                state.change_one(AccessChange::Leave);
                            } else {
                                let member = ShareTarget::Member(name_rm.clone());
                                state.pending.set(Some(Pending::Stop(member)));
                            }
                        }
                    >
                        {move || match (is_self, state.running.with(|now| *now == Some(AccessChange::Leave))) {
                            (true, true) => "Leaving...",
                            (true, false) => "Leave",
                            (false, _) => "Remove",
                        }}
                    </button>
                })}
            </div>
        </div>
    }
}

#[component]
fn AddPerson(state: AccessState) -> impl IntoView {
    let available_users = Memo::new(move |_| {
        let direct: Vec<Username> = state
            .doc
            .get()
            .members
            .into_iter()
            .map(|m| m.member)
            .collect();
        state
            .known_users
            .get()
            .into_iter()
            .filter(|u| !direct.contains(u))
            .collect::<Vec<_>>()
    });
    let available_user_options = Signal::derive(move || {
        let cur = state.member_name.get();
        available_users
            .get()
            .into_iter()
            .map(|u| {
                let checked = cur == u.as_str();
                DropdownOption::new(u.as_str(), u.as_str()).checked(checked)
            })
            .collect::<Vec<_>>()
    });

    view! {
        <form on:submit=move |ev: ev::SubmitEvent| {
            ev.prevent_default();
            state.add_member();
        } class="flush-inline-bar">
            {move || {
                let candidates = available_users.get();
                if !candidates.is_empty() {
                    view! {
                        <div class="invite-grow">
                            <DropdownMenu
                                label=Signal::derive(move || {
                                    let cur = state.member_name.get();
                                    if cur.is_empty() { "Add person...".to_string() } else { cur }
                                })
                                aria_label="Select person to share with"
                                sheet_title="Add person"
                                variant=DropdownVariant::Select
                                size=DropdownSize::Md
                                full_width=true
                                placeholder=Signal::derive(move || state.member_name.get().is_empty())
                                align=DropdownAlign::Left
                                options=available_user_options
                                disabled=state.busy
                                on_select=Callback::new(move |val: String| state.set_member_name.set(val))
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
                            disabled=move || state.busy.get()
                            prop:value=move || state.member_name.get()
                            on:input=move |ev| state.set_member_name.set(event_target_value(&ev))
                        />
                    }.into_any()
                }
            }}
            <DropdownMenu
                label=Signal::derive(move || state.member_role.get().as_str().to_string())
                aria_label="Role for new member"
                sheet_title="Access role"
                variant=DropdownVariant::Select
                size=DropdownSize::Md
                align=DropdownAlign::Right
                options=Signal::derive(move || role_options(state.member_role.get()))
                disabled=state.busy
                on_select=Callback::new(move |val: String| {
                    if let Some(role) = AclRole::parse_case_insensitive(&val) {
                        state.set_member_role.set(role);
                    }
                })
            />
            <button
                type="submit"
                class="btn btn-sm"
                disabled=move || state.busy.get() || state.member_name.get().trim().is_empty()
            >
                {move || state.running.with(|now| match now {
                    Some(AccessChange::Share(ShareTarget::Member(_), _)) => "Adding...",
                    _ => "Add",
                })}
            </button>
        </form>
    }
}

fn role_options(chosen: AclRole) -> Vec<DropdownOption> {
    vec![
        DropdownOption::new(AclRole::Read.as_str(), AclRole::Read.as_str())
            .hint("Read only")
            .checked(chosen == AclRole::Read),
        DropdownOption::new(AclRole::Write.as_str(), AclRole::Write.as_str())
            .hint("Edit content & files")
            .checked(chosen == AclRole::Write),
        DropdownOption::new(AclRole::Owner.as_str(), AclRole::Owner.as_str())
            .hint("Full control")
            .checked(chosen == AclRole::Owner),
    ]
}
