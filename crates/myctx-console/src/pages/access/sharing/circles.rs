use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::access::{CircleAccess, DocumentCircleView};
use myctx_types::CircleName;

use crate::pages::access::sharing::change::{AccessChange, ShareTarget};
use crate::pages::access::sharing::model::{Pending, role_of};
use crate::pages::access::sharing::state::AccessState;
use crate::ui::{
    DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant, SectionHead,
};

/// The circles that can open it. An owner links more of them here.
#[component]
pub(super) fn AccessCircles(state: AccessState) -> impl IntoView {
    view! {
        <section class="section-block" aria-label="Shared circles">
            <SectionHead title="Shared circles" />

            {move || {
                let d = state.doc.get();
                if d.circles.is_empty() {
                    return view! { <div class="flush-empty">"No circles."</div> }.into_any();
                }
                let doc_space = d.space;
                let manage = state.is_owner.get();
                view! {
                    <div class="flush-list">
                        {d.circles.into_iter().map(|c| {
                            // An owner of a circle in use can take out what others put in.
                            let owns_circle = state.all_circles.with(|all| all.iter().any(|circle| {
                                circle.name == c.circle && circle.my_role.is_owner() && circle.archived_at.is_none()
                            }));
                            let is_home = c.circle.as_str() == doc_space.as_str();
                            view! { <CircleRow state linked=c manage owns_circle is_home /> }
                        }).collect_view()}
                    </div>
                }.into_any()
            }}

            <Show when=move || state.can_share.get()>
                <LinkCircle state />
            </Show>
        </section>
    }
}

#[component]
fn CircleRow(
    state: AccessState,
    linked: DocumentCircleView,
    manage: bool,
    owns_circle: bool,
    is_home: bool,
) -> impl IntoView {
    let cname_acc = linked.circle.clone();
    let cname_rm = linked.circle.clone();
    let stop = AccessChange::Stop(ShareTarget::Circle(linked.circle.clone()));
    let cur_acc = linked.access;
    let aria_circle = format!("Access cap for circle {}", linked.circle);
    view! {
        <div class="flush-row">
            <div class="row-main">
                <div class="row-title-line">
                    <span class="row-title">{linked.circle.into_inner()}</span>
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
                            options=Signal::derive(move || access_options(cur_acc))
                            disabled=state.busy
                            on_select=Callback::new(move |val: String| {
                                let Some(access) = CircleAccess::parse_case_insensitive(&val) else {
                                    return;
                                };
                                let circle = ShareTarget::Circle(cname_acc.clone());
                                state.change_one(AccessChange::SetRole(circle, role_of(access)));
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
                        disabled=state.busy
                        on:click=move |_| {
                            let circle = ShareTarget::Circle(cname_rm.clone());
                            if manage {
                                state.pending.set(Some(Pending::Stop(circle)));
                            } else {
                                // The server always asks who does not own the record.
                                state.change_one(AccessChange::Stop(circle));
                            }
                        }
                    >
                        {move || if state.running.with(|now| now.as_ref() == Some(&stop)) {
                            "Checking..."
                        } else {
                            "Unlink"
                        }}
                    </button>
                })}
            </div>
        </div>
    }
}

#[component]
fn LinkCircle(state: AccessState) -> impl IntoView {
    let available_circles = Memo::new(move |_| {
        let linked: Vec<CircleName> = state
            .doc
            .get()
            .circles
            .into_iter()
            .map(|c| c.circle)
            .collect();
        state
            .all_circles
            .get()
            .into_iter()
            .filter(|c| c.archived_at.is_none() && !linked.contains(&c.name))
            .collect::<Vec<_>>()
    });
    let available_circle_options = Signal::derive(move || {
        let cur = state.circle_name.get();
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
        <form on:submit=move |ev: ev::SubmitEvent| {
            ev.prevent_default();
            state.link_circle();
        } class="flush-inline-bar">
            {move || {
                let circles = available_circles.get();
                if !circles.is_empty() {
                    view! {
                        <div class="invite-grow">
                            <DropdownMenu
                                label=Signal::derive(move || {
                                    let cur = state.circle_name.get();
                                    if cur.is_empty() { "Link circle...".to_string() } else { cur }
                                })
                                aria_label="Select circle to link"
                                sheet_title="Link circle"
                                variant=DropdownVariant::Select
                                size=DropdownSize::Md
                                full_width=true
                                placeholder=Signal::derive(move || state.circle_name.get().is_empty())
                                align=DropdownAlign::Left
                                options=available_circle_options
                                disabled=state.busy
                                on_select=Callback::new(move |val: String| state.set_circle_name.set(val))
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
                            disabled=move || state.busy.get()
                            prop:value=move || state.circle_name.get()
                            on:input=move |ev| state.set_circle_name.set(event_target_value(&ev))
                        />
                    }.into_any()
                }
            }}
            <DropdownMenu
                label=Signal::derive(move || state.circle_access.get().as_str().to_string())
                aria_label="Circle access level"
                sheet_title="Circle access cap"
                variant=DropdownVariant::Select
                size=DropdownSize::Md
                align=DropdownAlign::Right
                options=Signal::derive(move || access_options(state.circle_access.get()))
                disabled=state.busy
                on_select=Callback::new(move |val: String| {
                    if let Some(acc) = CircleAccess::parse_case_insensitive(&val) {
                        state.set_circle_access.set(acc);
                    }
                })
            />
            <button
                type="submit"
                class="btn btn-sm"
                disabled=move || state.busy.get() || state.circle_name.get().trim().is_empty()
            >
                {move || state.running.with(|now| match now {
                    Some(AccessChange::Share(ShareTarget::Circle(_), _)) => "Linking...",
                    _ => "Link",
                })}
            </button>
        </form>
    }
}

fn access_options(chosen: CircleAccess) -> Vec<DropdownOption> {
    vec![
        DropdownOption::new(CircleAccess::Read.as_str(), CircleAccess::Read.as_str())
            .hint("Read-only cap")
            .checked(chosen == CircleAccess::Read),
        DropdownOption::new(CircleAccess::Write.as_str(), CircleAccess::Write.as_str())
            .hint("Up to write")
            .checked(chosen == CircleAccess::Write),
    ]
}
