use leptos::prelude::*;

use crate::pages::access::circles::model::{CircleChange, PendingConfirm};
use crate::pages::access::circles::state::{CirclesState, ShownCircle};
use crate::ui::{ConfirmDialogSpec, SectionHead};

/// Leaving a circle, and archiving or restoring it.
#[component]
pub(super) fn DangerZone(state: CirclesState, circle: ShownCircle) -> impl IntoView {
    let cannot_leave = Memo::new(move |_| circle.is_owner.get() && circle.owner_count.get() <= 1);

    view! {
        <section class="section-block" aria-label="Danger zone">
            <SectionHead title="Danger zone" />
            <div class="surface-box danger-box">
                {move || {
                    let cname_action = circle.target_store.try_get_value()?;
                    let self_user = state.current_user_store.try_get_value()?;
                    Some(view! {
                        <div class="list-row">
                            <div class="row-main">
                                <div class="row-title">"Leave circle"</div>
                                <div class="row-sub">
                                    {move || if cannot_leave.get() && circle.is_archived.get() {
                                        "Restore the circle and add another owner before leaving."
                                    } else if cannot_leave.get() {
                                        "Add another owner before leaving."
                                    } else {
                                        "Documents and files that only you own return to your personal space."
                                    }}
                                </div>
                            </div>
                            <button
                                type="button"
                                class="btn btn-sm btn-danger"
                                disabled=move || circle.is_circle_busy.get() || cannot_leave.get()
                                title=move || cannot_leave.get().then_some("Cannot leave as the last owner")
                                on:click=move |_| state.send(
                                    cname_action.clone(),
                                    CircleChange::Leave(self_user.clone()),
                                    None,
                                )
                            >
                                {move || if circle.running_here.with(|now| matches!(now, Some(CircleChange::Leave(_)))) {
                                    "Checking..."
                                } else {
                                    "Leave"
                                }}
                            </button>
                        </div>
                    })
                }}

                {move || circle.is_owner.get().then(|| {
                    let archived = circle.is_archived.get();
                    let cname_restore = circle.target_store.get_value();
                    let cname_archive = circle.target_store.get_value();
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
                                        disabled=move || circle.is_circle_busy.get()
                                        on:click=move |_| state.send(cname_restore.clone(), CircleChange::Restore, None)
                                    >
                                        {move || if circle.running_here.get() == Some(CircleChange::Restore) { "Restoring..." } else { "Restore" }}
                                    </button>
                                }.into_any()
                            } else {
                                view! {
                                    <button
                                        type="button"
                                        class="btn btn-sm btn-danger"
                                        disabled=move || circle.is_circle_busy.get()
                                        on:click=move |_| {
                                            state.open_confirm(PendingConfirm {
                                                spec: ConfirmDialogSpec {
                                                    title: format!("Archive circle \"{cname_archive}\"?"),
                                                    body: "Hides this circle and blocks new shares. Members lose access to what they can open only through it. Owners can restore it anytime.".to_string(),
                                                    confirm_label: "Archive Circle".to_string(),
                                                    danger: true,
                                                },
                                                circle: cname_archive.clone(),
                                                change: CircleChange::Archive,
                                                look: None,
                                            });
                                        }
                                    >
                                        {move || if circle.running_here.get() == Some(CircleChange::Archive) { "Archiving..." } else { "Archive" }}
                                    </button>
                                }.into_any()
                            }}
                        </div>
                    }
                })}
            </div>
        </section>
    }
}
