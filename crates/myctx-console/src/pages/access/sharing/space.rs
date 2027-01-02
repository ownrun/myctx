use leptos::ev;
use leptos::prelude::*;
use myctx_types::SpaceName;

use crate::pages::access::sharing::change::AccessChange;
use crate::pages::access::sharing::state::AccessState;
use crate::ui::{
    DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant, Icon, IconName,
    IconSize, SectionHead,
};

/// In which space a document or file is. Its owner moves it here.
#[component]
pub(super) fn AccessSpace(
    state: AccessState,
    allowed_spaces: Signal<Vec<SpaceName>>,
) -> impl IntoView {
    let space_move_options = Signal::derive(move || {
        let cur = state.doc.get().space;
        let me = state.current_user_store.get_value();
        let circles_list = state.all_circles.get();
        let _ = allowed_spaces.get();
        let cur_target = state.target_space.get();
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

    view! {
        <section class="section-block" aria-label="Space">
            <SectionHead title="Space" />
            <div class="flush-list">
                <div class="flush-row access-space-row">
                    <div class="row-main">
                        <div class="row-title-line">
                            <span class="row-cue" aria-hidden="true">
                                {move || {
                                    let is_personal = state.current_user_store.with_value(|me| {
                                        state.doc.get().space.as_str() == me.as_str()
                                    });
                                    view! {
                                        <Icon
                                            name=if is_personal { IconName::User } else { IconName::Users }
                                            size=IconSize::Sm
                                        />
                                    }
                                }}
                            </span>
                            <span class="row-title"><code>{move || state.doc.get().space.into_inner()}</code></span>
                        </div>
                        <Show when=move || state.can_share.get()>
                            <div class="access-space-desc">
                                "If you move it, people in the new space see it only from its current version on. It keeps its prefix."
                            </div>
                        </Show>
                    </div>

                    <Show when=move || state.can_share.get()>
                        <form on:submit=move |ev: ev::SubmitEvent| {
                            ev.prevent_default();
                            state.move_space();
                        } class="access-space-controls">
                            <DropdownMenu
                                label=Signal::derive(move || {
                                    state.target_space
                                        .get()
                                        .unwrap_or_else(|| state.doc.get().space)
                                        .into_inner()
                                })
                                aria_label="Move to space"
                                sheet_title="Move to space"
                                variant=DropdownVariant::Select
                                size=DropdownSize::Sm
                                align=DropdownAlign::Right
                                options=space_move_options
                                disabled=state.busy
                                on_select=Callback::new(move |val: String| {
                                    if let Ok(sp) = SpaceName::try_new(val) {
                                        state.set_target_space.set(Some(sp));
                                    }
                                })
                            />
                            <button
                                type="submit"
                                class="btn btn-sm"
                                disabled=move || {
                                    let t = state.target_space.get();
                                    state.busy.get()
                                        || t.as_ref().is_none_or(|sp| *sp == state.doc.get().space)
                                }
                            >
                                {move || state.running.with(|now| match now {
                                    Some(AccessChange::Move(_)) => "Moving...",
                                    _ => "Move",
                                })}
                            </button>
                        </form>
                    </Show>
                </div>
            </div>
        </section>
    }
}
