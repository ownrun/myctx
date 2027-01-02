use leptos::prelude::*;
use myctx_console_api::access::AclRole;
use myctx_types::Username;

use crate::pages::access::circles::model::{
    CircleSelection, available_invitees, hydration_key_for_circle, reconcile_invitee_selection,
};
use crate::pages::access::circles::state::CirclesState;
use crate::routes::CircleRouteTarget;

/// Loads the circles, and keeps the forms in step with the circle that the address names.
pub(super) fn install_circles_effects(
    state: CirclesState,
    target: Signal<Option<CircleRouteTarget>>,
) {
    // Reset local transient state whenever the URL-selected circle target changes (including Back/Forward).
    let last_target = StoredValue::new(target.get_untracked());
    Effect::new(move || {
        let cur = target.get();
        let changed = last_target.try_get_value().is_none_or(|prev| prev != cur);
        if changed {
            last_target.set_value(cur);
            state.selection_gen.bump();
            let _ = state.set_confirm_modal.try_set(None);
            let _ = state.set_settings_error.try_set(None);
            let _ = state.set_member_error.try_set(None);
            let _ = state.set_create_error.try_set(None);
            let _ = state.set_invite_member.try_set(String::new());
            let _ = state.set_invite_role.try_set(AclRole::Write);
        }
    });

    Effect::new(move || {
        let with_archived = state.coordinator.include_archived.get();
        let _rev = state.coordinator.invalidation_rev.get();
        state.load_circles(with_archived);
    });

    let last_hydrated_key = StoredValue::new(String::new());
    Effect::new(move || {
        let key = state
            .selected_circle
            .get()
            .map_or_else(String::new, |c| hydration_key_for_circle(&c));
        let changed = last_hydrated_key
            .try_get_value()
            .is_none_or(|prev| prev != key);
        if changed {
            last_hydrated_key.set_value(key);
            if let Some(c) = state.selected_circle.get_untracked() {
                state.set_edit_desc.set(c.description);
                state.set_edit_joint_ownership.set(c.joint_ownership);
                state.set_settings_error.set(None);
            }
        }
    });

    on_cleanup(move || {
        let _ = state.on_unsaved.try_run(false);
    });

    Effect::new(move || {
        let dirty = match state.selection.get() {
            CircleSelection::Creating => {
                !state.create_name.get().trim().is_empty()
                    || !state.create_desc.get().trim().is_empty()
                    || state.create_joint_ownership.get()
            }
            CircleSelection::Detail(_) => state.selected_circle.with(|opt| {
                opt.as_ref().is_some_and(|c| {
                    c.my_role.is_owner()
                        && c.archived_at.is_none()
                        && (state.edit_desc.get().trim() != c.description.trim()
                            || state.edit_joint_ownership.get() != c.joint_ownership)
                })
            }),
            CircleSelection::List => false,
        };
        let _ = state.on_unsaved.try_run(dirty);
    });

    Effect::new(move || {
        let Some(circle) = state.selected_circle.get() else {
            return;
        };
        let known_users: Vec<Username> = state
            .coordinator
            .list_data
            .get()
            .map(|d| d.known_users)
            .unwrap_or_default();
        let available = available_invitees(&circle, &known_users);
        let current = state.invite_member.get_untracked();
        let reconciled = reconcile_invitee_selection(&current, &available, &known_users);
        if reconciled != current {
            state.set_invite_member.set(reconciled);
        }
    });
}
