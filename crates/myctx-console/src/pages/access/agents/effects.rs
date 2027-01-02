use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;

use crate::pages::access::agents::model::{is_agent_connected, next_deadline_delay};
use crate::pages::access::agents::state::AgentsState;
use crate::ui::TimerSlot;

/// Loads the assistants, and again when the person comes back or chooses another one.
pub(super) fn install_agents_effects(state: AgentsState) {
    on_cleanup(move || {
        let _ = state.on_unsaved.try_run(false);
    });

    Effect::new(move || {
        let edit_dirty = state
            .edit_snapshot
            .get()
            .is_some_and(|snap| state.edited_selection().differs(&snap.initial));
        let rename_dirty = state.renaming.get()
            && state.rename_value.get().trim() != state.rename_initial.get().trim();
        let _ = state.on_unsaved.try_run(edit_dirty || rename_dirty);
    });

    Effect::new(move || {
        state.load_agents();
    });

    // Lifecycle-managed reactive expiry clock across token expiries.
    let timer_slot = TimerSlot::new();
    Effect::new(move || {
        let cur_now = state.now_ms.get();
        let ag_list = state.agents.get();
        timer_slot.clear();
        let deadlines = ag_list
            .iter()
            .flat_map(|a| a.tokens.iter().map(|t| t.until.as_millisecond() as f64));
        if let Some(delay) = next_deadline_delay(deadlines, cur_now, Duration::from_secs(10)) {
            timer_slot.schedule(delay, move || {
                let _ = state.set_now_ms.try_set(js_sys::Date::now());
            });
        }
    });

    // Refresh directory on window focus when idle.
    let focus_handle = window_event_listener(ev::focus, move |_| {
        if !state.loading.get_untracked()
            && !state.saving.get_untracked()
            && !state.browse_loading.get_untracked()
            && state.edit_snapshot.get_untracked().is_none()
            && !state.renaming.get_untracked()
            && state.selected_agent_id.get_untracked().is_none()
            && state.dir_query.get_untracked().trim().is_empty()
        {
            state.load_agents();
        }
    });
    on_cleanup(move || focus_handle.remove());

    // React to URL selection changes (directory <-> detail or switching agent).
    let last_selected = StoredValue::new(state.selected_agent_id.get_untracked());
    Effect::new(move || {
        let next = state.selected_agent_id.get();
        let changed = last_selected
            .try_get_value()
            .is_none_or(|prev| prev != next);
        if changed {
            last_selected.set_value(next.clone());
            state.reset_browse();
            state.set_edit_snapshot.set(None);
            state.set_renaming.set(false);
            state.set_action_error.set(None);
            if let Some(aid) = next {
                let cur_now = js_sys::Date::now();
                let target = state.agents.with_untracked(|list| {
                    list.iter()
                        .find(|a| a.id == aid)
                        .map(|a| (is_agent_connected(a, cur_now), a.revision))
                });
                if let Some((true, rev)) = target {
                    state.browse_agent_docs(aid, rev, String::new(), 0, false);
                }
            }
        }
    });
}
