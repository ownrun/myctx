use std::collections::HashSet;

use leptos::ev;
use leptos::prelude::*;
use myctx_console_api::plugins::{EmailImportStatusWire, PluginKindWire};

use super::model::{email_preview_key, hit_key, paperless_preview_key};
use super::state::{FeedState, check_wide_split};
use crate::app::AppOverlayState;
use crate::ui::focus_inline_filter_input;
use crate::ui::{has_blocking_dialog, is_typing_target};

pub(super) fn install_feed_listeners(state: FeedState) {
    // Auto-fetch whenever plugins, selected_plugin_id, kind, folder, or route_query change.
    Effect::new(move || {
        let _ = state.plugins.get();
        let _ = state.selected_plugin_id.get();
        let _ = state.selected_kind.get();
        let _ = state.selected_folder.get();
        let _ = state.route_query.get();
        state.fetch_feed(false, false);
    });

    let split_resize_handle = window_event_listener(ev::resize, move |_| {
        state.set_is_wide_split_viewport.set(check_wide_split());
    });
    on_cleanup(move || split_resize_handle.remove());

    let overlay_state = use_context::<AppOverlayState>();
    let feed_keydown = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        if ev.meta_key()
            || ev.ctrl_key()
            || ev.alt_key()
            || has_blocking_dialog()
            || overlay_state.is_some_and(|o| o.search_open.get_untracked())
            || is_typing_target(ev.target())
            || state.loading.get_untracked()
        {
            return;
        }
        let visible = state.visible_messages.get_untracked();
        let active_key = state.selected_key.get_untracked();
        let active_idx = active_key
            .as_ref()
            .and_then(|k| visible.iter().position(|h| &hit_key(h) == k));
        let any_mutation_busy = state.mutating.get_untracked()
            || state.batch_busy.get_untracked()
            || state.row_busy_key.get_untracked().is_some();

        match ev.key().as_str() {
            "j" | "ArrowDown" => {
                if visible.is_empty() {
                    return;
                }
                ev.prevent_default();
                let next_idx = match active_idx {
                    Some(i) => (i + 1).min(visible.len().saturating_sub(1)),
                    None => 0,
                };
                if active_idx == Some(next_idx) {
                    return;
                }
                if let Some(hit) = visible.get(next_idx).cloned() {
                    state.select_hit(hit);
                }
            }
            "k" | "ArrowUp" => {
                if visible.is_empty() {
                    return;
                }
                ev.prevent_default();
                let prev_idx = match active_idx {
                    Some(i) => i.saturating_sub(1),
                    None => 0,
                };
                if active_idx == Some(prev_idx) {
                    return;
                }
                if let Some(hit) = visible.get(prev_idx).cloned() {
                    state.select_hit(hit);
                }
            }
            "Escape" => {
                if state.dest_menu_open.get_untracked() {
                    ev.prevent_default();
                    state.set_dest_menu_open.set(false);
                } else if state.customize_open.get_untracked() {
                    ev.prevent_default();
                    state.set_customize_open.set(false);
                } else if !(state.is_wide_split_viewport.get_untracked()
                    && state.split_preview_enabled.get_untracked())
                    && active_key.is_some()
                {
                    ev.prevent_default();
                    state.clear_preview();
                } else if state.select_mode.get_untracked() {
                    ev.prevent_default();
                    state.set_select_mode.set(false);
                    state.set_batch_keys.set(HashSet::new());
                }
            }
            "r" => {
                let can_refresh = active_key.is_none()
                    || (state.is_wide_split_viewport.get_untracked()
                        && state.split_preview_enabled.get_untracked());
                if can_refresh
                    && !ev.repeat()
                    && !state.refreshing.get_untracked()
                    && !any_mutation_busy
                {
                    ev.prevent_default();
                    state.fetch_feed(true, false);
                }
            }
            "c" => {
                if !ev.repeat()
                    && let Some(hit) = active_idx.and_then(|i| visible.get(i))
                    && matches!(
                        hit.import_status,
                        EmailImportStatusWire::New | EmailImportStatusWire::Dismissed
                    )
                {
                    ev.prevent_default();
                    state.set_customize_open.update(|v| *v = !*v);
                }
            }
            "i" => {
                if ev.repeat() || any_mutation_busy {
                    return;
                }
                if let Some(hit) = active_idx.and_then(|i| visible.get(i).cloned())
                    && matches!(
                        hit.import_status,
                        EmailImportStatusWire::New | EmailImportStatusWire::Dismissed
                    )
                {
                    let is_email_chain = hit.kind != PluginKindWire::Paperless
                        && hit.thread_count > 1
                        && !hit.thread_messages.is_empty();
                    let ready = if is_email_chain {
                        true
                    } else if state.preview_loading.get_untracked() {
                        false
                    } else {
                        let key = hit_key(&hit);
                        if hit.kind == PluginKindWire::Paperless {
                            state
                                .paperless_preview
                                .get_untracked()
                                .as_ref()
                                .is_some_and(|p| paperless_preview_key(p) == key)
                        } else {
                            state
                                .email_preview
                                .get_untracked()
                                .as_ref()
                                .is_some_and(|p| email_preview_key(p) == key)
                        }
                    };
                    if ready {
                        ev.prevent_default();
                        state.run_import(hit, state.customize_open.get_untracked(), true);
                    }
                }
            }
            "s" => {
                if ev.repeat() || any_mutation_busy {
                    return;
                }
                if let Some(hit) = active_idx.and_then(|i| visible.get(i).cloned())
                    && hit.import_status == EmailImportStatusWire::New
                {
                    ev.prevent_default();
                    state.run_dismiss(hit, true);
                }
            }
            "u" => {
                if ev.repeat() || any_mutation_busy {
                    return;
                }
                if let Some(hit) = active_idx.and_then(|i| visible.get(i).cloned())
                    && hit.import_status == EmailImportStatusWire::Dismissed
                {
                    ev.prevent_default();
                    state.run_undismiss(hit, true);
                }
            }
            _ => {}
        }
    });
    on_cleanup(move || feed_keydown.remove());

    let feed_slash_keydown =
        window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
            if ev.key() != "/" || ev.meta_key() || ev.ctrl_key() || ev.alt_key() {
                return;
            }
            if has_blocking_dialog()
                || is_typing_target(ev.target())
                || overlay_state.is_some_and(|o| o.search_open.get_untracked())
            {
                return;
            }
            ev.prevent_default();
            if !(state.is_wide_split_viewport.get_untracked()
                && state.split_preview_enabled.get_untracked())
                && state.selected_key.get_untracked().is_some()
            {
                state.clear_preview();
            }
            state.set_keyword_filter_open.set(true);
            request_animation_frame(move || {
                let _ = focus_inline_filter_input();
            });
        });
    on_cleanup(move || feed_slash_keydown.remove());

    // Auto-select the first visible row in wide split mode.
    Effect::new(move || {
        if !state.is_wide_split_viewport.get()
            || !state.split_preview_enabled.get()
            || state.select_mode.get()
        {
            return;
        }
        let rows = state.visible_messages.get();
        if rows.is_empty() {
            if state.selected_key.get_untracked().is_some() {
                state.clear_preview();
            }
            return;
        }
        let cur = state.selected_key.get();
        let still_visible = cur
            .as_ref()
            .is_some_and(|k| rows.iter().any(|r| &hit_key(r) == k));
        if !still_visible && let Some(first) = rows.first().cloned() {
            state.select_hit(first);
        }
    });
}
