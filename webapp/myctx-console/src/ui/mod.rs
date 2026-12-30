//! Reusable Leptos CSR components and browser lifecycle hooks for the myctx web console.

mod confirm_modal;
mod copy_button;
mod date_field;
mod dest_split_button;
mod diff_view;
mod doc_search_picker;
mod dropdown;
mod file_preview;
mod filter_bar;
mod flash_alert;
mod format;
mod hooks;
mod icon;
mod markdown_view;
mod mascot;
mod modal;
mod quiet_controls;
mod section;
mod tick_list;

pub(crate) use confirm_modal::{ConfirmDialogSpec, ConfirmModal, PendingConfirm};
pub(crate) use copy_button::{CopyButton, CopyFeedback};
pub(crate) use date_field::{DateField, date_text};
pub(crate) use dest_split_button::DestSplitButton;
pub(crate) use diff_view::DiffView;
pub(crate) use doc_search_picker::{DocPickerOption, DocumentSearchPicker};
pub(crate) use dropdown::{
    DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant,
};
pub(crate) use file_preview::{FilePreviewModal, PreviewTarget};
pub(crate) use filter_bar::{ActiveFilterChip, InlineFilterInput};
pub(crate) use flash_alert::{FlashError, PhoneWords};
#[cfg(target_arch = "wasm32")]
pub(crate) use format::{SHORT_MONTHS, start_of_today_ms};
pub(crate) use format::{
    format_bytes, format_day_time, format_day_time_ts, format_email_date_ts,
    format_file_type_label, format_opt_relative_past_ts, format_person, format_place,
    format_relative_future_ts, format_relative_past, format_relative_past_ts, format_secret,
    format_short_date_ts, format_ts_iso, middle_truncate_filename, record_level_label,
};
pub(crate) use hooks::{
    AliveGuard, FileDropTracker, GenCounter, TimerSlot, active_element, capture_active_element,
    consume_spa_click, focus_inline_filter_input, has_blocking_dialog, is_typing_target,
    remember_focus, restore_focus_deferred, restore_focus_or_fallback_deferred,
    scroll_into_view_deferred, trap_dialog_tab, try_focus,
};
pub(crate) use icon::{Icon, IconName, IconSize};
pub(crate) use markdown_view::{
    MarkdownBodyView, image_text, preview_line, read_markdown, read_without_links,
};
pub(crate) use mascot::MascotScene;
pub(crate) use modal::{InspectorDrawerShell, ModalShell};
pub(crate) use quiet_controls::{
    FlushRadioRow, QuietCheckbox, RadioLine, SensitiveFileOption, ToggleSwitch,
};
pub(crate) use section::{
    EmptyState, LoadingBox, NARROW_SEARCH_HINT, NotEncryptedHint, SectionHead, SensitiveSearchNote,
};
pub(crate) use tick_list::{TickList, TickRow};

/// Best-effort browser effects must not log user data or JavaScript exceptions.
pub fn report_browser_error<T, E>(result: Result<T, E>, action: &'static str) {
    if result.is_err() {
        leptos::logging::warn!("Could not {action}");
    }
}

/// Start the write inside the user gesture and wait for browser confirmation.
pub fn copy_to_clipboard(write: js_sys::Promise, done: impl FnOnce(bool) + 'static) {
    leptos::task::spawn_local(async move {
        let result = wasm_bindgen_futures::JsFuture::from(write).await;
        let copied = result.is_ok();
        report_browser_error(result, "copy to clipboard");
        done(copied);
    });
}
