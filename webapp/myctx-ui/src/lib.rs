//! Reusable Leptos CSR components and browser lifecycle hooks for the myctx web console.

#![warn(unreachable_pub)]

pub mod confirm_modal;
pub mod copy_button;
pub mod dest_split_button;
pub mod diff_view;
pub mod doc_search_picker;
pub mod dropdown;
pub mod file_preview;
pub mod filter_bar;
pub mod flash_alert;
pub mod format;
pub mod hooks;
pub mod icon;
pub mod markdown_view;
pub mod mascot;
pub mod modal;
pub mod quiet_controls;
pub mod section;

pub use confirm_modal::{ConfirmDialogSpec, ConfirmModal, PendingConfirm};
pub use copy_button::{CopyButton, CopyFeedback, KeyedCopyFeedback};
pub use dest_split_button::DestSplitButton;
pub use diff_view::DiffView;
pub use doc_search_picker::{DocPickerOption, DocumentSearchPicker};
pub use dropdown::{DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant};
pub use file_preview::{FilePreviewModal, PreviewTarget};
pub use filter_bar::{ActiveFilterChip, InlineFilterInput};
pub use flash_alert::FlashError;
pub use format::{
    SHORT_MONTHS, clean_browse_snippet, format_bytes, format_email_date, format_email_date_ts,
    format_file_type_label, format_opt_relative_past_ts, format_relative_future_ts,
    format_relative_past, format_relative_past_ts, format_short_date_ts, format_ts_iso,
    middle_truncate_filename, start_of_today_ms,
};
pub use hooks::{
    AliveGuard, FileDropTracker, GenCounter, TimerSlot, capture_active_element, consume_spa_click,
    focus_inline_filter_input, has_blocking_dialog, is_typing_target, restore_focus_deferred,
    trap_dialog_tab, try_focus,
};
pub use icon::{Icon, IconName, IconSize};
pub use markdown_view::MarkdownBodyView;
pub use mascot::MascotScene;
pub use modal::{InspectorDrawerShell, ModalShell};
pub use quiet_controls::{FlushRadioRow, QuietCheckbox, SecretFileOption, ToggleSwitch};
pub use section::{EmptyState, LoadingBox, SectionHead};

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
