//! Reusable Leptos CSR components and browser lifecycle hooks for the myctx web console.

pub mod confirm_modal;
pub mod dest_split_button;
pub mod diff_view;
pub mod dropdown;
pub mod file_preview;
pub mod flash_alert;
pub mod format;
pub mod hooks;
pub mod icon;
pub mod markdown_view;
pub mod mascot;
pub mod quiet_controls;

pub use confirm_modal::{ConfirmDialogSpec, ConfirmModal};
pub use dest_split_button::DestSplitButton;
pub use diff_view::DiffView;
pub use dropdown::{DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant};
pub use file_preview::{FilePreviewModal, PreviewTarget};
pub use flash_alert::FlashError;
pub use format::{
    clean_browse_snippet, format_bytes, format_email_date, format_file_type_label,
    format_relative_future, format_relative_past, format_short_date, middle_truncate_filename,
};
pub use hooks::{
    AliveGuard, GenCounter, JsTimeoutHandle, has_blocking_dialog, is_typing_target,
    restore_focus_deferred, set_js_timeout, trap_dialog_tab,
};
pub use icon::{Icon, IconName, IconSize};
pub use markdown_view::MarkdownBodyView;
pub use mascot::{FolderMascot, MascotScene};
pub use quiet_controls::{QuietCheckbox, SecretFileOption, ToggleSwitch};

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
