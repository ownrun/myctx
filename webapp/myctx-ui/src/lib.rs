//! Reusable Leptos CSR components and browser lifecycle hooks for the myctx web console.

pub mod confirm_modal;
pub mod diff_view;
pub mod dropdown;
pub mod file_preview;
pub mod format;
pub mod hooks;
pub mod icon;
pub mod markdown_view;
pub mod mascot;

pub use confirm_modal::{ConfirmDialogSpec, ConfirmModal};
pub use diff_view::DiffView;
pub use dropdown::{DropdownAlign, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant};
pub use file_preview::{FilePreviewModal, PreviewTarget};
pub use format::{
    clean_browse_snippet, format_bytes, format_file_type_label, format_relative_future,
    format_relative_past, format_short_date, middle_truncate_filename,
};
pub use hooks::{
    AliveGuard, GenCounter, has_blocking_dialog, is_typing_target, restore_focus_deferred,
    trap_dialog_tab,
};
pub use icon::{Icon, IconName, IconSize};
pub use markdown_view::MarkdownBodyView;
pub use mascot::{FolderMascot, MascotScene};
