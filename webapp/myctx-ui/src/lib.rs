//! Reusable Leptos CSR components and browser lifecycle hooks for the myctx web console.

pub mod confirm_modal;
pub mod diff_view;
pub mod file_preview;
pub mod format;
pub mod hooks;
pub mod markdown_view;
pub mod mascot;

pub use confirm_modal::{ConfirmDialogSpec, ConfirmModal};
pub use diff_view::DiffView;
pub use file_preview::{FilePreviewModal, PreviewTarget};
pub use format::{clean_browse_snippet, format_bytes};
pub use hooks::{
    AliveGuard, GenCounter, has_blocking_dialog, is_typing_target, restore_focus_deferred,
    trap_dialog_tab,
};
pub use markdown_view::MarkdownBodyView;
pub use mascot::{FolderMascot, MascotScene};
