use leptos::ev;
use leptos::prelude::*;

use crate::ui::hooks::{
    capture_active_element, restore_focus_or_fallback_deferred, trap_dialog_tab, try_focus,
};
use crate::ui::modal::ModalShell;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmDialogSpec {
    pub title: String,
    pub body: String,
    pub confirm_label: String,
    pub danger: bool,
}

/// Pairs an application-specific action payload with its confirmation dialog copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingConfirm<A> {
    pub action: A,
    pub spec: ConfirmDialogSpec,
}

#[component]
pub fn ConfirmModal(
    spec: ConfirmDialogSpec,
    busy: Signal<bool>,
    /// Something has to be chosen first.
    #[prop(optional, into)]
    confirm_disabled: Signal<bool>,
    #[prop(optional, default = "Cancel")] cancel_label: &'static str,
    on_confirm: Callback<()>,
    on_cancel: Callback<()>,
    /// More to choose, below the text.
    #[prop(optional)]
    children: Option<Children>,
) -> impl IntoView {
    let dialog_ref = NodeRef::<leptos::html::Div>::new();
    let cancel_ref = NodeRef::<leptos::html::Button>::new();
    let previous_focus = StoredValue::new_local(capture_active_element());

    Effect::new(move || {
        if let Some(btn) = cancel_ref.get() {
            try_focus(&btn);
        }
    });

    let keydown_handle = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        let key = ev.key();
        if (ev.meta_key() || ev.ctrl_key()) && key.eq_ignore_ascii_case("k") {
            ev.prevent_default();
            ev.stop_propagation();
            return;
        }
        if key == "Escape" {
            ev.prevent_default();
            ev.stop_propagation();
            if !busy.get_untracked() {
                let _ = on_cancel.try_run(());
            }
            return;
        }
        if key == "Tab"
            && let Some(dialog) = dialog_ref.get_untracked()
        {
            trap_dialog_tab(dialog.as_ref(), &ev);
        }
    });
    on_cleanup(move || {
        keydown_handle.remove();
        restore_focus_or_fallback_deferred(previous_focus.try_get_value().flatten());
    });

    let confirm_class = if spec.danger {
        "btn btn-danger-solid"
    } else {
        "btn btn-primary"
    };
    let confirm_label = spec.confirm_label.clone();
    let busy_label = busy_label_for(&confirm_label).to_string();

    view! {
        <ModalShell
            dialog_class="modal-dialog"
            scrim_label="Close confirmation dialog"
            aria_labelledby="confirm-modal-title"
            aria_describedby="confirm-modal-body confirm-modal-details"
            dialog_ref=dialog_ref
            close_disabled=busy
            on_close=on_cancel
        >
            <h2 id="confirm-modal-title" class="modal-title">{spec.title}</h2>
            <p id="confirm-modal-body" class="modal-body">{spec.body}</p>
            {children.map(|children| children())}
            <div class="modal-actions">
                <button
                    node_ref=cancel_ref
                    type="button"
                    class="btn"
                    disabled=move || busy.get()
                    on:click=move |_| {
                        let _ = on_cancel.try_run(());
                    }
                >
                    {cancel_label}
                </button>
                <button
                    type="button"
                    class=confirm_class
                    disabled=move || busy.get() || confirm_disabled.get()
                    on:click=move |_| {
                        let _ = on_confirm.try_run(());
                    }
                >
                    {move || if busy.get() { busy_label.clone() } else { confirm_label.clone() }}
                </button>
            </div>
        </ModalShell>
    }
}

fn busy_label_for(confirm_label: &str) -> &'static str {
    let lower = confirm_label.to_ascii_lowercase();
    if lower.starts_with("delete") {
        "Deleting..."
    } else if lower.starts_with("sign out") {
        "Signing out..."
    } else if lower.starts_with("unlink") {
        "Unlinking..."
    } else if lower.starts_with("archive") {
        "Archiving..."
    } else if lower.starts_with("remove") {
        "Removing..."
    } else if lower.starts_with("revoke") {
        "Revoking..."
    } else if lower.starts_with("leave") {
        "Leaving..."
    } else if lower.starts_with("forget") {
        "Forgetting..."
    } else if lower.starts_with("restore") {
        "Restoring..."
    } else if lower.starts_with("mark as sensitive") {
        "Saving..."
    } else if lower.starts_with("move") {
        "Moving..."
    } else if lower.starts_with("share") {
        "Sharing..."
    } else if lower.starts_with("reload") {
        "Reloading..."
    } else if lower.starts_with("step down")
        || lower.starts_with("make owner")
        || lower.starts_with("add owner")
    {
        "Updating..."
    } else {
        "Working..."
    }
}

#[cfg(test)]
mod tests {
    use super::busy_label_for;

    #[test]
    fn maps_confirm_labels_to_busy_verbs_case_insensitively() {
        assert_eq!(busy_label_for("Delete document"), "Deleting...");
        assert_eq!(busy_label_for("SIGN OUT everywhere"), "Signing out...");
        assert_eq!(busy_label_for("Unlink circle"), "Unlinking...");
        assert_eq!(busy_label_for("Archive Circle"), "Archiving...");
        assert_eq!(busy_label_for("Remove Member"), "Removing...");
        assert_eq!(busy_label_for("Revoke all"), "Revoking...");
        assert_eq!(busy_label_for("Leave Circle"), "Leaving...");
        assert_eq!(busy_label_for("Forget"), "Forgetting...");
        assert_eq!(busy_label_for("Restore v2"), "Restoring...");
        assert_eq!(busy_label_for("Mark as sensitive"), "Saving...");
        assert_eq!(busy_label_for("Move & share"), "Moving...");
        assert_eq!(busy_label_for("Share sensitive record"), "Sharing...");
        assert_eq!(busy_label_for("Reload latest"), "Reloading...");
        assert_eq!(busy_label_for("Step down"), "Updating...");
        assert_eq!(busy_label_for("Make owner"), "Updating...");
        assert_eq!(busy_label_for("Continue"), "Working...");
    }
}
