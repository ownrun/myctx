use leptos::ev;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use crate::modal::ModalShell;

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
    on_confirm: Callback<()>,
    on_cancel: Callback<()>,
) -> impl IntoView {
    let cancel_ref = NodeRef::<leptos::html::Button>::new();
    let confirm_ref = NodeRef::<leptos::html::Button>::new();
    let previous_focus = StoredValue::new_local(crate::hooks::capture_active_element());

    Effect::new(move || {
        if let Some(btn) = cancel_ref.get() {
            crate::hooks::try_focus(&btn);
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
        if key == "Tab" {
            ev.prevent_default();
            let cancel = cancel_ref.get_untracked();
            let confirm = confirm_ref.get_untracked();
            let active = web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.active_element());
            let cancel_active = match (&active, &cancel) {
                (Some(a), Some(c)) => {
                    let a_js: &wasm_bindgen::JsValue = a.as_ref();
                    let c_js: &wasm_bindgen::JsValue = c.as_ref();
                    a_js == c_js
                }
                _ => false,
            };
            if cancel_active {
                if let Some(btn) = confirm.filter(|b| !b.disabled()) {
                    crate::hooks::try_focus(&btn);
                }
            } else if let Some(btn) = cancel.filter(|b| !b.disabled()) {
                crate::hooks::try_focus(&btn);
            } else if let Some(btn) = confirm.filter(|b| !b.disabled()) {
                crate::hooks::try_focus(&btn);
            }
        }
    });
    on_cleanup(move || {
        keydown_handle.remove();
        let prev = previous_focus.try_get_value().flatten();
        request_animation_frame(move || {
            let restored = prev.is_some_and(|el| {
                if el.has_attribute("disabled") || !crate::hooks::try_focus(&el) {
                    return false;
                }
                web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.active_element())
                    .is_some_and(|active| {
                        let a_js: &wasm_bindgen::JsValue = active.as_ref();
                        let e_js: &wasm_bindgen::JsValue = el.as_ref();
                        a_js == e_js
                    })
            });
            if !restored
                && let Some(doc) = web_sys::window().and_then(|w| w.document())
                && let Ok(Some(fallback)) = doc.query_selector("main h2, main h1, main")
                && let Ok(html_el) = fallback.dyn_into::<web_sys::HtmlElement>()
            {
                if !html_el.has_attribute("tabindex") {
                    crate::report_browser_error(
                        html_el.set_attribute("tabindex", "-1"),
                        "make the fallback focusable",
                    );
                }
                crate::hooks::try_focus(&html_el);
            }
        });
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
            aria_describedby="confirm-modal-body"
            close_disabled=busy
            on_close=on_cancel
        >
            <h2 id="confirm-modal-title" class="modal-title">{spec.title}</h2>
            <p id="confirm-modal-body" class="modal-body">{spec.body}</p>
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
                    "Cancel"
                </button>
                <button
                    node_ref=confirm_ref
                    type="button"
                    class=confirm_class
                    disabled=move || busy.get()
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
    } else if lower.starts_with("make secret") || lower.starts_with("protect") {
        "Protecting..."
    } else if lower.starts_with("unprotect") {
        "Unprotecting..."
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
        assert_eq!(busy_label_for("Make secret"), "Protecting...");
        assert_eq!(busy_label_for("Unprotect file"), "Unprotecting...");
        assert_eq!(busy_label_for("Share secret"), "Sharing...");
        assert_eq!(busy_label_for("Reload latest"), "Reloading...");
        assert_eq!(busy_label_for("Step down"), "Updating...");
        assert_eq!(busy_label_for("Make owner"), "Updating...");
        assert_eq!(busy_label_for("Continue"), "Working...");
    }
}
