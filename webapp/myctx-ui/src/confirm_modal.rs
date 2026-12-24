use leptos::ev;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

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
    let lower_label = confirm_label.to_ascii_lowercase();
    let busy_label = if lower_label.starts_with("delete") {
        "Deleting...".to_string()
    } else if lower_label.starts_with("sign out") {
        "Signing out...".to_string()
    } else if lower_label.starts_with("unlink") {
        "Unlinking...".to_string()
    } else {
        "Working...".to_string()
    };

    view! {
        <div class="modal-layer">
            <button
                type="button"
                class="scrim"
                tabindex="-1"
                aria-label="Close confirmation dialog"
                disabled=move || busy.get()
                on:click=move |_| {
                    if !busy.get_untracked() {
                        let _ = on_cancel.try_run(());
                    }
                }
            ></button>
            <div
                class="modal-dialog"
                role="dialog"
                aria-modal="true"
                aria-labelledby="confirm-modal-title"
                aria-describedby="confirm-modal-body"
                on:click=|ev| ev.stop_propagation()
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
            </div>
        </div>
    }
}
