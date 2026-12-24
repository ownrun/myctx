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

#[component]
pub fn ConfirmModal(
    spec: ConfirmDialogSpec,
    busy: Signal<bool>,
    on_confirm: Callback<()>,
    on_cancel: Callback<()>,
) -> impl IntoView {
    let cancel_ref = NodeRef::<leptos::html::Button>::new();
    let confirm_ref = NodeRef::<leptos::html::Button>::new();
    let previous_focus = StoredValue::new_local(
        web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.active_element())
            .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok()),
    );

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
        "btn btn-danger-solid btn-sm"
    } else {
        "btn btn-primary btn-sm"
    };
    let confirm_label = spec.confirm_label.clone();
    let busy_label = if confirm_label.to_ascii_lowercase().starts_with("delete") {
        "Deleting...".to_string()
    } else {
        "Working...".to_string()
    };

    let aria_title = spec.title.clone();

    view! {
        <div
            class="modal-backdrop"
            on:click=move |_| {
                if !busy.get_untracked() {
                    let _ = on_cancel.try_run(());
                }
            }
        >
            <div
                class="modal confirm-modal"
                role="dialog"
                aria-modal="true"
                aria-label=aria_title
                on:click=|ev| ev.stop_propagation()
            >
                <div class="confirm-modal-body">
                    <h3 class="u-mb-8-only">{spec.title}</h3>
                    <p class="muted u-m-0 u-leading-normal u-text-13">{spec.body}</p>
                </div>
                <div class="confirm-modal-footer">
                    <button
                        node_ref=cancel_ref
                        type="button"
                        class="btn btn-sm"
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
