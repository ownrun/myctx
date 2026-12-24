use leptos::ev;
use leptos::prelude::*;

/// Shared accessible modal dialog shell: full-screen scrim, click-outside dismiss,
/// `role="dialog"`, `aria-modal="true"`, and click-propagation isolation.
#[component]
pub fn ModalShell(
    #[prop(optional, default = "modal-layer")] layer_class: &'static str,
    #[prop(into)] dialog_class: Signal<String>,
    #[prop(into)] scrim_label: String,
    #[prop(optional, into)] aria_label: Option<Signal<String>>,
    #[prop(optional, into)] aria_labelledby: Option<String>,
    #[prop(optional, into)] aria_describedby: Option<String>,
    #[prop(optional)] dialog_ref: Option<NodeRef<leptos::html::Div>>,
    #[prop(optional, into)] close_disabled: Signal<bool>,
    on_close: Callback<()>,
    children: Children,
) -> impl IntoView {
    let internal_ref = dialog_ref.unwrap_or_default();

    view! {
        <div class=layer_class>
            <button
                type="button"
                class="scrim"
                tabindex="-1"
                aria-label=scrim_label
                disabled=move || close_disabled.get()
                on:click=move |_| {
                    if !close_disabled.get_untracked() {
                        let _ = on_close.try_run(());
                    }
                }
            ></button>
            <div
                node_ref=internal_ref
                class=move || dialog_class.get()
                role="dialog"
                aria-modal="true"
                aria-label=move || aria_label.map(|s| s.get())
                aria-labelledby=aria_labelledby
                aria-describedby=aria_describedby
                on:click=move |ev: ev::MouseEvent| ev.stop_propagation()
            >
                {children()}
            </div>
        </div>
    }
}
