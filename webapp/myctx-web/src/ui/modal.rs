use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;

use crate::ui::hooks::{
    AliveGuard, capture_active_element, has_other_blocking_dialog, restore_focus_deferred,
    trap_dialog_tab, try_focus,
};
use crate::ui::icon::{Icon, IconName, IconSize};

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

/// Responsive side inspector rail on wide viewports that converts into an accessible modal drawer
/// with scrim, focus capture/restore, `Tab` trap, and `Escape` dismissal on narrow viewports.
#[component]
pub fn InspectorDrawerShell(
    #[prop(into)] open: Signal<bool>,
    #[prop(into)] is_wide: Signal<bool>,
    title: &'static str,
    aria_label: &'static str,
    scrim_label: &'static str,
    close_label: &'static str,
    on_close: Callback<()>,
    children: ChildrenFn,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let drawer_ref = NodeRef::<leptos::html::Aside>::new();
    let close_btn_ref = NodeRef::<leptos::html::Button>::new();
    let drawer_was_open = StoredValue::new(false);
    let previous_focus = StoredValue::new_local(Option::<web_sys::HtmlElement>::None);

    Effect::new(move || {
        let narrow_open = open.get() && !is_wide.get();
        let prev = drawer_was_open.try_get_value().unwrap_or(false);
        let _ = drawer_was_open.try_set_value(narrow_open);
        if narrow_open && !prev {
            let _ = previous_focus.try_set_value(capture_active_element());
            let alive_tok = alive.token();
            request_animation_frame(move || {
                if alive_tok
                    .as_ref()
                    .is_some_and(|t| t.load(Ordering::Acquire))
                    && open.try_get_untracked().unwrap_or(false)
                    && !is_wide.try_get_untracked().unwrap_or(true)
                    && let Some(btn) = close_btn_ref.get_untracked()
                {
                    try_focus(&btn);
                }
            });
        } else if !narrow_open && prev {
            let mut prev_el = None;
            let _ = previous_focus.try_update_value(|slot| {
                prev_el = slot.take();
            });
            restore_focus_deferred(prev_el);
        }
    });

    let drawer_keydown_handle =
        window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
            if ev.default_prevented()
                || !open.try_get_untracked().unwrap_or(false)
                || is_wide.try_get_untracked().unwrap_or(true)
            {
                return;
            }
            let Some(aside) = drawer_ref.get_untracked() else {
                return;
            };
            if has_other_blocking_dialog(aside.as_ref()) {
                return;
            }
            let key = ev.key();
            if key == "Tab" {
                trap_dialog_tab(aside.as_ref(), &ev);
            } else if key == "Escape" && !ev.meta_key() && !ev.ctrl_key() && !ev.alt_key() {
                ev.prevent_default();
                ev.stop_propagation();
                let _ = on_close.try_run(());
            }
        });
    on_cleanup(move || {
        drawer_keydown_handle.remove();
        let mut prev_el = None;
        let _ = previous_focus.try_update_value(|slot| {
            prev_el = slot.take();
        });
        restore_focus_deferred(prev_el);
    });

    view! {
        <Show when=move || open.get()>
            <div class=move || if is_wide.get() { "u-contents" } else { "inspector-drawer-layer" }>
                <Show when=move || !is_wide.get()>
                    <button
                        type="button"
                        class="scrim"
                        tabindex="-1"
                        aria-label=scrim_label
                        on:click=move |_| {
                            let _ = on_close.try_run(());
                        }
                    ></button>
                </Show>
                <aside
                    node_ref=drawer_ref
                    class=move || {
                        if is_wide.get() {
                            "reader-inspector"
                        } else {
                            "reader-inspector reader-inspector-drawer"
                        }
                    }
                    role=move || (!is_wide.get()).then_some("dialog")
                    aria-modal=move || (!is_wide.get()).then_some("true")
                    aria-label=aria_label
                >
                    <Show when=move || !is_wide.get()>
                        <div class="inspector-drawer-head">
                            <span class="inspector-drawer-title">{title}</span>
                            <button
                                node_ref=close_btn_ref
                                type="button"
                                class="icon-btn"
                                aria-label=close_label
                                on:click=move |_| {
                                    let _ = on_close.try_run(());
                                }
                            >
                                <Icon name=IconName::Close size=IconSize::Sm />
                            </button>
                        </div>
                    </Show>
                    {children()}
                </aside>
            </div>
        </Show>
    }
}
