use leptos::ev;
use leptos::prelude::*;
use myctx_ui::{Icon, IconName, IconSize, restore_focus_deferred, trap_dialog_tab};
use wasm_bindgen::JsCast;

struct ShortcutRow {
    keys: &'static [&'static str],
    desc: &'static str,
}

const SHORTCUTS: &[ShortcutRow] = &[
    ShortcutRow {
        keys: &["\u{2318}K"],
        desc: "Global search & jump",
    },
    ShortcutRow {
        keys: &["/"],
        desc: "Filter current table by keyword",
    },
    ShortcutRow {
        keys: &["["],
        desc: "Toggle navigation sidebar",
    },
    ShortcutRow {
        keys: &["]"],
        desc: "Toggle document details inspector",
    },
    ShortcutRow {
        keys: &["e"],
        desc: "Edit current document",
    },
    ShortcutRow {
        keys: &["1", "2", "3", "4"],
        desc: "Switch Document / History / Links / Files",
    },
    ShortcutRow {
        keys: &["j", "k"],
        desc: "Next / previous email in Email Feed",
    },
    ShortcutRow {
        keys: &["i", "s", "u"],
        desc: "Import / Skip / Restore in Email Feed",
    },
    ShortcutRow {
        keys: &["c", "r"],
        desc: "Customize & link / Refresh Email Feed",
    },
    ShortcutRow {
        keys: &["Esc"],
        desc: "Close modal or return",
    },
    ShortcutRow {
        keys: &["?"],
        desc: "Toggle keyboard shortcuts",
    },
];

#[component]
pub fn ShortcutsModal(on_close: Callback<()>) -> impl IntoView {
    let dialog_ref = NodeRef::<leptos::html::Div>::new();
    let close_btn_ref = NodeRef::<leptos::html::Button>::new();
    let previous_focus = StoredValue::new_local(
        web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.active_element())
            .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok()),
    );

    Effect::new(move || {
        if let Some(btn) = close_btn_ref.get() {
            myctx_ui::hooks::try_focus(&btn);
        }
    });

    let keydown_handle = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        let key = ev.key();
        if key == "Escape" || (key == "?" && !ev.meta_key() && !ev.ctrl_key() && !ev.alt_key()) {
            ev.prevent_default();
            ev.stop_propagation();
            let _ = on_close.try_run(());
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
        restore_focus_deferred(previous_focus.try_get_value().flatten());
    });

    view! {
        <div class="modal-layer">
            <button
                type="button"
                class="scrim"
                tabindex="-1"
                aria-label="Close keyboard shortcuts"
                on:click=move |_| { let _ = on_close.try_run(()); }
            ></button>
            <div
                node_ref=dialog_ref
                class="modal-dialog shortcuts-dialog"
                role="dialog"
                aria-modal="true"
                aria-label="Keyboard shortcuts"
                on:click=|ev| ev.stop_propagation()
            >
                <div class="shortcuts-head">
                    <h2 class="modal-title">"Keyboard shortcuts"</h2>
                    <button
                        node_ref=close_btn_ref
                        type="button"
                        class="icon-btn"
                        aria-label="Close"
                        on:click=move |_| { let _ = on_close.try_run(()); }
                    >
                        <Icon name=IconName::Close size=IconSize::Sm />
                    </button>
                </div>

                <div class="shortcuts-list">
                    {SHORTCUTS
                        .iter()
                        .map(|row| {
                            view! {
                                <div class="shortcut-row">
                                    <span class="shortcut-desc">{row.desc}</span>
                                    <span class="shortcut-keys">
                                        {row
                                            .keys
                                            .iter()
                                            .map(|k| view! { <kbd class="kbd-key">{*k}</kbd> })
                                            .collect_view()}
                                    </span>
                                </div>
                            }
                        })
                        .collect_view()}
                </div>
            </div>
        </div>
    }
}
