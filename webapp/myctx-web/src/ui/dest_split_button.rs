use std::sync::atomic::{AtomicU64, Ordering};

use leptos::ev;
use leptos::portal::Portal;
use leptos::prelude::*;
use myctx_types::SpaceName;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;

use crate::ui::icon::{Icon, IconName, IconSize};

static NEXT_DEST_MENU_ID: AtomicU64 = AtomicU64::new(1);

/// Split primary action button paired with a destination-space picker menu.
#[component]
pub fn DestSplitButton(
    #[prop(into)] label: Signal<String>,
    #[prop(into)] current_space: Signal<SpaceName>,
    #[prop(into)] allowed_spaces: Signal<Vec<SpaceName>>,
    #[prop(optional, into)] circle_spaces: Signal<Vec<SpaceName>>,
    #[prop(into)] personal_space: SpaceName,
    #[prop(into)] open: Signal<bool>,
    #[prop(optional, into)] primary_disabled: Signal<bool>,
    #[prop(optional, into)] caret_disabled: Signal<bool>,
    #[prop(optional)] open_up: bool,
    on_primary: Callback<()>,
    on_toggle_menu: Callback<()>,
    on_select_space: Callback<SpaceName>,
) -> impl IntoView {
    let uid = NEXT_DEST_MENU_ID.fetch_add(1, Ordering::Relaxed);
    let personal_store = StoredValue::new(personal_space);
    let (flip_up, set_flip_up) = signal(open_up);
    let (is_mobile_sheet, set_is_mobile_sheet) = signal(false);
    let (focus_idx, set_focus_idx) = signal(Option::<usize>::None);
    let root_ref = NodeRef::<leptos::html::Div>::new();
    let caret_ref = NodeRef::<leptos::html::Button>::new();
    let sheet_ref = NodeRef::<leptos::html::Div>::new();
    let sheet_close_ref = NodeRef::<leptos::html::Button>::new();

    let focus_caret = move || {
        if let Some(btn) = caret_ref.get_untracked() {
            crate::ui::hooks::try_focus(&btn);
        }
    };

    let compute_placement = move || {
        let Some(window) = web_sys::window() else {
            return;
        };
        let mobile = window
            .match_media("(max-width: 639px)")
            .ok()
            .flatten()
            .is_some_and(|mql| mql.matches());
        set_is_mobile_sheet.set(mobile);
        if mobile {
            set_flip_up.set(false);
            return;
        }
        if open_up {
            set_flip_up.set(true);
            return;
        }
        let Some(root) = root_ref.get_untracked() else {
            set_flip_up.set(false);
            return;
        };
        let rect = root.get_bounding_client_rect();
        let vh = window
            .inner_height()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(800.0);
        set_flip_up.set(should_flip_up(open_up, vh, rect.top(), rect.bottom()));
    };

    Effect::new(move || {
        if open.get() {
            compute_placement();
            let list = personal_store
                .try_with_value(|default_sp| {
                    resolve_space_list(allowed_spaces.get_untracked(), default_sp)
                })
                .unwrap_or_default();
            let cur_sp = current_space.get_untracked();
            set_focus_idx.set(initial_space_focus_index(&list, &cur_sp));
        } else {
            set_focus_idx.set(None);
        }
    });

    Effect::new(move || {
        if open.get()
            && is_mobile_sheet.get()
            && let Some(btn) = sheet_close_ref.get()
            && !crate::ui::hooks::try_focus(&btn)
        {
            request_animation_frame(move || {
                if open.try_get_untracked() == Some(true)
                    && is_mobile_sheet.try_get_untracked() == Some(true)
                {
                    crate::ui::hooks::try_focus(&btn);
                }
            });
        }
    });

    let mousedown_handle = window_event_listener(ev::mousedown, move |ev: web_sys::MouseEvent| {
        if !open.get_untracked() || is_mobile_sheet.get_untracked() {
            return;
        }
        let target = ev.target().and_then(|t| t.dyn_into::<web_sys::Node>().ok());
        let inside_root = root_ref
            .get_untracked()
            .zip(target.as_ref())
            .is_some_and(|(root, node)| root.contains(Some(node)));
        let inside_sheet = sheet_ref
            .get_untracked()
            .zip(target.as_ref())
            .is_some_and(|(sheet, node)| sheet.contains(Some(node)));
        if !inside_root && !inside_sheet {
            let _ = on_toggle_menu.try_run(());
        }
    });

    let resize_handle = window_event_listener(ev::resize, move |_| {
        if open.get_untracked() {
            compute_placement();
        }
    });

    let keydown_closure =
        Closure::<dyn FnMut(web_sys::KeyboardEvent)>::new(move |ev: web_sys::KeyboardEvent| {
            if !open.get_untracked() {
                return;
            }
            let key = ev.key();
            match key.as_str() {
                "Escape" => {
                    ev.prevent_default();
                    ev.stop_propagation();
                    let _ = on_toggle_menu.try_run(());
                    focus_caret();
                }
                "Tab" => {
                    if is_mobile_sheet.get_untracked() {
                        if let Some(sheet) = sheet_ref.get_untracked() {
                            crate::ui::hooks::trap_dialog_tab(sheet.as_ref(), &ev);
                        }
                    } else {
                        let _ = on_toggle_menu.try_run(());
                    }
                }
                "ArrowDown" | "ArrowUp" | "Home" | "End" => {
                    ev.prevent_default();
                    ev.stop_propagation();
                    let list = personal_store
                        .try_with_value(|default_sp| {
                            resolve_space_list(allowed_spaces.get_untracked(), default_sp)
                        })
                        .unwrap_or_default();
                    if let Some(next) =
                        step_space_focus_index(list.len(), focus_idx.get_untracked(), key.as_str())
                    {
                        set_focus_idx.set(Some(next));
                        if is_mobile_sheet.get_untracked()
                            && let Some(el) = web_sys::window()
                                .and_then(|w| w.document())
                                .and_then(|d| {
                                    d.get_element_by_id(&format!("dest-{uid}-opt-{next}"))
                                })
                                .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
                        {
                            crate::ui::hooks::try_focus(&el);
                        }
                    }
                }
                "Enter" | " " => {
                    let on_sheet_close = is_mobile_sheet.get_untracked()
                        && sheet_close_ref
                            .get_untracked()
                            .zip(ev.target().and_then(|t| t.dyn_into::<web_sys::Node>().ok()))
                            .is_some_and(|(btn, target)| btn.is_same_node(Some(&target)));
                    if on_sheet_close {
                        return;
                    }
                    if let Some(idx) = focus_idx.get_untracked() {
                        let list = personal_store
                            .try_with_value(|default_sp| {
                                resolve_space_list(allowed_spaces.get_untracked(), default_sp)
                            })
                            .unwrap_or_default();
                        if let Some(space) = list.get(idx).cloned() {
                            ev.prevent_default();
                            ev.stop_propagation();
                            let _ = on_select_space.try_run(space);
                            focus_caret();
                        }
                    }
                }
                _ => {}
            }
        });
    if let Some(win) = web_sys::window() {
        crate::ui::report_browser_error(
            win.add_event_listener_with_callback_and_bool(
                "keydown",
                keydown_closure.as_ref().unchecked_ref(),
                true,
            ),
            "register destination menu keydown listener",
        );
    }
    let keydown_store = StoredValue::new_local(Some(keydown_closure));

    on_cleanup(move || {
        mousedown_handle.remove();
        resize_handle.remove();
        let _ = keydown_store.try_update_value(|slot| {
            if let Some(cb) = slot.take()
                && let Some(win) = web_sys::window()
            {
                crate::ui::report_browser_error(
                    win.remove_event_listener_with_callback_and_bool(
                        "keydown",
                        cb.as_ref().unchecked_ref(),
                        true,
                    ),
                    "remove destination menu keydown listener",
                );
            }
        });
    });

    let active_descendant = move || {
        if !open.get() {
            return None;
        }
        let idx = focus_idx.get()?;
        let len = personal_store
            .try_with_value(|default_sp| resolve_space_list(allowed_spaces.get(), default_sp).len())
            .unwrap_or(0);
        (idx < len).then(|| format!("dest-{uid}-opt-{idx}"))
    };

    let render_items = move |sheet_mode: bool| {
        let cur_sp = current_space.get();
        let spaces = allowed_spaces.get();
        let circles = circle_spaces.get();
        let (default_sp, list) = personal_store
            .try_with_value(|default_sp| {
                (default_sp.clone(), resolve_space_list(spaces, default_sp))
            })
            .unwrap_or_else(|| (cur_sp.clone(), Vec::new()));
        list.into_iter()
            .enumerate()
            .map(|(idx, sp)| {
                let opt_id = format!("dest-{uid}-opt-{idx}");
                let is_sel = sp == cur_sp;
                let is_circle = if circles.is_empty() {
                    sp != default_sp
                } else {
                    circles.iter().any(|c| c == &sp)
                };
                let sp_click = sp.clone();
                view! {
                    <button
                        id=opt_id
                        type="button"
                        role="menuitem"
                        aria-current=is_sel.then_some("true")
                        class="menu-item"
                        class:menu-sheet-item=sheet_mode
                        class:menu-item-checked=is_sel
                        class:menu-item-focused=move || focus_idx.get() == Some(idx)
                        on:click=move |_| {
                            let _ = on_select_space.try_run(sp_click.clone());
                            focus_caret();
                        }
                        on:mouseenter=move |_| {
                            if !sheet_mode {
                                set_focus_idx.set(Some(idx));
                            }
                        }
                        on:focus=move |_| {
                            if sheet_mode {
                                set_focus_idx.set(Some(idx));
                            }
                        }
                    >
                        <span class="menu-item-main">
                            <Icon
                                name=if is_circle {
                                    IconName::Users
                                } else {
                                    IconName::User
                                }
                                size=IconSize::Sm
                            />
                            <span class="menu-item-label">{sp.into_inner()}</span>
                        </span>
                        <span class="menu-item-end">
                            <span class="menu-item-detail">
                                {if is_circle { "Circle" } else { "Personal" }}
                            </span>
                            {is_sel.then(|| view! {
                                <span class="menu-item-check" aria-hidden="true">
                                    <Icon name=IconName::Check size=IconSize::Sm />
                                </span>
                            })}
                        </span>
                    </button>
                }
            })
            .collect_view()
    };

    view! {
        <div
            node_ref=root_ref
            class="split-dest-wrap"
            class:split-dest-wrap-open=move || open.get()
        >
            <div class="split-btn-group">
                <button
                    type="button"
                    class="btn btn-primary btn-sm split-btn-main"
                    disabled=move || primary_disabled.get()
                    on:click=move |_| {
                        let _ = on_primary.try_run(());
                    }
                >
                    <Icon name=IconName::Plus size=IconSize::Sm />
                    <span>
                        {move || label.get()}
                        <span class="split-btn-space">
                            {move || format!(" \u{00B7} {}", current_space.get())}
                        </span>
                    </span>
                </button>
                <button
                    node_ref=caret_ref
                    type="button"
                    class="btn btn-primary btn-sm split-btn-caret"
                    aria-label="Choose destination space"
                    aria-haspopup="menu"
                    aria-expanded=move || if open.get() { "true" } else { "false" }
                    aria-activedescendant=active_descendant
                    disabled=move || caret_disabled.get() || allowed_spaces.get().is_empty()
                    on:click=move |_| {
                        let _ = on_toggle_menu.try_run(());
                    }
                    on:keydown=move |ev: web_sys::KeyboardEvent| {
                        if caret_disabled.get_untracked()
                            || allowed_spaces.get_untracked().is_empty()
                            || open.get_untracked()
                        {
                            return;
                        }
                        let key = ev.key();
                        if key == "ArrowDown" || key == "ArrowUp" {
                            ev.prevent_default();
                            let _ = on_toggle_menu.try_run(());
                        }
                    }
                >
                    <Icon name=IconName::ChevronDown size=IconSize::Sm />
                </button>
            </div>
            <Show when=move || open.get()>
                <Show
                    when=move || is_mobile_sheet.get()
                    fallback=move || {
                        let popover_cls = move || {
                            if flip_up.get() {
                                "menu-popover menu-popover-right menu-popover-up"
                            } else {
                                "menu-popover menu-popover-right"
                            }
                        };
                        view! {
                            <div
                                class=popover_cls
                                role="menu"
                                aria-label="Destination space"
                                aria-activedescendant=active_descendant
                            >
                                <div class="menu-group-label">"Import destination"</div>
                                {move || render_items(false)}
                            </div>
                        }
                    }
                >
                    <Portal>
                        <div class="sheet-layer">
                            <button
                                type="button"
                                class="scrim"
                                tabindex="-1"
                                aria-label="Close Import destination"
                                on:click=move |_| {
                                    let _ = on_toggle_menu.try_run(());
                                    focus_caret();
                                }
                            ></button>
                            <div
                                node_ref=sheet_ref
                                class="menu-sheet"
                                role="dialog"
                                aria-modal="true"
                                aria-label="Import destination"
                            >
                                <div class="menu-sheet-head">
                                    <span class="menu-sheet-title">"Import destination"</span>
                                    <button
                                        node_ref=sheet_close_ref
                                        type="button"
                                        class="icon-btn"
                                        aria-label="Close"
                                        on:click=move |_| {
                                            let _ = on_toggle_menu.try_run(());
                                            focus_caret();
                                        }
                                    >
                                        <Icon name=IconName::Close size=IconSize::Sm />
                                    </button>
                                </div>
                                <div
                                    class="menu-sheet-list"
                                    role="menu"
                                    aria-label="Destination space"
                                    aria-activedescendant=active_descendant
                                >
                                    {move || render_items(true)}
                                </div>
                            </div>
                        </div>
                    </Portal>
                </Show>
            </Show>
        </div>
    }
}

fn should_flip_up(force_up: bool, viewport_height: f64, rect_top: f64, rect_bottom: f64) -> bool {
    if force_up {
        return true;
    }
    let space_below = viewport_height - rect_bottom;
    let space_above = rect_top;
    space_below < 240.0 && space_above > space_below
}

fn resolve_space_list(spaces: Vec<SpaceName>, default_sp: &SpaceName) -> Vec<SpaceName> {
    if spaces.is_empty() {
        vec![default_sp.clone()]
    } else {
        spaces
    }
}

fn initial_space_focus_index(spaces: &[SpaceName], current: &SpaceName) -> Option<usize> {
    if spaces.is_empty() {
        return None;
    }
    spaces.iter().position(|sp| sp == current).or(Some(0))
}

fn step_space_focus_index(len: usize, current: Option<usize>, key: &str) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let last = len - 1;
    let next = match key {
        "Home" => 0,
        "End" => last,
        "ArrowDown" => match current {
            Some(cur) if cur < len => (cur + 1) % len,
            _ => 0,
        },
        _ => match current {
            Some(0) | None => last,
            Some(cur) if cur < len => cur - 1,
            Some(_) => last,
        },
    };
    Some(next)
}

#[cfg(test)]
mod tests {
    use myctx_types::SpaceName;

    use super::{
        initial_space_focus_index, resolve_space_list, should_flip_up, step_space_focus_index,
    };

    #[test]
    fn flip_up_honors_forced_flag_and_viewport_clearance() {
        assert!(should_flip_up(true, 900.0, 100.0, 130.0));
        assert!(!should_flip_up(false, 900.0, 100.0, 130.0));
        assert!(should_flip_up(false, 800.0, 620.0, 650.0));
        assert!(!should_flip_up(false, 300.0, 80.0, 110.0));
    }

    #[test]
    fn resolves_default_space_when_allowed_list_is_empty() -> anyhow::Result<()> {
        let personal = SpaceName::try_new("personal")?;
        let family = SpaceName::try_new("family")?;
        let other = SpaceName::try_new("other")?;
        assert_eq!(
            resolve_space_list(Vec::new(), &personal),
            vec![personal.clone()]
        );
        assert_eq!(
            resolve_space_list(vec![personal.clone(), family.clone()], &other),
            vec![personal, family]
        );
        Ok(())
    }

    #[test]
    fn initial_space_focus_prefers_selected_then_zero() -> anyhow::Result<()> {
        let personal = SpaceName::try_new("personal")?;
        let family = SpaceName::try_new("family")?;
        let unknown = SpaceName::try_new("unknown")?;
        let spaces = vec![personal.clone(), family.clone()];
        assert_eq!(initial_space_focus_index(&spaces, &family), Some(1));
        assert_eq!(initial_space_focus_index(&spaces, &unknown), Some(0));
        assert_eq!(initial_space_focus_index(&[], &personal), None);
        Ok(())
    }

    #[test]
    fn step_space_focus_wraps_around() {
        assert_eq!(step_space_focus_index(3, None, "ArrowDown"), Some(0));
        assert_eq!(step_space_focus_index(3, Some(0), "ArrowDown"), Some(1));
        assert_eq!(step_space_focus_index(3, Some(2), "ArrowDown"), Some(0));
        assert_eq!(step_space_focus_index(3, Some(0), "ArrowUp"), Some(2));
        assert_eq!(step_space_focus_index(3, None, "ArrowUp"), Some(2));
        assert_eq!(step_space_focus_index(3, Some(2), "Home"), Some(0));
        assert_eq!(step_space_focus_index(3, Some(0), "End"), Some(2));
        assert_eq!(step_space_focus_index(0, None, "ArrowDown"), None);
    }
}
