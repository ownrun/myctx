use std::sync::atomic::{AtomicU64, Ordering};

use leptos::ev;
use leptos::prelude::*;

use crate::icon::{Icon, IconName, IconSize};

static NEXT_DEST_MENU_ID: AtomicU64 = AtomicU64::new(1);

/// Split primary action button paired with a destination-space picker menu.
#[component]
pub fn DestSplitButton(
    #[prop(into)] label: Signal<String>,
    #[prop(into)] current_space: Signal<String>,
    #[prop(into)] allowed_spaces: Signal<Vec<String>>,
    #[prop(optional, into)] circle_spaces: Signal<Vec<String>>,
    #[prop(into)] personal_space: String,
    #[prop(into)] open: Signal<bool>,
    #[prop(optional, into)] primary_disabled: Signal<bool>,
    #[prop(optional, into)] caret_disabled: Signal<bool>,
    #[prop(optional)] open_up: bool,
    on_primary: Callback<()>,
    on_toggle_menu: Callback<()>,
    on_select_space: Callback<String>,
) -> impl IntoView {
    let uid = NEXT_DEST_MENU_ID.fetch_add(1, Ordering::Relaxed);
    let personal_store = StoredValue::new(personal_space);
    let (focus_idx, set_focus_idx) = signal(Option::<usize>::None);
    let caret_ref = NodeRef::<leptos::html::Button>::new();
    let popover_cls = if open_up {
        "menu-popover menu-popover-right menu-popover-up"
    } else {
        "menu-popover menu-popover-right"
    };

    let focus_caret = move || {
        if let Some(btn) = caret_ref.get_untracked() {
            crate::hooks::try_focus(&btn);
        }
    };

    Effect::new(move || {
        if open.get() {
            let default_sp = personal_store.try_get_value().unwrap_or_default();
            let list = resolve_space_list(allowed_spaces.get_untracked(), &default_sp);
            let cur_sp = current_space.get_untracked();
            set_focus_idx.set(initial_space_focus_index(&list, &cur_sp));
        } else {
            set_focus_idx.set(None);
        }
    });

    let key_handle = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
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
            "ArrowDown" | "ArrowUp" | "Home" | "End" => {
                ev.prevent_default();
                ev.stop_propagation();
                let default_sp = personal_store.try_get_value().unwrap_or_default();
                let list = resolve_space_list(allowed_spaces.get_untracked(), &default_sp);
                if let Some(next) =
                    step_space_focus_index(list.len(), focus_idx.get_untracked(), key.as_str())
                {
                    set_focus_idx.set(Some(next));
                }
            }
            "Enter" | " " => {
                if let Some(idx) = focus_idx.get_untracked() {
                    let default_sp = personal_store.try_get_value().unwrap_or_default();
                    let list = resolve_space_list(allowed_spaces.get_untracked(), &default_sp);
                    if let Some(space) = list.get(idx).cloned() {
                        ev.prevent_default();
                        ev.stop_propagation();
                        let _ = on_select_space.try_run(space);
                        focus_caret();
                    }
                }
            }
            "Tab" => {
                let _ = on_toggle_menu.try_run(());
            }
            _ => {}
        }
    });
    on_cleanup(move || {
        key_handle.remove();
    });

    let active_descendant = move || {
        if !open.get() {
            return None;
        }
        let idx = focus_idx.get()?;
        let default_sp = personal_store.try_get_value().unwrap_or_default();
        let len = resolve_space_list(allowed_spaces.get(), &default_sp).len();
        (idx < len).then(|| format!("dest-{uid}-opt-{idx}"))
    };

    view! {
        <div class="split-dest-wrap">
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
                        <Show when=move || !current_space.get().trim().is_empty()>
                            <span class="split-btn-space">
                                {move || format!(" \u{00B7} {}", current_space.get())}
                            </span>
                        </Show>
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
                <div
                    class=popover_cls
                    role="menu"
                    aria-label="Destination space"
                    aria-activedescendant=active_descendant
                >
                    <div class="menu-group-label">"Import destination"</div>
                    {move || {
                        let cur_sp = current_space.get();
                        let spaces = allowed_spaces.get();
                        let circles = circle_spaces.get();
                        let default_sp = personal_store.try_get_value().unwrap_or_default();
                        let list = resolve_space_list(spaces, &default_sp);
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
                                        class:menu-item-checked=is_sel
                                        class:menu-item-focused=move || focus_idx.get() == Some(idx)
                                        on:click=move |_| {
                                            let _ = on_select_space.try_run(sp_click.clone());
                                            focus_caret();
                                        }
                                        on:mouseenter=move |_| {
                                            set_focus_idx.set(Some(idx));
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
                                            <span class="menu-item-label">{sp}</span>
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
                    }}
                </div>
            </Show>
        </div>
    }
}

fn resolve_space_list(spaces: Vec<String>, default_sp: &str) -> Vec<String> {
    if spaces.is_empty() {
        vec![default_sp.to_string()]
    } else {
        spaces
    }
}

fn initial_space_focus_index(spaces: &[String], current: &str) -> Option<usize> {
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
    use super::{initial_space_focus_index, resolve_space_list, step_space_focus_index};

    #[test]
    fn resolves_default_space_when_allowed_list_is_empty() {
        assert_eq!(
            resolve_space_list(Vec::new(), "personal"),
            vec!["personal".to_string()]
        );
        assert_eq!(
            resolve_space_list(vec!["personal".to_string(), "family".to_string()], "other"),
            vec!["personal".to_string(), "family".to_string()]
        );
    }

    #[test]
    fn initial_space_focus_prefers_selected_then_zero() {
        let spaces = vec!["personal".to_string(), "family".to_string()];
        assert_eq!(initial_space_focus_index(&spaces, "family"), Some(1));
        assert_eq!(initial_space_focus_index(&spaces, "unknown"), Some(0));
        assert_eq!(initial_space_focus_index(&[], "personal"), None);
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
