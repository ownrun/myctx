use std::sync::atomic::{AtomicU64, Ordering};

use leptos::ev;
use leptos::portal::Portal;
use leptos::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;

use crate::icon::{Icon, IconName, IconSize};

static NEXT_DROPDOWN_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropdownOption {
    pub value: String,
    pub label: String,
    pub hint: Option<String>,
    pub detail: Option<String>,
    pub group: Option<String>,
    pub icon: Option<IconName>,
    pub checked: bool,
    pub disabled: bool,
    pub danger: bool,
}

impl DropdownOption {
    pub fn new(value: impl Into<String>, label: impl Into<String>) -> Self {
        Self {
            value: value.into(),
            label: label.into(),
            hint: None,
            detail: None,
            group: None,
            icon: None,
            checked: false,
            disabled: false,
            danger: false,
        }
    }

    #[must_use]
    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    #[must_use]
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    #[must_use]
    pub fn group(mut self, group: impl Into<String>) -> Self {
        self.group = Some(group.into());
        self
    }

    #[must_use]
    pub fn icon(mut self, icon: IconName) -> Self {
        self.icon = Some(icon);
        self
    }

    #[must_use]
    pub fn checked(mut self, checked: bool) -> Self {
        self.checked = checked;
        self
    }

    #[must_use]
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.disabled = disabled;
        self
    }

    #[must_use]
    pub fn danger(mut self, danger: bool) -> Self {
        self.danger = danger;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DropdownVariant {
    #[default]
    Ghost,
    Secondary,
    Select,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DropdownAlign {
    Left,
    #[default]
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DropdownSize {
    #[default]
    Sm,
    Md,
}

#[component]
pub fn DropdownMenu(
    #[prop(into)] label: Signal<String>,
    #[prop(into)] aria_label: Signal<String>,
    #[prop(into)] options: Signal<Vec<DropdownOption>>,
    #[prop(optional)] icon: Option<IconName>,
    #[prop(default = false)] icon_only: bool,
    #[prop(default = DropdownAlign::Right)] align: DropdownAlign,
    #[prop(default = DropdownVariant::Ghost)] variant: DropdownVariant,
    #[prop(default = DropdownSize::Sm)] size: DropdownSize,
    #[prop(default = false)] full_width: bool,
    #[prop(into, optional)] placeholder: Option<Signal<bool>>,
    #[prop(default = false)] compact: bool,
    #[prop(into, optional)] active: Option<Signal<bool>>,
    #[prop(into, optional)] disabled: Option<Signal<bool>>,
    #[prop(into, optional)] sheet_title: Option<Signal<String>>,
    #[prop(into, optional)] title: Option<Signal<String>>,
    #[prop(into, optional)] id: Option<String>,
    #[prop(optional)] on_open_change: Option<Callback<bool>>,
    on_select: Callback<String>,
) -> impl IntoView {
    let uid = NEXT_DROPDOWN_ID.fetch_add(1, Ordering::Relaxed);
    let (open, set_open) = signal(false);
    let (flip_up, set_flip_up) = signal(false);
    let (is_mobile_sheet, set_is_mobile_sheet) = signal(false);
    let (focus_idx, set_focus_idx) = signal(Option::<usize>::None);
    let root_ref = NodeRef::<leptos::html::Div>::new();
    let trigger_ref = NodeRef::<leptos::html::Button>::new();
    let sheet_ref = NodeRef::<leptos::html::Div>::new();
    let sheet_close_ref = NodeRef::<leptos::html::Button>::new();

    let focus_trigger = move || {
        if let Some(btn) = trigger_ref.get_untracked() {
            crate::hooks::try_focus(&btn);
        }
    };

    Effect::new(move || {
        if open.get()
            && is_mobile_sheet.get()
            && let Some(btn) = sheet_close_ref.get()
            && !crate::hooks::try_focus(&btn)
        {
            request_animation_frame(move || {
                if open.try_get_untracked() == Some(true)
                    && is_mobile_sheet.try_get_untracked() == Some(true)
                {
                    crate::hooks::try_focus(&btn);
                }
            });
        }
    });

    let is_disabled = move || disabled.is_some_and(|d| d.get());
    let is_disabled_untracked = move || disabled.is_some_and(|d| d.get_untracked());
    let is_active = move || active.is_some_and(|a| a.get());
    let is_placeholder = move || placeholder.is_some_and(|p| p.get());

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
        let Some(trigger) = trigger_ref.get_untracked() else {
            set_flip_up.set(false);
            return;
        };
        let rect = trigger.get_bounding_client_rect();
        let vh = window
            .inner_height()
            .ok()
            .and_then(|v| v.as_f64())
            .unwrap_or(800.0);
        let space_below = vh - rect.bottom();
        let space_above = rect.top();
        set_flip_up.set(space_below < 240.0 && space_above > space_below);
    };

    let toggle_open = move |next: bool| {
        if is_disabled_untracked() && next {
            return;
        }
        if open.get_untracked() == next {
            return;
        }
        if next {
            compute_placement();
            let opts = options.get_untracked();
            set_focus_idx.set(initial_focus_index(&opts));
        } else {
            set_focus_idx.set(None);
        }
        set_open.set(next);
        if let Some(cb) = on_open_change {
            let _ = cb.try_run(next);
        }
    };

    let mousedown_handle = window_event_listener(ev::mousedown, move |ev: web_sys::MouseEvent| {
        if !open.get_untracked() || is_mobile_sheet.get_untracked() {
            return;
        }
        let inside = root_ref
            .get_untracked()
            .zip(ev.target().and_then(|t| t.dyn_into::<web_sys::Node>().ok()))
            .is_some_and(|(root, target)| root.contains(Some(&target)));
        if !inside {
            toggle_open(false);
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
                    toggle_open(false);
                    focus_trigger();
                }
                "Tab" => {
                    if is_mobile_sheet.get_untracked() {
                        if let Some(sheet) = sheet_ref.get_untracked() {
                            crate::hooks::trap_dialog_tab(sheet.as_ref(), &ev);
                        }
                    } else {
                        toggle_open(false);
                    }
                }
                "ArrowDown" | "ArrowUp" | "Home" | "End" => {
                    ev.prevent_default();
                    ev.stop_propagation();
                    let opts = options.get_untracked();
                    if let Some(next) =
                        step_focus_index(&opts, focus_idx.get_untracked(), key.as_str())
                    {
                        set_focus_idx.set(Some(next));
                        if is_mobile_sheet.get_untracked()
                            && let Some(el) = web_sys::window()
                                .and_then(|w| w.document())
                                .and_then(|d| d.get_element_by_id(&format!("dd-{uid}-opt-{next}")))
                                .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
                        {
                            crate::hooks::try_focus(&el);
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
                        let opts = options.get_untracked();
                        if let Some(chosen) = opts.get(idx).filter(|o| !o.disabled) {
                            ev.prevent_default();
                            ev.stop_propagation();
                            let val = chosen.value.clone();
                            toggle_open(false);
                            let _ = on_select.try_run(val);
                            focus_trigger();
                        }
                    }
                }
                _ => {}
            }
        });
    if let Some(win) = web_sys::window() {
        crate::report_browser_error(
            win.add_event_listener_with_callback_and_bool(
                "keydown",
                keydown_closure.as_ref().unchecked_ref(),
                true,
            ),
            "register dropdown keydown listener",
        );
    }
    let keydown_store = StoredValue::new_local(Some(keydown_closure));

    on_cleanup(move || {
        mousedown_handle.remove();
        resize_handle.remove();
        keydown_store.update_value(|slot| {
            if let Some(cb) = slot.take()
                && let Some(win) = web_sys::window()
            {
                crate::report_browser_error(
                    win.remove_event_listener_with_callback_and_bool(
                        "keydown",
                        cb.as_ref().unchecked_ref(),
                        true,
                    ),
                    "remove dropdown keydown listener",
                );
            }
        });
    });

    let effective_sheet_title = move || {
        sheet_title
            .map(|s| s.get())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| aria_label.get())
    };

    let is_select = variant == DropdownVariant::Select;
    let role_list = if is_select { "listbox" } else { "menu" };
    let role_item = if is_select { "option" } else { "menuitem" };

    let active_descendant = move || {
        if !open.get() {
            return None;
        }
        let idx = focus_idx.get()?;
        let valid = options.with(|opts| opts.get(idx).is_some_and(|o| !o.disabled));
        valid.then(|| format!("dd-{uid}-opt-{idx}"))
    };

    let render_options = move |sheet_mode: bool| {
        let opts = options.get();
        opts.iter()
            .enumerate()
            .map(|(i, opt)| {
                let opt_id = format!("dd-{uid}-opt-{i}");
                let prev_group = i.checked_sub(1).and_then(|p| opts.get(p)).and_then(|o| o.group.as_deref());
                let show_group = opt.group.as_deref().is_some_and(|g| prev_group != Some(g));
                let group_label = opt.group.clone().unwrap_or_default();
                let opt_value = opt.value.clone();
                let opt_label = opt.label.clone();
                let opt_hint = opt.hint.clone();
                let opt_detail = opt.detail.clone();
                let opt_icon = opt.icon;
                let opt_checked = opt.checked;
                let opt_disabled = opt.disabled;
                let opt_danger = opt.danger;

                view! {
                    {show_group.then(|| {
                        let cls = if i > 0 {
                            "menu-group-label menu-group-label-spaced"
                        } else {
                            "menu-group-label"
                        };
                        view! { <div class=cls>{group_label}</div> }
                    })}
                    <button
                        id=opt_id
                        type="button"
                        role=role_item
                        aria-selected=is_select.then_some(if opt_checked { "true" } else { "false" })
                        aria-current=(!is_select && opt_checked).then_some("true")
                        disabled=opt_disabled
                        class=move || {
                            let mut cls = String::from("menu-item");
                            if sheet_mode {
                                cls.push_str(" menu-sheet-item");
                            }
                            if opt_checked {
                                cls.push_str(" menu-item-checked");
                            }
                            if opt_danger {
                                cls.push_str(" menu-item-danger");
                            }
                            if focus_idx.get() == Some(i) {
                                cls.push_str(" menu-item-focused");
                            }
                            cls
                        }
                        on:click=move |_| {
                            if opt_disabled {
                                return;
                            }
                            toggle_open(false);
                            let _ = on_select.try_run(opt_value.clone());
                            focus_trigger();
                        }
                        on:mouseenter=move |_| {
                            if !sheet_mode {
                                set_focus_idx.set(Some(i));
                            }
                        }
                        on:focus=move |_| {
                            if sheet_mode && !opt_disabled {
                                set_focus_idx.set(Some(i));
                            }
                        }
                    >
                        <span class="menu-item-main">
                            {opt_icon.map(|ic| view! { <Icon name=ic size=IconSize::Sm /> })}
                            <span class="menu-item-copy">
                                <span class="menu-item-label">{opt_label}</span>
                                {opt_hint.map(|h| view! { <span class="menu-item-hint">{h}</span> })}
                            </span>
                        </span>
                        <span class="menu-item-end">
                            {opt_detail.map(|d| view! { <span class="menu-item-detail tabular">{d}</span> })}
                            {opt_checked.then(|| view! {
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
            class=move || {
                let mut cls = String::from("menu-anchor");
                if full_width {
                    cls.push_str(" menu-anchor-full");
                }
                if open.get() {
                    cls.push_str(" menu-anchor-open");
                }
                cls
            }
        >
            <button
                node_ref=trigger_ref
                id=id
                type="button"
                class=move || {
                    let mut cls = String::from("menu-trigger");
                    match variant {
                        DropdownVariant::Secondary => cls.push_str(" menu-trigger-secondary"),
                        DropdownVariant::Select => cls.push_str(" menu-trigger-select"),
                        DropdownVariant::Ghost => {}
                    }
                    if size == DropdownSize::Md {
                        cls.push_str(" menu-trigger-md");
                    }
                    if full_width {
                        cls.push_str(" menu-trigger-full");
                    }
                    if is_placeholder() {
                        cls.push_str(" menu-trigger-placeholder");
                    }
                    if compact {
                        cls.push_str(" menu-trigger-compact");
                    }
                    if icon_only {
                        cls.push_str(" menu-trigger-icon-only");
                    }
                    if open.get() || is_active() {
                        cls.push_str(" menu-trigger-open");
                    }
                    cls
                }
                aria-label=move || aria_label.get()
                aria-haspopup=role_list
                aria-expanded=move || if open.get() { "true" } else { "false" }
                aria-activedescendant=active_descendant
                disabled=is_disabled
                title=move || title.map(|t| t.get()).filter(|s| !s.is_empty())
                on:click=move |_| toggle_open(!open.get_untracked())
                on:keydown=move |ev: web_sys::KeyboardEvent| {
                    if is_disabled_untracked() || open.get_untracked() {
                        return;
                    }
                    let key = ev.key();
                    if key == "ArrowDown" || key == "ArrowUp" {
                        ev.prevent_default();
                        toggle_open(true);
                    }
                }
            >
                <span class="menu-trigger-body">
                    {icon.map(|ic| view! { <Icon name=ic size=IconSize::Sm /> })}
                    {(!icon_only).then(|| view! {
                        <span class="menu-trigger-label">{move || label.get()}</span>
                    })}
                </span>
                {(!icon_only).then(|| view! {
                    <span class="menu-caret">
                        <Icon name=IconName::ChevronDown size=IconSize::Sm />
                    </span>
                })}
            </button>

            <Show when=move || open.get()>
                <Show
                    when=move || is_mobile_sheet.get()
                    fallback=move || {
                        let popover_cls = move || {
                            let mut cls = String::from("menu-popover");
                            match align {
                                DropdownAlign::Left => cls.push_str(" menu-popover-left"),
                                DropdownAlign::Right => cls.push_str(" menu-popover-right"),
                            }
                            if flip_up.get() {
                                cls.push_str(" menu-popover-up");
                            }
                            if full_width {
                                cls.push_str(" menu-popover-match-width");
                            }
                            cls
                        };
                        view! {
                            <div
                                class=popover_cls
                                role=role_list
                                aria-label=move || aria_label.get()
                                aria-activedescendant=active_descendant
                            >
                                {move || render_options(false)}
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
                                aria-label=move || format!("Close {}", effective_sheet_title())
                                on:click=move |_| {
                                    toggle_open(false);
                                    focus_trigger();
                                }
                            ></button>
                            <div
                                node_ref=sheet_ref
                                class="menu-sheet"
                                role="dialog"
                                aria-modal="true"
                                aria-label=effective_sheet_title
                            >
                                <div class="menu-sheet-head">
                                    <span class="menu-sheet-title">{effective_sheet_title}</span>
                                    <button
                                        node_ref=sheet_close_ref
                                        type="button"
                                        class="icon-btn"
                                        aria-label="Close"
                                        on:click=move |_| {
                                            toggle_open(false);
                                            focus_trigger();
                                        }
                                    >
                                        <Icon name=IconName::Close size=IconSize::Sm />
                                    </button>
                                </div>
                                <div
                                    class="menu-sheet-list"
                                    role=role_list
                                    aria-label=effective_sheet_title
                                    aria-activedescendant=active_descendant
                                >
                                    {move || render_options(true)}
                                </div>
                            </div>
                        </div>
                    </Portal>
                </Show>
            </Show>
        </div>
    }
}

fn initial_focus_index(options: &[DropdownOption]) -> Option<usize> {
    options
        .iter()
        .position(|o| o.checked && !o.disabled)
        .or_else(|| options.iter().position(|o| !o.disabled))
}

fn step_focus_index(
    options: &[DropdownOption],
    current: Option<usize>,
    key: &str,
) -> Option<usize> {
    let enabled: Vec<usize> = options
        .iter()
        .enumerate()
        .filter_map(|(i, o)| (!o.disabled).then_some(i))
        .collect();
    let (&first, &last) = (enabled.first()?, enabled.last()?);
    let next = match key {
        "Home" => first,
        "End" => last,
        "ArrowDown" => match current.and_then(|cur| enabled.iter().position(|&idx| idx == cur)) {
            Some(pos) => enabled[(pos + 1) % enabled.len()],
            None => first,
        },
        _ => match current.and_then(|cur| enabled.iter().position(|&idx| idx == cur)) {
            Some(0) | None => last,
            Some(pos) => enabled[pos - 1],
        },
    };
    Some(next)
}

#[cfg(test)]
mod tests {
    use super::{DropdownOption, initial_focus_index, step_focus_index};

    #[test]
    fn initial_focus_prefers_enabled_checked_then_first_enabled() {
        let opts = vec![
            DropdownOption::new("a", "A").disabled(true).checked(true),
            DropdownOption::new("b", "B"),
            DropdownOption::new("c", "C").checked(true),
        ];
        assert_eq!(initial_focus_index(&opts), Some(2));

        let unchecked = vec![
            DropdownOption::new("a", "A").disabled(true),
            DropdownOption::new("b", "B"),
        ];
        assert_eq!(initial_focus_index(&unchecked), Some(1));

        let all_disabled = vec![DropdownOption::new("a", "A").disabled(true)];
        assert_eq!(initial_focus_index(&all_disabled), None);
    }

    #[test]
    fn step_focus_skips_disabled_and_wraps_around() {
        let opts = vec![
            DropdownOption::new("a", "A"),
            DropdownOption::new("b", "B").disabled(true),
            DropdownOption::new("c", "C"),
            DropdownOption::new("d", "D").disabled(true),
        ];
        assert_eq!(step_focus_index(&opts, None, "ArrowDown"), Some(0));
        assert_eq!(step_focus_index(&opts, Some(0), "ArrowDown"), Some(2));
        assert_eq!(step_focus_index(&opts, Some(2), "ArrowDown"), Some(0));
        assert_eq!(step_focus_index(&opts, Some(0), "ArrowUp"), Some(2));
        assert_eq!(step_focus_index(&opts, None, "ArrowUp"), Some(2));
        assert_eq!(step_focus_index(&opts, Some(2), "Home"), Some(0));
        assert_eq!(step_focus_index(&opts, Some(0), "End"), Some(2));
        assert_eq!(step_focus_index(&[], None, "ArrowDown"), None);
    }
}
