use std::sync::atomic::{AtomicU64, Ordering};

use leptos::ev;
use leptos::prelude::*;
use myctx_types::DocumentUuid;

static NEXT_PICKER_ID: AtomicU64 = AtomicU64::new(1);

/// Single selectable document option rendered by [`DocumentSearchPicker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocPickerOption {
    pub id: DocumentUuid,
    pub title: String,
    pub meta: String,
    pub badge: Option<String>,
    pub disabled: bool,
}

/// Accessible combobox/listbox search picker for choosing a document target.
#[component]
pub fn DocumentSearchPicker(
    #[prop(into)] query: Signal<String>,
    #[prop(into)] options: Signal<Vec<DocPickerOption>>,
    #[prop(optional, into)] loading: Signal<bool>,
    #[prop(optional, into)] error: Signal<Option<String>>,
    #[prop(optional, into)] disabled: Signal<bool>,
    #[prop(optional, into)] show_dropdown: Option<Signal<bool>>,
    #[prop(into)] placeholder: String,
    #[prop(into)] aria_label: String,
    #[prop(into)] listbox_label: String,
    #[prop(optional, default = "Searching documents...")] loading_label: &'static str,
    #[prop(optional, default = "No matching documents.")] empty_label: &'static str,
    #[prop(optional, default = "link-search-input")] input_class: &'static str,
    #[prop(optional, default = "link-search-results")] results_class: &'static str,
    #[prop(optional, default = "link-search-hit")] option_class: &'static str,
    #[prop(optional)] input_id: Option<&'static str>,
    on_input: Callback<String>,
    on_select: Callback<DocumentUuid>,
) -> impl IntoView {
    let uid = NEXT_PICKER_ID.fetch_add(1, Ordering::Relaxed);
    let listbox_id = format!("picker-{uid}-listbox");
    let listbox_id_ctrl = listbox_id.clone();
    let input_ref = NodeRef::<leptos::html::Input>::new();
    let (focus_idx, set_focus_idx) = signal(Option::<usize>::None);

    Effect::new(move || {
        options.track();
        set_focus_idx.set(None);
    });

    let dropdown_visible = move || show_dropdown.is_none_or(|s| s.get());
    let listbox_open = Signal::derive(move || {
        dropdown_visible()
            && error.with(Option::is_none)
            && !loading.get()
            && options.with(|opts| !opts.is_empty())
    });

    let active_descendant = move || {
        if !listbox_open.get() {
            return None;
        }
        let idx = focus_idx.get()?;
        let valid = options.with(|opts| opts.get(idx).is_some_and(|o| !o.disabled));
        valid.then(|| format!("picker-{uid}-opt-{idx}"))
    };

    view! {
        <>
            <input
                node_ref=input_ref
                id=input_id
                type="text"
                role="combobox"
                class=input_class
                autocomplete="off"
                maxlength="200"
                placeholder=placeholder
                aria-label=aria_label
                aria-autocomplete="list"
                aria-expanded=move || if listbox_open.get() { "true" } else { "false" }
                aria-controls=move || listbox_open.get().then(|| listbox_id_ctrl.clone())
                aria-activedescendant=active_descendant
                disabled=move || disabled.get()
                prop:value=move || query.get()
                on:input=move |ev| {
                    let _ = on_input.try_run(event_target_value(&ev));
                }
                on:keydown=move |ev: ev::KeyboardEvent| {
                    let key = ev.key();
                    match key.as_str() {
                        "ArrowDown" | "ArrowUp" | "Home" | "End" => {
                            if !listbox_open.get_untracked() {
                                return;
                            }
                            let opts = options.get_untracked();
                            if let Some(next) =
                                step_picker_index(&opts, focus_idx.get_untracked(), key.as_str())
                            {
                                ev.prevent_default();
                                set_focus_idx.set(Some(next));
                            }
                        }
                        "Enter" => {
                            if disabled.get_untracked() || !listbox_open.get_untracked() {
                                return;
                            }
                            if let Some(idx) = focus_idx.get_untracked() {
                                let opts = options.get_untracked();
                                if let Some(chosen) = opts.get(idx).filter(|o| !o.disabled) {
                                    ev.prevent_default();
                                    set_focus_idx.set(None);
                                    let _ = on_select.try_run(chosen.id);
                                }
                            }
                        }
                        "Escape" => {
                            ev.prevent_default();
                            ev.stop_propagation();
                            set_focus_idx.set(None);
                            if let Some(el) = input_ref.get_untracked() {
                                crate::ui::report_browser_error(el.blur(), "blur element");
                            }
                        }
                        _ => {}
                    }
                }
            />
            {move || {
                if let Some(err) = error.get() {
                    return Some(
                        view! {
                            <div class="field-error" role="alert">{err}</div>
                        }
                        .into_any(),
                    );
                }
                if !dropdown_visible() {
                    return None;
                }
                if loading.get() {
                    return Some(
                        view! {
                            <div class="hint u-mt-6" role="status">{loading_label}</div>
                        }
                        .into_any(),
                    );
                }
                let opts = options.get();
                if opts.is_empty() {
                    return Some(
                        view! {
                            <div class="hint u-mt-6">{empty_label}</div>
                        }
                        .into_any(),
                    );
                }
                let list_id = listbox_id.clone();
                let list_label = listbox_label.clone();
                Some(
                    view! {
                        <div
                            id=list_id
                            class=results_class
                            role="listbox"
                            aria-label=list_label
                        >
                            {opts
                                .into_iter()
                                .enumerate()
                                .map(|(idx, opt)| {
                                    let opt_id = format!("picker-{uid}-opt-{idx}");
                                    let opt_doc_id = opt.id;
                                    let opt_disabled = opt.disabled;
                                    let opt_title = opt.title;
                                    let opt_meta = opt.meta;
                                    let opt_badge = opt.badge;
                                    view! {
                                        <button
                                            type="button"
                                            id=opt_id
                                            class=option_class
                                            class:menu-item-focused=move || focus_idx.get() == Some(idx)
                                            role="option"
                                            aria-selected=move || {
                                                if focus_idx.get() == Some(idx) {
                                                    "true"
                                                } else {
                                                    "false"
                                                }
                                            }
                                            disabled=move || opt_disabled || disabled.get()
                                            on:mouseenter=move |_| {
                                                if !opt_disabled {
                                                    set_focus_idx.set(Some(idx));
                                                }
                                            }
                                            on:click=move |_| {
                                                if opt_disabled || disabled.get_untracked() {
                                                    return;
                                                }
                                                set_focus_idx.set(None);
                                                let _ = on_select.try_run(opt_doc_id);
                                            }
                                        >
                                            <span class="link-hit-title">{opt_title}</span>
                                            <span class="link-hit-meta tabular">
                                                <code>{opt_meta}</code>
                                                {opt_badge.map(|b| view! { <span>{b}</span> })}
                                            </span>
                                        </button>
                                    }
                                })
                                .collect_view()}
                        </div>
                    }
                    .into_any(),
                )
            }}
        </>
    }
}

pub(crate) fn step_picker_index(
    options: &[DocPickerOption],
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
        "ArrowUp" => match current.and_then(|cur| enabled.iter().position(|&idx| idx == cur)) {
            Some(0) | None => last,
            Some(pos) => enabled[pos - 1],
        },
        _ => return None,
    };
    Some(next)
}

#[cfg(test)]
mod tests {
    use myctx_types::DocumentUuid;

    use super::{DocPickerOption, step_picker_index};

    fn opt(title: &str, disabled: bool) -> DocPickerOption {
        DocPickerOption {
            id: DocumentUuid::now_v7(),
            title: title.to_string(),
            meta: "personal".to_string(),
            badge: None,
            disabled,
        }
    }

    #[test]
    fn step_picker_skips_disabled_and_wraps_around() {
        let opts = vec![
            opt("First", false),
            opt("Read-only", true),
            opt("Third", false),
            opt("Archived", true),
        ];

        assert_eq!(step_picker_index(&opts, None, "ArrowDown"), Some(0));
        assert_eq!(step_picker_index(&opts, Some(0), "ArrowDown"), Some(2));
        assert_eq!(step_picker_index(&opts, Some(2), "ArrowDown"), Some(0));

        assert_eq!(step_picker_index(&opts, None, "ArrowUp"), Some(2));
        assert_eq!(step_picker_index(&opts, Some(2), "ArrowUp"), Some(0));
        assert_eq!(step_picker_index(&opts, Some(0), "ArrowUp"), Some(2));

        assert_eq!(step_picker_index(&opts, Some(2), "Home"), Some(0));
        assert_eq!(step_picker_index(&opts, Some(0), "End"), Some(2));
        assert_eq!(step_picker_index(&opts, None, "Home"), Some(0));
        assert_eq!(step_picker_index(&opts, None, "End"), Some(2));

        // Stale or disabled current index falls back to first/last enabled option.
        assert_eq!(step_picker_index(&opts, Some(1), "ArrowDown"), Some(0));
        assert_eq!(step_picker_index(&opts, Some(99), "ArrowUp"), Some(2));

        // Unrecognized keys do not change selection.
        assert_eq!(step_picker_index(&opts, Some(0), "Tab"), None);
    }

    #[test]
    fn step_picker_handles_empty_and_all_disabled() {
        assert_eq!(step_picker_index(&[], None, "ArrowDown"), None);
        assert_eq!(step_picker_index(&[], Some(0), "Home"), None);

        let all_disabled = vec![opt("One", true), opt("Two", true)];
        assert_eq!(step_picker_index(&all_disabled, None, "ArrowDown"), None);
        assert_eq!(step_picker_index(&all_disabled, None, "ArrowUp"), None);
        assert_eq!(step_picker_index(&all_disabled, Some(0), "Home"), None);
        assert_eq!(step_picker_index(&all_disabled, Some(1), "End"), None);
    }
}
