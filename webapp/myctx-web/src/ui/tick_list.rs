use std::collections::BTreeSet;

use leptos::prelude::*;

use crate::ui::icon::{Icon, IconName, IconSize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickRow {
    pub label: String,
    /// What to know before ticking it, or why that is not possible.
    pub note: String,
    pub sensitive: bool,
    pub disabled: bool,
}

/// Rows with a box to tick. `ticked` holds the numbers of the ticked ones.
#[component]
pub fn TickList(
    #[prop(into)] legend: String,
    rows: Vec<TickRow>,
    ticked: RwSignal<BTreeSet<usize>>,
) -> impl IntoView {
    let enabled: BTreeSet<usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(number, row)| (!row.disabled).then_some(number))
        .collect();
    view! {
        <fieldset class="tick-list">
            <legend>{legend}</legend>
            {(enabled.len() > 1).then(|| view! {
                <button
                    type="button"
                    class="inline-link"
                    on:click=move |_| {
                        ticked.update(|set| {
                            if *set == enabled { set.clear() } else { set.clone_from(&enabled) }
                        });
                    }
                >
                    "All or none"
                </button>
            })}
            <div class="tick-rows">
                {rows.into_iter().enumerate().map(|(number, row)| view! {
                    <label class="tick-row">
                        <input
                            type="checkbox"
                            disabled=row.disabled
                            prop:checked=move || ticked.with(|set| set.contains(&number))
                            on:change=move |ev| {
                                let on = event_target_checked(&ev);
                                ticked.update(|set| {
                                    if on { set.insert(number) } else { set.remove(&number) };
                                });
                            }
                        />
                        <span class="tick-text">
                            <span>
                                {row.label}
                                {row.sensitive.then(|| view! {
                                    " "
                                    <span class="files-row-sensitive-pill">
                                        <Icon name=IconName::Lock size=IconSize::Sm />
                                        "Sensitive"
                                    </span>
                                })}
                            </span>
                            {(!row.note.is_empty()).then(|| view! { <small>{row.note}</small> })}
                        </span>
                    </label>
                }).collect_view()}
            </div>
        </fieldset>
    }
}
