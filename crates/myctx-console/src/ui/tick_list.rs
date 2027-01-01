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

/// Rows with a box to tick, `limit` of them at once. `ticked` holds the numbers of the ticked ones. Nothing can be ticked
/// while a request is `busy`.
#[component]
pub fn TickList(
    #[prop(into)] legend: String,
    rows: Vec<TickRow>,
    ticked: RwSignal<BTreeSet<usize>>,
    limit: usize,
    #[prop(into)] busy: Signal<bool>,
) -> impl IntoView {
    let enabled: BTreeSet<usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(number, row)| (!row.disabled).then_some(number))
        .collect();
    let too_many = enabled.len() > limit;
    // The first ones, if not all can be ticked.
    let offered: BTreeSet<usize> = enabled.iter().copied().take(limit).collect();
    view! {
        <fieldset
            class="tick-list"
            disabled=move || busy.get()
            aria-describedby=too_many.then_some("tick-list-limit")
        >
            <legend>{legend}</legend>
            {too_many.then(|| view! {
                <small id="tick-list-limit">{format!("You can tick up to {limit} at once. ")}</small>
                <small role="status">
                    {move || ticked.with(|set| set.len() >= limit)
                        .then(|| format!("{limit} ticked. Untick one to pick another. "))}
                </small>
            })}
            {(enabled.len() > 1).then(|| view! {
                <button
                    type="button"
                    class="inline-link"
                    on:click=move |_| {
                        ticked.update(|set| {
                            if *set == offered { set.clear() } else { set.clone_from(&offered) }
                        });
                    }
                >
                    {if too_many { format!("The first {limit} or none") } else { "All or none".to_string() }}
                </button>
            })}
            <div class="tick-rows">
                {rows.into_iter().enumerate().map(|(number, row)| view! {
                    <label class="tick-row">
                        <input
                            type="checkbox"
                            disabled=move || row.disabled
                                || ticked.with(|set| set.len() >= limit && !set.contains(&number))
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
