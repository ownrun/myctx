use leptos::prelude::*;

use crate::icon::{Icon, IconName, IconSize};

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
    let personal_store = StoredValue::new(personal_space);
    let popover_cls = if open_up {
        "menu-popover menu-popover-right menu-popover-up"
    } else {
        "menu-popover menu-popover-right"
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
                    type="button"
                    class="btn btn-primary btn-sm split-btn-caret"
                    aria-label="Choose destination space"
                    aria-haspopup="menu"
                    aria-expanded=move || if open.get() { "true" } else { "false" }
                    disabled=move || caret_disabled.get() || allowed_spaces.get().is_empty()
                    on:click=move |_| {
                        let _ = on_toggle_menu.try_run(());
                    }
                >
                    <Icon name=IconName::ChevronDown size=IconSize::Sm />
                </button>
            </div>
            <Show when=move || open.get()>
                <div class=popover_cls role="menu" aria-label="Destination space">
                    <div class="menu-group-label">"Import destination"</div>
                    {move || {
                        let cur_sp = current_space.get();
                        let spaces = allowed_spaces.get();
                        let circles = circle_spaces.get();
                        let default_sp = personal_store.try_get_value().unwrap_or_default();
                        let list = if spaces.is_empty() {
                            vec![default_sp.clone()]
                        } else {
                            spaces
                        };
                        list.into_iter()
                            .map(|sp| {
                                let is_sel = sp == cur_sp;
                                let is_circle = if circles.is_empty() {
                                    sp != default_sp
                                } else {
                                    circles.iter().any(|c| c == &sp)
                                };
                                let sp_click = sp.clone();
                                view! {
                                    <button
                                        type="button"
                                        role="menuitem"
                                        class="menu-item"
                                        class:menu-item-checked=is_sel
                                        on:click=move |_| {
                                            let _ = on_select_space.try_run(sp_click.clone());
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
