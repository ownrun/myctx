use leptos::prelude::*;
use myctx_console_api::connected_accounts::ConnectedAccountView;

use super::model::BusyAction;
use crate::ui::SectionHead;

/// Test, pause and delete a connected account that never syncs on its own.
#[component]
pub(super) fn ConnectedAccountActions(
    live_connected_account: Signal<Option<ConnectedAccountView>>,
    busy: Signal<Option<BusyAction>>,
    saving: ReadSignal<bool>,
    pause_hint: &'static str,
    delete_hint: &'static str,
    on_test: Callback<ConnectedAccountView>,
    on_toggle: Callback<ConnectedAccountView>,
    on_delete: Callback<ConnectedAccountView>,
) -> impl IntoView {
    let is_busy = move || saving.get() || busy.get().is_some();

    move || {
        live_connected_account.get().map(|src| {
            let src_test = src.clone();
            let src_toggle = src.clone();
            let src_delete = src.clone();
            let is_enabled = src.enabled;
            view! {
                <section class="section-block" aria-label="Connected account actions">
                    <SectionHead title="Manage connected account" />
                    <div class="flush-list">
                        <div class="flush-row">
                            <div class="row-main">
                                <span class="row-title">"Test connection"</span>
                            </div>
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=is_busy
                                on:click=move |_| {
                                    let _ = on_test.try_run(src_test.clone());
                                }
                            >
                                {move || if busy.get() == Some(BusyAction::Test) { "Testing..." } else { "Test connection" }}
                            </button>
                        </div>

                        <div class="flush-row">
                            <div class="row-main">
                                <span class="row-title">{if is_enabled { "Pause connected account" } else { "Resume connected account" }}</span>
                                {is_enabled.then(|| view! {
                                    <span class="row-sub">{pause_hint}</span>
                                })}
                            </div>
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=is_busy
                                on:click=move |_| {
                                    let _ = on_toggle.try_run(src_toggle.clone());
                                }
                            >
                                {move || if busy.get() == Some(BusyAction::Toggle) {
                                    "Updating..."
                                } else if is_enabled {
                                    "Pause"
                                } else {
                                    "Resume"
                                }}
                            </button>
                        </div>

                        <div class="flush-row">
                            <div class="row-main">
                                <span class="row-title">"Delete connected account"</span>
                                <span class="row-sub">{delete_hint}</span>
                            </div>
                            <button
                                type="button"
                                class="btn btn-sm btn-danger"
                                disabled=is_busy
                                on:click=move |_| {
                                    let _ = on_delete.try_run(src_delete.clone());
                                }
                            >
                                "Delete"
                            </button>
                        </div>
                    </div>
                </section>
            }
        })
    }
}
