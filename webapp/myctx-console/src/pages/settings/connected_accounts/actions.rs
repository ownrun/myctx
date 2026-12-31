use leptos::prelude::*;
use myctx_console_api::plugins::PluginView;

use super::model::BusyAction;
use crate::ui::SectionHead;

/// Test, pause and delete a plugin that never syncs on its own.
#[component]
pub(super) fn PluginActions(
    live_plugin: Signal<Option<PluginView>>,
    busy: Signal<Option<BusyAction>>,
    saving: ReadSignal<bool>,
    pause_hint: &'static str,
    delete_hint: &'static str,
    on_test: Callback<PluginView>,
    on_toggle: Callback<PluginView>,
    on_delete: Callback<PluginView>,
) -> impl IntoView {
    let is_busy = move || saving.get() || busy.get().is_some();

    move || {
        live_plugin.get().map(|src| {
            let src_test = src.clone();
            let src_toggle = src.clone();
            let src_delete = src.clone();
            let is_enabled = src.enabled;
            view! {
                <section class="section-block" aria-label="Plugin actions">
                    <SectionHead title="Manage plugin" />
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
                                <span class="row-title">{if is_enabled { "Pause plugin" } else { "Resume plugin" }}</span>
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
                                <span class="row-title">"Delete plugin"</span>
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
