use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::NewAgentDefaults;

use crate::api::{ApiCall, ApiClientError, ConsoleApi};
use crate::ui::{AliveGuard, FlashError, ToggleSwitch};

/// Lets a person start every new agent without access to any record.
#[component]
pub(super) fn NewAgentLimit(
    api: ConsoleApi,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let (limited, set_limited) = signal(Option::<bool>::None);
    let (busy, set_busy) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);

    let run = move |call: ApiCall<NewAgentDefaults>| {
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_busy.set(true);
        set_error.set(None);
        spawn_local(async move {
            let res = call.await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(defaults) => {
                    let _ = set_limited.try_set(Some(defaults.limited));
                }
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                Err(err) => {
                    let _ = set_error.try_set(Some(err.message));
                }
            }
            let _ = set_busy.try_set(false);
        });
    };
    let load = move || {
        if let Some(client) = api_store.try_get_value() {
            run(client.agent_defaults());
        }
    };
    Effect::new(load);

    view! {
        {move || error.get().map(|message| view! {
            <FlashError
                message=format!("Could not load or save the setting for new assistants: {message}")
                on_retry=Callback::new(move |()| load())
            />
        })}
        <div class="toggle-row">
            <div class="row-main">
                <div class="row-title">"Limit new assistants"</div>
                <div class="row-sub">
                    "An assistant that connects for the first time finds nothing until you select documents, files or circles for it. Assistants that already connected keep their access."
                </div>
            </div>
            <ToggleSwitch
                checked=Signal::derive(move || limited.get().unwrap_or(false))
                aria_label="Limit new assistants"
                disabled=Signal::derive(move || busy.get() || limited.get().is_none())
                on_toggle=Callback::new(move |()| {
                    if let (Some(now), Some(client)) = (limited.get_untracked(), api_store.try_get_value()) {
                        run(client.set_agent_defaults(&NewAgentDefaults { limited: !now }));
                    }
                })
            />
        </div>
    }
}
