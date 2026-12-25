use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_ui::{AliveGuard, FlashError, LoadingBox, SectionHead, format_relative_past};
use myctx_wire::content::SecretReadView;
use uuid::Uuid;

/// Shows a document's owner who read its secrets.
#[component]
pub(super) fn SecretReads(
    api: ConsoleApi,
    document_id: Uuid,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let api_store = StoredValue::new(api);
    let (reads, set_reads) = signal(Option::<Result<Vec<SecretReadView>, ApiClientError>>::None);
    let load = move || {
        let (Some(client), Some(alive_tok)) = (api_store.try_get_value(), alive.token()) else {
            return;
        };
        set_reads.set(None);
        spawn_local(async move {
            let res = client.document_secret_reads(document_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Err(err) if err.requires_auth_redirect() => {
                    let _ = on_auth_err.try_run(err);
                }
                res => {
                    let _ = set_reads.try_set(Some(res));
                }
            }
        });
    };
    Effect::new(load);

    view! {
        <section class="section-block" aria-label="Who read the secrets">
            <SectionHead title="Who read the secrets" />
            {move || match reads.get() {
                None => view! { <LoadingBox message="Loading reads..." /> }.into_any(),
                Some(Err(err)) => view! {
                    <FlashError message=err.message on_retry=Callback::new(move |()| load()) />
                }.into_any(),
                Some(Ok(rows)) if rows.is_empty() => view! {
                    <div class="flush-empty">"No reads recorded."</div>
                }.into_any(),
                Some(Ok(rows)) => view! {
                    <div class="flush-list">
                        {rows.into_iter().map(|row| {
                            let when = format_relative_past(Some(&row.read_at), &row.read_at);
                            // An app can call itself "Console".
                            let (through, agent) = row.agent.map_or(("Console", String::new()), |name| ("Agent: ", name));
                            let target = if row.is_file { format!("File: {}", row.target) } else { row.target };
                            view! {
                                <div class="flush-row">
                                    <div class="row-main">
                                        <div class="row-title-line">
                                            <span class="row-title"><bdi>{row.person}</bdi></span>
                                            <code class="mono-wrap"><bdi>{target}</bdi></code>
                                        </div>
                                        <div class="row-sub tabular" title=row.read_at>
                                            {format!("{when} \u{00B7} {through}")}<bdi>{agent}</bdi>
                                        </div>
                                    </div>
                                </div>
                            }
                        }).collect_view()}
                    </div>
                }.into_any(),
            }}
            <p class="hint">
                "Shows the latest 50 reads since you got access. Opening a secret file in the console is not recorded."
            </p>
        </section>
    }
}
