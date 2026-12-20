use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::SpaceName;
use myctx_ui::AliveGuard;
use myctx_wire::circles::CirclesListResponse;

#[component]
pub fn CirclesView(
    api: ConsoleApi,
    on_open_space: impl Fn(SpaceName) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let (data, set_data) = signal(Option::<Result<CirclesListResponse, ApiClientError>>::None);

    Effect::new(move || {
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let api = api.clone();
        spawn_local(async move {
            let res = api.circles().await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let _ = set_data.try_set(Some(Ok(resp)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_data.try_set(Some(Err(err)));
                    }
                }
            }
        });
    });

    view! {
        <div class="filter-bar">
            <h2 style="margin:0;">"Circles"</h2>
        </div>

        {move || match data.get() {
            None => view! { <p class="muted">"Loading circles..."</p> }.into_any(),
            Some(Err(err)) => view! {
                <div class="banner banner-err"><span>{err.message}</span></div>
            }.into_any(),
            Some(Ok(resp)) => view! {
                <div class="table-card">
                    <table>
                        <thead>
                            <tr>
                                <th>"Circle"</th>
                                <th>"Role"</th>
                                <th>"Members"</th>
                                <th>"Documents"</th>
                                <th></th>
                            </tr>
                        </thead>
                        <tbody>
                            {resp.circles.into_iter().map(|c| {
                                let space_parsed = SpaceName::try_new(c.name.clone()).ok();
                                view! {
                                    <tr>
                                        <td>
                                            <strong>{c.name}</strong>
                                            <div class="muted">{c.description}</div>
                                        </td>
                                        <td><span class="badge">{c.my_role}</span></td>
                                        <td class="muted">{c.members.len()}</td>
                                        <td class="muted">{c.document_count}</td>
                                        <td>
                                            {space_parsed.map(|sp| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    on:click=move |_| on_open_space(sp.clone())
                                                >
                                                    "View documents"
                                                </button>
                                            })}
                                        </td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                </div>
            }.into_any(),
        }}
    }
}
