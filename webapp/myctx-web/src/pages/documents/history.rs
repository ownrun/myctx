use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_text::diff::{VersionMetaSnapshot, compute_line_diff, compute_metadata_changes};
use myctx_ui::{AliveGuard, DiffView, GenCounter, MarkdownBodyView};
use myctx_wire::content::{ContentDocumentVersionsResponse, ContentVersionDetailResponse};
use uuid::Uuid;

use crate::routes::ConsoleRoute;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistoryMode {
    Diff,
    Snapshot,
}

#[derive(Debug, Clone)]
enum BaseVersionState {
    Initial,
    HiddenEarlier,
    Loaded(Box<ContentVersionDetailResponse>),
    Failed { version: i32, message: String },
}

#[component]
pub fn HistoryPanel(
    api: ConsoleApi,
    document_id: Uuid,
    current_version: i32,
    on_navigate_href: Callback<String>,
    on_close: Callback<()>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let ver_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let (versions_res, set_versions_res) =
        signal(Option::<Result<ContentDocumentVersionsResponse, ApiClientError>>::None);
    let (selected_ver, set_selected_ver) = signal(Option::<i32>::None);
    let (view_mode, set_view_mode) = signal(HistoryMode::Diff);
    let (selected_detail, set_selected_detail) =
        signal(Option::<Result<ContentVersionDetailResponse, ApiClientError>>::None);
    let (base_state, set_base_state) = signal(BaseVersionState::Initial);
    let (loading_ver, set_loading_ver) = signal(false);

    Effect::new(move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        spawn_local(async move {
            let res = client.document_versions(document_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let first_ver = resp.versions.first().map(|v| v.version);
                    let _ = set_versions_res.try_set(Some(Ok(resp)));
                    if let Some(v) = first_ver {
                        let _ = set_selected_ver.try_set(Some(v));
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_versions_res.try_set(Some(Err(err)));
                    }
                }
            }
        });
    });

    // Load selected version and its predecessor whenever selected_ver changes.
    Effect::new(move || {
        let Some(ver) = selected_ver.get() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = ver_gen.next_token() else {
            return;
        };
        let (prev_ver, hidden_earlier) = versions_res
            .get_untracked()
            .and_then(Result::ok)
            .map(|list| {
                let pv = list
                    .versions
                    .iter()
                    .find(|v| v.version < ver)
                    .map(|v| v.version);
                (pv, list.hidden_earlier_versions)
            })
            .unwrap_or((None, false));

        set_loading_ver.set(true);
        spawn_local(async move {
            let target = client.document_version_full(document_id, ver).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match target {
                Ok(detail) => {
                    let prev_state = match prev_ver {
                        Some(pv) => match client.document_version_full(document_id, pv).await {
                            Ok(prev_doc) => BaseVersionState::Loaded(Box::new(prev_doc)),
                            Err(err) => {
                                if !alive_tok.load(Ordering::Acquire)
                                    || gen_arc.load(Ordering::Acquire) != req_gen
                                {
                                    return;
                                }
                                if err.is_unauthorized() || err.reauth_url.is_some() {
                                    let _ = on_auth_err.try_run(err);
                                    return;
                                }
                                BaseVersionState::Failed {
                                    version: pv,
                                    message: err.message,
                                }
                            }
                        },
                        None if hidden_earlier || ver > 1 => BaseVersionState::HiddenEarlier,
                        None => BaseVersionState::Initial,
                    };
                    if !alive_tok.load(Ordering::Acquire)
                        || gen_arc.load(Ordering::Acquire) != req_gen
                    {
                        return;
                    }
                    let _ = set_base_state.try_set(prev_state);
                    let _ = set_selected_detail.try_set(Some(Ok(detail)));
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = set_selected_detail.try_set(Some(Err(err)));
                    }
                }
            }
            let _ = set_loading_ver.try_set(false);
        });
    });

    view! {
        <div class="history-split">
            <div class="sheet history-detail-pane">
                <div class="sheet-header">
                    <div class="crumb-row">
                        <strong>
                            {move || selected_ver.get().map_or_else(
                                || format!("History (current v{current_version})"),
                                |v| format!("Revision v{v}"),
                            )}
                        </strong>
                    </div>
                    <div class="pill-group">
                        <button
                            type="button"
                            class="btn btn-sm"
                            class:btn-primary=move || view_mode.get() == HistoryMode::Diff
                            on:click=move |_| set_view_mode.set(HistoryMode::Diff)
                        >
                            "Diff"
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            class:btn-primary=move || view_mode.get() == HistoryMode::Snapshot
                            on:click=move |_| set_view_mode.set(HistoryMode::Snapshot)
                        >
                            "Snapshot"
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                let _ = on_close.try_run(());
                            }
                        >
                            "Close"
                        </button>
                    </div>
                </div>

                <Show
                    when=move || !loading_ver.get()
                    fallback=|| view! { <p class="muted">"Loading revision..."</p> }
                >
                    {move || match selected_detail.get() {
                        None => view! { <p class="muted">"Select a revision from the panel on the right."</p> }.into_any(),
                        Some(Err(err)) => view! {
                            <div class="banner banner-err"><span>{err.message}</span></div>
                        }.into_any(),
                        Some(Ok(detail)) => {
                            let base = base_state.get();
                            let mode = view_mode.get();
                            view! {
                                <div>
                                    <div class="muted" style="font-size:13px;margin-bottom:12px;">
                                        <span>{format!("{} by {}", detail.changed_at, detail.changed_by)}</span>
                                        {detail.actor_app.as_ref().map(|a| view! { <span>{format!(" via {a}")}</span> })}
                                        {detail.change_reason.as_ref().map(|r| view! { <span>{format!(" - {r}")}</span> })}
                                    </div>

                                    {if mode == HistoryMode::Snapshot {
                                        let body_sig = Signal::derive(move || detail.body.clone());
                                        view! {
                                            <div>
                                                <h2 class="doc-title" style="font-size:22px;">{detail.title.clone()}</h2>
                                                <div class="tag-list">
                                                    {detail.tags.iter().cloned().map(|t| view! { <span class="tag">{t}</span> }).collect_view()}
                                                </div>
                                                <MarkdownBodyView
                                                    source=body_sig
                                                    on_navigate_href=on_navigate_href
                                                    canonicalize_internal=ConsoleRoute::canonicalize_search
                                                />
                                            </div>
                                        }.into_any()
                                    } else {
                                        match base {
                                            BaseVersionState::Failed { version: pv, message } => view! {
                                                <div class="banner banner-err">
                                                    <span>{format!("Could not load previous revision v{pv} for diff: {message}. Switch to Snapshot view to inspect v{}.", detail.version)}</span>
                                                </div>
                                            }.into_any(),
                                            BaseVersionState::HiddenEarlier => view! {
                                                <div class="banner banner-warn">
                                                    <span>{format!("Earlier revisions before v{} are hidden, so no diff is available. Switch to Snapshot view to inspect v{}.", detail.version, detail.version)}</span>
                                                </div>
                                            }.into_any(),
                                            BaseVersionState::Initial | BaseVersionState::Loaded(_) => {
                                                let prev = match base {
                                                    BaseVersionState::Loaded(p) => Some(*p),
                                                    _ => None,
                                                };
                                                let before_body = prev.as_ref().map(|p| p.body.as_str()).unwrap_or("");
                                                let diff = compute_line_diff(before_body, &detail.body);
                                                let meta_changes = prev.as_ref().map(|p| {
                                                    compute_metadata_changes(
                                                        &VersionMetaSnapshot {
                                                            title: &p.title,
                                                            space: &p.space,
                                                            tags: &p.tags,
                                                            starts_on: p.starts_on.as_deref(),
                                                            ends_on: p.ends_on.as_deref(),
                                                            archived_at: p.archived_at.as_deref(),
                                                        },
                                                        &VersionMetaSnapshot {
                                                            title: &detail.title,
                                                            space: &detail.space,
                                                            tags: &detail.tags,
                                                            starts_on: detail.starts_on.as_deref(),
                                                            ends_on: detail.ends_on.as_deref(),
                                                            archived_at: detail.archived_at.as_deref(),
                                                        },
                                                    )
                                                }).unwrap_or_default();
                                                let label = match prev.as_ref() {
                                                    Some(p) => format!("Comparing v{} -> v{}", p.version, detail.version),
                                                    None => format!("Initial revision v{}", detail.version),
                                                };
                                                view! {
                                                    <DiffView diff=diff meta_changes=meta_changes comparison_label=label />
                                                }.into_any()
                                            }
                                        }
                                    }}
                                </div>
                            }.into_any()
                        }
                    }}
                </Show>
            </div>

            <aside class="sheet history-rail">
                <div class="nav-label" style="padding:0 0 8px;">"Revisions"</div>
                {move || match versions_res.get() {
                    None => view! { <p class="muted">"Loading revisions..."</p> }.into_any(),
                    Some(Err(err)) => view! {
                        <div class="banner banner-err"><span>{err.message}</span></div>
                    }.into_any(),
                    Some(Ok(resp)) => view! {
                        <div class="revision-list">
                            {resp.hidden_earlier_versions.then(|| view! {
                                <div class="muted" style="font-size:12px;margin-bottom:8px;">
                                    "Earlier revisions before your access grant are hidden."
                                </div>
                            })}
                            {resp.versions.into_iter().map(|ver| {
                                let vnum = ver.version;
                                let fields = if ver.changed_fields.is_empty() {
                                    "updated".to_string()
                                } else {
                                    ver.changed_fields.join(", ")
                                };
                                view! {
                                    <button
                                        type="button"
                                        class="revision-item"
                                        class:active=move || selected_ver.get() == Some(vnum)
                                        on:click=move |_| set_selected_ver.set(Some(vnum))
                                    >
                                        <div style="display:flex;justify-content:space-between;align-items:center;">
                                            <strong class="mono">{format!("v{vnum}")}</strong>
                                            <span class="muted" style="font-size:11px;">{ver.changed_by}</span>
                                        </div>
                                        <div class="muted" style="font-size:12px;margin-top:2px;">{ver.changed_at}</div>
                                        <div class="muted" style="font-size:11px;margin-top:2px;">{fields}</div>
                                    </button>
                                }
                            }).collect_view()}
                        </div>
                    }.into_any(),
                }}
            </aside>
        </div>
    }
}
