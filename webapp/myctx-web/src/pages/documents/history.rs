use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_text::diff::{VersionMetaSnapshot, compute_line_diff, compute_metadata_changes};
use myctx_ui::{
    AliveGuard, DiffView, DropdownMenu, DropdownOption, DropdownSize, DropdownVariant, GenCounter,
    MarkdownBodyView, format_relative_past,
};
use myctx_wire::content::{ContentDocumentVersionsResponse, ContentVersionDetailResponse};
use uuid::Uuid;

use crate::routes::ConsoleRoute;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryMode {
    Diff,
    Snapshot,
}

impl HistoryMode {
    pub fn from_query(raw: Option<&str>) -> Self {
        if raw.is_some_and(|s| s.eq_ignore_ascii_case("snapshot")) {
            Self::Snapshot
        } else {
            Self::Diff
        }
    }
}

#[derive(Debug, Clone)]
enum BaseVersionState {
    Initial,
    HiddenEarlier,
    Loaded(Box<ContentVersionDetailResponse>),
    Failed { version: i32, message: String },
}

pub type HistoryStateUpdate = (HistoryMode, Option<i32>, Option<i32>);

#[component]
pub fn HistoryPanel(
    api: ConsoleApi,
    document_id: Uuid,
    current_version: i32,
    initial_mode: HistoryMode,
    initial_version: Option<i32>,
    initial_compare_from: Option<i32>,
    #[prop(optional)] on_history_state: Option<Callback<HistoryStateUpdate>>,
    on_navigate_href: Callback<String>,
    on_close: Callback<()>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let ver_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let snapshot_cache =
        StoredValue::new_local(BTreeMap::<i32, ContentVersionDetailResponse>::new());

    let (versions_res, set_versions_res) =
        signal(Option::<Result<ContentDocumentVersionsResponse, ApiClientError>>::None);
    let (selected_ver, set_selected_ver) = signal(initial_version);
    let (compare_from, set_compare_from) = signal(initial_compare_from);
    let (view_mode, set_view_mode) = signal(initial_mode);
    let (selected_detail, set_selected_detail) =
        signal(Option::<Result<ContentVersionDetailResponse, ApiClientError>>::None);
    let (base_state, set_base_state) = signal(BaseVersionState::Initial);
    let (loading_ver, set_loading_ver) = signal(false);
    let (retry_tick, set_retry_tick) = signal(0u64);

    let load_versions_list = move || {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_versions_res.set(None);
        spawn_local(async move {
            let res = client.document_versions(document_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    let existing = selected_ver.get_untracked();
                    let chosen = existing
                        .filter(|v| resp.versions.iter().any(|row| row.version == *v))
                        .or_else(|| resp.versions.first().map(|v| v.version));
                    let existing_cmp = compare_from.get_untracked();
                    let chosen_cmp = chosen.and_then(|v| {
                        existing_cmp
                            .filter(|c| *c < v && resp.versions.iter().any(|row| row.version == *c))
                            .or_else(|| {
                                resp.versions
                                    .iter()
                                    .find(|row| row.version < v)
                                    .map(|row| row.version)
                            })
                    });
                    let _ = set_versions_res.try_set(Some(Ok(resp)));
                    let _ = set_compare_from.try_set(chosen_cmp);
                    if let Some(v) = chosen {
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
    };

    Effect::new(load_versions_list);

    // Notify parent when history state changes so URL query params stay in sync.
    Effect::new(move || {
        let m = view_mode.get();
        let v = selected_ver.get();
        let c = compare_from.get();
        if let Some(cb) = on_history_state {
            let _ = cb.try_run((m, v, c));
        }
    });

    // Load selected version and chosen base version (using in-memory snapshot cache).
    Effect::new(move || {
        let _tick = retry_tick.get();
        let Some(ver) = selected_ver.get() else {
            return;
        };
        let explicit_cmp = compare_from.get();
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
                let pv = explicit_cmp
                    .filter(|c| *c < ver && list.versions.iter().any(|row| row.version == *c))
                    .or_else(|| {
                        list.versions
                            .iter()
                            .find(|v| v.version < ver)
                            .map(|v| v.version)
                    });
                (pv, list.hidden_earlier_versions)
            })
            .unwrap_or((None, false));

        let cached_target = snapshot_cache
            .try_get_value()
            .and_then(|map| map.get(&ver).cloned());
        let cached_prev = prev_ver.and_then(|pv| {
            snapshot_cache
                .try_get_value()
                .and_then(|map| map.get(&pv).cloned())
        });

        if let Some(target_doc) = cached_target.clone()
            && (prev_ver.is_none() || cached_prev.is_some())
        {
            let next_base = match (prev_ver, cached_prev) {
                (Some(_), Some(p)) => BaseVersionState::Loaded(Box::new(p)),
                (None, _) if hidden_earlier || ver > 1 => BaseVersionState::HiddenEarlier,
                _ => BaseVersionState::Initial,
            };
            set_base_state.set(next_base);
            set_selected_detail.set(Some(Ok(target_doc)));
            set_loading_ver.set(false);
            return;
        }

        set_loading_ver.set(true);
        spawn_local(async move {
            let target = match cached_target {
                Some(doc) => Ok(doc),
                None => client.document_version_full(document_id, ver).await,
            };
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match target {
                Ok(detail) => {
                    snapshot_cache.update_value(|m| {
                        m.insert(ver, detail.clone());
                    });
                    let prev_state = match prev_ver {
                        Some(pv) => {
                            let prev_res = match cached_prev {
                                Some(p) => Ok(p),
                                None => client.document_version_full(document_id, pv).await,
                            };
                            match prev_res {
                                Ok(prev_doc) => {
                                    snapshot_cache.update_value(|m| {
                                        m.insert(pv, prev_doc.clone());
                                    });
                                    BaseVersionState::Loaded(Box::new(prev_doc))
                                }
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
                            }
                        }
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

    let select_revision = move |vnum: i32| {
        let default_prev = versions_res
            .get_untracked()
            .and_then(Result::ok)
            .and_then(|list| {
                list.versions
                    .iter()
                    .find(|row| row.version < vnum)
                    .map(|row| row.version)
            });
        set_compare_from.set(default_prev);
        set_selected_ver.set(Some(vnum));
    };

    let to_version_options = Signal::derive(move || {
        let cur_sel = selected_ver.get();
        versions_res
            .get()
            .and_then(Result::ok)
            .map(|resp| {
                resp.versions
                    .into_iter()
                    .map(|v| {
                        let suffix = if v.version == current_version {
                            " (current)"
                        } else {
                            ""
                        };
                        DropdownOption::new(
                            v.version.to_string(),
                            format!("v{}{suffix}", v.version),
                        )
                        .checked(cur_sel == Some(v.version))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    });

    let from_version_options = Signal::derive(move || {
        let target_v = selected_ver.get().unwrap_or(i32::MAX);
        let cur_from = compare_from.get();
        versions_res
            .get()
            .and_then(Result::ok)
            .map(|resp| {
                resp.versions
                    .into_iter()
                    .filter(|v| v.version < target_v)
                    .map(|v| {
                        DropdownOption::new(v.version.to_string(), format!("v{}", v.version))
                            .checked(cur_from == Some(v.version))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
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

                <Show when=move || view_mode.get() == HistoryMode::Diff && !from_version_options.get().is_empty()>
                    <div class="history-compare-bar u-mb-12">
                        <span class="muted u-text-12">"Compare"</span>
                        <DropdownMenu
                            label=Signal::derive(move || compare_from.get().map_or_else(|| "Base".to_string(), |v| format!("v{v}")))
                            aria_label="Compare from version"
                            options=from_version_options
                            on_select=Callback::new(move |val: String| {
                                if let Ok(v) = val.parse::<i32>() {
                                    set_compare_from.set(Some(v));
                                }
                            })
                            variant=DropdownVariant::Select
                            size=DropdownSize::Sm
                        />
                        <span class="muted u-text-12">"to"</span>
                        <DropdownMenu
                            label=Signal::derive(move || selected_ver.get().map_or_else(|| "Target".to_string(), |v| format!("v{v}")))
                            aria_label="Compare to version"
                            options=to_version_options
                            on_select=Callback::new(move |val: String| {
                                if let Ok(v) = val.parse::<i32>() {
                                    select_revision(v);
                                }
                            })
                            variant=DropdownVariant::Select
                            size=DropdownSize::Sm
                        />
                    </div>
                </Show>

                <Show
                    when=move || !loading_ver.get()
                    fallback=|| view! { <p class="muted">"Loading revision..."</p> }
                >
                    {move || match selected_detail.get() {
                        None => view! { <p class="muted">"Select a revision from the panel on the right."</p> }.into_any(),
                        Some(Err(err)) => view! {
                            <div class="banner banner-err">
                                <span>{err.message}</span>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| set_retry_tick.update(|n| *n += 1)
                                >
                                    "Retry"
                                </button>
                            </div>
                        }.into_any(),
                        Some(Ok(detail)) => {
                            let base = base_state.get();
                            let mode = view_mode.get();
                            let when_label = format_relative_past(Some(&detail.changed_at), &detail.changed_at);
                            let prev_v_for_link = compare_from.get();
                            view! {
                                <div>
                                    <div class="muted u-text-13 u-mb-12">
                                        <span title=detail.changed_at.clone()>
                                            {format!("{when_label} by {}", detail.changed_by)}
                                        </span>
                                        {detail.actor_app.as_ref().map(|a| view! { <span>{format!(" via {a}")}</span> })}
                                        {detail.change_reason.as_ref().map(|r| view! { <span>{format!(" - {r}")}</span> })}
                                    </div>

                                    {if mode == HistoryMode::Snapshot {
                                        let body_sig = Signal::derive(move || detail.body.clone());
                                        view! {
                                            <div>
                                                {prev_v_for_link.map(|pv| view! {
                                                    <div class="u-mb-10">
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| set_view_mode.set(HistoryMode::Diff)
                                                        >
                                                            {format!("Compare with v{pv}")}
                                                        </button>
                                                    </div>
                                                })}
                                                <h2 class="doc-title u-text-22">{detail.title.clone()}</h2>
                                                <div class="tag-list">
                                                    {detail.tags.iter().map(|t| view! { <span class="tag">{format!("#{t}")}</span> }).collect_view()}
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
                                                    <span>{format!("Could not load base revision v{pv} for diff: {message}. Switch to Snapshot view to inspect v{}.", detail.version)}</span>
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        on:click=move |_| set_retry_tick.update(|n| *n += 1)
                                                    >
                                                        "Retry"
                                                    </button>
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
                <div class="nav-label u-pb-8">"Revisions"</div>
                {move || match versions_res.get() {
                    None => view! { <p class="muted">"Loading revisions..."</p> }.into_any(),
                    Some(Err(err)) => view! {
                        <div class="banner banner-err">
                            <span>{err.message}</span>
                            <button
                                type="button"
                                class="btn btn-sm"
                                on:click=move |_| load_versions_list()
                            >
                                "Retry"
                            </button>
                        </div>
                    }.into_any(),
                    Some(Ok(resp)) => view! {
                        <div class="revision-list">
                            {resp.hidden_earlier_versions.then(|| view! {
                                <div class="muted u-text-12 u-mb-8">
                                    "Earlier revisions before your access grant are hidden."
                                </div>
                            })}
                            {resp.versions.into_iter().map(|ver| {
                                let vnum = ver.version;
                                let is_current = vnum == current_version;
                                let when = format_relative_past(Some(&ver.changed_at), &ver.changed_at);
                                let reason = ver.change_reason;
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
                                        on:click=move |_| select_revision(vnum)
                                    >
                                        <div class="u-flex u-justify-between u-items-center u-gap-6">
                                            <span class="u-flex u-items-center u-gap-4">
                                                <strong class="mono">{format!("v{vnum}")}</strong>
                                                {is_current.then(|| view! { <span class="badge badge-ok">"Current"</span> })}
                                                <Show when=move || view_mode.get() == HistoryMode::Diff && compare_from.get() == Some(vnum)>
                                                    <span class="badge">"Base"</span>
                                                </Show>
                                            </span>
                                            <span class="muted u-text-11">{ver.changed_by}</span>
                                        </div>
                                        <div class="muted u-text-12 u-mt-2" title=ver.changed_at>{when}</div>
                                        {reason.map(|r| view! { <div class="u-text-12 u-mt-2">{r}</div> })}
                                        <div class="muted u-text-11 u-mt-2">{fields}</div>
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
