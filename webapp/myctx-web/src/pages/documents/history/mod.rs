mod model;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_text::diff::{VersionMetaSnapshot, compute_line_diff, compute_metadata_changes};
use myctx_ui::{
    AliveGuard, DiffView, DropdownAlign, DropdownMenu, DropdownOption, DropdownSize,
    DropdownVariant, FlashError, GenCounter, Icon, IconName, IconSize, LoadingBox,
    MarkdownBodyView, capture_active_element, format_relative_past, restore_focus_deferred,
    trap_dialog_tab, try_focus,
};
use myctx_wire::content::{ContentDocumentVersionsResponse, ContentVersionDetailResponse};
use uuid::Uuid;

use self::model::{BaseVersionState, resolve_compare_base, resolve_initial_version_selection};
pub use self::model::{HistoryMode, HistoryStateUpdate};
use crate::routes::ConsoleRoute;

fn has_other_blocking_dialog(self_el: &web_sys::Element) -> bool {
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| {
            d.query_selector_all("[role=\"dialog\"][aria-modal=\"true\"]")
                .ok()
        })
        .is_some_and(|list| {
            let self_node: &web_sys::Node = self_el.as_ref();
            (0..list.length()).any(|idx| {
                list.item(idx)
                    .is_some_and(|node| !node.is_same_node(Some(self_node)))
            })
        })
}

#[component]
pub fn HistoryPanel(
    api: ConsoleApi,
    document_id: Uuid,
    current_version: i32,
    initial_mode: HistoryMode,
    initial_version: Option<i32>,
    initial_compare_from: Option<i32>,
    #[prop(optional)] inspector_open: Option<Signal<bool>>,
    #[prop(optional)] is_wide_inspector: Option<Signal<bool>>,
    #[prop(optional)] on_close_inspector: Option<Callback<()>>,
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
                Ok(mut resp) => {
                    let sel = resolve_initial_version_selection(
                        &mut resp.versions,
                        selected_ver.get_untracked(),
                        compare_from.get_untracked(),
                    );
                    if sel.force_snapshot {
                        let _ = set_view_mode.try_set(HistoryMode::Snapshot);
                    }
                    let _ = set_versions_res.try_set(Some(Ok(resp)));
                    let _ = set_compare_from.try_set(sel.compare_from);
                    if let Some(v) = sel.selected_version {
                        let _ = set_selected_ver.try_set(Some(v));
                    }
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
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
                let pv = resolve_compare_base(&list.versions, ver, explicit_cmp);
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
                            if !alive_tok.load(Ordering::Acquire)
                                || gen_arc.load(Ordering::Acquire) != req_gen
                            {
                                return;
                            }
                            match prev_res {
                                Ok(prev_doc) => {
                                    let _ = snapshot_cache.try_update_value(|m| {
                                        m.insert(pv, prev_doc.clone());
                                    });
                                    BaseVersionState::Loaded(Box::new(prev_doc))
                                }
                                Err(err) => {
                                    if err.requires_auth_redirect() {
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
                    if err.requires_auth_redirect() {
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
        if view_mode.get_untracked() == HistoryMode::Diff {
            let list_opt = versions_res.get_untracked().and_then(Result::ok);
            let default_prev = list_opt.as_ref().and_then(|list| {
                list.versions
                    .iter()
                    .find(|row| row.version < vnum)
                    .map(|row| row.version)
            });
            if let Some(prev) = default_prev {
                set_compare_from.set(Some(prev));
                set_selected_ver.set(Some(vnum));
            } else if let Some(next_up) = list_opt.as_ref().and_then(|list| {
                list.versions
                    .iter()
                    .rev()
                    .find(|row| row.version > vnum)
                    .map(|row| row.version)
            }) {
                // Clicking the earliest revision in Compare mode compares v1 -> v2.
                set_compare_from.set(Some(vnum));
                set_selected_ver.set(Some(next_up));
            } else {
                set_compare_from.set(None);
                set_selected_ver.set(Some(vnum));
            }
        } else {
            set_selected_ver.set(Some(vnum));
        }
        if is_wide_inspector.is_some_and(|s| !s.get_untracked())
            && let Some(cb) = on_close_inspector
        {
            let _ = cb.try_run(());
        }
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
                        let when = format_relative_past(Some(&v.changed_at), "");
                        DropdownOption::new(
                            v.version.to_string(),
                            format!("v{}{suffix}", v.version),
                        )
                        .detail(when)
                        .checked(cur_sel == Some(v.version))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    });

    let from_version_options = Signal::derive(move || {
        let cur_from = compare_from.get();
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
                        let when = format_relative_past(Some(&v.changed_at), "");
                        DropdownOption::new(
                            v.version.to_string(),
                            format!("v{}{suffix}", v.version),
                        )
                        .detail(when)
                        .checked(cur_from == Some(v.version))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    });

    let version_count = Signal::derive(move || {
        versions_res
            .get()
            .and_then(Result::ok)
            .map(|r| r.versions.len())
            .unwrap_or(0)
    });
    let can_compare = Signal::derive(move || version_count.get() >= 2);
    let diff_stats = Signal::derive(move || {
        if view_mode.get() != HistoryMode::Diff {
            return None;
        }
        let Ok(detail) = selected_detail.get()? else {
            return None;
        };
        let prev = match base_state.get() {
            BaseVersionState::Loaded(p) => Some(*p),
            _ => None,
        };
        let before_body = prev.as_ref().map(|p| p.body.as_str()).unwrap_or("");
        let diff = compute_line_diff(before_body, &detail.body);
        if diff.too_large {
            None
        } else {
            Some((diff.added, diff.removed))
        }
    });

    let switch_to_compare = move || {
        set_view_mode.set(HistoryMode::Diff);
        let Some(Ok(list)) = versions_res.get_untracked() else {
            return;
        };
        if list.versions.len() < 2 {
            return;
        }
        let cur_sel = selected_ver.get_untracked();
        let cur_cmp = compare_from.get_untracked();
        if cur_cmp.is_none() || cur_cmp == cur_sel {
            let sel = cur_sel.unwrap_or(list.versions[0].version);
            let older = list
                .versions
                .iter()
                .find(|v| v.version < sel)
                .map(|v| v.version);
            if let Some(prev) = older {
                set_compare_from.set(Some(prev));
            } else {
                // Selected is earliest version: compare earliest -> latest (or next newer)
                set_compare_from.set(Some(sel));
                set_selected_ver.set(Some(list.versions[0].version));
            }
        }
    };

    let drawer_ref = NodeRef::<leptos::html::Aside>::new();
    let close_btn_ref = NodeRef::<leptos::html::Button>::new();
    let drawer_was_open = StoredValue::new(false);
    let previous_focus = StoredValue::new_local(Option::<web_sys::HtmlElement>::None);

    let is_narrow_open_untracked = move || {
        inspector_open.is_none_or(|sig| sig.try_get_untracked().unwrap_or(false))
            && is_wide_inspector.is_some_and(|sig| !sig.try_get_untracked().unwrap_or(true))
    };

    Effect::new(move || {
        let open = inspector_open.is_none_or(|sig| sig.get())
            && is_wide_inspector.is_some_and(|sig| !sig.get());
        let prev = drawer_was_open.get_value();
        drawer_was_open.set_value(open);
        if open && !prev {
            let _ = previous_focus.try_set_value(capture_active_element());
            let alive_tok = alive.token();
            request_animation_frame(move || {
                if alive_tok
                    .as_ref()
                    .is_some_and(|t| t.load(Ordering::Acquire))
                    && is_narrow_open_untracked()
                    && let Some(btn) = close_btn_ref.get_untracked()
                {
                    try_focus(&btn);
                }
            });
        } else if !open && prev {
            let mut prev_el = None;
            let _ = previous_focus.try_update_value(|slot| {
                prev_el = slot.take();
            });
            restore_focus_deferred(prev_el);
        }
    });

    let drawer_keydown_handle =
        window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
            if ev.default_prevented() || !is_narrow_open_untracked() {
                return;
            }
            let Some(aside) = drawer_ref.get_untracked() else {
                return;
            };
            if has_other_blocking_dialog(aside.as_ref()) {
                return;
            }
            let key = ev.key();
            if key == "Tab" {
                trap_dialog_tab(aside.as_ref(), &ev);
            } else if key == "Escape" && !ev.meta_key() && !ev.ctrl_key() && !ev.alt_key() {
                ev.prevent_default();
                ev.stop_propagation();
                if let Some(cb) = on_close_inspector {
                    let _ = cb.try_run(());
                }
            }
        });
    on_cleanup(move || drawer_keydown_handle.remove());

    view! {
        <>
            <div class="reader-canvas">
                <div class="reader-measure">
                    <div class="reader-doc-sheet">
                        {move || match versions_res.get() {
                            None => view! {
                                <LoadingBox message="Loading version history..." />
                            }.into_any(),
                            Some(Err(err)) => view! {
                                <div class="flush-error-block">
                                    <FlashError message=err.message />
                                    <button type="button" class="btn btn-sm" on:click=move |_| load_versions_list()>
                                        <Icon name=IconName::Refresh size=IconSize::Sm />
                                        <span>"Retry"</span>
                                    </button>
                                </div>
                            }.into_any(),
                            Some(Ok(list)) => {
                                let hidden_earlier = list.hidden_earlier_versions;
                                let is_empty_list = list.versions.is_empty();
                                view! {
                                    <>
                                        {hidden_earlier.then(|| view! {
                                            <div class="history-inline-notice">
                                                <Icon name=IconName::Lock size=IconSize::Sm />
                                                <span>"Earlier revisions before this item was shared with you are hidden by access policy."</span>
                                            </div>
                                        })}
                                        {if is_empty_list {
                                            view! {
                                                <p class="hint">
                                                    {format!("This document is at v{current_version}. No earlier revisions are visible.")}
                                                </p>
                                            }.into_any()
                                        } else {
                                            view! {
                        <Show
                            when=move || !loading_ver.get()
                            fallback=|| view! { <LoadingBox message="Loading revision..." /> }
                        >
                            {move || match selected_detail.get() {
                                None => view! { <p class="hint">"Select a revision from the panel on the right."</p> }.into_any(),
                                Some(Err(err)) => view! {
                                    <div class="flush-error-block">
                                        <FlashError message=err.message />
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            on:click=move |_| set_retry_tick.update(|n| *n += 1)
                                        >
                                            <Icon name=IconName::Refresh size=IconSize::Sm />
                                            <span>"Retry"</span>
                                        </button>
                                    </div>
                                }.into_any(),
                                Some(Ok(detail)) => {
                                    let base = base_state.get();
                                    let mode = view_mode.get();
                                    let when_label = format_relative_past(Some(&detail.changed_at), &detail.changed_at);
                                    let is_cur = detail.version == current_version;
                                    if mode == HistoryMode::Snapshot {
                                        let body_is_empty = detail.body.trim().is_empty();
                                        let body_sig = Signal::derive(move || detail.body.clone());
                                        let _ = body_is_empty;
                                        view! {
                                            <>
                                                <div class="history-doc-bar">
                                                    <div class="history-doc-bar-meta tabular">
                                                        <strong>{format!("v{}", detail.version)}</strong>
                                                        {is_cur.then(|| view! { <span class="history-rev-badge">"Current"</span> })}
                                                        <span aria-hidden="true">"\u{00B7}"</span>
                                                        <span title=detail.changed_at.clone()>
                                                            {format!("{when_label} by {}", detail.changed_by)}
                                                        </span>
                                                        {detail.change_reason.as_ref().map(|r| view! {
                                                            <span aria-hidden="true">"\u{00B7}"</span>
                                                            <span class="history-doc-bar-reason">{r.clone()}</span>
                                                        })}
                                                    </div>
                                                    <button
                                                        type="button"
                                                        class="btn btn-sm"
                                                        on:click=move |_| {
                                                            let _ = on_close.try_run(());
                                                        }
                                                    >
                                                        "Back to document"
                                                    </button>
                                                </div>

                                                <header class="reader-doc-header">
                                                    <div class="reader-title-row">
                                                        <h1>{detail.title.clone()}</h1>
                                                    </div>
                                                    {(!detail.tags.is_empty()).then(|| view! {
                                                        <div class="history-doc-tags">
                                                            {detail.tags.iter().map(|t| view! {
                                                                <span class="history-doc-tag">{format!("#{t}")}</span>
                                                            }).collect_view()}
                                                        </div>
                                                    })}
                                                </header>

                                                <article class="reader-prose">
                                                    <MarkdownBodyView
                                                        source=body_sig
                                                        on_navigate_href=on_navigate_href
                                                        canonicalize_internal=ConsoleRoute::canonicalize_search
                                                    />
                                                </article>
                                            </>
                                        }.into_any()
                                    } else {
                                        match base {
                                            BaseVersionState::Failed { version: pv, message } => view! {
                                                <div class="flush-error-block">
                                                    <FlashError message=format!("Could not load base revision v{pv} for diff: {message}. Switch to Version view to inspect v{}.", detail.version) />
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
                                                <div class="history-inline-notice">
                                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                                    <span>{format!("Earlier revisions before v{} are hidden, so no diff is available. Switch to Version view to inspect v{}.", detail.version, detail.version)}</span>
                                                </div>
                                            }.into_any(),
                                            BaseVersionState::Initial | BaseVersionState::Loaded(_) => {
                                                let prev = match base {
                                                    BaseVersionState::Loaded(p) => Some(*p),
                                                    _ => None,
                                                };
                                                let before_body = prev.as_ref().map(|p| p.body.as_str()).unwrap_or("");
                                                let diff = compute_line_diff(before_body, &detail.body);
                                                let added = diff.added;
                                                let removed = diff.removed;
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
                                                let heading_text = match prev.as_ref() {
                                                    Some(p) => format!("Comparing v{} \u{2192} v{}", p.version, detail.version),
                                                    None => format!("Initial revision v{}", detail.version),
                                                };
                                                let comparison_lbl = match prev.as_ref() {
                                                    Some(p) => format!("v{} and v{}", p.version, detail.version),
                                                    None => format!("v{}", detail.version),
                                                };
                                                let show_stats = !diff.too_large;
                                                view! {
                                                    <>
                                                        <div class="history-doc-bar">
                                                            <div class="history-doc-bar-meta tabular">
                                                                <strong>{heading_text}</strong>
                                                                {show_stats.then(|| view! {
                                                                    <>
                                                                        <span aria-hidden="true">"\u{00B7}"</span>
                                                                        <span class="diff-summary">
                                                                            <span class="diff-stat-add">{format!("+{added}")}</span>
                                                                            <span class="diff-stat-del">{format!("\u{2212}{removed}")}</span>
                                                                        </span>
                                                                    </>
                                                                })}
                                                                {detail.change_reason.as_ref().map(|r| view! {
                                                                    <span aria-hidden="true">"\u{00B7}"</span>
                                                                    <span class="history-doc-bar-reason">{r.clone()}</span>
                                                                })}
                                                            </div>
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| {
                                                                    let _ = on_close.try_run(());
                                                                }
                                                            >
                                                                "Back to document"
                                                            </button>
                                                        </div>

                                                        <header class="reader-doc-header">
                                                            <div class="reader-title-row">
                                                                <h1>{detail.title.clone()}</h1>
                                                            </div>
                                                        </header>

                                                        <section class="flush-diff diff-card">
                                                            <DiffView diff=diff meta_changes=meta_changes comparison_label=comparison_lbl />
                                                        </section>
                                                    </>
                                                }.into_any()
                                            }
                                        }
                                    }
                                }
                            }}
                        </Show>
                                            }.into_any()
                                        }}
                                    </>
                                }.into_any()
                            }
                        }}
                    </div>
                </div>
            </div>

            <Show when=move || inspector_open.is_none_or(|sig| sig.get())>
                <div class=move || {
                    if is_wide_inspector.is_none_or(|sig| sig.get()) {
                        "u-contents"
                    } else {
                        "inspector-drawer-layer"
                    }
                }>
                    <Show when=move || is_wide_inspector.is_some_and(|sig| !sig.get())>
                        <button
                            type="button"
                            class="scrim"
                            tabindex="-1"
                            aria-label="Close version history"
                            on:click=move |_| {
                                if let Some(cb) = on_close_inspector {
                                    let _ = cb.try_run(());
                                }
                            }
                        ></button>
                    </Show>
                    <aside
                        node_ref=drawer_ref
                        class=move || {
                            if is_wide_inspector.is_none_or(|sig| sig.get()) {
                                "reader-inspector"
                            } else {
                                "reader-inspector reader-inspector-drawer"
                            }
                        }
                        role=move || is_wide_inspector.is_some_and(|sig| !sig.get()).then_some("dialog")
                        aria-modal=move || is_wide_inspector.is_some_and(|sig| !sig.get()).then_some("true")
                        aria-label="Version history"
                    >
                        <Show when=move || is_wide_inspector.is_some_and(|sig| !sig.get())>
                            <div class="inspector-drawer-head">
                                <span class="inspector-drawer-title">"Version history"</span>
                                <button
                                    node_ref=close_btn_ref
                                    type="button"
                                    class="icon-btn"
                                    aria-label="Close version history"
                                    on:click=move |_| {
                                        if let Some(cb) = on_close_inspector {
                                            let _ = cb.try_run(());
                                        }
                                    }
                                >
                                    <Icon name=IconName::Close size=IconSize::Sm />
                                </button>
                            </div>
                        </Show>
                        <div class="history-rail-inner">
                    <div class="history-rail-head">
                        <div class="history-rail-title-row">
                            <span class="insp-label">"Version history"</span>
                            <Show when=move || version_count.get() != 0>
                                <span class="insp-count tabular">{move || version_count.get()}</span>
                            </Show>
                        </div>

                        <Show when=move || can_compare.get()>
                            <div class="reader-mode-switch history-rail-switch" role="group" aria-label="History view mode">
                                <button
                                    type="button"
                                    class="reader-mode-btn"
                                    class:reader-mode-btn-active=move || view_mode.get() == HistoryMode::Snapshot
                                    aria-pressed=move || if view_mode.get() == HistoryMode::Snapshot { "true" } else { "false" }
                                    on:click=move |_| set_view_mode.set(HistoryMode::Snapshot)
                                >
                                    "Version"
                                </button>
                                <button
                                    type="button"
                                    class="reader-mode-btn"
                                    class:reader-mode-btn-active=move || view_mode.get() == HistoryMode::Diff
                                    aria-pressed=move || if view_mode.get() == HistoryMode::Diff { "true" } else { "false" }
                                    on:click=move |_| switch_to_compare()
                                >
                                    "Compare"
                                </button>
                            </div>
                        </Show>

                        <Show when=move || view_mode.get() == HistoryMode::Diff && can_compare.get()>
                            <div class="history-rail-compare-bar">
                                <DropdownMenu
                                    label=Signal::derive(move || compare_from.get().map_or_else(|| "Select".to_string(), |v| format!("v{v}")))
                                    aria_label="Base version"
                                    sheet_title="Base version"
                                    options=from_version_options
                                    on_select=Callback::new(move |val: String| {
                                        if let Ok(v) = val.parse::<i32>() {
                                            set_compare_from.set(Some(v));
                                        }
                                    })
                                    variant=DropdownVariant::Select
                                    size=DropdownSize::Sm
                                    align=DropdownAlign::Left
                                />
                                <span class="version-arrow" aria-hidden="true">"\u{2192}"</span>
                                <DropdownMenu
                                    label=Signal::derive(move || selected_ver.get().map_or_else(|| "Target".to_string(), |v| format!("v{v}")))
                                    aria_label="Target version"
                                    options=to_version_options
                                    on_select=Callback::new(move |val: String| {
                                        if let Ok(v) = val.parse::<i32>() {
                                            set_selected_ver.set(Some(v));
                                        }
                                    })
                                    variant=DropdownVariant::Select
                                    size=DropdownSize::Sm
                                    align=DropdownAlign::Right
                                />
                                {move || diff_stats.get().map(|(a, d)| view! {
                                    <span class="diff-summary tabular history-rail-diff-stat">
                                        <span class="diff-stat-add">{format!("+{a}")}</span>
                                        <span class="diff-stat-del">{format!("\u{2212}{d}")}</span>
                                    </span>
                                })}
                            </div>
                        </Show>
                    </div>

                    <div class="history-rail-list" role="list" aria-label="Document revisions">
                        {move || match versions_res.get() {
                            None => view! { <div class="history-rail-empty">"Loading revisions..."</div> }.into_any(),
                            Some(Err(err)) => view! {
                                <div class="history-rail-empty">
                                    <span>{err.message}</span>
                                    <button
                                        type="button"
                                        class="btn btn-sm u-mt-6"
                                        on:click=move |_| load_versions_list()
                                    >
                                        "Retry"
                                    </button>
                                </div>
                            }.into_any(),
                            Some(Ok(resp)) => {
                                let version_nums: Vec<i32> =
                                    resp.versions.iter().map(|v| v.version).collect();
                                view! {
                                <>
                                    {resp.versions.into_iter().enumerate().map(|(r_idx, ver)| {
                                        let vnum = ver.version;
                                        let prev_vnum = version_nums.get(r_idx + 1).copied();
                                        let is_current = vnum == current_version;
                                        let when = format_relative_past(Some(&ver.changed_at), &ver.changed_at);
                                        let reason = ver.change_reason;
                                        let body_chars = ver.body_chars;
                                        let is_selected = move || {
                                            if view_mode.get() == HistoryMode::Snapshot {
                                                selected_ver.get() == Some(vnum)
                                            } else {
                                                selected_ver.get() == Some(vnum)
                                                    || compare_from.get() == Some(vnum)
                                            }
                                        };
                                        let is_base = move || {
                                            view_mode.get() == HistoryMode::Diff
                                                && compare_from.get() == Some(vnum)
                                                && selected_ver.get() != Some(vnum)
                                        };
                                        view! {
                                            <div
                                                class="history-rev-item"
                                                class:history-rev-item-active=is_selected
                                                role="listitem"
                                            >
                                                <button
                                                    type="button"
                                                    class="history-rev-btn"
                                                    aria-current=move || (selected_ver.get() == Some(vnum)).then_some("true")
                                                    on:click=move |_| select_revision(vnum)
                                                >
                                                    <span class="history-rev-top">
                                                        <span class="history-rev-ver tabular">
                                                            <strong>{format!("v{vnum}")}</strong>
                                                            {is_current.then(|| view! {
                                                                <span class="history-rev-badge">"Current"</span>
                                                            })}
                                                            <Show when=move || !is_current && is_base()>
                                                                <span class="history-rev-badge">"Base"</span>
                                                            </Show>
                                                        </span>
                                                        <span class="history-rev-when tabular" title=ver.changed_at>{when}</span>
                                                    </span>
                                                    <span class="history-rev-meta">
                                                        <span>{ver.changed_by}</span>
                                                        {ver.actor_app.map(|a| view! {
                                                            <span aria-hidden="true">"\u{00B7}"</span>
                                                            <span>{a}</span>
                                                        })}
                                                        {(body_chars > 0).then(|| {
                                                            let chars_lbl = if body_chars >= 1000 {
                                                                format!("{:.1}k chars", f64::from(body_chars) / 1000.0)
                                                            } else {
                                                                format!("{body_chars} chars")
                                                            };
                                                            view! {
                                                                <span aria-hidden="true">"\u{00B7}"</span>
                                                                <span class="tabular">{chars_lbl}</span>
                                                            }
                                                        })}
                                                    </span>
                                                    {reason.map(|r| view! {
                                                        <span class="history-rev-reason">{r}</span>
                                                    })}
                                                </button>
                                                {prev_vnum.map(|pv| view! {
                                                    <Show when=move || can_compare.get() && view_mode.get() == HistoryMode::Snapshot && is_selected()>
                                                        <div class="history-rev-quick">
                                                            <button
                                                                type="button"
                                                                class="history-rev-diff-link"
                                                                on:click=move |_| {
                                                                    set_compare_from.set(Some(pv));
                                                                    set_selected_ver.set(Some(vnum));
                                                                    set_view_mode.set(HistoryMode::Diff);
                                                                    if is_wide_inspector.is_some_and(|s| !s.get_untracked())
                                                                        && let Some(cb) = on_close_inspector
                                                                    {
                                                                        let _ = cb.try_run(());
                                                                    }
                                                                }
                                                            >
                                                                {format!("Compare with v{pv}")}
                                                            </button>
                                                        </div>
                                                    </Show>
                                                })}
                                            </div>
                                        }
                                    }).collect_view()}
                                </>
                            }.into_any()
                            }
                        }}
                    </div>
                </div>
                    </aside>
                </div>
            </Show>
        </>
    }
}
