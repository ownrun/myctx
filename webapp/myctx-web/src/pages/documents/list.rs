use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::SpaceName;
use myctx_ui::{AliveGuard, FolderMascot, GenCounter, MascotScene, clean_browse_snippet};
use myctx_wire::content::{
    ContentBulkArchiveRequest, ContentDocumentSummary, DocumentsQuery, SearchMatch, TagSummary,
};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::routes::ConsoleRoute;
use crate::search_preview::{PreviewFetchState, PreviewHandoffSlot, SearchPreviewHandle};

const INLINE_DEBOUNCE_MS: u64 = 180;

#[component]
pub fn DocumentsView(
    api: ConsoleApi,
    space: Signal<Option<SpaceName>>,
    query: Signal<Option<String>>,
    tag: Signal<Option<String>>,
    expiring: Signal<bool>,
    archived: Signal<bool>,
    preview_handoff: PreviewHandoffSlot,
    on_update_route: Callback<(ConsoleRoute, bool)>,
    on_open: Callback<(Uuid, Option<SearchMatch>)>,
    on_recent_loaded: Callback<Vec<ContentDocumentSummary>>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let list_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let inflight_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let append_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let active_handoff = StoredValue::new_local(Option::<SearchPreviewHandle>::None);
    let inline_debounce = StoredValue::new_local(Option::<TimeoutHandle>::None);
    let last_committed_trimmed = StoredValue::new(
        query
            .get_untracked()
            .as_deref()
            .map(str::trim)
            .unwrap_or_default()
            .to_string(),
    );
    let last_failed = StoredValue::new(false);
    let internal_commit = StoredValue::new(false);
    let last_handoff_seq = StoredValue::new(preview_handoff.seq().get_untracked());
    let filter_input_ref = NodeRef::<leptos::html::Input>::new();

    let (items, set_items) = signal(Vec::<ContentDocumentSummary>::new());
    let (related_tags, set_related_tags) = signal(Vec::<TagSummary>::new());
    let (loading, set_loading) = signal(true);
    let (loading_more, set_loading_more) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);
    let (next_offset, set_next_offset) = signal(Option::<i64>::None);
    let (user_sort, set_user_sort) = signal(Option::<String>::None);
    let (origin, set_origin) = signal("all".to_string());
    let (selected, set_selected) = signal(BTreeSet::<Uuid>::new());
    let (bulk_busy, set_bulk_busy) = signal(false);
    let (filter_input, set_filter_input) = signal(query.get_untracked().unwrap_or_default());
    let (retry_nonce, set_retry_nonce) = signal(0u64);
    let (handoff_tick, set_handoff_tick) = signal(0u64);

    let searching =
        Memo::new(move |_| query.get().as_deref().is_some_and(|q| !q.trim().is_empty()));

    let effective_sort = Memo::new(move |_| {
        let is_search = searching.get();
        let is_expiring = expiring.get();
        if let Some(chosen) = user_sort.get()
            && (is_search || chosen != "relevance")
        {
            return chosen;
        }
        if is_search {
            "relevance".to_string()
        } else if is_expiring {
            "expiring".to_string()
        } else {
            "updated".to_string()
        }
    });

    let cancel_debounce = move || {
        inline_debounce.update_value(|slot| {
            if let Some(handle) = slot.take() {
                handle.clear();
            }
        });
    };

    // Sync external route changes (space/tag/expiring/archived/query/palette/Back/Forward) into
    // local input and cancel any pending debounce timer so stale text cannot commit to a new scope.
    Effect::new(move || {
        let _ = space.get();
        let _ = tag.get();
        let _ = expiring.get();
        let _ = archived.get();
        let route_q = query.get().unwrap_or_default();
        let trimmed = route_q.trim().to_string();
        if internal_commit.get_value() {
            internal_commit.set_value(false);
            last_committed_trimmed.set_value(trimmed);
            return;
        }
        cancel_debounce();
        if last_committed_trimmed.get_value() != trimmed && user_sort.get_untracked().is_some() {
            set_user_sort.set(None);
        }
        last_committed_trimmed.set_value(trimmed);
        if filter_input.get_untracked() != route_q {
            set_filter_input.set(route_q);
        }
    });

    let abort_append = move || {
        append_abort.update_value(|slot| {
            if let Some(ctrl) = slot.take() {
                ctrl.abort();
            }
        });
    };

    let abort_inflight = move || {
        inflight_abort.update_value(|slot| {
            if let Some(ctrl) = slot.take() {
                ctrl.abort();
            }
        });
        abort_append();
        active_handoff.update_value(|slot| {
            if let Some(handle) = slot.take() {
                handle.abort();
            }
        });
    };

    let clear_replacement_results = move || {
        set_items.set(Vec::new());
        set_related_tags.set(Vec::new());
        set_next_offset.set(None);
        set_selected.set(BTreeSet::new());
        set_loading_more.set(false);
    };

    on_cleanup(move || {
        cancel_debounce();
        abort_inflight();
    });

    let emit_route = move |next: ConsoleRoute, replace: bool| {
        let _ = on_update_route.try_run((next, replace));
    };

    let fetch_page = move |offset: Option<i64>, append: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = list_gen.next_token() else {
            return;
        };
        if !append {
            abort_inflight();
            clear_replacement_results();
            set_error.set(None);
            set_loading.set(true);
        } else {
            abort_append();
            set_loading_more.set(true);
        }

        let sp = space.get_untracked();
        let q = query.get_untracked();
        let t = tag.get_untracked();
        let exp = expiring.get_untracked();
        let arch = archived.get_untracked();
        let origin_val = origin.get_untracked();
        let sort_val = effective_sort.get_untracked();
        let is_unfiltered_browse = !append
            && sp.is_none()
            && q.is_none()
            && t.is_none()
            && !exp
            && !arch
            && origin_val == "all"
            && sort_val == "updated";

        let controller = web_sys::AbortController::new().ok();
        let signal = controller.as_ref().map(|c| c.signal());
        if append {
            append_abort.set_value(controller);
        } else {
            inflight_abort.set_value(controller);
        }

        let req = DocumentsQuery {
            q,
            space: sp.map(SpaceName::into_inner),
            tag: t,
            origin: (origin_val != "all").then_some(origin_val),
            expiring_days: exp.then(|| "30".to_string()),
            include_archived: arch.then(|| "1".to_string()),
            sort: Some(sort_val),
            offset: offset.map(|o| o.to_string()),
            ..DocumentsQuery::default()
        };

        spawn_local(async move {
            let res = client.documents(&req).signal_opt(signal.as_ref()).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(page) => {
                    last_failed.set_value(false);
                    let _ = set_error.try_set(None);
                    let _ = set_next_offset.try_set(page.next_offset);
                    let _ = set_related_tags.try_set(page.related_tags);
                    if is_unfiltered_browse {
                        let recent = page.documents.iter().take(5).cloned().collect();
                        let _ = on_recent_loaded.try_run(recent);
                    }
                    if append {
                        let _ = set_items.try_update(|all| all.extend(page.documents));
                    } else {
                        let _ = set_items.try_set(page.documents);
                    }
                }
                Err(err) => {
                    if signal.as_ref().is_some_and(|s| s.aborted()) {
                        return;
                    }
                    last_failed.set_value(true);
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_error.try_set(Some(err.message));
                    }
                }
            }
            let _ = set_loading.try_set(false);
            let _ = set_loading_more.try_set(false);
        });
    };

    // Observe an active Command Palette preview handoff so typing + Enter reuses the single fetch.
    Effect::new(move || {
        let _ = handoff_tick.get();
        let handle = active_handoff.try_with_value(|slot| slot.clone()).flatten();
        let Some(handle) = handle else {
            return;
        };
        let state = handle.state.get();
        match state {
            PreviewFetchState::Loading => {
                set_loading.set(true);
                set_error.set(None);
            }
            PreviewFetchState::Ready(page) => {
                last_failed.set_value(false);
                set_error.set(None);
                set_next_offset.set(page.next_offset);
                set_related_tags.set(page.related_tags);
                set_items.set(page.documents);
                set_loading.set(false);
                active_handoff.set_value(None);
            }
            PreviewFetchState::Failed(err) => {
                if handle.is_aborted() {
                    return;
                }
                last_failed.set_value(true);
                active_handoff.set_value(None);
                set_loading.set(false);
                if err.is_unauthorized() || err.reauth_url.is_some() {
                    on_auth_err(err);
                } else {
                    set_error.set(Some(err.message));
                }
            }
        }
    });

    // Main reactive fetch effect triggered by route/filter/sort/retry/handoff changes.
    Effect::new(move || {
        let sp = space.get();
        let q = query.get();
        let t = tag.get();
        let exp = expiring.get();
        let arch = archived.get();
        let cur_handoff_seq = preview_handoff.seq().get();
        let handoff_bumped = cur_handoff_seq != last_handoff_seq.get_value();
        let (orig, sort_val) = if handoff_bumped {
            last_handoff_seq.set_value(cur_handoff_seq);
            // Reset local origin/sort when accepting a global Command Palette search so the
            // accepted preview is never discarded or narrowed by a previous filter.
            if origin.get_untracked() != "all" {
                set_origin.set("all".to_string());
            }
            if user_sort.get_untracked().is_some() {
                set_user_sort.set(None);
            }
            let _ = origin.get();
            let _ = effective_sort.get();
            (
                "all".to_string(),
                if q.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    "relevance".to_string()
                } else {
                    "updated".to_string()
                },
            )
        } else {
            (origin.get(), effective_sort.get())
        };
        let _ = retry_nonce.get();

        let default_handoff_eligible = sp.is_none()
            && t.is_none()
            && !exp
            && !arch
            && orig == "all"
            && sort_val == "relevance";

        if default_handoff_eligible
            && let Some(trimmed) = q.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let Some(handle) = preview_handoff.take_matching(trimmed)
        {
            abort_inflight();
            list_gen.bump();
            clear_replacement_results();
            set_error.set(None);
            set_loading.set(true);
            active_handoff.set_value(Some(handle));
            set_handoff_tick.update(|n| *n = n.saturating_add(1));
            return;
        }

        preview_handoff.clear();
        fetch_page(None, false);
    });

    let handle_inline_input = move |next: String| {
        let trimmed = next.trim().to_string();
        set_filter_input.set(next);
        // Always cancel any pending debounce timer BEFORE checking equality so typing and
        // reverting within the debounce window cannot commit an obsolete query.
        cancel_debounce();
        let prev = last_committed_trimmed.get_value();
        let failed = last_failed.get_value();
        if trimmed == prev && !failed {
            return;
        }
        if let Ok(handle) = set_timeout_with_handle(
            move || {
                inline_debounce.set_value(None);
                // Re-verify against current live input in case external navigation or clearing raced.
                if filter_input.get_untracked().trim() != trimmed {
                    return;
                }
                let prev_now = last_committed_trimmed.get_value();
                if trimmed == prev_now {
                    if last_failed.get_value() {
                        set_retry_nonce.update(|n| *n = n.saturating_add(1));
                    }
                    return;
                }
                last_committed_trimmed.set_value(trimmed.clone());
                internal_commit.set_value(true);
                emit_route(
                    ConsoleRoute::Documents {
                        space: space.get_untracked(),
                        query: (!trimmed.is_empty()).then_some(trimmed),
                        tag: tag.get_untracked(),
                        expiring: expiring.get_untracked(),
                        archived: archived.get_untracked(),
                    },
                    true,
                );
            },
            Duration::from_millis(INLINE_DEBOUNCE_MS),
        ) {
            inline_debounce.set_value(Some(handle));
        }
    };

    let clear_inline_filter = move || {
        cancel_debounce();
        set_filter_input.set(String::new());
        if !last_committed_trimmed.get_value().is_empty() {
            last_committed_trimmed.set_value(String::new());
            emit_route(
                ConsoleRoute::Documents {
                    space: space.get_untracked(),
                    query: None,
                    tag: tag.get_untracked(),
                    expiring: expiring.get_untracked(),
                    archived: archived.get_untracked(),
                },
                true,
            );
        }
    };

    let bulk_archive = move |_| {
        let ids: Vec<Uuid> = selected.get_untracked().into_iter().collect();
        if ids.is_empty() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_bulk_busy.set(true);
        spawn_local(async move {
            let res = client
                .bulk_archive_documents(&ContentBulkArchiveRequest { ids, reason: None })
                .await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            match res {
                Ok(resp) => {
                    on_flash(format!(
                        "Archived {} document(s) ({} already archived, {} skipped).",
                        resp.archived_ids.len(),
                        resp.already_archived_ids.len(),
                        resp.skipped_ids.len()
                    ));
                    fetch_page(None, false);
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        on_flash(err.message);
                    }
                }
            }
            let _ = set_bulk_busy.try_set(false);
        });
    };

    let heading = move || match (space.get(), query.get(), expiring.get(), archived.get()) {
        (_, Some(q), _, _) => format!("Search: {q}"),
        (Some(sp), None, _, _) => format!("Space: {}", sp.as_str()),
        (None, None, true, _) => "Expiring soon".to_string(),
        (None, None, false, true) => "Documents (including archived)".to_string(),
        (None, None, false, false) => "Documents".to_string(),
    };

    let has_any_filter = move || {
        space.get().is_some()
            || query.get().is_some()
            || tag.get().is_some()
            || expiring.get()
            || archived.get()
            || origin.get() != "all"
    };

    view! {
        <div class="filter-bar">
            <h2 style="margin:0;">{heading}</h2>
            <div class="pill-group" style="align-items:center;">
                <div class="inline-search-wrap">
                    <input
                        node_ref=filter_input_ref
                        type="text"
                        class="text-input inline-search-input"
                        data-inline-filter="true"
                        placeholder="Filter by keyword (/)..."
                        aria-label="Filter documents by keyword"
                        prop:value=move || filter_input.get()
                        on:input=move |ev| handle_inline_input(event_target_value(&ev))
                        on:keydown=move |ev: ev::KeyboardEvent| {
                            if ev.key() == "Escape" {
                                ev.prevent_default();
                                ev.stop_propagation();
                                if !filter_input.get_untracked().is_empty() {
                                    clear_inline_filter();
                                } else if let Some(el) = filter_input_ref.get_untracked() {
                                    let _ = el.blur();
                                }
                            }
                        }
                    />
                    <Show when=move || !filter_input.get().is_empty()>
                        <button
                            type="button"
                            class="inline-search-clear"
                            aria-label="Clear keyword filter"
                            on:click=move |_| {
                                clear_inline_filter();
                                if let Some(el) = filter_input_ref.get_untracked() {
                                    let _ = el.focus();
                                }
                            }
                        >
                            "x"
                        </button>
                    </Show>
                </div>

                <select
                    class="text-input"
                    aria-label="Origin filter"
                    prop:value=move || origin.get()
                    on:change=move |ev| set_origin.set(event_target_value(&ev))
                >
                    <option value="all">"All sources"</option>
                    <option value="note">"Notes"</option>
                    <option value="email">"Email"</option>
                </select>
                <select
                    class="text-input"
                    aria-label="Sort order"
                    prop:value=move || effective_sort.get()
                    on:change=move |ev| set_user_sort.set(Some(event_target_value(&ev)))
                >
                    <Show when=move || searching.get()>
                        <option value="relevance">"Relevance"</option>
                    </Show>
                    <option value="updated">"Recently updated"</option>
                    <option value="created">"Recently created"</option>
                    <option value="title">"Title A-Z"</option>
                    <option value="expiring">"Expiring soon"</option>
                </select>
                <label class="checkbox-label">
                    <input
                        type="checkbox"
                        prop:checked=move || expiring.get()
                        on:change=move |ev| {
                            if let Some(target) = ev.target()
                                && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                            {
                                let next_exp = input.checked();
                                emit_route(
                                    ConsoleRoute::Documents {
                                        space: space.get_untracked(),
                                        query: query.get_untracked(),
                                        tag: tag.get_untracked(),
                                        expiring: next_exp,
                                        archived: if next_exp {
                                            false
                                        } else {
                                            archived.get_untracked()
                                        },
                                    },
                                    false,
                                );
                            }
                        }
                    />
                    <span>"Expiring"</span>
                </label>
                <label class="checkbox-label">
                    <input
                        type="checkbox"
                        prop:checked=move || archived.get()
                        on:change=move |ev| {
                            if let Some(target) = ev.target()
                                && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                            {
                                let next_arch = input.checked();
                                emit_route(
                                    ConsoleRoute::Documents {
                                        space: space.get_untracked(),
                                        query: query.get_untracked(),
                                        tag: tag.get_untracked(),
                                        expiring: if next_arch {
                                            false
                                        } else {
                                            expiring.get_untracked()
                                        },
                                        archived: next_arch,
                                    },
                                    false,
                                );
                            }
                        }
                    />
                    <span>"Include archived"</span>
                </label>
            </div>
        </div>

        <Show when=has_any_filter>
            <div class="active-filter-strip">
                {move || space.get().map(|sp| {
                    let label = format!("Space: {}", sp.as_str());
                    view! {
                        <button
                            type="button"
                            class="filter-chip filter-chip-active"
                            on:click=move |_| emit_route(
                                ConsoleRoute::Documents {
                                    space: None,
                                    query: query.get_untracked(),
                                    tag: tag.get_untracked(),
                                    expiring: expiring.get_untracked(),
                                    archived: archived.get_untracked(),
                                },
                                false,
                            )
                        >
                            {label} " x"
                        </button>
                    }
                })}
                {move || tag.get().map(|t| {
                    let label = format!("#{t}");
                    view! {
                        <button
                            type="button"
                            class="filter-chip filter-chip-active"
                            on:click=move |_| emit_route(
                                ConsoleRoute::Documents {
                                    space: space.get_untracked(),
                                    query: query.get_untracked(),
                                    tag: None,
                                    expiring: expiring.get_untracked(),
                                    archived: archived.get_untracked(),
                                },
                                false,
                            )
                        >
                            {label} " x"
                        </button>
                    }
                })}
                <button
                    type="button"
                    class="btn btn-sm"
                    on:click=move |_| {
                        cancel_debounce();
                        last_committed_trimmed.set_value(String::new());
                        set_filter_input.set(String::new());
                        set_origin.set("all".to_string());
                        set_user_sort.set(None);
                        emit_route(ConsoleRoute::documents_all(), false);
                    }
                >
                    "Clear filters"
                </button>
            </div>
        </Show>

        <Show when=move || !related_tags.get().is_empty()>
            <div class="related-tags-strip" aria-label="Related tags">
                <span class="muted">"Topics:"</span>
                {move || {
                    let active_tag = tag.get();
                    related_tags
                        .get()
                        .into_iter()
                        .take(10)
                        .map(|t| {
                            let is_active = active_tag.as_deref() == Some(t.tag.as_str());
                            let tag_val = t.tag.clone();
                            let label = format!("#{} ({})", t.tag, t.document_count);
                            view! {
                                <button
                                    type="button"
                                    class="filter-chip"
                                    class:filter-chip-active=is_active
                                    on:click=move |_| {
                                        let next_tag = if is_active {
                                            None
                                        } else {
                                            Some(tag_val.clone())
                                        };
                                        emit_route(
                                            ConsoleRoute::Documents {
                                                space: space.get_untracked(),
                                                query: query.get_untracked(),
                                                tag: next_tag,
                                                expiring: expiring.get_untracked(),
                                                archived: archived.get_untracked(),
                                            },
                                            false,
                                        );
                                    }
                                >
                                    {label}
                                </button>
                            }
                        })
                        .collect_view()
                }}
            </div>
        </Show>

        <Show when=move || !selected.get().is_empty()>
            <div class="banner banner-warn">
                <span>{move || format!("{} selected", selected.get().len())}</span>
                <div class="pill-group">
                    <button
                        type="button"
                        class="btn btn-primary btn-sm"
                        disabled=move || bulk_busy.get()
                        on:click=bulk_archive
                    >
                        {move || if bulk_busy.get() { "Archiving..." } else { "Archive selected" }}
                    </button>
                    <button
                        type="button"
                        class="btn btn-sm"
                        on:click=move |_| set_selected.set(BTreeSet::new())
                    >
                        "Clear"
                    </button>
                </div>
            </div>
        </Show>

        {move || error.get().map(|msg| view! {
            <div class="banner banner-err" role="alert">
                <span>{msg}</span>
                <button
                    type="button"
                    class="btn btn-sm"
                    on:click=move |_| set_retry_nonce.update(|n| *n = n.saturating_add(1))
                >
                    "Retry"
                </button>
            </div>
        })}

        <Show
            when=move || !loading.get()
            fallback=|| view! { <p class="muted" role="status">"Loading documents..."</p> }
        >
            <Show
                when=move || !items.get().is_empty()
                fallback=move || {
                    if error.get().is_some() {
                        return view! { <span style="display:none;"></span> }.into_any();
                    }
                    let filtered = has_any_filter();
                    view! {
                        <div class="empty-state-card">
                            <FolderMascot scene=if filtered { MascotScene::Search } else { MascotScene::Empty } />
                            <h3 style="margin:0 0 6px;">
                                {if filtered { "No matching documents" } else { "No documents yet" }}
                            </h3>
                            <p class="muted" style="margin:0 0 12px;">
                                {if filtered {
                                    "Try broadening your keyword, space, or topic filters."
                                } else {
                                    "Documents saved by your AI assistants or imported from connectors will appear here."
                                }}
                            </p>
                            {filtered.then(|| view! {
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| {
                                        cancel_debounce();
                                        last_committed_trimmed.set_value(String::new());
                                        set_filter_input.set(String::new());
                                        set_origin.set("all".to_string());
                                        set_user_sort.set(None);
                                        emit_route(ConsoleRoute::documents_all(), false);
                                    }
                                >
                                    "Clear filters"
                                </button>
                            })}
                        </div>
                    }.into_any()
                }
            >
                <div class="table-card">
                    <table>
                        <thead>
                            <tr>
                                <th style="width:36px;"></th>
                                <th>"Title"</th>
                                <th>"Space"</th>
                                <th>"Tags"</th>
                                <th>"Version"</th>
                                <th>"Updated"</th>
                            </tr>
                        </thead>
                        <tbody>
                            {move || {
                                let is_search = searching.get();
                                items
                                    .get()
                                    .into_iter()
                                    .map(|doc| {
                                        let id = doc.id;
                                        let href = ConsoleRoute::Document { id }.to_href();
                                        let ver = format!("v{}", doc.version);
                                        let is_archived = doc.archived_at.is_some();
                                        let has_secret = doc.has_secret;
                                        let is_email = doc.is_email_document();
                                        let file_count = doc.file_count;
                                        let days_left = doc.days_left;
                                        let parsed_hits = doc.parsed_matches();
                                        let snippet_view = if is_search {
                                            if let Some(segs) = doc.snippet_segments
                                                && !segs.is_empty()
                                            {
                                                Some(view! {
                                                    <div class="doc-snippet">
                                                        {segs.into_iter().map(|seg| {
                                                            if seg.highlight {
                                                                view! { <mark class="search-hit">{seg.text}</mark> }.into_any()
                                                            } else {
                                                                view! { <span>{seg.text}</span> }.into_any()
                                                            }
                                                        }).collect_view()}
                                                    </div>
                                                }.into_any())
                                            } else if !doc.snippet.trim().is_empty() {
                                                let cleaned = clean_browse_snippet(&doc.snippet);
                                                Some(view! { <div class="doc-snippet">{cleaned}</div> }.into_any())
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        };
                                        view! {
                                            <tr>
                                                <td>
                                                    <input
                                                        type="checkbox"
                                                        aria-label="Select document"
                                                        prop:checked=move || selected.get().contains(&id)
                                                        on:change=move |ev| {
                                                            if let Some(target) = ev.target()
                                                                && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                            {
                                                                set_selected.update(|set| {
                                                                    if input.checked() {
                                                                        set.insert(id);
                                                                    } else {
                                                                        set.remove(&id);
                                                                    }
                                                                });
                                                            }
                                                        }
                                                    />
                                                </td>
                                                <td>
                                                    <div>
                                                        <a
                                                            href=href
                                                            style="color:inherit;text-decoration:none;font-weight:600;"
                                                            on:click=move |ev| {
                                                                if !ev.meta_key() && !ev.ctrl_key() && !ev.shift_key() && ev.button() == 0 {
                                                                    ev.prevent_default();
                                                                    let _ = on_open.try_run((id, None));
                                                                }
                                                            }
                                                        >
                                                            {doc.title}
                                                        </a>
                                                        {is_email.then(|| view! {
                                                            <span class="badge" style="margin-left:6px;">"Email"</span>
                                                        })}
                                                        {is_archived.then(|| view! {
                                                            <span class="badge" style="margin-left:6px;">"Archived"</span>
                                                        })}
                                                        {has_secret.then(|| view! {
                                                            <span class="badge badge-warn" style="margin-left:6px;">"Secret"</span>
                                                        })}
                                                        {days_left.filter(|d| *d <= 30).map(|d| {
                                                            let lbl = if d < 0 {
                                                                format!("Expired {}d ago", -d)
                                                            } else if d == 0 {
                                                                "Expires today".to_string()
                                                            } else {
                                                                format!("Expires in {d}d")
                                                            };
                                                            view! {
                                                                <span class="badge badge-warn" style="margin-left:6px;">{lbl}</span>
                                                            }
                                                        })}
                                                        {(file_count > 0).then(|| view! {
                                                            <span class="muted" style="margin-left:6px;">{format!("{file_count} file(s)")}</span>
                                                        })}
                                                    </div>
                                                    {snippet_view}
                                                    {(!parsed_hits.is_empty()).then(|| view! {
                                                        <div class="doc-match-list">
                                                            {parsed_hits.into_iter().take(3).map(|hit| {
                                                                let lbl = hit.label();
                                                                let excerpt = hit.excerpt().map(str::to_owned);
                                                                let hit_click = hit.clone();
                                                                view! {
                                                                    <button
                                                                        type="button"
                                                                        class="doc-match-btn"
                                                                        on:click=move |_| {
                                                                            let _ = on_open.try_run((id, Some(hit_click.clone())));
                                                                        }
                                                                    >
                                                                        <span class="doc-match-label">{lbl}</span>
                                                                        {excerpt.map(|ex| view! {
                                                                            <span class="muted">{format!(" - {ex}")}</span>
                                                                        })}
                                                                    </button>
                                                                }
                                                            }).collect_view()}
                                                        </div>
                                                    })}
                                                </td>
                                                <td><span class="badge">{doc.space}</span></td>
                                                <td>
                                                    <div class="pill-group">
                                                        {doc.tags.into_iter().map(|t| {
                                                            let tag_click = t.clone();
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    class="tag tag-btn"
                                                                    on:click=move |_| emit_route(
                                                                        ConsoleRoute::Documents {
                                                                            space: space.get_untracked(),
                                                                            query: query.get_untracked(),
                                                                            tag: Some(tag_click.clone()),
                                                                            expiring: expiring.get_untracked(),
                                                                            archived: archived.get_untracked(),
                                                                        },
                                                                        false,
                                                                    )
                                                                >
                                                                    {format!("#{t}")}
                                                                </button>
                                                            }
                                                        }).collect_view()}
                                                    </div>
                                                </td>
                                                <td class="mono muted">{ver}</td>
                                                <td class="muted">{doc.updated_at}</td>
                                            </tr>
                                        }
                                    })
                                    .collect_view()
                            }}
                        </tbody>
                    </table>
                </div>

                {move || next_offset.get().map(|offset| view! {
                    <div style="margin-top:14px;text-align:center;">
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=move || loading_more.get()
                            on:click=move |_| fetch_page(Some(offset), true)
                        >
                            {move || if loading_more.get() { "Loading..." } else { "Load more" }}
                        </button>
                    </div>
                })}
            </Show>
        </Show>
    }
}
