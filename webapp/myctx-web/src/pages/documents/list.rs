use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::SpaceName;
use myctx_ui::{
    AliveGuard, FolderMascot, GenCounter, Icon, IconName, IconSize, MascotScene,
    clean_browse_snippet, format_relative_past,
};
use myctx_wire::content::{
    ContentBulkArchiveRequest, ContentDocumentSummary, ContentOverviewResponse, DocumentsQuery,
    SearchMatch, TagSummary,
};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::routes::ConsoleRoute;
use crate::search_preview::{PreviewFetchState, PreviewHandoffSlot, SearchPreviewHandle};

const INLINE_DEBOUNCE_MS: u64 = 180;
const MAX_FILTER_TAGS: usize = 10;
const MAX_BULK_SELECT: usize = 100;

fn is_archivable_row(doc: &ContentDocumentSummary) -> bool {
    doc.archived_at.is_none() && doc.my_access == "owner"
}

fn date_group_label(iso: &str, now_ms: f64) -> &'static str {
    let ts = js_sys::Date::parse(iso);
    if !ts.is_finite() {
        return "EARLIER";
    }
    let diff_days = (now_ms - ts) / 86_400_000.0;
    if diff_days < 1.0 {
        "TODAY"
    } else if diff_days < 7.0 {
        "THIS WEEK"
    } else if diff_days < 30.0 {
        "THIS MONTH"
    } else {
        "EARLIER"
    }
}

fn expiry_group_label(days_left: Option<i32>) -> &'static str {
    match days_left {
        Some(d) if d < 0 => "EXPIRED",
        Some(d) if d <= 7 => "NEXT 7 DAYS",
        Some(d) if d <= 30 => "NEXT 30 DAYS",
        Some(_) => "LATER",
        None => "NO EXPIRY",
    }
}

#[component]
pub fn DocumentsView(
    api: ConsoleApi,
    overview: Signal<Option<ContentOverviewResponse>>,
    space: Signal<Option<SpaceName>>,
    query: Signal<Option<String>>,
    tags: Signal<Vec<String>>,
    origin: Signal<Option<String>>,
    source_prefix: Signal<Option<String>>,
    sort: Signal<Option<String>>,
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
    let (select_mode, set_select_mode) = signal(false);
    let (selected, set_selected) = signal(BTreeSet::<Uuid>::new());
    let (confirming_bulk, set_confirming_bulk) = signal(false);
    let (bulk_reason, set_bulk_reason) = signal(String::new());
    let (bulk_busy, set_bulk_busy) = signal(false);
    let (expanded_hits, set_expanded_hits) = signal(BTreeSet::<Uuid>::new());
    let (filter_input, set_filter_input) = signal(query.get_untracked().unwrap_or_default());
    let (retry_nonce, set_retry_nonce) = signal(0u64);
    let (handoff_tick, set_handoff_tick) = signal(0u64);

    let searching =
        Memo::new(move |_| query.get().as_deref().is_some_and(|q| !q.trim().is_empty()));

    let effective_origin = Memo::new(move |_| origin.get().unwrap_or_else(|| "all".to_string()));

    let effective_sort = Memo::new(move |_| {
        let is_search = searching.get();
        let is_expiring = expiring.get();
        if let Some(chosen) = sort.get()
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

    let emit_route = move |next: ConsoleRoute, replace: bool| {
        let _ = on_update_route.try_run((next, replace));
    };

    let build_current_route = move |next_space: Option<SpaceName>,
                                    next_query: Option<String>,
                                    next_tags: Vec<String>,
                                    next_origin: Option<String>,
                                    next_src: Option<String>,
                                    next_sort: Option<String>,
                                    next_expiring: bool,
                                    next_archived: bool| {
        ConsoleRoute::Documents {
            space: next_space,
            query: next_query,
            tags: next_tags,
            origin: next_origin,
            source_prefix: next_src,
            sort: next_sort,
            expiring: next_expiring,
            archived: next_archived,
        }
    };

    // Sync external route changes into local keyword input and cancel stale debounce timers.
    Effect::new(move || {
        let _ = space.get();
        let _ = tags.get();
        let _ = origin.get();
        let _ = source_prefix.get();
        let _ = sort.get();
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
        set_confirming_bulk.set(false);
        set_expanded_hits.set(BTreeSet::new());
        set_loading_more.set(false);
    };

    on_cleanup(move || {
        cancel_debounce();
        abort_inflight();
    });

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
        let active_tags = tags.get_untracked();
        let exp = expiring.get_untracked();
        let arch = archived.get_untracked();
        let origin_val = effective_origin.get_untracked();
        let src_val = source_prefix.get_untracked();
        let sort_val = effective_sort.get_untracked();
        let is_unfiltered_browse = !append
            && sp.is_none()
            && q.is_none()
            && active_tags.is_empty()
            && !exp
            && !arch
            && origin_val == "all"
            && src_val.is_none()
            && sort_val == "updated";

        let controller = web_sys::AbortController::new().ok();
        let signal = controller.as_ref().map(|c| c.signal());
        if append {
            append_abort.set_value(controller);
        } else {
            inflight_abort.set_value(controller);
        }

        let (single_tag, multi_tags) = match active_tags.len() {
            0 => (None, None),
            1 => (active_tags.into_iter().next(), None),
            _ => (None, Some(active_tags.join(","))),
        };

        let req = DocumentsQuery {
            q,
            space: sp.map(SpaceName::into_inner),
            tag: single_tag,
            tags: multi_tags,
            origin: (origin_val != "all").then_some(origin_val),
            source_prefix: src_val,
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
        let active_tags = tags.get();
        let orig = effective_origin.get();
        let src_val = source_prefix.get();
        let exp = expiring.get();
        let arch = archived.get();
        let sort_val = effective_sort.get();
        let cur_handoff_seq = preview_handoff.seq().get();
        let handoff_bumped = cur_handoff_seq != last_handoff_seq.get_value();
        if handoff_bumped {
            last_handoff_seq.set_value(cur_handoff_seq);
        }
        let _ = retry_nonce.get();

        let default_handoff_eligible = sp.is_none()
            && active_tags.is_empty()
            && !exp
            && !arch
            && orig == "all"
            && src_val.is_none()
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

    let toggle_tag = move |tag_val: String| {
        let mut next = tags.get_untracked();
        if let Some(pos) = next.iter().position(|t| t == &tag_val) {
            next.remove(pos);
        } else if next.len() < MAX_FILTER_TAGS {
            next.push(tag_val);
        } else {
            on_flash(format!("You can filter by at most {MAX_FILTER_TAGS} tags."));
            return;
        }
        emit_route(
            build_current_route(
                space.get_untracked(),
                query.get_untracked(),
                next,
                origin.get_untracked(),
                source_prefix.get_untracked(),
                sort.get_untracked(),
                expiring.get_untracked(),
                archived.get_untracked(),
            ),
            false,
        );
    };

    let set_sort_choice = move |next_sort: String| {
        let is_search = searching.get_untracked();
        let default_sort = if is_search {
            "relevance"
        } else if expiring.get_untracked() {
            "expiring"
        } else {
            "updated"
        };
        let stored = (next_sort != default_sort).then_some(next_sort);
        emit_route(
            build_current_route(
                space.get_untracked(),
                query.get_untracked(),
                tags.get_untracked(),
                origin.get_untracked(),
                source_prefix.get_untracked(),
                stored,
                expiring.get_untracked(),
                archived.get_untracked(),
            ),
            true,
        );
    };

    let handle_inline_input = move |next: String| {
        let trimmed = next.trim().to_string();
        set_filter_input.set(next);
        cancel_debounce();
        let prev = last_committed_trimmed.get_value();
        let failed = last_failed.get_value();
        if trimmed == prev && !failed {
            return;
        }
        if let Ok(handle) = set_timeout_with_handle(
            move || {
                inline_debounce.set_value(None);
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
                    build_current_route(
                        space.get_untracked(),
                        (!trimmed.is_empty()).then_some(trimmed),
                        tags.get_untracked(),
                        origin.get_untracked(),
                        source_prefix.get_untracked(),
                        None,
                        expiring.get_untracked(),
                        archived.get_untracked(),
                    ),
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
                build_current_route(
                    space.get_untracked(),
                    None,
                    tags.get_untracked(),
                    origin.get_untracked(),
                    source_prefix.get_untracked(),
                    None,
                    expiring.get_untracked(),
                    archived.get_untracked(),
                ),
                true,
            );
        }
    };

    let confirm_bulk_archive = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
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
        let reason_str = bulk_reason.get_untracked();
        let reason = (!reason_str.trim().is_empty()).then(|| reason_str.trim().to_string());
        set_bulk_busy.set(true);
        spawn_local(async move {
            let res = client
                .bulk_archive_documents(&ContentBulkArchiveRequest { ids, reason })
                .await;
            if !alive_tok.load(Ordering::Acquire) {
                if let Err(err) = res {
                    on_flash(format!("Could not archive documents: {}", err.message));
                }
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
                    let _ = set_select_mode.try_set(false);
                    let _ = set_confirming_bulk.try_set(false);
                    let _ = set_bulk_reason.try_set(String::new());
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

    let has_any_filter = move || {
        space.get().is_some()
            || query.get().is_some()
            || !tags.get().is_empty()
            || expiring.get()
            || archived.get()
            || origin.get().is_some()
            || source_prefix.get().is_some()
    };

    let clear_all_filters = move || {
        cancel_debounce();
        last_committed_trimmed.set_value(String::new());
        set_filter_input.set(String::new());
        emit_route(ConsoleRoute::documents_all(), false);
    };

    let archivable_ids = Memo::new(move |_| {
        items
            .get()
            .into_iter()
            .filter(is_archivable_row)
            .map(|d| d.id)
            .collect::<Vec<_>>()
    });

    let all_archivable_selected = Memo::new(move |_| {
        let eligible = archivable_ids.get();
        if eligible.is_empty() {
            return false;
        }
        let sel = selected.get();
        let target_count = eligible.len().min(MAX_BULK_SELECT);
        eligible
            .iter()
            .take(target_count)
            .all(|id| sel.contains(id))
    });

    let expiry_banner_count = Signal::derive(move || {
        if expiring.get() || archived.get() || query.get().is_some() {
            return 0;
        }
        overview
            .get()
            .map(|o| o.expiring_soon_count)
            .unwrap_or(0)
            .max(0)
    });

    let total_expected = Signal::derive(move || {
        if has_any_filter() {
            return None;
        }
        overview.get().map(|o| o.total_documents)
    });

    view! {
        <Show when=move || expiry_banner_count.get() != 0>
            <div class="expiry-strip u-mb-12" role="region" aria-label="Expiring documents">
                <span class="expiry-strip-left">
                    <Icon name=IconName::Clock size=IconSize::Sm />
                    <span>
                        {move || {
                            let n = expiry_banner_count.get();
                            if n == 1 {
                                "1 document expiring within 30 days".to_string()
                            } else {
                                format!("{n} documents expiring within 30 days")
                            }
                        }}
                    </span>
                </span>
                <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    on:click=move |_| emit_route(
                        build_current_route(
                            space.get_untracked(),
                            None,
                            Vec::new(),
                            None,
                            None,
                            None,
                            true,
                            false,
                        ),
                        false,
                    )
                >
                    <span>"Review"</span>
                    <Icon name=IconName::ArrowRight size=IconSize::Sm />
                </button>
            </div>
        </Show>

        <div class="filter-bar">
            <div class="pill-group u-items-center">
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
                                    myctx_ui::report_browser_error(el.blur(), "blur element");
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
                                    myctx_ui::hooks::try_focus(&el);
                                }
                            }
                        >
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    </Show>
                </div>

                <select
                    class="text-input"
                    aria-label="Origin filter"
                    prop:value=move || effective_origin.get()
                    on:change=move |ev| {
                        let val = event_target_value(&ev);
                        let next_origin = (val != "all").then_some(val);
                        emit_route(
                            build_current_route(
                                space.get_untracked(),
                                query.get_untracked(),
                                tags.get_untracked(),
                                next_origin,
                                source_prefix.get_untracked(),
                                sort.get_untracked(),
                                expiring.get_untracked(),
                                archived.get_untracked(),
                            ),
                            true,
                        );
                    }
                >
                    <option value="all">"All sources"</option>
                    <option value="note">"Notes"</option>
                    <option value="email">"Email"</option>
                </select>
                <select
                    class="text-input"
                    aria-label="Sort order"
                    prop:value=move || effective_sort.get()
                    on:change=move |ev| set_sort_choice(event_target_value(&ev))
                >
                    <Show when=move || searching.get()>
                        <option value="relevance">"Relevance"</option>
                    </Show>
                    <option value="updated">"Recently updated"</option>
                    <option value="created">"Recently created"</option>
                    <option value="title">"Title A-Z"</option>
                    <option value="expiring">"Expiring soon"</option>
                    <option value="version">"Most revised"</option>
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
                                    build_current_route(
                                        space.get_untracked(),
                                        query.get_untracked(),
                                        tags.get_untracked(),
                                        origin.get_untracked(),
                                        source_prefix.get_untracked(),
                                        None,
                                        next_exp,
                                        if next_exp {
                                            false
                                        } else {
                                            archived.get_untracked()
                                        },
                                    ),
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
                                    build_current_route(
                                        space.get_untracked(),
                                        query.get_untracked(),
                                        tags.get_untracked(),
                                        origin.get_untracked(),
                                        source_prefix.get_untracked(),
                                        sort.get_untracked(),
                                        if next_arch {
                                            false
                                        } else {
                                            expiring.get_untracked()
                                        },
                                        next_arch,
                                    ),
                                    false,
                                );
                            }
                        }
                    />
                    <span>"Include archived"</span>
                </label>
            </div>

            <div class="pill-group u-items-center">
                <span class="muted u-text-12 tabular">
                    {move || {
                        let count = items.get().len();
                        if loading.get() {
                            String::new()
                        } else if count == 1 {
                            "1 document".to_string()
                        } else {
                            format!("{count} documents")
                        }
                    }}
                </span>
                <Show when=move || !archivable_ids.get().is_empty()>
                    <button
                        type="button"
                        class="btn btn-sm"
                        class:btn-primary=move || select_mode.get()
                        on:click=move |_| {
                            let next = !select_mode.get_untracked();
                            set_select_mode.set(next);
                            if !next {
                                set_selected.set(BTreeSet::new());
                                set_confirming_bulk.set(false);
                                set_bulk_reason.set(String::new());
                            }
                        }
                    >
                        {move || if select_mode.get() { "Cancel" } else { "Select" }}
                    </button>
                </Show>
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
                                build_current_route(
                                    None,
                                    query.get_untracked(),
                                    tags.get_untracked(),
                                    origin.get_untracked(),
                                    source_prefix.get_untracked(),
                                    sort.get_untracked(),
                                    expiring.get_untracked(),
                                    archived.get_untracked(),
                                ),
                                false,
                            )
                        >
                            <span>{label}</span>
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    }
                })}
                {move || tags.get().into_iter().map(|t| {
                    let label = format!("#{t}");
                    let remove_t = t;
                    view! {
                        <button
                            type="button"
                            class="filter-chip filter-chip-active"
                            on:click=move |_| toggle_tag(remove_t.clone())
                        >
                            <span>{label}</span>
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    }
                }).collect_view()}
                {move || origin.get().map(|orig| {
                    let label = if orig == "email" { "Origin: Email" } else { "Origin: Notes" };
                    view! {
                        <button
                            type="button"
                            class="filter-chip filter-chip-active"
                            on:click=move |_| emit_route(
                                build_current_route(
                                    space.get_untracked(),
                                    query.get_untracked(),
                                    tags.get_untracked(),
                                    None,
                                    source_prefix.get_untracked(),
                                    sort.get_untracked(),
                                    expiring.get_untracked(),
                                    archived.get_untracked(),
                                ),
                                false,
                            )
                        >
                            <span>{label}</span>
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    }
                })}
                {move || source_prefix.get().map(|src| {
                    let label = format!("Source: {src}");
                    view! {
                        <button
                            type="button"
                            class="filter-chip filter-chip-active"
                            on:click=move |_| emit_route(
                                build_current_route(
                                    space.get_untracked(),
                                    query.get_untracked(),
                                    tags.get_untracked(),
                                    origin.get_untracked(),
                                    None,
                                    sort.get_untracked(),
                                    expiring.get_untracked(),
                                    archived.get_untracked(),
                                ),
                                false,
                            )
                        >
                            <span>{label}</span>
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    }
                })}
                {move || expiring.get().then(|| view! {
                    <button
                        type="button"
                        class="filter-chip filter-chip-active"
                        on:click=move |_| emit_route(
                            build_current_route(
                                space.get_untracked(),
                                query.get_untracked(),
                                tags.get_untracked(),
                                origin.get_untracked(),
                                source_prefix.get_untracked(),
                                None,
                                false,
                                archived.get_untracked(),
                            ),
                            false,
                        )
                    >
                        <span>"Expiring soon"</span>
                        <Icon name=IconName::Close size=IconSize::Sm />
                    </button>
                })}
                {move || archived.get().then(|| view! {
                    <button
                        type="button"
                        class="filter-chip filter-chip-active"
                        on:click=move |_| emit_route(
                            build_current_route(
                                space.get_untracked(),
                                query.get_untracked(),
                                tags.get_untracked(),
                                origin.get_untracked(),
                                source_prefix.get_untracked(),
                                sort.get_untracked(),
                                expiring.get_untracked(),
                                false,
                            ),
                            false,
                        )
                    >
                        <span>"Including archived"</span>
                        <Icon name=IconName::Close size=IconSize::Sm />
                    </button>
                })}
                <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    on:click=move |_| clear_all_filters()
                >
                    "Clear filters"
                </button>
            </div>
        </Show>

        <Show when=move || !related_tags.get().is_empty()>
            <div class="related-tags-strip" aria-label="Related tags">
                <span class="muted">"Topics:"</span>
                {move || {
                    let active_tags = tags.get();
                    related_tags
                        .get()
                        .into_iter()
                        .take(10)
                        .map(|t| {
                            let is_active = active_tags.iter().any(|x| x == &t.tag);
                            let tag_val = t.tag.clone();
                            let label = format!("#{} ({})", t.tag, t.document_count);
                            view! {
                                <button
                                    type="button"
                                    class="filter-chip"
                                    class:filter-chip-active=is_active
                                    on:click=move |_| toggle_tag(tag_val.clone())
                                >
                                    {label}
                                </button>
                            }
                        })
                        .collect_view()
                }}
            </div>
        </Show>

        <Show when=move || select_mode.get() && !selected.get().is_empty()>
            <div class="banner banner-warn">
                <Show
                    when=move || !confirming_bulk.get()
                    fallback=move || view! {
                        <form on:submit=confirm_bulk_archive class="inline-form u-w-full">
                            <span>
                                {move || format!("Archive {} selected document(s)?", selected.get().len())}
                            </span>
                            <input
                                type="text"
                                class="text-input"
                                placeholder="Optional reason for audit log..."
                                aria-label="Archive reason"
                                prop:value=move || bulk_reason.get()
                                on:input=move |ev| set_bulk_reason.set(event_target_value(&ev))
                            />
                            <button
                                type="submit"
                                class="btn btn-danger-solid btn-sm"
                                disabled=move || bulk_busy.get()
                            >
                                {move || if bulk_busy.get() { "Archiving..." } else { "Confirm archive" }}
                            </button>
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=move || bulk_busy.get()
                                on:click=move |_| set_confirming_bulk.set(false)
                            >
                                "Cancel"
                            </button>
                        </form>
                    }
                >
                    <span>{move || format!("{} selected (max {MAX_BULK_SELECT})", selected.get().len())}</span>
                    <div class="pill-group">
                        <button
                            type="button"
                            class="btn btn-danger-solid btn-sm"
                            disabled=move || bulk_busy.get()
                            on:click=move |_| set_confirming_bulk.set(true)
                        >
                            "Archive selected"
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| set_selected.set(BTreeSet::new())
                        >
                            "Clear"
                        </button>
                    </div>
                </Show>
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
                        return view! { <span class="u-hidden"></span> }.into_any();
                    }
                    let filtered = has_any_filter();
                    view! {
                        <div class="empty-state-card">
                            <FolderMascot scene=if filtered { MascotScene::Search } else { MascotScene::Empty } />
                            <h3 class="u-mb-6-only">
                                {if filtered { "No matching documents" } else { "No documents yet" }}
                            </h3>
                            <p class="muted u-mb-12-only">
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
                                    on:click=move |_| clear_all_filters()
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
                                <Show when=move || select_mode.get()>
                                    <th class="u-w-36">
                                        <input
                                            type="checkbox"
                                            aria-label="Select all archivable documents"
                                            prop:checked=move || all_archivable_selected.get()
                                            on:change=move |ev| {
                                                if let Some(target) = ev.target()
                                                    && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                {
                                                    if input.checked() {
                                                        let ids: BTreeSet<Uuid> = archivable_ids
                                                            .get_untracked()
                                                            .into_iter()
                                                            .take(MAX_BULK_SELECT)
                                                            .collect();
                                                        set_selected.set(ids);
                                                    } else {
                                                        set_selected.set(BTreeSet::new());
                                                    }
                                                }
                                            }
                                        />
                                    </th>
                                </Show>
                                <th>
                                    <button
                                        type="button"
                                        class="th-sort-btn"
                                        on:click=move |_| set_sort_choice("title".to_string())
                                    >
                                        <span>"Title"</span>
                                        <Show when=move || effective_sort.get() == "title">
                                            <span class="th-sort-ind" aria-hidden="true">"v"</span>
                                        </Show>
                                    </button>
                                </th>
                                <th>"Space"</th>
                                <th>"Tags"</th>
                                <th>
                                    <button
                                        type="button"
                                        class="th-sort-btn"
                                        on:click=move |_| set_sort_choice("version".to_string())
                                    >
                                        <span>"Ver"</span>
                                        <Show when=move || effective_sort.get() == "version">
                                            <span class="th-sort-ind" aria-hidden="true">"v"</span>
                                        </Show>
                                    </button>
                                </th>
                                <th>
                                    <button
                                        type="button"
                                        class="th-sort-btn"
                                        on:click=move |_| set_sort_choice("expiring".to_string())
                                    >
                                        <span>"Expiry"</span>
                                        <Show when=move || effective_sort.get() == "expiring">
                                            <span class="th-sort-ind" aria-hidden="true">"v"</span>
                                        </Show>
                                    </button>
                                </th>
                                <th>
                                    <button
                                        type="button"
                                        class="th-sort-btn"
                                        on:click=move |_| set_sort_choice("updated".to_string())
                                    >
                                        <span>"Updated"</span>
                                        <Show when=move || effective_sort.get() == "updated">
                                            <span class="th-sort-ind" aria-hidden="true">"v"</span>
                                        </Show>
                                    </button>
                                </th>
                            </tr>
                        </thead>
                        <tbody>
                            {move || {
                                let is_search = searching.get();
                                let cur_sort = effective_sort.get();
                                let show_select = select_mode.get();
                                let col_span = if show_select { 7 } else { 6 };
                                let now_ms = js_sys::Date::now();
                                let group_by_date = matches!(cur_sort.as_str(), "updated" | "created");
                                let group_by_expiry = cur_sort == "expiring";
                                let mut last_group: Option<&'static str> = None;

                                items
                                    .get()
                                    .into_iter()
                                    .map(|doc| {
                                        let id = doc.id;
                                        let href = ConsoleRoute::document(id).to_href();
                                        let ver = format!("v{}", doc.version);
                                        let is_archived = doc.archived_at.is_some();
                                        let archivable = is_archivable_row(&doc);
                                        let has_secret = doc.has_secret;
                                        let is_email = doc.is_email_document();
                                        let file_count = doc.file_count;
                                        let days_left = doc.days_left;
                                        let updated_rel = format_relative_past(Some(&doc.updated_at), &doc.updated_at);
                                        let updated_iso = doc.updated_at.clone();
                                        let parsed_hits = doc.parsed_matches();
                                        let hit_total = parsed_hits.len();

                                        let group_header = if group_by_date {
                                            let g = date_group_label(&doc.updated_at, now_ms);
                                            if last_group != Some(g) {
                                                last_group = Some(g);
                                                Some(g)
                                            } else {
                                                None
                                            }
                                        } else if group_by_expiry {
                                            let g = expiry_group_label(days_left);
                                            if last_group != Some(g) {
                                                last_group = Some(g);
                                                Some(g)
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        };

                                        let snippet_view = if is_search
                                            && let Some(segs) = doc.snippet_segments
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
                                        };

                                        let expiry_cell = match days_left {
                                            Some(d) if d < 0 => view! {
                                                <span class="badge badge-err tabular">{format!("{}d ago", -d)}</span>
                                            }.into_any(),
                                            Some(0) => view! {
                                                <span class="badge badge-warn">"Today"</span>
                                            }.into_any(),
                                            Some(d) if d <= 30 => view! {
                                                <span class="badge badge-warn tabular">{format!("{d}d")}</span>
                                            }.into_any(),
                                            Some(d) => view! {
                                                <span class="muted tabular">{format!("{d}d")}</span>
                                            }.into_any(),
                                            None => view! { <span class="muted">"-"</span> }.into_any(),
                                        };

                                        let first_hit_for_row = parsed_hits.first().cloned();

                                        view! {
                                            <>
                                                {group_header.map(|g| view! {
                                                    <tr class="table-group-row">
                                                        <td colspan=col_span>{g}</td>
                                                    </tr>
                                                })}
                                                <tr>
                                                    {show_select.then(|| view! {
                                                        <td>
                                                            {archivable.then(|| view! {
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
                                                                                    if set.len() < MAX_BULK_SELECT {
                                                                                        set.insert(id);
                                                                                    } else {
                                                                                        input.set_checked(false);
                                                                                        on_flash(format!("You can select up to {MAX_BULK_SELECT} documents at once."));
                                                                                    }
                                                                                } else {
                                                                                    set.remove(&id);
                                                                                }
                                                                            });
                                                                        }
                                                                    }
                                                                />
                                                            })}
                                                        </td>
                                                    })}
                                                    <td>
                                                        <div class="doc-title-row">
                                                            <a
                                                                href=href
                                                                class="u-text-inherit u-no-underline u-font-semibold"
                                                                on:click=move |ev| {
                                                                    if !ev.meta_key() && !ev.ctrl_key() && !ev.shift_key() && ev.button() == 0 {
                                                                        ev.prevent_default();
                                                                        let _ = on_open.try_run((id, first_hit_for_row.clone()));
                                                                    }
                                                                }
                                                            >
                                                                {doc.title}
                                                            </a>
                                                            {is_email.then(|| view! {
                                                                <span class="doc-meta-ico" title="Email document">
                                                                    <Icon name=IconName::Mail size=IconSize::Sm />
                                                                </span>
                                                            })}
                                                            {has_secret.then(|| view! {
                                                                <span class="doc-meta-ico" title="Has vault secret">
                                                                    <Icon name=IconName::Lock size=IconSize::Sm />
                                                                </span>
                                                            })}
                                                            {(file_count > 0).then(|| view! {
                                                                <span class="doc-meta-ico" title=format!("{file_count} attachment(s)")>
                                                                    <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                                </span>
                                                            })}
                                                            {is_archived.then(|| view! {
                                                                <span class="badge u-ml-6">"Archived"</span>
                                                            })}
                                                        </div>
                                                        {snippet_view}
                                                        {(!parsed_hits.is_empty()).then(|| {
                                                            let hits_all = parsed_hits;
                                                            view! {
                                                                <div class="doc-match-list">
                                                                    {move || {
                                                                        let expanded = expanded_hits.get().contains(&id);
                                                                        let limit = if expanded { hits_all.len() } else { 3 };
                                                                        hits_all
                                                                            .iter()
                                                                            .take(limit)
                                                                            .map(|hit| {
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
                                                                            })
                                                                            .collect_view()
                                                                    }}
                                                                    {(hit_total > 3).then(|| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-ghost btn-sm"
                                                                            on:click=move |_| {
                                                                                set_expanded_hits.update(|set| {
                                                                                    if !set.remove(&id) {
                                                                                        set.insert(id);
                                                                                    }
                                                                                });
                                                                            }
                                                                        >
                                                                            {move || if expanded_hits.get().contains(&id) {
                                                                                "Show fewer matches".to_string()
                                                                            } else {
                                                                                format!("Show all {hit_total} matches")
                                                                            }}
                                                                        </button>
                                                                    })}
                                                                </div>
                                                            }
                                                        })}
                                                    </td>
                                                    <td><span class="mono u-text-12 muted">{doc.space}</span></td>
                                                    <td>
                                                        <div class="pill-group">
                                                            {doc.tags.into_iter().map(|t| {
                                                                let tag_click = t.clone();
                                                                view! {
                                                                    <button
                                                                        type="button"
                                                                        class="tag tag-btn"
                                                                        on:click=move |_| toggle_tag(tag_click.clone())
                                                                    >
                                                                        {format!("#{t}")}
                                                                    </button>
                                                                }
                                                            }).collect_view()}
                                                        </div>
                                                    </td>
                                                    <td class="mono muted tabular">{ver}</td>
                                                    <td>{expiry_cell}</td>
                                                    <td class="muted u-text-12 tabular" title=updated_iso>{updated_rel}</td>
                                                </tr>
                                            </>
                                        }
                                    })
                                    .collect_view()
                            }}
                        </tbody>
                    </table>
                </div>

                <div class="table-footer u-mt-12 u-text-center">
                    <span class="muted u-text-12 tabular">
                        {move || {
                            let shown = items.get().len();
                            match total_expected.get() {
                                Some(total) if total >= shown as i64 => format!("Showing {shown} of {total}"),
                                _ => format!("Showing {shown}"),
                            }
                        }}
                    </span>
                    {move || next_offset.get().map(|offset| view! {
                        <div class="u-mt-8">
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
                </div>
            </Show>
        </Show>
    }
}
