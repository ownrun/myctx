use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{SourcePrefix, SpaceName};
use myctx_ui::{
    AliveGuard, DropdownAlign, DropdownMenu, DropdownOption, DropdownVariant, FolderMascot,
    GenCounter, Icon, IconName, IconSize, JsTimeoutHandle, MascotScene, clean_browse_snippet,
    format_relative_past, has_blocking_dialog, is_typing_target, set_js_timeout,
};
use myctx_wire::content::{
    ContentBulkArchiveRequest, ContentDocumentSummary, ContentOverviewResponse, DocumentsQuery,
    SearchMatch, TagSummary,
};
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::app::{AppOverlayState, ShellContext, render_topbar_search_button};
use crate::routes::{ConsoleRoute, SettingsRoute};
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
        return "Earlier";
    }
    let now_date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(now_ms));
    let start_of_today = js_sys::Date::new_with_year_month_day(
        now_date.get_full_year(),
        now_date.get_month() as i32,
        now_date.get_date() as i32,
    )
    .get_time();
    if ts >= start_of_today {
        "Today"
    } else if ts >= start_of_today - 6.0 * 86_400_000.0 {
        "This Week"
    } else if ts >= start_of_today - 29.0 * 86_400_000.0 {
        "This Month"
    } else {
        "Earlier"
    }
}

fn expiry_group_label(days_left: Option<i32>) -> &'static str {
    match days_left {
        Some(d) if d < 0 => "Expired",
        Some(d) if d <= 30 => "Next 30 days",
        Some(_) => "Later",
        None => "No expiry",
    }
}

#[component]
pub fn DocumentsView(
    api: ConsoleApi,
    overview: Signal<Option<ContentOverviewResponse>>,
    sources_enabled: bool,
    space: Signal<Option<SpaceName>>,
    query: Signal<Option<String>>,
    tags: Signal<Vec<String>>,
    origin: Signal<Option<String>>,
    source_prefix: Signal<Option<SourcePrefix>>,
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
    let inline_debounce = StoredValue::new_local(Option::<JsTimeoutHandle>::None);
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
    let (bulk_error, set_bulk_error) = signal(Option::<String>::None);
    let (expired_count, set_expired_count) = signal(0usize);
    let (expiring_soon_30_count, set_expiring_soon_30_count) = signal(0usize);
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
                                    next_src: Option<SourcePrefix>,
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

        let has_q = q.as_deref().is_some_and(|s| !s.trim().is_empty());
        let req = DocumentsQuery {
            q,
            space: sp.map(SpaceName::into_inner),
            tag: single_tag,
            tags: multi_tags,
            origin: (origin_val != "all").then_some(origin_val),
            source_prefix: src_val.map(SourcePrefix::into_inner),
            expiring_days: (exp && !has_q).then(|| "90".to_string()),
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
        let alive_tok = alive.token();
        if let Some(handle) = set_js_timeout(
            move || {
                if alive_tok
                    .as_ref()
                    .is_some_and(|t| !t.load(Ordering::Acquire))
                {
                    return;
                }
                let _ = inline_debounce.try_set_value(None);
                let Some(cur_input) = filter_input.try_get_untracked() else {
                    return;
                };
                if cur_input.trim() != trimmed {
                    return;
                }
                let Some(prev_now) = last_committed_trimmed.try_get_value() else {
                    return;
                };
                if trimmed == prev_now {
                    if last_failed.try_get_value().unwrap_or(false) {
                        let _ = set_retry_nonce.try_update(|n| *n = n.saturating_add(1));
                    }
                    return;
                }
                let _ = last_committed_trimmed.try_set_value(trimmed.clone());
                let _ = internal_commit.try_set_value(true);
                let has_query = !trimmed.is_empty();
                emit_route(
                    build_current_route(
                        space.get_untracked(),
                        has_query.then_some(trimmed),
                        tags.get_untracked(),
                        origin.get_untracked(),
                        source_prefix.get_untracked(),
                        None,
                        if has_query {
                            false
                        } else {
                            expiring.get_untracked()
                        },
                        archived.get_untracked(),
                    ),
                    true,
                );
            },
            INLINE_DEBOUNCE_MS as u32,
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
                    let archived_n = resp.archived_ids.len();
                    let already_n = resp.already_archived_ids.len();
                    let skipped_n = resp.skipped_ids.len();
                    let mut parts = vec![format!(
                        "Archived {archived_n} {}",
                        if archived_n == 1 {
                            "document"
                        } else {
                            "documents"
                        }
                    )];
                    if already_n > 0 {
                        parts.push(format!("{already_n} already archived"));
                    }
                    if skipped_n > 0 {
                        parts.push(format!("{skipped_n} skipped"));
                    }
                    let msg = if parts.len() == 1 {
                        format!("{}.", parts[0])
                    } else {
                        format!("{} ({}).", parts[0], parts[1..].join(", "))
                    };
                    on_flash(msg);
                    let _ = set_select_mode.try_set(false);
                    let _ = set_confirming_bulk.try_set(false);
                    let _ = set_bulk_reason.try_set(String::new());
                    let _ = set_bulk_error.try_set(None);
                    fetch_page(None, false);
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        on_auth_err(err);
                    } else {
                        let _ = set_bulk_error.try_set(Some(err.message));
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

    // Prune stale bulk selection when rows change or become non-archivable.
    Effect::new(move || {
        let valid: BTreeSet<Uuid> = archivable_ids.get().into_iter().collect();
        let cur = selected.get_untracked();
        let next: BTreeSet<Uuid> = cur.into_iter().filter(|id| valid.contains(id)).collect();
        if next.len() != selected.with_untracked(BTreeSet::len) {
            set_selected.set(next.clone());
        }
        if next.is_empty() && confirming_bulk.get_untracked() {
            set_confirming_bulk.set(false);
        }
    });

    // Fetch space-scoped 30-day urgent expiring documents for the expiry notice banner
    // only when overview reports at least one expiring document.
    Effect::new(move || {
        let sp = space.get();
        let _ = retry_nonce.get();
        let has_expiring = overview.get().is_some_and(|o| o.expiring_soon_count > 0);
        if !has_expiring {
            set_expired_count.set(0);
            set_expiring_soon_30_count.set(0);
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let req = DocumentsQuery {
            space: sp.map(SpaceName::into_inner),
            expiring_days: Some("30".to_string()),
            sort: Some("expiring".to_string()),
            limit: Some("20".to_string()),
            ..DocumentsQuery::default()
        };
        spawn_local(async move {
            if let Ok(page) = client.documents(&req).await
                && alive_tok.load(Ordering::Acquire)
            {
                let mut exp_past = 0usize;
                let mut exp_30 = 0usize;
                page.documents.iter().for_each(|d| {
                    if d.archived_at.is_some() {
                        return;
                    }
                    if let Some(days) = d.days_left {
                        if days < 0 {
                            exp_past += 1;
                        } else if days <= 30 {
                            exp_30 += 1;
                        }
                    }
                });
                let _ = set_expired_count.try_set(exp_past);
                let _ = set_expiring_soon_30_count.try_set(exp_30);
            }
        });
    });

    let show_urgent_expiry_strip = Signal::derive(move || {
        if expiring.get()
            || archived.get()
            || query.get().is_some()
            || source_prefix.get().is_some()
        {
            return false;
        }
        expired_count.get() > 0 || expiring_soon_30_count.get() > 0
    });

    let total_expected = Signal::derive(move || {
        let sp = space.get();
        let has_other_filter = query.get().is_some()
            || !tags.get().is_empty()
            || effective_origin.get() != "all"
            || source_prefix.get().is_some()
            || expiring.get()
            || archived.get();
        if has_other_filter {
            return None;
        }
        let ov = overview.get()?;
        match sp {
            None => Some(ov.total_documents),
            Some(ref space_name) => ov
                .spaces
                .iter()
                .find(|s| s.space == space_name.as_str())
                .map(|s| s.document_count),
        }
    });

    let shell = use_context::<ShellContext>();
    let is_desktop_rail = Signal::derive(move || shell.is_none_or(|s| s.is_desktop_rail.get()));
    let show_rail_expand = Signal::derive(move || shell.is_some_and(|s| s.show_rail_expand.get()));
    let on_expand_rail = Callback::new(move |()| {
        if let Some(s) = shell {
            s.on_expand_rail.run(());
        }
    });
    let on_open_palette = Callback::new(move |()| {
        if let Some(s) = shell {
            s.on_open_command_palette.run(());
        }
    });

    let (keyword_filter_open, set_keyword_filter_open) = signal(false);
    let show_keyword_input = Signal::derive(move || {
        keyword_filter_open.get()
            || !filter_input.get().is_empty()
            || query.get().is_some_and(|q| !q.trim().is_empty())
    });

    let overlay_state = use_context::<AppOverlayState>();
    let slash_keydown = window_event_listener(ev::keydown, move |ev: web_sys::KeyboardEvent| {
        if ev.key() != "/" || ev.meta_key() || ev.ctrl_key() || ev.alt_key() {
            return;
        }
        if has_blocking_dialog()
            || is_typing_target(ev.target())
            || overlay_state.is_some_and(|o| o.search_open.get_untracked())
        {
            return;
        }
        ev.prevent_default();
        set_keyword_filter_open.set(true);
        request_animation_frame(move || {
            if let Some(el) = filter_input_ref.try_get_untracked().flatten() {
                myctx_ui::hooks::try_focus(&el);
            }
        });
    });
    on_cleanup(move || slash_keydown.remove());

    let scope_label = Signal::derive(move || {
        space
            .get()
            .map_or_else(|| "All spaces".to_string(), SpaceName::into_inner)
    });

    let scope_menu_options = Signal::derive(move || {
        let cur_space = space.get().map(SpaceName::into_inner).unwrap_or_default();
        let mut opts = vec![
            DropdownOption::new("", "All spaces")
                .icon(IconName::Layers)
                .checked(cur_space.is_empty()),
        ];
        if let Some(ov) = overview.get() {
            let circles: BTreeSet<String> = ov.circles.into_iter().map(|c| c.circle).collect();
            ov.spaces.into_iter().for_each(|sp| {
                let is_circle = circles.contains(&sp.space);
                let checked = cur_space == sp.space;
                opts.push(
                    DropdownOption::new(sp.space.clone(), sp.space)
                        .detail(if is_circle { "Circle" } else { "Personal" })
                        .icon(if is_circle {
                            IconName::Users
                        } else {
                            IconName::User
                        })
                        .checked(checked),
                );
            });
        }
        opts
    });

    let active_filter_count = Signal::derive(move || {
        let mut n = 0usize;
        if origin.get().is_some() {
            n += 1;
        }
        if expiring.get() {
            n += 1;
        }
        if archived.get() {
            n += 1;
        }
        if source_prefix.get().is_some() {
            n += 1;
        }
        n + tags.get().len()
    });
    let filter_active = Signal::derive(move || active_filter_count.get() > 0);

    let filter_menu_options = Signal::derive(move || {
        let cur_exp = expiring.get();
        let cur_arch = archived.get();
        let cur_origin = origin.get().unwrap_or_default();
        let selected_tags: BTreeSet<String> = tags.get().into_iter().collect();
        let space_lower = space
            .get()
            .map(|s| s.as_str().to_ascii_lowercase())
            .unwrap_or_default();
        let mut opts = vec![
            DropdownOption::new("action:keyword", "Filter by keyword...")
                .icon(IconName::Filter)
                .detail("/"),
            DropdownOption::new("status:active", "Active")
                .group("Status")
                .checked(!cur_exp && !cur_arch),
            DropdownOption::new("status:expiring", "Expiring soon")
                .group("Status")
                .checked(cur_exp),
            DropdownOption::new("status:archived", "Archived")
                .group("Status")
                .checked(cur_arch),
            DropdownOption::new("origin:", "All origins")
                .group("Origin")
                .checked(cur_origin.is_empty()),
            DropdownOption::new("origin:note", "Notes & docs")
                .group("Origin")
                .checked(cur_origin == "note"),
            DropdownOption::new("origin:email", "From connectors")
                .group("Origin")
                .checked(cur_origin == "email"),
        ];
        if selected_tags.len() < MAX_FILTER_TAGS {
            let facet_source = {
                let rel = related_tags.get();
                if !rel.is_empty() {
                    rel
                } else {
                    overview.get().map(|o| o.tags).unwrap_or_default()
                }
            };
            facet_source.into_iter().for_each(|t| {
                if !selected_tags.contains(&t.tag)
                    && (space_lower.is_empty() || t.tag.to_ascii_lowercase() != space_lower)
                {
                    opts.push(
                        DropdownOption::new(format!("tag:{}", t.tag), format!("#{}", t.tag))
                            .group("Tags"),
                    );
                }
            });
        }
        opts
    });

    let sort_label = Signal::derive(move || match effective_sort.get().as_str() {
        "relevance" => "Relevance".to_string(),
        "created" => "Created".to_string(),
        "title" => "Title A-Z".to_string(),
        "expiring" => "Expiring".to_string(),
        "version" => "Most revised".to_string(),
        _ => "Updated".to_string(),
    });

    let sort_menu_options = Signal::derive(move || {
        let cur = effective_sort.get();
        let mut opts = Vec::new();
        if searching.get() {
            opts.push(DropdownOption::new("relevance", "Relevance").checked(cur == "relevance"));
        }
        opts.push(DropdownOption::new("updated", "Updated").checked(cur == "updated"));
        opts.push(DropdownOption::new("created", "Created").checked(cur == "created"));
        opts.push(DropdownOption::new("title", "Title A-Z").checked(cur == "title"));
        opts.push(DropdownOption::new("expiring", "Expiring soon").checked(cur == "expiring"));
        opts.push(DropdownOption::new("version", "Most revised").checked(cur == "version"));
        opts
    });

    let handle_scope_select = Callback::new(move |val: String| {
        let next_space = (!val.is_empty())
            .then(|| SpaceName::try_new(val).ok())
            .flatten();
        if next_space == space.get_untracked() {
            emit_route(
                build_current_route(
                    next_space,
                    query.get_untracked(),
                    Vec::new(),
                    None,
                    None,
                    sort.get_untracked(),
                    false,
                    false,
                ),
                false,
            );
        } else {
            emit_route(
                build_current_route(next_space, None, Vec::new(), None, None, None, false, false),
                false,
            );
        }
    });

    let handle_filter_select = Callback::new(move |val: String| {
        if val == "action:keyword" {
            set_keyword_filter_open.set(true);
            request_animation_frame(move || {
                if let Some(el) = filter_input_ref.try_get_untracked().flatten()
                    && myctx_ui::hooks::try_focus(&el)
                {
                    el.select();
                }
            });
        } else if val == "status:active" {
            emit_route(
                build_current_route(
                    space.get_untracked(),
                    query.get_untracked(),
                    tags.get_untracked(),
                    origin.get_untracked(),
                    source_prefix.get_untracked(),
                    sort.get_untracked(),
                    false,
                    false,
                ),
                true,
            );
        } else if val == "status:expiring" {
            let next_exp = !expiring.get_untracked();
            if next_exp {
                cancel_debounce();
                last_committed_trimmed.set_value(String::new());
                set_filter_input.set(String::new());
            }
            emit_route(
                build_current_route(
                    space.get_untracked(),
                    if next_exp {
                        None
                    } else {
                        query.get_untracked()
                    },
                    tags.get_untracked(),
                    origin.get_untracked(),
                    source_prefix.get_untracked(),
                    None,
                    next_exp,
                    false,
                ),
                true,
            );
        } else if val == "status:archived" {
            let next_arch = !archived.get_untracked();
            emit_route(
                build_current_route(
                    space.get_untracked(),
                    query.get_untracked(),
                    tags.get_untracked(),
                    origin.get_untracked(),
                    source_prefix.get_untracked(),
                    sort.get_untracked(),
                    false,
                    next_arch,
                ),
                true,
            );
        } else if let Some(orig) = val.strip_prefix("origin:") {
            let next_origin = (!orig.is_empty()).then(|| orig.to_string());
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
        } else if let Some(tag_name) = val.strip_prefix("tag:") {
            toggle_tag(tag_name.to_string());
        }
    });

    let has_removable_chips = Signal::derive(move || {
        !tags.get().is_empty()
            || origin.get().is_some()
            || source_prefix.get().is_some()
            || expiring.get()
            || archived.get()
    });

    let filter_placeholder = Signal::derive(move || match space.get() {
        Some(sp) => format!("Filter in {}...", sp.as_str()),
        None => "Search documents, files and secrets...".to_string(),
    });

    view! {
        <div class="collection-view">
            <Show when=move || is_desktop_rail.get()>
                <div class="canvas-topbar">
                    <div class="canvas-topbar-inner">
                        <div class="canvas-topbar-left">
                            <Show when=move || show_rail_expand.get()>
                                <button
                                    type="button"
                                    class="rail-icon-btn"
                                    aria-label="Show navigation sidebar"
                                    title="Show sidebar ([)"
                                    on:click=move |_| on_expand_rail.run(())
                                >
                                    <Icon name=IconName::Sidebar size=IconSize::Sm />
                                </button>
                            </Show>

                            <nav class="topbar-breadcrumbs topbar-breadcrumbs-primary" aria-label="Collection scope">
                                <div
                                    class="topbar-scope-menu"
                                    class:topbar-scope-menu-muted=move || !tags.get().is_empty()
                                >
                                    <DropdownMenu
                                        label=scope_label
                                        aria_label="Switch space scope"
                                        options=scope_menu_options
                                        variant=DropdownVariant::Ghost
                                        align=DropdownAlign::Left
                                        on_select=handle_scope_select
                                    />
                                </div>
                                {move || {
                                    let current_tags = tags.get();
                                    let total = current_tags.len();
                                    current_tags
                                        .into_iter()
                                        .enumerate()
                                        .map(|(idx, tag)| {
                                            let is_last = idx + 1 == total;
                                            let prefix_tags: Vec<String> = tags
                                                .get_untracked()
                                                .into_iter()
                                                .take(idx + 1)
                                                .collect();
                                            view! {
                                                <span class="topbar-crumb-sep" aria-hidden="true">"/"</span>
                                                <button
                                                    type="button"
                                                    class=if is_last {
                                                        "topbar-crumb-btn topbar-title-crumb"
                                                    } else {
                                                        "topbar-crumb-btn"
                                                    }
                                                    on:click=move |_| emit_route(
                                                        build_current_route(
                                                            space.get_untracked(),
                                                            query.get_untracked(),
                                                            prefix_tags.clone(),
                                                            origin.get_untracked(),
                                                            source_prefix.get_untracked(),
                                                            sort.get_untracked(),
                                                            expiring.get_untracked(),
                                                            archived.get_untracked(),
                                                        ),
                                                        false,
                                                    )
                                                >
                                                    {format!("#{tag}")}
                                                </button>
                                            }
                                        })
                                        .collect_view()
                                }}
                            </nav>
                        </div>

                        {render_topbar_search_button(on_open_palette)}

                        <div class="canvas-topbar-right">
                            <Show when=move || show_keyword_input.get()>
                                <div class="topbar-search-wrap topbar-filter-wrap">
                                    <span class="topbar-search-icon" aria-hidden="true">
                                        <Icon name=IconName::Filter size=IconSize::Sm />
                                    </span>
                                    <input
                                        node_ref=filter_input_ref
                                        type="text"
                                        class="topbar-search-input"
                                        data-inline-filter="true"
                                        placeholder=move || filter_placeholder.get()
                                        aria-label=move || filter_placeholder.get()
                                        prop:value=move || filter_input.get()
                                        on:focus=move |_| set_keyword_filter_open.set(true)
                                        on:blur=move |_| {
                                            if filter_input.get_untracked().is_empty() {
                                                set_keyword_filter_open.set(false);
                                            }
                                        }
                                        on:input=move |ev| handle_inline_input(event_target_value(&ev))
                                        on:keydown=move |ev: ev::KeyboardEvent| {
                                            if ev.key() == "Escape" {
                                                ev.prevent_default();
                                                ev.stop_propagation();
                                                if !filter_input.get_untracked().is_empty() {
                                                    clear_inline_filter();
                                                } else {
                                                    set_keyword_filter_open.set(false);
                                                    if let Some(el) = filter_input_ref.get_untracked() {
                                                        myctx_ui::report_browser_error(el.blur(), "blur element");
                                                    }
                                                }
                                            }
                                        }
                                    />
                                    <button
                                        type="button"
                                        class="search-clear"
                                        aria-label=move || {
                                            if filter_input.get().is_empty() {
                                                "Close keyword filter"
                                            } else {
                                                "Clear keyword filter"
                                            }
                                        }
                                        on:mousedown=|ev| ev.prevent_default()
                                        on:click=move |_| {
                                            if !filter_input.get_untracked().is_empty() {
                                                clear_inline_filter();
                                            }
                                            set_keyword_filter_open.set(false);
                                        }
                                    >
                                        <Icon name=IconName::Close size=IconSize::Sm />
                                    </button>
                                </div>
                            </Show>

                            <DropdownMenu
                                label="Filter"
                                icon=IconName::Filter
                                aria_label="Filter documents by keyword, status, origin, or tag"
                                sheet_title="Filter"
                                options=filter_menu_options
                                variant=DropdownVariant::Secondary
                                align=DropdownAlign::Right
                                active=filter_active
                                on_select=handle_filter_select
                            />
                        </div>
                    </div>
                </div>
            </Show>

            <div class="collection-canvas">
                <Show when=move || !is_desktop_rail.get()>
                    <div class="collection-filterbar">
                        <div class="collection-menus collection-menus-mobile">
                            <DropdownMenu
                                label="Filter"
                                icon=IconName::Filter
                                aria_label="Filter documents by keyword, status, origin, or tag"
                                sheet_title="Filter"
                                options=filter_menu_options
                                variant=DropdownVariant::Secondary
                                align=DropdownAlign::Left
                                active=filter_active
                                on_select=handle_filter_select
                            />
                            <DropdownMenu
                                label=sort_label
                                aria_label="Sort documents"
                                sheet_title="Sort"
                                options=sort_menu_options
                                variant=DropdownVariant::Secondary
                                align=DropdownAlign::Left
                                on_select=Callback::new(move |val: String| set_sort_choice(val))
                            />
                            <Show when=move || !archivable_ids.get().is_empty() || select_mode.get()>
                                <button
                                    type="button"
                                    class="btn btn-sm collection-select-btn"
                                    class:btn-active-subtle=move || select_mode.get()
                                    aria-pressed=move || if select_mode.get() { "true" } else { "false" }
                                    disabled=move || bulk_busy.get()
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

                        <Show when=move || show_keyword_input.get()>
                            <div class="collection-search-wrap collection-keyword-row">
                                <span class="collection-search-icon" aria-hidden="true">
                                    <Icon name=IconName::Filter size=IconSize::Sm />
                                </span>
                                <input
                                    node_ref=filter_input_ref
                                    type="text"
                                    class="collection-search-input"
                                    data-inline-filter="true"
                                    placeholder=move || filter_placeholder.get()
                                    aria-label=move || filter_placeholder.get()
                                    prop:value=move || filter_input.get()
                                    on:focus=move |_| set_keyword_filter_open.set(true)
                                    on:input=move |ev| handle_inline_input(event_target_value(&ev))
                                    on:keydown=move |ev: ev::KeyboardEvent| {
                                        if ev.key() == "Escape" {
                                            ev.prevent_default();
                                            ev.stop_propagation();
                                            if !filter_input.get_untracked().is_empty() {
                                                clear_inline_filter();
                                            } else {
                                                set_keyword_filter_open.set(false);
                                            }
                                        }
                                    }
                                />
                                <button
                                    type="button"
                                    class="search-clear"
                                    aria-label="Clear keyword filter"
                                    on:mousedown=|ev| ev.prevent_default()
                                    on:click=move |_| {
                                        clear_inline_filter();
                                        set_keyword_filter_open.set(false);
                                    }
                                >
                                    <Icon name=IconName::Close size=IconSize::Sm />
                                </button>
                            </div>
                        </Show>
                    </div>
                </Show>

                <Show when=move || select_mode.get()>
                    <div class="bulk-action-bar" role="region" aria-label="Bulk archive actions">
                        <Show
                            when=move || !confirming_bulk.get()
                            fallback=move || view! {
                                <form on:submit=confirm_bulk_archive class="bulk-confirm-form">
                                    <span class="bulk-count-label tabular">
                                        {move || {
                                            let n = selected.get().len();
                                            if n == 1 {
                                                "Archive 1 selected document?".to_string()
                                            } else {
                                                format!("Archive {n} selected documents?")
                                            }
                                        }}
                                    </span>
                                    <input
                                        type="text"
                                        class="bulk-reason-input"
                                        maxlength="500"
                                        placeholder="Optional reason..."
                                        aria-label="Bulk archive reason (optional)"
                                        disabled=move || bulk_busy.get()
                                        prop:value=move || bulk_reason.get()
                                        on:input=move |ev| set_bulk_reason.set(event_target_value(&ev))
                                    />
                                    <div class="bulk-actions-row">
                                        <button
                                            type="button"
                                            class="btn btn-sm"
                                            disabled=move || bulk_busy.get()
                                            on:click=move |_| set_confirming_bulk.set(false)
                                        >
                                            "Back"
                                        </button>
                                        <button
                                            type="submit"
                                            class="btn btn-sm btn-danger"
                                            disabled=move || bulk_busy.get() || selected.get().is_empty()
                                        >
                                            {move || {
                                                if bulk_busy.get() {
                                                    "Archiving...".to_string()
                                                } else {
                                                    format!("Confirm archive ({})", selected.get().len())
                                                }
                                            }}
                                        </button>
                                    </div>
                                </form>
                            }
                        >
                            <div class="bulk-bar-row">
                                <button
                                    type="button"
                                    class="inline-link bulk-select-all-btn"
                                    disabled=move || bulk_busy.get() || archivable_ids.get().is_empty()
                                    on:click=move |_| {
                                        if all_archivable_selected.get_untracked() {
                                            set_selected.set(BTreeSet::new());
                                        } else {
                                            let ids: BTreeSet<Uuid> = archivable_ids
                                                .get_untracked()
                                                .into_iter()
                                                .take(MAX_BULK_SELECT)
                                                .collect();
                                            set_selected.set(ids);
                                        }
                                    }
                                >
                                    {move || {
                                        if all_archivable_selected.get() {
                                            "Clear all".to_string()
                                        } else {
                                            format!(
                                                "Select all ({})",
                                                archivable_ids.get().len().min(MAX_BULK_SELECT)
                                            )
                                        }
                                    }}
                                </button>
                                <div class="bulk-actions-row">
                                    <button
                                        type="button"
                                        class="btn btn-sm btn-danger"
                                        disabled=move || selected.get().is_empty() || bulk_busy.get()
                                        on:click=move |_| set_confirming_bulk.set(true)
                                    >
                                        <Icon name=IconName::Archive size=IconSize::Sm />
                                        <span>{move || format!("Archive selected ({})", selected.get().len())}</span>
                                    </button>
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        disabled=move || bulk_busy.get()
                                        on:click=move |_| {
                                            set_select_mode.set(false);
                                            set_selected.set(BTreeSet::new());
                                            set_confirming_bulk.set(false);
                                            set_bulk_reason.set(String::new());
                                            set_bulk_error.set(None);
                                        }
                                    >
                                        "Cancel"
                                    </button>
                                </div>
                            </div>
                        </Show>
                        {move || bulk_error.get().map(|err| view! {
                            <div class="flash flash-err bulk-error-flash" role="alert">
                                <span class="flash-content">
                                    <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                                    <span>{err}</span>
                                </span>
                            </div>
                        })}
                    </div>
                </Show>

                <Show when=move || has_removable_chips.get()>
                    <div class="collection-active-chips" aria-label="Active filters">
                        {move || origin.get().map(|orig| {
                            let label = if orig == "email" { "From connectors" } else { "Notes & docs" };
                            view! {
                                <button
                                    type="button"
                                    class="active-filter-pill"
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
                        {move || expiring.get().then(|| view! {
                            <button
                                type="button"
                                class="active-filter-pill"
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
                                class="active-filter-pill"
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
                                <span>"Archived"</span>
                                <Icon name=IconName::Close size=IconSize::Sm />
                            </button>
                        })}
                        {move || source_prefix.get().map(|src| {
                            let label = format!("Source: {src}");
                            view! {
                                <button
                                    type="button"
                                    class="active-filter-pill"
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
                        {move || tags.get().into_iter().map(|t| {
                            let label = format!("#{t}");
                            let aria_lbl = format!("Remove tag filter #{t}");
                            let remove_t = t;
                            view! {
                                <button
                                    type="button"
                                    class="active-filter-pill"
                                    aria-label=aria_lbl
                                    on:click=move |_| toggle_tag(remove_t.clone())
                                >
                                    <span>{label}</span>
                                    <Icon name=IconName::Close size=IconSize::Sm />
                                </button>
                            }
                        }).collect_view()}
                        <button
                            type="button"
                            class="inline-link collection-reset-link"
                            on:click=move |_| clear_all_filters()
                        >
                            "Clear all"
                        </button>
                    </div>
                </Show>

                <Show when=move || show_urgent_expiry_strip.get()>
                    <button
                        type="button"
                        class="expiry-notice-strip"
                        on:click=move |_| emit_route(
                            build_current_route(
                                space.get_untracked(),
                                query.get_untracked(),
                                tags.get_untracked(),
                                origin.get_untracked(),
                                source_prefix.get_untracked(),
                                None,
                                true,
                                false,
                            ),
                            false,
                        )
                    >
                        <span class="expiry-notice-main">
                            <span
                                class="expiry-notice-icon"
                                class:expiry-notice-icon-danger=move || expired_count.get() != 0
                                aria-hidden="true"
                            >
                                <Icon name=IconName::Clock size=IconSize::Sm />
                            </span>
                            <span class="expiry-notice-copy tabular">
                                {move || {
                                    let exp = expired_count.get();
                                    let soon = expiring_soon_30_count.get();
                                    if exp > 0 && soon > 0 {
                                        format!("{exp} expired \u{00B7} {soon} expiring within 30 days")
                                    } else if exp > 0 {
                                        if exp == 1 {
                                            "1 document expired".to_string()
                                        } else {
                                            format!("{exp} documents expired")
                                        }
                                    } else if soon == 1 {
                                        "1 document expiring within 30 days".to_string()
                                    } else {
                                        format!("{soon} documents expiring within 30 days")
                                    }
                                }}
                            </span>
                        </span>
                        <span class="expiry-notice-cta">
                            <span>"Review"</span>
                            <Icon name=IconName::ArrowRight size=IconSize::Sm />
                        </span>
                    </button>
                </Show>

                {move || error.get().map(|msg| view! {
                    <div class="flash flash-err" role="alert">
                        <span class="flash-content">
                            <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                            <span>{msg}</span>
                        </span>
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
                    when=move || !loading.get() || !items.get().is_empty()
                    fallback=|| view! { <div class="loading-box" role="status">"Loading documents..."</div> }
                >
                    <Show
                        when=move || !items.get().is_empty()
                        fallback=move || {
                            if error.get().is_some() {
                                return view! { <span class="u-hidden"></span> }.into_any();
                            }
                            let filtered = has_any_filter();
                            view! {
                                <section class="surface-box empty-state">
                                    <FolderMascot scene=if filtered { MascotScene::Search } else { MascotScene::Empty } />
                                    <h2>{if filtered { "No matching documents" } else { "No documents saved yet" }}</h2>
                                    <p>
                                        {if filtered {
                                            "Try a different search or clear your filters."
                                        } else if sources_enabled {
                                            "Connect a source or ask your AI assistant to save a note."
                                        } else {
                                            "Connect your AI assistant and ask it to save a note."
                                        }}
                                    </p>
                                    {if filtered {
                                        view! {
                                            <button
                                                type="button"
                                                class="btn"
                                                on:click=move |_| clear_all_filters()
                                            >
                                                "Clear all"
                                            </button>
                                        }.into_any()
                                    } else {
                                        view! {
                                            <div class="quick-starts">
                                                {sources_enabled.then(|| view! {
                                                    <button
                                                        type="button"
                                                        class="btn btn-primary"
                                                        on:click=move |_| emit_route(ConsoleRoute::Settings(SettingsRoute::sources(None)), false)
                                                    >
                                                        "Connect a source"
                                                    </button>
                                                })}
                                                <button
                                                    type="button"
                                                    class=if sources_enabled { "btn" } else { "btn btn-primary" }
                                                    on:click=move |_| emit_route(ConsoleRoute::Settings(SettingsRoute::account()), false)
                                                >
                                                    "MCP setup"
                                                </button>
                                            </div>
                                        }.into_any()
                                    }}
                                </section>
                            }.into_any()
                        }
                    >
                        <Show when=move || !select_mode.get() && !archivable_ids.get().is_empty() && is_desktop_rail.get()>
                            <div class="doc-table-bar">
                                <span class="doc-table-bar-count tabular">
                                    {move || {
                                        let count = items.get().len();
                                        if count == 1 {
                                            "1 document".to_string()
                                        } else {
                                            format!("{count} documents")
                                        }
                                    }}
                                </span>
                                <button
                                    type="button"
                                    class="btn btn-ghost btn-sm"
                                    disabled=move || bulk_busy.get()
                                    on:click=move |_| set_select_mode.set(true)
                                >
                                    "Select"
                                </button>
                            </div>
                        </Show>

                        <section
                            class="doc-table"
                            class:doc-table-selecting=move || select_mode.get()
                            aria-label="Documents"
                        >
                            <div class="doc-table-head" role="row">
                                <Show when=move || select_mode.get()>
                                    <div class="doc-col-select" role="columnheader">
                                        <input
                                            type="checkbox"
                                            class="item-select-checkbox"
                                            aria-label=move || {
                                                if all_archivable_selected.get() {
                                                    "Deselect all visible documents"
                                                } else {
                                                    "Select all visible documents"
                                                }
                                            }
                                            disabled=move || bulk_busy.get() || archivable_ids.get().is_empty()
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
                                    </div>
                                </Show>
                                <div class="doc-col-title" role="columnheader">
                                    <button
                                        type="button"
                                        class="col-sort-btn"
                                        class:col-sort-active=move || effective_sort.get() == "title"
                                        on:click=move |_| set_sort_choice("title".to_string())
                                    >
                                        <span>"Title"</span>
                                        <Show when=move || effective_sort.get() == "title">
                                            <span class="col-sort-mark" aria-hidden="true">"A-Z"</span>
                                        </Show>
                                    </button>
                                </div>
                                <div class="doc-col-space" role="columnheader">
                                    <span class="col-static-label">"Space"</span>
                                </div>
                                <div class="doc-col-tags" role="columnheader">
                                    <span class="col-static-label">"Tags"</span>
                                </div>
                                <div class="doc-col-ver" role="columnheader">
                                    <button
                                        type="button"
                                        class="col-sort-btn"
                                        class:col-sort-active=move || effective_sort.get() == "version"
                                        on:click=move |_| set_sort_choice("version".to_string())
                                    >
                                        <span>"Ver"</span>
                                        <Show when=move || effective_sort.get() == "version">
                                            <span class="col-sort-mark" aria-hidden="true">"\u{2193}"</span>
                                        </Show>
                                    </button>
                                </div>
                                <div class="doc-col-expiry" role="columnheader">
                                    <button
                                        type="button"
                                        class="col-sort-btn"
                                        class:col-sort-active=move || effective_sort.get() == "expiring"
                                        on:click=move |_| set_sort_choice("expiring".to_string())
                                    >
                                        <span>"Expiry"</span>
                                        <Show when=move || effective_sort.get() == "expiring">
                                            <span class="col-sort-mark" aria-hidden="true">"\u{2191}"</span>
                                        </Show>
                                    </button>
                                </div>
                                <div class="doc-col-updated" role="columnheader">
                                    <button
                                        type="button"
                                        class="col-sort-btn col-sort-right"
                                        class:col-sort-active=move || effective_sort.get() == "updated"
                                        on:click=move |_| set_sort_choice("updated".to_string())
                                    >
                                        <span>"Updated"</span>
                                        <Show when=move || effective_sort.get() == "updated">
                                            <span class="col-sort-mark" aria-hidden="true">"\u{2193}"</span>
                                        </Show>
                                    </button>
                                </div>
                            </div>

                            {move || {
                                let is_search = searching.get();
                                let cur_sort = effective_sort.get();
                                let show_select = select_mode.get();
                                let cur_active_tags: BTreeSet<String> =
                                    tags.get().into_iter().collect();
                                let now_ms = js_sys::Date::now();
                                let group_by_date = matches!(cur_sort.as_str(), "updated" | "created");
                                let group_by_expiry = cur_sort == "expiring";
                                let ordered_items: Vec<(Option<&'static str>, ContentDocumentSummary)> =
                                    if group_by_date || group_by_expiry {
                                        let order: &[&'static str] = if group_by_expiry {
                                            &["Expired", "Next 30 days", "Later", "No expiry"]
                                        } else {
                                            &["Today", "This Week", "This Month", "Earlier"]
                                        };
                                        let mut buckets: std::collections::BTreeMap<&'static str, Vec<ContentDocumentSummary>> =
                                            std::collections::BTreeMap::new();
                                        items.get().into_iter().for_each(|d| {
                                            let key = if group_by_expiry {
                                                expiry_group_label(d.days_left)
                                            } else {
                                                date_group_label(&d.updated_at, now_ms)
                                            };
                                            buckets.entry(key).or_default().push(d);
                                        });
                                        let mut flat = Vec::new();
                                        order.iter().for_each(|&lbl| {
                                            if let Some(docs) = buckets.remove(lbl) {
                                                docs.into_iter().enumerate().for_each(|(idx, d)| {
                                                    flat.push(((idx == 0).then_some(lbl), d));
                                                });
                                            }
                                        });
                                        flat
                                    } else {
                                        items.get().into_iter().map(|d| (None, d)).collect()
                                    };

                                ordered_items
                                    .into_iter()
                                    .map(|(group_header, doc)| {
                                        let id = doc.id;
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
                                        let space_lower = doc.space.to_ascii_lowercase();
                                        let clean_tags: Vec<String> = doc
                                            .tags
                                            .iter()
                                            .filter(|t| {
                                                let tl = t.to_ascii_lowercase();
                                                tl != space_lower && !(is_email && tl == "email")
                                            })
                                            .cloned()
                                            .collect();
                                        let visible_tags: Vec<String> =
                                            clean_tags.iter().take(3).cloned().collect();
                                        let mobile_tags: Vec<String> =
                                            visible_tags.iter().take(2).cloned().collect();
                                        let extra_tags = clean_tags.len().saturating_sub(visible_tags.len());

                                        let snippet_view = if is_search
                                            && let Some(segs) = doc.snippet_segments
                                            && !segs.is_empty()
                                        {
                                            Some(view! {
                                                <span class="doc-row-snippet">
                                                    {segs.into_iter().map(|seg| {
                                                        if seg.highlight {
                                                            view! { <mark class="search-hit">{seg.text}</mark> }.into_any()
                                                        } else {
                                                            view! { <span>{seg.text}</span> }.into_any()
                                                        }
                                                    }).collect_view()}
                                                </span>
                                            }.into_any())
                                        } else if !doc.snippet.trim().is_empty() {
                                            let cleaned = clean_browse_snippet(&doc.snippet);
                                            Some(view! { <span class="doc-row-snippet">{cleaned}</span> }.into_any())
                                        } else {
                                            None
                                        };

                                        let has_body_snippet = snippet_view.is_some();
                                        let expiry_info: Option<(String, &'static str)> = match days_left {
                                            Some(d) if d < 0 => Some(("Expired".to_string(), "exp-cue exp-cue-danger")),
                                            Some(0) => Some(("Today".to_string(), "exp-cue exp-cue-warn")),
                                            Some(d) if d <= 30 => Some((format!("{d}d"), "exp-cue exp-cue-warn")),
                                            Some(d) if d <= 365 => Some((format!("{d}d"), "exp-cue")),
                                            _ => None,
                                        };
                                        let expiry_mobile = expiry_info.clone();
                                        let first_hit_for_row = if has_body_snippet {
                                            None
                                        } else {
                                            parsed_hits.first().cloned()
                                        };
                                        let doc_space_for_mobile = doc.space.clone();
                                        let ver_for_mobile = ver.clone();
                                        let updated_for_mobile = updated_rel.clone();
                                        let doc_title_aria = doc.title.clone();

                                        view! {
                                            <>
                                                {group_header.map(|g| view! {
                                                    <div class="doc-table-group-row">{g}</div>
                                                })}
                                                <div
                                                    class="doc-table-row"
                                                    class:doc-table-row-checked=move || show_select && selected.get().contains(&id)
                                                    role="row"
                                                >
                                                    {show_select.then(|| view! {
                                                        <div class="doc-col-select" role="cell">
                                                            {if archivable {
                                                                view! {
                                                                    <input
                                                                        type="checkbox"
                                                                        class="item-select-checkbox"
                                                                        aria-label=format!("Select {doc_title_aria}")
                                                                        disabled=move || bulk_busy.get()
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
                                                                }.into_any()
                                                            } else {
                                                                view! { <span class="item-select-spacer" aria-hidden="true"></span> }.into_any()
                                                            }}
                                                        </div>
                                                    })}

                                                    <div class="doc-col-title" role="cell">
                                                        <button
                                                            type="button"
                                                            class="doc-row-open-btn"
                                                            on:click=move |_| {
                                                                if select_mode.get_untracked() {
                                                                    if archivable {
                                                                        set_selected.update(|set| {
                                                                            if !set.remove(&id) && set.len() < MAX_BULK_SELECT {
                                                                                set.insert(id);
                                                                            }
                                                                        });
                                                                    }
                                                                } else {
                                                                    let _ = on_open.try_run((id, first_hit_for_row.clone()));
                                                                }
                                                            }
                                                        >
                                                            <span class="doc-row-title-line">
                                                                <span class="doc-row-title">{doc.title}</span>
                                                                {is_archived.then(|| view! {
                                                                    <span class="archived-badge">"Archived"</span>
                                                                })}
                                                                {is_email.then(|| view! {
                                                                    <span class="row-cue" title="Imported email" aria-label="Imported email">
                                                                        <Icon name=IconName::Mail size=IconSize::Sm />
                                                                    </span>
                                                                })}
                                                                {has_secret.then(|| view! {
                                                                    <span class="row-cue" title="Contains hidden vault secrets" aria-label="Hidden vault secrets">
                                                                        <Icon name=IconName::Lock size=IconSize::Sm />
                                                                    </span>
                                                                })}
                                                                {(file_count > 0).then(|| view! {
                                                                    <span class="row-cue" title=format!("{file_count} attached file(s)") aria-label="Has attachments">
                                                                        <Icon name=IconName::Paperclip size=IconSize::Sm />
                                                                    </span>
                                                                })}
                                                            </span>
                                                            {snippet_view}
                                                        </button>

                                                        {(!show_select && !parsed_hits.is_empty()).then(|| {
                                                            let hits_all = parsed_hits;
                                                            view! {
                                                                <>
                                                                    {move || {
                                                                        let expanded = expanded_hits.get().contains(&id);
                                                                        let limit = if expanded { hits_all.len() } else { 3 };
                                                                        hits_all
                                                                            .iter()
                                                                            .take(limit)
                                                                            .map(|hit| {
                                                                                let lbl = hit.label();
                                                                                let excerpt = hit.excerpt().map(str::to_owned);
                                                                                let is_file = matches!(hit, SearchMatch::File { .. });
                                                                                let hit_click = hit.clone();
                                                                                view! {
                                                                                    <button
                                                                                        type="button"
                                                                                        class="doc-match"
                                                                                        on:click=move |_| {
                                                                                            let _ = on_open.try_run((id, Some(hit_click.clone())));
                                                                                        }
                                                                                    >
                                                                                        <Icon name=if is_file { IconName::Paperclip } else { IconName::Lock } size=IconSize::Sm />
                                                                                        <span>
                                                                                            {match excerpt {
                                                                                                Some(ex) => format!("{lbl} \u{00B7} {ex}"),
                                                                                                None => lbl,
                                                                                            }}
                                                                                        </span>
                                                                                    </button>
                                                                                }
                                                                            })
                                                                            .collect_view()
                                                                    }}
                                                                    {(hit_total > 3).then(|| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="doc-match"
                                                                            aria-expanded=move || if expanded_hits.get().contains(&id) { "true" } else { "false" }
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
                                                                </>
                                                            }
                                                        })}
                                                    </div>

                                                    <div class="doc-col-space" role="cell">
                                                        <code class="doc-space-code">{doc.space}</code>
                                                    </div>

                                                    <div class="doc-col-tags" role="cell">
                                                        {if !visible_tags.is_empty() {
                                                            view! {
                                                                <div class="doc-row-tags">
                                                                    {visible_tags.into_iter().map(|t| {
                                                                        let is_act = cur_active_tags.contains(&t);
                                                                        let tag_click = t.clone();
                                                                        view! {
                                                                            <button
                                                                                type="button"
                                                                                class=if is_act {
                                                                                    "doc-tag-token doc-tag-token-active"
                                                                                } else {
                                                                                    "doc-tag-token"
                                                                                }
                                                                                on:click=move |_| toggle_tag(tag_click.clone())
                                                                            >
                                                                                {format!("#{t}")}
                                                                            </button>
                                                                        }
                                                                    }).collect_view()}
                                                                    {(extra_tags > 0).then(|| view! {
                                                                        <span class="tag-overflow tabular">{format!("+{extra_tags}")}</span>
                                                                    })}
                                                                </div>
                                                            }.into_any()
                                                        } else {
                                                            view! { <span class="doc-cell-empty" aria-hidden="true">"\u{2014}"</span> }.into_any()
                                                        }}
                                                    </div>

                                                    <div class="doc-col-ver tabular" role="cell">
                                                        <span class="doc-ver-text">{ver}</span>
                                                    </div>

                                                    <div class="doc-col-expiry tabular" role="cell">
                                                        {match expiry_info {
                                                            Some((lbl, cls)) => view! { <span class=cls>{lbl}</span> }.into_any(),
                                                            None => view! { <span class="doc-cell-empty" aria-hidden="true">"\u{2014}"</span> }.into_any(),
                                                        }}
                                                    </div>

                                                    <div class="doc-col-updated tabular" role="cell">
                                                        <span class="doc-updated-text" title=updated_iso>{updated_rel}</span>
                                                    </div>

                                                    <div class="doc-mobile-meta tabular" aria-hidden="true">
                                                        <code class="doc-space-code">{doc_space_for_mobile}</code>
                                                        <span class="meta-sep">"\u{00B7}"</span>
                                                        <span>{ver_for_mobile}</span>
                                                        {expiry_mobile.map(|(lbl, cls)| view! {
                                                            <span class="meta-sep">"\u{00B7}"</span>
                                                            <span class=cls>{lbl}</span>
                                                        })}
                                                        <span class="meta-sep">"\u{00B7}"</span>
                                                        <span>{updated_for_mobile}</span>
                                                        {(!mobile_tags.is_empty()).then(|| view! {
                                                            <span class="meta-sep">"\u{00B7}"</span>
                                                            <span class="doc-mobile-tags">
                                                                {mobile_tags.into_iter().map(|t| view! {
                                                                    <span class="doc-mobile-tag">{format!("#{t}")}</span>
                                                                }).collect_view()}
                                                            </span>
                                                        })}
                                                    </div>
                                                </div>
                                            </>
                                        }
                                    })
                                    .collect_view()
                            }}
                        </section>

                        <div class="collection-footer">
                            <span class="hint tabular">
                                {move || {
                                    let shown = items.get().len();
                                    match total_expected.get() {
                                        Some(total) if total >= shown as i64 => format!("Showing {shown} of {total}"),
                                        _ => format!("Showing {shown}"),
                                    }
                                }}
                            </span>
                            {move || next_offset.get().map(|offset| view! {
                                <button
                                    type="button"
                                    class="btn"
                                    disabled=move || loading_more.get()
                                    on:click=move |_| fetch_page(Some(offset), true)
                                >
                                    {move || if loading_more.get() { "Loading..." } else { "Load more" }}
                                </button>
                            })}
                        </div>
                    </Show>
                </Show>
            </div>
        </div>
    }
}
