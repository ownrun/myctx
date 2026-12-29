mod bulk;
mod model;
mod table;
#[cfg(test)]
mod tests;
mod toolbar;

use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::content::{
    ContentDocumentSummary, ContentOverviewResponse, DocumentsQuery, TagSummary,
};
use myctx_types::{
    DocumentSortOrder, OriginFilter, RecordKind, RecordPrefix, RecordUuid, SourcePrefix, SpaceName,
    Tag,
};

use self::bulk::{BulkActionBar, BulkSelectState};
use self::model::{
    INLINE_DEBOUNCE, append_unique_documents, default_sort_for_view, resolve_effective_sort,
    toggle_tag_list,
};
use self::table::DocumentTable;
use self::toolbar::{
    ActiveFilterChips, ExpiryNoticeBanner, ListDesktopTopbar, ListMobileFilterbar,
    ListRouteSignals, build_toolbar_menus,
};
use crate::api::{ApiClientError, ConsoleApi};
use crate::app::AppOverlayState;
use crate::components::ResolvedShellTopbar;
use crate::routes::{ConsoleRoute, FlashMessage, SettingsRoute};
use crate::search_preview::{PreviewFetchState, PreviewHandoffSlot, SearchPreviewHandle};
use crate::ui::{
    AliveGuard, EmptyState, FlashError, GenCounter, LoadingBox, MascotScene, SensitiveSearchNote,
    TimerSlot, has_blocking_dialog, is_typing_target,
};

#[component]
pub fn DocumentsView(
    api: ConsoleApi,
    overview: Signal<Option<ContentOverviewResponse>>,
    sources_enabled: bool,
    space: Signal<Option<SpaceName>>,
    prefix: Signal<Option<RecordPrefix>>,
    query: Signal<Option<String>>,
    tags: Signal<Vec<String>>,
    origin: Signal<Option<OriginFilter>>,
    source_prefix: Signal<Option<SourcePrefix>>,
    sort: Signal<Option<DocumentSortOrder>>,
    expiring: Signal<bool>,
    archived: Signal<bool>,
    preview_handoff: PreviewHandoffSlot,
    on_update_route: Callback<(ConsoleRoute, bool)>,
    on_open: Callback<(RecordUuid, RecordKind)>,
    on_recent_loaded: Callback<Vec<ContentDocumentSummary>>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let list_gen = GenCounter::new();
    let expiry_gen = GenCounter::new();
    let api_store = StoredValue::new(api);
    let inflight_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let append_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let active_handoff = StoredValue::new_local(Option::<SearchPreviewHandle>::None);
    let inline_debounce = TimerSlot::new();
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
    let (result_gen, set_result_gen) = signal(0u64);
    let (related_tags, set_related_tags) = signal(Vec::<TagSummary>::new());
    let (loading, set_loading) = signal(true);
    let (loading_more, set_loading_more) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);
    let (next_offset, set_next_offset) = signal(Option::<i64>::None);
    let (expired_count, set_expired_count) = signal(0usize);
    let (expiring_soon_30_count, set_expiring_soon_30_count) = signal(0usize);
    let (filter_input, set_filter_input) = signal(query.get_untracked().unwrap_or_default());
    let (retry_nonce, set_retry_nonce) = signal(0u64);
    let (handoff_tick, set_handoff_tick) = signal(0u64);

    let bulk = BulkSelectState::new(items);

    let searching =
        Memo::new(move |_| query.get().as_deref().is_some_and(|q| !q.trim().is_empty()));
    let effective_sort =
        Memo::new(move |_| resolve_effective_sort(searching.get(), expiring.get(), sort.get()));

    let route = ListRouteSignals {
        space,
        prefix,
        query,
        tags,
        origin,
        source_prefix,
        sort,
        expiring,
        archived,
        searching,
        effective_sort,
    };

    let cancel_debounce = move || {
        inline_debounce.clear();
    };

    let emit_route = move |next: ConsoleRoute, replace: bool| {
        let _ = on_update_route.try_run((next, replace));
    };

    // Sync external route changes into local keyword input and cancel stale debounce timers.
    Effect::new(move || {
        let _ = space.get();
        let _ = prefix.get();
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
        bulk.clear_for_replacement();
        set_loading_more.set(false);
    };

    on_cleanup(move || {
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
        let prefix_val = prefix.get_untracked();
        let q = query.get_untracked();
        let active_tags = tags.get_untracked();
        let exp = expiring.get_untracked();
        let arch = archived.get_untracked();
        let origin_val = origin.get_untracked();
        let src_val = source_prefix.get_untracked();
        let sort_val = effective_sort.get_untracked();
        let is_unfiltered_browse = !append
            && sp.is_none()
            && prefix_val.is_none()
            && q.is_none()
            && active_tags.is_empty()
            && !exp
            && !arch
            && origin_val.is_none()
            && src_val.is_none()
            && sort_val == DocumentSortOrder::Updated;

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
            space: sp,
            prefix: prefix_val,
            tag: single_tag,
            tags: multi_tags,
            origin: origin_val,
            source_prefix: src_val,
            expiring_days: (exp && !has_q).then_some(90),
            include_archived: arch.then_some(true),
            sort: Some(sort_val),
            offset,
            ..DocumentsQuery::default()
        };

        spawn_local(async move {
            let call = if has_q {
                client.search(&req)
            } else {
                client.documents(&req)
            };
            let res = call.signal_opt(signal.as_ref()).await;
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
                        let _ = set_items.try_update(|all| {
                            append_unique_documents(all, page.documents);
                        });
                    } else {
                        let _ = set_result_gen.try_update(|n| *n = n.saturating_add(1));
                        let _ = set_items.try_set(page.documents);
                    }
                }
                Err(err) => {
                    if signal.as_ref().is_some_and(|s| s.aborted()) {
                        return;
                    }
                    last_failed.set_value(true);
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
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
        match handle.state.get() {
            PreviewFetchState::Loading => {
                set_loading.set(true);
                set_error.set(None);
            }
            PreviewFetchState::Ready(page) => {
                last_failed.set_value(false);
                set_error.set(None);
                set_next_offset.set(page.next_offset);
                set_related_tags.set(page.related_tags);
                set_result_gen.update(|n| *n = n.saturating_add(1));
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
                if err.requires_auth_redirect() {
                    let _ = on_auth_err.try_run(err);
                } else {
                    set_error.set(Some(err.message));
                }
            }
        }
    });

    // Main reactive fetch effect triggered by route/filter/sort/retry/handoff changes.
    Effect::new(move || {
        let sp = space.get();
        let cur_prefix = prefix.get();
        let q = query.get();
        let active_tags = tags.get();
        let orig = origin.get();
        let src_val = source_prefix.get();
        let exp = expiring.get();
        let arch = archived.get();
        let sort_val = effective_sort.get();
        let cur_handoff_seq = preview_handoff.seq().get();
        if cur_handoff_seq != last_handoff_seq.get_value() {
            last_handoff_seq.set_value(cur_handoff_seq);
        }
        let _ = retry_nonce.get();

        let default_handoff_eligible = sp.is_none()
            && cur_prefix.is_none()
            && active_tags.is_empty()
            && !exp
            && !arch
            && orig.is_none()
            && src_val.is_none()
            && sort_val == DocumentSortOrder::Relevance;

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
        let Some(next) = toggle_tag_list(tags.get_untracked(), tag_val) else {
            let _ = on_flash.try_run(FlashMessage::err(format!(
                "You can filter by at most {} tags.",
                Tag::MAX_PER_DOCUMENT
            )));
            return;
        };
        emit_route(
            route.build_route(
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

    let set_sort_choice = move |parsed: DocumentSortOrder| {
        let default_sort =
            default_sort_for_view(searching.get_untracked(), expiring.get_untracked());
        let stored = (parsed != default_sort).then_some(parsed);
        emit_route(
            route.build_route(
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
        inline_debounce.schedule(INLINE_DEBOUNCE, move || {
            if alive_tok
                .as_ref()
                .is_some_and(|t| !t.load(Ordering::Acquire))
            {
                return;
            }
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
                route.build_route(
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
        });
    };

    let clear_inline_filter = move || {
        cancel_debounce();
        set_filter_input.set(String::new());
        if !last_committed_trimmed.get_value().is_empty() {
            last_committed_trimmed.set_value(String::new());
            emit_route(
                route.build_route(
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

    let has_any_filter = move || {
        space.get().is_some()
            || prefix.get().is_some()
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

    // Fetch space-scoped 30-day urgent expiring documents for the expiry notice banner
    // only when overview reports at least one expiring document.
    Effect::new(move || {
        let sp = space.get();
        let _ = retry_nonce.get();
        let has_expiring = overview.get().is_some_and(|o| o.expiring_soon_count > 0);
        if !has_expiring {
            expiry_gen.bump();
            set_expired_count.set(0);
            set_expiring_soon_30_count.set(0);
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            expiry_gen.bump();
            return;
        };
        let Some(alive_tok) = alive.token() else {
            expiry_gen.bump();
            return;
        };
        let Some((req_gen, gen_arc)) = expiry_gen.next_token() else {
            return;
        };
        let req = DocumentsQuery {
            space: sp,
            expiring_days: Some(30),
            sort: Some(DocumentSortOrder::Expiring),
            limit: Some(20),
            ..DocumentsQuery::default()
        };
        spawn_local(async move {
            let res = client.documents(&req).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(page) => {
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
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    }
                }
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
            || prefix.get().is_some()
            || !tags.get().is_empty()
            || origin.get().is_some()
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

    let shell = ResolvedShellTopbar::from_context();
    let is_desktop_rail = shell.is_desktop_rail;
    let show_rail_expand = shell.show_rail_expand;
    let on_expand_rail = shell.on_expand_rail;
    let on_open_palette = shell.on_open_palette;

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
            if !crate::ui::focus_inline_filter_input()
                && let Some(el) = filter_input_ref.try_get_untracked().flatten()
                && crate::ui::try_focus(&el)
            {
                el.select();
            }
        });
    });
    on_cleanup(move || slash_keydown.remove());

    let on_toggle_tag_cb = Callback::new(toggle_tag);
    let on_set_sort_cb = Callback::new(set_sort_choice);
    let on_inline_input_cb = Callback::new(handle_inline_input);
    let on_clear_inline_cb = Callback::new(move |()| clear_inline_filter());
    let on_clear_all_cb = Callback::new(move |()| clear_all_filters());
    let on_reset_inline_for_expiring = Callback::new(move |()| {
        cancel_debounce();
        last_committed_trimmed.set_value(String::new());
        set_filter_input.set(String::new());
    });
    let on_reload_cb = Callback::new(move |()| fetch_page(None, false));

    let menus = build_toolbar_menus(
        route,
        overview,
        related_tags,
        sources_enabled,
        filter_input_ref,
        set_keyword_filter_open,
        on_update_route,
        on_toggle_tag_cb,
        on_reset_inline_for_expiring,
    );

    let show_doc_filters = Signal::derive(move || {
        overview
            .get()
            .is_none_or(|o| o.total_documents > 0 || o.archived_count > 0)
            || !items.with(Vec::is_empty)
            || has_any_filter()
            || show_keyword_input.get()
    });
    let show_space_menu = Signal::derive(move || {
        route.space.get().is_some()
            || (show_doc_filters.get() && overview.get().is_some_and(|o| o.spaces.len() > 1))
    });

    view! {
        <div class="collection-view">
            <ListDesktopTopbar
                is_desktop_rail=is_desktop_rail
                show_rail_expand=show_rail_expand
                on_expand_rail=on_expand_rail
                on_open_palette=on_open_palette
                route=route
                menus=menus
                show_space_menu=show_space_menu
                show_doc_filters=show_doc_filters
                show_keyword_input=show_keyword_input
                filter_input=filter_input
                filter_input_ref=filter_input_ref
                set_keyword_filter_open=set_keyword_filter_open
                on_emit_route=on_update_route
                on_inline_input=on_inline_input_cb
                on_clear_inline=on_clear_inline_cb
            />

            <div class="collection-canvas">
                <ListMobileFilterbar
                    is_desktop_rail=is_desktop_rail
                    menus=menus
                    bulk=bulk
                    show_doc_filters=show_doc_filters
                    show_keyword_input=show_keyword_input
                    filter_input=filter_input
                    filter_input_ref=filter_input_ref
                    set_keyword_filter_open=set_keyword_filter_open
                    on_set_sort=on_set_sort_cb
                    on_inline_input=on_inline_input_cb
                    on_clear_inline=on_clear_inline_cb
                />

                <BulkActionBar
                    bulk=bulk
                    api_store=api_store
                    alive=alive
                    on_reload=on_reload_cb
                    on_flash=on_flash
                    on_auth_err=on_auth_err
                />

                <ActiveFilterChips
                    route=route
                    has_removable_chips=menus.has_removable_chips
                    on_emit_route=on_update_route
                    on_toggle_tag=on_toggle_tag_cb
                    on_clear_all=on_clear_all_cb
                />

                <ExpiryNoticeBanner
                    show=show_urgent_expiry_strip
                    expired_count=expired_count
                    expiring_soon_30_count=expiring_soon_30_count
                    route=route
                    on_emit_route=on_update_route
                />

                {move || error.get().map(|msg| view! {
                    <FlashError
                        message=msg
                        on_retry=Callback::new(move |()| set_retry_nonce.update(|n| *n = n.saturating_add(1)))
                    />
                })}

                <Show when=move || query.get().is_some()>
                    <SensitiveSearchNote overview=overview />
                </Show>

                <Show
                    when=move || !loading.get() || !items.get().is_empty()
                    fallback=|| view! { <LoadingBox message="Loading..." /> }
                >
                    <Show
                        when=move || !items.get().is_empty()
                        fallback=move || {
                            if error.get().is_some() {
                                return view! { <span class="u-hidden"></span> }.into_any();
                            }
                            if has_any_filter() {
                                view! {
                                    <EmptyState
                                        scene=MascotScene::Search
                                        title="No matches"
                                    >
                                        <button
                                            type="button"
                                            class="btn"
                                            on:click=move |_| clear_all_filters()
                                        >
                                            "Clear all"
                                        </button>
                                    </EmptyState>
                                }
                                .into_any()
                            } else {
                                view! {
                                    <EmptyState
                                        scene=MascotScene::Empty
                                        title="No documents saved yet"
                                        description=if sources_enabled {
                                            "Connect a source or MCP client."
                                        } else {
                                            "Connect an MCP client."
                                        }
                                    >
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
                                    </EmptyState>
                                }
                                .into_any()
                            }
                        }
                    >
                        <DocumentTable
                            items=items
                            result_gen=result_gen
                            searching=searching
                            effective_sort=effective_sort
                            tags=tags
                            bulk=bulk
                            is_desktop_rail=is_desktop_rail
                            on_set_sort=on_set_sort_cb
                            on_toggle_tag=on_toggle_tag_cb
                            on_open=on_open
                            on_flash=on_flash
                        />

                        {move || {
                            let shown = items.get().len();
                            let has_next = next_offset.get().is_some();
                            let has_more = has_next
                                || total_expected.get().is_some_and(|total| total > shown as i64);
                            has_more.then(|| {
                                let count_label = match total_expected.get() {
                                    Some(total) if total >= shown as i64 => {
                                        format!("Showing {shown} of {total}")
                                    }
                                    _ => format!("Showing {shown}"),
                                };
                                view! {
                                    <div class="collection-footer">
                                        <span class="hint tabular">{count_label}</span>
                                        {next_offset.get().map(|offset| view! {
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
                                }
                            })
                        }}
                    </Show>
                </Show>
            </div>
        </div>
    }
}
