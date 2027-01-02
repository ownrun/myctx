mod bulk;
mod create;
mod model;
mod table;
#[cfg(test)]
mod tests;
mod toolbar;
mod upload_picker;

use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::RecordRef;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::search::{
    ContentDocumentSummary, ContentOverviewResponse, RecordsQuery, TagSummary,
};
use myctx_types::{DocumentSortOrder, RecordKind, RecordUuid, SpaceName, Tag, UserId};

use crate::api::{ApiClientError, ConsoleApi};
use crate::app::AppOverlayState;
use crate::components::ResolvedShellTopbar;
use crate::pages::access::sharing::{SharingOffer, SharingOfferDialog};
use crate::pages::records::append_new;
use crate::pages::records::list::bulk::{BulkActionBar, BulkSelectState};
use crate::pages::records::list::create::CreateDocument;
use crate::pages::records::list::model::{
    INLINE_DEBOUNCE, default_sort_for_view, into_request, is_searching, is_whole, sort_in_use,
    toggle_tag_list,
};
use crate::pages::records::list::table::{RecordTable, RowActions};
use crate::pages::records::list::toolbar::{
    ActiveFilterChips, ExpiryNoticeBanner, ListDesktopTopbar, ListMobileFilterbar,
    ToolbarMenuInputs, build_toolbar_menus,
};
use crate::pages::records::list::upload_picker::{AttachDocument, UploadPicker, UploadPickerState};
use crate::pages::transfers::engine::{UploadController, UploadInputs};
use crate::routes::{ConsoleRoute, FlashMessage, ListFilter, SettingsRoute};
use crate::search_preview::{PreviewFetchState, PreviewHandoffSlot, SearchPreviewHandle};
use crate::ui::{
    AliveGuard, EmptyState, FileDropTracker, FilePreviewModal, FlashError, GenCounter, LoadingBox,
    MascotScene, NARROW_SEARCH_HINT, PreviewTarget, SensitiveSearchNote, TimerSlot,
    has_blocking_dialog, is_typing_target,
};

#[component]
pub fn RecordsView(
    api: ConsoleApi,
    overview: Signal<Option<ContentOverviewResponse>>,
    connectors_enabled: bool,
    filter: Signal<ListFilter>,
    uploads: UploadCapabilitiesView,
    user_id: UserId,
    /// The personal space. An upload goes there also from the list of a circle, so that nobody shares a file by accident.
    home: SpaceName,
    /// Where the person can add records.
    spaces: Signal<Vec<SpaceName>>,
    preview_handoff: PreviewHandoffSlot,
    on_update_route: Callback<(ConsoleRoute, bool)>,
    on_navigate: Callback<ConsoleRoute>,
    on_open: Callback<(RecordUuid, RecordKind)>,
    on_unsaved: Callback<bool>,
    on_recent_loaded: Callback<Vec<ContentDocumentSummary>>,
    /// The list, the counts, the prefixes and the recent records are out of date.
    on_changed: Callback<()>,
    /// Goes up each time.
    changed: Signal<u32>,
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
        filter
            .get_untracked()
            .query
            .unwrap_or_default()
            .trim()
            .to_string(),
    );
    let last_failed = StoredValue::new(false);
    let internal_commit = StoredValue::new(false);
    let last_handoff_seq = StoredValue::new(preview_handoff.seq().get_untracked());
    let filter_input_ref = NodeRef::<leptos::html::Input>::new();
    let (keyword_filter_open, set_keyword_filter_open) = signal(false);

    let (items, set_items) = signal(Vec::<ContentDocumentSummary>::new());
    let (result_gen, set_result_gen) = signal(0u64);
    let (related_tags, set_related_tags) = signal(Vec::<TagSummary>::new());
    let (loading, set_loading) = signal(true);
    let (loading_more, set_loading_more) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);
    let (next_cursor, set_next_cursor) = signal(Option::<String>::None);
    let (narrow_search, set_narrow_search) = signal(false);
    let (expired_count, set_expired_count) = signal(0usize);
    let (expiring_soon_30_count, set_expiring_soon_30_count) = signal(0usize);
    let (filter_input, set_filter_input) = signal(filter.get_untracked().query.unwrap_or_default());
    let (retry_nonce, set_retry_nonce) = signal(0u64);
    let (handoff_tick, set_handoff_tick) = signal(0u64);
    let (preview_target, set_preview_target) = signal(Option::<PreviewTarget>::None);
    let drop_tracker = FileDropTracker::new();
    let drag_over = drop_tracker.signal();

    let bulk = BulkSelectState::new(items);

    let searching = Memo::new(move |_| filter.with(is_searching));
    let effective_sort = Memo::new(move |_| filter.with(sort_in_use));
    let on_filter = Callback::new(move |(next, replace): (ListFilter, bool)| {
        let _ = on_update_route.try_run((ConsoleRoute::Records(next), replace));
    });

    let cancel_debounce = move || {
        inline_debounce.clear();
    };

    // Sync external route changes into local keyword input and cancel stale debounce timers.
    Effect::new(move || {
        let route_q = filter.get().query.unwrap_or_default();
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
        set_next_cursor.set(None);
        set_narrow_search.set(false);
        bulk.clear_for_replacement();
        set_loading_more.set(false);
    };

    on_cleanup(move || {
        abort_inflight();
    });

    let fetch_page = move |cursor: Option<String>, append: bool| {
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

        let now = filter.get_untracked();
        let is_unfiltered_browse = !append && now == ListFilter::default();
        let req = into_request(now, cursor);

        let controller = web_sys::AbortController::new().ok();
        let signal = controller.as_ref().map(|c| c.signal());
        if append {
            append_abort.set_value(controller);
        } else {
            inflight_abort.set_value(controller);
        }

        spawn_local(async move {
            let res = client.records(&req).signal_opt(signal.as_ref()).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(page) => {
                    last_failed.set_value(false);
                    let _ = set_error.try_set(None);
                    let _ = set_next_cursor.try_set(page.next_cursor);
                    let _ = set_narrow_search.try_set(page.narrow_search);
                    let _ = set_related_tags.try_set(page.related_tags);
                    if is_unfiltered_browse {
                        let _ = on_recent_loaded.try_run(page.records.clone());
                    }
                    if append {
                        let _ = set_items.try_update(|all| {
                            append_new(all, page.records);
                        });
                    } else {
                        let _ = set_result_gen.try_update(|n| *n = n.saturating_add(1));
                        let _ = set_items.try_set(page.records);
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
                set_next_cursor.set(page.next_cursor);
                set_narrow_search.set(page.narrow_search);
                set_related_tags.set(page.related_tags);
                set_result_gen.update(|n| *n = n.saturating_add(1));
                set_items.set(page.records);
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
        let now = filter.get();
        let cur_handoff_seq = preview_handoff.seq().get();
        if cur_handoff_seq != last_handoff_seq.get_value() {
            last_handoff_seq.set_value(cur_handoff_seq);
        }
        let _ = retry_nonce.get();
        changed.track();

        let only_words = ListFilter {
            query: now.query.clone(),
            ..ListFilter::default()
        };
        if now == only_words
            && let Some(trimmed) = now
                .query
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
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
        let Some(next) = toggle_tag_list(filter.get_untracked().tags, tag_val) else {
            let _ = on_flash.try_run(FlashMessage::err(format!(
                "You can filter by at most {} tags.",
                Tag::MAX_PER_DOCUMENT
            )));
            return;
        };
        let next = ListFilter {
            tags: next,
            ..filter.get_untracked()
        };
        on_filter.run((next, false));
    };

    let set_sort_choice = move |parsed: DocumentSortOrder| {
        let now = filter.get_untracked();
        let default_sort = default_sort_for_view(is_searching(&now), now.expiring);
        let sort = (parsed != default_sort).then_some(parsed);
        on_filter.run((ListFilter { sort, ..now }, true));
    };

    let handle_inline_input = move |next: String| {
        // The words can come from the address. Without them the field would go away.
        set_keyword_filter_open.set(true);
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
            let now = filter.get_untracked();
            let next = ListFilter {
                query: has_query.then_some(trimmed),
                sort: None,
                expiring: !has_query && now.expiring,
                ..now
            };
            let _ = on_filter.try_run((next, true));
        });
    };

    let clear_inline_filter = move || {
        set_keyword_filter_open.set(true);
        cancel_debounce();
        set_filter_input.set(String::new());
        if !last_committed_trimmed.get_value().is_empty() {
            last_committed_trimmed.set_value(String::new());
            let next = ListFilter {
                query: None,
                sort: None,
                ..filter.get_untracked()
            };
            on_filter.run((next, true));
        }
    };

    let has_any_filter = move || {
        let now = filter.get();
        let sorted = ListFilter {
            sort: now.sort,
            ..ListFilter::default()
        };
        now != sorted
    };

    let clear_all_filters = move || {
        cancel_debounce();
        last_committed_trimmed.set_value(String::new());
        set_filter_input.set(String::new());
        on_filter.run((ListFilter::default(), false));
    };

    // Count what ends in 30 days for the notice, only when the overview reports something. With
    // more filters the notice could count what the list leaves out.
    let noticed =
        Memo::new(move |_| filter.with(|now| is_whole(now).then(|| (now.space.clone(), now.kind))));
    Effect::new(move || {
        let noticed = noticed.get();
        let _ = retry_nonce.get();
        let has_expiring = overview.get().is_some_and(|o| o.expiring_soon_count > 0);
        expiry_gen.bump();
        set_expired_count.set(0);
        set_expiring_soon_30_count.set(0);
        let Some((space, kind)) = noticed.filter(|_| has_expiring) else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = expiry_gen.next_token() else {
            return;
        };
        let req = RecordsQuery {
            kind,
            space,
            expiring_within_days: Some(30),
            sort: Some(DocumentSortOrder::Expiring),
            limit: Some(20),
            ..RecordsQuery::default()
        };
        spawn_local(async move {
            let res = client.records(&req).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(page) => {
                    let mut exp_past = 0usize;
                    let mut exp_30 = 0usize;
                    page.records.iter().for_each(|d| {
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

    let show_urgent_expiry_strip =
        Signal::derive(move || expired_count.get() > 0 || expiring_soon_30_count.get() > 0);

    let total_expected = Signal::derive(move || {
        let now = filter.get();
        if !is_whole(&now) {
            return None;
        }
        let ov = overview.get()?;
        let (documents, files) = match now.space {
            None => (ov.total_documents, ov.total_files),
            Some(space) => ov
                .spaces
                .iter()
                .find(|s| s.space == space)
                .map(|s| (s.document_count, s.file_count))?,
        };
        Some(match now.kind {
            None => documents + files,
            Some(RecordKind::Document) => documents,
            Some(RecordKind::File) => files,
        })
    });

    let max_blob_bytes = uploads.max_blob_bytes;
    let attach_to = RwSignal::new(None::<AttachDocument>);
    let upload = UploadController::new(UploadInputs {
        api_store,
        alive,
        page: None,
        document: Signal::derive(move || {
            attach_to
                .get()
                .map(|document| (document.id, document.place))
        }),
        home,
        user_id,
        can_write: Signal::stored(true),
        uploads,
        on_upload_open: on_unsaved,
        on_reload_doc: on_changed,
        on_flash,
        on_auth_err,
    });
    let offer = RwSignal::new(Option::<SharingOffer>::None);
    Effect::new(move || {
        if let Some(done) = upload.uploaded.get()
            && let Some(cannot_see) = done.cannot_see
        {
            let file = RecordRef {
                id: done.file_id,
                title: done.filename,
                sensitive: upload.choice_sensitive.get_untracked(),
            };
            offer.set(SharingOffer::share_file(&file, cannot_see));
        }
    });
    let picker = UploadPickerState::new(upload, attach_to, max_blob_bytes);
    let creating = RwSignal::new(false);
    let open_create = Callback::new(move |()| creating.set(true));

    let preview_gallery = Memo::new(move |_| {
        items
            .get()
            .into_iter()
            .filter_map(|e| Some(PreviewTarget::new(e.file?).with_page(e.page)))
            .filter(|target| target.file.preview_kind.is_some() && target.file.downloadable)
            .collect::<Vec<_>>()
    });

    let shell = ResolvedShellTopbar::from_context();
    let is_desktop_rail = shell.is_desktop_rail;
    let show_rail_expand = shell.show_rail_expand;
    let on_expand_rail = shell.on_expand_rail;
    let on_open_palette = shell.on_open_palette;

    let show_keyword_input = Signal::derive(move || {
        keyword_filter_open.get() || !filter_input.get().is_empty() || searching.get()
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

    let menus = build_toolbar_menus(ToolbarMenuInputs {
        filter,
        searching,
        effective_sort,
        overview,
        related_tags,
        connectors_enabled,
        filter_input_ref,
        set_keyword_filter_open,
        on_filter,
        on_toggle_tag: on_toggle_tag_cb,
        on_reset_inline_for_expiring,
    });

    let actions = RowActions {
        on_open,
        on_navigate,
        on_prefix: Callback::new(move |(space, prefix)| {
            let next = ListFilter {
                space: Some(space),
                prefix: Some(prefix),
                ..filter.get_untracked()
            };
            on_filter.run((next, false));
        }),
        on_toggle_tag: on_toggle_tag_cb,
        on_preview: Callback::new(move |target| set_preview_target.set(Some(target))),
        on_flash,
    };

    let show_filters = Signal::derive(move || {
        overview.get().is_none_or(|o| {
            o.total_documents + o.total_files + o.archived_count + o.archived_file_count > 0
        }) || !items.with(Vec::is_empty)
            || has_any_filter()
            || show_keyword_input.get()
    });
    let show_space_menu = Signal::derive(move || {
        filter.with(|now| now.space.is_some())
            || (show_filters.get() && overview.get().is_some_and(|o| o.spaces.len() > 1))
    });

    view! {
        <div
            class="collection-view files-drop-host"
            on:dragenter=move |ev: ev::DragEvent| drop_tracker.on_dragenter(&ev, picker.can_upload() && !creating.get_untracked())
            on:dragover=move |ev: ev::DragEvent| drop_tracker.on_dragover(&ev, picker.can_upload() && !creating.get_untracked())
            on:dragleave=move |ev: ev::DragEvent| drop_tracker.on_dragleave(&ev, picker.can_upload() && !creating.get_untracked())
            on:drop=move |ev: ev::DragEvent| {
                if let Some(file) = drop_tracker.on_drop(&ev, picker.can_upload() && !creating.get_untracked()) {
                    picker.accept_staged_file(file);
                }
            }
        >
            <ListDesktopTopbar
                is_desktop_rail=is_desktop_rail
                show_rail_expand=show_rail_expand
                on_expand_rail=on_expand_rail
                on_open_palette=on_open_palette
                filter=filter
                menus=menus
                show_space_menu=show_space_menu
                show_filters=show_filters
                show_keyword_input=show_keyword_input
                filter_input=filter_input
                filter_input_ref=filter_input_ref
                set_keyword_filter_open=set_keyword_filter_open
                upload=picker
                open_create
                on_filter=on_filter
                on_inline_input=on_inline_input_cb
                on_clear_inline=on_clear_inline_cb
            />

            <div class="collection-canvas">
                <ListMobileFilterbar
                    is_desktop_rail=is_desktop_rail
                    menus=menus
                    bulk=bulk
                    upload=picker
                    open_create
                    show_space_menu=show_space_menu
                    show_filters=show_filters
                    show_keyword_input=show_keyword_input
                    filter_input=filter_input
                    filter_input_ref=filter_input_ref
                    set_keyword_filter_open=set_keyword_filter_open
                    on_set_sort=on_set_sort_cb
                    on_inline_input=on_inline_input_cb
                    on_clear_inline=on_clear_inline_cb
                />

                <Show when=move || creating.get()>
                    <CreateDocument
                        api=api_store
                        on_close=Callback::new(move |()| creating.set(false))
                        on_created=Callback::new(move |id| {
                            creating.set(false);
                            on_changed.run(());
                            on_open.run((id, RecordKind::Document));
                        })
                        on_unsaved on_auth_err
                    />
                </Show>
                <UploadPicker state=picker spaces=spaces drag_over=drag_over />

                <BulkActionBar
                    bulk=bulk
                    api_store=api_store
                    alive=alive
                    on_changed=on_changed
                    on_flash=on_flash
                    on_auth_err=on_auth_err
                />

                <ActiveFilterChips
                    filter=filter
                    on_filter=on_filter
                    on_clear_all=on_clear_all_cb
                />

                <ExpiryNoticeBanner
                    show=show_urgent_expiry_strip
                    expired_count=expired_count
                    expiring_soon_30_count=expiring_soon_30_count
                    filter=filter
                    on_filter=on_filter
                />

                {move || error.get().map(|msg| view! {
                    <FlashError
                        message=msg
                        on_retry=Callback::new(move |()| set_retry_nonce.update(|n| *n = n.saturating_add(1)))
                    />
                })}

                <Show when=move || filter.with(|now| now.query.is_some())>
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
                                        title="Nothing saved yet"
                                        description=if connectors_enabled {
                                            "Add a connected account or MCP client."
                                        } else {
                                            "Connect an MCP client."
                                        }
                                    >
                                        <div class="quick-starts">
                                            {connectors_enabled.then(|| view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-primary"
                                                    on:click=move |_| {
                                                        let _ = on_navigate.try_run(ConsoleRoute::Settings(SettingsRoute::connected_accounts(None)));
                                                    }
                                                >
                                                    "Add a connected account"
                                                </button>
                                            })}
                                            <button
                                                type="button"
                                                class=if connectors_enabled { "btn" } else { "btn btn-primary" }
                                                on:click=move |_| {
                                                    let _ = on_navigate.try_run(ConsoleRoute::Settings(SettingsRoute::account()));
                                                }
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
                        <RecordTable
                            items=items
                            result_gen=result_gen
                            searching=searching
                            effective_sort=effective_sort
                            filter=filter
                            bulk=bulk
                            is_desktop_rail=is_desktop_rail
                            on_set_sort=on_set_sort_cb
                            actions=actions
                        />

                        {move || {
                            let shown = items.get().len();
                            let narrow = narrow_search.get();
                            let has_more = narrow
                                || next_cursor.get().is_some()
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
                                        {narrow.then(|| view! { <span class="hint">{NARROW_SEARCH_HINT}</span> })}
                                        {next_cursor.get().map(|cursor| view! {
                                            <button
                                                type="button"
                                                class="btn"
                                                disabled=move || loading_more.get()
                                                on:click=move |_| fetch_page(Some(cursor.clone()), true)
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

                <SharingOfferDialog
                    api_store=api_store
                    offer=offer
                    on_done=Callback::new(|()| ())
                    on_flash=on_flash
                    on_auth_err=on_auth_err
                />

                {move || preview_target.get().map(|target| view! {
                    <FilePreviewModal
                        api=api_store.get_value()
                        target=target
                        gallery=preview_gallery.get_untracked()
                        on_close=Callback::new(move |()| set_preview_target.set(None))
                        on_auth_err=on_auth_err
                    />
                })}
            </div>
        </div>
    }
}
