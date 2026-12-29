mod model;
mod page;
mod table;
#[cfg(test)]
mod tests;
mod toolbar;
mod upload_picker;

use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::access::RecordRef;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::search::{ContentDocumentSummary, ContentOverviewResponse};
use myctx_types::{SpaceName, UserId};

pub use self::model::FilesFilter;
pub use self::page::FilePageView;
use self::table::FilesTable;
use self::toolbar::{
    FilesActiveChips, FilesDesktopTopbar, FilesIntroRow, FilesMobileFilterbar, FilesToolbarState,
};
use self::upload_picker::{AttachDocument, FilesUploadPicker, UploadPickerState};
use super::access::sharing::{SharingOffer, SharingOfferDialog};
use super::records::append_new;
use super::transfers::engine::{UploadController, UploadInputs};
use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{KnownPrefixes, ResolvedShellTopbar};
use crate::routes::{ConsoleRoute, FlashMessage};
use crate::ui::{
    AliveGuard, FileDropTracker, FilePreviewModal, FlashError, GenCounter, PreviewTarget,
    SensitiveSearchNote, TimerSlot,
};

#[component]
pub fn FilesView(
    api: ConsoleApi,
    filter: Signal<FilesFilter>,
    overview: Signal<Option<ContentOverviewResponse>>,
    uploads: UploadCapabilitiesView,
    user_id: UserId,
    /// The personal space.
    home: SpaceName,
    /// Where the person can add records.
    spaces: Signal<Vec<SpaceName>>,
    on_update_route: Callback<(ConsoleRoute, bool)>,
    on_navigate: Callback<ConsoleRoute>,
    on_unsaved: Callback<bool>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let files_gen = GenCounter::new();
    let fetch_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let append_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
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
    // Known only after a load without filters. A reload empties `items`, so `items` alone would
    // remove the text box while the person is typing in it.
    let (no_files, set_no_files) = signal(filter.with_untracked(FilesFilter::is_empty));
    let internal_commit = StoredValue::new(false);

    let (items, set_items) = signal(Vec::<ContentDocumentSummary>::new());
    let (loading, set_loading) = signal(true);
    let (loading_more, set_loading_more) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);
    let (next_cursor, set_next_cursor) = signal(Option::<String>::None);
    let (narrow_search, set_narrow_search) = signal(false);
    let drop_tracker = FileDropTracker::new();
    let drag_over = drop_tracker.signal();
    let (preview_target, set_preview_target) = signal(Option::<PreviewTarget>::None);
    let (filter_input, set_filter_input) = signal(filter.get_untracked().query.unwrap_or_default());
    let (retry_nonce, set_retry_nonce) = signal(0u64);

    let api_store = StoredValue::new(api);

    let cancel_debounce = move || {
        inline_debounce.clear();
    };

    let abort_append = move || {
        append_abort.update_value(|slot| {
            if let Some(ctrl) = slot.take() {
                ctrl.abort();
            }
        });
    };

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

    let fetch_page = move |cursor: Option<String>, append: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = files_gen.next_token() else {
            return;
        };
        let now = filter.get_untracked();
        let unfiltered = now.is_empty();
        let req = now.into_request(cursor);
        if append {
            abort_append();
            set_loading_more.set(true);
        } else {
            fetch_abort.update_value(|slot| {
                if let Some(ctrl) = slot.take() {
                    ctrl.abort();
                }
            });
            abort_append();
            set_items.set(Vec::new());
            set_next_cursor.set(None);
            set_narrow_search.set(false);
            set_loading_more.set(false);
            set_error.set(None);
            set_loading.set(true);
        }
        let controller = web_sys::AbortController::new().ok();
        let signal = controller.as_ref().map(|c| c.signal());
        if append {
            append_abort.set_value(controller);
        } else {
            fetch_abort.set_value(controller);
        }
        spawn_local(async move {
            let res = client.records(&req).signal_opt(signal.as_ref()).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    last_failed.set_value(false);
                    let _ = set_error.try_set(None);
                    let _ = set_next_cursor.try_set(resp.next_cursor);
                    let _ = set_narrow_search.try_set(resp.narrow_search);
                    if !append && (unfiltered || !resp.records.is_empty()) {
                        let _ = set_no_files.try_set(resp.records.is_empty());
                    }
                    if append {
                        let _ = set_items.try_update(|all| append_new(all, resp.records));
                    } else {
                        let _ = set_items.try_set(resp.records);
                    }
                }
                Err(err) => {
                    if signal.as_ref().is_some_and(|s| s.aborted()) {
                        return;
                    }
                    last_failed.set_value(true);
                    if err.requires_auth_redirect() {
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

    Effect::new(move || {
        filter.track();
        let _ = retry_nonce.get();
        fetch_page(None, false);
    });

    let on_filter = Callback::new(move |next: FilesFilter| {
        let _ = on_update_route.try_run((next.into_route(), false));
    });

    let max_blob_bytes = uploads.max_blob_bytes;
    let known_prefixes = use_context::<KnownPrefixes>();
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
        on_upload_busy: on_unsaved,
        on_reload_doc: Callback::new(move |()| {
            fetch_page(None, false);
            if let Some(known) = known_prefixes {
                known.reload.run(());
            }
        }),
        on_flash,
        on_auth_err: Callback::new(on_auth_err),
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
    let upload_state = UploadPickerState::new(upload, attach_to, max_blob_bytes);

    on_cleanup(move || {
        fetch_abort.update_value(|slot| {
            if let Some(ctrl) = slot.take() {
                ctrl.abort();
            }
        });
        abort_append();
    });

    let handle_inline_input = Callback::new(move |next: String| {
        let trimmed = next.trim().to_string();
        set_filter_input.set(next);
        cancel_debounce();
        let prev = last_committed_trimmed.get_value();
        let failed = last_failed.get_value();
        if trimmed == prev && !failed {
            return;
        }
        let alive_tok = alive.token();
        inline_debounce.schedule(Duration::from_millis(180), move || {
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
            let next = FilesFilter {
                query: (!trimmed.is_empty()).then_some(trimmed),
                ..filter.get_untracked()
            };
            let _ = on_update_route.try_run((next.into_route(), true));
        });
    });

    let clear_inline_filter = Callback::new(move |()| {
        cancel_debounce();
        set_filter_input.set(String::new());
        if !last_committed_trimmed.get_value().is_empty() {
            last_committed_trimmed.set_value(String::new());
            let next = FilesFilter {
                query: None,
                ..filter.get_untracked()
            };
            let _ = on_update_route.try_run((next.into_route(), true));
        }
    });

    let has_any_filter = Signal::derive(move || filter.with(|now| !now.is_empty()));

    let clear_all_filters = Callback::new(move |()| {
        cancel_debounce();
        last_committed_trimmed.set_value(String::new());
        set_filter_input.set(String::new());
        let _ = on_filter.try_run(FilesFilter::default());
    });

    let shell = ResolvedShellTopbar::from_context();
    let toolbar = FilesToolbarState::new(
        filter,
        on_filter,
        overview,
        Signal::derive(move || upload_state.can_upload()),
        upload_state.picking_upload(),
        upload_state.uploading(),
        Callback::new(move |()| upload_state.toggle_picking()),
    );

    let preview_gallery = Memo::new(move |_| {
        items
            .get()
            .into_iter()
            .filter_map(|e| Some(PreviewTarget::new(e.file?).with_page(e.page)))
            .filter(|target| target.file.preview_kind.is_some() && target.file.downloadable)
            .collect::<Vec<_>>()
    });

    let show_file_filters = Signal::derive(move || {
        !no_files.get()
            || has_any_filter.get()
            || !filter_input.get().is_empty()
            // The list leaves these out, and the filter shows them.
            || overview.with(|o| o.as_ref().is_some_and(|o| o.archived_file_count > 0))
    });
    let show_space_picker = Signal::derive(move || {
        filter.with(|now| now.space.is_some())
            || (show_file_filters.get()
                && overview.with(|o| o.as_ref().is_some_and(|o| o.spaces.len() > 1)))
    });

    view! {
        <div
            class="collection-view files-drop-host"
            role="region"
            aria-label="Files library"
            on:dragenter=move |ev: ev::DragEvent| drop_tracker.on_dragenter(&ev, upload_state.can_upload())
            on:dragover=move |ev: ev::DragEvent| drop_tracker.on_dragover(&ev, upload_state.can_upload())
            on:dragleave=move |ev: ev::DragEvent| drop_tracker.on_dragleave(&ev, upload_state.can_upload())
            on:drop=move |ev: ev::DragEvent| {
                if let Some(file) = drop_tracker.on_drop(&ev, upload_state.can_upload()) {
                    upload_state.accept_staged_file(file);
                }
            }
        >
            <FilesDesktopTopbar
                is_desktop_rail=shell.is_desktop_rail
                show_rail_expand=shell.show_rail_expand
                on_expand_rail=shell.on_expand_rail
                on_open_palette=shell.on_open_palette
                show_space_picker=show_space_picker
                show_file_filters=show_file_filters
                toolbar=toolbar
            />

            <div class="collection-canvas">
                <FilesMobileFilterbar
                    is_desktop_rail=shell.is_desktop_rail
                    show_space_picker=show_space_picker
                    show_file_filters=show_file_filters
                    toolbar=toolbar
                    filter_input=filter_input
                    on_inline_input=handle_inline_input
                    on_clear_inline=clear_inline_filter
                />

                <Show when=move || show_file_filters.get()>
                    <FilesIntroRow
                        is_desktop_rail=shell.is_desktop_rail
                        filter_input=filter_input
                        on_inline_input=handle_inline_input
                        on_clear_inline=clear_inline_filter
                    />
                </Show>

                <FilesUploadPicker
                    state=upload_state
                    spaces=spaces
                    drag_over=drag_over
                />

                <FilesActiveChips
                    filter=filter
                    on_filter=on_filter
                    on_clear_all=clear_all_filters
                    on_navigate=on_navigate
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

                <FilesTable
                    items=items
                    loading=loading
                    loading_more=loading_more
                    error=error
                    next_cursor=next_cursor
                    narrow_search=narrow_search
                    has_any_filter=has_any_filter
                    on_clear_all=clear_all_filters
                    on_navigate=on_navigate
                    on_filter_prefix=Callback::new(move |(space, prefix)| {
                        let _ = on_filter.try_run(FilesFilter {
                            space: Some(space),
                            prefix: Some(prefix),
                            ..filter.get_untracked()
                        });
                    })
                    on_preview=Callback::new(move |target| set_preview_target.set(Some(target)))
                    on_load_more=Callback::new(move |cursor| fetch_page(Some(cursor), true))
                />

                <SharingOfferDialog
                    api_store=api_store
                    offer=offer
                    on_done=Callback::new(|()| ())
                    on_flash=on_flash
                    on_auth_err=Callback::new(on_auth_err)
                />

                {move || preview_target.get().map(|target| view! {
                    <FilePreviewModal
                        api=api_store.get_value()
                        target=target
                        gallery=preview_gallery.get_untracked()
                        on_close=Callback::new(move |()| set_preview_target.set(None))
                        on_auth_err=Callback::new(on_auth_err)
                    />
                })}
            </div>
        </div>
    }
}
