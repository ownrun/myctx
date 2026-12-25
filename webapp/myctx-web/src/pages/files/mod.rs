mod model;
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
use myctx_types::{DocumentUuid, SpaceName};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{ContentOverviewResponse, FileListEntry, FilesQuery};

use self::table::FilesTable;
use self::toolbar::{
    FilesActiveChips, FilesDesktopTopbar, FilesIntroRow, FilesMobileFilterbar, FilesToolbarState,
};
use self::upload_picker::{FilesUploadPicker, UploadPickerState};
use crate::api::{ApiClientError, ConsoleApi};
use crate::components::ResolvedShellTopbar;
use crate::routes::{ConsoleRoute, FileKindFilter, FlashMessage};
use crate::ui::{
    AliveGuard, EmptyState, FileDropTracker, FilePreviewModal, FlashError, GenCounter, MascotScene,
    PreviewTarget, TimerSlot,
};

#[component]
pub fn FilesView(
    api: ConsoleApi,
    kind: Signal<FileKindFilter>,
    space: Signal<Option<SpaceName>>,
    query: Signal<Option<String>>,
    overview: Signal<Option<ContentOverviewResponse>>,
    secrets_enabled: bool,
    can_access_vault: Signal<bool>,
    uploads: UploadCapabilitiesView,
    on_update_route: Callback<(ConsoleRoute, bool)>,
    on_open_doc: impl Fn(DocumentUuid) + Copy + Send + Sync + 'static,
    on_flash: Callback<FlashMessage>,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let files_gen = GenCounter::new();
    let fetch_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
    let append_abort = StoredValue::new_local(Option::<web_sys::AbortController>::None);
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
    // Known only after a load without filters. A reload empties `items`, so `items` alone would
    // remove the text box while the person is typing in it.
    let (no_files, set_no_files) = signal(
        kind.get_untracked() == FileKindFilter::All
            && space.with_untracked(Option::is_none)
            && query.with_untracked(Option::is_none),
    );
    let internal_commit = StoredValue::new(false);

    let (items, set_items) = signal(Vec::<FileListEntry>::new());
    let (loading, set_loading) = signal(true);
    let (loading_more, set_loading_more) = signal(false);
    let (error, set_error) = signal(Option::<String>::None);
    let (next_cursor, set_next_cursor) = signal(Option::<String>::None);
    let drop_tracker = FileDropTracker::new();
    let drag_over = drop_tracker.signal();
    let (preview_target, set_preview_target) = signal(Option::<PreviewTarget>::None);
    let (filter_input, set_filter_input) = signal(query.get_untracked().unwrap_or_default());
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
        let _ = kind.get();
        let _ = space.get();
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

    let fetch_page = move |cursor: Option<String>, append: bool| {
        if !can_access_vault.get_untracked() {
            set_loading.set(false);
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = files_gen.next_token() else {
            return;
        };
        let req = FilesQuery {
            q: query.get_untracked(),
            kind: kind.get_untracked().query_value().map(str::to_owned),
            space: space.get_untracked().map(SpaceName::into_inner),
            before: cursor,
            limit: None,
        };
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
            set_loading_more.set(false);
            set_error.set(None);
            set_loading.set(true);
        }
        let unfiltered = req.q.is_none() && req.kind.is_none() && req.space.is_none();
        let controller = web_sys::AbortController::new().ok();
        let signal = controller.as_ref().map(|c| c.signal());
        if append {
            append_abort.set_value(controller);
        } else {
            fetch_abort.set_value(controller);
        }
        spawn_local(async move {
            let res = client.files(&req).signal_opt(signal.as_ref()).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(resp) => {
                    last_failed.set_value(false);
                    let _ = set_error.try_set(None);
                    let _ = set_next_cursor.try_set(resp.next_cursor);
                    if !append && (unfiltered || !resp.files.is_empty()) {
                        let _ = set_no_files.try_set(resp.files.is_empty());
                    }
                    if append {
                        let _ = set_items.try_update(|all| all.extend(resp.files));
                    } else {
                        let _ = set_items.try_set(resp.files);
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
        let _ = can_access_vault.get();
        let _ = kind.get();
        let _ = space.get();
        let _ = query.get();
        let _ = retry_nonce.get();
        fetch_page(None, false);
    });

    let upload_state = UploadPickerState::new(
        api_store,
        alive,
        can_access_vault,
        uploads,
        Callback::new(move |()| fetch_page(None, false)),
        on_flash,
        Callback::new(on_auth_err),
    );

    on_cleanup(move || {
        fetch_abort.update_value(|slot| {
            if let Some(ctrl) = slot.take() {
                ctrl.abort();
            }
        });
        abort_append();
        upload_state.abort_on_cleanup();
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
            let _ = on_update_route.try_run((
                ConsoleRoute::Files {
                    kind: kind.get_untracked(),
                    space: space.get_untracked(),
                    query: (!trimmed.is_empty()).then_some(trimmed),
                },
                true,
            ));
        });
    });

    let clear_inline_filter = Callback::new(move |()| {
        cancel_debounce();
        set_filter_input.set(String::new());
        if !last_committed_trimmed.get_value().is_empty() {
            last_committed_trimmed.set_value(String::new());
            let _ = on_update_route.try_run((
                ConsoleRoute::Files {
                    kind: kind.get_untracked(),
                    space: space.get_untracked(),
                    query: None,
                },
                true,
            ));
        }
    });

    let has_any_filter = Signal::derive(move || {
        kind.get() != FileKindFilter::All || space.get().is_some() || query.get().is_some()
    });

    let clear_all_filters = Callback::new(move |()| {
        cancel_debounce();
        last_committed_trimmed.set_value(String::new());
        set_filter_input.set(String::new());
        let _ = on_update_route.try_run((
            ConsoleRoute::Files {
                kind: FileKindFilter::All,
                space: None,
                query: None,
            },
            false,
        ));
    });

    let shell = ResolvedShellTopbar::from_context();
    let toolbar = FilesToolbarState::new(
        kind,
        space,
        query,
        overview,
        Signal::derive(move || upload_state.can_upload()),
        upload_state.picking_upload(),
        upload_state.uploading(),
        Callback::new(move |()| upload_state.toggle_picking()),
        on_update_route,
    );

    let preview_gallery = Memo::new(move |_| {
        items
            .get()
            .into_iter()
            .filter(|e| e.file.preview_kind.is_some() && e.file.downloadable)
            .map(|e| {
                PreviewTarget::new(e.file, None)
                    .with_page(e.page.and_then(|p| u32::try_from(p).ok()))
            })
            .collect::<Vec<_>>()
    });

    let show_file_filters = Signal::derive(move || {
        !no_files.get() || has_any_filter.get() || !filter_input.get().is_empty()
    });
    let show_space_picker = Signal::derive(move || {
        can_access_vault.get()
            && (space.get().is_some()
                || (show_file_filters.get()
                    && overview.with(|o| o.as_ref().is_some_and(|o| o.spaces.len() > 1))))
    });

    view! {
        <div
            class="collection-view files-drop-host"
            role="region"
            aria-label="Files library"
            on:dragenter=move |ev: ev::DragEvent| drop_tracker.on_dragenter(&ev, upload_state.can_upload_untracked())
            on:dragover=move |ev: ev::DragEvent| drop_tracker.on_dragover(&ev, upload_state.can_upload_untracked())
            on:dragleave=move |ev: ev::DragEvent| drop_tracker.on_dragleave(&ev, upload_state.can_upload_untracked())
            on:drop=move |ev: ev::DragEvent| {
                if let Some(file) = drop_tracker.on_drop(&ev, upload_state.can_upload_untracked()) {
                    upload_state.accept_staged_file(file);
                }
            }
        >
            <FilesDesktopTopbar
                is_desktop_rail=shell.is_desktop_rail
                show_rail_expand=shell.show_rail_expand
                on_expand_rail=shell.on_expand_rail
                on_open_palette=shell.on_open_palette
                can_access_vault=can_access_vault
                show_space_picker=show_space_picker
                show_file_filters=show_file_filters
                toolbar=toolbar
            />

            <div class="collection-canvas">
                <Show
                    when=move || can_access_vault.get()
                    fallback=|| view! {
                        <EmptyState
                            scene=MascotScene::Empty
                            title="Vault access required"
                        />
                    }
                >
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
                        drag_over=drag_over
                        secrets_enabled=secrets_enabled
                    />

                    <FilesActiveChips
                        kind=kind
                        space=space
                        query=query
                        on_update_route=on_update_route
                        on_clear_all=clear_all_filters
                    />

                    {move || error.get().map(|msg| view! {
                        <FlashError
                            message=msg
                            on_retry=Callback::new(move |()| set_retry_nonce.update(|n| *n = n.saturating_add(1)))
                        />
                    })}

                    <FilesTable
                        items=items
                        loading=loading
                        loading_more=loading_more
                        error=error
                        next_cursor=next_cursor
                        has_any_filter=has_any_filter
                        on_clear_all=clear_all_filters
                        on_open_doc=Callback::new(on_open_doc)
                        on_preview=Callback::new(move |target| set_preview_target.set(Some(target)))
                        on_load_more=Callback::new(move |cursor| fetch_page(Some(cursor), true))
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
                </Show>
            </div>
        </div>
    }
}
