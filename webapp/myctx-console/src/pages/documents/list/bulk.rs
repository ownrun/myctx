use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::ChangeRecordsRequest;
use myctx_console_api::search::ContentDocumentSummary;
use myctx_types::{MAX_BULK_ARCHIVE_IDS, RecordUuid};

use super::model::is_archivable_row;
use crate::api::{ApiClientError, ConsoleApi};
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, FlashError, Icon, IconName, IconSize, NotEncryptedHint};

#[derive(Clone, Copy)]
pub(super) struct BulkSelectState {
    pub select_mode: ReadSignal<bool>,
    pub set_select_mode: WriteSignal<bool>,
    pub selected: ReadSignal<BTreeSet<RecordUuid>>,
    pub set_selected: WriteSignal<BTreeSet<RecordUuid>>,
    pub confirming_bulk: ReadSignal<bool>,
    pub set_confirming_bulk: WriteSignal<bool>,
    pub bulk_reason: ReadSignal<String>,
    pub set_bulk_reason: WriteSignal<String>,
    pub bulk_busy: ReadSignal<bool>,
    pub set_bulk_busy: WriteSignal<bool>,
    pub bulk_error: ReadSignal<Option<String>>,
    pub set_bulk_error: WriteSignal<Option<String>>,
    pub archivable_ids: Memo<Vec<RecordUuid>>,
    pub all_archivable_selected: Memo<bool>,
}

impl BulkSelectState {
    pub(super) fn new(items: ReadSignal<Vec<ContentDocumentSummary>>) -> Self {
        let (select_mode, set_select_mode) = signal(false);
        let (selected, set_selected) = signal(BTreeSet::<RecordUuid>::new());
        let (confirming_bulk, set_confirming_bulk) = signal(false);
        let (bulk_reason, set_bulk_reason) = signal(String::new());
        let (bulk_busy, set_bulk_busy) = signal(false);
        let (bulk_error, set_bulk_error) = signal(Option::<String>::None);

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
            let target_count = eligible.len().min(MAX_BULK_ARCHIVE_IDS);
            eligible
                .iter()
                .take(target_count)
                .all(|id| sel.contains(id))
        });

        // Prune stale bulk selection when rows change or become non-archivable.
        Effect::new(move || {
            let valid: BTreeSet<RecordUuid> = archivable_ids.get().into_iter().collect();
            let cur = selected.get_untracked();
            let next: BTreeSet<RecordUuid> =
                cur.into_iter().filter(|id| valid.contains(id)).collect();
            if next.len() != selected.with_untracked(BTreeSet::len) {
                set_selected.set(next.clone());
            }
            if next.is_empty() && confirming_bulk.get_untracked() {
                set_confirming_bulk.set(false);
            }
        });

        Self {
            select_mode,
            set_select_mode,
            selected,
            set_selected,
            confirming_bulk,
            set_confirming_bulk,
            bulk_reason,
            set_bulk_reason,
            bulk_busy,
            set_bulk_busy,
            bulk_error,
            set_bulk_error,
            archivable_ids,
            all_archivable_selected,
        }
    }

    pub(super) fn clear_for_replacement(&self) {
        self.set_selected.set(BTreeSet::new());
        self.set_confirming_bulk.set(false);
    }

    pub(super) fn exit_select_mode(&self) {
        self.set_select_mode.set(false);
        self.set_selected.set(BTreeSet::new());
        self.set_confirming_bulk.set(false);
        self.set_bulk_reason.set(String::new());
        self.set_bulk_error.set(None);
    }

    pub(super) fn toggle_select_mode(&self) {
        let next = !self.select_mode.get_untracked();
        self.set_select_mode.set(next);
        if !next {
            self.set_selected.set(BTreeSet::new());
            self.set_confirming_bulk.set(false);
            self.set_bulk_reason.set(String::new());
        }
    }

    pub(super) fn select_all_visible(&self) {
        let ids: BTreeSet<RecordUuid> = self
            .archivable_ids
            .get_untracked()
            .into_iter()
            .take(MAX_BULK_ARCHIVE_IDS)
            .collect();
        self.set_selected.set(ids);
    }

    pub(super) fn clear_selected(&self) {
        self.set_selected.set(BTreeSet::new());
    }
}

#[component]
pub(super) fn BulkActionBar(
    bulk: BulkSelectState,
    api_store: StoredValue<ConsoleApi>,
    alive: AliveGuard,
    on_reload: Callback<()>,
    on_flash: Callback<FlashMessage>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let confirm_bulk_archive = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        let ids: Vec<RecordUuid> = bulk.selected.get_untracked().into_iter().collect();
        if ids.is_empty() {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let reason_str = bulk.bulk_reason.get_untracked();
        let reason = match myctx_types::AuditReason::try_optional(Some(&reason_str)) {
            Ok(reason) => reason,
            Err(err) => {
                let _ = on_flash.try_run(FlashMessage::err(err.to_string()));
                return;
            }
        };
        bulk.set_bulk_busy.set(true);
        spawn_local(async move {
            // The list shows no revisions.
            let req = ChangeRecordsRequest {
                ids,
                expected_revisions: BTreeMap::new(),
                reason,
            };
            let res = client.archive_records(&req).await;
            if !alive_tok.load(Ordering::Acquire) {
                if let Err(err) = res {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(FlashMessage::err(format!(
                            "Could not archive documents: {}",
                            err.message
                        )));
                    }
                }
                return;
            }
            match res {
                Ok(resp) => {
                    let archived_n = resp.records.iter().filter(|done| done.changed).count();
                    let already_n = resp.records.len() - archived_n;
                    let noun = if archived_n == 1 {
                        "document"
                    } else {
                        "documents"
                    };
                    let already = if already_n > 0 {
                        format!(" ({already_n} already archived)")
                    } else {
                        String::new()
                    };
                    let msg = format!("Archived {archived_n} {noun}{already}.");
                    let _ = on_flash.try_run(FlashMessage::ok(msg));
                    let _ = bulk.set_select_mode.try_set(false);
                    let _ = bulk.set_confirming_bulk.try_set(false);
                    let _ = bulk.set_bulk_reason.try_set(String::new());
                    let _ = bulk.set_bulk_error.try_set(None);
                    let _ = on_reload.try_run(());
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        // Nothing was archived. The new list no longer has what is gone.
                        let out_of_date = err.is_out_of_date();
                        let _ = bulk.set_bulk_error.try_set(Some(err.message));
                        if out_of_date {
                            let _ = on_reload.try_run(());
                        }
                    }
                }
            }
            let _ = bulk.set_bulk_busy.try_set(false);
        });
    };

    view! {
        <Show when=move || bulk.select_mode.get()>
            <div class="bulk-action-bar" role="region" aria-label="Bulk archive actions">
                <Show
                    when=move || !bulk.confirming_bulk.get()
                    fallback=move || view! {
                        <form on:submit=confirm_bulk_archive class="bulk-confirm-form">
                            <span class="bulk-count-label tabular">
                                {move || {
                                    let n = bulk.selected.get().len();
                                    if n == 1 {
                                        "Archive 1 document?".to_string()
                                    } else {
                                        format!("Archive {n} documents?")
                                    }
                                }}
                            </span>
                            <span class="hint">"Attached files stay active."</span>
                            <input
                                type="text"
                                class="bulk-reason-input"
                                maxlength="500"
                                placeholder="Reason (optional)"
                                aria-label="Bulk archive reason (optional)"
                                aria-describedby="bulk-reason-note"
                                disabled=move || bulk.bulk_busy.get()
                                prop:value=move || bulk.bulk_reason.get()
                                on:input=move |ev| bulk.set_bulk_reason.set(event_target_value(&ev))
                            />
                            <NotEncryptedHint id="bulk-reason-note" />
                            <div class="bulk-actions-row">
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || bulk.bulk_busy.get()
                                    on:click=move |_| bulk.set_confirming_bulk.set(false)
                                >
                                    "Cancel"
                                </button>
                                <button
                                    type="submit"
                                    class="btn btn-sm btn-danger"
                                    disabled=move || bulk.bulk_busy.get() || bulk.selected.get().is_empty()
                                >
                                    {move || {
                                        if bulk.bulk_busy.get() {
                                            "Archiving...".to_string()
                                        } else {
                                            format!("Archive ({})", bulk.selected.get().len())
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
                            disabled=move || bulk.bulk_busy.get() || bulk.archivable_ids.get().is_empty()
                            on:click=move |_| {
                                if bulk.all_archivable_selected.get_untracked() {
                                    bulk.clear_selected();
                                } else {
                                    bulk.select_all_visible();
                                }
                            }
                        >
                            {move || {
                                if bulk.all_archivable_selected.get() {
                                    "Clear all".to_string()
                                } else {
                                    format!(
                                        "Select all ({})",
                                        bulk.archivable_ids.get().len().min(MAX_BULK_ARCHIVE_IDS)
                                    )
                                }
                            }}
                        </button>
                        <div class="bulk-actions-row">
                            <button
                                type="button"
                                class="btn btn-sm btn-danger"
                                disabled=move || bulk.selected.get().is_empty() || bulk.bulk_busy.get()
                                on:click=move |_| bulk.set_confirming_bulk.set(true)
                            >
                                <Icon name=IconName::Archive size=IconSize::Sm />
                                <span>{move || format!("Archive ({})", bulk.selected.get().len())}</span>
                            </button>
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=move || bulk.bulk_busy.get()
                                on:click=move |_| bulk.exit_select_mode()
                            >
                                "Cancel"
                            </button>
                        </div>
                    </div>
                </Show>
                {move || bulk.bulk_error.get().map(|err| view! {
                    <FlashError message=err extra_class="bulk-error-flash" />
                })}
            </div>
        </Show>
    }
}
