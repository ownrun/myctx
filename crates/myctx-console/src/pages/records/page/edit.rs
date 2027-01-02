use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::records::{
    ContentDocumentDetailResponse, DocumentDetailQuery, UpdateContentDocumentRequest,
};
use myctx_types::{ExternalKey, RecordKind, RecordTitle, RecordUuid, Tag, UserId};

use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{KnownPrefixes, PrefixField};
use crate::editor::{EditorState, LocalDraftBackup, PlaceAndDates, SaveBanner};
use crate::pages::records::change::Questions;
use crate::pages::records::history::HistoryMode;
use crate::pages::records::page::model::{
    DocPanel, clear_local_draft, format_save_conflict_message, load_local_draft, save_local_draft,
};
use crate::routes::FlashMessage;
use crate::ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, FlashError, GenCounter, Icon, IconName, IconSize,
    TimerSlot,
};

#[derive(Clone, Copy)]
pub(super) struct EditorController {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub user_id: UserId,
    pub api_store: StoredValue<ConsoleApi>,
    pub alive: AliveGuard,
    pub load_gen: GenCounter,
    pub edit_load_gen: GenCounter,
    pub doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    pub set_doc_state: WriteSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    pub editor: ReadSignal<Option<EditorState>>,
    pub set_editor: WriteSignal<Option<EditorState>>,
    pub is_editing: Memo<bool>,
    pub is_busy: Memo<bool>,
    pub recovered_draft: ReadSignal<Option<LocalDraftBackup>>,
    pub set_recovered_draft: WriteSignal<Option<LocalDraftBackup>>,
    pub confirm_discard_conflict: ReadSignal<bool>,
    pub set_confirm_discard_conflict: WriteSignal<bool>,
    pub loading_full: ReadSignal<bool>,
    pub set_loading_full: WriteSignal<bool>,
    /// How many times the record is being loaded again. An edit that begins before the answer would not have it.
    pub reloads: RwSignal<u32>,
    pub reloading_latest: ReadSignal<bool>,
    pub set_reloading_latest: WriteSignal<bool>,
    pub tag_input: ReadSignal<String>,
    pub set_tag_input: WriteSignal<String>,
    pub tag_error: ReadSignal<Option<String>>,
    pub set_tag_error: WriteSignal<Option<String>>,
    debounce_timer: TimerSlot,
    known_prefixes: Option<KnownPrefixes>,
    /// An answer can open a dialog or take the record away, so no edit begins before it.
    pub questions: Questions,
    backup_failed: StoredValue<bool>,
    pub active_panel: ReadSignal<DocPanel>,
    pub set_active_panel: WriteSignal<DocPanel>,
    pub upload_open: ReadSignal<bool>,
    pub on_sync_url: Callback<(DocPanel, HistoryMode, Option<i32>, Option<i32>)>,
    pub on_flash: Callback<FlashMessage>,
    pub on_auth_err: Callback<ApiClientError>,
}

pub(super) struct EditorInputs {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub user_id: UserId,
    pub api_store: StoredValue<ConsoleApi>,
    pub alive: AliveGuard,
    pub load_gen: GenCounter,
    pub doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    pub set_doc_state: WriteSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
    pub active_panel: ReadSignal<DocPanel>,
    pub set_active_panel: WriteSignal<DocPanel>,
    pub upload_open: ReadSignal<bool>,
    pub on_sync_url: Callback<(DocPanel, HistoryMode, Option<i32>, Option<i32>)>,
    pub on_flash: Callback<FlashMessage>,
    pub on_auth_err: Callback<ApiClientError>,
}

impl EditorController {
    pub(super) fn new(inputs: EditorInputs) -> Self {
        let EditorInputs {
            id,
            kind,
            user_id,
            api_store,
            alive,
            load_gen,
            doc_state,
            set_doc_state,
            active_panel,
            set_active_panel,
            upload_open,
            on_sync_url,
            on_flash,
            on_auth_err,
        } = inputs;
        let edit_load_gen = GenCounter::new();
        let (editor, set_editor) = signal(Option::<EditorState>::None);
        let initial_draft = load_local_draft(user_id, id);
        let (recovered_draft, set_recovered_draft) = signal(initial_draft);
        let (confirm_discard_conflict, set_confirm_discard_conflict) = signal(false);
        let (loading_full, set_loading_full) = signal(false);
        let reloads = RwSignal::new(0);
        let (reloading_latest, set_reloading_latest) = signal(false);
        let (tag_input, set_tag_input) = signal(String::new());
        let (tag_error, set_tag_error) = signal(Option::<String>::None);
        let debounce_timer = TimerSlot::new();
        let backup_failed = StoredValue::new(false);

        let is_editing = Memo::new(move |_| editor.get().is_some_and(|ed| ed.editing));
        let is_busy = Memo::new(move |_| editor.get().is_some_and(|ed| ed.is_busy()));

        let ctrl = Self {
            id,
            kind,
            user_id,
            api_store,
            alive,
            load_gen,
            edit_load_gen,
            doc_state,
            set_doc_state,
            editor,
            set_editor,
            is_editing,
            is_busy,
            recovered_draft,
            set_recovered_draft,
            confirm_discard_conflict,
            set_confirm_discard_conflict,
            loading_full,
            set_loading_full,
            reloads,
            reloading_latest,
            set_reloading_latest,
            tag_input,
            set_tag_input,
            tag_error,
            set_tag_error,
            debounce_timer,
            known_prefixes: use_context(),
            questions: Questions::of_page(),
            backup_failed,
            active_panel,
            set_active_panel,
            upload_open,
            on_sync_url,
            on_flash,
            on_auth_err,
        };

        // Remove the draft of a document that became sensitive after it was stored.
        Effect::new(move || {
            if doc_state.with(|state| matches!(state, Some(Ok(doc)) if doc.sensitive)) {
                ctrl.clear_draft();
                set_recovered_draft.set(None);
            }
        });

        // Flush unsaved edits to server/sessionStorage when tab hides or unloads.
        let vis_listener = window_event_listener(ev::visibilitychange, move |_| {
            if web_sys::window()
                .and_then(|w| w.document())
                .is_some_and(|d| d.hidden())
                && ctrl.is_editing.get_untracked()
            {
                ctrl.persist_draft_snapshot();
                ctrl.flush_save_now();
            }
        });
        let pagehide_listener = window_event_listener(ev::pagehide, move |_| {
            if ctrl.is_editing.get_untracked() {
                ctrl.persist_draft_snapshot();
                ctrl.flush_save_now();
            }
        });
        on_cleanup(move || {
            vis_listener.remove();
            pagehide_listener.remove();
        });

        ctrl
    }

    /// The document was deleted, or the person lost it. Nothing of it may stay in this tab.
    pub(super) fn forget(self, err: ApiClientError) {
        self.cancel_timer();
        self.load_gen.bump();
        self.clear_draft();
        let _ = self.set_recovered_draft.try_set(None);
        let _ = self.set_editor.try_set(None);
        let _ = self.set_doc_state.try_set(Some(Err(err)));
    }

    pub(super) fn cancel_timer(self) {
        self.debounce_timer.clear();
    }

    pub(super) fn clear_draft(self) {
        clear_local_draft(self.user_id, self.id);
    }

    fn back_up_draft(self, editor: &EditorState) {
        let Some(backup) = editor.to_backup(js_sys::Date::now()) else {
            self.clear_draft();
            return;
        };
        let failed = !save_local_draft(self.user_id, self.id, &backup);
        if failed && !self.backup_failed.get_value() {
            let _ = self.on_flash.try_run(FlashMessage::err(
                "Could not back up the draft in this tab. Check that your edits save before leaving.",
            ));
        }
        self.backup_failed.set_value(failed);
    }

    pub(super) fn persist_draft_snapshot(self) {
        if let Some(ed) = self.editor.get_untracked()
            && ed.editing
            && ed.is_dirty()
        {
            self.back_up_draft(&ed);
        }
    }

    fn dispatch_patch(self, initial_rev: u64, initial_req: UpdateContentDocumentRequest) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        spawn_local(async move {
            let mut next = Some((initial_rev, initial_req));
            while let Some((sent_rev, req)) = next.take() {
                let res = client.patch_document(self.id, &req).await;
                if !alive_tok.load(Ordering::Acquire) {
                    return;
                }
                match res {
                    Ok(updated) => {
                        if let (Some(known), Some(_)) = (self.known_prefixes, &req.prefix) {
                            let _ = known.reload.try_run(());
                        }
                        let _ = self.set_doc_state.try_set(Some(Ok(updated.clone())));
                        let mut follow_up = None;
                        let mut still_dirty = false;
                        let _ = self.set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                follow_up = ed.on_save_ok(sent_rev, &updated);
                                still_dirty = ed.is_dirty();
                            }
                        });
                        if !still_dirty {
                            self.clear_draft();
                            let _ = self.set_recovered_draft.try_set(None);
                        }
                        next = follow_up;
                    }
                    Err(err) => {
                        if err.requires_auth_redirect() {
                            let _ = self.on_auth_err.try_run(err);
                            break;
                        }
                        if err.status == 404 {
                            self.forget(err);
                            break;
                        }
                        // Without the right to write, a second try cannot work either.
                        let is_conflict = matches!(err.status, 403 | 409);
                        // Whoever changed it may have marked it as sensitive. Unknown counts as sensitive.
                        let sensitive = if is_conflict {
                            let query = DocumentDetailQuery::default();
                            let now = client.document(self.id, &query).await;
                            if !alive_tok.load(Ordering::Acquire) {
                                return;
                            }
                            match now {
                                Err(gone) if gone.status == 404 => {
                                    self.forget(gone);
                                    break;
                                }
                                now => Some(now.map_or(true, |doc| doc.sensitive)),
                            }
                        } else {
                            None
                        };
                        let ambiguous = err.ambiguous;
                        let msg = if is_conflict {
                            format_save_conflict_message(self.kind, &err)
                        } else {
                            err.message
                        };
                        let _ = self.set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                ed.sensitive = sensitive.unwrap_or(ed.sensitive);
                                ed.on_save_err(is_conflict, msg, ambiguous);
                                self.back_up_draft(ed);
                            }
                        });
                        break;
                    }
                }
            }
        });
    }

    pub(super) fn flush_save_now(self) {
        self.cancel_timer();
        let mut to_send = None;
        let _ = self.set_editor.try_update(|slot| {
            if let Some(ed) = slot.as_mut() {
                to_send = ed.begin_save();
            }
        });
        if let Some((rev, req)) = to_send {
            self.dispatch_patch(rev, req);
        }
    }

    pub(super) fn schedule_autosave(self) {
        self.persist_draft_snapshot();
        self.debounce_timer
            .schedule(Duration::from_millis(800), move || {
                let mut to_send = None;
                let _ = self.set_editor.try_update(|slot| {
                    if let Some(ed) = slot.as_mut() {
                        to_send = ed.begin_save();
                    }
                });
                if let Some((rev, req)) = to_send {
                    self.dispatch_patch(rev, req);
                }
            });
    }

    pub(super) fn commit_pending_tag(self) -> bool {
        let raw = self.tag_input.get_untracked();
        let trimmed = raw.trim().trim_end_matches(',').trim();
        if trimmed.is_empty() {
            self.set_tag_input.set(String::new());
            self.set_tag_error.set(None);
            return true;
        }
        let mut res = Ok(());
        self.set_editor.update(|slot| {
            if let Some(ed) = slot.as_mut() {
                res = ed.add_tag(trimmed);
            }
        });
        match res {
            Ok(()) => {
                self.load_gen.bump();
                self.set_tag_input.set(String::new());
                self.set_tag_error.set(None);
                self.schedule_autosave();
                true
            }
            Err(msg) => {
                self.set_tag_error.set(Some(msg.to_string()));
                false
            }
        }
    }

    pub(super) fn start_edit(self) {
        self.start_edit_with_backup(None);
    }

    /// Whether [`Self::start_edit_with_backup`] would refuse now.
    pub(super) fn cannot_start(self) -> bool {
        self.loading_full.get()
            || self.reloads.get() > 0
            || self.upload_open.get()
            || self.questions.any()
    }

    pub(super) fn start_edit_with_backup(self, pending_backup: Option<LocalDraftBackup>) {
        if untrack(|| self.questions.any()) {
            let _ = self.on_flash.try_run(FlashMessage::err(
                "Wait for the answer of the server before editing.",
            ));
            return;
        }
        // The upload or its form would be gone with the part of the page where it is.
        if self.upload_open.get_untracked() {
            let _ = self.on_flash.try_run(FlashMessage::err(
                "Finish or cancel the upload before editing.",
            ));
            return;
        }
        if self.loading_full.get_untracked()
            || self.reloads.get_untracked() > 0
            || self.editor.get_untracked().is_some_and(|ed| ed.editing)
        {
            return;
        }
        let Some(Ok(doc)) = self.doc_state.get_untracked() else {
            return;
        };
        if !can_change(&doc) {
            return;
        }
        self.set_active_panel.set(DocPanel::Reader);
        let _ = self
            .on_sync_url
            .try_run((DocPanel::Reader, HistoryMode::Diff, None, None));
        if !doc.text_truncated {
            self.load_gen.bump();
            self.edit_load_gen.bump();
            self.set_tag_error.set(None);
            let had_pending_backup = pending_backup.is_some();
            self.set_editor.update(|slot| {
                if let Some(ed) = slot.as_mut() {
                    ed.enter_edit(&doc);
                    if let Some(b) = pending_backup {
                        ed.restore_backup(&b);
                    }
                }
            });
            if had_pending_backup {
                self.schedule_autosave();
            }
            return;
        }
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = self.edit_load_gen.next_token() else {
            return;
        };
        self.set_loading_full.set(true);
        spawn_local(async move {
            let res = client.document_full(self.id, None, Some(doc)).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(full_doc) => {
                    let blocked = self
                        .editor
                        .try_get_untracked()
                        .flatten()
                        .is_some_and(|ed| ed.editing)
                        || self.upload_open.try_get_untracked() != Some(false)
                        || self.active_panel.try_get_untracked() != Some(DocPanel::Reader);
                    if !blocked {
                        self.load_gen.bump();
                        let _ = self.set_doc_state.try_set(Some(Ok(full_doc.clone())));
                    }
                    // The person can have lost the right meanwhile.
                    if !blocked && can_change(&full_doc) {
                        let _ = self.set_tag_error.try_set(None);
                        let had_pending_backup = pending_backup.is_some();
                        let _ = self.set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                ed.enter_edit(&full_doc);
                                if let Some(b) = pending_backup {
                                    ed.restore_backup(&b);
                                }
                            }
                        });
                        if had_pending_backup {
                            self.schedule_autosave();
                        }
                    }
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.on_flash.try_run(FlashMessage::err(format!(
                            "Could not load the whole {} for editing: {}",
                            self.kind.as_str(),
                            err.message
                        )));
                    }
                }
            }
            let _ = self.set_loading_full.try_set(false);
        });
    }

    pub(super) fn finish_edit_now(self) {
        if self
            .editor
            .get_untracked()
            .is_some_and(|ed| matches!(ed.banner, SaveBanner::Conflict { .. }))
        {
            self.set_confirm_discard_conflict.set(true);
            return;
        }
        if !self.commit_pending_tag() {
            return;
        }
        self.cancel_timer();
        let mut to_send = None;
        let mut closed_clean = false;
        self.set_editor.update(|slot| {
            if let Some(ed) = slot.as_mut() {
                to_send = ed.request_done();
                closed_clean = !ed.editing;
            }
        });
        if closed_clean {
            self.clear_draft();
            self.set_recovered_draft.set(None);
        }
        if let Some((rev, req)) = to_send {
            self.dispatch_patch(rev, req);
        }
    }

    pub(super) fn perform_reload_latest(self) {
        self.cancel_timer();
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = self.load_gen.next_token() else {
            return;
        };
        self.set_reloading_latest.set(true);
        spawn_local(async move {
            let res = client.document_full(self.id, None, None).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            let _ = self.set_reloading_latest.try_set(false);
            match res {
                Ok(latest) => {
                    self.clear_draft();
                    let _ = self.set_recovered_draft.try_set(None);
                    let _ = self.set_confirm_discard_conflict.try_set(false);
                    let _ = self.set_doc_state.try_set(Some(Ok(latest.clone())));
                    let _ = self.set_editor.try_update(|slot| {
                        if let Some(ed) = slot.as_mut() {
                            ed.reload_from_document(&latest);
                            ed.editing = false;
                        }
                    });
                    let _ = self
                        .on_flash
                        .try_run(FlashMessage::ok("Reloaded latest version from server."));
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.on_flash.try_run(FlashMessage::err(err.message));
                    }
                }
            }
        });
    }

    pub(super) fn request_reload_latest(self) {
        let is_dirty_conflict = self.editor.get_untracked().is_some_and(|ed| {
            ed.editing && ed.is_dirty() && matches!(ed.banner, SaveBanner::Conflict { .. })
        });
        if is_dirty_conflict {
            self.set_confirm_discard_conflict.set(true);
        } else {
            self.perform_reload_latest();
        }
    }
}

#[component]
pub(super) fn EditorBanners(edit: EditorController, on_copy_body: Callback<()>) -> impl IntoView {
    view! {
        {move || {
            let backup = edit.recovered_draft.get()?;
            let cur_doc = edit.doc_state.get().and_then(Result::ok)?;
            let can_edit = cur_doc.my_access.can_write() && cur_doc.archived_at.is_none();
            if !can_edit || backup.revision != cur_doc.revision {
                return None;
            }
            let backup_restore = backup;
            Some(view! {
                <div class="banner banner-warn u-mb-12" role="status">
                    <span>"Unsaved draft available."</span>
                    <div class="pill-group">
                        <button
                            type="button"
                            class="btn btn-primary btn-sm"
                            disabled=move || edit.cannot_start()
                            on:click=move |_| {
                                let b = backup_restore.clone();
                                let needs_full_load = !edit.is_editing.get_untracked()
                                    && edit
                                        .doc_state
                                        .get_untracked()
                                        .and_then(Result::ok)
                                        .is_some_and(|d| d.text_truncated);
                                if needs_full_load {
                                    edit.set_recovered_draft.set(None);
                                    edit.start_edit_with_backup(Some(b));
                                } else {
                                    if !edit.is_editing.get_untracked() {
                                        edit.start_edit_with_backup(Some(b));
                                    } else {
                                        edit.set_editor.update(|slot| {
                                            if let Some(ed) = slot.as_mut() {
                                                ed.restore_backup(&b);
                                            }
                                        });
                                        edit.schedule_autosave();
                                    }
                                    edit.set_recovered_draft.set(None);
                                }
                            }
                        >
                            "Restore draft"
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                edit.clear_draft();
                                edit.set_recovered_draft.set(None);
                            }
                        >
                            "Discard"
                        </button>
                    </div>
                </div>
            })
        }}

        {move || edit.editor.get().and_then(|ed| match ed.banner {
            SaveBanner::Conflict { message } => Some(view! {
                <div class="flash flash-err reader-edit-alert" role="alert">
                    <span class="flash-content">
                        <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                        <span>{message}</span>
                    </span>
                    <div class="reader-confirm-error-actions">
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                let _ = on_copy_body.try_run(());
                            }
                        >
                            "Copy draft"
                        </button>
                        <button
                            type="button"
                            class="btn btn-sm"
                            disabled=move || edit.reloading_latest.get()
                            on:click=move |_| edit.request_reload_latest()
                        >
                            {move || if edit.reloading_latest.get() { "Reloading..." } else { "Reload latest" }}
                        </button>
                        <button
                            type="button"
                            class="icon-btn"
                            aria-label="Dismiss edit error"
                            on:click=move |_| {
                                edit.set_editor.update(|slot| {
                                    if let Some(ed) = slot.as_mut() {
                                        ed.banner = SaveBanner::Idle;
                                    }
                                });
                            }
                        >
                            <Icon name=IconName::Close size=IconSize::Sm />
                        </button>
                    </div>
                </div>
            }.into_any()),
            SaveBanner::Error { message, ambiguous } => Some(view! {
                <FlashError
                    message=if ambiguous {
                        format!("{message} (reload to verify whether the server applied it)")
                    } else {
                        message
                    }
                    extra_class="reader-edit-alert"
                    on_retry=Callback::new(move |()| edit.flush_save_now())
                    on_dismiss=Callback::new(move |()| {
                        edit.set_editor.update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                ed.banner = SaveBanner::Idle;
                            }
                        });
                    })
                    dismiss_label="Dismiss edit error"
                />
            }.into_any()),
            _ => None,
        })}
    }
}

#[component]
pub(super) fn InlineEditor(edit: EditorController) -> impl IntoView {
    let (title_label, body_label, body_hint) = match edit.kind {
        RecordKind::Document => (
            "Document title",
            "Document Markdown body",
            "Write Markdown content...",
        ),
        RecordKind::File => ("File name", "Description", "What is in this file?"),
    };
    let draft_tags = Memo::new(move |_| {
        edit.editor.with(|slot| {
            slot.as_ref()
                .map(|ed| ed.draft_tags.clone())
                .unwrap_or_default()
        })
    });

    view! {
        <header class="reader-doc-header reader-edit-header">
            <input
                class="reader-edit-title-input"
                type="text"
                maxlength=RecordTitle::MAX_CHARS.to_string()
                placeholder=title_label
                aria-label=title_label
                prop:value=move || edit.editor.get().map(|ed| ed.draft_title).unwrap_or_default()
                on:input=move |ev| {
                    let val = event_target_value(&ev);
                    edit.load_gen.bump();
                    edit.set_editor.update(|slot| {
                        if let Some(ed) = slot.as_mut() {
                            ed.set_title(val);
                        }
                    });
                    edit.schedule_autosave();
                }
            />
            {move || {
                let raw = edit.editor.get().map(|ed| ed.draft_title).unwrap_or_default();
                RecordTitle::try_new(&raw).err().map(|err| view! {
                    <div class="field-error">{err.to_string()}</div>
                })
            }}

            <div class="reader-edit-tags-row" aria-label="Tags">
                <For
                    each=move || draft_tags.get()
                    key=|tag| tag.clone()
                    children=move |tag| {
                        let label = tag.clone();
                        view! {
                            <span class="reader-edit-tag-chip">
                                <span>{format!("#{label}")}</span>
                                <button
                                    type="button"
                                    class="reader-edit-tag-remove"
                                    aria-label=format!("Remove tag {label}")
                                    on:click=move |_| {
                                        edit.load_gen.bump();
                                        edit.set_editor.update(|slot| {
                                            if let Some(ed) = slot.as_mut() {
                                                ed.remove_tag(&tag);
                                            }
                                        });
                                        edit.schedule_autosave();
                                    }
                                >
                                    <Icon name=IconName::Close size=IconSize::Sm />
                                </button>
                            </span>
                        }
                    }
                />
                <input
                    type="text"
                    class="reader-edit-tag-input"
                    placeholder="+ Add tag"
                    aria-label="Add tag"
                    maxlength=Tag::MAX_CHARS.to_string()
                    prop:value=move || edit.tag_input.get()
                    on:input=move |ev| {
                        let val = event_target_value(&ev);
                        if val.contains(',') {
                            edit.set_tag_input.set(String::new());
                            val.split(',')
                                .map(str::trim)
                                .filter(|part| !part.is_empty())
                                .all(|part| {
                                    edit.set_tag_input.set(part.to_string());
                                    edit.commit_pending_tag()
                                });
                        } else {
                            edit.set_tag_input.set(val);
                        }
                    }
                    on:keydown=move |ev: ev::KeyboardEvent| {
                        if ev.key() == "Enter" {
                            ev.prevent_default();
                            let _ = edit.commit_pending_tag();
                        } else if ev.key() == "Backspace" && edit.tag_input.get_untracked().is_empty() {
                            let last = edit
                                .editor
                                .get_untracked()
                                .and_then(|ed| ed.draft_tags.last().cloned());
                            if let Some(t) = last {
                                edit.load_gen.bump();
                                edit.set_editor.update(|slot| {
                                    if let Some(ed) = slot.as_mut() {
                                        ed.remove_tag(&t);
                                    }
                                });
                                edit.schedule_autosave();
                            }
                        }
                    }
                    on:blur=move |_| {
                        if !edit.tag_input.get_untracked().trim().is_empty() {
                            let _ = edit.commit_pending_tag();
                        }
                    }
                />
            </div>
            {move || edit.tag_error.get().map(|e| view! { <div class="field-error">{e}</div> })}
            <PlaceAndDatesFields edit=edit />
        </header>

        <div
            class="reader-edit-autogrow"
            attr:data-replicated-value=move || {
                format!(
                    "{}\n",
                    edit.editor.get().map(|ed| ed.draft_body).unwrap_or_default()
                )
            }
        >
            <textarea
                class="reader-edit-textarea"
                placeholder=body_hint
                aria-label=body_label
                prop:value=move || edit.editor.get().map(|ed| ed.draft_body).unwrap_or_default()
                on:input=move |ev| {
                    let val = event_target_value(&ev);
                    edit.load_gen.bump();
                    edit.set_editor.update(|slot| {
                        if let Some(ed) = slot.as_mut() {
                            ed.set_body(val);
                        }
                    });
                    edit.schedule_autosave();
                }
            />
        </div>
    }
}

/// Saves when the person leaves the fields, so that no half-typed prefix or year is stored.
#[component]
fn PlaceAndDatesFields(edit: EditorController) -> impl IntoView {
    let typed = Memo::new(move |_| {
        edit.editor
            .with(|slot| slot.as_ref().map(|ed| ed.draft_place_and_dates.clone()))
            .unwrap_or_default()
    });
    let space = Signal::derive(move || {
        edit.doc_state.with(|doc| match doc {
            Some(Ok(doc)) => Some(doc.space.clone()),
            _ => None,
        })
    });
    let sensitive = Memo::new(move |_| {
        edit.editor
            .with(|slot| slot.as_ref().is_some_and(|ed| ed.sensitive))
    });
    let search_aliases = Memo::new(move |_| {
        edit.editor
            .with(|slot| slot.as_ref().map(|ed| ed.search_aliases.clone()))
            .unwrap_or_default()
    });
    let import_key = Memo::new(move |_| {
        edit.doc_state.with(|doc| matches!(doc, Some(Ok(doc))
            if doc.external_key.as_deref().is_some_and(|key| ExternalKey::try_new(key).is_ok_and(|key| key.is_import()))))
    });
    let change = move |update: &dyn Fn(&mut PlaceAndDates)| {
        let mut next = typed.get_untracked();
        update(&mut next);
        if next != typed.get_untracked() {
            edit.load_gen.bump();
            edit.set_editor.update(|slot| {
                if let Some(ed) = slot.as_mut() {
                    ed.set_place_and_dates(next);
                }
            });
        }
    };
    let prefix = RwSignal::new(typed.get_untracked().prefix);
    Effect::new(move || {
        let value = prefix.get();
        change(&|next| next.prefix.clone_from(&value));
    });
    // The server can answer with another spelling.
    Effect::new(move || {
        let value = typed.get().prefix;
        if prefix.get_untracked() != value {
            prefix.set(value);
        }
    });
    // A half-typed date reads as empty, and must not remove the date that is there.
    let complete_date = |ev: &ev::Event| {
        event_target::<web_sys::HtmlInputElement>(ev)
            .check_validity()
            .then(|| event_target_value(ev))
    };

    view! {
        <div
            class="reader-edit-properties"
            on:focusin=move |_| edit.cancel_timer()
            on:focusout=move |_| {
                if edit.editor.with_untracked(|slot| slot.as_ref().is_some_and(EditorState::is_dirty)) {
                    edit.schedule_autosave();
                }
            }
        >
            <PrefixField space=space value=prefix />
            <label class="field">
                <span>"Starts on"</span>
                <input
                    type="date"
                    prop:value=move || typed.get().starts_on
                    on:change=move |ev| if let Some(day) = complete_date(&ev) {
                        change(&|next| next.starts_on.clone_from(&day));
                    }
                />
            </label>
            <label class="field">
                <span>"Ends on"</span>
                <input
                    type="date"
                    prop:value=move || typed.get().ends_on
                    on:change=move |ev| if let Some(day) = complete_date(&ev) {
                        change(&|next| next.ends_on.clone_from(&day));
                    }
                />
            </label>
            {(edit.kind == RecordKind::Document).then(|| view! {
                <label class="field">
                    <span>"External key"</span>
                    <input
                        type="text"
                        autocomplete="off"
                        spellcheck="false"
                        aria-label="External key"
                        prop:value=move || typed.get().external_key.unwrap_or_default()
                        on:input=move |ev| {
                            let key = event_target_value(&ev);
                            change(&|next| next.external_key = Some(key.clone()));
                        }
                    />
                    <small class="hint">{move || if import_key.get() {
                        "An import key takes priority. Clear and save it before changing to a personal key. This also removes your own keys."
                    } else {
                        "Your assistants can save to this document by key. Leave blank to clear your keys."
                    }}</small>
                </label>
            })}
            <Show when=move || !sensitive.get()>
                <label class="field">
                    <span>"Other words to find it by"</span>
                    <textarea
                        rows="2"
                        placeholder="One on each line"
                        prop:value=move || search_aliases.get()
                        on:input=move |ev| {
                            edit.load_gen.bump();
                            edit.set_editor.update(|slot| {
                                if let Some(ed) = slot.as_mut() {
                                    ed.set_search_aliases(event_target_value(&ev));
                                }
                            });
                        }
                    ></textarea>
                </label>
            </Show>
        </div>
    }
}

fn can_change(doc: &ContentDocumentDetailResponse) -> bool {
    doc.my_access.can_write() && doc.archived_at.is_none()
}

#[component]
pub(super) fn DiscardConflictModal(edit: EditorController) -> impl IntoView {
    let discard_conflict_spec = Signal::derive(move || {
        edit.confirm_discard_conflict
            .get()
            .then(|| ConfirmDialogSpec {
                title: "Discard unsaved changes?".to_string(),
                body: "Reloading replaces your unsaved draft.".to_string(),
                confirm_label: "Discard & reload".to_string(),
                danger: true,
            })
    });

    view! {
        {move || discard_conflict_spec.get().map(|spec| view! {
            <ConfirmModal
                spec=spec
                busy=edit.reloading_latest.into()
                on_confirm=Callback::new(move |()| edit.perform_reload_latest())
                on_cancel=Callback::new(move |()| edit.set_confirm_discard_conflict.set(false))
            />
        })}
    }
}
