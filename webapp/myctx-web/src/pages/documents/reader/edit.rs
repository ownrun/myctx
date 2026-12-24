use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{DocumentTitle, Tag};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter, Icon, IconName, IconSize, TimerSlot,
};
use myctx_wire::content::{ContentDocumentDetailResponse, UpdateContentDocumentRequest};
use uuid::Uuid;

use super::model::{
    DocPanel, clear_local_draft, format_save_conflict_message, load_local_draft, save_local_draft,
};
use super::secret_bar::InlineSecretController;
use crate::editor::{EditorState, LocalDraftBackup, SaveBanner};
use crate::pages::documents::history::HistoryMode;

#[derive(Clone, Copy)]
pub(super) struct EditorController {
    pub id: Uuid,
    pub user_id_store: StoredValue<String>,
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
    pub reloading_latest: ReadSignal<bool>,
    pub set_reloading_latest: WriteSignal<bool>,
    pub tag_input: ReadSignal<String>,
    pub set_tag_input: WriteSignal<String>,
    pub tag_error: ReadSignal<Option<String>>,
    pub set_tag_error: WriteSignal<Option<String>>,
    debounce_timer: TimerSlot,
    backup_failed: StoredValue<bool>,
    pub active_panel: ReadSignal<DocPanel>,
    pub set_active_panel: WriteSignal<DocPanel>,
    pub lifecycle_busy: ReadSignal<bool>,
    pub secret_dirty: ReadSignal<bool>,
    pub upload_busy: ReadSignal<bool>,
    pub inline_secret: InlineSecretController,
    pub on_sync_url: Callback<(DocPanel, HistoryMode, Option<i32>, Option<i32>)>,
    pub on_flash: Callback<String>,
    pub on_auth_err: Callback<ApiClientError>,
}

impl EditorController {
    #[allow(
        clippy::too_many_arguments,
        reason = "coordinates document edit state with reader panel lifecycle, vault secret state, and URL sync"
    )]
    pub(super) fn new(
        id: Uuid,
        user_id_store: StoredValue<String>,
        api_store: StoredValue<ConsoleApi>,
        alive: AliveGuard,
        load_gen: GenCounter,
        doc_state: ReadSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
        set_doc_state: WriteSignal<Option<Result<ContentDocumentDetailResponse, ApiClientError>>>,
        active_panel: ReadSignal<DocPanel>,
        set_active_panel: WriteSignal<DocPanel>,
        lifecycle_busy: ReadSignal<bool>,
        secret_dirty: ReadSignal<bool>,
        upload_busy: ReadSignal<bool>,
        inline_secret: InlineSecretController,
        on_sync_url: Callback<(DocPanel, HistoryMode, Option<i32>, Option<i32>)>,
        on_flash: Callback<String>,
        on_auth_err: Callback<ApiClientError>,
    ) -> Self {
        let edit_load_gen = GenCounter::new();
        let (editor, set_editor) = signal(Option::<EditorState>::None);
        let initial_draft = user_id_store
            .try_with_value(|uid| load_local_draft(uid, id))
            .flatten();
        let (recovered_draft, set_recovered_draft) = signal(initial_draft);
        let (confirm_discard_conflict, set_confirm_discard_conflict) = signal(false);
        let (loading_full, set_loading_full) = signal(false);
        let (reloading_latest, set_reloading_latest) = signal(false);
        let (tag_input, set_tag_input) = signal(String::new());
        let (tag_error, set_tag_error) = signal(Option::<String>::None);
        let debounce_timer = TimerSlot::new();
        let backup_failed = StoredValue::new(false);

        let is_editing = Memo::new(move |_| editor.get().is_some_and(|ed| ed.editing));
        let is_busy = Memo::new(move |_| editor.get().is_some_and(|ed| ed.is_busy()));

        let ctrl = Self {
            id,
            user_id_store,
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
            reloading_latest,
            set_reloading_latest,
            tag_input,
            set_tag_input,
            tag_error,
            set_tag_error,
            debounce_timer,
            backup_failed,
            active_panel,
            set_active_panel,
            lifecycle_busy,
            secret_dirty,
            upload_busy,
            inline_secret,
            on_sync_url,
            on_flash,
            on_auth_err,
        };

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

    pub(super) fn cancel_timer(self) {
        self.debounce_timer.clear();
    }

    pub(super) fn clear_draft(self) {
        let _ = self
            .user_id_store
            .try_with_value(|uid| clear_local_draft(uid, self.id));
    }

    fn back_up_draft(self, backup: &LocalDraftBackup) {
        let failed = !self
            .user_id_store
            .try_with_value(|uid| save_local_draft(uid, self.id, backup))
            .unwrap_or(false);
        if failed && !self.backup_failed.get_value() {
            let _ = self.on_flash.try_run(
                "Could not back up the draft in this tab. Check that your edits save before leaving."
                    .to_string(),
            );
        }
        self.backup_failed.set_value(failed);
    }

    pub(super) fn persist_draft_snapshot(self) {
        if let Some(ed) = self.editor.get_untracked()
            && ed.editing
            && ed.is_dirty()
        {
            self.back_up_draft(&ed.to_backup(js_sys::Date::now()));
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
                        let is_conflict = err.status == 409 || err.is_version_conflict();
                        let ambiguous = err.ambiguous;
                        let msg = if is_conflict {
                            format_save_conflict_message(&err)
                        } else {
                            err.message
                        };
                        let _ = self.set_editor.try_update(|slot| {
                            if let Some(ed) = slot.as_mut() {
                                ed.on_save_err(is_conflict, msg, ambiguous);
                                self.back_up_draft(&ed.to_backup(js_sys::Date::now()));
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
        self.debounce_timer.schedule(800, move || {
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

    pub(super) fn start_edit_with_backup(self, pending_backup: Option<LocalDraftBackup>) {
        if self.lifecycle_busy.get_untracked()
            || self.loading_full.get_untracked()
            || self.secret_dirty.get_untracked()
            || self.upload_busy.get_untracked()
            || self.editor.get_untracked().is_some_and(|ed| ed.editing)
        {
            return;
        }
        let Some(Ok(doc)) = self.doc_state.get_untracked() else {
            return;
        };
        if !matches!(doc.my_access.as_str(), "owner" | "write") || doc.archived_at.is_some() {
            return;
        }
        self.inline_secret.clear();
        if !doc.body_truncated {
            self.load_gen.bump();
            self.edit_load_gen.bump();
            self.set_active_panel.set(DocPanel::Reader);
            let _ = self
                .on_sync_url
                .try_run((DocPanel::Reader, HistoryMode::Diff, None, None));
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
        let include_arch = doc.archived_at.is_some();
        spawn_local(async move {
            let res = client.document_full(self.id, Some(doc), include_arch).await;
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
                        || self.secret_dirty.try_get_untracked().unwrap_or(false)
                        || self.lifecycle_busy.try_get_untracked().unwrap_or(false)
                        || self.active_panel.try_get_untracked() != Some(DocPanel::Reader);
                    if !blocked {
                        self.load_gen.bump();
                        let _ = self.set_doc_state.try_set(Some(Ok(full_doc.clone())));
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
                        let _ = self.on_flash.try_run(format!(
                            "Could not load complete document for editing: {}",
                            err.message
                        ));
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
            let res = client.document_full(self.id, None, true).await;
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
                        .try_run("Reloaded latest version from server.".to_string());
                }
                Err(err) => {
                    if err.requires_auth_redirect() {
                        let _ = self.on_auth_err.try_run(err);
                    } else {
                        let _ = self.on_flash.try_run(err.message);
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
            let can_edit = matches!(cur_doc.my_access.as_str(), "owner" | "write")
                && cur_doc.archived_at.is_none();
            if !can_edit || backup.version != cur_doc.version {
                return None;
            }
            let backup_restore = backup;
            Some(view! {
                <div class="banner banner-warn u-mb-12" role="status">
                    <span>"An unsaved draft from this browser session is available."</span>
                    <div class="pill-group">
                        <button
                            type="button"
                            class="btn btn-primary btn-sm"
                            on:click=move |_| {
                                let b = backup_restore.clone();
                                let needs_full_load = !edit.is_editing.get_untracked()
                                    && edit
                                        .doc_state
                                        .get_untracked()
                                        .and_then(Result::ok)
                                        .is_some_and(|d| d.body_truncated);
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
                <div class="flash flash-err reader-edit-alert" role="alert">
                    <span class="flash-content">
                        <span class="flash-icon"><Icon name=IconName::Alert size=IconSize::Sm /></span>
                        <span>
                            {if ambiguous {
                                format!("{message} (reload to verify whether the server applied it)")
                            } else {
                                message
                            }}
                        </span>
                    </span>
                    <div class="reader-confirm-error-actions">
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| edit.flush_save_now()
                        >
                            "Retry"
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
            _ => None,
        })}
    }
}

#[component]
pub(super) fn DocumentInlineEditor(edit: EditorController) -> impl IntoView {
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
                maxlength=DocumentTitle::MAX_CHARS.to_string()
                placeholder="Document title"
                aria-label="Document title"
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
                DocumentTitle::try_new(&raw).err().map(|err| view! {
                    <div class="field-error">{err.to_string()}</div>
                })
            }}

            <div class="reader-edit-tags-row" aria-label="Document tags">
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
                placeholder="Write Markdown content..."
                aria-label="Document Markdown body"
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

#[component]
pub(super) fn DiscardConflictModal(edit: EditorController) -> impl IntoView {
    let discard_conflict_spec = Signal::derive(move || {
        edit.confirm_discard_conflict.get().then(|| ConfirmDialogSpec {
            title: "Discard unsaved changes?".to_string(),
            body: "Reloading the latest server version will replace your unsaved draft. Copy your draft first if you want to keep it.".to_string(),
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
