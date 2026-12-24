use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::upload::{
    AttachmentUploadMode, COMPLETION_ABORT_CONFLICT_WARNING, MAX_PART_RETRIES, PendingInitAction,
    SINGLE_SHOT_CANCEL_WARNING, StatusFailureAction, StoredMultipartSession, UploadPhase,
    can_upload_attachment, classify_status_failure, compute_retry_delay_ms,
    is_completion_abort_conflict, is_lease_retry_code, is_retryable_http_status,
    is_terminal_upload_http_status, list_stored_sessions_for_document, load_stored_sessions,
    remove_stored_session, resolve_attachment_upload_mode, resolve_resumable_session,
    save_stored_session, should_use_chunked_multipart, slice_part_range,
};
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{ShortDescription, UploadFilename};
use myctx_ui::{AliveGuard, format_bytes};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::MultipartInitRequest;
use uuid::Uuid;

use super::model::{
    ActiveFileMeta, ActiveUploadKind, PendingChoiceMeta, UploadAbortReason, UploadUiState,
};
use super::run_tracker::{
    LeasePollOutcome, RunTrackerInner, abort_run, defer_init_action, poll_status_until_idle,
    sleep_abortable, start_run,
};
use crate::routes::FlashMessage;

#[derive(Clone, Copy)]
pub(super) struct UploadController {
    pub document_id: Uuid,
    pub upload_mode: AttachmentUploadMode,
    pub can_write: Signal<bool>,
    pub can_access_vault: Signal<bool>,
    pub api_store: StoredValue<ConsoleApi>,
    pub user_id_store: StoredValue<String>,
    pub uploads_store: StoredValue<UploadCapabilitiesView>,
    pub alive: AliveGuard,
    pub upload_state: ReadSignal<UploadUiState>,
    pub set_upload_state: WriteSignal<UploadUiState>,
    pub pending_choice: ReadSignal<Option<PendingChoiceMeta>>,
    pub set_pending_choice: WriteSignal<Option<PendingChoiceMeta>>,
    pub choice_secret: ReadSignal<bool>,
    pub set_choice_secret: WriteSignal<bool>,
    pub choice_description: ReadSignal<String>,
    pub set_choice_description: WriteSignal<String>,
    pub pending_file_handle: StoredValue<Option<web_sys::File>, LocalStorage>,
    pub active_file_handle: StoredValue<Option<web_sys::File>, LocalStorage>,
    pub run_tracker: StoredValue<Rc<RefCell<RunTrackerInner>>, LocalStorage>,
    pub pending_replace_target: StoredValue<Option<(Uuid, String, bool)>>,
    pub on_reload_doc: Callback<()>,
    pub on_flash: Callback<FlashMessage>,
    pub on_auth_err: Callback<ApiClientError>,
}

impl UploadController {
    #[allow(
        clippy::too_many_arguments,
        reason = "initializes the upload state machine with its owning panel signals and callbacks"
    )]
    pub(super) fn new(
        api_store: StoredValue<ConsoleApi>,
        alive: AliveGuard,
        document_id: Uuid,
        user_id: String,
        can_write: Signal<bool>,
        can_access_vault: Signal<bool>,
        uploads: UploadCapabilitiesView,
        on_upload_busy: Callback<bool>,
        on_reload_doc: Callback<()>,
        on_flash: Callback<FlashMessage>,
        on_auth_err: Callback<ApiClientError>,
    ) -> Self {
        let upload_mode = resolve_attachment_upload_mode(Some(&uploads));
        let user_id_store = StoredValue::new(user_id.clone());
        let uploads_store = StoredValue::new(uploads);
        let initial_saved = if upload_mode == AttachmentUploadMode::Multipart {
            list_stored_sessions_for_document(&user_id, document_id)
        } else {
            Vec::new()
        };

        let (upload_state, set_upload_state) = signal(UploadUiState::idle(initial_saved));
        let (pending_choice, set_pending_choice) = signal(Option::<PendingChoiceMeta>::None);
        let (choice_secret, set_choice_secret) = signal(false);
        let (choice_description, set_choice_description) = signal(String::new());
        let pending_file_handle = StoredValue::new_local(Option::<web_sys::File>::None);
        let active_file_handle = StoredValue::new_local(Option::<web_sys::File>::None);
        let run_tracker = StoredValue::new_local(Rc::new(RefCell::new(RunTrackerInner::default())));
        let pending_replace_target = StoredValue::new(Option::<(Uuid, String, bool)>::None);

        Effect::new(move || {
            let _ = on_upload_busy.try_run(upload_state.get().phase.is_busy());
        });

        on_cleanup(move || {
            let _ = on_upload_busy.try_run(false);
            let was_single_shot = run_tracker
                .try_get_value()
                .is_some_and(|t| abort_run(&t, UploadAbortReason::Cancel));
            if was_single_shot {
                let _ = on_flash.try_run(FlashMessage::err(SINGLE_SHOT_CANCEL_WARNING));
            }
        });

        Self {
            document_id,
            upload_mode,
            can_write,
            can_access_vault,
            api_store,
            user_id_store,
            uploads_store,
            alive,
            upload_state,
            set_upload_state,
            pending_choice,
            set_pending_choice,
            choice_secret,
            set_choice_secret,
            choice_description,
            set_choice_description,
            pending_file_handle,
            active_file_handle,
            run_tracker,
            pending_replace_target,
            on_reload_doc,
            on_flash,
            on_auth_err,
        }
    }

    pub(super) fn is_single_shot(self) -> bool {
        self.upload_mode == AttachmentUploadMode::SingleShot
    }

    pub(super) fn can_upload(self) -> bool {
        self.uploads_store.try_get_value().is_some_and(|u| {
            can_upload_attachment(self.can_write.get(), self.can_access_vault.get(), Some(&u))
        })
    }

    pub(super) fn can_upload_untracked(self) -> bool {
        self.uploads_store.try_get_value().is_some_and(|u| {
            can_upload_attachment(
                self.can_write.get_untracked(),
                self.can_access_vault.get_untracked(),
                Some(&u),
            )
        })
    }

    pub(super) fn refresh_saved_sessions(self) {
        let saved = if self.upload_mode == AttachmentUploadMode::Multipart {
            self.user_id_store
                .try_get_value()
                .map(|uid| list_stored_sessions_for_document(&uid, self.document_id))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let _ = self
            .set_upload_state
            .try_update(|s| s.saved_sessions = saved);
    }

    pub(super) fn stage_choice(
        self,
        file: web_sys::File,
        replace_target: Option<(Uuid, String, bool)>,
        resume_target: Option<StoredMultipartSession>,
    ) {
        if !self.can_upload_untracked() || self.upload_state.get_untracked().phase.is_busy() {
            return;
        }
        let filename = file.name();
        if let Err(err) = UploadFilename::try_new(filename.clone()) {
            let _ = self.on_flash.try_run(FlashMessage::err(format!(
                "Rejected filename '{filename}': {err}"
            )));
            return;
        }
        let size_bytes = file.size() as u64;
        let max_bytes = self
            .uploads_store
            .try_get_value()
            .map_or(0, |u| u.max_blob_bytes);
        if size_bytes == 0 {
            self.set_upload_state.update(|s| {
                s.phase = UploadPhase::Error;
                s.error_text = Some("Cannot upload an empty file.".to_string());
                s.status_note = None;
            });
            return;
        }
        if max_bytes > 0 && size_bytes > max_bytes {
            self.set_upload_state.update(|s| {
                s.phase = UploadPhase::Error;
                s.error_text = Some(format!(
                    "File exceeds maximum allowed size of {}.",
                    format_bytes(max_bytes)
                ));
                s.status_note = None;
            });
            return;
        }
        if let Some(saved) = resume_target {
            let last_modified = file.last_modified() as i64;
            if saved.filename != filename
                || saved.size != size_bytes
                || saved.last_modified != last_modified
            {
                let _ = self.on_flash.try_run(FlashMessage::err(format!(
                    "Selected file '{}' ({}) does not match unfinished upload '{}' ({}). Choose the exact original file to resume, or dismiss the unfinished upload first.",
                    filename,
                    format_bytes(size_bytes),
                    saved.filename,
                    format_bytes(saved.size)
                )));
                return;
            }
            self.pending_file_handle.set_value(Some(file));
            self.set_choice_secret.set(saved.is_secret);
            self.set_choice_description.set(saved.description);
            self.set_pending_choice.set(Some(PendingChoiceMeta {
                filename,
                size_bytes,
                replace_file_id: saved.replace_file_id,
                replace_filename: saved.replace_filename,
                resuming_session_id: Some(saved.upload_id),
            }));
            return;
        }

        let (replace_file_id, replace_filename, is_secret) = match replace_target {
            Some((rid, rname, secret)) => (Some(rid), Some(rname), secret),
            None => (None, None, false),
        };
        self.pending_file_handle.set_value(Some(file));
        self.set_choice_secret.set(is_secret);
        self.set_choice_description.set(String::new());
        self.set_pending_choice.set(Some(PendingChoiceMeta {
            filename,
            size_bytes,
            replace_file_id,
            replace_filename,
            resuming_session_id: None,
        }));
        self.set_upload_state.update(|s| {
            if s.phase == UploadPhase::Error {
                s.phase = UploadPhase::Idle;
                s.error_text = None;
                s.status_note = None;
            }
        });
    }

    pub(super) fn confirm_choice(self) {
        let Some(choice) = self.pending_choice.get_untracked() else {
            return;
        };
        if self.upload_state.get_untracked().phase.is_busy() {
            return;
        }
        let is_secret = self.choice_secret.get_untracked();
        let description = self.choice_description.get_untracked();
        if choice.resuming_session_id.is_none() {
            let trimmed_desc = description.trim();
            if !trimmed_desc.is_empty()
                && let Err(err) = ShortDescription::try_truncated(trimmed_desc)
            {
                let _ = self.on_flash.try_run(FlashMessage::err(format!(
                    "Invalid file description: {err}"
                )));
                return;
            }
        }
        let Some(file) = self.pending_file_handle.try_get_value().flatten() else {
            self.set_pending_choice.set(None);
            return;
        };
        self.pending_file_handle.set_value(None);
        self.set_pending_choice.set(None);

        let meta = ActiveFileMeta {
            filename: choice.filename,
            size_bytes: choice.size_bytes,
            last_modified: file.last_modified() as i64,
            mime_type: file.type_(),
            replace_file_id: choice.replace_file_id,
            replace_filename: choice.replace_filename,
            is_secret,
            description,
        };
        let explicit_session = choice.resuming_session_id.and_then(|uid| {
            load_stored_sessions()
                .into_iter()
                .find(|s| s.upload_id == uid)
        });
        match self.upload_mode {
            AttachmentUploadMode::Multipart => self.run_multipart(file, meta, explicit_session),
            AttachmentUploadMode::SingleShot => self.run_single_shot(file, meta),
            AttachmentUploadMode::None => {
                self.set_upload_state.update(|s| {
                    s.phase = UploadPhase::Error;
                    s.error_text = Some("Attachment uploads are currently disabled.".to_string());
                });
            }
        }
    }

    pub(super) fn pause_upload(self) {
        let st = self.upload_state.get_untracked();
        if !st.phase.can_pause(self.is_single_shot()) {
            return;
        }
        if st.phase == UploadPhase::Initializing {
            if let Some(tracker) = self.run_tracker.try_get_value() {
                defer_init_action(&tracker, PendingInitAction::Pause);
            }
            self.set_upload_state.update(|s| {
                s.pending_init_action = PendingInitAction::Pause;
                s.status_note = Some("Pausing once initialization completes...".to_string());
            });
            return;
        }
        if let Some(tracker) = self.run_tracker.try_get_value() {
            abort_run(&tracker, UploadAbortReason::Pause);
        }
        self.set_upload_state.update(|s| {
            s.phase = UploadPhase::Paused;
            s.status_note = Some("Upload paused. Click Resume to continue.".to_string());
        });
    }

    pub(super) fn resume_upload(self) {
        let state = self.upload_state.get_untracked();
        let Some(meta) = state.active_file else {
            return;
        };
        let Some(file) = self.active_file_handle.try_get_value().flatten() else {
            return;
        };
        self.run_multipart(file, meta, state.active_session);
    }

    pub(super) fn cancel_upload(self) {
        let st = self.upload_state.get_untracked();
        if !st.phase.can_cancel() {
            return;
        }
        if st.phase == UploadPhase::Initializing {
            if let Some(tracker) = self.run_tracker.try_get_value() {
                defer_init_action(&tracker, PendingInitAction::Cancel);
            }
            self.set_upload_state.update(|s| {
                s.pending_init_action = PendingInitAction::Cancel;
                s.status_note = Some("Cancelling once initialization settles...".to_string());
            });
            return;
        }

        let was_single_shot = self
            .run_tracker
            .try_get_value()
            .is_some_and(|t| abort_run(&t, UploadAbortReason::Cancel));
        let session_to_abort = st.active_session;
        self.active_file_handle.set_value(None);

        if let Some(session) = session_to_abort {
            if let Some(client) = self.api_store.try_get_value() {
                let Some(alive_tok) = self.alive.token() else {
                    return;
                };
                let uid = self.user_id_store.try_get_value().unwrap_or_default();
                let document_id = self.document_id;
                let set_upload_state = self.set_upload_state;
                let on_auth_err = self.on_auth_err;
                let on_flash = self.on_flash;
                let on_reload_doc = self.on_reload_doc;
                set_upload_state.update(|s| {
                    s.status_note = Some("Cancelling upload on server...".to_string());
                });
                spawn_local(async move {
                    let res = client.multipart_abort(document_id, session.upload_id).await;
                    if !alive_tok.load(Ordering::Acquire) {
                        return;
                    }
                    match res {
                        Ok(()) => {
                            remove_stored_session(session.upload_id);
                            let saved = list_stored_sessions_for_document(&uid, document_id);
                            let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                        }
                        Err(err) => {
                            if err.requires_auth_redirect() {
                                let _ = on_auth_err.try_run(err);
                                return;
                            }
                            if is_completion_abort_conflict(err.status, err.code.as_deref()) {
                                remove_stored_session(session.upload_id);
                                let saved = list_stored_sessions_for_document(&uid, document_id);
                                let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                                let _ = on_flash
                                    .try_run(FlashMessage::err(COMPLETION_ABORT_CONFLICT_WARNING));
                                let _ = on_reload_doc.try_run(());
                                return;
                            }
                            if err.status == 404 || err.status == 410 {
                                remove_stored_session(session.upload_id);
                                let saved = list_stored_sessions_for_document(&uid, document_id);
                                let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                                return;
                            }
                            let _ = set_upload_state.try_update(|s| {
                                s.phase = UploadPhase::Paused;
                                s.status_note = Some(
                                    "Could not confirm cancellation on server; session retained."
                                        .to_string(),
                                );
                                s.error_text = Some(err.message);
                            });
                        }
                    }
                });
            }
            return;
        }

        let saved = if self.upload_mode == AttachmentUploadMode::Multipart {
            self.user_id_store
                .try_get_value()
                .map(|uid| list_stored_sessions_for_document(&uid, self.document_id))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        self.set_upload_state.set(UploadUiState::idle(saved));
        if was_single_shot {
            let _ = self
                .on_flash
                .try_run(FlashMessage::err(SINGLE_SHOT_CANCEL_WARNING));
        }
    }

    fn run_single_shot(self, file: web_sys::File, meta: ActiveFileMeta) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some(tracker) = self.run_tracker.try_get_value() else {
            return;
        };
        let Some(run) = start_run(&tracker, ActiveUploadKind::SingleShot) else {
            let _ = self
                .on_flash
                .try_run(FlashMessage::err("Failed to initialize upload controller."));
            return;
        };

        self.active_file_handle.set_value(Some(file.clone()));
        self.set_upload_state.update(|s| {
            s.phase = UploadPhase::Uploading;
            s.pending_init_action = PendingInitAction::None;
            s.active_file = Some(meta.clone());
            s.active_session = None;
            s.uploaded_bytes = 0;
            s.next_part_number = 1;
            s.error_text = None;
            s.status_note = Some(
                "Uploading file... Cancelling an in-flight upload may not roll back an already-committed server write."
                    .to_string(),
            );
        });

        let document_id = self.document_id;
        let active_file_handle = self.active_file_handle;
        let set_upload_state = self.set_upload_state;
        let on_flash = self.on_flash;
        let on_reload_doc = self.on_reload_doc;
        let on_auth_err = self.on_auth_err;

        spawn_local(async move {
            let desc = meta.description.trim();
            let res = client
                .upload_document_file(document_id, &file)
                .description((!desc.is_empty()).then_some(desc))
                .secret(meta.is_secret)
                .replace(meta.replace_file_id)
                .signal(&run.signal)
                .await;
            let current = run.is_current();
            run.finish();
            if !alive_tok.load(Ordering::Acquire) || !current {
                return;
            }
            match res {
                Ok(completed) => {
                    let _ = active_file_handle.try_set_value(None);
                    let _ = set_upload_state.try_update(|s| {
                        let saved = s.saved_sessions.clone();
                        *s = UploadUiState::idle(saved);
                    });
                    let _ = on_flash.try_run(FlashMessage::ok(format!(
                        "Attached {}.",
                        completed.filename
                    )));
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.aborted {
                        return;
                    }
                    if err.requires_auth_redirect() {
                        let _ = on_auth_err.try_run(err);
                        return;
                    }
                    let note = err.ambiguous.then(|| {
                        "Upload completion could not be confirmed. Reload attachments before retrying to avoid duplicates."
                            .to_string()
                    });
                    let _ = set_upload_state.try_update(|s| {
                        s.phase = UploadPhase::Error;
                        s.error_text = Some(err.message);
                        s.status_note = note;
                    });
                }
            }
        });
    }

    fn run_multipart(
        self,
        file: web_sys::File,
        meta: ActiveFileMeta,
        manual_resume_session: Option<StoredMultipartSession>,
    ) {
        let Some(client) = self.api_store.try_get_value() else {
            return;
        };
        let Some(current_uid) = self.user_id_store.try_get_value() else {
            return;
        };
        let Some(caps) = self.uploads_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = self.alive.token() else {
            return;
        };
        let Some(tracker) = self.run_tracker.try_get_value() else {
            return;
        };
        let Some(run) = start_run(&tracker, ActiveUploadKind::Multipart) else {
            let _ = self
                .on_flash
                .try_run(FlashMessage::err("Failed to initialize upload controller."));
            return;
        };

        // Atomically reset session and progress so a previous paused file's session can never
        // bleed into a newly selected file.
        self.active_file_handle.set_value(Some(file.clone()));
        self.set_upload_state.update(|s| {
            s.phase = UploadPhase::Initializing;
            s.pending_init_action = PendingInitAction::None;
            s.active_file = Some(meta.clone());
            s.active_session = None;
            s.uploaded_bytes = 0;
            s.next_part_number = 1;
            s.error_text = None;
            s.status_note = None;
        });

        let document_id = self.document_id;
        let set_upload_state = self.set_upload_state;
        let active_file_handle = self.active_file_handle;
        let on_flash = self.on_flash;
        let on_reload_doc = self.on_reload_doc;
        let on_auth_err = self.on_auth_err;

        spawn_local(async move {
            let enter_paused = |note: &str, err_text: Option<String>| {
                let _ = set_upload_state.try_update(|s| {
                    s.phase = UploadPhase::Paused;
                    s.pending_init_action = PendingInitAction::None;
                    s.status_note = Some(note.to_string());
                    if err_text.is_some() {
                        s.error_text = err_text;
                    }
                });
            };
            let fail_terminal = |msg: String, clear_session: Option<Uuid>| {
                if let Some(uid) = clear_session {
                    remove_stored_session(uid);
                }
                let saved = list_stored_sessions_for_document(&current_uid, document_id);
                let _ = set_upload_state.try_update(|s| {
                    s.phase = UploadPhase::Error;
                    s.pending_init_action = PendingInitAction::None;
                    s.active_session = None;
                    s.status_note = None;
                    s.error_text = Some(msg);
                    s.saved_sessions = saved;
                });
            };

            let is_chunked = should_use_chunked_multipart(Some(&caps), meta.size_bytes);
            let identity = meta.identity(&current_uid, document_id);
            let mut session = resolve_resumable_session(
                manual_resume_session,
                &load_stored_sessions(),
                &identity,
            );

            let mut next_part_number: u32 = 1;

            if let Some(mut existing) = session.take() {
                let _ = set_upload_state.try_update(|s| {
                    s.status_note = Some("Checking previous upload progress...".to_string());
                });
                match client
                    .multipart_status(document_id, existing.upload_id)
                    .signal(&run.signal)
                    .await
                {
                    Ok(st) => {
                        if !alive_tok.load(Ordering::Acquire) || !run.is_current() {
                            run.finish();
                            return;
                        }
                        if st.status == "published" {
                            run.finish();
                            remove_stored_session(existing.upload_id);
                            let _ = active_file_handle.try_set_value(None);
                            let saved =
                                list_stored_sessions_for_document(&current_uid, document_id);
                            let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                            let _ = on_flash
                                .try_run(FlashMessage::ok(format!("Uploaded {}.", meta.filename)));
                            let _ = on_reload_doc.try_run(());
                            return;
                        }
                        if matches!(
                            st.status.as_str(),
                            "open" | "completing" | "object_committed"
                        ) {
                            existing.part_size_bytes = st.part_size_bytes;
                            existing.total_parts = st.total_parts;
                            save_stored_session(existing.clone());
                            next_part_number = st.next_part_number;
                            let saved =
                                list_stored_sessions_for_document(&current_uid, document_id);
                            let resume_note = (next_part_number > 1).then(|| {
                                format!(
                                    "Resuming from part {} / {}",
                                    next_part_number.min(existing.total_parts),
                                    existing.total_parts
                                )
                            });
                            let _ = set_upload_state.try_update(|s| {
                                s.active_session = Some(existing.clone());
                                s.next_part_number = next_part_number;
                                s.uploaded_bytes = st.uploaded_bytes;
                                s.status_note = resume_note;
                                s.saved_sessions = saved;
                            });
                            session = Some(existing);
                        } else {
                            remove_stored_session(existing.upload_id);
                            self.refresh_saved_sessions();
                        }
                    }
                    Err(err) => {
                        if err.aborted || !alive_tok.load(Ordering::Acquire) || !run.is_current() {
                            if run.abort_reason() == Some(UploadAbortReason::Pause)
                                && run.is_current()
                            {
                                let _ = set_upload_state.try_update(|s| {
                                    s.active_session = Some(existing);
                                });
                                enter_paused("Upload paused. Click Resume to continue.", None);
                            }
                            run.finish();
                            return;
                        }
                        if err.requires_auth_redirect() {
                            run.finish();
                            let _ = on_auth_err.try_run(err);
                            return;
                        }
                        if err.status > 0
                            && classify_status_failure(err.status) == StatusFailureAction::Discard
                        {
                            remove_stored_session(existing.upload_id);
                            self.refresh_saved_sessions();
                        } else {
                            if run.take_deferred_init_action() == PendingInitAction::Cancel {
                                let abort_res = client
                                    .multipart_abort(document_id, existing.upload_id)
                                    .await;
                                if !alive_tok.load(Ordering::Acquire) {
                                    run.finish();
                                    return;
                                }
                                match abort_res {
                                    Ok(()) => {
                                        remove_stored_session(existing.upload_id);
                                        let _ = active_file_handle.try_set_value(None);
                                        let saved = list_stored_sessions_for_document(
                                            &current_uid,
                                            document_id,
                                        );
                                        let _ =
                                            set_upload_state.try_set(UploadUiState::idle(saved));
                                        run.finish();
                                        return;
                                    }
                                    Err(abort_err) => {
                                        if abort_err.requires_auth_redirect() {
                                            let _ = on_auth_err.try_run(abort_err);
                                            run.finish();
                                            return;
                                        }
                                        let _ = set_upload_state.try_update(|s| {
                                            s.active_session = Some(existing);
                                        });
                                        enter_paused(
                                            "Could not confirm upload cancellation on server. Click Cancel again to retry.",
                                            Some(abort_err.message),
                                        );
                                        run.finish();
                                        return;
                                    }
                                }
                            }
                            let _ = set_upload_state.try_update(|s| {
                                s.active_session = Some(existing);
                            });
                            let note = if err.timed_out {
                                "Timed out checking upload status. Click Resume to retry."
                            } else if err.status == 0 {
                                "Unable to verify upload status. Click Resume to retry."
                            } else {
                                "Server temporarily busy checking upload status. Click Resume to retry."
                            };
                            enter_paused(note, Some(err.message));
                            run.finish();
                            return;
                        }
                    }
                }

                // Respect any Pause/Cancel requested while status check was in flight.
                match run.take_deferred_init_action() {
                    PendingInitAction::Pause => {
                        enter_paused("Upload paused. Click Resume to continue.", None);
                        run.finish();
                        return;
                    }
                    PendingInitAction::Cancel => {
                        if let Some(sess) = session.take() {
                            remove_stored_session(sess.upload_id);
                            let abort_res =
                                client.multipart_abort(document_id, sess.upload_id).await;
                            if !alive_tok.load(Ordering::Acquire) {
                                run.finish();
                                return;
                            }
                            if let Err(abort_err) = abort_res {
                                if abort_err.requires_auth_redirect() {
                                    let _ = on_auth_err.try_run(abort_err);
                                    run.finish();
                                    return;
                                }
                                myctx_ui::report_browser_error(
                                    Err::<(), _>(abort_err),
                                    "abort multipart upload",
                                );
                            }
                        }
                        let _ = active_file_handle.try_set_value(None);
                        let saved = list_stored_sessions_for_document(&current_uid, document_id);
                        let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                        run.finish();
                        return;
                    }
                    PendingInitAction::None => {}
                }
            }

            let active_session = match session {
                Some(s) => s,
                None => {
                    let _ = set_upload_state.try_update(|s| {
                        s.status_note = Some(if is_chunked {
                            "Initializing resumable multipart upload...".to_string()
                        } else {
                            "Starting encrypted upload...".to_string()
                        });
                    });
                    let filename = match UploadFilename::try_new(&meta.filename) {
                        Ok(name) => name,
                        Err(err) => {
                            set_upload_state.update(|s| {
                                s.phase = UploadPhase::Error;
                                s.error_text = Some(format!("Invalid filename: {err}"));
                                s.status_note = None;
                            });
                            run.finish();
                            return;
                        }
                    };
                    let desc = meta.description.trim();
                    let description = if desc.is_empty() {
                        None
                    } else {
                        match ShortDescription::try_truncated(desc) {
                            Ok(d) => Some(d),
                            Err(err) => {
                                set_upload_state.update(|s| {
                                    s.phase = UploadPhase::Error;
                                    s.error_text = Some(format!("Invalid description: {err}"));
                                    s.status_note = None;
                                });
                                run.finish();
                                return;
                            }
                        }
                    };
                    let init_req = MultipartInitRequest {
                        is_secret: meta.is_secret,
                        filename,
                        total_size_bytes: meta.size_bytes,
                        description,
                        mime_type: (!meta.mime_type.is_empty()).then(|| meta.mime_type.clone()),
                        expected_sha256: None,
                        replace_file_id: meta.replace_file_id,
                        reason: None,
                    };
                    // Do not abort multipart_init on user Pause/Cancel so we receive the server's
                    // upload_id and can either persist it (Pause) or cleanly DELETE it (Cancel)
                    // without orphaning open upload quota.
                    match client.multipart_init(document_id, &init_req).await {
                        Ok(init_resp) => {
                            let deferred = run.take_deferred_init_action();
                            if !alive_tok.load(Ordering::Acquire)
                                || !run.is_current()
                                || deferred == PendingInitAction::Cancel
                            {
                                run.finish();
                                let abort_res = client
                                    .multipart_abort(document_id, init_resp.upload_id)
                                    .await;
                                if !alive_tok.load(Ordering::Acquire) {
                                    return;
                                }
                                if let Err(abort_err) = abort_res {
                                    if abort_err.requires_auth_redirect() {
                                        let _ = on_auth_err.try_run(abort_err);
                                        return;
                                    }
                                    myctx_ui::report_browser_error(
                                        Err::<(), _>(abort_err),
                                        "abort multipart upload",
                                    );
                                }
                                if deferred == PendingInitAction::Cancel {
                                    let _ = active_file_handle.try_set_value(None);
                                    let saved = list_stored_sessions_for_document(
                                        &current_uid,
                                        document_id,
                                    );
                                    let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                                }
                                return;
                            }
                            if init_resp.part_size_bytes == 0 || init_resp.total_parts == 0 {
                                fail_terminal(
                                    "Unexpected malformed response from upload initialization endpoint."
                                        .to_string(),
                                    None,
                                );
                                run.finish();
                                return;
                            }
                            let stored = StoredMultipartSession {
                                user_id: Some(current_uid.clone()),
                                replace_file_id: meta.replace_file_id,
                                replace_filename: meta.replace_filename.clone(),
                                is_secret: meta.is_secret,
                                description: meta.description.trim().to_string(),
                                upload_id: init_resp.upload_id,
                                document_id,
                                filename: meta.filename.clone(),
                                size: meta.size_bytes,
                                last_modified: meta.last_modified,
                                part_size_bytes: init_resp.part_size_bytes,
                                total_parts: init_resp.total_parts,
                            };
                            save_stored_session(stored.clone());
                            let saved =
                                list_stored_sessions_for_document(&current_uid, document_id);
                            next_part_number = 1;
                            let _ = set_upload_state.try_update(|s| {
                                s.active_session = Some(stored.clone());
                                s.next_part_number = 1;
                                s.uploaded_bytes = 0;
                                s.saved_sessions = saved;
                            });
                            if deferred == PendingInitAction::Pause
                                || run.abort_reason() == Some(UploadAbortReason::Pause)
                            {
                                enter_paused("Upload paused. Click Resume to continue.", None);
                                run.finish();
                                return;
                            }
                            stored
                        }
                        Err(err) => {
                            let deferred = run.take_deferred_init_action();
                            if !alive_tok.load(Ordering::Acquire)
                                || !run.is_current()
                                || deferred == PendingInitAction::Cancel
                            {
                                if alive_tok.load(Ordering::Acquire)
                                    && deferred == PendingInitAction::Cancel
                                {
                                    let _ = active_file_handle.try_set_value(None);
                                    let saved = list_stored_sessions_for_document(
                                        &current_uid,
                                        document_id,
                                    );
                                    let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                                }
                                run.finish();
                                return;
                            }
                            if err.requires_auth_redirect() {
                                run.finish();
                                let _ = on_auth_err.try_run(err);
                                return;
                            }
                            if deferred == PendingInitAction::Pause {
                                enter_paused(
                                    "Upload paused before initialization completed. Click Resume to retry.",
                                    Some(err.message),
                                );
                                run.finish();
                                return;
                            }
                            fail_terminal(err.message, None);
                            run.finish();
                            return;
                        }
                    }
                }
            };

            if run.abort_reason() == Some(UploadAbortReason::Pause) {
                enter_paused("Upload paused. Click Resume to continue.", None);
                run.finish();
                return;
            }

            let _ = set_upload_state.try_update(|s| {
                s.phase = UploadPhase::Uploading;
                s.pending_init_action = PendingInitAction::None;
                s.status_note = None;
            });

            while next_part_number <= active_session.total_parts {
                if !alive_tok.load(Ordering::Acquire) || !run.is_current() {
                    run.finish();
                    return;
                }
                if run.abort_reason() == Some(UploadAbortReason::Pause) {
                    enter_paused("Upload paused. Click Resume to continue.", None);
                    run.finish();
                    return;
                }

                let part_num = next_part_number;
                let (start, end) =
                    slice_part_range(meta.size_bytes, part_num, active_session.part_size_bytes);
                let Ok(chunk) = file.slice_with_f64_and_f64(start as f64, end as f64) else {
                    fail_terminal(
                        "Failed slicing file part for upload.".to_string(),
                        Some(active_session.upload_id),
                    );
                    run.finish();
                    return;
                };

                let mut attempt: u32 = 0;
                loop {
                    if !alive_tok.load(Ordering::Acquire) || !run.is_current() {
                        run.finish();
                        return;
                    }
                    if run.abort_reason() == Some(UploadAbortReason::Pause) {
                        enter_paused("Upload paused. Click Resume to continue.", None);
                        run.finish();
                        return;
                    }

                    match client
                        .multipart_part(document_id, active_session.upload_id, part_num, &chunk)
                        .signal(&run.signal)
                        .await
                    {
                        Ok(part_resp) => {
                            if !alive_tok.load(Ordering::Acquire) || !run.is_current() {
                                run.finish();
                                return;
                            }
                            next_part_number = part_resp.next_part_number;
                            let _ = set_upload_state.try_update(|s| {
                                s.next_part_number = next_part_number;
                                s.uploaded_bytes = part_resp.uploaded_bytes;
                                s.status_note = None;
                            });
                            break;
                        }
                        Err(err) => {
                            if err.aborted
                                || !alive_tok.load(Ordering::Acquire)
                                || !run.is_current()
                            {
                                if run.abort_reason() == Some(UploadAbortReason::Pause)
                                    && run.is_current()
                                {
                                    enter_paused("Upload paused. Click Resume to continue.", None);
                                }
                                run.finish();
                                return;
                            }
                            if err.requires_auth_redirect() {
                                run.finish();
                                let _ = on_auth_err.try_run(err);
                                return;
                            }
                            if err.status == 409
                                && err.code.as_deref() == Some("PART_ALREADY_UPLOADED")
                                && let Some(server_next) = err.next_part_number()
                            {
                                next_part_number = server_next;
                                let next_uploaded = u64::from(server_next.saturating_sub(1))
                                    .saturating_mul(active_session.part_size_bytes)
                                    .min(meta.size_bytes);
                                let _ = set_upload_state.try_update(|s| {
                                    s.next_part_number = next_part_number;
                                    s.uploaded_bytes = next_uploaded;
                                    s.status_note = None;
                                });
                                break;
                            }

                            if is_terminal_upload_http_status(err.status, err.code.as_deref())
                                || matches!(
                                    err.code.as_deref(),
                                    Some("GENERATION_REVOKED" | "UPLOAD_ABORTED")
                                )
                            {
                                fail_terminal(err.message, Some(active_session.upload_id));
                                run.finish();
                                return;
                            }

                            let lease_retry = is_lease_retry_code(err.status, err.code.as_deref())
                                || err.timed_out
                                || err.ambiguous;
                            let retryable = err.status == 0
                                || err.timed_out
                                || is_retryable_http_status(err.status)
                                || lease_retry;

                            if retryable && attempt < MAX_PART_RETRIES {
                                let delay = compute_retry_delay_ms(
                                    attempt,
                                    err.retry_after.as_deref(),
                                    js_sys::Math::random(),
                                );
                                attempt += 1;
                                let secs = delay.div_ceil(1000);
                                let kind_label = if err.timed_out {
                                    "Request timed out"
                                } else if err.status == 0 {
                                    "Network error"
                                } else {
                                    "Transient error"
                                };
                                let _ = set_upload_state.try_update(|s| {
                                    s.status_note = Some(format!(
                                        "{kind_label} on part {part_num} / {}; retrying in {secs}s (attempt {attempt}/{MAX_PART_RETRIES})...",
                                        active_session.total_parts
                                    ));
                                });
                                if !sleep_abortable(delay, &run.signal).await {
                                    if run.abort_reason() == Some(UploadAbortReason::Pause)
                                        && run.is_current()
                                    {
                                        enter_paused(
                                            "Upload paused. Click Resume to continue.",
                                            None,
                                        );
                                    }
                                    run.finish();
                                    return;
                                }
                                if lease_retry {
                                    match poll_status_until_idle(
                                        &client,
                                        document_id,
                                        active_session.upload_id,
                                        &run,
                                        set_upload_state,
                                    )
                                    .await
                                    {
                                        LeasePollOutcome::Idle(synced) => {
                                            if synced.next_part_number > part_num {
                                                next_part_number = synced.next_part_number;
                                                let _ = set_upload_state.try_update(|s| {
                                                    s.next_part_number = next_part_number;
                                                    s.uploaded_bytes = synced.uploaded_bytes;
                                                });
                                                break;
                                            }
                                        }
                                        LeasePollOutcome::Aborted => {
                                            if run.abort_reason() == Some(UploadAbortReason::Pause)
                                                && run.is_current()
                                            {
                                                enter_paused(
                                                    "Upload paused. Click Resume to continue.",
                                                    None,
                                                );
                                            }
                                            run.finish();
                                            return;
                                        }
                                        LeasePollOutcome::Unauthorized(auth_err) => {
                                            enter_paused(
                                                "Session expired. Re-verify sign-in, then resume upload.",
                                                Some(auth_err.message.clone()),
                                            );
                                            run.finish();
                                            let _ = on_auth_err.try_run(auth_err);
                                            return;
                                        }
                                        LeasePollOutcome::MissingSession(missing_err) => {
                                            fail_terminal(
                                                missing_err.message,
                                                Some(active_session.upload_id),
                                            );
                                            run.finish();
                                            return;
                                        }
                                        LeasePollOutcome::Transient => {
                                            if err.timed_out || err.ambiguous {
                                                enter_paused(
                                                    "Could not verify part status after an uncertain error. Click Resume to retry.",
                                                    Some(err.message),
                                                );
                                                run.finish();
                                                return;
                                            }
                                        }
                                    }
                                }
                                continue;
                            }

                            enter_paused(
                                "Paused after error. Click Resume to retry.",
                                Some(err.message),
                            );
                            run.finish();
                            return;
                        }
                    }
                }
            }

            let _ = set_upload_state.try_update(|s| {
                s.phase = UploadPhase::Completing;
                s.status_note = Some("Finalizing encrypted attachment...".to_string());
            });

            let mut complete_attempt: u32 = 0;
            loop {
                if !alive_tok.load(Ordering::Acquire) || !run.is_current() {
                    run.finish();
                    return;
                }
                if run.abort_reason() == Some(UploadAbortReason::Pause) {
                    enter_paused("Upload paused. Click Resume to finish.", None);
                    run.finish();
                    return;
                }

                match client
                    .multipart_complete(document_id, active_session.upload_id)
                    .signal(&run.signal)
                    .await
                {
                    Ok(completed) => {
                        let current = run.is_current();
                        run.finish();
                        if !alive_tok.load(Ordering::Acquire) || !current {
                            return;
                        }
                        remove_stored_session(active_session.upload_id);
                        let _ = active_file_handle.try_set_value(None);
                        let saved = list_stored_sessions_for_document(&current_uid, document_id);
                        let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                        let _ = on_flash.try_run(FlashMessage::ok(format!(
                            "Attached {}.",
                            completed.filename
                        )));
                        let _ = on_reload_doc.try_run(());
                        return;
                    }
                    Err(err) => {
                        if err.aborted || !alive_tok.load(Ordering::Acquire) || !run.is_current() {
                            if run.abort_reason() == Some(UploadAbortReason::Pause)
                                && run.is_current()
                            {
                                enter_paused("Upload paused. Click Resume to finish.", None);
                            }
                            run.finish();
                            return;
                        }
                        if err.requires_auth_redirect() {
                            run.finish();
                            let _ = on_auth_err.try_run(err);
                            return;
                        }
                        let retryable = err.status == 0
                            || err.timed_out
                            || is_retryable_http_status(err.status)
                            || is_lease_retry_code(err.status, err.code.as_deref());
                        if retryable && complete_attempt < MAX_PART_RETRIES {
                            let delay = compute_retry_delay_ms(
                                complete_attempt,
                                err.retry_after.as_deref(),
                                js_sys::Math::random(),
                            );
                            complete_attempt += 1;
                            let secs = delay.div_ceil(1000);
                            let _ = set_upload_state.try_update(|s| {
                                s.status_note = Some(format!(
                                    "Finalizing temporarily busy; retrying in {secs}s..."
                                ));
                            });
                            if !sleep_abortable(delay, &run.signal).await {
                                if run.abort_reason() == Some(UploadAbortReason::Pause)
                                    && run.is_current()
                                {
                                    enter_paused("Upload paused. Click Resume to finish.", None);
                                }
                                run.finish();
                                return;
                            }
                            continue;
                        }

                        if is_terminal_upload_http_status(err.status, err.code.as_deref())
                            || matches!(
                                err.code.as_deref(),
                                Some("GENERATION_REVOKED" | "UPLOAD_ABORTED")
                            )
                        {
                            fail_terminal(err.message, Some(active_session.upload_id));
                            run.finish();
                            return;
                        }

                        enter_paused(
                            "Finalization interrupted. Click Resume to retry completion.",
                            Some(err.message),
                        );
                        run.finish();
                        return;
                    }
                }
            }
        });
    }
}
