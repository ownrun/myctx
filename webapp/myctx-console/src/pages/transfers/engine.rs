use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::Ordering;

use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::transfers::UploadedFileView;
use myctx_types::{DocumentBody, RecordUuid, SpaceName, UploadFilename, UploadUuid, UserId};

use super::model::{
    ActiveFileMeta, ActiveUploadKind, PendingChoiceMeta, ReplaceTarget, UploadAbortReason,
    UploadUiState,
};
use super::run_tracker::{
    LeasePollOutcome, RunTrackerInner, abort_run, defer_init_action, poll_status_until_idle,
    run_seq, sleep_abortable, start_run,
};
use crate::api::transfers::upload::{
    AttachmentUploadMode, COMPLETION_ABORT_CONFLICT_WARNING, MAX_PART_RETRIES, PendingInitAction,
    SINGLE_SHOT_CANCEL_WARNING, StatusFailureAction, StoredMultipartSession, UploadPhase,
    UploadTarget, can_upload_attachment, classify_status_failure, compute_retry_delay,
    is_completion_abort_conflict, is_lease_retry_code, is_retryable_http_status,
    is_terminal_upload_http_status, list_stored_sessions_for_record, load_stored_sessions,
    remove_stored_session, resolve_attachment_upload_mode, resolve_resumable_session,
    save_stored_session, slice_part_range,
};
use crate::api::{ApiClientError, ConsoleApi};
use crate::components::{NewFileChoice, Place, PlaceChoice};
use crate::routes::FlashMessage;
use crate::ui::{AliveGuard, format_bytes};

fn done_message(target: &UploadTarget, file: &UploadedFileView) -> String {
    match target {
        UploadTarget::Replace { .. } => format!("Replaced {}.", file.filename),
        UploadTarget::New {
            attach_to: Some(_), ..
        } => format!("Attached {}.", file.filename),
        UploadTarget::New { .. } => {
            let place = Place {
                space: file.space.clone(),
                prefix: file.prefix.clone(),
            };
            format!("Uploaded {} to {place}.", file.filename)
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct UploadController {
    /// The document or file whose page this is. Missing for the list of files.
    pub page: Option<RecordUuid>,
    /// The document that a new file is attached to.
    pub document: Signal<Option<(RecordUuid, Place)>>,
    pub place: PlaceChoice,
    pub upload_mode: AttachmentUploadMode,
    pub can_write: Signal<bool>,
    pub api_store: StoredValue<ConsoleApi>,
    pub user_id: UserId,
    pub uploads_store: StoredValue<UploadCapabilitiesView>,
    pub alive: AliveGuard,
    pub upload_state: ReadSignal<UploadUiState>,
    pub set_upload_state: WriteSignal<UploadUiState>,
    pub pending_choice: ReadSignal<Option<PendingChoiceMeta>>,
    pub set_pending_choice: WriteSignal<Option<PendingChoiceMeta>>,
    /// What a new choice starts with. The files of a sensitive document are sensitive unless the person says no.
    pub sensitive_by_default: RwSignal<bool>,
    pub choice_sensitive: ReadSignal<bool>,
    pub set_choice_sensitive: WriteSignal<bool>,
    pub new_file: NewFileChoice,
    pub pending_file_handle: StoredValue<Option<web_sys::File>, LocalStorage>,
    pub active_file_handle: StoredValue<Option<web_sys::File>, LocalStorage>,
    pub(super) run_tracker: StoredValue<Rc<RefCell<RunTrackerInner>>, LocalStorage>,
    pub pending_replace_target: StoredValue<Option<ReplaceTarget>>,
    /// Shows the review of the last file again. Its fields keep what the person typed.
    review_again: Callback<()>,
    /// The same for the form that the running upload came from.
    reopen: StoredValue<Option<Callback<()>>>,
    /// The file that was uploaded last, to offer sharing it with the people of its document.
    pub uploaded: RwSignal<Option<UploadedFileView>>,
    pub on_reload_doc: Callback<()>,
    pub on_flash: Callback<FlashMessage>,
    pub on_auth_err: Callback<ApiClientError>,
}

pub(crate) struct UploadInputs {
    pub api_store: StoredValue<ConsoleApi>,
    pub alive: AliveGuard,
    pub page: Option<RecordUuid>,
    pub document: Signal<Option<(RecordUuid, Place)>>,
    pub home: SpaceName,
    pub user_id: UserId,
    pub can_write: Signal<bool>,
    pub uploads: UploadCapabilitiesView,
    pub on_upload_busy: Callback<bool>,
    pub on_reload_doc: Callback<()>,
    pub on_flash: Callback<FlashMessage>,
    pub on_auth_err: Callback<ApiClientError>,
}

impl UploadController {
    pub(crate) fn new(inputs: UploadInputs) -> Self {
        let UploadInputs {
            api_store,
            alive,
            page,
            document,
            home,
            user_id,
            can_write,
            uploads,
            on_upload_busy,
            on_reload_doc,
            on_flash,
            on_auth_err,
        } = inputs;
        let upload_mode = resolve_attachment_upload_mode(Some(&uploads));
        let uploads_store = StoredValue::new(uploads);
        let initial_saved = if upload_mode == AttachmentUploadMode::Multipart {
            list_stored_sessions_for_record(user_id, page)
        } else {
            Vec::new()
        };

        let (upload_state, set_upload_state) = signal(UploadUiState::idle(initial_saved));
        let (pending_choice, set_pending_choice) = signal(Option::<PendingChoiceMeta>::None);
        let (choice_sensitive, set_choice_sensitive) = signal(false);
        let pending_file_handle = StoredValue::new_local(Option::<web_sys::File>::None);
        let active_file_handle = StoredValue::new_local(Option::<web_sys::File>::None);
        let run_tracker = StoredValue::new_local(Rc::new(RefCell::new(RunTrackerInner::default())));
        let pending_replace_target = StoredValue::new(Option::<ReplaceTarget>::None);

        let review_again = Callback::new(move |()| {
            let Some(file) = upload_state.get_untracked().active_file else {
                return;
            };
            pending_file_handle.set_value(active_file_handle.get_value());
            set_pending_choice.set(Some(PendingChoiceMeta {
                filename: file.filename,
                size_bytes: file.size_bytes,
                replaces: None,
                resumes: None,
            }));
        });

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
            page,
            document,
            place: PlaceChoice::new(home),
            upload_mode,
            can_write,
            api_store,
            user_id,
            uploads_store,
            alive,
            upload_state,
            set_upload_state,
            pending_choice,
            set_pending_choice,
            sensitive_by_default: RwSignal::new(false),
            choice_sensitive,
            set_choice_sensitive,
            new_file: NewFileChoice::new(),
            pending_file_handle,
            active_file_handle,
            run_tracker,
            pending_replace_target,
            review_again,
            reopen: StoredValue::new(None),
            uploaded: RwSignal::new(None),
            on_reload_doc,
            on_flash,
            on_auth_err,
        }
    }

    pub(crate) fn is_single_shot(self) -> bool {
        self.upload_mode == AttachmentUploadMode::SingleShot
    }

    pub(crate) fn can_upload(self) -> bool {
        self.uploads_store
            .try_get_value()
            .is_some_and(|u| can_upload_attachment(self.can_write.get(), Some(&u)))
    }

    pub(crate) fn can_upload_untracked(self) -> bool {
        self.uploads_store
            .try_get_value()
            .is_some_and(|u| can_upload_attachment(self.can_write.get_untracked(), Some(&u)))
    }

    pub(crate) fn refresh_saved_sessions(self) {
        let saved = if self.upload_mode == AttachmentUploadMode::Multipart {
            list_stored_sessions_for_record(self.user_id, self.page)
        } else {
            Vec::new()
        };
        let _ = self
            .set_upload_state
            .try_update(|s| s.saved_sessions = saved);
    }

    pub(crate) fn stage_choice(
        self,
        file: web_sys::File,
        replace_target: Option<ReplaceTarget>,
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
                    "'{}' ({}) does not match '{}' ({}). Select the original file or dismiss.",
                    filename,
                    format_bytes(size_bytes),
                    saved.filename,
                    format_bytes(saved.size)
                )));
                return;
            }
            self.pending_file_handle.set_value(Some(file));
            self.set_choice_sensitive.set(saved.target.sensitive());
            let replaces = match &saved.target {
                UploadTarget::Replace { file_id, revision } => Some(ReplaceTarget {
                    id: *file_id,
                    filename: saved.replace_filename.clone().unwrap_or_default(),
                    revision: *revision,
                }),
                UploadTarget::New { .. } => None,
            };
            self.set_pending_choice.set(Some(PendingChoiceMeta {
                filename,
                size_bytes,
                replaces,
                resumes: Some(saved),
            }));
            return;
        }

        self.pending_file_handle.set_value(Some(file));
        self.set_choice_sensitive
            .set(self.sensitive_by_default.get_untracked());
        self.new_file.reset(filename.clone());
        self.place.reset(
            self.document
                .get_untracked()
                .as_ref()
                .map(|(_, place)| place),
        );
        self.set_pending_choice.set(Some(PendingChoiceMeta {
            filename,
            size_bytes,
            replaces: replace_target,
            resumes: None,
        }));
        self.set_upload_state.update(|s| {
            if s.phase == UploadPhase::Error {
                s.phase = UploadPhase::Idle;
                s.error_text = None;
                s.status_note = None;
            }
        });
    }

    pub(crate) fn confirm_choice(self) {
        let Some(choice) = self.pending_choice.get_untracked() else {
            return;
        };
        if self.upload_state.get_untracked().phase.is_busy() {
            return;
        }
        let sensitive = self.choice_sensitive.get_untracked();
        let replace_filename = choice.replaces.as_ref().map(|file| file.filename.clone());
        let (target, description) = match (&choice.resumes, choice.replaces) {
            (Some(saved), _) => (saved.target.clone(), saved.description.clone()),
            (None, Some(file)) => (
                UploadTarget::Replace {
                    file_id: file.id,
                    revision: file.revision,
                },
                String::new(),
            ),
            (None, None) => {
                let attach_to = self.document.get_untracked().map(|(id, _)| id);
                match self.new_target(attach_to, sensitive) {
                    Some(new) => new,
                    // The fields show what is wrong.
                    None => return,
                }
            }
        };
        let Some(file) = self.pending_file_handle.try_get_value().flatten() else {
            self.set_pending_choice.set(None);
            return;
        };
        self.pending_file_handle.set_value(None);
        self.set_pending_choice.set(None);
        // Nothing was typed for a replacement or a resumed upload.
        let typed = matches!(target, UploadTarget::New { .. }) && choice.resumes.is_none();
        let reopen = typed.then_some(self.review_again);
        self.start(
            file,
            target,
            replace_filename,
            description,
            choice.resumes,
            reopen,
        );
    }

    /// A new file as the person described it, and its description.
    pub(crate) fn new_target(
        self,
        attach_to: Option<RecordUuid>,
        sensitive: bool,
    ) -> Option<(UploadTarget, String)> {
        let (place, file) = untrack(|| {
            Some((
                self.place.chosen().ok()?,
                self.new_file.chosen(sensitive).ok()?,
            ))
        })?;
        let target = UploadTarget::New {
            filename: Some(file.name),
            space: place.space,
            prefix: place.prefix,
            attach_to,
            sensitive,
            details: file.details,
        };
        Some((target, file.description.as_ref().expose().to_owned()))
    }

    /// Whether the person can send what they typed about a new file.
    pub(crate) fn is_new_file_ready(self, sensitive: bool) -> bool {
        self.place.chosen().is_ok() && self.new_file.chosen(sensitive).is_ok()
    }

    /// The server refused to begin the upload, so the person can correct what they typed.
    fn refused(self) {
        if let Some(reopen) = self.reopen.try_get_value().flatten() {
            let _ = reopen.try_run(());
        }
    }

    /// Upload it in parts, or in one request if the server has no store for parts.
    pub(crate) fn start(
        self,
        file: web_sys::File,
        target: UploadTarget,
        replace_filename: Option<String>,
        description: String,
        resumes: Option<StoredMultipartSession>,
        reopen: Option<Callback<()>>,
    ) {
        self.reopen.set_value(reopen);
        let meta = ActiveFileMeta {
            filename: file.name(),
            size_bytes: file.size() as u64,
            last_modified: file.last_modified() as i64,
            mime_type: file.type_(),
            target,
            replace_filename,
            description,
        };
        match self.upload_mode {
            AttachmentUploadMode::Multipart => self.run_multipart(file, meta, resumes),
            AttachmentUploadMode::SingleShot => self.run_single_shot(file, meta),
            AttachmentUploadMode::None => {
                self.set_upload_state.update(|s| {
                    s.phase = UploadPhase::Error;
                    s.error_text = Some("Uploads are currently disabled.".to_string());
                });
            }
        }
    }

    pub(crate) fn pause_upload(self) {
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
            s.status_note = Some("Paused.".to_string());
        });
    }

    pub(crate) fn resume_upload(self) {
        let state = self.upload_state.get_untracked();
        let Some(meta) = state.active_file else {
            return;
        };
        let Some(file) = self.active_file_handle.try_get_value().flatten() else {
            return;
        };
        // The form can hold another file since the pause.
        self.reopen.set_value(None);
        self.run_multipart(file, meta, state.active_session);
    }

    pub(crate) fn cancel_upload(self) {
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

        let Some(tracker) = self.run_tracker.try_get_value() else {
            return;
        };
        let was_single_shot = abort_run(&tracker, UploadAbortReason::Cancel);
        let cancelled = run_seq(&tracker);
        let session_to_abort = st.active_session;
        self.active_file_handle.set_value(None);

        if let Some(session) = session_to_abort {
            if let Some(client) = self.api_store.try_get_value() {
                let Some(alive_tok) = self.alive.token() else {
                    return;
                };
                let uid = self.user_id;
                let page = self.page;
                let set_upload_state = self.set_upload_state;
                let on_auth_err = self.on_auth_err;
                let on_flash = self.on_flash;
                let on_reload_doc = self.on_reload_doc;
                set_upload_state.update(|s| {
                    s.status_note = Some("Cancelling upload on server...".to_string());
                });
                spawn_local(async move {
                    let res = client.multipart_abort(session.upload_id).await;
                    if !alive_tok.load(Ordering::Acquire) {
                        return;
                    }
                    // The page can show the next upload already.
                    let newer = run_seq(&tracker) != cancelled;
                    let set_idle = || {
                        remove_stored_session(session.upload_id);
                        if newer {
                            self.refresh_saved_sessions();
                            return;
                        }
                        let saved = list_stored_sessions_for_record(uid, page);
                        let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                    };
                    match res {
                        Ok(()) => set_idle(),
                        Err(err) => {
                            if err.requires_auth_redirect() {
                                let _ = on_auth_err.try_run(err);
                                return;
                            }
                            if is_completion_abort_conflict(err.status, err.code.as_deref()) {
                                set_idle();
                                let _ = on_flash
                                    .try_run(FlashMessage::err(COMPLETION_ABORT_CONFLICT_WARNING));
                                let _ = on_reload_doc.try_run(());
                                return;
                            }
                            if err.status == 404 || err.status == 410 {
                                set_idle();
                                return;
                            }
                            if newer {
                                let _ = on_flash.try_run(FlashMessage::err(err.message));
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
            list_stored_sessions_for_record(self.user_id, self.page)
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
            s.status_note =
                Some("Uploading... Cancelling may not undo a committed write.".to_string());
        });

        let active_file_handle = self.active_file_handle;
        let set_upload_state = self.set_upload_state;
        let on_flash = self.on_flash;
        let uploaded = self.uploaded;
        let on_reload_doc = self.on_reload_doc;
        let on_auth_err = self.on_auth_err;

        spawn_local(async move {
            let desc = meta.description.trim();
            let res = client
                .upload_file(meta.target.clone(), &file)
                .description((!desc.is_empty()).then_some(desc))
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
                    let _ =
                        on_flash.try_run(FlashMessage::ok(done_message(&meta.target, &completed)));
                    let _ = uploaded.try_set(Some(completed));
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
                    let note = err
                        .ambiguous
                        .then(|| "Could not confirm upload. Reload before retrying.".to_string());
                    let _ = set_upload_state.try_update(|s| {
                        s.phase = UploadPhase::Error;
                        s.error_text = Some(err.message);
                        s.status_note = note;
                    });
                    if !err.ambiguous {
                        self.refused();
                    }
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
        let current_uid = self.user_id;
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

        let page = self.page;
        let set_upload_state = self.set_upload_state;
        let active_file_handle = self.active_file_handle;
        let on_flash = self.on_flash;
        let uploaded = self.uploaded;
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
            let fail_terminal = |msg: String, clear_session: Option<UploadUuid>| {
                if let Some(uid) = clear_session {
                    remove_stored_session(uid);
                }
                let saved = list_stored_sessions_for_record(current_uid, page);
                let _ = set_upload_state.try_update(|s| {
                    s.phase = UploadPhase::Error;
                    s.pending_init_action = PendingInitAction::None;
                    s.active_session = None;
                    s.status_note = None;
                    s.error_text = Some(msg);
                    s.saved_sessions = saved;
                });
            };

            let identity = meta.identity(current_uid, page);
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
                    .multipart_status(existing.upload_id)
                    .signal(&run.signal)
                    .await
                {
                    Ok(st) => {
                        if !alive_tok.load(Ordering::Acquire) || !run.is_current() {
                            run.finish();
                            return;
                        }
                        if st.status
                            == myctx_console_api::transfers::MultipartUploadStatus::Published
                        {
                            run.finish();
                            remove_stored_session(existing.upload_id);
                            let _ = active_file_handle.try_set_value(None);
                            let saved = list_stored_sessions_for_record(current_uid, page);
                            let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                            let _ = on_flash
                                .try_run(FlashMessage::ok(format!("Uploaded {}.", meta.filename)));
                            let _ = on_reload_doc.try_run(());
                            return;
                        }
                        if matches!(
                            st.status,
                            myctx_console_api::transfers::MultipartUploadStatus::Open
                                | myctx_console_api::transfers::MultipartUploadStatus::Completing
                                | myctx_console_api::transfers::MultipartUploadStatus::ObjectCommitted
                        ) {
                            existing.part_size_bytes = st.part_size_bytes;
                            existing.total_parts = st.total_parts;
                            save_stored_session(existing.clone());
                            next_part_number = st.next_part_number;
                            let saved = list_stored_sessions_for_record(current_uid, page);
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
                                enter_paused("Paused.", None);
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
                                let abort_res = client.multipart_abort(existing.upload_id).await;
                                if !alive_tok.load(Ordering::Acquire) {
                                    run.finish();
                                    return;
                                }
                                match abort_res {
                                    Ok(()) => {
                                        remove_stored_session(existing.upload_id);
                                        let _ = active_file_handle.try_set_value(None);
                                        let saved =
                                            list_stored_sessions_for_record(current_uid, page);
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
                        enter_paused("Paused.", None);
                        run.finish();
                        return;
                    }
                    PendingInitAction::Cancel => {
                        if let Some(sess) = session.take() {
                            remove_stored_session(sess.upload_id);
                            let abort_res = client.multipart_abort(sess.upload_id).await;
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
                                crate::ui::report_browser_error(
                                    Err::<(), _>(abort_err),
                                    "abort multipart upload",
                                );
                            }
                        }
                        let _ = active_file_handle.try_set_value(None);
                        let saved = list_stored_sessions_for_record(current_uid, page);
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
                        s.status_note = Some("Starting upload...".to_string());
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
                        match DocumentBody::try_new(desc.into()) {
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
                    let init_req = meta.target.init_request(
                        filename,
                        meta.size_bytes,
                        description,
                        (!meta.mime_type.is_empty()).then(|| meta.mime_type.clone()),
                    );
                    // Do not abort multipart_init on user Pause/Cancel so we receive the server's
                    // upload_id and can either persist it (Pause) or cleanly DELETE it (Cancel)
                    // without orphaning open upload quota.
                    match client.multipart_init(&init_req).await {
                        Ok(init_resp) => {
                            let deferred = run.take_deferred_init_action();
                            if !alive_tok.load(Ordering::Acquire)
                                || !run.is_current()
                                || deferred == PendingInitAction::Cancel
                            {
                                run.finish();
                                let abort_res = client.multipart_abort(init_resp.upload_id).await;
                                if !alive_tok.load(Ordering::Acquire) {
                                    return;
                                }
                                if let Err(abort_err) = abort_res {
                                    if abort_err.requires_auth_redirect() {
                                        let _ = on_auth_err.try_run(abort_err);
                                        return;
                                    }
                                    crate::ui::report_browser_error(
                                        Err::<(), _>(abort_err),
                                        "abort multipart upload",
                                    );
                                }
                                if deferred == PendingInitAction::Cancel {
                                    let _ = active_file_handle.try_set_value(None);
                                    let saved = list_stored_sessions_for_record(current_uid, page);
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
                                user_id: Some(current_uid),
                                target: meta.target.clone(),
                                replace_filename: meta.replace_filename.clone(),
                                description: meta.description.trim().to_string(),
                                upload_id: init_resp.upload_id,
                                record_id: page,
                                filename: meta.filename.clone(),
                                size: meta.size_bytes,
                                last_modified: meta.last_modified,
                                part_size_bytes: init_resp.part_size_bytes,
                                total_parts: init_resp.total_parts,
                            };
                            save_stored_session(stored.clone());
                            let saved = list_stored_sessions_for_record(current_uid, page);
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
                                enter_paused("Paused.", None);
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
                                    let saved = list_stored_sessions_for_record(current_uid, page);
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
                            let ambiguous = err.ambiguous;
                            fail_terminal(err.message, None);
                            run.finish();
                            if !ambiguous {
                                self.refused();
                            }
                            return;
                        }
                    }
                }
            };

            if run.abort_reason() == Some(UploadAbortReason::Pause) {
                enter_paused("Paused.", None);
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
                    enter_paused("Paused.", None);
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
                        enter_paused("Paused.", None);
                        run.finish();
                        return;
                    }

                    match client
                        .multipart_part(active_session.upload_id, part_num, &chunk)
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
                                    enter_paused("Paused.", None);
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
                                let delay = compute_retry_delay(
                                    attempt,
                                    err.retry_after.as_deref(),
                                    js_sys::Math::random(),
                                );
                                attempt += 1;
                                let secs = delay.as_millis().div_ceil(1000);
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
                                        enter_paused("Paused.", None);
                                    }
                                    run.finish();
                                    return;
                                }
                                if lease_retry {
                                    match poll_status_until_idle(
                                        &client,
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
                                                enter_paused("Paused.", None);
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

                            enter_paused("Paused after error.", Some(err.message));
                            run.finish();
                            return;
                        }
                    }
                }
            }

            let _ = set_upload_state.try_update(|s| {
                s.phase = UploadPhase::Completing;
                s.status_note = Some("Finalizing...".to_string());
            });

            let mut complete_attempt: u32 = 0;
            loop {
                if !alive_tok.load(Ordering::Acquire) || !run.is_current() {
                    run.finish();
                    return;
                }
                if run.abort_reason() == Some(UploadAbortReason::Pause) {
                    enter_paused("Paused.", None);
                    run.finish();
                    return;
                }

                match client
                    .multipart_complete(active_session.upload_id, meta.target.attach_to())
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
                        let saved = list_stored_sessions_for_record(current_uid, page);
                        let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                        let _ = on_flash
                            .try_run(FlashMessage::ok(done_message(&meta.target, &completed)));
                        let _ = uploaded.try_set(Some(completed));
                        let _ = on_reload_doc.try_run(());
                        return;
                    }
                    Err(err) => {
                        if err.aborted || !alive_tok.load(Ordering::Acquire) || !run.is_current() {
                            if run.abort_reason() == Some(UploadAbortReason::Pause)
                                && run.is_current()
                            {
                                enter_paused("Paused.", None);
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
                            let delay = compute_retry_delay(
                                complete_attempt,
                                err.retry_after.as_deref(),
                                js_sys::Math::random(),
                            );
                            complete_attempt += 1;
                            let secs = delay.as_millis().div_ceil(1000);
                            let _ = set_upload_state.try_update(|s| {
                                s.status_note = Some(format!(
                                    "Finalizing temporarily busy; retrying in {secs}s..."
                                ));
                            });
                            if !sleep_abortable(delay, &run.signal).await {
                                if run.abort_reason() == Some(UploadAbortReason::Pause)
                                    && run.is_current()
                                {
                                    enter_paused("Paused.", None);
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

                        enter_paused("Finalization interrupted.", Some(err.message));
                        run.finish();
                        return;
                    }
                }
            }
        });
    }
}
