use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::upload::{
    AttachmentUploadMode, COMPLETION_ABORT_CONFLICT_WARNING, LeasePollErrorClass, MAX_PART_RETRIES,
    PendingInitAction, SINGLE_SHOT_CANCEL_WARNING, SessionIdentity, StatusFailureAction,
    StoredMultipartSession, UploadPhase, calculate_upload_progress, can_upload_attachment,
    classify_lease_poll_error, classify_status_failure, compute_retry_delay_ms,
    is_completion_abort_conflict, is_lease_retry_code, is_retryable_http_status,
    is_terminal_upload_http_status, list_stored_sessions_for_document, load_stored_sessions,
    remove_stored_session, resolve_attachment_upload_mode, resolve_resumable_session,
    save_stored_session, should_use_chunked_multipart, slice_part_range,
};
use myctx_http_client::{ApiClientError, ConsoleApi, build_file_download_url};
use myctx_types::{ShortDescription, UploadFilename};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter, Icon, IconName, IconSize,
    PreviewTarget, SecretFileOption, format_bytes, format_file_type_label, format_relative_past,
    middle_truncate_filename,
};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{
    ContentFileView, FileVersionsResponse, MultipartInitRequest, MultipartStatusResponse,
};
use uuid::Uuid;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use wasm_bindgen_futures::JsFuture;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveUploadKind {
    SingleShot,
    Multipart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadAbortReason {
    Pause,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingChoiceMeta {
    filename: String,
    size_bytes: u64,
    replace_file_id: Option<Uuid>,
    replace_filename: Option<String>,
    resuming_session_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveFileMeta {
    filename: String,
    size_bytes: u64,
    last_modified: i64,
    mime_type: String,
    replace_file_id: Option<Uuid>,
    replace_filename: Option<String>,
    is_secret: bool,
    description: String,
}

impl ActiveFileMeta {
    fn identity<'a>(&'a self, user_id: &'a str, document_id: Uuid) -> SessionIdentity<'a> {
        SessionIdentity {
            user_id,
            document_id,
            filename: &self.filename,
            size: self.size_bytes,
            last_modified: self.last_modified,
            replace_file_id: self.replace_file_id,
            is_secret: self.is_secret,
            description: &self.description,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UploadUiState {
    phase: UploadPhase,
    pending_init_action: PendingInitAction,
    active_file: Option<ActiveFileMeta>,
    active_session: Option<StoredMultipartSession>,
    uploaded_bytes: u64,
    next_part_number: u32,
    status_note: Option<String>,
    error_text: Option<String>,
    saved_sessions: Vec<StoredMultipartSession>,
}

impl UploadUiState {
    fn idle(saved_sessions: Vec<StoredMultipartSession>) -> Self {
        Self {
            phase: UploadPhase::Idle,
            pending_init_action: PendingInitAction::None,
            active_file: None,
            active_session: None,
            uploaded_bytes: 0,
            next_part_number: 1,
            status_note: None,
            error_text: None,
            saved_sessions,
        }
    }
}

struct ActiveRun {
    seq: u64,
    kind: ActiveUploadKind,
    controller: web_sys::AbortController,
    abort_reason: Rc<RefCell<Option<UploadAbortReason>>>,
    deferred_init_action: Rc<RefCell<PendingInitAction>>,
}

#[derive(Default)]
struct RunTrackerInner {
    seq: u64,
    active: Option<ActiveRun>,
}

#[derive(Clone)]
struct UploadRunHandle {
    seq: u64,
    signal: web_sys::AbortSignal,
    abort_reason: Rc<RefCell<Option<UploadAbortReason>>>,
    deferred_init_action: Rc<RefCell<PendingInitAction>>,
    tracker: Rc<RefCell<RunTrackerInner>>,
}

impl UploadRunHandle {
    fn is_current(&self) -> bool {
        self.tracker.borrow().seq == self.seq
    }

    fn abort_reason(&self) -> Option<UploadAbortReason> {
        *self.abort_reason.borrow()
    }

    fn take_deferred_init_action(&self) -> PendingInitAction {
        let mut slot = self.deferred_init_action.borrow_mut();
        let action = *slot;
        *slot = PendingInitAction::None;
        action
    }

    fn finish(&self) {
        let mut inner = self.tracker.borrow_mut();
        if inner.active.as_ref().is_some_and(|a| a.seq == self.seq) {
            inner.active = None;
        }
    }
}

fn start_run(
    tracker: &Rc<RefCell<RunTrackerInner>>,
    kind: ActiveUploadKind,
) -> Option<UploadRunHandle> {
    let controller = web_sys::AbortController::new().ok()?;
    let signal = controller.signal();
    let abort_reason = Rc::new(RefCell::new(None));
    let deferred_init_action = Rc::new(RefCell::new(PendingInitAction::None));
    let mut inner = tracker.borrow_mut();
    inner.seq = inner.seq.saturating_add(1);
    let seq = inner.seq;
    if let Some(prev) = inner.active.take() {
        *prev.abort_reason.borrow_mut() = Some(UploadAbortReason::Cancel);
        prev.controller.abort();
    }
    inner.active = Some(ActiveRun {
        seq,
        kind,
        controller,
        abort_reason: Rc::clone(&abort_reason),
        deferred_init_action: Rc::clone(&deferred_init_action),
    });
    Some(UploadRunHandle {
        seq,
        signal,
        abort_reason,
        deferred_init_action,
        tracker: Rc::clone(tracker),
    })
}

fn defer_init_action(tracker: &Rc<RefCell<RunTrackerInner>>, action: PendingInitAction) -> bool {
    let inner = tracker.borrow();
    if let Some(active) = inner.active.as_ref() {
        *active.deferred_init_action.borrow_mut() = action;
        true
    } else {
        false
    }
}

/// Abort the active upload run. Returns `true` when an in-flight single-shot upload was cancelled.
fn abort_run(tracker: &Rc<RefCell<RunTrackerInner>>, reason: UploadAbortReason) -> bool {
    let mut inner = tracker.borrow_mut();
    let was_single_shot = reason == UploadAbortReason::Cancel
        && inner
            .active
            .as_ref()
            .is_some_and(|a| a.kind == ActiveUploadKind::SingleShot);
    if reason == UploadAbortReason::Cancel {
        inner.seq = inner.seq.saturating_add(1);
    }
    if let Some(prev) = inner.active.take() {
        *prev.abort_reason.borrow_mut() = Some(reason);
        prev.controller.abort();
    }
    was_single_shot
}

type AbortCallbackSlot = Rc<RefCell<Option<Closure<dyn FnMut()>>>>;

async fn sleep_abortable(ms: u32, signal: &web_sys::AbortSignal) -> bool {
    if signal.aborted() {
        return false;
    }
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let sig_for_timer = signal.clone();
        let sig_for_abort = signal.clone();
        let abort_cb_slot: AbortCallbackSlot = Rc::new(RefCell::new(None));
        let timer_slot: Rc<RefCell<Option<TimeoutHandle>>> = Rc::new(RefCell::new(None));

        let resolve_timer = resolve.clone();
        let abort_cb_for_timer = Rc::clone(&abort_cb_slot);
        let timer_slot_for_timer = Rc::clone(&timer_slot);
        let Ok(handle) = set_timeout_with_handle(
            move || {
                *timer_slot_for_timer.borrow_mut() = None;
                if let Some(cb) = abort_cb_for_timer.borrow_mut().take() {
                    myctx_ui::report_browser_error(
                        sig_for_timer.remove_event_listener_with_callback(
                            "abort",
                            cb.as_ref().unchecked_ref(),
                        ),
                        "remove abort listener",
                    );
                }
                myctx_ui::report_browser_error(
                    resolve_timer.call0(&wasm_bindgen::JsValue::NULL),
                    "finish upload delay",
                );
            },
            Duration::from_millis(u64::from(ms)),
        ) else {
            // Never leave the promise unsettled if timer registration fails.
            myctx_ui::report_browser_error(
                resolve.call0(&wasm_bindgen::JsValue::NULL),
                "finish upload delay",
            );
            return;
        };
        *timer_slot.borrow_mut() = Some(handle);

        let abort_cb_for_abort = Rc::clone(&abort_cb_slot);
        let timer_slot_for_abort = Rc::clone(&timer_slot);
        let resolve_abort = resolve.clone();
        let on_abort = Closure::once(move || {
            if let Some(h) = timer_slot_for_abort.borrow_mut().take() {
                h.clear();
            }
            if let Some(cb) = abort_cb_for_abort.borrow_mut().take() {
                myctx_ui::report_browser_error(
                    sig_for_abort
                        .remove_event_listener_with_callback("abort", cb.as_ref().unchecked_ref()),
                    "remove abort listener",
                );
            }
            myctx_ui::report_browser_error(
                resolve_abort.call0(&wasm_bindgen::JsValue::NULL),
                "finish upload delay",
            );
        });
        if signal
            .add_event_listener_with_callback("abort", on_abort.as_ref().unchecked_ref())
            .is_ok()
        {
            *abort_cb_slot.borrow_mut() = Some(on_abort);
        } else {
            if let Some(h) = timer_slot.borrow_mut().take() {
                h.clear();
            }
            myctx_ui::report_browser_error(
                resolve.call0(&wasm_bindgen::JsValue::NULL),
                "finish upload delay",
            );
        }
    });
    myctx_ui::report_browser_error(JsFuture::from(promise).await, "finish upload delay");
    !signal.aborted()
}

enum LeasePollOutcome {
    Idle(MultipartStatusResponse),
    Aborted,
    Unauthorized(ApiClientError),
    MissingSession(ApiClientError),
    Transient,
}

async fn poll_status_until_idle(
    client: &ConsoleApi,
    document_id: Uuid,
    upload_id: Uuid,
    run: &UploadRunHandle,
    set_upload: WriteSignal<UploadUiState>,
) -> LeasePollOutcome {
    for poll in 0..6u32 {
        if !run.is_current() || run.abort_reason().is_some() {
            return LeasePollOutcome::Aborted;
        }
        match client
            .multipart_status(document_id, upload_id)
            .signal(&run.signal)
            .await
        {
            Ok(st) => {
                if !run.is_current() || run.abort_reason().is_some() {
                    return LeasePollOutcome::Aborted;
                }
                if st.in_flight_part.is_none() {
                    return LeasePollOutcome::Idle(st);
                }
                let _ = set_upload.try_update(|s| {
                    s.status_note =
                        Some("Waiting for previous part attempt to finish...".to_string());
                });
                let delay = compute_retry_delay_ms(poll, None, js_sys::Math::random());
                if !sleep_abortable(delay, &run.signal).await {
                    return LeasePollOutcome::Aborted;
                }
            }
            Err(err) => {
                if err.aborted || !run.is_current() || run.abort_reason().is_some() {
                    return LeasePollOutcome::Aborted;
                }
                match classify_lease_poll_error(err.status, err.reauth_url.is_some()) {
                    LeasePollErrorClass::Unauthorized => {
                        return LeasePollOutcome::Unauthorized(err);
                    }
                    LeasePollErrorClass::MissingSession => {
                        return LeasePollOutcome::MissingSession(err);
                    }
                    LeasePollErrorClass::Transient => {
                        let delay = compute_retry_delay_ms(
                            poll,
                            err.retry_after.as_deref(),
                            js_sys::Math::random(),
                        );
                        if !sleep_abortable(delay, &run.signal).await {
                            return LeasePollOutcome::Aborted;
                        }
                    }
                }
            }
        }
    }
    LeasePollOutcome::Transient
}

#[component]
pub fn AttachmentsPanel(
    api: ConsoleApi,
    document_id: Uuid,
    user_id: String,
    files: Signal<Vec<ContentFileView>>,
    highlight_file_id: Signal<Option<Uuid>>,
    can_write: bool,
    is_owner: bool,
    secrets_enabled: bool,
    can_access_vault: Signal<bool>,
    uploads: UploadCapabilitiesView,
    on_upload_busy: Callback<bool>,
    on_preview: Callback<PreviewTarget>,
    on_reload_doc: Callback<()>,
    on_flash: Callback<String>,
    on_auth_err: Callback<ApiClientError>,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let hist_gen = GenCounter::new();
    let api_store = StoredValue::new(api);

    // Scroll highlighted attachment match into view once rendered.
    Effect::new(move || {
        let Some(target_id) = highlight_file_id.get() else {
            return;
        };
        let _ = files.get();
        let dom_id = format!("attachment-row-{target_id}");
        myctx_ui::hooks::scroll_into_view_deferred(dom_id);
    });
    let user_id_store = StoredValue::new(user_id.clone());
    let uploads_store = StoredValue::new(uploads.clone());
    let upload_mode = resolve_attachment_upload_mode(Some(&uploads));
    let can_upload = move || {
        uploads_store
            .try_get_value()
            .is_some_and(|u| can_upload_attachment(can_write, can_access_vault.get(), Some(&u)))
    };
    let can_upload_untracked = move || {
        uploads_store.try_get_value().is_some_and(|u| {
            can_upload_attachment(can_write, can_access_vault.get_untracked(), Some(&u))
        })
    };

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

    let (drag_over, set_drag_over) = signal(false);
    let (busy_file, set_busy_file) = signal(Option::<Uuid>::None);
    let (open_history_file, set_open_history_file) = signal(Option::<Uuid>::None);
    let (file_history, set_file_history) =
        signal(Option::<Result<FileVersionsResponse, ApiClientError>>::None);
    let (loading_more_hist, set_loading_more_hist) = signal(false);

    Effect::new(move || {
        let _ = on_upload_busy.try_run(upload_state.get().phase.is_busy());
    });

    on_cleanup(move || {
        let _ = on_upload_busy.try_run(false);
        let was_single_shot = run_tracker
            .try_get_value()
            .is_some_and(|t| abort_run(&t, UploadAbortReason::Cancel));
        if was_single_shot {
            let _ = on_flash.try_run(SINGLE_SHOT_CANCEL_WARNING.to_string());
        }
    });

    let refresh_saved_sessions = move || {
        let saved = if upload_mode == AttachmentUploadMode::Multipart {
            user_id_store
                .try_get_value()
                .map(|uid| list_stored_sessions_for_document(&uid, document_id))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let _ = set_upload_state.try_update(|s| s.saved_sessions = saved);
    };

    let stage_choice = move |file: web_sys::File,
                             replace_target: Option<(Uuid, String, bool)>,
                             resume_target: Option<StoredMultipartSession>| {
        if !can_upload_untracked() || upload_state.get_untracked().phase.is_busy() {
            return;
        }
        let filename = file.name();
        if let Err(err) = UploadFilename::try_new(filename.clone()) {
            let _ = on_flash.try_run(format!("Rejected filename '{filename}': {err}"));
            return;
        }
        let size_bytes = file.size() as u64;
        let max_bytes = uploads_store
            .try_get_value()
            .map_or(0, |u| u.max_blob_bytes);
        if size_bytes == 0 {
            set_upload_state.update(|s| {
                s.phase = UploadPhase::Error;
                s.error_text = Some("Cannot upload an empty file.".to_string());
                s.status_note = None;
            });
            return;
        }
        if max_bytes > 0 && size_bytes > max_bytes {
            set_upload_state.update(|s| {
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
                let _ = on_flash.try_run(format!(
                    "Selected file '{}' ({}) does not match unfinished upload '{}' ({}). Choose the exact original file to resume, or dismiss the unfinished upload first.",
                    filename,
                    format_bytes(size_bytes),
                    saved.filename,
                    format_bytes(saved.size)
                ));
                return;
            }
            pending_file_handle.set_value(Some(file));
            set_choice_secret.set(saved.is_secret);
            set_choice_description.set(saved.description);
            set_pending_choice.set(Some(PendingChoiceMeta {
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
        pending_file_handle.set_value(Some(file));
        set_choice_secret.set(is_secret);
        set_choice_description.set(String::new());
        set_pending_choice.set(Some(PendingChoiceMeta {
            filename,
            size_bytes,
            replace_file_id,
            replace_filename,
            resuming_session_id: None,
        }));
        set_upload_state.update(|s| {
            if s.phase == UploadPhase::Error {
                s.phase = UploadPhase::Idle;
                s.error_text = None;
                s.status_note = None;
            }
        });
    };

    let run_single_shot = move |file: web_sys::File, meta: ActiveFileMeta| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some(tracker) = run_tracker.try_get_value() else {
            return;
        };
        let Some(run) = start_run(&tracker, ActiveUploadKind::SingleShot) else {
            let _ = on_flash.try_run("Failed to initialize upload controller.".to_string());
            return;
        };

        active_file_handle.set_value(Some(file.clone()));
        set_upload_state.update(|s| {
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
                    active_file_handle.set_value(None);
                    let _ = set_upload_state.try_update(|s| {
                        let saved = s.saved_sessions.clone();
                        *s = UploadUiState::idle(saved);
                    });
                    let _ = on_flash.try_run(format!("Attached {}.", completed.filename));
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.aborted {
                        return;
                    }
                    if err.is_unauthorized() || err.reauth_url.is_some() {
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
    };

    let run_multipart =
        move |file: web_sys::File,
              meta: ActiveFileMeta,
              manual_resume_session: Option<StoredMultipartSession>| {
            let Some(client) = api_store.try_get_value() else {
                return;
            };
            let Some(current_uid) = user_id_store.try_get_value() else {
                return;
            };
            let Some(caps) = uploads_store.try_get_value() else {
                return;
            };
            let Some(alive_tok) = alive.token() else {
                return;
            };
            let Some(tracker) = run_tracker.try_get_value() else {
                return;
            };
            let Some(run) = start_run(&tracker, ActiveUploadKind::Multipart) else {
                let _ = on_flash.try_run("Failed to initialize upload controller.".to_string());
                return;
            };

            // Atomically reset session and progress so a previous paused file's session can never
            // bleed into a newly selected file.
            active_file_handle.set_value(Some(file.clone()));
            set_upload_state.update(|s| {
                s.phase = UploadPhase::Initializing;
                s.pending_init_action = PendingInitAction::None;
                s.active_file = Some(meta.clone());
                s.active_session = None;
                s.uploaded_bytes = 0;
                s.next_part_number = 1;
                s.error_text = None;
                s.status_note = None;
            });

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
                                active_file_handle.set_value(None);
                                let saved =
                                    list_stored_sessions_for_document(&current_uid, document_id);
                                let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                                let _ = on_flash.try_run(format!("Uploaded {}.", meta.filename));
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
                                refresh_saved_sessions();
                            }
                        }
                        Err(err) => {
                            if err.aborted
                                || !alive_tok.load(Ordering::Acquire)
                                || !run.is_current()
                            {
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
                            if err.is_unauthorized() || err.reauth_url.is_some() {
                                run.finish();
                                let _ = on_auth_err.try_run(err);
                                return;
                            }
                            if err.status > 0
                                && classify_status_failure(err.status)
                                    == StatusFailureAction::Discard
                            {
                                remove_stored_session(existing.upload_id);
                                refresh_saved_sessions();
                            } else {
                                if run.take_deferred_init_action() == PendingInitAction::Cancel {
                                    match client
                                        .multipart_abort(document_id, existing.upload_id)
                                        .await
                                    {
                                        Ok(()) => {
                                            remove_stored_session(existing.upload_id);
                                            active_file_handle.set_value(None);
                                            let saved = list_stored_sessions_for_document(
                                                &current_uid,
                                                document_id,
                                            );
                                            let _ = set_upload_state
                                                .try_set(UploadUiState::idle(saved));
                                            run.finish();
                                            return;
                                        }
                                        Err(abort_err) => {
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
                                myctx_ui::report_browser_error(
                                    client.multipart_abort(document_id, sess.upload_id).await,
                                    "abort multipart upload",
                                );
                            }
                            active_file_handle.set_value(None);
                            let saved =
                                list_stored_sessions_for_document(&current_uid, document_id);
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
                                    myctx_ui::report_browser_error(
                                        client
                                            .multipart_abort(document_id, init_resp.upload_id)
                                            .await,
                                        "abort multipart upload",
                                    );
                                    if alive_tok.load(Ordering::Acquire)
                                        && deferred == PendingInitAction::Cancel
                                    {
                                        active_file_handle.set_value(None);
                                        let saved = list_stored_sessions_for_document(
                                            &current_uid,
                                            document_id,
                                        );
                                        let _ =
                                            set_upload_state.try_set(UploadUiState::idle(saved));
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
                                        active_file_handle.set_value(None);
                                        let saved = list_stored_sessions_for_document(
                                            &current_uid,
                                            document_id,
                                        );
                                        let _ =
                                            set_upload_state.try_set(UploadUiState::idle(saved));
                                    }
                                    run.finish();
                                    return;
                                }
                                if err.is_unauthorized() || err.reauth_url.is_some() {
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
                                        enter_paused(
                                            "Upload paused. Click Resume to continue.",
                                            None,
                                        );
                                    }
                                    run.finish();
                                    return;
                                }
                                if err.is_unauthorized() || err.reauth_url.is_some() {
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

                                let lease_retry =
                                    is_lease_retry_code(err.status, err.code.as_deref())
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
                                                if run.abort_reason()
                                                    == Some(UploadAbortReason::Pause)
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
                            active_file_handle.set_value(None);
                            let saved =
                                list_stored_sessions_for_document(&current_uid, document_id);
                            let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                            let _ = on_flash.try_run(format!("Attached {}.", completed.filename));
                            let _ = on_reload_doc.try_run(());
                            return;
                        }
                        Err(err) => {
                            if err.aborted
                                || !alive_tok.load(Ordering::Acquire)
                                || !run.is_current()
                            {
                                if run.abort_reason() == Some(UploadAbortReason::Pause)
                                    && run.is_current()
                                {
                                    enter_paused("Upload paused. Click Resume to finish.", None);
                                }
                                run.finish();
                                return;
                            }
                            if err.is_unauthorized() || err.reauth_url.is_some() {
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
                                        enter_paused(
                                            "Upload paused. Click Resume to finish.",
                                            None,
                                        );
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
        };

    let confirm_choice = move |_| {
        let Some(choice) = pending_choice.get_untracked() else {
            return;
        };
        if upload_state.get_untracked().phase.is_busy() {
            return;
        }
        let is_secret = choice_secret.get_untracked();
        let description = choice_description.get_untracked();
        if choice.resuming_session_id.is_none() {
            let trimmed_desc = description.trim();
            if !trimmed_desc.is_empty()
                && let Err(err) = ShortDescription::try_truncated(trimmed_desc)
            {
                let _ = on_flash.try_run(format!("Invalid file description: {err}"));
                return;
            }
        }
        let Some(file) = pending_file_handle.try_get_value().flatten() else {
            set_pending_choice.set(None);
            return;
        };
        pending_file_handle.set_value(None);
        set_pending_choice.set(None);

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
        match upload_mode {
            AttachmentUploadMode::Multipart => run_multipart(file, meta, explicit_session),
            AttachmentUploadMode::SingleShot => run_single_shot(file, meta),
            AttachmentUploadMode::None => {
                set_upload_state.update(|s| {
                    s.phase = UploadPhase::Error;
                    s.error_text = Some("Attachment uploads are currently disabled.".to_string());
                });
            }
        }
    };

    let pause_upload = move |_| {
        let st = upload_state.get_untracked();
        if !st
            .phase
            .can_pause(upload_mode == AttachmentUploadMode::SingleShot)
        {
            return;
        }
        if st.phase == UploadPhase::Initializing {
            if let Some(tracker) = run_tracker.try_get_value() {
                defer_init_action(&tracker, PendingInitAction::Pause);
            }
            set_upload_state.update(|s| {
                s.pending_init_action = PendingInitAction::Pause;
                s.status_note = Some("Pausing once initialization completes...".to_string());
            });
            return;
        }
        if let Some(tracker) = run_tracker.try_get_value() {
            abort_run(&tracker, UploadAbortReason::Pause);
        }
        set_upload_state.update(|s| {
            s.phase = UploadPhase::Paused;
            s.status_note = Some("Upload paused. Click Resume to continue.".to_string());
        });
    };

    let resume_upload = move |_| {
        let state = upload_state.get_untracked();
        let Some(meta) = state.active_file else {
            return;
        };
        let Some(file) = active_file_handle.try_get_value().flatten() else {
            return;
        };
        run_multipart(file, meta, state.active_session);
    };

    let cancel_upload = move |_| {
        let st = upload_state.get_untracked();
        if !st.phase.can_cancel() {
            return;
        }
        if st.phase == UploadPhase::Initializing {
            if let Some(tracker) = run_tracker.try_get_value() {
                defer_init_action(&tracker, PendingInitAction::Cancel);
            }
            set_upload_state.update(|s| {
                s.pending_init_action = PendingInitAction::Cancel;
                s.status_note = Some("Cancelling once initialization settles...".to_string());
            });
            return;
        }

        let was_single_shot = run_tracker
            .try_get_value()
            .is_some_and(|t| abort_run(&t, UploadAbortReason::Cancel));
        let session_to_abort = st.active_session;
        active_file_handle.set_value(None);

        if let Some(session) = session_to_abort {
            if let Some(client) = api_store.try_get_value() {
                let Some(alive_tok) = alive.token() else {
                    return;
                };
                let uid = user_id_store.try_get_value().unwrap_or_default();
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
                            if err.is_unauthorized() || err.reauth_url.is_some() {
                                let _ = on_auth_err.try_run(err);
                                return;
                            }
                            if is_completion_abort_conflict(err.status, err.code.as_deref()) {
                                remove_stored_session(session.upload_id);
                                let saved = list_stored_sessions_for_document(&uid, document_id);
                                let _ = set_upload_state.try_set(UploadUiState::idle(saved));
                                let _ =
                                    on_flash.try_run(COMPLETION_ABORT_CONFLICT_WARNING.to_string());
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

        let saved = if upload_mode == AttachmentUploadMode::Multipart {
            user_id_store
                .try_get_value()
                .map(|uid| list_stored_sessions_for_document(&uid, document_id))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        set_upload_state.set(UploadUiState::idle(saved));
        if was_single_shot {
            let _ = on_flash.try_run(SINGLE_SHOT_CANCEL_WARNING.to_string());
        }
    };

    let load_file_history = move |file_id: Uuid, before: Option<i32>, append: bool| {
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((req_gen, gen_arc)) = hist_gen.next_token() else {
            return;
        };
        if append {
            set_loading_more_hist.set(true);
        } else {
            set_open_history_file.set(Some(file_id));
            set_file_history.set(None);
        }
        spawn_local(async move {
            let res = client.file_versions(file_id, before).await;
            if !alive_tok.load(Ordering::Acquire) || gen_arc.load(Ordering::Acquire) != req_gen {
                return;
            }
            match res {
                Ok(mut resp) => {
                    if append {
                        let _ = set_file_history.try_update(|slot| {
                            if let Some(Ok(existing)) = slot.as_mut() {
                                existing.versions.append(&mut resp.versions);
                                existing.more = resp.more;
                            } else {
                                *slot = Some(Ok(resp));
                            }
                        });
                    } else {
                        let _ = set_file_history.try_set(Some(Ok(resp)));
                    }
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else if append {
                        let _ = on_flash.try_run(err.message);
                    } else {
                        let _ = set_file_history.try_set(Some(Err(err)));
                    }
                }
            }
            let _ = set_loading_more_hist.try_set(false);
        });
    };

    let toggle_history = move |file_id: Uuid| {
        if open_history_file.get_untracked() == Some(file_id) {
            hist_gen.bump();
            set_open_history_file.set(None);
            set_file_history.set(None);
            return;
        }
        load_file_history(file_id, None, false);
    };

    let is_single_shot = upload_mode == AttachmentUploadMode::SingleShot;
    let (file_filter, set_file_filter) = signal(String::new());
    let (file_kind_filter, set_file_kind_filter) = signal("all");
    let upload_input_ref = NodeRef::<leptos::html::Input>::new();
    let pending_replace_target = StoredValue::new(Option::<(Uuid, String, bool)>::None);
    let (file_approvals, set_file_approvals) = signal(Vec::<SecretApprovalView>::new());
    let (confirm_protect, set_confirm_protect) = signal(Option::<(Uuid, String, bool)>::None);
    let (confirm_restore_file, set_confirm_restore_file) =
        signal(Option::<(Uuid, Uuid, i32, String)>::None);

    // Fetch document secret approvals so secret files can display approved agent access badges
    // (for any user with vault access, not only owners).
    Effect::new(move || {
        if !secrets_enabled || !can_access_vault.get() {
            return;
        }
        let has_secret_file = files.get().iter().any(|f| f.is_secret);
        if !has_secret_file {
            set_file_approvals.set(Vec::new());
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        spawn_local(async move {
            match client.secret_approvals(Some(document_id)).await {
                Ok(list) if alive_tok.load(Ordering::Acquire) => {
                    let _ = set_file_approvals.try_set(list);
                }
                res => myctx_ui::report_browser_error(res, "load secret approvals"),
            }
        });
    });

    let file_agents_map = Memo::new(move |_| {
        let mut map: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
        file_approvals.get().into_iter().for_each(|row| {
            let Some(fid) = row.file_id else {
                return;
            };
            if !matches!(
                row.decision,
                ApprovalDecision::Always | ApprovalDecision::Once
            ) {
                return;
            }
            let name = row
                .custom_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| row.default_name.as_deref().filter(|s| !s.trim().is_empty()))
                .or_else(|| {
                    row.reported_name
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                })
                .unwrap_or(&row.client_id)
                .to_string();
            let list = map.entry(fid).or_default();
            if !list.contains(&name) {
                list.push(name);
            }
        });
        map
    });

    let execute_protect_toggle = Callback::new(move |()| {
        let Some((fid, _, was_secret)) = confirm_protect.get_untracked() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_busy_file.set(Some(fid));
        spawn_local(async move {
            let res = client.set_file_protection(fid, !was_secret).await;
            if !alive_tok.load(Ordering::Acquire) {
                myctx_ui::report_browser_error(res, "change file protection");
                return;
            }
            let _ = set_confirm_protect.try_set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run(if was_secret {
                        "Removed secret protection from file.".to_string()
                    } else {
                        "Marked file as secret.".to_string()
                    });
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
            let _ = set_busy_file.try_set(None);
        });
    });

    let execute_restore_file_version = Callback::new(move |()| {
        let Some((root_fid, src_id, rev_num, _)) = confirm_restore_file.get_untracked() else {
            return;
        };
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        set_busy_file.set(Some(root_fid));
        spawn_local(async move {
            let res = client.restore_file_version(root_fid, src_id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            let _ = set_confirm_restore_file.try_set(None);
            let _ = set_busy_file.try_set(None);
            match res {
                Ok(_) => {
                    let _ = on_flash.try_run(format!("Restored file revision rev {rev_num}."));
                    let _ = set_open_history_file.try_set(None);
                    let _ = on_reload_doc.try_run(());
                }
                Err(err) => {
                    if err.is_unauthorized() || err.reauth_url.is_some() {
                        let _ = on_auth_err.try_run(err);
                    } else {
                        let _ = on_flash.try_run(err.message);
                    }
                }
            }
        });
    });

    let protect_modal_spec = Signal::derive(move || {
        confirm_protect.get().map(|(_, fname, was_secret)| {
            if was_secret {
                ConfirmDialogSpec {
                    title: format!("Remove secret protection from {fname}?"),
                    body: "Agents with file access will be able to read and download this file without asking for approval.".to_string(),
                    confirm_label: "Unprotect file".to_string(),
                    danger: true,
                }
            } else {
                ConfirmDialogSpec {
                    title: format!("Mark {fname} as secret?"),
                    body: "Agents will require explicit per-file approval before reading or downloading this file.".to_string(),
                    confirm_label: "Make secret".to_string(),
                    danger: false,
                }
            }
        })
    });

    let restore_modal_spec = Signal::derive(move || {
        confirm_restore_file.get().map(|(_, _, rev, fname)| ConfirmDialogSpec {
            title: format!("Restore {fname} to rev {rev}?"),
            body: format!(
                "This creates a new revision matching rev {rev} while preserving prior versions in history."
            ),
            confirm_label: format!("Restore rev {rev}"),
            danger: false,
        })
    });

    let max_upload_label =
        (uploads.max_blob_bytes > 0).then(|| format_bytes(uploads.max_blob_bytes));
    let max_upload_label_empty = max_upload_label.clone();
    let drag_depth = StoredValue::new(0i32);

    view! {
        <section
            class="files-view"
            class:files-view-dragging=move || drag_over.get()
            aria-label="Attached files"
            on:dragenter=move |ev: ev::DragEvent| {
                if !can_upload() {
                    return;
                }
                let has_files = ev
                    .data_transfer()
                    .is_some_and(|dt| dt.types().iter().any(|t| t.as_string().as_deref() == Some("Files")));
                if has_files {
                    ev.prevent_default();
                    let next = drag_depth.get_value() + 1;
                    drag_depth.set_value(next);
                    set_drag_over.set(true);
                }
            }
            on:dragover=move |ev: ev::DragEvent| {
                if !can_upload() {
                    return;
                }
                if let Some(dt) = ev.data_transfer() {
                    let has_files = dt.types().iter().any(|t| t.as_string().as_deref() == Some("Files"));
                    if has_files {
                        ev.prevent_default();
                        dt.set_drop_effect("copy");
                        set_drag_over.set(true);
                    }
                }
            }
            on:dragleave=move |_| {
                let next = (drag_depth.get_value() - 1).max(0);
                drag_depth.set_value(next);
                if next == 0 {
                    set_drag_over.set(false);
                }
            }
            on:drop=move |ev: ev::DragEvent| {
                drag_depth.set_value(0);
                set_drag_over.set(false);
                if can_upload()
                    && let Some(dt) = ev.data_transfer()
                    && let Some(list) = dt.files()
                    && let Some(file) = list.get(0)
                {
                    ev.prevent_default();
                    stage_choice(file, None, None);
                }
            }
        >
            <div class="files-view-head">
                <div class="files-view-title-group">
                    <h2>"Attached files"</h2>
                    {move || {
                        let list = files.get();
                        if list.is_empty() {
                            return None;
                        }
                        let total_bytes: u64 = list.iter().filter_map(|f| f.size_bytes).sum();
                        let count = list.len();
                        Some(view! {
                            <span class="files-view-count tabular">
                                {format!("{count} \u{00B7} {}", format_bytes(total_bytes))}
                            </span>
                        })
                    }}
                </div>

                <Show when=can_upload>
                    <button
                        type="button"
                        class="btn btn-primary btn-sm"
                        disabled=move || upload_state.get().phase.is_busy()
                        on:click=move |_| {
                            pending_replace_target.set_value(None);
                            if let Some(el) = upload_input_ref.get_untracked() {
                                el.click();
                            }
                        }
                    >
                        <Icon name=IconName::Upload size=IconSize::Sm />
                        <span>
                            {move || {
                                let st = upload_state.get();
                                if !st.phase.is_busy() {
                                    "Upload file".to_string()
                                } else if let (Some(sess), Some(f)) =
                                    (&st.active_session, &st.active_file)
                                {
                                    let p = calculate_upload_progress(
                                        st.uploaded_bytes,
                                        f.size_bytes,
                                        st.next_part_number,
                                        sess.total_parts,
                                    );
                                    format!("Uploading {}%...", p.percent)
                                } else {
                                    "Uploading...".to_string()
                                }
                            }}
                        </span>
                    </button>
                </Show>
            </div>

            <Show when=can_upload>
                <div class="upload-toolbar upload-toolbar-hidden">
                    <input
                        node_ref=upload_input_ref
                        type="file"
                        class="u-hidden"
                        aria-label="Choose file to attach"
                        disabled=move || upload_state.get().phase.is_busy()
                        on:change=move |ev: ev::Event| {
                            if let Some(target) = ev.target()
                                && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                && let Some(list) = input.files()
                                && let Some(file) = list.get(0)
                            {
                                let replace_tgt = pending_replace_target.get_value();
                                pending_replace_target.set_value(None);
                                stage_choice(file, replace_tgt, None);
                                input.set_value("");
                            }
                        }
                    />
                </div>
            </Show>

            <Show when=move || can_upload() && !files.get().is_empty()>
                <button
                    type="button"
                    class="files-inline-drop"
                    class:files-inline-drop-active=move || drag_over.get()
                    disabled=move || upload_state.get().phase.is_busy()
                    on:click=move |_| {
                        pending_replace_target.set_value(None);
                        if let Some(el) = upload_input_ref.get_untracked() {
                            el.click();
                        }
                    }
                >
                    <Icon name=IconName::Upload size=IconSize::Sm />
                    <span>
                        {move || if drag_over.get() {
                            "Drop file to review and attach"
                        } else {
                            "Drop a file here or click to attach"
                        }}
                    </span>
                    {max_upload_label.clone().map(|lbl| view! {
                        <span class="files-inline-drop-limit tabular">{format!("Up to {lbl}")}</span>
                    })}
                </button>
            </Show>

            {move || {
                if let Some(choice) = pending_choice.get() {
                    let is_replace = choice.replace_file_id.is_some();
                    let is_resuming = choice.resuming_session_id.is_some();
                    return view! {
                        <section class="upload-panel" aria-label="Review upload">
                            {if let Some(old_name) = choice.replace_filename.clone() {
                                view! {
                                    <div>
                                        <strong class="mono-wrap">
                                            {format!(
                                                "{}Replace {old_name} with {}?",
                                                if is_resuming { "Resume: " } else { "" },
                                                choice.filename
                                            )}
                                        </strong>
                                        <div class="muted u-mt-4">
                                            {move || if choice_secret.get() {
                                                "This file stays secret. Agents will need fresh approval."
                                            } else {
                                                "This file stays ordinary. Agents with file access can download it without asking."
                                            }}
                                        </div>
                                    </div>
                                }.into_any()
                            } else {
                                view! {
                                    <div>
                                        <strong class="mono-wrap">{choice.filename.clone()}</strong>
                                        <span class="muted u-ml-8">
                                            {format_bytes(choice.size_bytes)}
                                        </span>
                                        {is_resuming.then(|| view! {
                                            <span class="badge u-ml-6">"Resuming saved upload"</span>
                                        })}
                                        <Show when=move || choice_secret.get()>
                                            <span class="badge badge-warn u-ml-6">"Secret"</span>
                                        </Show>
                                        <div class="u-flex u-gap-10 u-items-center u-flex-wrap u-mt-8">
                                            <input
                                                type="text"
                                                placeholder="Optional file description..."
                                                class="u-min-w-240"
                                                disabled=is_resuming
                                                prop:value=move || choice_description.get()
                                                on:input=move |ev| {
                                                    set_choice_description.set(event_target_value(&ev));
                                                }
                                            />
                                            {secrets_enabled.then(|| view! {
                                                <SecretFileOption
                                                    checked=choice_secret
                                                    disabled=Signal::derive(move || is_resuming || upload_state.get().phase.is_busy())
                                                    on_change=Callback::new(move |val| set_choice_secret.set(val))
                                                />
                                            })}
                                        </div>
                                    </div>
                                }.into_any()
                            }}
                            <div class="upload-actions">
                                <button
                                    type="button"
                                    class="btn btn-primary btn-sm"
                                    on:click=confirm_choice
                                >
                                    {move || if is_resuming {
                                        "Resume upload"
                                    } else if is_replace {
                                        "Replace file"
                                    } else if choice_secret.get() {
                                        "Upload secret file"
                                    } else {
                                        "Confirm upload"
                                    }}
                                </button>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| {
                                        pending_file_handle.set_value(None);
                                        set_pending_choice.set(None);
                                    }
                                >
                                    "Cancel"
                                </button>
                            </div>
                        </section>
                    }.into_any();
                }

                let st = upload_state.get();
                if !is_single_shot && can_upload() && st.phase == UploadPhase::Idle && !st.saved_sessions.is_empty() {
                    return view! {
                        <div class="upload-resume-list">
                            {st.saved_sessions.into_iter().map(|saved| {
                                let uid = saved.upload_id;
                                let saved_for_resume = saved.clone();
                                let replace_label = saved.replace_filename.clone().or_else(|| {
                                    saved.replace_file_id.map(|_| "existing file".to_string())
                                });
                                view! {
                                    <div class="upload-resume-hint">
                                        <div>
                                            <span>
                                                "Unfinished upload: "
                                                <strong class="mono-wrap">{saved.filename}</strong>
                                                {format!(" ({})", format_bytes(saved.size))}
                                            </span>
                                            {saved.is_secret.then(|| view! {
                                                <span class="badge badge-warn u-ml-6">"Secret"</span>
                                            })}
                                            {replace_label.map(|r| view! {
                                                <span class="badge u-ml-6">{format!("Replaces {r}")}</span>
                                            })}
                                            {(!saved.description.trim().is_empty()).then(|| view! {
                                                <div class="muted u-mt-2">
                                                    {format!("Description: {}", saved.description)}
                                                </div>
                                            })}
                                        </div>
                                        <div class="upload-actions">
                                            <label class="btn btn-primary btn-sm">
                                                <span>"Resume..."</span>
                                                <input
                                                    type="file"
                                                    class="u-hidden"
                                                    on:change=move |ev: ev::Event| {
                                                        if let Some(target) = ev.target()
                                                            && let Ok(input) = target.dyn_into::<web_sys::HtmlInputElement>()
                                                            && let Some(list) = input.files()
                                                            && let Some(file) = list.get(0)
                                                        {
                                                            stage_choice(
                                                                file,
                                                                None,
                                                                Some(saved_for_resume.clone()),
                                                            );
                                                            input.set_value("");
                                                        }
                                                    }
                                                />
                                            </label>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                on:click=move |_| {
                                                    remove_stored_session(uid);
                                                    refresh_saved_sessions();
                                                }
                                            >
                                                "Dismiss"
                                            </button>
                                        </div>
                                    </div>
                                }
                            }).collect_view()}
                        </div>
                    }.into_any();
                }

                ().into_any()
            }}

            {move || {
                let st = upload_state.get();
                if st.phase == UploadPhase::Idle {
                    return ().into_any();
                }
                let progress = match (&st.active_session, &st.active_file) {
                    (Some(sess), Some(f)) => Some(calculate_upload_progress(
                        st.uploaded_bytes,
                        f.size_bytes,
                        st.next_part_number,
                        sess.total_parts,
                    )),
                    _ => None,
                };
                let title = st
                    .active_file
                    .as_ref()
                    .map(|f| f.filename.clone())
                    .or_else(|| st.active_session.as_ref().map(|s| s.filename.clone()))
                    .unwrap_or_else(|| "Upload".to_string());
                let size_only = st.active_file.as_ref().map(|f| format_bytes(f.size_bytes));
                let can_pause = st.phase.can_pause(is_single_shot)
                    && st.pending_init_action == PendingInitAction::None;
                let can_resume = !is_single_shot
                    && st.phase == UploadPhase::Paused
                    && st.active_file.is_some();
                let can_cancel = st.phase.can_cancel()
                    && st.pending_init_action != PendingInitAction::Cancel;
                let cancel_label = if st.phase == UploadPhase::Error {
                    "Dismiss"
                } else {
                    "Cancel"
                };

                view! {
                    <div class="upload-panel" role="status" aria-live="polite">
                        <div class="upload-panel-head">
                            <div class="upload-panel-file">
                                <strong class="mono">{title}</strong>
                                {if let Some(p) = progress {
                                    view! {
                                        <span class="upload-meta">
                                            {format!(
                                                "{}% - {} / {} - Part {} / {}",
                                                p.percent,
                                                format_bytes(p.uploaded_bytes),
                                                format_bytes(p.total_bytes),
                                                p.current_part,
                                                p.total_parts
                                            )}
                                        </span>
                                    }.into_any()
                                } else if let Some(sz) = size_only {
                                    view! { <span class="upload-meta">{sz}</span> }.into_any()
                                } else {
                                    view! { <span></span> }.into_any()
                                }}
                            </div>

                            <div class="pill-group">
                                {can_pause.then(|| view! {
                                    <button type="button" class="btn btn-sm" on:click=pause_upload>
                                        "Pause"
                                    </button>
                                })}
                                {can_resume.then(|| view! {
                                    <button
                                        type="button"
                                        class="btn btn-primary btn-sm"
                                        on:click=resume_upload
                                    >
                                        "Resume"
                                    </button>
                                })}
                                {can_cancel.then(|| view! {
                                    <button type="button" class="btn btn-sm" on:click=cancel_upload>
                                        {cancel_label}
                                    </button>
                                })}
                            </div>
                        </div>

                        {if let Some(p) = progress {
                            view! {
                                <progress
                                    class="upload-progress-bar"
                                    value=p.percent.to_string()
                                    max="100"
                                    aria-label="File upload progress"
                                ></progress>
                            }.into_any()
                        } else if is_single_shot && st.phase == UploadPhase::Uploading {
                            view! {
                                <progress
                                    class="upload-progress-bar"
                                    aria-label="File upload in progress"
                                ></progress>
                            }.into_any()
                        } else {
                            view! { <span></span> }.into_any()
                        }}

                        {st.status_note.map(|note| view! {
                            <div class="upload-status-note">{note}</div>
                        })}
                        {st.error_text.map(|err| view! {
                            <div class="upload-error-note">{err}</div>
                        })}
                    </div>
                }.into_any()
            }}

            <Show when=move || files.with(|f| f.len() >= 6)>
                {move || {
                    let list = files.get();
                    let total = list.len();
                    let mut pdf_count = 0usize;
                    let mut img_count = 0usize;
                    let mut other_count = 0usize;
                    list.iter().for_each(|f| {
                        let m = f.mime_type.to_ascii_lowercase();
                        if m == "application/pdf" || f.filename.to_ascii_lowercase().ends_with(".pdf") {
                            pdf_count += 1;
                        } else if m.starts_with("image/") {
                            img_count += 1;
                        } else {
                            other_count += 1;
                        }
                    });
                    view! {
                        <div class="files-toolbar">
                            <div class="files-filter-pills" role="group" aria-label="Filter by file type">
                                <button
                                    type="button"
                                    class="files-fpill"
                                    class:files-fpill-active=move || file_kind_filter.get() == "all"
                                    on:click=move |_| set_file_kind_filter.set("all")
                                >
                                    <span>"All"</span>
                                    <span class="files-fpill-n tabular">{total}</span>
                                </button>
                                {(pdf_count > 0).then(|| view! {
                                    <button
                                        type="button"
                                        class="files-fpill"
                                        class:files-fpill-active=move || file_kind_filter.get() == "pdf"
                                        on:click=move |_| set_file_kind_filter.set("pdf")
                                    >
                                        <span>"PDFs"</span>
                                        <span class="files-fpill-n tabular">{pdf_count}</span>
                                    </button>
                                })}
                                {(img_count > 0).then(|| view! {
                                    <button
                                        type="button"
                                        class="files-fpill"
                                        class:files-fpill-active=move || file_kind_filter.get() == "image"
                                        on:click=move |_| set_file_kind_filter.set("image")
                                    >
                                        <span>"Images"</span>
                                        <span class="files-fpill-n tabular">{img_count}</span>
                                    </button>
                                })}
                                {(other_count > 0).then(|| view! {
                                    <button
                                        type="button"
                                        class="files-fpill"
                                        class:files-fpill-active=move || file_kind_filter.get() == "other"
                                        on:click=move |_| set_file_kind_filter.set("other")
                                    >
                                        <span>"Other"</span>
                                        <span class="files-fpill-n tabular">{other_count}</span>
                                    </button>
                                })}
                            </div>
                            <div class="files-search-wrap">
                                <span class="files-search-icon" aria-hidden="true">
                                    <Icon name=IconName::Search size=IconSize::Sm />
                                </span>
                                <input
                                    type="search"
                                    class="files-search-input"
                                    data-inline-filter="true"
                                    placeholder="Filter filenames..."
                                    aria-label="Filter attached files by filename"
                                    prop:value=move || file_filter.get()
                                    on:input=move |ev| set_file_filter.set(event_target_value(&ev))
                                />
                            </div>
                        </div>
                    }
                }}
            </Show>

            {move || {
                let all_list = files.get();
                if all_list.is_empty() {
                    return view! {
                        <div class="files-empty-drop">
                            <Icon name=IconName::Paperclip size=IconSize::Md />
                            <p class="files-empty-title">"No attached files yet"</p>
                            <p class="files-empty-sub">
                                {if can_upload() {
                                    match max_upload_label_empty.as_deref() {
                                        Some(lbl) => format!(
                                            "Drop a file here or choose one to encrypt and attach (up to {lbl})."
                                        ),
                                        None => "Drop a file here or choose one to encrypt and attach."
                                            .to_string(),
                                    }
                                } else {
                                    "This document has no attached files.".to_string()
                                }}
                            </p>
                            <Show when=can_upload>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=move || upload_state.get().phase.is_busy()
                                    on:click=move |_| {
                                        pending_replace_target.set_value(None);
                                        if let Some(el) = upload_input_ref.try_get_untracked().flatten() {
                                            el.click();
                                        }
                                    }
                                >
                                    <Icon name=IconName::Upload size=IconSize::Sm />
                                    <span>"Choose file"</span>
                                </button>
                            </Show>
                        </div>
                    }.into_any();
                }
                let needle = file_filter.get().trim().to_ascii_lowercase();
                let kind_filter = file_kind_filter.get();
                let list: Vec<ContentFileView> = all_list
                    .into_iter()
                    .filter(|f| {
                        let m = f.mime_type.to_ascii_lowercase();
                        let is_pdf = f.preview_kind.as_deref() == Some("pdf")
                            || m == "application/pdf";
                        let is_img = f.preview_kind.as_deref() == Some("image")
                            || m.starts_with("image/");
                        match kind_filter {
                            "pdf" if !is_pdf => return false,
                            "image" if !is_img => return false,
                            "other" if is_pdf || is_img => return false,
                            _ => {}
                        }
                        if needle.is_empty() {
                            return true;
                        }
                        f.filename.to_ascii_lowercase().contains(&needle)
                            || f.description.to_ascii_lowercase().contains(&needle)
                            || f.mime_type.to_ascii_lowercase().contains(&needle)
                    })
                    .collect();
                let vault_ok = can_access_vault.get();
                let show_replace = can_upload();
                let agents_map = file_agents_map.get();
                view! {
                    <>
                        {if list.is_empty() {
                            view! {
                                <div class="flush-empty">
                                    <span>"No files match the current filter. "</span>
                                    <button
                                        type="button"
                                        class="inline-link"
                                        on:click=move |_| {
                                            set_file_filter.set(String::new());
                                            set_file_kind_filter.set("all");
                                        }
                                    >
                                        "Reset filter"
                                    </button>
                                </div>
                            }.into_any()
                        } else {
                            view! {
                                <div class="files-table">
                                    <div class="files-thead" aria-hidden="true">
                                        <span>"Filename"</span>
                                        <span>"Added"</span>
                                        <span class="files-col-right">"Size"</span>
                                        <span class="files-col-right">"Actions"</span>
                                    </div>
                                    {list.into_iter().map(|file| {
                                        let fid = file.id;
                                        let row_id = format!("attachment-row-{fid}");
                                        let is_highlighted = move || highlight_file_id.get() == Some(fid);
                                        let is_secret = file.is_secret;
                                        let is_ref = !file.downloadable && file.external_uri.is_some();
                                        let rev = file.revision;
                                        let fname_for_replace = file.filename.clone();
                                        let fname_for_protect = file.filename.clone();
                                        let ext_uri = file.external_uri.clone();
                                        let ext_uri_row_click = file.external_uri.clone();
                                        let type_label = format_file_type_label(
                                            &file.mime_type,
                                            &file.filename,
                                            file.downloadable,
                                            file.external_uri.is_some(),
                                        );
                                        let size = file.size_bytes.map_or_else(|| type_label.clone(), format_bytes);
                                        let added_rel = format_relative_past(Some(&file.created_at), &file.created_at);
                                        let added_iso = file.created_at.clone();
                                        let dl_url = build_file_download_url(fid, false, None);
                                        let dl_url_row_click = dl_url.clone();
                                        let preview_file = file.clone();
                                        let preview_file_row = file.clone();
                                        let can_preview = file.downloadable && file.preview_kind.is_some();
                                        let can_dl = file.downloadable;
                                        let is_image = file.mime_type.starts_with("image/");
                                        let granted_agents = agents_map.get(&fid).cloned().unwrap_or_default();
                                        let show_subactions = rev > 1
                                            || (show_replace && file.downloadable && !is_ref)
                                            || (is_owner && secrets_enabled && vault_ok && !is_ref);
                                        view! {
                                            <div id=row_id class="files-row" class:row-highlight=is_highlighted>
                                                <div class="files-row-main">
                                                    <button
                                                        type="button"
                                                        class="files-row-trigger"
                                                        title=file.filename.clone()
                                                        on:click=move |_| {
                                                            if can_preview {
                                                                let _ = on_preview.try_run(PreviewTarget::new(preview_file_row.clone(), None));
                                                            } else if can_dl {
                                                                if let Some(w) = web_sys::window() {
                                                                    myctx_ui::report_browser_error(
                                                                        w.location().assign(&dl_url_row_click),
                                                                        "download file",
                                                                    );
                                                                }
                                                            } else if let Some(uri) = ext_uri_row_click.as_ref()
                                                                && let Some(w) = web_sys::window()
                                                            {
                                                                myctx_ui::copy_to_clipboard(
                                                                    w.navigator().clipboard().write_text(uri),
                                                                    move |copied| {
                                                                        let message = if copied {
                                                                            "External URI copied."
                                                                        } else {
                                                                            "Could not copy external URI."
                                                                        };
                                                                        let _ = on_flash.try_run(message.to_string());
                                                                    },
                                                                );
                                                            }
                                                        }
                                                    >
                                                        <span class=if is_image { "files-row-icon files-row-icon-img" } else { "files-row-icon" } aria-hidden="true">
                                                            <Icon
                                                                name=if is_image {
                                                                    IconName::Image
                                                                } else if file.preview_kind.as_deref() == Some("pdf")
                                                                    || file.preview_kind.as_deref() == Some("text")
                                                                    || file.mime_type.eq_ignore_ascii_case("application/pdf")
                                                                {
                                                                    IconName::FileText
                                                                } else if is_ref {
                                                                    IconName::Link
                                                                } else {
                                                                    IconName::File
                                                                }
                                                                size=IconSize::Sm
                                                            />
                                                        </span>
                                                        <span class="files-row-copy">
                                                            <span class="files-row-title-line">
                                                                <span class="files-row-name">{middle_truncate_filename(&file.filename, 46)}</span>
                                                                {is_secret.then(|| view! {
                                                                    <span class="files-row-secret-pill" title="Protected secret file">
                                                                        <Icon name=IconName::Lock size=IconSize::Sm />
                                                                        <span>"Secret"</span>
                                                                    </span>
                                                                })}
                                                            </span>
                                                            {if !file.description.is_empty() {
                                                                Some(view! {
                                                                    <span class="files-row-desc" title=file.description.clone()>{file.description.clone()}</span>
                                                                }.into_any())
                                                            } else if !file.downloadable
                                                                && let Some(uri) = ext_uri.as_ref()
                                                            {
                                                                Some(view! {
                                                                    <span class="files-row-desc mono-wrap">{uri.clone()}</span>
                                                                }.into_any())
                                                            } else {
                                                                None
                                                            }}
                                                        </span>
                                                    </button>

                                                    {show_subactions.then(|| view! {
                                                        <div class="files-row-subactions">
                                                            {(rev > 1).then(|| view! {
                                                                <button
                                                                    type="button"
                                                                    class="files-subaction-btn"
                                                                    on:click=move |_| toggle_history(fid)
                                                                >
                                                                    {format!("History (v{rev})")}
                                                                </button>
                                                            })}
                                                            {(show_replace && file.downloadable && !is_ref).then(|| {
                                                                let old_name = fname_for_replace.clone();
                                                                let aria_replace = format!("Replace {old_name}");
                                                                view! {
                                                                    <button
                                                                        type="button"
                                                                        class="files-subaction-btn"
                                                                        aria-label=aria_replace
                                                                        disabled=move || upload_state.get().phase.is_busy()
                                                                        on:click=move |_| {
                                                                            pending_replace_target.set_value(Some((
                                                                                fid,
                                                                                old_name.clone(),
                                                                                is_secret,
                                                                            )));
                                                                            if let Some(el) = upload_input_ref.get_untracked() {
                                                                                el.click();
                                                                            }
                                                                        }
                                                                    >
                                                                        "Replace"
                                                                    </button>
                                                                }
                                                            })}
                                                            {(is_owner && secrets_enabled && vault_ok && !is_ref).then(|| {
                                                                let aria_prot = if is_secret {
                                                                    format!("Remove protection from {fname_for_protect}")
                                                                } else {
                                                                    format!("Make secret {fname_for_protect}")
                                                                };
                                                                view! {
                                                                    <button
                                                                        type="button"
                                                                        class="files-subaction-btn"
                                                                        aria-label=aria_prot
                                                                        disabled=move || busy_file.get() == Some(fid)
                                                                        on:click=move |_| {
                                                                            set_confirm_protect.set(Some((fid, fname_for_protect.clone(), is_secret)));
                                                                        }
                                                                    >
                                                                        <Icon name=IconName::Lock size=IconSize::Sm />
                                                                        <span>{if is_secret { "Remove protection" } else { "Make secret" }}</span>
                                                                    </button>
                                                                }
                                                            })}
                                                        </div>
                                                    })}

                                                    {(!granted_agents.is_empty()).then(|| {
                                                        let label = if granted_agents.len() == 1 {
                                                            format!("Your agent: {}", granted_agents[0])
                                                        } else {
                                                            format!("{} of your agents", granted_agents.len())
                                                        };
                                                        view! {
                                                            <div class="files-row-shared">
                                                                <a class="shared" href="/?tab=secrets">{label}</a>
                                                            </div>
                                                        }
                                                    })}
                                                </div>

                                                <span class="files-row-added tabular" title=added_iso>{added_rel}</span>
                                                <span class="files-row-size tabular">{size}</span>

                                                <div class="files-row-actions">
                                                    {can_preview.then(|| {
                                                        let pf = preview_file.clone();
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm files-action-btn"
                                                                on:click=move |_| {
                                                                    let _ = on_preview.try_run(PreviewTarget::new(pf.clone(), None));
                                                                }
                                                            >
                                                                "Preview"
                                                            </button>
                                                        }
                                                    })}
                                                    {if can_dl {
                                                        let dl_label = format!("Download {}", file.filename);
                                                        view! {
                                                            <a
                                                                href=dl_url
                                                                download=file.filename.clone()
                                                                aria-label=dl_label
                                                                title="Download"
                                                                class="icon-btn"
                                                            >
                                                                <Icon name=IconName::Download size=IconSize::Sm />
                                                            </a>
                                                        }.into_any()
                                                    } else if let Some(uri) = ext_uri {
                                                        view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-sm"
                                                                on:click=move |_| {
                                                                    if let Some(w) = web_sys::window() {
                                                                        myctx_ui::copy_to_clipboard(
                                                                            w.navigator().clipboard().write_text(&uri),
                                                                            move |copied| {
                                                                                let message = if copied {
                                                                                    "External URI copied."
                                                                                } else {
                                                                                    "Could not copy external URI."
                                                                                };
                                                                                let _ = on_flash.try_run(message.to_string());
                                                                            },
                                                                        );
                                                                    }
                                                                }
                                                            >
                                                                <Icon name=IconName::Copy size=IconSize::Sm />
                                                                <span>"Copy"</span>
                                                            </button>
                                                        }.into_any()
                                                    } else {
                                                        view! { <span class="u-hidden"></span> }.into_any()
                                                    }}
                                                </div>
                                            </div>
                                        }
                                    }).collect_view()}
                                </div>
                            }.into_any()
                        }}
                    </>
                }.into_any()
            }}

            {move || open_history_file.get().map(|root_fid| view! {
                <div class="subpanel">
                    <div class="sheet-header u-mb-8">
                        <strong>"File revision history"</strong>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                hist_gen.bump();
                                set_open_history_file.set(None);
                                set_file_history.set(None);
                            }
                        >
                            "Close"
                        </button>
                    </div>
                    {move || match file_history.get() {
                        None => view! { <p class="muted">"Loading versions..."</p> }.into_any(),
                        Some(Err(err)) => view! {
                            <div class="banner banner-err">
                                <span>{err.message}</span>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    on:click=move |_| load_file_history(root_fid, None, false)
                                >
                                    "Retry"
                                </button>
                            </div>
                        }.into_any(),
                        Some(Ok(resp)) => {
                            if resp.versions.is_empty() {
                                return view! { <p class="muted">"No previous revisions recorded."</p> }.into_any();
                            }
                            let has_more = resp.more;
                            let oldest_rev = resp.versions.last().map(|v| v.revision);
                            let vault_ok = can_access_vault.get();
                            view! {
                                <div>
                                    <div class="table-card">
                                        <table>
                                            <thead>
                                                <tr>
                                                    <th>"Revision"</th>
                                                    <th>"Filename"</th>
                                                    <th>"Added"</th>
                                                    <th>"Actions"</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {resp.versions.into_iter().map(|v| {
                                                    let src_id = v.id;
                                                    let rev_num = v.revision;
                                                    let fname_restore = v.filename.clone();
                                                    let dl = build_file_download_url(src_id, false, Some(root_fid));
                                                    let added_rel = format_relative_past(Some(&v.created_at), &v.created_at);
                                                    view! {
                                                        <tr>
                                                            <td class="mono">{format!("rev {rev_num}")}</td>
                                                            <td>{v.filename.clone()}</td>
                                                            <td class="muted u-text-12" title=v.created_at>{added_rel}</td>
                                                            <td>
                                                                <div class="pill-group">
                                                                    {vault_ok.then(|| view! {
                                                                        <a href=dl download=v.filename class="btn btn-sm">"Download"</a>
                                                                    })}
                                                                    {(can_write && vault_ok && src_id != root_fid).then(|| view! {
                                                                        <button
                                                                            type="button"
                                                                            class="btn btn-sm"
                                                                            disabled=move || busy_file.get() == Some(root_fid)
                                                                            on:click=move |_| {
                                                                                set_confirm_restore_file.set(Some((
                                                                                    root_fid,
                                                                                    src_id,
                                                                                    rev_num,
                                                                                    fname_restore.clone(),
                                                                                )));
                                                                            }
                                                                        >
                                                                            "Restore"
                                                                        </button>
                                                                    })}
                                                                </div>
                                                            </td>
                                                        </tr>
                                                    }
                                                }).collect_view()}
                                            </tbody>
                                        </table>
                                    </div>
                                    {(has_more && oldest_rev.is_some()).then(|| view! {
                                        <div class="u-mt-8 u-text-center">
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                disabled=move || loading_more_hist.get()
                                                on:click=move |_| load_file_history(root_fid, oldest_rev, true)
                                            >
                                                {move || if loading_more_hist.get() { "Loading..." } else { "Load older revisions" }}
                                            </button>
                                        </div>
                                    })}
                                </div>
                            }.into_any()
                        }
                    }}
                </div>
            })}

            {move || protect_modal_spec.get().map(|spec| view! {
                <ConfirmModal
                    spec=spec
                    busy=Signal::derive(move || busy_file.get().is_some())
                    on_confirm=execute_protect_toggle
                    on_cancel=Callback::new(move |()| set_confirm_protect.set(None))
                />
            })}

            {move || restore_modal_spec.get().map(|spec| view! {
                <ConfirmModal
                    spec=spec
                    busy=Signal::derive(move || busy_file.get().is_some())
                    on_confirm=execute_restore_file_version
                    on_cancel=Callback::new(move |()| set_confirm_restore_file.set(None))
                />
            })}
        </section>
    }
}
