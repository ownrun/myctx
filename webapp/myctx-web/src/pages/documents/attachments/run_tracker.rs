use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use leptos::prelude::*;
use myctx_http_client::upload::{
    LeasePollErrorClass, PendingInitAction, classify_lease_poll_error, compute_retry_delay_ms,
};
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_wire::content::MultipartStatusResponse;
use uuid::Uuid;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use wasm_bindgen_futures::JsFuture;

use super::model::{ActiveUploadKind, UploadAbortReason, UploadUiState};

struct ActiveRun {
    seq: u64,
    kind: ActiveUploadKind,
    controller: web_sys::AbortController,
    abort_reason: Rc<RefCell<Option<UploadAbortReason>>>,
    deferred_init_action: Rc<RefCell<PendingInitAction>>,
}

#[derive(Default)]
pub(super) struct RunTrackerInner {
    seq: u64,
    active: Option<ActiveRun>,
}

#[derive(Clone)]
pub(super) struct UploadRunHandle {
    seq: u64,
    pub signal: web_sys::AbortSignal,
    abort_reason: Rc<RefCell<Option<UploadAbortReason>>>,
    deferred_init_action: Rc<RefCell<PendingInitAction>>,
    tracker: Rc<RefCell<RunTrackerInner>>,
}

impl UploadRunHandle {
    pub(super) fn is_current(&self) -> bool {
        self.tracker.borrow().seq == self.seq
    }

    pub(super) fn abort_reason(&self) -> Option<UploadAbortReason> {
        *self.abort_reason.borrow()
    }

    pub(super) fn take_deferred_init_action(&self) -> PendingInitAction {
        let mut slot = self.deferred_init_action.borrow_mut();
        let action = *slot;
        *slot = PendingInitAction::None;
        action
    }

    pub(super) fn finish(&self) {
        let mut inner = self.tracker.borrow_mut();
        if inner.active.as_ref().is_some_and(|a| a.seq == self.seq) {
            inner.active = None;
        }
    }
}

pub(super) fn start_run(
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

pub(super) fn defer_init_action(
    tracker: &Rc<RefCell<RunTrackerInner>>,
    action: PendingInitAction,
) -> bool {
    let inner = tracker.borrow();
    if let Some(active) = inner.active.as_ref() {
        *active.deferred_init_action.borrow_mut() = action;
        true
    } else {
        false
    }
}

/// Abort the active upload run. Returns `true` when an in-flight single-shot upload was cancelled.
pub(super) fn abort_run(tracker: &Rc<RefCell<RunTrackerInner>>, reason: UploadAbortReason) -> bool {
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

pub(super) async fn sleep_abortable(ms: u32, signal: &web_sys::AbortSignal) -> bool {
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

pub(super) enum LeasePollOutcome {
    Idle(MultipartStatusResponse),
    Aborted,
    Unauthorized(ApiClientError),
    MissingSession(ApiClientError),
    Transient,
}

pub(super) async fn poll_status_until_idle(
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
