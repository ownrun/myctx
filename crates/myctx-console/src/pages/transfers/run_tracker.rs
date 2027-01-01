use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use leptos::prelude::*;
use myctx_console_api::transfers::MultipartStatusResponse;
use myctx_types::UploadUuid;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use wasm_bindgen_futures::JsFuture;

use super::model::{ActiveUploadKind, UploadAbortReason, UploadUiState};
use crate::api::transfers::upload::{
    LeasePollErrorClass, PendingInitAction, classify_lease_poll_error, compute_retry_delay,
};
use crate::api::{ApiClientError, ConsoleApi};

pub(super) trait AbortHandle {
    fn abort(&self);
}

impl AbortHandle for web_sys::AbortController {
    fn abort(&self) {
        web_sys::AbortController::abort(self);
    }
}

struct ActiveRun<C> {
    seq: u64,
    kind: ActiveUploadKind,
    controller: C,
    abort_reason: Rc<RefCell<Option<UploadAbortReason>>>,
    deferred_init_action: Rc<RefCell<PendingInitAction>>,
}

pub(super) struct RunTrackerCore<C> {
    seq: u64,
    active: Option<ActiveRun<C>>,
}

impl<C> Default for RunTrackerCore<C> {
    fn default() -> Self {
        Self {
            seq: 0,
            active: None,
        }
    }
}

pub(super) type RunTrackerInner = RunTrackerCore<web_sys::AbortController>;

pub(super) struct RunHandleCore<C, S> {
    seq: u64,
    pub signal: S,
    abort_reason: Rc<RefCell<Option<UploadAbortReason>>>,
    deferred_init_action: Rc<RefCell<PendingInitAction>>,
    tracker: Rc<RefCell<RunTrackerCore<C>>>,
}

impl<C, S: Clone> Clone for RunHandleCore<C, S> {
    fn clone(&self) -> Self {
        Self {
            seq: self.seq,
            signal: self.signal.clone(),
            abort_reason: Rc::clone(&self.abort_reason),
            deferred_init_action: Rc::clone(&self.deferred_init_action),
            tracker: Rc::clone(&self.tracker),
        }
    }
}

pub(super) type UploadRunHandle = RunHandleCore<web_sys::AbortController, web_sys::AbortSignal>;

impl<C, S> RunHandleCore<C, S> {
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

fn start_run_with<C: AbortHandle, S>(
    tracker: &Rc<RefCell<RunTrackerCore<C>>>,
    kind: ActiveUploadKind,
    controller: C,
    signal: S,
) -> RunHandleCore<C, S> {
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
    RunHandleCore {
        seq,
        signal,
        abort_reason,
        deferred_init_action,
        tracker: Rc::clone(tracker),
    }
}

pub(super) fn start_run(
    tracker: &Rc<RefCell<RunTrackerInner>>,
    kind: ActiveUploadKind,
) -> Option<UploadRunHandle> {
    let controller = web_sys::AbortController::new().ok()?;
    let signal = controller.signal();
    Some(start_run_with(tracker, kind, controller, signal))
}

pub(super) fn defer_init_action<C>(
    tracker: &Rc<RefCell<RunTrackerCore<C>>>,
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

/// Another number means that an upload began or was cancelled since.
pub(super) fn run_seq<C>(tracker: &Rc<RefCell<RunTrackerCore<C>>>) -> u64 {
    tracker.borrow().seq
}

/// Abort the active upload run. Returns `true` when an in-flight single-shot upload was cancelled.
pub(super) fn abort_run<C: AbortHandle>(
    tracker: &Rc<RefCell<RunTrackerCore<C>>>,
    reason: UploadAbortReason,
) -> bool {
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

pub(super) async fn sleep_abortable(delay: Duration, signal: &web_sys::AbortSignal) -> bool {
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
                    crate::ui::report_browser_error(
                        sig_for_timer.remove_event_listener_with_callback(
                            "abort",
                            cb.as_ref().unchecked_ref(),
                        ),
                        "remove abort listener",
                    );
                }
                crate::ui::report_browser_error(
                    resolve_timer.call0(&wasm_bindgen::JsValue::NULL),
                    "finish upload delay",
                );
            },
            delay,
        ) else {
            // Never leave the promise unsettled if timer registration fails.
            crate::ui::report_browser_error(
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
                crate::ui::report_browser_error(
                    sig_for_abort
                        .remove_event_listener_with_callback("abort", cb.as_ref().unchecked_ref()),
                    "remove abort listener",
                );
            }
            crate::ui::report_browser_error(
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
            crate::ui::report_browser_error(
                resolve.call0(&wasm_bindgen::JsValue::NULL),
                "finish upload delay",
            );
        }
    });
    crate::ui::report_browser_error(JsFuture::from(promise).await, "finish upload delay");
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
    upload_id: UploadUuid,
    run: &UploadRunHandle,
    set_upload: WriteSignal<UploadUiState>,
) -> LeasePollOutcome {
    for poll in 0..6u32 {
        if !run.is_current() || run.abort_reason().is_some() {
            return LeasePollOutcome::Aborted;
        }
        match client.multipart_status(upload_id).signal(&run.signal).await {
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
                let delay = compute_retry_delay(poll, None, js_sys::Math::random());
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
                        let delay = compute_retry_delay(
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

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    use super::{AbortHandle, RunTrackerCore, abort_run, defer_init_action, start_run_with};
    use crate::api::transfers::upload::PendingInitAction;
    use crate::pages::transfers::model::{ActiveUploadKind, UploadAbortReason};

    #[derive(Clone, Default)]
    struct MockAbortController {
        aborts: Rc<Cell<usize>>,
    }

    impl MockAbortController {
        fn abort_count(&self) -> usize {
            self.aborts.get()
        }
    }

    impl AbortHandle for MockAbortController {
        fn abort(&self) {
            self.aborts.set(self.aborts.get() + 1);
        }
    }

    #[test]
    fn start_run_supersedes_previous_run_and_aborts_its_controller() {
        let tracker = Rc::new(RefCell::new(
            RunTrackerCore::<MockAbortController>::default(),
        ));
        let first_ctrl = MockAbortController::default();
        let first = start_run_with(
            &tracker,
            ActiveUploadKind::Multipart,
            first_ctrl.clone(),
            (),
        );

        assert!(first.is_current());
        assert_eq!(first.abort_reason(), None);
        assert_eq!(first_ctrl.abort_count(), 0);

        let second_ctrl = MockAbortController::default();
        let second = start_run_with(
            &tracker,
            ActiveUploadKind::SingleShot,
            second_ctrl.clone(),
            (),
        );

        assert!(!first.is_current());
        assert_eq!(first.abort_reason(), Some(UploadAbortReason::Cancel));
        assert_eq!(first_ctrl.abort_count(), 1);

        assert!(second.is_current());
        assert_eq!(second.abort_reason(), None);
        assert_eq!(second_ctrl.abort_count(), 0);
    }

    #[test]
    fn defer_init_action_requires_active_run_and_clears_on_take() {
        let tracker = Rc::new(RefCell::new(
            RunTrackerCore::<MockAbortController>::default(),
        ));
        assert!(!defer_init_action(&tracker, PendingInitAction::Pause));

        let ctrl = MockAbortController::default();
        let run = start_run_with(&tracker, ActiveUploadKind::Multipart, ctrl, ());
        assert_eq!(run.take_deferred_init_action(), PendingInitAction::None);

        assert!(defer_init_action(&tracker, PendingInitAction::Pause));
        assert_eq!(run.take_deferred_init_action(), PendingInitAction::Pause);
        assert_eq!(run.take_deferred_init_action(), PendingInitAction::None);

        assert!(defer_init_action(&tracker, PendingInitAction::Pause));
        assert!(defer_init_action(&tracker, PendingInitAction::Cancel));
        assert_eq!(run.take_deferred_init_action(), PendingInitAction::Cancel);

        run.finish();
        assert!(!defer_init_action(&tracker, PendingInitAction::Pause));
    }

    #[test]
    fn abort_run_cancel_reports_single_shot_and_invalidates_seq() {
        let tracker = Rc::new(RefCell::new(
            RunTrackerCore::<MockAbortController>::default(),
        ));

        let ss_ctrl = MockAbortController::default();
        let ss_run = start_run_with(&tracker, ActiveUploadKind::SingleShot, ss_ctrl.clone(), ());
        assert!(abort_run(&tracker, UploadAbortReason::Cancel));
        assert!(!ss_run.is_current());
        assert_eq!(ss_run.abort_reason(), Some(UploadAbortReason::Cancel));
        assert_eq!(ss_ctrl.abort_count(), 1);
        assert!(!abort_run(&tracker, UploadAbortReason::Cancel));

        let mp_ctrl = MockAbortController::default();
        let mp_run = start_run_with(&tracker, ActiveUploadKind::Multipart, mp_ctrl.clone(), ());
        assert!(!abort_run(&tracker, UploadAbortReason::Cancel));
        assert!(!mp_run.is_current());
        assert_eq!(mp_run.abort_reason(), Some(UploadAbortReason::Cancel));
        assert_eq!(mp_ctrl.abort_count(), 1);
    }

    #[test]
    fn abort_run_pause_preserves_seq_and_records_pause_reason() {
        let tracker = Rc::new(RefCell::new(
            RunTrackerCore::<MockAbortController>::default(),
        ));
        let ctrl = MockAbortController::default();
        let run = start_run_with(&tracker, ActiveUploadKind::SingleShot, ctrl.clone(), ());

        assert!(!abort_run(&tracker, UploadAbortReason::Pause));
        assert!(run.is_current());
        assert_eq!(run.abort_reason(), Some(UploadAbortReason::Pause));
        assert_eq!(ctrl.abort_count(), 1);
        assert!(!defer_init_action(&tracker, PendingInitAction::Cancel));
    }

    #[test]
    fn finish_clears_only_matching_active_run() {
        let tracker = Rc::new(RefCell::new(
            RunTrackerCore::<MockAbortController>::default(),
        ));
        let first = start_run_with(
            &tracker,
            ActiveUploadKind::Multipart,
            MockAbortController::default(),
            (),
        );
        let second_ctrl = MockAbortController::default();
        let second = start_run_with(
            &tracker,
            ActiveUploadKind::SingleShot,
            second_ctrl.clone(),
            (),
        );

        // Finishing the superseded run must not clear the newer active run.
        first.finish();
        assert!(second.is_current());
        assert!(defer_init_action(&tracker, PendingInitAction::Pause));
        assert_eq!(second.take_deferred_init_action(), PendingInitAction::Pause);

        // Finishing the active run clears it without aborting its controller.
        second.finish();
        assert!(second.is_current());
        assert_eq!(second_ctrl.abort_count(), 0);
        assert!(!defer_init_action(&tracker, PendingInitAction::Pause));
        assert!(!abort_run(&tracker, UploadAbortReason::Cancel));
        assert_eq!(second_ctrl.abort_count(), 0);
        assert!(!second.is_current());
    }
}
