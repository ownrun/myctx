use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use leptos::prelude::*;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};

/// Return `true` when an event target is an interactive text-entry control (`input`, `textarea`,
/// `select`, or `contenteditable`), so single-key shortcuts do not hijack typing.
pub fn is_typing_target(target: Option<web_sys::EventTarget>) -> bool {
    let Some(el) = target.and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else {
        return false;
    };
    let tag = el.tag_name();
    if tag.eq_ignore_ascii_case("input")
        || tag.eq_ignore_ascii_case("textarea")
        || tag.eq_ignore_ascii_case("select")
    {
        return true;
    }
    if el
        .dyn_ref::<web_sys::HtmlElement>()
        .is_some_and(|h| h.is_content_editable())
    {
        return true;
    }
    el.closest("[contenteditable=\"true\"], [contenteditable=\"\"]")
        .ok()
        .flatten()
        .is_some()
}

/// Return `true` if any modal dialog (`[role="dialog"][aria-modal="true"]`) is currently mounted.
pub fn has_blocking_dialog() -> bool {
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| {
            d.query_selector("[role=\"dialog\"][aria-modal=\"true\"]")
                .ok()
        })
        .flatten()
        .is_some()
}

/// Return `true` if any modal dialog other than `self_el` is currently mounted.
pub fn has_other_blocking_dialog(self_el: &web_sys::Element) -> bool {
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| {
            d.query_selector_all("[role=\"dialog\"][aria-modal=\"true\"]")
                .ok()
        })
        .is_some_and(|list| {
            let self_node: &web_sys::Node = self_el.as_ref();
            (0..list.length()).any(|idx| {
                list.item(idx)
                    .is_some_and(|node| !node.is_same_node(Some(self_node)))
            })
        })
}

const FOCUSABLE_SELECTOR: &str = concat!(
    "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), ",
    "textarea:not([disabled]), [tabindex]:not([tabindex=\"-1\"])"
);

/// Keep `Tab` / `Shift+Tab` keyboard focus circulating inside a dialog container.
pub fn trap_dialog_tab(dialog: &web_sys::Element, ev: &web_sys::KeyboardEvent) {
    if ev.key() != "Tab" {
        return;
    }
    let Ok(list) = dialog.query_selector_all(FOCUSABLE_SELECTOR) else {
        return;
    };
    let focusables: Vec<_> = (0..list.length())
        .filter_map(|idx| list.item(idx)?.dyn_into::<web_sys::HtmlElement>().ok())
        .collect();
    if focusables.is_empty() {
        ev.prevent_default();
        return;
    }
    let active = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.active_element());
    let first = &focusables[0];
    let last = &focusables[focusables.len() - 1];
    let active_in_list = active.as_ref().and_then(|cur| {
        let cur_node: &web_sys::Node = cur.as_ref();
        focusables
            .iter()
            .position(|el| el.is_same_node(Some(cur_node)))
    });

    if ev.shift_key() {
        if matches!(active_in_list, None | Some(0)) {
            ev.prevent_default();
            crate::ui::hooks::try_focus(last);
        }
    } else if active_in_list.is_none() || active_in_list == Some(focusables.len() - 1) {
        ev.prevent_default();
        crate::ui::hooks::try_focus(first);
    }
}

/// A delayed focus request can outlive its target.
pub fn try_focus(el: &web_sys::HtmlElement) -> bool {
    if !el.is_connected() {
        return false;
    }
    let result = el.focus();
    let focused = result.is_ok();
    crate::ui::report_browser_error(result, "focus element");
    focused
}

thread_local! {
    static LAST_FOCUSED: RefCell<Option<web_sys::HtmlElement>> = const { RefCell::new(None) };
}

/// Remember what had the focus last, for [`capture_active_element`].
pub(crate) fn remember_focus() {
    let listener = window_event_listener(leptos::ev::focusin, |ev| {
        let focused = ev.target().and_then(|target| target.dyn_into().ok());
        LAST_FOCUSED.set(focused);
    });
    on_cleanup(move || listener.remove());
}

/// The element that has the focus. Nothing if it was removed or nobody chose one.
pub(crate) fn active_element() -> Option<web_sys::HtmlElement> {
    web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.active_element())
        .filter(|el| el.tag_name() != "BODY")
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok())
}

/// Capture the focused `HtmlElement` (for restoring focus when a modal closes). A button that is disabled while the
/// server answers loses the focus, so then it is the last one that had it. So it is when one confirmation replaces another,
/// because the first one is about to go.
pub fn capture_active_element() -> Option<web_sys::HtmlElement> {
    active_element()
        .filter(|el| {
            !matches!(
                el.closest("[aria-labelledby=\"confirm-modal-title\"]"),
                Ok(Some(_))
            )
        })
        .or_else(|| LAST_FOCUSED.with_borrow(Clone::clone))
}

/// Returns `true` for an unmodified primary mouse click (left button, no Cmd/Ctrl/Shift/Alt).
pub(crate) fn is_plain_primary_click(ev: &web_sys::MouseEvent) -> bool {
    ev.button() == 0 && !ev.meta_key() && !ev.ctrl_key() && !ev.shift_key() && !ev.alt_key()
}

/// If `ev` is an unmodified primary mouse click, calls `prevent_default()` and returns `true`.
/// Use on `<a href=...>` links so browser middle-click / Cmd-click keep native tab opening.
pub fn consume_spa_click(ev: &web_sys::MouseEvent) -> bool {
    if !is_plain_primary_click(ev) {
        return false;
    }
    ev.prevent_default();
    true
}

/// Focus and select the active view's inline keyword filter input (`input[data-inline-filter="true"]`).
pub fn focus_inline_filter_input() -> bool {
    let Some(el) = web_sys::window().and_then(|w| w.document()).and_then(|d| {
        d.query_selector("input[data-inline-filter=\"true\"]")
            .ok()
            .flatten()
    }) else {
        return false;
    };
    if let Ok(input) = el.dyn_into::<web_sys::HtmlInputElement>()
        && try_focus(&input)
    {
        input.select();
        return true;
    }
    false
}

/// Returns `true` when a drag event carries filesystem `Files`.
pub(crate) fn drag_has_files(ev: &web_sys::DragEvent) -> bool {
    ev.data_transfer().is_some_and(|dt| {
        dt.types()
            .iter()
            .any(|t| t.as_string().as_deref() == Some("Files"))
    })
}

/// Compute the next `(depth, active)` state for a drag-enter (`delta > 0`) or drag-leave
/// (`delta < 0`), clamping depth at 0 so extra leaves never go negative and child transitions
/// stay active until the outermost dropzone exits.
pub(crate) fn step_drag_depth(depth: i32, delta: i32) -> (i32, bool) {
    let next = depth.max(0).saturating_add(delta).max(0);
    (next, next > 0)
}

/// `Copy` drag-depth tracker for file dropzones so child-element enter/leave events
/// do not cause drop-overlay flicker.
#[derive(Clone, Copy)]
pub struct FileDropTracker {
    depth: StoredValue<i32>,
    active: ReadSignal<bool>,
    set_active: WriteSignal<bool>,
}

impl FileDropTracker {
    pub fn new() -> Self {
        let (active, set_active) = signal(false);
        Self {
            depth: StoredValue::new(0),
            active,
            set_active,
        }
    }

    pub fn signal(self) -> ReadSignal<bool> {
        self.active
    }

    pub fn reset(self) {
        let _ = self.depth.try_set_value(0);
        let _ = self.set_active.try_set(false);
    }

    pub fn on_dragenter(self, ev: &web_sys::DragEvent, enabled: bool) {
        if enabled && drag_has_files(ev) {
            ev.prevent_default();
            let (next, active) = step_drag_depth(self.depth.try_get_value().unwrap_or(0), 1);
            let _ = self.depth.try_set_value(next);
            let _ = self.set_active.try_set(active);
        }
    }

    pub fn on_dragover(self, ev: &web_sys::DragEvent, enabled: bool) {
        if enabled && drag_has_files(ev) {
            ev.prevent_default();
            if let Some(dt) = ev.data_transfer() {
                dt.set_drop_effect("copy");
            }
            let _ = self.set_active.try_set(true);
        }
    }

    pub fn on_dragleave(self, _ev: &web_sys::DragEvent, enabled: bool) {
        if !enabled {
            self.reset();
            return;
        }
        let prev = self.depth.try_get_value().unwrap_or(0);
        if prev > 0 || self.active.get_untracked() {
            let (next, active) = step_drag_depth(prev, -1);
            let _ = self.depth.try_set_value(next);
            if !active {
                let _ = self.set_active.try_set(false);
            }
        }
    }

    pub fn on_drop(self, ev: &web_sys::DragEvent, enabled: bool) -> Option<web_sys::File> {
        self.reset();
        if !enabled {
            return None;
        }
        let dt = ev.data_transfer()?;
        let list = dt.files()?;
        let file = list.get(0)?;
        ev.prevent_default();
        Some(file)
    }
}

impl Default for FileDropTracker {
    fn default() -> Self {
        Self::new()
    }
}

pub fn scroll_into_view_deferred(id: String) {
    crate::ui::report_browser_error(
        set_timeout_with_handle(
            move || {
                if let Some(el) = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.get_element_by_id(&id))
                {
                    let opts = web_sys::ScrollIntoViewOptions::new();
                    opts.set_block(web_sys::ScrollLogicalPosition::Nearest);
                    opts.set_inline(web_sys::ScrollLogicalPosition::Nearest);
                    el.scroll_into_view_with_scroll_into_view_options(&opts);
                }
            },
            std::time::Duration::ZERO,
        ),
        "schedule scroll",
    );
}

/// Restore focus to a previously focused element on the next macrotask turn so any `inert`
/// attribute removed from the background shell during unmount has already cleared in the DOM.
pub fn restore_focus_deferred(target: Option<web_sys::HtmlElement>) {
    let Some(el) = target else {
        return;
    };
    crate::ui::report_browser_error(
        set_timeout_with_handle(
            move || {
                try_focus(&el);
            },
            std::time::Duration::ZERO,
        ),
        "schedule focus",
    );
}

/// Restore focus to `target` on the next animation frame if it is still connected and not
/// disabled; otherwise focus the main landmark heading (`main h2, main h1, main`). A dialog that has it since
/// keeps it, and gives it back to `target` later.
pub(crate) fn restore_focus_or_fallback_deferred(target: Option<web_sys::HtmlElement>) {
    if target.is_some() {
        LAST_FOCUSED.set(target.clone());
    }
    request_animation_frame(move || {
        let has_focus = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.active_element());
        if has_focus.is_some_and(|el| matches!(el.closest("[role=\"dialog\"]"), Ok(Some(_)))) {
            return;
        }
        let restored = target.is_some_and(|el| {
            if el.has_attribute("disabled") || !try_focus(&el) {
                return false;
            }
            web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.active_element())
                .is_some_and(|active| {
                    let a_node: &web_sys::Node = active.as_ref();
                    el.is_same_node(Some(a_node))
                })
        });
        if !restored
            && let Some(doc) = web_sys::window().and_then(|w| w.document())
            && let Ok(Some(fallback)) = doc.query_selector("main h2, main h1, main")
            && let Ok(html_el) = fallback.dyn_into::<web_sys::HtmlElement>()
        {
            if !html_el.has_attribute("tabindex") {
                crate::ui::report_browser_error(
                    html_el.set_attribute("tabindex", "-1"),
                    "make the fallback focusable",
                );
            }
            try_focus(&html_el);
        }
    });
}

/// `Copy` owner-scoped liveness guard. Snapshot `.token()` synchronously before `spawn_local`
/// and check `.load(Ordering::Acquire)` after every `.await` without touching disposed arenas.
#[derive(Clone, Copy)]
pub struct AliveGuard(StoredValue<Arc<AtomicBool>>);

impl AliveGuard {
    pub fn new() -> Self {
        let flag = Arc::new(AtomicBool::new(true));
        let cleanup = Arc::clone(&flag);
        on_cleanup(move || {
            cleanup.store(false, Ordering::Release);
        });
        Self(StoredValue::new(flag))
    }

    pub fn token(self) -> Option<Arc<AtomicBool>> {
        self.0.try_get_value()
    }
}

impl Default for AliveGuard {
    fn default() -> Self {
        Self::new()
    }
}

/// `Copy` monotonic request-generation counter for discarding stale out-of-order async replies.
#[derive(Clone, Copy)]
pub struct GenCounter(StoredValue<Arc<AtomicU64>>);

impl GenCounter {
    pub fn new() -> Self {
        Self(StoredValue::new(Arc::new(AtomicU64::new(0))))
    }

    pub fn next_token(self) -> Option<(u64, Arc<AtomicU64>)> {
        let arc = self.0.try_get_value()?;
        let next = arc.fetch_add(1, Ordering::AcqRel) + 1;
        Some((next, arc))
    }

    pub fn current_token(self) -> Option<(u64, Arc<AtomicU64>)> {
        let arc = self.0.try_get_value()?;
        let current = arc.load(Ordering::Acquire);
        Some((current, arc))
    }

    pub fn bump(self) {
        if let Some(arc) = self.0.try_get_value() {
            arc.fetch_add(1, Ordering::AcqRel);
        }
    }
}

impl Default for GenCounter {
    fn default() -> Self {
        Self::new()
    }
}

/// Browser `setTimeout` handle that stores the raw `JsValue` timer ID instead of truncating it
/// to `i32` (preventing missed cancellations when synthetic clocks allocate IDs above `i32::MAX`).
pub(crate) struct JsTimeoutHandle {
    id: JsValue,
    _cb: Closure<dyn FnMut()>,
    fired: Rc<Cell<bool>>,
    cleared: bool,
}

impl JsTimeoutHandle {
    pub(crate) fn clear(mut self) {
        self.clear_inner();
    }

    fn clear_inner(&mut self) {
        if self.cleared || self.fired.get() {
            self.cleared = true;
            return;
        }
        self.cleared = true;
        if let Some(window) = web_sys::window()
            && let Ok(clear_val) = js_sys::Reflect::get(&window, &JsValue::from_str("clearTimeout"))
            && let Ok(clear_fn) = clear_val.dyn_into::<js_sys::Function>()
        {
            crate::ui::report_browser_error(clear_fn.call1(&window, &self.id), "clear timeout");
        }
    }
}

impl Drop for JsTimeoutHandle {
    fn drop(&mut self) {
        self.clear_inner();
    }
}

/// Schedule a one-shot browser timeout returning a `JsTimeoutHandle` that preserves full JS
/// timer IDs and cancels automatically on `.clear()` or drop.
pub(crate) fn set_js_timeout<F>(cb: F, delay: Duration) -> Option<JsTimeoutHandle>
where
    F: FnOnce() + 'static,
{
    let window = web_sys::window()?;
    let set_val = js_sys::Reflect::get(&window, &JsValue::from_str("setTimeout")).ok()?;
    let set_fn = set_val.dyn_into::<js_sys::Function>().ok()?;
    let fired = Rc::new(Cell::new(false));
    let fired_cb = Rc::clone(&fired);
    let mut cb_opt = Some(cb);
    let closure = Closure::wrap(Box::new(move || {
        fired_cb.set(true);
        if let Some(f) = cb_opt.take() {
            f();
        }
    }) as Box<dyn FnMut()>);
    let delay_ms = u32::try_from(delay.as_millis()).unwrap_or(u32::MAX);
    let id = set_fn
        .call2(
            &window,
            closure.as_ref().unchecked_ref(),
            &JsValue::from_f64(f64::from(delay_ms)),
        )
        .ok()?;
    Some(JsTimeoutHandle {
        id,
        _cb: closure,
        fired,
        cleared: false,
    })
}

/// `Copy` owner-scoped replaceable one-shot timer backed by [`JsTimeoutHandle`].
/// Automatically cancels any pending timer when replaced or when the owner cleans up,
/// and releases the closure handle as soon as the timer fires.
#[derive(Clone, Copy)]
pub struct TimerSlot(StoredValue<(u64, Option<JsTimeoutHandle>), LocalStorage>);

impl TimerSlot {
    pub fn new() -> Self {
        let slot = StoredValue::new_local((0u64, Option::<JsTimeoutHandle>::None));
        on_cleanup(move || {
            let _ = slot.try_update_value(|(gen_id, h)| {
                *gen_id = gen_id.wrapping_add(1);
                if let Some(handle) = h.take() {
                    handle.clear();
                }
            });
        });
        Self(slot)
    }

    pub fn clear(self) {
        let _ = self.0.try_update_value(|(gen_id, h)| {
            *gen_id = gen_id.wrapping_add(1);
            if let Some(handle) = h.take() {
                handle.clear();
            }
        });
    }

    pub fn schedule<F>(self, delay: Duration, cb: F)
    where
        F: FnOnce() + 'static,
    {
        let slot = self.0;
        let _ = slot.try_update_value(|(gen_id, h)| {
            if let Some(handle) = h.take() {
                handle.clear();
            }
            *gen_id = gen_id.wrapping_add(1);
            let my_gen = *gen_id;
            *h = set_js_timeout(
                move || {
                    let _ = slot.try_update_value(|(cur_gen, cur_h)| {
                        if *cur_gen == my_gen {
                            *cur_h = None;
                        }
                    });
                    cb();
                },
                delay,
            );
        });
    }
}

impl Default for TimerSlot {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context;

    use super::*;

    #[test]
    fn alive_guard_flips_false_and_disposes_when_owner_unsets() -> anyhow::Result<()> {
        let owner = Owner::new();
        let (guard, tok) = owner.with(|| {
            let g = AliveGuard::new();
            let t = g.token();
            (g, t)
        });
        let tok = tok.context("expected alive token while owner is active")?;
        assert!(tok.load(Ordering::Acquire));
        assert!(guard.token().is_some());

        owner.unset();
        assert!(!tok.load(Ordering::Acquire));
        assert!(guard.token().is_none());
        Ok(())
    }

    #[test]
    fn gen_counter_advances_monotonically_and_handles_disposal() -> anyhow::Result<()> {
        let owner = Owner::new();
        let counter = owner.with(GenCounter::new);

        let (cur0, arc0) = counter
            .current_token()
            .context("expected initial current_token")?;
        assert_eq!(cur0, 0);
        assert_eq!(arc0.load(Ordering::Acquire), 0);

        let (next1, arc1) = counter.next_token().context("expected first next_token")?;
        assert_eq!(next1, 1);
        assert_eq!(arc0.load(Ordering::Acquire), 1);
        assert_eq!(arc1.load(Ordering::Acquire), 1);

        let (next2, _) = counter.next_token().context("expected second next_token")?;
        assert_eq!(next2, 2);
        assert_eq!(arc1.load(Ordering::Acquire), 2);

        counter.bump();
        let (cur3, _) = counter
            .current_token()
            .context("expected current_token after bump")?;
        assert_eq!(cur3, 3);
        assert_eq!(arc0.load(Ordering::Acquire), 3);

        owner.unset();
        assert!(counter.current_token().is_none());
        assert!(counter.next_token().is_none());
        // Bumping after disposal is a safe no-op.
        counter.bump();
        assert_eq!(arc0.load(Ordering::Acquire), 3);
        Ok(())
    }

    #[test]
    fn step_drag_depth_tracks_nested_enter_leave_and_clamps_at_zero() {
        let (d1, a1) = step_drag_depth(0, 1);
        assert_eq!((d1, a1), (1, true));

        let (d2, a2) = step_drag_depth(d1, 1);
        assert_eq!((d2, a2), (2, true));

        // Leaving a nested child keeps the dropzone active.
        let (d3, a3) = step_drag_depth(d2, -1);
        assert_eq!((d3, a3), (1, true));

        // Leaving the outermost container deactivates the dropzone.
        let (d4, a4) = step_drag_depth(d3, -1);
        assert_eq!((d4, a4), (0, false));

        // Extra dragleave events clamp cleanly at 0.
        assert_eq!(step_drag_depth(0, -1), (0, false));
        assert_eq!(step_drag_depth(-3, -1), (0, false));
        assert_eq!(step_drag_depth(-3, 1), (1, true));
    }
}
