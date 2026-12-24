use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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
    let mut focusables = Vec::new();
    for idx in 0..list.length() {
        if let Some(node) = list.item(idx)
            && let Ok(el) = node.dyn_into::<web_sys::HtmlElement>()
        {
            focusables.push(el);
        }
    }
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
            crate::hooks::try_focus(last);
        }
    } else if active_in_list.is_none() || active_in_list == Some(focusables.len() - 1) {
        ev.prevent_default();
        crate::hooks::try_focus(first);
    }
}

/// A delayed focus request can outlive its target.
pub fn try_focus(el: &web_sys::HtmlElement) -> bool {
    if !el.is_connected() {
        return false;
    }
    let result = el.focus();
    let focused = result.is_ok();
    crate::report_browser_error(result, "focus element");
    focused
}

pub fn scroll_into_view_deferred(id: String) {
    crate::report_browser_error(
        set_timeout_with_handle(
            move || {
                if let Some(el) = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.get_element_by_id(&id))
                {
                    el.scroll_into_view();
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
    crate::report_browser_error(
        set_timeout_with_handle(
            move || {
                try_focus(&el);
            },
            std::time::Duration::ZERO,
        ),
        "schedule focus",
    );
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
pub struct JsTimeoutHandle {
    id: JsValue,
    _cb: Closure<dyn FnMut()>,
    cleared: bool,
}

impl JsTimeoutHandle {
    pub fn clear(mut self) {
        self.clear_inner();
    }

    fn clear_inner(&mut self) {
        if self.cleared {
            return;
        }
        self.cleared = true;
        if let Some(window) = web_sys::window()
            && let Ok(clear_val) = js_sys::Reflect::get(&window, &JsValue::from_str("clearTimeout"))
            && let Ok(clear_fn) = clear_val.dyn_into::<js_sys::Function>()
        {
            crate::report_browser_error(clear_fn.call1(&window, &self.id), "clear timeout");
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
pub fn set_js_timeout<F>(cb: F, delay_ms: u32) -> Option<JsTimeoutHandle>
where
    F: FnOnce() + 'static,
{
    let window = web_sys::window()?;
    let set_val = js_sys::Reflect::get(&window, &JsValue::from_str("setTimeout")).ok()?;
    let set_fn = set_val.dyn_into::<js_sys::Function>().ok()?;
    let mut cb_opt = Some(cb);
    let closure = Closure::wrap(Box::new(move || {
        if let Some(f) = cb_opt.take() {
            f();
        }
    }) as Box<dyn FnMut()>);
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
        cleared: false,
    })
}
