use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use gloo_net::http::Request;
use myctx_console_api::CONSOLE_VERSION_HEADER;
use myctx_console_api::endpoint::Method;
use myctx_hidden_text::{is_invisible, mark_hidden};
use serde_json::Value;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{AbortController, AbortSignal, FormData, RequestCredentials, RequestMode};

use crate::api::app_version::{UPDATED, note_version};
use crate::api::error::{ApiClientError, End, parse_api_error_for_effect};
use crate::api::request::{ApiRequest, RequestBody, ResponseDecoder, TimeoutPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopCause {
    Caller,
    Timeout,
    Dropped,
}

fn record_first_cause(cause: &Cell<Option<StopCause>>, requested: StopCause) -> bool {
    if cause.get().is_none() {
        cause.set(Some(requested));
        true
    } else {
        false
    }
}

fn record_and_abort(
    cause: &Cell<Option<StopCause>>,
    controller: &AbortController,
    requested: StopCause,
) {
    if record_first_cause(cause, requested) {
        // Always abort with no custom reason so gloo-net's Error conversion receives a standard
        // DOMException AbortError rather than hitting an unreachable! on non-Error JS values.
        controller.abort();
    }
}

fn duration_to_timer_ms(duration: Duration) -> Result<i32, ApiClientError> {
    // Round fractional milliseconds upward consistently so sub-millisecond and fractional
    // deadlines (e.g. 0.25ms -> 1ms, 1.5ms -> 2ms) never fire early.
    let millis = duration.as_nanos().div_ceil(1_000_000);
    i32::try_from(millis).map_err(|_out_of_range| {
        ApiClientError::local("Request timeout exceeds browser timer limit.")
    })
}

struct BrowserTimer {
    handle: JsValue,
    _closure: Closure<dyn FnMut()>,
}

impl BrowserTimer {
    fn arm(
        duration: Duration,
        cause: Rc<Cell<Option<StopCause>>>,
        controller: AbortController,
    ) -> Result<Self, ApiClientError> {
        let delay_ms = duration_to_timer_ms(duration)?;
        let window = web_sys::window().ok_or_else(|| {
            ApiClientError::local("Browser window unavailable for timeout timer.")
        })?;
        // Invoke window.setTimeout dynamically so the opaque JS handle is preserved without
        // i32 truncation (e.g. >2^31 numeric IDs in fake-clock test harnesses or shims).
        let set_timeout = js_sys::Reflect::get(&window, &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
            .ok_or_else(|| ApiClientError::local("window.setTimeout is unavailable."))?;
        let closure = Closure::<dyn FnMut()>::new(move || {
            record_and_abort(&cause, &controller, StopCause::Timeout);
        });
        let handle = set_timeout
            .call2(
                &window,
                closure.as_ref(),
                &JsValue::from_f64(f64::from(delay_ms)),
            )
            .map_err(|_js_error| {
                ApiClientError::local("Failed scheduling request timeout timer.")
            })?;
        Ok(Self {
            handle,
            _closure: closure,
        })
    }
}

impl Drop for BrowserTimer {
    fn drop(&mut self) {
        if let Some(window) = web_sys::window()
            && let Ok(clear_fn) = js_sys::Reflect::get(&window, &JsValue::from_str("clearTimeout"))
            && let Ok(func) = clear_fn.dyn_into::<js_sys::Function>()
            && func.call1(&window, &self.handle).is_err()
        {
            web_sys::console::warn_1(&"Failed to clear request timer.".into());
        }
    }
}

struct CallerAbortListener {
    signal: AbortSignal,
    closure: Closure<dyn FnMut()>,
}

impl CallerAbortListener {
    fn attach(
        signal: &AbortSignal,
        cause: Rc<Cell<Option<StopCause>>>,
        controller: AbortController,
    ) -> Result<Self, ApiClientError> {
        let closure = Closure::<dyn FnMut()>::new(move || {
            record_and_abort(&cause, &controller, StopCause::Caller);
        });
        signal
            .add_event_listener_with_callback("abort", closure.as_ref().unchecked_ref())
            .map_err(|_js_error| {
                ApiClientError::local("Failed attaching request abort listener.")
            })?;
        Ok(Self {
            signal: signal.clone(),
            closure,
        })
    }
}

impl Drop for CallerAbortListener {
    fn drop(&mut self) {
        if self
            .signal
            .remove_event_listener_with_callback("abort", self.closure.as_ref().unchecked_ref())
            .is_err()
        {
            web_sys::console::warn_1(&"Failed to remove abort listener.".into());
        }
    }
}

/// RAII cancellation and deadline guard owning a fresh per-request `AbortController`.
/// Bridges caller `AbortSignal` + optional `setTimeout` into the private controller,
/// tracks first-wins stop cause, clears browser handles on completion, and aborts the
/// underlying Fetch if the request future is dropped mid-flight.
struct Deadline {
    controller: AbortController,
    cause: Rc<Cell<Option<StopCause>>>,
    timer: Option<BrowserTimer>,
    caller_listener: Option<CallerAbortListener>,
    finished: bool,
}

impl Deadline {
    fn new(
        caller_signal: Option<&AbortSignal>,
        timeout: Option<Duration>,
    ) -> Result<Self, ApiClientError> {
        if caller_signal.is_some_and(AbortSignal::aborted) {
            return Err(ApiClientError::caller_aborted_before_dispatch());
        }
        if timeout == Some(Duration::ZERO) {
            return Err(ApiClientError::timed_out_before_dispatch());
        }
        let controller = AbortController::new().map_err(|_js_error| {
            ApiClientError::local("Failed creating request AbortController.")
        })?;
        let cause = Rc::new(Cell::new(None));

        let caller_listener = match caller_signal {
            Some(sig) => {
                let listener =
                    CallerAbortListener::attach(sig, Rc::clone(&cause), controller.clone())?;
                if sig.aborted() {
                    return Err(ApiClientError::caller_aborted_before_dispatch());
                }
                Some(listener)
            }
            None => None,
        };

        let timer = match timeout {
            Some(dur) => Some(BrowserTimer::arm(
                dur,
                Rc::clone(&cause),
                controller.clone(),
            )?),
            None => None,
        };

        Ok(Self {
            controller,
            cause,
            timer,
            caller_listener,
            finished: false,
        })
    }

    fn signal(&self) -> AbortSignal {
        self.controller.signal()
    }

    fn cause(&self) -> Option<StopCause> {
        self.cause.get()
    }

    fn finish(&mut self) {
        self.finished = true;
        self.timer.take();
        self.caller_listener.take();
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        self.timer.take();
        self.caller_listener.take();
        if !self.finished {
            record_and_abort(&self.cause, &self.controller, StopCause::Dropped);
        }
    }
}

fn validate_same_origin_path(path: &str) -> Result<(), ApiClientError> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains('\\')
        || path.chars().any(char::is_control)
    {
        return Err(ApiClientError::local(
            "Console API requests must target a same-origin relative path starting with '/'.",
        ));
    }
    Ok(())
}

fn build_gloo_request(
    csrf_token: &str,
    method: Method,
    path: &str,
    requires_csrf: bool,
    body: RequestBody,
    signal: &AbortSignal,
) -> Result<Request, ApiClientError> {
    let mut builder = match method {
        Method::Get => Request::get(path),
        Method::Post => Request::post(path),
        Method::Put => Request::put(path),
        Method::Patch => Request::patch(path),
        Method::Delete => Request::delete(path),
    }
    .mode(RequestMode::SameOrigin)
    .credentials(RequestCredentials::SameOrigin)
    .abort_signal(Some(signal));

    if requires_csrf {
        builder = builder.header("X-CSRF-Token", csrf_token);
    }

    match body {
        RequestBody::None => builder
            .build()
            .map_err(|err| ApiClientError::local(format!("Failed building request: {err}"))),
        RequestBody::Json(payload) => {
            let json = payload.map_err(|err| {
                ApiClientError::local(format!("Failed serializing request: {err}"))
            })?;
            builder
                .header("Content-Type", "application/json")
                .body(json)
                .map_err(|err| ApiClientError::local(format!("Failed building request: {err}")))
        }
        RequestBody::Blob(blob) => builder
            .header("Content-Type", "application/octet-stream")
            .body(&blob)
            .map_err(|err| ApiClientError::local(format!("Failed building blob request: {err}"))),
        RequestBody::MultipartForm {
            file,
            filename,
            description,
            details,
        } => {
            let form = FormData::new()
                .map_err(|_js_error| ApiClientError::local("Failed to construct upload form."))?;
            if let Some(desc) = description {
                form.append_with_str("description", &desc)
                    .map_err(|_js_error| {
                        ApiClientError::local("Failed to attach description to upload request.")
                    })?;
            }
            if let Some(details) = details {
                let details = details.map_err(|err| {
                    ApiClientError::local(format!("Failed serializing request: {err}"))
                })?;
                form.append_with_str("details", &details)
                    .map_err(|_js_error| {
                        ApiClientError::local("Failed to attach details to upload request.")
                    })?;
            }
            let effective_name = filename.unwrap_or_else(|| file.name());
            form.append_with_blob_and_filename("file", &file, &effective_name)
                .map_err(|_js_error| {
                    ApiClientError::local("Failed to attach file to upload request.")
                })?;
            builder.body(form).map_err(|err| {
                ApiClientError::local(format!("Failed preparing upload request: {err}"))
            })
        }
    }
}

fn classify_end(cause: Option<StopCause>, fallback: End) -> End {
    match cause {
        Some(StopCause::Caller) => End::Caller,
        Some(StopCause::Timeout) => End::Timeout,
        Some(StopCause::Dropped) | None => fallback,
    }
}

pub(crate) async fn execute<T>(
    csrf_token: &str,
    policy: &TimeoutPolicy,
    req: ApiRequest<T>,
    caller_signal: Option<&AbortSignal>,
) -> Result<T, ApiClientError> {
    validate_same_origin_path(&req.path)?;
    let deadline = policy.resolve(req.route_group, req.effect);
    let mut guard = Deadline::new(caller_signal, deadline)?;
    let signal = guard.signal();

    let effect = req.effect;
    let method = req.method;
    let requires_csrf = req.requires_csrf();
    let ApiRequest {
        path,
        body,
        decoder,
        ..
    } = req;

    let http_req = match build_gloo_request(csrf_token, method, &path, requires_csrf, body, &signal)
    {
        Ok(r) => r,
        Err(err) => {
            guard.finish();
            return Err(err);
        }
    };

    let resp = http_req.send().await.map_err(|err| {
        let end = classify_end(guard.cause(), End::Network);
        guard.finish();
        ApiClientError::transport(effect, end, None, None, &err.to_string())
    })?;

    let status = resp.status();
    let ok = resp.ok();
    let retry_after = resp.headers().get("Retry-After");
    let updated = note_version(resp.headers().get(CONSOLE_VERSION_HEADER).as_deref());

    if ok && let ResponseDecoder::Empty(make) = decoder {
        guard.finish();
        return Ok(make());
    }

    let text = resp.text().await.map_err(|err| {
        let end = classify_end(guard.cause(), End::BodyRead);
        guard.finish();
        ApiClientError::transport(
            effect,
            end,
            Some(status),
            retry_after.clone(),
            &err.to_string(),
        )
    })?;

    guard.finish();

    // Here for all texts at once: titles, names, previews and the editor.
    // The server refuses new ones, but older texts and mails can still have them.
    let text = mark_texts(text);

    if !ok {
        return Err(parse_api_error_for_effect(
            effect,
            status,
            &text,
            retry_after,
        ));
    }

    decoder
        .decode(effect, status, &text, retry_after)
        .map_err(|err| ApiClientError {
            message: if updated {
                UPDATED.to_string()
            } else {
                err.message
            },
            ..err
        })
}

/// Marks each text of the answer on its own, because the rule looks at whole lines.
fn mark_texts(json: String) -> String {
    if !json.contains(is_invisible) {
        return json;
    }
    match serde_json::from_str(&json) {
        Ok(mut value) => {
            mark_value(&mut value);
            value.to_string()
        }
        Err(_) => mark_hidden(&json),
    }
}

fn mark_value(value: &mut Value) {
    match value {
        Value::String(text) => *text = mark_hidden(text),
        Value::Array(values) => values.iter_mut().for_each(mark_value),
        Value::Object(fields) => fields.values_mut().for_each(mark_value),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_ms_conversion_handles_sub_ms_bounds_and_overflow() {
        assert_eq!(duration_to_timer_ms(Duration::from_micros(250)), Ok(1));
        assert_eq!(duration_to_timer_ms(Duration::from_millis(1)), Ok(1));
        assert_eq!(duration_to_timer_ms(Duration::from_micros(1_500)), Ok(2));
        assert_eq!(duration_to_timer_ms(Duration::from_secs(40)), Ok(40_000));
        assert_eq!(
            duration_to_timer_ms(Duration::from_millis(u64::from(i32::MAX as u32))),
            Ok(i32::MAX)
        );
        let overflow = duration_to_timer_ms(Duration::from_millis(u64::from(i32::MAX as u32) + 1));
        assert!(matches!(
            overflow,
            Err(err) if err.status == 0 && !err.aborted && !err.timed_out && !err.ambiguous
        ));
    }

    #[test]
    fn each_text_of_an_answer_is_marked_on_its_own() {
        let marked = |json: &str| mark_texts(json.to_owned());
        // The Hebrew title gives the sign of direction in the name no use.
        assert_eq!(
            marked(
                "{\"name\":\"a\u{200F}b\",\"tags\":[\"s\u{FE0F}\",1.5,null],\"title\":\"\u{5D0}\u{200F}!\"}"
            ),
            "{\"name\":\"a\u{FFFD}b\",\"tags\":[\"s\u{FFFD}\",1.5,null],\"title\":\"\u{5D0}\u{200F}!\"}"
        );
        // The next line of the same text gives it no use either.
        assert_eq!(
            marked("[\"\u{5D0}\\n\u{200F}a\"]"),
            "[\"\u{5D0}\\n\u{FFFD}a\"]"
        );
        assert_eq!(marked("{ \"a\": 1 }"), "{ \"a\": 1 }");
        assert_eq!(marked("Bad gateway\u{202E}"), "Bad gateway\u{FFFD}");
    }

    #[test]
    fn first_stop_cause_wins_race_deterministically() {
        let cause = Cell::new(None);
        assert!(record_first_cause(&cause, StopCause::Timeout));
        assert!(!record_first_cause(&cause, StopCause::Caller));
        assert!(!record_first_cause(&cause, StopCause::Dropped));
        assert_eq!(cause.get(), Some(StopCause::Timeout));
        assert_eq!(classify_end(cause.get(), End::Network), End::Timeout);

        let caller_first = Cell::new(None);
        assert!(record_first_cause(&caller_first, StopCause::Caller));
        assert!(!record_first_cause(&caller_first, StopCause::Timeout));
        assert_eq!(classify_end(caller_first.get(), End::BodyRead), End::Caller);

        assert_eq!(
            classify_end(Some(StopCause::Dropped), End::Network),
            End::Network
        );
        assert_eq!(classify_end(None, End::BodyRead), End::BodyRead);
    }

    #[test]
    fn same_origin_path_validation_rejects_cross_origin_and_malformed_urls() {
        assert!(validate_same_origin_path("/api/circles").is_ok());
        assert!(validate_same_origin_path("/api/content/records?query=test").is_ok());
        assert!(validate_same_origin_path("https://evil.example/api/circles").is_err());
        assert!(validate_same_origin_path("//evil.example/api/circles").is_err());
        assert!(validate_same_origin_path("/\\evil.example/api").is_err());
        assert!(validate_same_origin_path("api/circles").is_err());
        assert!(validate_same_origin_path("/api/circles\r\nX-Injected: 1").is_err());
    }
}
