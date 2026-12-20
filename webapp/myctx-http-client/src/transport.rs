use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use gloo_net::http::Request;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use web_sys::{AbortController, AbortSignal, FormData, RequestCredentials};

use crate::error::{ApiClientError, End, parse_api_error_for_effect};
use crate::request::{
    ApiRequest, HttpMethod, RequestBody, ResponseDecoder, Timeout, TimeoutPolicy,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopCause {
    Caller,
    Timeout,
    Dropped,
}

fn record_and_abort(
    cause: &Cell<Option<StopCause>>,
    controller: &AbortController,
    requested: StopCause,
) {
    if cause.get().is_none() {
        cause.set(Some(requested));
        // Always abort with no custom reason so gloo-net's Error conversion receives a standard
        // DOMException AbortError rather than hitting an unreachable! on non-Error JS values.
        controller.abort();
    }
}

struct BrowserTimer {
    handle: i32,
    _closure: Closure<dyn FnMut()>,
}

impl BrowserTimer {
    fn arm(
        duration: Duration,
        cause: Rc<Cell<Option<StopCause>>>,
        controller: AbortController,
    ) -> Result<Self, ApiClientError> {
        let millis = duration.as_millis();
        let delay_ms = if millis == 0 {
            1i32
        } else {
            i32::try_from(millis).map_err(|_| {
                ApiClientError::local("Request timeout exceeds browser timer limit.")
            })?
        };
        let window = web_sys::window().ok_or_else(|| {
            ApiClientError::local("Browser window unavailable for timeout timer.")
        })?;
        let closure = Closure::<dyn FnMut()>::new(move || {
            record_and_abort(&cause, &controller, StopCause::Timeout);
        });
        let handle = window
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                closure.as_ref().unchecked_ref(),
                delay_ms,
            )
            .map_err(|_| ApiClientError::local("Failed scheduling request timeout timer."))?;
        Ok(Self {
            handle,
            _closure: closure,
        })
    }
}

impl Drop for BrowserTimer {
    fn drop(&mut self) {
        if let Some(window) = web_sys::window() {
            window.clear_timeout_with_handle(self.handle);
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
            .map_err(|_| ApiClientError::local("Failed attaching request abort listener."))?;
        Ok(Self {
            signal: signal.clone(),
            closure,
        })
    }
}

impl Drop for CallerAbortListener {
    fn drop(&mut self) {
        let _ = self
            .signal
            .remove_event_listener_with_callback("abort", self.closure.as_ref().unchecked_ref());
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
        let controller = AbortController::new()
            .map_err(|_| ApiClientError::local("Failed creating request AbortController."))?;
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

fn build_gloo_request(
    csrf_token: &str,
    method: HttpMethod,
    path: &str,
    requires_csrf: bool,
    body: RequestBody,
    signal: &AbortSignal,
) -> Result<Request, ApiClientError> {
    let mut builder = match method {
        HttpMethod::Get => Request::get(path),
        HttpMethod::Post => Request::post(path),
        HttpMethod::Put => Request::put(path),
        HttpMethod::Patch => Request::patch(path),
        HttpMethod::Delete => Request::delete(path),
    }
    .credentials(RequestCredentials::SameOrigin)
    .abort_signal(Some(signal));

    if requires_csrf {
        builder = builder.header("X-CSRF-Token", csrf_token);
    }

    match body {
        RequestBody::None => builder
            .build()
            .map_err(|err| ApiClientError::local(format!("Failed building request: {err}"))),
        RequestBody::EmptyJson => builder
            .header("Content-Type", "application/json")
            .body("{}")
            .map_err(|err| ApiClientError::local(format!("Failed building request: {err}"))),
        RequestBody::Json(payload) => {
            let json = payload.map_err(ApiClientError::local)?;
            builder
                .header("Content-Type", "application/json")
                .body(json)
                .map_err(|err| ApiClientError::local(format!("Failed building request: {err}")))
        }
        RequestBody::Blob(blob) => builder
            .header("Content-Type", "application/octet-stream")
            .body(&blob)
            .map_err(|err| ApiClientError::local(format!("Failed building blob request: {err}"))),
        RequestBody::MultipartForm { file, description } => {
            let form = FormData::new()
                .map_err(|_| ApiClientError::local("Failed to construct upload form."))?;
            if let Some(desc) = description {
                let _ = form.append_with_str("description", &desc);
            }
            form.append_with_blob_and_filename("file", &file, &file.name())
                .map_err(|_| ApiClientError::local("Failed to attach file to upload request."))?;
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
    timeout_override: Timeout,
    caller_signal: Option<&AbortSignal>,
) -> Result<T, ApiClientError> {
    let deadline = policy.resolve(req.route_group, req.effect, timeout_override);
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

    if !ok {
        return Err(parse_api_error_for_effect(
            effect,
            status,
            &text,
            retry_after,
        ));
    }

    decoder.decode(effect, status, &text, retry_after)
}
