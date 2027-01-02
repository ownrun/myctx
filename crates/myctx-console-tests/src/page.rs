use std::collections::HashMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::{FutureExt, StreamExt, TryStreamExt};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{Mutex, broadcast};
use url::Url;

use crate::cdp::{CdpConnection, CdpEvent};
use crate::js_helpers::FAKE_CLOCK_INIT_JS;
use crate::locator::{Locator, NameMatch, QueryStep};

/// Incoming intercepted browser HTTP request delivered to `page.route(...)` handlers.
#[derive(Debug, Clone)]
pub struct RouteRequest {
    pub url: String,
    pub method: String,
    pub headers: HashMap<String, String>,
    pub post_data: Option<String>,
}

impl RouteRequest {
    pub fn parsed_url(&self) -> Result<Url> {
        Url::parse(&self.url).with_context(|| format!("parse route URL {}", self.url))
    }

    pub fn post_data_json(&self) -> Result<Value> {
        let raw = self.post_data.as_deref().unwrap_or("");
        serde_json::from_str(raw).with_context(|| format!("parse JSON body from {}", self.url))
    }

    /// Deserialize the request body into a typed `myctx-console-api` request payload.
    pub fn post_data_as<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        let raw = self.post_data.as_deref().unwrap_or("");
        serde_json::from_str(raw)
            .with_context(|| format!("deserialize typed JSON body from {}", self.url))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Return `true` when `x-csrf-token` matches `expected`.
    pub fn has_csrf(&self, expected: &str) -> bool {
        self.header("x-csrf-token") == Some(expected)
    }

    /// Return the first decoded query parameter value matching `key`, if present.
    pub fn query_param(&self, key: &str) -> Option<String> {
        let parsed = Url::parse(&self.url).ok()?;
        parsed
            .query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }
}

/// Response returned by a `page.route(...)` handler.
#[derive(Debug, Clone)]
pub enum RouteAction {
    Fulfill {
        status: u16,
        content_type: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Abort,
    Continue,
}

impl RouteAction {
    /// Fail closed with HTTP 405 Method Not Allowed for unexpected request methods.
    pub fn method_not_allowed(method: &str) -> Self {
        Self::json_status(
            405,
            crate::fixtures::api_error(format!("Unexpected HTTP method: {method}")),
        )
    }

    pub fn from_result(res: Result<Self>) -> Self {
        match res {
            Ok(action) => action,
            Err(err) => Self::Fulfill {
                status: 500,
                content_type: "text/plain; charset=utf-8".to_string(),
                headers: Vec::new(),
                body: format!("RouteAction::from_result handler failed: {err:#}").into_bytes(),
            },
        }
    }

    pub fn json(value: impl serde::Serialize) -> Self {
        Self::json_status(200, value)
    }

    pub fn json_status(status: u16, value: impl serde::Serialize) -> Self {
        match serde_json::to_vec(&value) {
            Ok(body) => Self::Fulfill {
                status,
                content_type: "application/json".to_string(),
                headers: Vec::new(),
                body,
            },
            Err(err) => Self::Fulfill {
                status: 500,
                content_type: "text/plain; charset=utf-8".to_string(),
                headers: Vec::new(),
                body: format!("RouteAction::json_status serialization failed: {err}").into_bytes(),
            },
        }
    }

    pub fn text(status: u16, content_type: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self::Fulfill {
            status,
            content_type: content_type.into(),
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        if let Self::Fulfill { headers, .. } = &mut self {
            headers.push((name.into(), value.into()));
        }
        self
    }
}

type RouteFuture = Pin<Box<dyn Future<Output = RouteAction> + Send + 'static>>;
type RouteHandler = Arc<dyn Fn(RouteRequest) -> RouteFuture + Send + Sync>;

struct RegisteredRoute {
    pattern: String,
    handler: RouteHandler,
}

/// Observed browser HTTP response for `page.wait_for_response(...)`.
#[derive(Debug, Clone)]
pub struct WaitResponse {
    pub url: String,
    pub status: u16,
    pub body: Vec<u8>,
}

impl WaitResponse {
    pub fn json(&self) -> Result<Value> {
        serde_json::from_slice(&self.body)
            .with_context(|| format!("decode JSON response from {}", self.url))
    }
}

/// Completed browser file download captured via CDP `Browser.setDownloadBehavior`.
#[derive(Debug, Clone)]
pub struct Download {
    pub path: PathBuf,
    pub suggested_filename: String,
}

impl Download {
    pub async fn read_to_string(&self) -> Result<String> {
        tokio::fs::read_to_string(&self.path)
            .await
            .with_context(|| format!("read downloaded file {}", self.path.display()))
    }
}

struct PageInner {
    conn: Arc<CdpConnection>,
    browser_context_id: String,
    target_id: String,
    session_id: String,
    routes: Arc<Mutex<Vec<RegisteredRoute>>>,
    fetch_enabled: Mutex<bool>,
    page_errors: Arc<Mutex<Vec<String>>>,
    downloads_dir: TempDir,
    uploads_dir: TempDir,
    upload_seq: AtomicU64,
    closed: Mutex<bool>,
    _event_task: tokio::task::JoinHandle<()>,
}

/// Isolated browser page inside its own Chrome incognito `BrowserContext`.
#[derive(Clone)]
pub struct Page {
    inner: Arc<PageInner>,
}

/// RAII wrapper around [`Page`] that enforces zero uncaught `pageerror` exceptions on close.
pub struct PageGuard {
    page: Page,
    verified: bool,
}

impl PageGuard {
    pub fn new(page: Page) -> Self {
        Self {
            page,
            verified: false,
        }
    }

    /// Close the browser page/context and assert zero uncaught `pageerror` exceptions occurred.
    pub async fn close(mut self) -> Result<()> {
        self.verified = true;
        self.page.close_and_check_errors().await
    }
}

impl std::ops::Deref for PageGuard {
    type Target = Page;

    fn deref(&self) -> &Self::Target {
        &self.page
    }
}

impl Drop for PageGuard {
    fn drop(&mut self) {
        if !self.verified {
            let page = self.page.clone();
            if let Ok(rt) = crate::cdp::shared_runtime() {
                rt.spawn(async move {
                    drop(page.close_raw().await);
                });
            }
        }
    }
}

impl Page {
    pub(crate) async fn init(
        conn: Arc<CdpConnection>,
        browser_context_id: String,
        target_id: String,
        session_id: String,
        width: u32,
        height: u32,
    ) -> Result<Self> {
        let downloads_dir = tempfile::tempdir().context("create downloads temp dir")?;
        let uploads_dir = tempfile::tempdir().context("create uploads temp dir")?;

        conn.send(Some(&session_id), "Page.enable", json!({}))
            .await?;
        conn.send(Some(&session_id), "Runtime.enable", json!({}))
            .await?;
        conn.send(Some(&session_id), "DOM.enable", json!({}))
            .await?;
        conn.send(Some(&session_id), "Network.enable", json!({}))
            .await?;
        conn.send(
            Some(&session_id),
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": width,
                "height": height,
                "deviceScaleFactor": 1,
                "mobile": false,
            }),
        )
        .await?;
        conn.send(
            None,
            "Browser.setDownloadBehavior",
            json!({
                "behavior": "allowAndName",
                "browserContextId": browser_context_id,
                "downloadPath": downloads_dir.path().to_string_lossy(),
                "eventsEnabled": true,
            }),
        )
        .await?;

        let routes: Arc<Mutex<Vec<RegisteredRoute>>> = Arc::new(Mutex::new(Vec::new()));
        let page_errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let mut evt_rx = conn.subscribe();
        let conn_bg = Arc::clone(&conn);
        let sid_bg = session_id.clone();
        let routes_bg = Arc::clone(&routes);
        let errors_bg = Arc::clone(&page_errors);

        let rt = crate::cdp::shared_runtime()?;
        let event_task = rt.spawn(async move {
            loop {
                let evt = match evt_rx.recv().await {
                    Ok(evt) => evt,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if evt.session_id.as_deref() != Some(sid_bg.as_str()) {
                    continue;
                }
                match evt.method.as_str() {
                    "Runtime.exceptionThrown" => {
                        let msg = evt
                            .params
                            .pointer("/exceptionDetails/exception/description")
                            .or_else(|| evt.params.pointer("/exceptionDetails/text"))
                            .and_then(Value::as_str)
                            .unwrap_or("Uncaught page exception")
                            .to_string();
                        errors_bg.lock().await.push(msg);
                    }
                    "Fetch.requestPaused" => {
                        let conn_req = Arc::clone(&conn_bg);
                        let sid_req = sid_bg.clone();
                        let routes_req = Arc::clone(&routes_bg);
                        let errors_req = Arc::clone(&errors_bg);
                        let params = evt.params;
                        tokio::spawn(async move {
                            handle_paused_request(
                                conn_req, sid_req, routes_req, errors_req, params,
                            )
                            .await;
                        });
                    }
                    _ => {}
                }
            }
        });

        Ok(Self {
            inner: Arc::new(PageInner {
                conn,
                browser_context_id,
                target_id,
                session_id,
                routes,
                fetch_enabled: Mutex::new(false),
                page_errors,
                downloads_dir,
                uploads_dir,
                upload_seq: AtomicU64::new(1),
                closed: Mutex::new(false),
                _event_task: event_task,
            }),
        })
    }

    pub fn default_timeout(&self) -> Duration {
        Duration::from_secs(10)
    }

    pub(crate) async fn cdp_send(&self, method: &str, params: Value) -> Result<Value> {
        self.inner
            .conn
            .send(Some(&self.inner.session_id), method, params)
            .await
    }

    pub async fn add_init_script(&self, script: &str) -> Result<()> {
        self.cdp_send(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": script }),
        )
        .await?;
        Ok(())
    }

    pub async fn set_viewport_size(&self, width: u32, height: u32) -> Result<()> {
        self.cdp_send(
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": width,
                "height": height,
                "deviceScaleFactor": 1,
                "mobile": false,
            }),
        )
        .await?;
        Ok(())
    }

    pub async fn emulate_color_scheme(&self, scheme: &str) -> Result<()> {
        self.cdp_send(
            "Emulation.setEmulatedMedia",
            json!({
                "features": [{ "name": "prefers-color-scheme", "value": scheme }],
            }),
        )
        .await?;
        Ok(())
    }

    /// Intercept matching browser requests (LIFO precedence, matching Playwright `page.route`).
    pub async fn route<F, Fut>(&self, pattern: impl Into<String>, handler: F) -> Result<()>
    where
        F: Fn(RouteRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = RouteAction> + Send + 'static,
    {
        let wrapped: RouteHandler = Arc::new(move |req| Box::pin(handler(req)));
        self.inner.routes.lock().await.push(RegisteredRoute {
            pattern: pattern.into(),
            handler: wrapped,
        });

        let mut enabled = self.inner.fetch_enabled.lock().await;
        if !*enabled {
            self.cdp_send(
                "Fetch.enable",
                json!({
                    "patterns": [{ "urlPattern": "*", "requestStage": "Request" }],
                }),
            )
            .await?;
            *enabled = true;
        }
        Ok(())
    }

    /// Intercept matching browser requests and fulfill with a pre-serialized JSON response.
    pub async fn route_json(
        &self,
        pattern: impl Into<String>,
        value: impl serde::Serialize,
    ) -> Result<()> {
        let body = serde_json::to_vec(&value).context("serialize static route JSON body")?;
        self.route(pattern, move |_| {
            let body = body.clone();
            async move {
                RouteAction::Fulfill {
                    status: 200,
                    content_type: "application/json".to_string(),
                    headers: Vec::new(),
                    body,
                }
            }
        })
        .await
    }

    /// Remove previously registered route handlers matching `pattern`.
    /// Answer every request of this method with the same JSON, and keep the bodies that were sent.
    pub async fn record_json(
        &self,
        pattern: impl Into<String>,
        method: &'static str,
        answer: impl serde::Serialize,
    ) -> Result<Arc<Mutex<Vec<Value>>>> {
        self.record_json_status(pattern, method, 200, answer).await
    }

    /// Gives these answers one after the other, the last one again and again, and keeps what was sent.
    pub async fn answer_in_turn(
        &self,
        pattern: impl Into<String>,
        method: &'static str,
        answers: Vec<RouteAction>,
    ) -> Result<Arc<Mutex<Vec<Value>>>> {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let keep = Arc::clone(&sent);
        self.route(pattern, move |req| {
            let (keep, answers) = (Arc::clone(&keep), answers.clone());
            async move {
                if req.method != method {
                    return RouteAction::method_not_allowed(&req.method);
                }
                let Ok(body) = req.post_data_json() else {
                    return RouteAction::Abort;
                };
                let mut sent = keep.lock().await;
                let answer = answers.get(sent.len()).or(answers.last()).cloned();
                sent.push(body);
                answer.unwrap_or(RouteAction::Abort)
            }
        })
        .await?;
        Ok(sent)
    }

    pub async fn record_json_status(
        &self,
        pattern: impl Into<String>,
        method: &'static str,
        status: u16,
        answer: impl serde::Serialize,
    ) -> Result<Arc<Mutex<Vec<Value>>>> {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let keep = Arc::clone(&sent);
        let answer = serde_json::to_value(answer).context("serialize recorded route answer")?;
        self.route(pattern, move |req| {
            let (keep, answer) = (Arc::clone(&keep), answer.clone());
            async move {
                if req.method != method {
                    return RouteAction::method_not_allowed(&req.method);
                }
                RouteAction::from_result(match req.post_data_json() {
                    Ok(body) => {
                        keep.lock().await.push(body);
                        Ok(RouteAction::json_status(status, answer))
                    }
                    Err(err) => Err(err),
                })
            }
        })
        .await?;
        Ok(sent)
    }

    /// With `MYCTX_SCREENSHOTS`, save the page into this directory, wide and as a phone, light and dark.
    pub async fn screenshots(&self, name: &str) -> Result<()> {
        let Some(directory) = std::env::var_os("MYCTX_SCREENSHOTS").map(PathBuf::from) else {
            return Ok(());
        };
        tokio::fs::create_dir_all(&directory).await?;
        for (look, width, height, scheme) in [
            ("phone-light", 390, 844, "light"),
            ("phone-dark", 390, 844, "dark"),
            ("wide-dark", 1440, 960, "dark"),
            ("wide-light", 1440, 960, "light"),
        ] {
            self.set_viewport_size(width, height).await?;
            self.emulate_color_scheme(scheme).await?;
            // Let colors and sizes finish their transitions.
            tokio::time::sleep(Duration::from_millis(400)).await;
            let shot = self
                .cdp_send("Page.captureScreenshot", json!({ "format": "png" }))
                .await?;
            let data = shot["data"].as_str().context("screenshot has no data")?;
            tokio::fs::write(
                directory.join(format!("{name}-{look}.png")),
                BASE64.decode(data)?,
            )
            .await?;
        }
        self.set_viewport_size(1440, 960).await?;
        self.emulate_color_scheme("light").await
    }

    pub async fn unroute(&self, pattern: &str) -> Result<()> {
        let mut routes = self.inner.routes.lock().await;
        routes.retain(|r| r.pattern != pattern);
        Ok(())
    }

    pub async fn goto(&self, url: &str) -> Result<()> {
        let mut rx = self.inner.conn.subscribe();
        let res = self
            .cdp_send("Page.navigate", json!({ "url": url }))
            .await?;
        if let Some(err) = res.get("errorText").and_then(Value::as_str) {
            anyhow::bail!("Page.navigate to {url} failed: {err}");
        }
        wait_for_dom_content_loaded(&self.inner.session_id, &mut rx, self.default_timeout()).await
    }

    pub async fn reload(&self) -> Result<()> {
        let mut rx = self.inner.conn.subscribe();
        self.cdp_send("Page.reload", json!({})).await?;
        wait_for_dom_content_loaded(&self.inner.session_id, &mut rx, self.default_timeout()).await
    }

    pub async fn url(&self) -> Result<String> {
        let val = self.eval_json("window.location.href").await?;
        Ok(val.as_str().unwrap_or_default().to_string())
    }

    pub async fn wait_for_url<F>(&self, predicate: F) -> Result<String>
    where
        F: Fn(&Url) -> bool,
    {
        let limit = self.default_timeout();
        let deadline = tokio::time::Instant::now() + limit;
        let mut last_url = String::new();
        loop {
            match self.url().await {
                Ok(current) => {
                    if let Ok(parsed) = Url::parse(&current)
                        && predicate(&parsed)
                    {
                        return Ok(current);
                    }
                    last_url = current;
                }
                Err(err) if is_transient_nav_error(&err) => {}
                Err(err) => return Err(err),
            }
            if tokio::time::Instant::now() >= deadline {
                anyhow::bail!(
                    "Timed out after {}ms waiting for URL predicate (last URL: {last_url})",
                    limit.as_millis()
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn eval_json(&self, expression: &str) -> Result<Value> {
        let res = self
            .cdp_send(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
            )
            .await?;
        if let Some(exc) = res.get("exceptionDetails") {
            let text = exc
                .pointer("/exception/description")
                .or_else(|| exc.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("Runtime.evaluate exception");
            anyhow::bail!("JS exception in Runtime.evaluate: {text}");
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    pub(crate) async fn call_function_on(&self, object_id: &str, fn_source: &str) -> Result<Value> {
        let res = self
            .cdp_send(
                "Runtime.callFunctionOn",
                json!({
                    "objectId": object_id,
                    "functionDeclaration": format!("function() {{ return ({fn_source})(this); }}"),
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
            )
            .await?;
        if let Some(exc) = res.get("exceptionDetails") {
            let text = exc
                .pointer("/exception/description")
                .or_else(|| exc.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("Runtime.callFunctionOn exception");
            anyhow::bail!("JS exception in locator.evaluate: {text}");
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    /// Poll a JS expression/async function until it returns a truthy value.
    pub async fn wait_for_function(
        &self,
        fn_expr: &str,
        polling: Duration,
        timeout: Option<Duration>,
    ) -> Result<Value> {
        let limit = timeout.unwrap_or_else(|| self.default_timeout());
        let deadline = tokio::time::Instant::now() + limit;
        let wrapped = format!("(async () => await ({fn_expr})())()");
        loop {
            match self.eval_json(&wrapped).await {
                Ok(val) => {
                    let truthy = match &val {
                        Value::Null => false,
                        Value::Bool(b) => *b,
                        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
                        Value::String(s) => !s.is_empty(),
                        _ => true,
                    };
                    if truthy {
                        return Ok(val);
                    }
                }
                Err(err) if is_transient_nav_error(&err) => {}
                Err(err) => return Err(err),
            }
            if tokio::time::Instant::now() >= deadline {
                anyhow::bail!("Timed out waiting for JS function condition: {fn_expr}");
            }
            tokio::time::sleep(polling).await;
        }
    }

    /// Wait for the next matching browser HTTP request URL (using CDP `Network.requestWillBeSent`).
    pub fn watch_request<F>(&self, predicate: F) -> impl Future<Output = Result<String>> + use<F>
    where
        F: Fn(&Url, &str) -> bool + Send + 'static,
    {
        let mut rx = self.inner.conn.subscribe();
        let session_id = self.inner.session_id.clone();
        let timeout = self.default_timeout();

        async move {
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    anyhow::bail!("Timed out waiting for matching HTTP request");
                }
                match tokio::time::timeout(remaining, rx.recv()).await {
                    Ok(Ok(evt)) => {
                        if evt.session_id.as_deref() != Some(session_id.as_str()) {
                            continue;
                        }
                        if evt.method == "Network.requestWillBeSent" {
                            let url_str = evt
                                .params
                                .pointer("/request/url")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            let method = evt
                                .params
                                .pointer("/request/method")
                                .and_then(Value::as_str)
                                .unwrap_or("GET");
                            if let Ok(parsed) = Url::parse(url_str)
                                && predicate(&parsed, method)
                            {
                                return Ok(url_str.to_string());
                            }
                        }
                    }
                    Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                    Ok(Err(broadcast::error::RecvError::Closed)) => {
                        anyhow::bail!("CDP event channel closed while waiting for request");
                    }
                    Err(_) => anyhow::bail!("Timed out waiting for matching HTTP request"),
                }
            }
        }
    }

    /// Whether the browser would ask before it closes or reloads the page.
    pub async fn asks_before_closing(&self) -> Result<bool> {
        let asks = "!window.dispatchEvent(new Event('beforeunload', {cancelable: true}))";
        Ok(self.eval_json(asks).await? == Value::Bool(true))
    }

    /// Waits until the browser asks whether to leave the page, and stays. A click that causes the question ends only after the answer, so wait for both together.
    pub fn stay_when_asked(&self) -> impl Future<Output = Result<()>> {
        let mut rx = self.inner.conn.subscribe();

        async move {
            let asked = async {
                loop {
                    match rx.recv().await {
                        Ok(evt)
                            if evt.session_id.as_deref()
                                == Some(self.inner.session_id.as_str())
                                && evt.method == "Page.javascriptDialogOpening" =>
                        {
                            return Ok(evt.params);
                        }
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => {
                            anyhow::bail!("CDP event channel closed while waiting for a dialog");
                        }
                    }
                }
            };
            let dialog = tokio::time::timeout(self.default_timeout(), asked)
                .await
                .context("The browser did not ask before it left the page")??;
            self.cdp_send("Page.handleJavaScriptDialog", json!({ "accept": false }))
                .await?;
            anyhow::ensure!(
                dialog.get("type").and_then(Value::as_str) == Some("beforeunload"),
                "expected the question before leaving, got {dialog}"
            );
            Ok(())
        }
    }

    /// Capture the next matching network response body (using CDP `Network.responseReceived` + `Network.getResponseBody`).
    pub fn watch_response<F>(
        &self,
        predicate: F,
    ) -> impl Future<Output = Result<WaitResponse>> + use<F>
    where
        F: Fn(&Url, u16) -> bool + Send + 'static,
    {
        let mut rx = self.inner.conn.subscribe();
        let conn = Arc::clone(&self.inner.conn);
        let session_id = self.inner.session_id.clone();
        let timeout = self.default_timeout();

        async move {
            let deadline = tokio::time::Instant::now() + timeout;
            let mut matched: Option<(String, String, u16)> = None;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    anyhow::bail!("Timed out waiting for matching HTTP response");
                }
                match tokio::time::timeout(remaining, rx.recv()).await {
                    Ok(Ok(evt)) => {
                        if evt.session_id.as_deref() != Some(session_id.as_str()) {
                            continue;
                        }
                        if matched.is_none() && evt.method == "Network.responseReceived" {
                            let url_str = evt
                                .params
                                .pointer("/response/url")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            let status = evt
                                .params
                                .pointer("/response/status")
                                .and_then(Value::as_u64)
                                .unwrap_or(0) as u16;
                            if let Ok(parsed) = Url::parse(url_str)
                                && predicate(&parsed, status)
                                && let Some(req_id) =
                                    evt.params.get("requestId").and_then(Value::as_str)
                            {
                                matched = Some((req_id.to_string(), url_str.to_string(), status));
                            }
                        } else if let Some((ref req_id, ref url_str, status)) = matched
                            && evt.params.get("requestId").and_then(Value::as_str)
                                == Some(req_id.as_str())
                        {
                            if evt.method == "Network.loadingFailed" {
                                let err_text = evt
                                    .params
                                    .get("errorText")
                                    .and_then(Value::as_str)
                                    .unwrap_or("request failed");
                                anyhow::bail!(
                                    "Matched HTTP response failed for {url_str}: {err_text}"
                                );
                            }
                            if evt.method != "Network.loadingFinished" {
                                continue;
                            }
                            let body_res = conn
                                .send(
                                    Some(&session_id),
                                    "Network.getResponseBody",
                                    json!({ "requestId": req_id }),
                                )
                                .await?;
                            let raw = body_res
                                .get("body")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            let bytes = if body_res.get("base64Encoded").and_then(Value::as_bool)
                                == Some(true)
                            {
                                BASE64.decode(raw).with_context(|| {
                                    format!("decode base64 CDP body for {url_str}")
                                })?
                            } else {
                                raw.as_bytes().to_vec()
                            };
                            return Ok(WaitResponse {
                                url: url_str.clone(),
                                status,
                                body: bytes,
                            });
                        }
                    }
                    Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                    Ok(Err(broadcast::error::RecvError::Closed)) => {
                        anyhow::bail!("CDP event channel closed while waiting for response");
                    }
                    Err(_) => anyhow::bail!("Timed out waiting for matching HTTP response"),
                }
            }
        }
    }

    /// Wait for the next completed browser download started while the returned future is live.
    pub fn watch_download(&self) -> impl Future<Output = Result<Download>> {
        let mut rx = self.inner.conn.subscribe();
        let downloads_root = self.inner.downloads_dir.path().to_path_buf();
        let timeout = self.default_timeout();

        async move {
            let deadline = tokio::time::Instant::now() + timeout;
            let mut guid_to_name: HashMap<String, String> = HashMap::new();
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    anyhow::bail!("Timed out waiting for browser download");
                }
                match tokio::time::timeout(remaining, rx.recv()).await {
                    Ok(Ok(evt)) => match evt.method.as_str() {
                        "Browser.downloadWillBegin" => {
                            if let (Some(guid), Some(name)) = (
                                evt.params.get("guid").and_then(Value::as_str),
                                evt.params.get("suggestedFilename").and_then(Value::as_str),
                            ) {
                                guid_to_name.insert(guid.to_string(), name.to_string());
                            }
                        }
                        "Browser.downloadProgress" => {
                            if evt.params.get("state").and_then(Value::as_str) == Some("completed")
                                && let Some(guid) = evt.params.get("guid").and_then(Value::as_str)
                            {
                                let path = downloads_root.join(guid);
                                if !tokio::fs::try_exists(&path).await.unwrap_or(false) {
                                    continue;
                                }
                                let suggested = guid_to_name
                                    .remove(guid)
                                    .unwrap_or_else(|| guid.to_string());
                                return Ok(Download {
                                    path,
                                    suggested_filename: suggested,
                                });
                            }
                        }
                        _ => {}
                    },
                    Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                    Ok(Err(broadcast::error::RecvError::Closed)) => {
                        anyhow::bail!("CDP event channel closed while waiting for download");
                    }
                    Err(_) => anyhow::bail!("Timed out waiting for browser download"),
                }
            }
        }
    }

    pub async fn mouse_move(&self, x: f64, y: f64) -> Result<()> {
        self.cdp_send(
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseMoved",
                "x": x,
                "y": y,
                "button": "none",
                "clickCount": 0,
            }),
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn mouse_click(&self, x: f64, y: f64) -> Result<()> {
        futures_util::stream::iter(["mouseMoved", "mousePressed", "mouseReleased"])
            .map(Ok::<_, anyhow::Error>)
            .try_for_each(|evt_type| async move {
                let mut params = json!({
                    "type": evt_type,
                    "x": x,
                    "y": y,
                    "button": "left",
                    "clickCount": 1,
                });
                if evt_type == "mouseMoved"
                    && let Some(obj) = params.as_object_mut()
                {
                    obj.insert("button".to_string(), Value::String("none".to_string()));
                    obj.insert("clickCount".to_string(), json!(0));
                }
                self.cdp_send("Input.dispatchMouseEvent", params).await?;
                Ok(())
            })
            .await
    }

    pub(crate) async fn write_temp_upload_files(
        &self,
        files: &[crate::locator::FilePayload],
    ) -> Result<Vec<PathBuf>> {
        let seq = self.inner.upload_seq.fetch_add(1, Ordering::Relaxed);
        let dir = self.inner.uploads_dir.path().join(format!("batch-{seq}"));
        tokio::fs::create_dir_all(&dir).await?;
        let dir_ref = &dir;
        futures_util::stream::iter(files.iter())
            .map(Ok::<_, anyhow::Error>)
            .try_fold(Vec::with_capacity(files.len()), |mut paths, f| async move {
                let safe_name = PathBuf::from(&f.name)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "upload.bin".to_string());
                let path = dir_ref.join(safe_name);
                tokio::fs::write(&path, &f.bytes).await?;
                paths.push(path);
                Ok(paths)
            })
            .await
    }

    pub fn keyboard(&self) -> Keyboard {
        Keyboard { page: self.clone() }
    }

    pub fn clock(&self) -> Clock {
        Clock { page: self.clone() }
    }

    pub fn locator(&self, selector: impl Into<String>) -> Locator {
        Locator::new(self.clone(), QueryStep::Css(selector.into()))
    }

    pub fn get_by_role(&self, role: impl Into<String>, name: Option<NameMatch>) -> Locator {
        Locator::new(
            self.clone(),
            QueryStep::Role {
                role: role.into(),
                name,
            },
        )
    }

    pub fn get_by_label(&self, label: impl Into<NameMatch>) -> Locator {
        Locator::new(self.clone(), QueryStep::Label(label.into()))
    }

    pub fn get_by_placeholder(&self, placeholder: impl Into<NameMatch>) -> Locator {
        Locator::new(self.clone(), QueryStep::Placeholder(placeholder.into()))
    }

    pub fn get_by_text(&self, text: impl Into<NameMatch>) -> Locator {
        Locator::new(self.clone(), QueryStep::Text(text.into()))
    }

    pub async fn page_errors(&self) -> Vec<String> {
        self.inner.page_errors.lock().await.clone()
    }

    async fn close_raw(&self) -> Result<()> {
        let mut closed = self.inner.closed.lock().await;
        if *closed {
            return Ok(());
        }
        *closed = true;
        drop(
            self.inner
                .conn
                .send(
                    None,
                    "Target.closeTarget",
                    json!({ "targetId": self.inner.target_id }),
                )
                .await,
        );
        self.inner._event_task.abort();
        drop(
            self.inner
                .conn
                .send(
                    None,
                    "Target.disposeBrowserContext",
                    json!({ "browserContextId": self.inner.browser_context_id }),
                )
                .await,
        );
        Ok(())
    }

    async fn close_and_check_errors(&self) -> Result<()> {
        self.close_raw().await?;
        let errors = self.page_errors().await;
        anyhow::ensure!(
            errors.is_empty(),
            "Uncaught browser page errors: {errors:?}"
        );
        Ok(())
    }
}

/// Keyboard input dispatcher backed by CDP `Input.dispatchKeyEvent`.
#[derive(Clone)]
pub struct Keyboard {
    page: Page,
}

impl Keyboard {
    pub async fn press(&self, combo: &str) -> Result<()> {
        let (key_token, modifiers) = parse_key_combo(combo);
        let (key, code, vk, text) = resolve_key_spec(key_token, modifiers);
        let mut down = json!({
            "type": if text.is_some() { "keyDown" } else { "rawKeyDown" },
            "modifiers": modifiers,
            "key": key,
            "code": code,
            "windowsVirtualKeyCode": vk,
            "nativeVirtualKeyCode": vk,
        });
        if let Some(ref t) = text
            && let Some(obj) = down.as_object_mut()
        {
            obj.insert("text".to_string(), Value::String(t.clone()));
            obj.insert("unmodifiedText".to_string(), Value::String(t.clone()));
        }
        self.page.cdp_send("Input.dispatchKeyEvent", down).await?;
        self.page
            .cdp_send(
                "Input.dispatchKeyEvent",
                json!({
                    "type": "keyUp",
                    "modifiers": modifiers,
                    "key": key,
                    "code": code,
                    "windowsVirtualKeyCode": vk,
                    "nativeVirtualKeyCode": vk,
                }),
            )
            .await?;
        Ok(())
    }
}

/// Synthetic browser clock controller matching Playwright's `page.clock`.
#[derive(Clone)]
pub struct Clock {
    page: Page,
}

impl Clock {
    /// Install the fake clock on new documents (must be called before `page.goto(...)`).
    pub async fn install(&self, initial_epoch_ms: Option<f64>) -> Result<()> {
        let init_call = match initial_epoch_ms {
            Some(ms) => format!("{FAKE_CLOCK_INIT_JS}\nwindow.__myctxClock.install({ms});"),
            None => format!("{FAKE_CLOCK_INIT_JS}\nwindow.__myctxClock.install();"),
        };
        self.page.add_init_script(&init_call).await?;
        // Also install on the currently loaded document if already navigated.
        drop(self.page.eval_json(&init_call).await);
        Ok(())
    }

    pub async fn pause_at(&self, epoch_ms: f64) -> Result<()> {
        let script = format!("{FAKE_CLOCK_INIT_JS}\nwindow.__myctxClock.pauseAt({epoch_ms});");
        self.page.add_init_script(&script).await?;
        drop(self.page.eval_json(&script).await);
        Ok(())
    }

    pub async fn run_for(&self, ms: u64) -> Result<()> {
        let _ = self
            .page
            .eval_json(&format!("window.__myctxClock.runFor({ms})"))
            .await?;
        Ok(())
    }

    /// Wait until the page has a timer that ends in exactly `ms`. The clock itself does not move.
    pub async fn wait_for_timer(&self, ms: u64) -> Result<()> {
        let has_timer = format!("() => window.__myctxClock.hasTimerIn({ms})");
        self.page
            .wait_for_function(&has_timer, Duration::from_millis(25), None)
            .await?;
        Ok(())
    }

    pub async fn fast_forward(&self, ms: u64) -> Result<()> {
        let _ = self
            .page
            .eval_json(&format!("window.__myctxClock.fastForward({ms})"))
            .await?;
        Ok(())
    }
}

fn parse_key_combo(combo: &str) -> (&str, u32) {
    let parts: Vec<&str> = combo.split('+').collect();
    let key_token = parts.last().copied().unwrap_or(combo);
    let modifiers = parts[..parts.len().saturating_sub(1)]
        .iter()
        .fold(0u32, |acc, &m| match m {
            "Alt" => acc | 1,
            "Control" => acc | 2,
            "Meta" => acc | 4,
            "Shift" => acc | 8,
            _ => acc,
        });
    (key_token, modifiers)
}

fn resolve_key_spec(token: &str, modifiers: u32) -> (String, String, u32, Option<String>) {
    let has_ctrl_or_meta = (modifiers & (2 | 4)) != 0;
    match token {
        "Escape" => ("Escape".into(), "Escape".into(), 27, None),
        "Enter" => ("Enter".into(), "Enter".into(), 13, Some("\r".into())),
        "Tab" => ("Tab".into(), "Tab".into(), 9, None),
        "Backspace" => ("Backspace".into(), "Backspace".into(), 8, None),
        "ArrowDown" => ("ArrowDown".into(), "ArrowDown".into(), 40, None),
        "ArrowUp" => ("ArrowUp".into(), "ArrowUp".into(), 38, None),
        "ArrowLeft" => ("ArrowLeft".into(), "ArrowLeft".into(), 37, None),
        "ArrowRight" => ("ArrowRight".into(), "ArrowRight".into(), 39, None),
        "Home" => ("Home".into(), "Home".into(), 36, None),
        "End" => ("End".into(), "End".into(), 35, None),
        " " | "Space" => (" ".into(), "Space".into(), 32, Some(" ".into())),
        "[" => ("[".into(), "BracketLeft".into(), 219, Some("[".into())),
        "]" => ("]".into(), "BracketRight".into(), 221, Some("]".into())),
        "/" => ("/".into(), "Slash".into(), 191, Some("/".into())),
        "?" => ("?".into(), "Slash".into(), 191, Some("?".into())),
        single if single.chars().count() == 1 => {
            let ch = single.chars().next().unwrap_or(' ');
            let upper = ch.to_ascii_uppercase();
            let code = if ch.is_ascii_alphabetic() {
                format!("Key{upper}")
            } else if ch.is_ascii_digit() {
                format!("Digit{ch}")
            } else {
                String::new()
            };
            let vk = if ch.is_ascii_alphanumeric() {
                u32::from(upper as u8)
            } else {
                0
            };
            let text = (!has_ctrl_or_meta).then(|| single.to_string());
            (single.to_string(), code, vk, text)
        }
        other => (other.to_string(), other.to_string(), 0, None),
    }
}

async fn wait_for_dom_content_loaded(
    session_id: &str,
    rx: &mut broadcast::Receiver<CdpEvent>,
    timeout: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            anyhow::bail!("Timed out waiting for Page.domContentEventFired");
        }
        match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Ok(evt)) => {
                if evt.session_id.as_deref() == Some(session_id)
                    && (evt.method == "Page.domContentEventFired"
                        || evt.method == "Page.loadEventFired")
                {
                    return Ok(());
                }
            }
            Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
            Ok(Err(broadcast::error::RecvError::Closed)) => {
                anyhow::bail!("CDP event channel closed during navigation");
            }
            Err(_) => anyhow::bail!("Timed out waiting for Page.domContentEventFired"),
        }
    }
}

async fn handle_paused_request(
    conn: Arc<CdpConnection>,
    session_id: String,
    routes: Arc<Mutex<Vec<RegisteredRoute>>>,
    page_errors: Arc<Mutex<Vec<String>>>,
    params: Value,
) {
    let Some(request_id) = params.get("requestId").and_then(Value::as_str) else {
        return;
    };
    let url = params
        .pointer("/request/url")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let method = params
        .pointer("/request/method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_string();
    let headers = params
        .pointer("/request/headers")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect::<HashMap<_, _>>()
        })
        .unwrap_or_default();
    let post_data = params
        .pointer("/request/postData")
        .and_then(Value::as_str)
        .map(str::to_string);

    // Match routes in LIFO order (most recently registered wins); returning `RouteAction::Continue`
    // falls through to earlier matching handlers before continuing to the network (Playwright `route.fallback()`).
    let matched_handlers: Vec<RouteHandler> = {
        let guard = routes.lock().await;
        guard
            .iter()
            .rev()
            .filter(|r| url_matches_glob(&r.pattern, &url))
            .map(|r| Arc::clone(&r.handler))
            .collect()
    };

    let req_url = url.clone();
    let req = RouteRequest {
        url,
        method,
        headers,
        post_data,
    };

    let action = resolve_route_action(matched_handlers, &req, &req_url, &page_errors).await;
    match action {
        RouteAction::Fulfill {
            status,
            content_type,
            headers,
            body,
        } => {
            let has_ct = headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
            let mut resp_headers = Vec::with_capacity(headers.len() + usize::from(!has_ct));
            if !has_ct {
                resp_headers.push(json!({ "name": "content-type", "value": content_type }));
            }
            resp_headers.extend(
                headers
                    .into_iter()
                    .map(|(name, value)| json!({ "name": name, "value": value })),
            );
            drop(
                conn.send(
                    Some(&session_id),
                    "Fetch.fulfillRequest",
                    json!({
                        "requestId": request_id,
                        "responseCode": status,
                        "responseHeaders": resp_headers,
                        "body": BASE64.encode(body),
                    }),
                )
                .await,
            );
        }
        RouteAction::Abort => {
            drop(
                conn.send(
                    Some(&session_id),
                    "Fetch.failRequest",
                    json!({
                        "requestId": request_id,
                        "errorReason": "Aborted",
                    }),
                )
                .await,
            );
        }
        RouteAction::Continue => {
            drop(
                conn.send(
                    Some(&session_id),
                    "Fetch.continueRequest",
                    json!({ "requestId": request_id }),
                )
                .await,
            );
        }
    }
}

/// Execute matching route handlers in LIFO order, falling through to earlier handlers
/// whenever a handler returns [`RouteAction::Continue`].
async fn resolve_route_action(
    matched_handlers: Vec<RouteHandler>,
    req: &RouteRequest,
    req_url: &str,
    page_errors: &Arc<Mutex<Vec<String>>>,
) -> RouteAction {
    for handler in matched_handlers {
        let action = match AssertUnwindSafe(handler(req.clone())).catch_unwind().await {
            Ok(action) => action,
            Err(payload) => {
                let panic_msg = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic payload".to_string());
                page_errors
                    .lock()
                    .await
                    .push(format!("Route handler panicked for {req_url}: {panic_msg}"));
                return RouteAction::text(
                    500,
                    "text/plain; charset=utf-8",
                    format!("Route handler panicked: {panic_msg}"),
                );
            }
        };
        if !matches!(action, RouteAction::Continue) {
            return action;
        }
    }
    RouteAction::Continue
}

/// Return `true` when a CDP error was caused by a concurrent page navigation/redirect
/// tearing down the execution context mid-poll (retryable until the locator/page deadline).
#[cfg_attr(
    dylint_lib = "error_text",
    allow(error_text_matching, reason = "Chrome reports these only as text")
)]
pub(crate) fn is_transient_nav_error(err: &anyhow::Error) -> bool {
    let msg = err.to_string();
    msg.contains("Execution context was destroyed")
        || msg.contains("Cannot find context with specified id")
        || msg.contains("Inspected target navigated or closed")
        || msg.contains("Execution context with given id not found")
}

/// Glob matcher where `*` and `**` match any sequence of characters (including `/` and query
/// parameters) so route patterns like `**/api/content/records/{id}*` and `**/api/circles*`
/// can intercept both base endpoints and nested sub-paths.
pub fn url_matches_glob(pattern: &str, url: &str) -> bool {
    // `{a,b}` stands for one of the texts, as in Playwright.
    if let Some((before, rest)) = pattern.split_once('{')
        && let Some((choices, after)) = rest.split_once('}')
    {
        return choices
            .split(',')
            .any(|choice| url_matches_glob(&format!("{before}{choice}{after}"), url));
    }
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = url.chars().collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_si = 0usize;

    loop {
        if si >= s.len() {
            break;
        }
        if pi < p.len() && p[pi] == '*' {
            pi += p[pi..].iter().take_while(|&&ch| ch == '*').count();
            star_pi = Some(pi);
            star_si = si;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some(sp) = star_pi {
            star_si += 1;
            si = star_si;
            pi = sp;
        } else {
            return false;
        }
    }
    pi += p[pi..].iter().take_while(|&&ch| ch == '*').count();
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use anyhow::Result;
    use serde_json::{Value, json};
    use tokio::sync::Mutex;

    use super::{
        RouteAction, RouteHandler, RouteRequest, WaitResponse, is_transient_nav_error,
        parse_key_combo, resolve_key_spec, resolve_route_action, url_matches_glob,
    };

    #[test]
    fn glob_matches_playwright_api_patterns() {
        assert!(url_matches_glob(
            "**/api/me",
            "http://127.0.0.1:4175/api/me"
        ));
        assert!(!url_matches_glob(
            "**/api/me",
            "http://127.0.0.1:4175/api/me/extra"
        ));
        assert!(url_matches_glob(
            "**/api/**",
            "http://127.0.0.1:4175/api/content/records?limit=20"
        ));
        assert!(url_matches_glob(
            "**/api/content/overview*",
            "http://127.0.0.1:4175/api/content/overview"
        ));
        assert!(url_matches_glob(
            "**/api/content/overview*",
            "http://127.0.0.1:4175/api/content/overview?space=alice"
        ));
        // Only the list, and not one record.
        assert!(url_matches_glob("**/records?*", "http://x/records?q=1"));
        assert!(!url_matches_glob("**/records?*", "http://x/records/1?q=1"));
        assert!(url_matches_glob("**/{a,b}*", "http://x/b?q=1"));
        assert!(!url_matches_glob("**/{a,b}*", "http://x/c"));
    }

    #[test]
    fn parses_key_combos_and_resolves_key_specs() {
        assert_eq!(parse_key_combo("Control+Shift+k"), ("k", 2 | 8));
        assert_eq!(parse_key_combo("Meta+Alt+Escape"), ("Escape", 4 | 1));
        assert_eq!(parse_key_combo("?"), ("?", 0));

        assert_eq!(
            resolve_key_spec("Escape", 0),
            ("Escape".into(), "Escape".into(), 27, None)
        );
        assert_eq!(
            resolve_key_spec("Enter", 0),
            ("Enter".into(), "Enter".into(), 13, Some("\r".into()))
        );
        // Plain letter emits text; Ctrl+k suppresses text so shortcuts do not insert text.
        assert_eq!(
            resolve_key_spec("k", 0),
            ("k".into(), "KeyK".into(), u32::from(b'K'), Some("k".into()))
        );
        assert_eq!(
            resolve_key_spec("k", 2),
            ("k".into(), "KeyK".into(), u32::from(b'K'), None)
        );
    }

    #[test]
    fn detects_transient_navigation_errors() {
        assert!(is_transient_nav_error(&anyhow::anyhow!(
            "CDP error: Execution context was destroyed."
        )));
        assert!(is_transient_nav_error(&anyhow::anyhow!(
            "Cannot find context with specified id"
        )));
        assert!(is_transient_nav_error(&anyhow::anyhow!(
            "Inspected target navigated or closed"
        )));
        assert!(is_transient_nav_error(&anyhow::anyhow!(
            "Execution context with given id not found"
        )));
        assert!(!is_transient_nav_error(&anyhow::anyhow!(
            "Timed out waiting"
        )));
    }

    #[test]
    fn route_request_and_action_helpers_handle_query_headers_and_json() -> Result<()> {
        let mut headers = HashMap::new();
        headers.insert("X-CSRF-Token".to_string(), "tok123".to_string());
        let req = RouteRequest {
            url: "http://127.0.0.1:4175/api/content/records?query=home+insurance&limit=20"
                .to_string(),
            method: "POST".to_string(),
            headers,
            post_data: Some(r#"{"title":"Home"}"#.to_string()),
        };
        assert_eq!(req.query_param("query").as_deref(), Some("home insurance"));
        assert_eq!(req.query_param("limit").as_deref(), Some("20"));
        assert_eq!(req.query_param("missing"), None);
        assert_eq!(req.header("x-csrf-token"), Some("tok123"));
        assert!(req.has_csrf("tok123"));
        assert!(!req.has_csrf("wrong"));
        assert_eq!(req.post_data_json()?, json!({ "title": "Home" }));
        #[derive(serde::Deserialize, Debug, PartialEq, Eq)]
        struct TitlePayload {
            title: String,
        }
        assert_eq!(
            req.post_data_as::<TitlePayload>()?,
            TitlePayload {
                title: "Home".to_string(),
            }
        );

        let RouteAction::Fulfill {
            status: mna_status, ..
        } = RouteAction::method_not_allowed("DELETE")
        else {
            anyhow::bail!("expected Fulfill variant for 405");
        };
        assert_eq!(mna_status, 405);

        let action = RouteAction::json(json!({ "ok": true })).with_header("x-test", "1");
        let RouteAction::Fulfill {
            status,
            content_type,
            headers: resp_headers,
            body,
        } = action
        else {
            anyhow::bail!("expected Fulfill variant");
        };
        assert_eq!(status, 200);
        assert_eq!(content_type, "application/json");
        assert_eq!(resp_headers, vec![("x-test".to_string(), "1".to_string())]);
        let wait_resp = WaitResponse {
            url: req.url,
            status,
            body,
        };
        assert_eq!(wait_resp.json()?, json!({ "ok": true }));

        struct FailingSerialize;
        impl serde::Serialize for FailingSerialize {
            fn serialize<S: serde::Serializer>(
                &self,
                _s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("boom"))
            }
        }
        let RouteAction::Fulfill {
            status: err_status,
            body: err_body,
            ..
        } = RouteAction::json_status(200, FailingSerialize)
        else {
            anyhow::bail!("expected Fulfill variant on serialization error");
        };
        assert_eq!(err_status, 500);
        assert!(String::from_utf8_lossy(&err_body).contains("boom"));
        Ok(())
    }

    #[tokio::test]
    async fn route_continue_falls_through_to_earlier_matching_handler() -> Result<()> {
        let req = RouteRequest {
            url: "http://127.0.0.1:4175/api/content/records/1/relations".to_string(),
            method: "GET".to_string(),
            headers: HashMap::new(),
            post_data: None,
        };
        let newer: RouteHandler = Arc::new(|_| Box::pin(async { RouteAction::Continue }));
        let earlier: RouteHandler =
            Arc::new(|_| Box::pin(async { RouteAction::json(json!({ "from": "earlier" })) }));
        let page_errors = Arc::new(Mutex::new(Vec::new()));
        let RouteAction::Fulfill { status, body, .. } =
            resolve_route_action(vec![newer, earlier], &req, &req.url, &page_errors).await
        else {
            anyhow::bail!("expected Fulfill from earlier handler after Continue");
        };
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_slice(&body)?;
        assert_eq!(parsed, json!({ "from": "earlier" }));
        assert!(page_errors.lock().await.is_empty());
        Ok(())
    }
}
