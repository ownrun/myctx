use std::time::Duration;

use anyhow::{Context, Result, bail};
use futures_util::{StreamExt, TryStreamExt};
use serde_json::{Value, json};

use crate::js_helpers::LOCATOR_RESOLVER_JS;
use crate::page::{Page, is_transient_nav_error};

/// Text matching options for role/label/placeholder/text/filter locators.
#[derive(Debug, Clone)]
pub struct NameMatch {
    text: Option<String>,
    exact: bool,
    regex: Option<String>,
    flags: Option<String>,
}

impl NameMatch {
    pub fn contains(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            exact: false,
            regex: None,
            flags: None,
        }
    }

    pub fn exact(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            exact: true,
            regex: None,
            flags: None,
        }
    }

    pub fn regex(pattern: impl Into<String>) -> Self {
        Self {
            text: None,
            exact: false,
            regex: Some(pattern.into()),
            flags: None,
        }
    }

    pub fn regex_icase(pattern: impl Into<String>) -> Self {
        Self {
            text: None,
            exact: false,
            regex: Some(pattern.into()),
            flags: Some("i".to_string()),
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "text": self.text,
            "exact": self.exact,
            "regex": self.regex,
            "flags": self.flags,
        })
    }
}

impl From<&str> for NameMatch {
    fn from(value: &str) -> Self {
        Self::contains(value)
    }
}

impl From<String> for NameMatch {
    fn from(value: String) -> Self {
        Self::contains(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitState {
    Visible,
    Detached,
    Hidden,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BoundingBox {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

/// In-memory file payload for `<input type="file">` uploads via `set_input_files`.
#[derive(Debug, Clone)]
pub struct FilePayload {
    pub name: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

impl FilePayload {
    pub fn new(
        name: impl Into<String>,
        mime_type: impl Into<String>,
        bytes: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            name: name.into(),
            mime_type: mime_type.into(),
            bytes: bytes.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum QueryStep {
    Css(String),
    Role {
        role: String,
        name: Option<NameMatch>,
    },
    Label(NameMatch),
    Placeholder(NameMatch),
    Text(NameMatch),
    FilterHasText(NameMatch),
    First,
    Last,
    Nth(i32),
    Or {
        left: Vec<QueryStep>,
        right: Vec<QueryStep>,
    },
}

impl QueryStep {
    fn to_json(&self) -> Value {
        match self {
            Self::Css(selector) => json!({ "kind": "css", "selector": selector }),
            Self::Role { role, name } => json!({
                "kind": "role",
                "role": role,
                "name": name.as_ref().map(NameMatch::to_json),
            }),
            Self::Label(matcher) => json!({ "kind": "label", "matcher": matcher.to_json() }),
            Self::Placeholder(matcher) => {
                json!({ "kind": "placeholder", "matcher": matcher.to_json() })
            }
            Self::Text(matcher) => json!({ "kind": "text", "matcher": matcher.to_json() }),
            Self::FilterHasText(matcher) => {
                json!({ "kind": "filter_has_text", "matcher": matcher.to_json() })
            }
            Self::First => json!({ "kind": "first" }),
            Self::Last => json!({ "kind": "last" }),
            Self::Nth(index) => json!({ "kind": "nth", "index": index }),
            Self::Or { left, right } => json!({
                "kind": "or",
                "left": left.iter().map(Self::to_json).collect::<Vec<_>>(),
                "right": right.iter().map(Self::to_json).collect::<Vec<_>>(),
            }),
        }
    }
}

/// Playwright-style auto-waiting element locator backed by CDP.
#[derive(Clone)]
pub struct Locator {
    page: Page,
    steps: Vec<QueryStep>,
}

impl Locator {
    pub(crate) fn new(page: Page, step: QueryStep) -> Self {
        Self {
            page,
            steps: vec![step],
        }
    }

    fn push(&self, step: QueryStep) -> Self {
        let mut steps = self.steps.clone();
        steps.push(step);
        Self {
            page: self.page.clone(),
            steps,
        }
    }

    pub fn locator(&self, selector: impl Into<String>) -> Self {
        self.push(QueryStep::Css(selector.into()))
    }

    pub fn get_by_role(&self, role: impl Into<String>, name: Option<NameMatch>) -> Self {
        self.push(QueryStep::Role {
            role: role.into(),
            name,
        })
    }

    pub fn get_by_label(&self, label: impl Into<NameMatch>) -> Self {
        self.push(QueryStep::Label(label.into()))
    }

    pub fn get_by_placeholder(&self, placeholder: impl Into<NameMatch>) -> Self {
        self.push(QueryStep::Placeholder(placeholder.into()))
    }

    pub fn get_by_text(&self, text: impl Into<NameMatch>) -> Self {
        self.push(QueryStep::Text(text.into()))
    }

    pub fn filter_has_text(&self, text: impl Into<NameMatch>) -> Self {
        self.push(QueryStep::FilterHasText(text.into()))
    }

    pub fn first(&self) -> Self {
        self.push(QueryStep::First)
    }

    pub fn last(&self) -> Self {
        self.push(QueryStep::Last)
    }

    pub fn nth(&self, index: i32) -> Self {
        self.push(QueryStep::Nth(index))
    }

    pub fn or(&self, other: &Self) -> Self {
        Self {
            page: self.page.clone(),
            steps: vec![QueryStep::Or {
                left: self.steps.clone(),
                right: other.steps.clone(),
            }],
        }
    }

    fn steps_json(&self) -> Value {
        Value::Array(self.steps.iter().map(QueryStep::to_json).collect())
    }

    async fn run_spec(&self, spec: Value) -> Result<Value> {
        let arg = serde_json::to_string(&spec).context("serialize locator spec")?;
        let expr = format!("({LOCATOR_RESOLVER_JS})({arg})");
        self.page.eval_json(&expr).await
    }

    pub async fn wait_for(&self) -> Result<()> {
        self.wait_for_state(WaitState::Visible, None).await
    }

    pub async fn wait_for_detached(&self) -> Result<()> {
        self.wait_for_state(WaitState::Detached, None).await
    }

    pub async fn wait_for_hidden(&self) -> Result<()> {
        self.wait_for_state(WaitState::Hidden, None).await
    }

    pub async fn wait_for_state(&self, state: WaitState, timeout: Option<Duration>) -> Result<()> {
        let limit = timeout.unwrap_or_else(|| self.page.default_timeout());
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            match state {
                WaitState::Visible => {
                    match self
                        .run_spec(json!({
                            "steps": self.steps_json(),
                            "action": "info",
                            "visibleOnly": true,
                            "strict": true,
                        }))
                        .await
                    {
                        Ok(info) => {
                            if let Some(strict_err) =
                                info.get("strictError").and_then(Value::as_str)
                            {
                                bail!("{strict_err} for locator {:?}", self.steps);
                            }
                            if info.get("found").and_then(Value::as_bool) == Some(true)
                                && info.get("visible").and_then(Value::as_bool) == Some(true)
                            {
                                return Ok(());
                            }
                        }
                        Err(err) if is_transient_nav_error(&err) => {}
                        Err(err) => return Err(err),
                    }
                }
                WaitState::Detached => {
                    match self
                        .run_spec(json!({
                            "steps": self.steps_json(),
                            "action": "count",
                        }))
                        .await
                    {
                        Ok(res) => {
                            if res.get("count").and_then(Value::as_u64) == Some(0) {
                                return Ok(());
                            }
                        }
                        Err(err) if is_transient_nav_error(&err) => {}
                        Err(err) => return Err(err),
                    }
                }
                WaitState::Hidden => {
                    match self
                        .run_spec(json!({
                            "steps": self.steps_json(),
                            "action": "any_visible",
                        }))
                        .await
                    {
                        Ok(res) => {
                            if res.get("visible").and_then(Value::as_bool) == Some(false) {
                                return Ok(());
                            }
                        }
                        Err(err) if is_transient_nav_error(&err) => {}
                        Err(err) => return Err(err),
                    }
                }
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "Timed out after {}ms waiting for locator {:?} to become {state:?}",
                    limit.as_millis(),
                    self.steps
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn click(&self) -> Result<()> {
        let limit = self.page.default_timeout();
        let deadline = tokio::time::Instant::now() + limit;
        let mut last_reason = "unknown".to_string();
        let mut stable_xy: Option<(f64, f64)> = None;
        loop {
            match self
                .run_spec(json!({
                    "steps": self.steps_json(),
                    "action": "click",
                    "strict": true,
                    "domClick": false,
                }))
                .await
            {
                Ok(res) => {
                    if let Some(strict_err) = res.get("strictError").and_then(Value::as_str) {
                        bail!("{strict_err} for locator {:?}", self.steps);
                    }
                    if res.get("ok").and_then(Value::as_bool) == Some(true) {
                        let x = res.get("x").and_then(Value::as_f64).unwrap_or(0.0);
                        let y = res.get("y").and_then(Value::as_f64).unwrap_or(0.0);
                        if let Some((px, py)) = stable_xy
                            && (x - px).abs() < 1.0
                            && (y - py).abs() < 1.0
                        {
                            self.page.mouse_click(x, y).await?;
                            return Ok(());
                        }
                        stable_xy = Some((x, y));
                        last_reason = "layout shift".to_string();
                    } else {
                        stable_xy = None;
                        if let Some(reason) = res.get("reason").and_then(Value::as_str) {
                            last_reason = reason.to_string();
                        }
                    }
                }
                Err(err) if is_transient_nav_error(&err) => {
                    stable_xy = None;
                    last_reason = "navigation".to_string();
                }
                Err(err) => return Err(err),
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "Timed out clicking locator {:?} (last reason: {last_reason})",
                    self.steps
                );
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn fill(&self, value: &str) -> Result<()> {
        let limit = self.page.default_timeout();
        let deadline = tokio::time::Instant::now() + limit;
        let mut last_reason = "unknown".to_string();
        loop {
            match self
                .run_spec(json!({
                    "steps": self.steps_json(),
                    "action": "fill",
                    "strict": true,
                    "value": value,
                }))
                .await
            {
                Ok(res) => {
                    if let Some(strict_err) = res.get("strictError").and_then(Value::as_str) {
                        bail!("{strict_err} for locator {:?}", self.steps);
                    }
                    if res.get("ok").and_then(Value::as_bool) == Some(true) {
                        return Ok(());
                    }
                    if let Some(reason) = res.get("reason").and_then(Value::as_str) {
                        last_reason = reason.to_string();
                    }
                }
                Err(err) if is_transient_nav_error(&err) => {
                    last_reason = "navigation".to_string();
                }
                Err(err) => return Err(err),
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "Timed out filling locator {:?} (last reason: {last_reason})",
                    self.steps
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn focus(&self) -> Result<()> {
        let limit = self.page.default_timeout();
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            match self
                .run_spec(json!({
                    "steps": self.steps_json(),
                    "action": "focus",
                    "strict": true,
                }))
                .await
            {
                Ok(res) => {
                    if let Some(strict_err) = res.get("strictError").and_then(Value::as_str) {
                        bail!("{strict_err} for locator {:?}", self.steps);
                    }
                    if res.get("ok").and_then(Value::as_bool) == Some(true) {
                        return Ok(());
                    }
                }
                Err(err) if is_transient_nav_error(&err) => {}
                Err(err) => return Err(err),
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("Timed out focusing locator {:?}", self.steps);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn press(&self, key: &str) -> Result<()> {
        self.focus().await?;
        self.page.keyboard().press(key).await
    }

    pub async fn press_sequentially(&self, text: &str, delay_ms: u64) -> Result<()> {
        self.focus().await?;
        futures_util::stream::iter(text.chars())
            .map(Ok::<_, anyhow::Error>)
            .try_for_each(|ch| async move {
                let s = ch.to_string();
                self.page.keyboard().press(&s).await?;
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                Ok(())
            })
            .await
    }

    pub async fn check(&self) -> Result<()> {
        self.wait_for().await?;
        if !self.is_checked().await? {
            self.click().await?;
        }
        Ok(())
    }

    pub async fn is_visible(&self) -> Result<bool> {
        let res = self
            .run_spec(json!({
                "steps": self.steps_json(),
                "action": "any_visible",
            }))
            .await?;
        Ok(res.get("visible").and_then(Value::as_bool).unwrap_or(false))
    }

    pub async fn count(&self) -> Result<usize> {
        let res = self
            .run_spec(json!({
                "steps": self.steps_json(),
                "action": "count",
            }))
            .await?;
        Ok(res.get("count").and_then(Value::as_u64).unwrap_or(0) as usize)
    }

    async fn info_waiting(&self, attr_name: Option<&str>, visible_only: bool) -> Result<Value> {
        let limit = self.page.default_timeout();
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            match self
                .run_spec(json!({
                    "steps": self.steps_json(),
                    "action": "info",
                    "visibleOnly": visible_only,
                    "strict": true,
                    "attrName": attr_name,
                }))
                .await
            {
                Ok(info) => {
                    if let Some(strict_err) = info.get("strictError").and_then(Value::as_str) {
                        bail!("{strict_err} for locator {:?}", self.steps);
                    }
                    if info.get("found").and_then(Value::as_bool) == Some(true) {
                        return Ok(info);
                    }
                }
                Err(err) if is_transient_nav_error(&err) => {}
                Err(err) => return Err(err),
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("Timed out querying locator {:?}", self.steps);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub async fn is_disabled(&self) -> Result<bool> {
        let info = self.info_waiting(None, false).await?;
        Ok(info
            .get("disabled")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    pub async fn is_checked(&self) -> Result<bool> {
        let info = self.info_waiting(None, false).await?;
        Ok(info
            .get("checked")
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    pub async fn text_content(&self) -> Result<String> {
        let info = self.info_waiting(None, false).await?;
        Ok(info
            .get("textContent")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    pub async fn inner_text(&self) -> Result<String> {
        let info = self.info_waiting(None, false).await?;
        Ok(info
            .get("innerText")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    pub async fn input_value(&self) -> Result<String> {
        let info = self.info_waiting(None, false).await?;
        Ok(info
            .get("inputValue")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    pub async fn get_attribute(&self, name: &str) -> Result<Option<String>> {
        let info = self.info_waiting(Some(name), false).await?;
        Ok(info.get("attr").and_then(Value::as_str).map(str::to_string))
    }

    pub async fn bounding_box(&self) -> Result<Option<BoundingBox>> {
        let info = self.info_waiting(None, true).await?;
        let Some(box_val) = info.get("box") else {
            return Ok(None);
        };
        Ok(Some(BoundingBox {
            x: box_val.get("x").and_then(Value::as_f64).unwrap_or(0.0),
            y: box_val.get("y").and_then(Value::as_f64).unwrap_or(0.0),
            width: box_val.get("width").and_then(Value::as_f64).unwrap_or(0.0),
            height: box_val.get("height").and_then(Value::as_f64).unwrap_or(0.0),
        }))
    }

    /// Evaluate a JS function `(el) => ...` on the resolved element.
    pub async fn evaluate(&self, fn_source: &str) -> Result<Value> {
        let object_id = self.resolve_remote_object(false).await?;
        self.page.call_function_on(&object_id, fn_source).await
    }

    /// Attach files to an `<input type="file">` (including hidden inputs) via CDP `DOM.setFileInputFiles`.
    pub async fn set_input_files(&self, files: &[FilePayload]) -> Result<()> {
        let object_id = self.resolve_remote_object(false).await?;
        let paths = self.page.write_temp_upload_files(files).await?;
        let path_strings: Vec<String> = paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        self.page
            .cdp_send(
                "DOM.setFileInputFiles",
                json!({
                    "objectId": object_id,
                    "files": path_strings,
                }),
            )
            .await?;
        Ok(())
    }

    async fn resolve_remote_object(&self, visible_only: bool) -> Result<String> {
        let limit = self.page.default_timeout();
        let deadline = tokio::time::Instant::now() + limit;
        let spec = json!({
            "steps": self.steps_json(),
            "action": "resolve_single",
            "visibleOnly": visible_only,
            "strict": true,
        });
        let arg = serde_json::to_string(&spec).context("serialize locator spec")?;
        let expr = format!("({LOCATOR_RESOLVER_JS})({arg})");
        loop {
            match self
                .page
                .cdp_send(
                    "Runtime.evaluate",
                    json!({
                        "expression": expr,
                        "returnByValue": false,
                        "awaitPromise": false,
                    }),
                )
                .await
            {
                Ok(res) => {
                    if let Some(exc) = res.get("exceptionDetails") {
                        let text = exc
                            .pointer("/exception/description")
                            .or_else(|| exc.get("text"))
                            .and_then(Value::as_str)
                            .unwrap_or("locator evaluation exception");
                        bail!("{text}");
                    }
                    if let Some(obj_id) = res.pointer("/result/objectId").and_then(Value::as_str) {
                        return Ok(obj_id.to_string());
                    }
                }
                Err(err) if is_transient_nav_error(&err) => {}
                Err(err) => return Err(err),
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("Timed out resolving element for locator {:?}", self.steps);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}
