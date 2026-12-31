use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::runtime::Runtime;
use tokio::sync::{Mutex, broadcast, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

use crate::page::Page;

/// Process-wide background runtime for shared Chrome WebSocket I/O and static asset server tasks
/// so individual `#[tokio::test]` runtimes dropping cannot cancel shared browser connections.
pub fn shared_runtime() -> Result<&'static Runtime> {
    static RT: OnceLock<Runtime> = OnceLock::new();
    static INIT: std::sync::Mutex<()> = std::sync::Mutex::new(());
    if let Some(rt) = RT.get() {
        return Ok(rt);
    }
    let _guard = INIT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(rt) = RT.get() {
        return Ok(rt);
    }
    let created = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .thread_name("myctx-cdp-bg")
        .build()
        .context("build shared CDP background runtime")?;
    Ok(RT.get_or_init(|| created))
}

/// Raw CDP event pushed from Chrome over the browser WebSocket.
#[derive(Debug, Clone)]
pub struct CdpEvent {
    pub session_id: Option<String>,
    pub method: String,
    pub params: Value,
}

/// Shared CDP WebSocket transport multiplexed across browser contexts and page sessions.
pub struct CdpConnection {
    next_id: AtomicU64,
    tx: mpsc::UnboundedSender<String>,
    pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>,
    events_tx: broadcast::Sender<CdpEvent>,
    _reader_task: tokio::task::JoinHandle<()>,
    _writer_task: tokio::task::JoinHandle<()>,
}

impl CdpConnection {
    async fn connect(ws_url: &str) -> Result<Arc<Self>> {
        let (stream, _) = tokio_tungstenite::connect_async(ws_url)
            .await
            .with_context(|| format!("connect to Chrome DevTools WebSocket {ws_url}"))?;
        let (mut ws_sink, mut ws_stream) = stream.split();
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (events_tx, _) = broadcast::channel::<CdpEvent>(2048);

        let rt = shared_runtime()?;
        let writer_task = rt.spawn(async move {
            loop {
                let Some(msg) = rx.recv().await else {
                    break;
                };
                if ws_sink.send(Message::Text(msg.into())).await.is_err() {
                    break;
                }
            }
        });

        let pending_reader = Arc::clone(&pending);
        let events_reader = events_tx.clone();
        let reader_task = rt.spawn(async move {
            loop {
                let Some(Ok(frame)) = ws_stream.next().await else {
                    break;
                };
                let text = match frame {
                    Message::Text(t) => t.to_string(),
                    Message::Binary(b) => match String::from_utf8(b.to_vec()) {
                        Ok(s) => s,
                        Err(_) => continue,
                    },
                    Message::Close(_) => break,
                    _ => continue,
                };
                let Ok(val) = serde_json::from_str::<Value>(&text) else {
                    continue;
                };
                if let Some(id) = val.get("id").and_then(Value::as_u64) {
                    let tx_opt = pending_reader.lock().await.remove(&id);
                    if let Some(resp_tx) = tx_opt {
                        let outcome = if let Some(err) = val.get("error") {
                            Err(anyhow::anyhow!("CDP error: {err}"))
                        } else {
                            Ok(val.get("result").cloned().unwrap_or(Value::Null))
                        };
                        drop(resp_tx.send(outcome));
                    }
                } else if let Some(method) = val.get("method").and_then(Value::as_str) {
                    let evt = CdpEvent {
                        session_id: val
                            .get("sessionId")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        method: method.to_string(),
                        params: val.get("params").cloned().unwrap_or(Value::Null),
                    };
                    drop(events_reader.send(evt));
                }
            }
            let mut map = pending_reader.lock().await;
            map.drain().for_each(|(_, tx)| {
                drop(tx.send(Err(anyhow::anyhow!("CDP WebSocket closed"))));
            });
        });

        Ok(Arc::new(Self {
            next_id: AtomicU64::new(1),
            tx,
            pending,
            events_tx,
            _reader_task: reader_task,
            _writer_task: writer_task,
        }))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CdpEvent> {
        self.events_tx.subscribe()
    }

    pub async fn send(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending.lock().await.insert(id, resp_tx);
        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("sessionId".to_string(), Value::String(sid.to_string()));
        }
        let encoded = serde_json::to_string(&payload).context("serialize CDP command")?;
        if self.tx.send(encoded).is_err() {
            self.pending.lock().await.remove(&id);
            anyhow::bail!("CDP command channel closed while calling {method}");
        }
        tokio::time::timeout(Duration::from_secs(30), resp_rx)
            .await
            .with_context(|| format!("CDP command timed out: {method}"))?
            .with_context(|| format!("CDP command dropped: {method}"))?
    }
}

/// A managed headless Google Chrome process speaking CDP over loopback WebSocket.
pub struct Browser {
    conn: Arc<CdpConnection>,
    child: Mutex<Child>,
    _watchdog_stdin: Mutex<Option<ChildStdin>>,
    _profile_dir: TempDir,
}

impl Browser {
    pub async fn launch() -> Result<Self> {
        let chrome = find_chrome_binary()?;
        let profile_dir = tempfile::tempdir().context("create Chrome temp profile dir")?;
        let profile_path = profile_dir.path().to_path_buf();
        let mut cmd = Command::new(&chrome);
        cmd.arg("--headless=new")
            .arg("--remote-debugging-port=0")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-background-networking")
            .arg("--disable-client-side-phishing-detection")
            .arg("--disable-default-apps")
            .arg("--disable-extensions")
            .arg("--disable-gpu")
            .arg("--disable-popup-blocking")
            .arg("--disable-prompt-on-repost")
            .arg("--disable-sync")
            .arg("--metrics-recording-only")
            .arg("--password-store=basic")
            .arg("--use-mock-keychain")
            .arg("--no-sandbox")
            .arg("--disable-dev-shm-usage")
            .arg(format!("--user-data-dir={}", profile_dir.path().display()))
            .arg("about:blank")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let rt = shared_runtime()?;
        let (child, watchdog_stdin, ws_url, conn) = rt
            .spawn(async move {
                let mut child = cmd
                    .spawn()
                    .with_context(|| format!("spawn Chrome binary at {}", chrome.display()))?;
                let watchdog_stdin = child
                    .id()
                    .and_then(|pid| spawn_exit_watchdog(pid, &profile_path));
                let stderr = child.stderr.take().context("capture Chrome stderr")?;
                let ws_url = read_devtools_ws_url(stderr).await?;
                let conn = CdpConnection::connect(&ws_url).await?;
                Ok::<_, anyhow::Error>((child, watchdog_stdin, ws_url, conn))
            })
            .await
            .context("join Chrome launch task")??;
        let _ = ws_url;
        Ok(Self {
            conn,
            child: Mutex::new(child),
            _watchdog_stdin: Mutex::new(watchdog_stdin),
            _profile_dir: profile_dir,
        })
    }

    /// Create an isolated incognito browser context and page with the given viewport size.
    pub async fn new_page(&self, width: u32, height: u32) -> Result<Page> {
        let ctx_res = self
            .conn
            .send(None, "Target.createBrowserContext", json!({}))
            .await?;
        let browser_context_id = ctx_res
            .get("browserContextId")
            .and_then(Value::as_str)
            .context("missing browserContextId")?
            .to_string();

        let target_res = self
            .conn
            .send(
                None,
                "Target.createTarget",
                json!({
                    "url": "about:blank",
                    "browserContextId": browser_context_id,
                }),
            )
            .await?;
        let target_id = target_res
            .get("targetId")
            .and_then(Value::as_str)
            .context("missing targetId")?
            .to_string();

        let attach_res = self
            .conn
            .send(
                None,
                "Target.attachToTarget",
                json!({
                    "targetId": target_id,
                    "flatten": true,
                }),
            )
            .await?;
        let session_id = attach_res
            .get("sessionId")
            .and_then(Value::as_str)
            .context("missing sessionId")?
            .to_string();

        Page::init(
            Arc::clone(&self.conn),
            browser_context_id,
            target_id,
            session_id,
            width,
            height,
        )
        .await
    }

    pub async fn close(&self) {
        let mut guard = self.child.lock().await;
        drop(guard.start_kill());
        drop(guard.wait().await);
        drop(self._watchdog_stdin.lock().await.take());
    }
}

/// Spawn a tiny POSIX shell watchdog that blocks on stdin EOF; when this test process exits
/// (even without dropping `static` singletons), the kernel closes the pipe and the watchdog
/// terminates Chrome cleanly and removes its temporary profile directory.
fn spawn_exit_watchdog(chrome_pid: u32, profile_dir: &std::path::Path) -> Option<ChildStdin> {
    let mut watchdog = Command::new("/bin/sh");
    watchdog
        .arg("-c")
        .arg("IFS= read -r _ || true; kill -TERM \"$1\" 2>/dev/null || true; sleep 0.5; kill -KILL \"$1\" 2>/dev/null || true; rm -rf \"$2\"")
        .arg("_")
        .arg(chrome_pid.to_string())
        .arg(profile_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(false);
    let mut child = watchdog.spawn().ok()?;
    child.stdin.take()
}

/// The first start of Chrome on a new CI machine sometimes takes more than 20 seconds.
const CHROME_START: Duration = Duration::from_secs(60);

async fn read_devtools_ws_url(stderr: tokio::process::ChildStderr) -> Result<String> {
    let mut lines = BufReader::new(stderr).lines();
    let deadline = tokio::time::Instant::now() + CHROME_START;
    let mut captured = Vec::new();
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline.saturating_duration_since(now);
        match tokio::time::timeout(remaining, lines.next_line()).await {
            Ok(Ok(Some(line))) => {
                if let Some(url) = parse_devtools_ws_url(&line) {
                    let url = url.to_string();
                    // Keep draining stderr in background so Chrome never blocks on full pipe.
                    if let Ok(rt) = shared_runtime() {
                        rt.spawn(async move {
                            loop {
                                if !matches!(lines.next_line().await, Ok(Some(_))) {
                                    break;
                                }
                            }
                        });
                    }
                    return Ok(url);
                }
                captured.push(line);
            }
            Ok(Ok(None)) => break,
            Ok(Err(err)) => anyhow::bail!("reading Chrome stderr: {err}"),
            Err(_) => break,
        }
    }
    anyhow::bail!(
        "Chrome did not emit DevTools WebSocket URL within {CHROME_START:?}. stderr:\n{}",
        captured.join("\n")
    )
}

fn find_chrome_binary() -> Result<PathBuf> {
    if let Ok(env_bin) = std::env::var("CHROME_BIN")
        && !env_bin.trim().is_empty()
    {
        let p = PathBuf::from(env_bin.trim());
        if p.is_file() {
            return Ok(p);
        }
        anyhow::bail!("CHROME_BIN points to a missing file: {}", p.display());
    }
    let candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/opt/google/chrome/chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
    ];
    if let Some(found) = candidates
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
    {
        return Ok(found);
    }
    if let Ok(path_env) = std::env::var("PATH") {
        let names = [
            "google-chrome",
            "google-chrome-stable",
            "chromium",
            "chromium-browser",
        ];
        if let Some(found) = std::env::split_paths(&path_env)
            .flat_map(|dir| names.into_iter().map(move |name| dir.join(name)))
            .find(|p| p.is_file())
        {
            return Ok(found);
        }
    }
    anyhow::bail!(
        "Could not locate Google Chrome or Chromium. Install Google Chrome or set CHROME_BIN."
    )
}

fn parse_devtools_ws_url(line: &str) -> Option<&str> {
    let prefix = "DevTools listening on ";
    let pos = line.find(prefix)?;
    let url = line[pos + prefix.len()..].trim();
    (!url.is_empty()).then_some(url)
}

#[cfg(test)]
mod tests {
    use super::parse_devtools_ws_url;

    #[test]
    fn parses_chrome_devtools_listening_line() {
        assert_eq!(
            parse_devtools_ws_url(
                "[1224/101500.123:INFO] DevTools listening on ws://127.0.0.1:9222/devtools/browser/abc-123  "
            ),
            Some("ws://127.0.0.1:9222/devtools/browser/abc-123")
        );
        assert_eq!(parse_devtools_ws_url("DevTools listening on   "), None);
        assert_eq!(parse_devtools_ws_url("unrelated chrome log line"), None);
    }
}
