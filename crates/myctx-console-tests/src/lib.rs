//! Does the console work in a real browser, whatever the server answers?
//!
//! Never knows: How the real server answers a request.
//!
//! It controls the browser over the Chrome DevTools Protocol and can serve prepared replies.

#![warn(unreachable_pub)]

pub mod cdp;
pub mod fixtures;
mod js_helpers;
pub mod locator;
pub mod page;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tokio::net::TcpListener;
use tokio::sync::OnceCell;

pub use crate::cdp::Browser;
pub use crate::locator::{BoundingBox, FilePayload, Locator, NameMatch, WaitState};
pub use crate::page::{
    Clock, Download, Keyboard, Page, PageGuard, RouteAction, RouteRequest, WaitResponse,
};

static SHARED_ENV: OnceCell<Arc<WasmTestEnv>> = OnceCell::const_new();

/// Shared headless Chrome instance + static file server serving `crates/myctx-console/dist`.
pub struct WasmTestEnv {
    pub browser: Arc<Browser>,
    pub base_url: String,
    dist_dir: PathBuf,
    _server_task: tokio::task::JoinHandle<()>,
}

impl WasmTestEnv {
    pub async fn shared() -> Result<Arc<Self>> {
        let env = SHARED_ENV
            .get_or_try_init(|| async {
                let dist_dir = resolve_dist_dir()?;
                let (base_url, server_task) = spawn_dist_server(dist_dir.clone()).await?;
                let browser = Arc::new(Browser::launch().await?);
                Ok::<_, anyhow::Error>(Arc::new(Self {
                    browser,
                    base_url,
                    dist_dir,
                    _server_task: server_task,
                }))
            })
            .await?;
        Ok(Arc::clone(env))
    }

    pub fn dist_dir(&self) -> &Path {
        &self.dist_dir
    }

    pub async fn new_page(&self) -> Result<PageGuard> {
        let page = self.browser.new_page(1440, 960).await?;
        Ok(PageGuard::new(page))
    }

    pub fn url(&self, path: &str) -> String {
        let trimmed = path.trim_start_matches('/');
        if trimmed.is_empty() {
            format!("{}/", self.base_url)
        } else {
            format!("{}/{trimmed}", self.base_url)
        }
    }
}

fn resolve_dist_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("MYCTX_WASM_DIST_DIR") {
        let path = PathBuf::from(custom);
        if path.is_dir() {
            return Ok(path);
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let dist = manifest_dir
        .parent()
        .context("myctx-console-tests parent directory")?
        .join("myctx-console")
        .join("dist");
    anyhow::ensure!(
        dist.join("index.html").is_file(),
        "Wasm dist directory missing index.html at {} (run trunk build --locked --release in crates/myctx-console first)",
        dist.display()
    );
    Ok(dist)
}

async fn spawn_dist_server(dist_dir: PathBuf) -> Result<(String, tokio::task::JoinHandle<()>)> {
    let rt = crate::cdp::shared_runtime()?;
    let (addr, task) = rt
        .spawn(async move {
            let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                .await
                .context("bind loopback static dist server")?;
            let addr = listener.local_addr().context("read static server addr")?;
            let state = Arc::new(dist_dir);
            let router = Router::new()
                .route("/", get(serve_index))
                .route("/{*path}", get(serve_path))
                .with_state(state);
            let task = tokio::spawn(async move {
                if let Err(err) = axum::serve(listener, router).await {
                    tracing::error!("static dist server error: {err}");
                }
            });
            Ok::<_, anyhow::Error>((addr, task))
        })
        .await
        .context("join static dist server startup")??;
    Ok((format!("http://{addr}"), task))
}

async fn serve_index(State(root): State<Arc<PathBuf>>) -> Response {
    serve_file(&root, "index.html").await
}

async fn serve_path(
    State(root): State<Arc<PathBuf>>,
    AxumPath(path): AxumPath<String>,
) -> Response {
    serve_file(&root, &path).await
}

async fn serve_file(root: &Path, rel: &str) -> Response {
    let clean = rel.trim_start_matches('/');
    if clean.is_empty() || clean.contains("..") || clean.contains('\\') {
        return StatusCode::NOT_FOUND.into_response();
    }
    let full = root.join(clean);
    let Ok(bytes) = tokio::fs::read(&full).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let content_type = match full.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("json") => "application/json",
        _ => "application/octet-stream",
    };
    let mut resp = (StatusCode::OK, bytes).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}
