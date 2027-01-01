//! Does the server run, and can it work?

use std::pin::Pin;
use std::sync::Arc;

use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, FORWARDED, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};

/// Which parts work right now.
#[derive(Debug, Clone, Copy)]
pub struct Readiness {
    pub database: bool,
    pub blob_store: bool,
}

/// Asks the parts each time. It logs why one does not work, because the answer only says "error".
pub type ReadyCheck =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Readiness> + Send>> + Send + Sync>;

/// `/healthz` and `/readyz`. Requests that come through a proxy do not get `/readyz`.
pub fn router(check: ReadyCheck) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(check)
}

/// While the server waits for its key: it runs, but cannot work. `/readyz` says why, and nothing else answers.
pub fn waiting_router() -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/readyz",
            get(|headers: HeaderMap| async move {
                if came_through_a_proxy(&headers) {
                    return StatusCode::NOT_FOUND.into_response();
                }
                let body = Json(serde_json::json!({ "status": "waiting_for_key" }));
                (StatusCode::SERVICE_UNAVAILABLE, body).into_response()
            }),
        )
        .fallback(|| async { StatusCode::SERVICE_UNAVAILABLE })
}

fn came_through_a_proxy(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-forwarded-proto")
        || headers.contains_key(FORWARDED)
}

async fn healthz() -> Response {
    let mut resp = (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

async fn readyz(State(check): State<ReadyCheck>, headers: HeaderMap) -> Response {
    // Reject any request arriving via a reverse proxy (prevents Public VPS Caddy from exposing /readyz).
    if came_through_a_proxy(&headers) {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return resp;
    }

    let Readiness {
        database,
        blob_store,
    } = check().await;
    let (status, overall) = if database && blob_store {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not_ready")
    };

    let body = serde_json::json!({
        "status": overall,
        "db": if database { "ok" } else { "error" },
        "blob_store": if blob_store { "ok" } else { "error" },
    });
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}
