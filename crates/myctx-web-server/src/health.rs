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

#[derive(Clone)]
enum Checks {
    Starting(Arc<dyn Fn() -> bool + Send + Sync>),
    Running(ReadyCheck),
}

/// `/healthz` and `/readyz`. Requests that come through a proxy do not get `/readyz`.
pub fn router(check: ReadyCheck) -> Router {
    probes(Checks::Running(check))
}

/// The public port stays live while waiting for the key and starting the services.
pub fn startup_probes(waiting_for_key: impl Fn() -> bool + Send + Sync + 'static) -> Router {
    let unavailable = || async { StatusCode::SERVICE_UNAVAILABLE };
    probes(Checks::Starting(Arc::new(waiting_for_key)))
        .fallback(unavailable)
        .method_not_allowed_fallback(unavailable)
}

fn probes(check: Checks) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(check)
}

async fn healthz() -> Response {
    probe_response(StatusCode::OK, serde_json::json!({ "status": "ok" }))
}

fn probe_response(status: StatusCode, body: serde_json::Value) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

pub(crate) fn from_proxy(headers: &HeaderMap) -> bool {
    headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-forwarded-proto")
        || headers.contains_key(FORWARDED)
}

async fn readyz(State(check): State<Checks>, headers: HeaderMap) -> Response {
    if from_proxy(&headers) {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return resp;
    }

    let Readiness {
        database,
        blob_store,
    } = match check {
        Checks::Starting(waiting_for_key) => {
            let status = if waiting_for_key() {
                "waiting_for_key"
            } else {
                "not_ready"
            };
            return probe_response(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({ "status": status }),
            );
        }
        Checks::Running(check) => check().await,
    };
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
    probe_response(status, body)
}
