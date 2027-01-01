//! Every address of the server, each group with its own limits.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use myctx_database::Database;
use myctx_transfers::FilesState;
use tower::Service;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::auth::oauth::{self, SignInState};
use crate::options::HttpOptions;
use crate::transfers::links;
use crate::{ConsoleState, WebServer, console, health, icons, log, mcp};

/// Put all addresses of the server together:
/// - `/.well-known/oauth-protected-resource{,/mcp}` (permissive CORS), `/oauth/callback`, and `/oauth/backchannel-logout/{provider_id}`
/// - `/invite/{token}` and `POST /invite/accept`
/// - `/mcp` for assistants
/// - `/f/raw`, `/u/{tok}`, `/u/{tok}/raw` and the parts of large uploads, for programs and people with a link
/// - `/healthz` and `/readyz`
/// - the icons
/// - the console: its files, `/login` and `/api/*`, also when connected accounts are off
pub fn router<M>(web: WebServer<M>) -> Result<Router>
where
    M: Service<Request<Body>, Error = Infallible> + Clone + Send + Sync + 'static,
    M::Response: IntoResponse,
    M::Future: Send + 'static,
{
    let WebServer {
        options,
        changes,
        search,
        database,
        connections,
        oauth,
        files,
        connected_accounts,
        mcp,
        ready,
    } = web;
    let sign_in = SignInState {
        options: options.clone(),
        oauth: oauth.clone(),
    };
    let console = Arc::new(ConsoleState {
        options: options.clone(),
        changes,
        search,
        database: database.clone(),
        connections,
        oauth,
        connected_accounts,
        transfers: files.transfers.clone(),
    });
    let routes = Router::new()
        .merge(sign_in_routes(sign_in.clone()))
        .merge(mcp::router(sign_in, mcp)?)
        .merge(link_routes(files, database, &options))
        .merge(health::router(ready))
        .merge(icons::router())
        .merge(console::router(console));
    Ok(log::logged(routes))
}

fn sign_in_routes(state: SignInState) -> Router {
    let timeout = Duration::from_secs(30);
    let oauth_routes = with_limits(
        oauth::router(state.clone())
            .layer(middleware::from_fn(well_known_cors_middleware))
            .layer(DefaultBodyLimit::max(16 * 1024)),
        8,
        timeout,
    );
    let invite_routes = with_limits(
        oauth::invite_router(state).layer(DefaultBodyLimit::max(4 * 1024)),
        8,
        timeout,
    );
    oauth_routes.merge(invite_routes)
}

/// A part of a large upload gets at least 360s, so that slow uplinks can stream 16-64 MiB.
fn link_routes(files: Arc<FilesState>, database: Database, options: &HttpOptions) -> Router {
    let timeout = options.file_request_timeout;
    let (standard, multipart_part) =
        links::split_routers(files, database, &options.public_base_url);
    with_limits(standard, 16, timeout).merge(with_limits(
        multipart_part,
        16,
        timeout.max(Duration::from_secs(360)),
    ))
}

/// Unlike [`crate::http::limited`], each address has its own slots.
fn with_limits(routes: Router, slots: usize, timeout: Duration) -> Router {
    routes
        .layer(ConcurrencyLimitLayer::new(slots))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ))
}

async fn well_known_cors_middleware(req: Request, next: Next) -> Response {
    let is_well_known = req.uri().path().starts_with("/.well-known/");
    if !is_well_known {
        return next.run(req).await;
    }

    let mut resp = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };

    let headers = resp.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name",
        ),
    );
    resp
}
