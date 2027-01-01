//! `/mcp`: who gets in, from which websites, and how much at once. `myctx-mcp` answers.

use std::convert::Infallible;

use anyhow::{Context as _, Result};
use axum::Router;
use axum::body::Body;
use axum::http::header::{
    ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, REFERRER_POLICY, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::middleware;
use axum::response::IntoResponse;
use tower::Service;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

use crate::auth::oauth::SignInState;
use crate::auth::oauth::bearer::bearer_auth_middleware;

const HEADER_MCP_PROTOCOL_VERSION: HeaderName = HeaderName::from_static("mcp-protocol-version");
const HEADER_MCP_SESSION_ID: HeaderName = HeaderName::from_static("mcp-session-id");
const HEADER_MCP_METHOD: HeaderName = HeaderName::from_static("mcp-method");
const HEADER_MCP_NAME: HeaderName = HeaderName::from_static("mcp-name");
const HEADER_LAST_EVENT_ID: HeaderName = HeaderName::from_static("last-event-id");

/// A request passes CORS, the headers, the time limit, the number of requests at once, and then the check of the token.
pub fn router<M>(sign_in: SignInState, service: M) -> Result<Router>
where
    M: Service<Request<Body>, Error = Infallible> + Clone + Send + Sync + 'static,
    M::Response: IntoResponse,
    M::Future: Send + 'static,
{
    let options = sign_in.options.clone();
    let cors = cors_layer(&options.mcp_allowed_origins)?;
    Ok(Router::new()
        .route_service("/mcp", service)
        .route_layer(middleware::from_fn_with_state(
            sign_in,
            bearer_auth_middleware,
        ))
        .layer(ConcurrencyLimitLayer::new(options.mcp_max_concurrent))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            options.mcp_request_timeout,
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(cors))
}

fn cors_layer(allowed_origins: &[String]) -> Result<CorsLayer> {
    let origins = allowed_origins
        .iter()
        .map(|raw| {
            let hv = HeaderValue::from_str(raw)
                .with_context(|| format!("invalid CORS allowed origin header value: {raw:?}"))?;
            Ok(hv)
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            ACCEPT,
            HEADER_LAST_EVENT_ID,
            HEADER_MCP_PROTOCOL_VERSION,
            HEADER_MCP_SESSION_ID,
            HEADER_MCP_METHOD,
            HEADER_MCP_NAME,
        ])
        .expose_headers([WWW_AUTHENTICATE, HEADER_MCP_SESSION_ID])
        .allow_credentials(false))
}
