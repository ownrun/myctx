//! The icons of the server. Every website and app may show them.

use axum::Router;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

// They stay with the program, because the MCP Registry links to them there.
const ICON_PNG: &[u8] = include_bytes!("../../../server/myctx/assets/icon.png");
const ICON_SVG: &[u8] = include_bytes!("../../../server/myctx/assets/icon.svg");
const FAVICON_ICO: &[u8] = include_bytes!("../../../server/myctx/assets/favicon.ico");

pub fn router() -> Router {
    Router::new()
        .route("/icon.png", get(serve_icon_png))
        .route("/icon.svg", get(serve_icon_svg))
        .route("/favicon.ico", get(serve_favicon_ico))
        .route("/apple-touch-icon.png", get(serve_icon_png))
}

async fn serve_icon_png() -> Response {
    icon_response(ICON_PNG, "image/png", false)
}

async fn serve_icon_svg() -> Response {
    icon_response(ICON_SVG, "image/svg+xml; charset=utf-8", true)
}

async fn serve_favicon_ico() -> Response {
    icon_response(FAVICON_ICO, "image/x-icon", false)
}

fn icon_response(bytes: &'static [u8], content_type: &'static str, sandbox_svg: bool) -> Response {
    let mut resp = (StatusCode::OK, bytes).into_response();
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    if sandbox_svg {
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        );
    }
    resp
}
