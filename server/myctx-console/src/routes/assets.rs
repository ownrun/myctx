use axum::extract::Query;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use super::redirect_see_other;

pub const UI_INDEX_HTML: &str = include_str!("../../ui/dist/index.html");
pub const UI_APP_JS: &str = include_str!("../../ui/dist/assets/app.js");
pub const UI_APP_CSS: &str = include_str!("../../ui/dist/assets/app.css");

pub const UI_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; frame-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

#[derive(Debug, Deserialize, Default)]
pub struct LegacySourcesQuery {
    #[serde(default)]
    draft: Option<String>,
}

pub async fn get_console_index() -> Response {
    let mut resp = (StatusCode::OK, UI_INDEX_HTML).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(UI_CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    resp
}

pub async fn get_console_app_js() -> Response {
    static_asset_response("text/javascript; charset=utf-8", UI_APP_JS)
}

pub async fn get_console_app_css() -> Response {
    static_asset_response("text/css; charset=utf-8", UI_APP_CSS)
}

pub async fn get_sources_legacy_redirect(Query(query): Query<LegacySourcesQuery>) -> Response {
    if let Some(draft) = query
        .draft
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
    {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("draft", draft)
            .finish();
        return redirect_see_other(&format!("/?{encoded}"));
    }
    redirect_see_other("/?tab=sources")
}

pub fn static_asset_response(content_type: &'static str, body: &'static str) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}
