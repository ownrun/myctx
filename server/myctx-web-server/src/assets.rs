use std::sync::LazyLock;

use axum::extract::{Path, Query};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use myctx_console_api::CONSOLE_VERSION_HEADER;
use myctx_database::connected_accounts::drafts::DraftToken;
use myctx_types::QuestionUuid;
use serde::Deserialize;
use sha2::{Digest as _, Sha384};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::http::{ConsoleRouter, redirect_see_other};

pub fn router() -> ConsoleRouter {
    crate::http::browser_headers(
        ConsoleRouter::new()
            .route("/", get(get_console_index))
            .route_layer(crate::http::same_origin())
            .route("/assets/{name}", get(get_console_asset))
            .route("/a/{id}", get(get_approval_redirect)),
    )
    .route("/sources", get(get_connected_accounts_legacy_redirect))
    .route("/sources/", get(get_connected_accounts_legacy_redirect))
}

const UI_WASM_JS: &str = include_str!(env!("MYCTX_WEB_JS_PATH"));
const UI_WASM_BG: &[u8] = include_bytes!(env!("MYCTX_WEB_WASM_PATH"));
const UI_APP_CSS: &str = include_str!(env!("MYCTX_WEB_CSS_PATH"));

const UI_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; frame-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

struct EmbeddedAsset {
    version: String,
    name: String,
    path: String,
    etag: String,
    sri: String,
}

struct EmbeddedAssets {
    index_html: String,
    app_js_body: String,
    app_js: EmbeddedAsset,
    app_css: EmbeddedAsset,
    wasm_bg: EmbeddedAsset,
}

fn fingerprint_asset(prefix: &str, ext: &str, bytes: &[u8]) -> EmbeddedAsset {
    let digest = Sha384::digest(bytes);
    let short_hex = hex::encode(&digest[..8]);
    let name = format!("{prefix}.{short_hex}.{ext}");
    let path = format!("/assets/{name}");
    let etag = format!("\"{short_hex}\"");
    let sri = format!("sha384-{}", BASE64_STANDARD.encode(digest));
    EmbeddedAsset {
        version: short_hex,
        name,
        path,
        etag,
        sri,
    }
}

fn build_app_js(wasm_bg_path: &str, wasm_bg_sri: &str) -> String {
    format!(
        "{UI_WASM_JS}\n\
function __myctxShowBootError() {{\n\
  const card = document.createElement(\"main\");\n\
  card.className = \"center-card\";\n\
  card.setAttribute(\"role\", \"alert\");\n\
  const heading = document.createElement(\"h1\");\n\
  heading.textContent = \"Unable to load myctx\";\n\
  const detail = document.createElement(\"p\");\n\
  detail.className = \"muted\";\n\
  detail.textContent = \"The application assets could not be loaded or may have been updated. Reload to try again.\";\n\
  const button = document.createElement(\"button\");\n\
  button.type = \"button\";\n\
  button.className = \"btn btn-primary\";\n\
  button.textContent = \"Reload\";\n\
  button.addEventListener(\"click\", () => window.location.reload());\n\
  card.append(heading, detail, button);\n\
  document.body.replaceChildren(card);\n\
}}\n\
async function __myctxBoot() {{\n\
  const response = await fetch(\"{wasm_bg_path}\", {{\n\
    integrity: \"{wasm_bg_sri}\",\n\
    credentials: \"same-origin\",\n\
  }});\n\
  if (!response.ok) {{\n\
    throw new Error(`Failed to fetch WebAssembly module: HTTP ${{response.status}}`);\n\
  }}\n\
  await __wbg_init({{ module_or_path: response }});\n\
}}\n\
__myctxBoot().catch((err) => {{\n\
  console.error(\"myctx console bootstrap failed:\", err);\n\
  __myctxShowBootError();\n\
}});\n"
    )
}

static ASSETS: LazyLock<EmbeddedAssets> = LazyLock::new(|| {
    let app_css = fingerprint_asset("app", "css", UI_APP_CSS.as_bytes());
    let wasm_bg = fingerprint_asset("myctx-console_bg", "wasm", UI_WASM_BG);
    let app_js_body = build_app_js(&wasm_bg.path, &wasm_bg.sri);
    let app_js = fingerprint_asset("app", "js", app_js_body.as_bytes());
    let index_html = format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
  <head>\n\
    <meta charset=\"utf-8\" />\n\
    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n\
    <meta name=\"color-scheme\" content=\"light dark\" />\n\
    <title>myctx</title>\n\
    <link rel=\"icon\" href=\"/icon.svg\" type=\"image/svg+xml\" />\n\
    <link rel=\"icon\" href=\"/icon.png\" type=\"image/png\" sizes=\"128x128\" />\n\
    <link rel=\"icon\" href=\"/favicon.ico\" sizes=\"any\" />\n\
    <link rel=\"apple-touch-icon\" href=\"/apple-touch-icon.png\" />\n\
    <link rel=\"stylesheet\" href=\"{css_path}\" integrity=\"{css_sri}\" />\n\
    <script type=\"module\" src=\"{app_js_path}\" integrity=\"{app_js_sri}\"></script>\n\
  </head>\n\
  <body></body>\n\
</html>\n",
        css_path = app_css.path,
        css_sri = app_css.sri,
        app_js_path = app_js.path,
        app_js_sri = app_js.sri,
    );
    EmbeddedAssets {
        index_html,
        app_js_body,
        app_js,
        app_css,
        wasm_bg,
    }
});

/// Names the version of the console in each answer. The hash in the name of `app.js` changes with the WebAssembly
/// too, because the script has its hash in it.
pub fn console_version() -> SetResponseHeaderLayer<Option<HeaderValue>> {
    SetResponseHeaderLayer::overriding(
        HeaderName::from_static(CONSOLE_VERSION_HEADER),
        HeaderValue::from_str(&ASSETS.app_js.version).ok(),
    )
}

#[derive(Debug, Deserialize)]
struct LegacyConnectedAccountsQuery {
    draft: Option<DraftToken>,
}

async fn get_console_index() -> Response {
    let mut resp = (StatusCode::OK, ASSETS.index_html.as_str()).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(UI_CSP),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    resp
}

async fn get_console_asset(Path(name): Path<String>, req_headers: HeaderMap) -> Response {
    let assets = &*ASSETS;
    if name == assets.app_js.name {
        return immutable_asset_response(
            &req_headers,
            "text/javascript; charset=utf-8",
            &assets.app_js.etag,
            assets.app_js_body.as_bytes(),
        );
    }
    if name == assets.app_css.name {
        return immutable_asset_response(
            &req_headers,
            "text/css; charset=utf-8",
            &assets.app_css.etag,
            UI_APP_CSS.as_bytes(),
        );
    }
    if name == assets.wasm_bg.name {
        return immutable_asset_response(
            &req_headers,
            "application/wasm",
            &assets.wasm_bg.etag,
            UI_WASM_BG,
        );
    }
    let mut resp = StatusCode::NOT_FOUND.into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn if_none_match_matches(req_headers: &HeaderMap, etag: &str) -> bool {
    req_headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .map(str::trim)
        .any(|candidate| {
            candidate == "*" || candidate == etag || candidate.strip_prefix("W/") == Some(etag)
        })
}

fn immutable_asset_response(
    req_headers: &HeaderMap,
    content_type: &'static str,
    etag: &str,
    body: &'static [u8],
) -> Response {
    if if_none_match_matches(req_headers, etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        let headers = resp.headers_mut();
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(IMMUTABLE_CACHE_CONTROL),
        );
        if let Ok(etag_value) = HeaderValue::from_str(etag) {
            headers.insert(header::ETAG, etag_value);
        }
        return resp;
    }
    let mut resp = (StatusCode::OK, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(IMMUTABLE_CACHE_CONTROL),
    );
    if let Ok(etag_value) = HeaderValue::from_str(etag) {
        headers.insert(header::ETAG, etag_value);
    }
    resp
}

async fn get_approval_redirect(Path(id): Path<String>) -> Response {
    if let Ok(question) = id.trim().parse::<QuestionUuid>() {
        return redirect_see_other(&format!("/?question={question}"));
    }
    let mut resp = StatusCode::NOT_FOUND.into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn get_connected_accounts_legacy_redirect(
    Query(query): Query<LegacyConnectedAccountsQuery>,
) -> Response {
    if let Some(draft) = query
        .draft
        .as_ref()
        .map(|draft| draft.as_ref().expose().trim())
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
    {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("draft", draft)
            .finish();
        return redirect_see_other(&format!("/?{encoded}"));
    }
    redirect_see_other("/?tab=connected-accounts")
}

#[cfg(test)]
mod tests;
