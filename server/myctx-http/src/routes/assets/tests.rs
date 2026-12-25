use std::sync::Arc;

use anyhow::Result;
use axum::body::Body;
use axum::http::Request;
use tower::ServiceExt as _;

use super::*;

#[test]
fn embedded_webapp_assets_are_non_empty_versioned_and_strict_csp_compliant() {
    let assets = &*ASSETS;
    assert!(assets.index_html.contains("name=\"color-scheme\""));
    assert!(assets.index_html.contains("href=\"/icon.svg\""));
    assert!(assets.index_html.contains("sizes=\"128x128\""));
    assert!(assets.index_html.contains("href=\"/favicon.ico\""));
    assert!(assets.index_html.contains(&assets.app_js.path));
    assert!(assets.index_html.contains(&assets.app_css.path));
    assert!(assets.index_html.contains(&assets.app_js.sri));
    assert!(assets.index_html.contains(&assets.app_css.sri));
    assert!(UI_WASM_JS.contains("function __wbg_init("));
    assert!(assets.app_js_body.contains(&assets.wasm_bg.path));
    assert!(assets.app_js_body.contains(&assets.wasm_bg.sri));
    assert!(assets.app_js_body.contains("Unable to load myctx"));
    assert!(!assets.index_html.contains("<style"));
    assert!(!UI_CSP.contains("unsafe-inline"));
    assert!(!UI_CSP.contains("'unsafe-eval'"));
    assert!(UI_CSP.contains("script-src 'self' 'wasm-unsafe-eval'"));
    assert!(UI_CSP.contains("style-src 'self'"));
    assert!(UI_CSP.contains("frame-src 'self'"));
    assert!(!UI_CSP.contains("blob:"));
    assert!(!UI_CSP.contains("data:"));
    assert!(!assets.app_js_body.is_empty());
    assert!(!UI_WASM_JS.is_empty());
    assert!(!UI_APP_CSS.is_empty());
    assert!(
        UI_WASM_BG.starts_with(b"\0asm"),
        "embedded WebAssembly binary must start with Wasm magic header"
    );
}

#[tokio::test]
async fn asset_routes_serve_immutable_etags_304_and_404_for_mismatched_hashes() -> Result<()> {
    let app: axum::Router = axum::Router::new()
        .route("/", get(get_console_index))
        .route("/assets/{name}", get(get_console_asset));
    let assets = &*ASSETS;

    for (path, etag, expected_ct) in [
        (
            assets.app_js.path.as_str(),
            assets.app_js.etag.as_str(),
            "text/javascript; charset=utf-8",
        ),
        (
            assets.app_css.path.as_str(),
            assets.app_css.etag.as_str(),
            "text/css; charset=utf-8",
        ),
        (
            assets.wasm_bg.path.as_str(),
            assets.wasm_bg.etag.as_str(),
            "application/wasm",
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty())?)
            .await?;
        assert_eq!(resp.status(), StatusCode::OK, "expected 200 for {path}");
        assert_eq!(resp.headers()[header::CONTENT_TYPE], expected_ct);
        assert_eq!(
            resp.headers()[header::CACHE_CONTROL],
            IMMUTABLE_CACHE_CONTROL
        );
        assert_eq!(resp.headers()[header::ETAG], etag);

        let not_modified = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::IF_NONE_MATCH, "\"other\"")
                    .header(header::IF_NONE_MATCH, etag)
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(not_modified.headers()[header::ETAG], etag);
    }

    for stale in [
        "/assets/app.js",
        "/assets/myctx-web_bg.0000000000000000.wasm",
    ] {
        let resp = app
            .clone()
            .oneshot(Request::builder().uri(stale).body(Body::empty())?)
            .await?;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    }
    Ok(())
}

#[tokio::test]
async fn approval_redirect_validates_uuid_and_sets_no_store_headers() -> Result<()> {
    let state = Arc::new(crate::test_support::test_state(
        crate::test_support::test_config()?,
    )?);
    let app = router().with_state(state);
    let review_id = myctx_core::validated::ApprovalUuid::now_v7();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/a/{review_id}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        resp.headers()[header::LOCATION],
        format!("/?tab=secrets#approval-{review_id}")
    );
    crate::http::assert_no_store_headers(resp.headers());

    let missing = app
        .oneshot(
            Request::builder()
                .uri("/a/not-a-uuid")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    crate::http::assert_no_store_headers(missing.headers());
    Ok(())
}
