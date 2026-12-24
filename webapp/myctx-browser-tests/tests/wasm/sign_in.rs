use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use serde_json::json;

#[tokio::test]
async fn release_wasm_bundle_boots_and_renders_signed_out_session() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route("**/api/me", |_| async {
        RouteAction::json(json!({
            "authenticated": false,
            "sources_enabled": false,
            "allow_secrets": false,
            "oidc_display_name": "Demo",
        }))
    })
    .await?;

    page.goto(&env.url("/")).await?;
    let link = page.get_by_role("link", Some(NameMatch::contains("Continue to Demo")));
    link.wait_for().await?;
    let href = link.get_attribute("href").await?.unwrap_or_default();
    assert!(
        href == "/login" || href.starts_with("/login?return_to="),
        "unexpected login href: {href}"
    );
    page.close().await
}

#[tokio::test]
async fn wasm_bundle_boots_under_strict_csp_with_zero_violations() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.add_init_script(
        r#"
        window.__cspViolations = [];
        window.addEventListener('securitypolicyviolation', (event) => {
            window.__cspViolations.push({
                directive: event.violatedDirective,
                blockedURI: event.blockedURI,
            });
        });
        "#,
    )
    .await?;

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route("**/api/content/documents*", |_| async {
        RouteAction::json(json!({
            "mode": "browse",
            "sort": "updated",
            "documents": [],
            "related_tags": [],
            "has_more": false,
            "next_offset": null,
        }))
    })
    .await?;

    let strict_csp = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; frame-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
    let root_url = env.url("/");
    page.route(root_url.clone(), move |_| async move {
        let html = concat!(
            "<!doctype html>",
            "<html lang=\"en\"><head><meta charset=\"utf-8\" /><title>myctx</title>",
            "<link rel=\"stylesheet\" href=\"/style.css\" />",
            "<script type=\"module\" src=\"/csp-boot.js\"></script>",
            "</head><body></body></html>"
        );
        RouteAction::text(200, "text/html; charset=utf-8", html)
            .with_header("content-security-policy", strict_csp)
    })
    .await?;
    page.route(env.url("/csp-boot.js"), |_| async {
        RouteAction::text(
            200,
            "text/javascript; charset=utf-8",
            "import init from \"/myctx-web.js\"; init({ module_or_path: \"/myctx-web_bg.wasm\" });\n",
        )
    })
    .await?;

    page.goto(&root_url).await?;
    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;
    page.keyboard().press("Control+k").await?;
    page.get_by_role("dialog", Some(NameMatch::contains("Quick jump and search")))
        .wait_for()
        .await?;
    page.keyboard().press("Escape").await?;
    page.keyboard().press("?").await?;
    page.get_by_role("dialog", Some(NameMatch::contains("Keyboard shortcuts")))
        .wait_for()
        .await?;
    page.keyboard().press("Escape").await?;
    let violations = page.eval_json("window.__cspViolations").await?;
    assert_eq!(violations, json!([]));
    page.close().await
}

#[tokio::test]
async fn multi_provider_sign_in_url_error_flash_and_retry_recovery() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_route = Arc::clone(&attempts);
    page.route("**/api/me", move |_| {
        let attempts_route = Arc::clone(&attempts_route);
        async move {
            let n = attempts_route.fetch_add(1, Ordering::AcqRel) + 1;
            if n == 1 {
                RouteAction::json_status(503, json!({ "error": { "message": "Gateway timeout" } }))
            } else {
                RouteAction::json(json!({
                    "authenticated": false,
                    "sources_enabled": false,
                    "allow_secrets": false,
                    "oidc_display_name": "Demo",
                }))
            }
        }
    })
    .await?;
    page.route("**/api/auth/providers", |_| async {
        RouteAction::json(json!({
            "providers": [
                { "id": "dex", "display_name": "Demo", "registration": "open" },
                { "id": "github", "display_name": "GitHub", "registration": "invite" },
            ],
        }))
    })
    .await?;

    page.goto(&env.url("/?err=Session+expired")).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Unable to connect")))
        .wait_for()
        .await?;
    page.get_by_role("alert", None)
        .get_by_text("Session expired")
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Retry")))
        .click()
        .await?;

    let demo_link = page.get_by_role("link", Some(NameMatch::regex("Continue to Demo")));
    let gh_link = page.get_by_role("link", Some(NameMatch::regex("Continue to GitHub")));
    demo_link.wait_for().await?;
    gh_link.wait_for().await?;
    assert_eq!(
        demo_link.get_attribute("href").await?.as_deref(),
        Some("/login?provider=dex")
    );
    assert_eq!(
        gh_link.get_attribute("href").await?.as_deref(),
        Some("/login?provider=github")
    );
    page.close().await
}
