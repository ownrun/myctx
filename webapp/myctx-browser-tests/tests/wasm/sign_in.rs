use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use myctx_browser_tests::fixtures::{
    api_error, empty_documents_response, empty_overview, signed_in_me, signed_out_me,
};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_types::OidcProviderId;
use myctx_wire::auth::{AuthProviderView, AuthProvidersResponse};
use serde_json::json;
use sha2::{Digest as _, Sha384};

const STRICT_UI_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; frame-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

struct FingerprintedAsset {
    path: String,
    sri: String,
    bytes: Vec<u8>,
}

struct SingleModuleAssets {
    index_html: String,
    app_css: FingerprintedAsset,
    app_js: FingerprintedAsset,
    wasm_bg: FingerprintedAsset,
}

fn fingerprint_asset(prefix: &str, ext: &str, bytes: Vec<u8>) -> FingerprintedAsset {
    let digest = Sha384::digest(&bytes);
    let short_hex = hex::encode(&digest[..8]);
    FingerprintedAsset {
        path: format!("/assets/{prefix}.{short_hex}.{ext}"),
        sri: format!("sha384-{}", BASE64_STANDARD.encode(digest)),
        bytes,
    }
}

/// Mirror `server/myctx-http/src/routes/assets.rs` single-module SRI bootstrap using the real
/// `webapp/myctx-web/dist/` build artifacts.
fn build_single_module_assets(env: &WasmTestEnv) -> Result<SingleModuleAssets> {
    let dist = env.dist_dir();
    let wasm_js =
        std::fs::read_to_string(dist.join("myctx-web.js")).context("read dist/myctx-web.js")?;
    let wasm_bg_bytes =
        std::fs::read(dist.join("myctx-web_bg.wasm")).context("read dist/myctx-web_bg.wasm")?;
    let app_css_bytes = std::fs::read(dist.join("style.css")).context("read dist/style.css")?;

    let app_css = fingerprint_asset("app", "css", app_css_bytes);
    let wasm_bg = fingerprint_asset("myctx-web_bg", "wasm", wasm_bg_bytes);
    let app_js_body = format!(
        "{wasm_js}\n\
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
}});\n",
        wasm_bg_path = wasm_bg.path,
        wasm_bg_sri = wasm_bg.sri,
    );
    let app_js = fingerprint_asset("app", "js", app_js_body.into_bytes());
    let index_html = format!(
        "<!doctype html>\n\
<html lang=\"en\">\n\
  <head>\n\
    <meta charset=\"utf-8\" />\n\
    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n\
    <meta name=\"color-scheme\" content=\"light dark\" />\n\
    <title>myctx</title>\n\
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
    Ok(SingleModuleAssets {
        index_html,
        app_css,
        app_js,
        wasm_bg,
    })
}

async fn mount_signed_in_empty_console_apis(page: &myctx_browser_tests::Page) -> Result<()> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;
    page.route_json("**/api/content/documents*", empty_documents_response())
        .await?;
    Ok(())
}

#[tokio::test]
async fn release_wasm_bundle_boots_and_renders_signed_out_session() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route_json("**/api/me", signed_out_me()).await?;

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

    mount_signed_in_empty_console_apis(&page).await?;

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
            .with_header("content-security-policy", STRICT_UI_CSP)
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
async fn single_module_sri_bootstrap_boots_under_strict_csp_with_zero_violations() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let assets = Arc::new(build_single_module_assets(&env)?);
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

    mount_signed_in_empty_console_apis(&page).await?;

    let root_url = env.url("/");
    let html_assets = Arc::clone(&assets);
    page.route(root_url.clone(), move |_| {
        let html = html_assets.index_html.clone();
        async move {
            RouteAction::text(200, "text/html; charset=utf-8", html)
                .with_header("content-security-policy", STRICT_UI_CSP)
        }
    })
    .await?;
    let css_bytes = assets.app_css.bytes.clone();
    page.route(env.url(&assets.app_css.path), move |_| {
        let bytes = css_bytes.clone();
        async move { RouteAction::text(200, "text/css; charset=utf-8", bytes) }
    })
    .await?;
    let js_bytes = assets.app_js.bytes.clone();
    page.route(env.url(&assets.app_js.path), move |_| {
        let bytes = js_bytes.clone();
        async move { RouteAction::text(200, "text/javascript; charset=utf-8", bytes) }
    })
    .await?;
    let wasm_bytes = assets.wasm_bg.bytes.clone();
    page.route(env.url(&assets.wasm_bg.path), move |_| {
        let bytes = wasm_bytes.clone();
        async move { RouteAction::text(200, "application/wasm", bytes) }
    })
    .await?;

    page.goto(&root_url).await?;
    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;
    let violations = page.eval_json("window.__cspViolations").await?;
    assert_eq!(violations, json!([]));
    page.close().await
}

#[tokio::test]
async fn wasm_404_renders_boot_error_fallback_and_reload_recovers() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let assets = Arc::new(build_single_module_assets(&env)?);
    let page = env.new_page().await?;
    mount_signed_in_empty_console_apis(&page).await?;

    let root_url = env.url("/");
    let html_assets = Arc::clone(&assets);
    page.route(root_url.clone(), move |_| {
        let html = html_assets.index_html.clone();
        async move {
            RouteAction::text(200, "text/html; charset=utf-8", html)
                .with_header("content-security-policy", STRICT_UI_CSP)
        }
    })
    .await?;
    let css_bytes = assets.app_css.bytes.clone();
    page.route(env.url(&assets.app_css.path), move |_| {
        let bytes = css_bytes.clone();
        async move { RouteAction::text(200, "text/css; charset=utf-8", bytes) }
    })
    .await?;
    let js_bytes = assets.app_js.bytes.clone();
    page.route(env.url(&assets.app_js.path), move |_| {
        let bytes = js_bytes.clone();
        async move { RouteAction::text(200, "text/javascript; charset=utf-8", bytes) }
    })
    .await?;

    let fail_first_wasm = Arc::new(AtomicBool::new(true));
    let wasm_bytes = assets.wasm_bg.bytes.clone();
    let fail_flag = Arc::clone(&fail_first_wasm);
    page.route(env.url(&assets.wasm_bg.path), move |_| {
        let bytes = wasm_bytes.clone();
        let fail_flag = Arc::clone(&fail_flag);
        async move {
            if fail_flag.swap(false, Ordering::AcqRel) {
                RouteAction::text(404, "text/plain; charset=utf-8", "Not found")
            } else {
                RouteAction::text(200, "application/wasm", bytes)
            }
        }
    })
    .await?;

    page.goto(&root_url).await?;
    let alert = page.locator("main.center-card[role='alert']");
    alert.wait_for().await?;
    alert
        .get_by_role("heading", Some(NameMatch::exact("Unable to load myctx")))
        .wait_for()
        .await?;
    alert
        .get_by_role("button", Some(NameMatch::exact("Reload")))
        .click()
        .await?;

    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;
    page.close().await
}

#[tokio::test]
async fn wasm_sri_mismatch_renders_boot_error_fallback() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let assets = Arc::new(build_single_module_assets(&env)?);
    let page = env.new_page().await?;
    mount_signed_in_empty_console_apis(&page).await?;

    let root_url = env.url("/");
    let html_assets = Arc::clone(&assets);
    page.route(root_url.clone(), move |_| {
        let html = html_assets.index_html.clone();
        async move {
            RouteAction::text(200, "text/html; charset=utf-8", html)
                .with_header("content-security-policy", STRICT_UI_CSP)
        }
    })
    .await?;
    let css_bytes = assets.app_css.bytes.clone();
    page.route(env.url(&assets.app_css.path), move |_| {
        let bytes = css_bytes.clone();
        async move { RouteAction::text(200, "text/css; charset=utf-8", bytes) }
    })
    .await?;
    let js_bytes = assets.app_js.bytes.clone();
    page.route(env.url(&assets.app_js.path), move |_| {
        let bytes = js_bytes.clone();
        async move { RouteAction::text(200, "text/javascript; charset=utf-8", bytes) }
    })
    .await?;
    // Append a valid 3-byte empty WebAssembly custom section (id=0, size=1, name_len=0) so the
    // payload remains an executable Wasm module whose SHA-384 differs from the declared SRI hash.
    // Without SRI enforcement, the app would boot cleanly instead of showing the fallback card.
    let mut tampered_valid_wasm = assets.wasm_bg.bytes.clone();
    tampered_valid_wasm.extend_from_slice(&[0x00, 0x01, 0x00]);
    page.route(env.url(&assets.wasm_bg.path), move |_| {
        let bytes = tampered_valid_wasm.clone();
        async move { RouteAction::text(200, "application/wasm", bytes) }
    })
    .await?;

    page.goto(&root_url).await?;
    let alert = page.locator("main.center-card[role='alert']");
    alert.wait_for().await?;
    alert
        .get_by_role("heading", Some(NameMatch::exact("Unable to load myctx")))
        .wait_for()
        .await?;
    alert
        .get_by_role("button", Some(NameMatch::exact("Reload")))
        .wait_for()
        .await?;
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
                RouteAction::json_status(503, api_error("Gateway timeout"))
            } else {
                RouteAction::json(signed_out_me())
            }
        }
    })
    .await?;
    page.route_json(
        "**/api/auth/providers",
        AuthProvidersResponse {
            providers: vec![
                AuthProviderView {
                    id: OidcProviderId::try_new("dex")?,
                    display_name: "Demo".to_string(),
                    registration: "open".to_string(),
                },
                AuthProviderView {
                    id: OidcProviderId::try_new("github")?,
                    display_name: "GitHub".to_string(),
                    registration: "invite".to_string(),
                },
            ],
        },
    )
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

#[tokio::test]
async fn network_disconnect_on_me_shows_connection_error_and_recovers_on_retry() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_route = Arc::clone(&attempts);
    page.route("**/api/me", move |_| {
        let attempts_route = Arc::clone(&attempts_route);
        async move {
            let n = attempts_route.fetch_add(1, Ordering::AcqRel) + 1;
            if n == 1 {
                RouteAction::Abort
            } else {
                RouteAction::json(signed_out_me())
            }
        }
    })
    .await?;
    page.route_json(
        "**/api/auth/providers",
        AuthProvidersResponse {
            providers: Vec::new(),
        },
    )
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Unable to connect")))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Retry")))
        .click()
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Continue to Demo")))
        .wait_for()
        .await?;
    assert_eq!(attempts.load(Ordering::Acquire), 2);
    page.close().await
}
