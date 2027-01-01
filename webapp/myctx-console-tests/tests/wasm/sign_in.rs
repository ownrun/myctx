use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use myctx_console_api::CONSOLE_VERSION_HEADER;
use myctx_console_api::auth::ConsoleFlashError;
use myctx_console_tests::fixtures::{
    api_error, auth_provider_view, auth_providers_response, empty_overview, empty_records_response,
    signed_in_me, signed_out_me,
};
use myctx_console_tests::{FilePayload, NameMatch, Page, RouteAction, WasmTestEnv};
use serde_json::json;
use sha2::{Digest as _, Sha384};

const STRICT_UI_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; frame-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const IMMUTABLE_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

struct FingerprintedAsset {
    path: String,
    etag: String,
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
        etag: format!("\"{short_hex}\""),
        sri: format!("sha384-{}", BASE64_STANDARD.encode(digest)),
        bytes,
    }
}

/// Mirror `server/myctx-web-server/src/assets.rs` single-module SRI bootstrap using the real
/// `webapp/myctx-console/dist/` build artifacts.
fn build_single_module_assets(env: &WasmTestEnv) -> Result<SingleModuleAssets> {
    let dist = env.dist_dir();
    let wasm_js = std::fs::read_to_string(dist.join("myctx-console.js"))
        .context("read dist/myctx-console.js")?;
    let wasm_bg_bytes = std::fs::read(dist.join("myctx-console_bg.wasm"))
        .context("read dist/myctx-console_bg.wasm")?;
    let app_css_bytes = std::fs::read(dist.join("style.css")).context("read dist/style.css")?;

    let app_css = fingerprint_asset("app", "css", app_css_bytes);
    let wasm_bg = fingerprint_asset("myctx-console_bg", "wasm", wasm_bg_bytes);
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
    Ok(SingleModuleAssets {
        index_html,
        app_css,
        app_js,
        wasm_bg,
    })
}

async fn mount_signed_in_empty_console_apis(page: &Page) -> Result<()> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/content/records?*", empty_records_response())
        .await?;
    Ok(())
}

async fn mount_single_module_routes(
    env: &WasmTestEnv,
    page: &Page,
    assets: &Arc<SingleModuleAssets>,
) -> Result<()> {
    let html_assets = Arc::clone(assets);
    page.route(env.url("/"), move |_| {
        let html = html_assets.index_html.clone();
        async move {
            RouteAction::text(200, "text/html; charset=utf-8", html)
                .with_header("cache-control", "no-store")
                .with_header("content-security-policy", STRICT_UI_CSP)
                .with_header("x-frame-options", "DENY")
                .with_header("cross-origin-opener-policy", "same-origin")
        }
    })
    .await?;

    let css_bytes = assets.app_css.bytes.clone();
    let css_etag = assets.app_css.etag.clone();
    page.route(env.url(&assets.app_css.path), move |_| {
        let bytes = css_bytes.clone();
        let etag = css_etag.clone();
        async move {
            RouteAction::text(200, "text/css; charset=utf-8", bytes)
                .with_header("cache-control", IMMUTABLE_CACHE_CONTROL)
                .with_header("etag", etag)
        }
    })
    .await?;

    let js_bytes = assets.app_js.bytes.clone();
    let js_etag = assets.app_js.etag.clone();
    page.route(env.url(&assets.app_js.path), move |_| {
        let bytes = js_bytes.clone();
        let etag = js_etag.clone();
        async move {
            RouteAction::text(200, "text/javascript; charset=utf-8", bytes)
                .with_header("cache-control", IMMUTABLE_CACHE_CONTROL)
                .with_header("etag", etag)
        }
    })
    .await?;

    let wasm_bytes = assets.wasm_bg.bytes.clone();
    let wasm_etag = assets.wasm_bg.etag.clone();
    page.route(env.url(&assets.wasm_bg.path), move |_| {
        let bytes = wasm_bytes.clone();
        let etag = wasm_etag.clone();
        async move {
            RouteAction::text(200, "application/wasm", bytes)
                .with_header("cache-control", IMMUTABLE_CACHE_CONTROL)
                .with_header("etag", etag)
        }
    })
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
            "import init from \"/myctx-console.js\"; init({ module_or_path: \"/myctx-console_bg.wasm\" });\n",
        )
    })
    .await?;

    page.goto(&root_url).await?;
    page.get_by_text("Nothing saved yet").wait_for().await?;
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
    mount_single_module_routes(&env, &page, &assets).await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("Nothing saved yet").wait_for().await?;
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
    mount_single_module_routes(&env, &page, &assets).await?;

    let fail_first_wasm = Arc::new(AtomicBool::new(true));
    let fail_flag = Arc::clone(&fail_first_wasm);
    page.route(env.url(&assets.wasm_bg.path), move |_| {
        let fail_flag = Arc::clone(&fail_flag);
        async move {
            if fail_flag.swap(false, Ordering::AcqRel) {
                RouteAction::text(404, "text/plain; charset=utf-8", "Not found")
                    .with_header("cache-control", "no-store")
            } else {
                RouteAction::Continue
            }
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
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

    page.get_by_text("Nothing saved yet").wait_for().await?;
    page.close().await
}

#[tokio::test]
async fn wasm_sri_mismatch_renders_boot_error_fallback() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let assets = Arc::new(build_single_module_assets(&env)?);
    let page = env.new_page().await?;
    mount_signed_in_empty_console_apis(&page).await?;
    mount_single_module_routes(&env, &page, &assets).await?;

    // Append a valid 3-byte empty WebAssembly custom section (id=0, size=1, name_len=0) so the
    // payload remains an executable Wasm module whose SHA-384 differs from the declared SRI hash.
    // Without SRI enforcement, the app would boot cleanly instead of showing the fallback card.
    let mut tampered_valid_wasm = assets.wasm_bg.bytes.clone();
    tampered_valid_wasm.extend_from_slice(&[0x00, 0x01, 0x00]);
    let wasm_etag = assets.wasm_bg.etag.clone();
    page.route(env.url(&assets.wasm_bg.path), move |_| {
        let bytes = tampered_valid_wasm.clone();
        let etag = wasm_etag.clone();
        async move {
            RouteAction::text(200, "application/wasm", bytes)
                .with_header("cache-control", IMMUTABLE_CACHE_CONTROL)
                .with_header("etag", etag)
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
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
    let dex_provider = auth_provider_view("dex", "Demo")?;
    let mut github_provider = auth_provider_view("github", "GitHub")?;
    github_provider.registration = myctx_types::ProviderRegistrationMode::InviteOnly;
    page.route_json(
        "**/api/auth/providers",
        auth_providers_response(vec![dex_provider, github_provider]),
    )
    .await?;

    page.goto(&env.url(&format!(
        "/?err={}",
        ConsoleFlashError::SignInInterrupted.as_str()
    )))
    .await?;
    page.get_by_role("heading", Some(NameMatch::contains("Unable to connect")))
        .wait_for()
        .await?;
    page.get_by_role("alert", None)
        .get_by_text("Sign-in was interrupted by a sign-out. Please sign in again.")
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
    page.route_json("**/api/auth/providers", auth_providers_response(Vec::new()))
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

#[tokio::test]
async fn unknown_url_flash_params_are_ignored_on_sign_in() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route_json("**/api/me", signed_out_me()).await?;
    page.route_json("**/api/auth/providers", auth_providers_response(Vec::new()))
        .await?;

    page.goto(&env.url("/?err=Your+account+is+locked.+Call+555-0100&msg=Fake+notice"))
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Continue to Demo")))
        .wait_for()
        .await?;
    assert_eq!(page.locator(".flash").count().await?, 0);
    assert_eq!(page.url().await?, env.url("/"));
    page.close().await
}

/// Trying again cannot help here, so the page offers to reload.
#[tokio::test]
async fn a_tab_that_cannot_read_the_session_after_an_update_offers_to_reload() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let assets = Arc::new(build_single_module_assets(&env)?);
    let page = env.new_page().await?;
    mount_single_module_routes(&env, &page, &assets).await?;
    page.route_json("**/api/auth/providers", auth_providers_response(Vec::new()))
        .await?;
    let own = assets.app_js.etag.trim_matches('"').to_string();
    let attempts = AtomicUsize::new(0);
    page.route("**/api/me", move |_| {
        let answer = if attempts.fetch_add(1, Ordering::AcqRel) == 0 {
            RouteAction::json(json!([])).with_header(CONSOLE_VERSION_HEADER, "0123456789abcdef")
        } else {
            RouteAction::json(signed_out_me()).with_header(CONSOLE_VERSION_HEADER, own.clone())
        };
        async move { answer }
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Unable to connect")))
        .wait_for()
        .await?;
    let notice = page.locator(".flash[role='status']");
    notice
        .filter_has_text("myctx was updated. Reload the page.")
        .wait_for()
        .await?;
    assert_eq!(page.locator(".flash-err").count().await?, 0);
    notice
        .get_by_role("button", Some(NameMatch::exact("Reload")))
        .click()
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Continue to Demo")))
        .wait_for()
        .await?;
    assert_eq!(notice.count().await?, 0);
    page.close().await
}

#[tokio::test]
async fn an_open_tab_notices_an_update_once_and_keeps_the_typed_text() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let assets = Arc::new(build_single_module_assets(&env)?);
    let page = env.new_page().await?;
    mount_signed_in_empty_console_apis(&page).await?;
    mount_single_module_routes(&env, &page, &assets).await?;

    let own = assets.app_js.etag.trim_matches('"').to_string();
    let updated = Arc::new(AtomicBool::new(false));
    let is_updated = Arc::clone(&updated);
    page.route("**/api/content/records?*", move |request| {
        let version = if is_updated.load(Ordering::Acquire) {
            "0123456789abcdef".to_string()
        } else {
            own.clone()
        };
        async move {
            let answer = match request.query_param("query").as_deref() {
                Some("failing") => RouteAction::json_status(503, api_error("Try later")),
                Some("unreadable") => RouteAction::json(json!([])),
                _ => RouteAction::json(empty_records_response()),
            };
            answer.with_header(CONSOLE_VERSION_HEADER, version)
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("Nothing saved yet").wait_for().await?;
    let notice = page.locator(".flash[role='status']");
    page.keyboard().press("/").await?;
    let filter = page.locator(r#"input[data-inline-filter="true"]"#);
    filter.fill("nothing").await?;
    page.get_by_text("No matches").wait_for().await?;
    assert_eq!(notice.count().await?, 0);

    // An answer with an error tells it too, and its own text stays.
    updated.store(true, Ordering::Release);
    filter.fill("failing").await?;
    page.get_by_text("Try later").wait_for().await?;
    notice.wait_for().await?;
    assert_eq!(filter.input_value().await?, "failing");

    // An answer that this tab cannot read says what to do, and there is still one notice.
    filter.fill("unreadable").await?;
    let error = page.locator(".flash-err");
    error
        .filter_has_text("myctx was updated. Reload the page.")
        .wait_for()
        .await?;
    assert_eq!(notice.count().await?, 1);
    assert_eq!(filter.input_value().await?, "unreadable");

    updated.store(false, Ordering::Release);
    page.eval_json("window.beforeReload = true").await?;
    notice
        .get_by_role("button", Some(NameMatch::exact("Reload")))
        .click()
        .await?;
    page.wait_for_function(
        "() => !window.beforeReload",
        Duration::from_millis(50),
        None,
    )
    .await?;
    filter.wait_for().await?;
    assert_eq!(notice.count().await?, 0);
    page.close().await
}

#[tokio::test]
async fn leaving_or_reloading_asks_while_a_chosen_file_is_not_sent() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let assets = Arc::new(build_single_module_assets(&env)?);
    let page = env.new_page().await?;
    mount_signed_in_empty_console_apis(&page).await?;
    mount_single_module_routes(&env, &page, &assets).await?;
    page.route("**/api/content/records?*", |_| async {
        RouteAction::json(empty_records_response())
            .with_header(CONSOLE_VERSION_HEADER, "0123456789abcdef")
    })
    .await?;
    page.goto(&env.url("/")).await?;
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    let reload = button("Reload");
    reload.wait_for().await?;
    page.eval_json("window.beforeReload = true").await?;

    button("Upload").click().await?;
    let chooser = page.get_by_label("Choose a file to upload");
    // An empty form holds nothing that could be lost.
    let asks = "!window.dispatchEvent(new Event('beforeunload', {cancelable: true}))";
    assert_eq!(page.eval_json(asks).await?, json!(false));
    chooser
        .set_input_files(&[FilePayload::new(
            "lease.txt",
            "text/plain",
            b"lease".to_vec(),
        )])
        .await?;
    let description = page.get_by_label("File description (optional)");
    description.fill("Two years with Lee").await?;

    button("Trash").click().await?;
    page.get_by_text("Finish or resolve unsaved edits before leaving this page.")
        .wait_for()
        .await?;
    tokio::try_join!(page.stay_when_asked(), reload.click())?;
    assert_eq!(page.eval_json("window.beforeReload").await?, json!(true));
    assert_eq!(description.input_value().await?, "Two years with Lee");

    button("Cancel").click().await?;
    description.wait_for_detached().await?;
    reload.click().await?;
    page.wait_for_function(
        "() => !window.beforeReload",
        Duration::from_millis(50),
        None,
    )
    .await?;
    page.close().await
}
