use super::*;

#[test]
fn embedded_svelte_ui_assets_are_non_empty_and_strict_csp_compliant() {
    assert!(UI_INDEX_HTML.contains("/assets/app.js"));
    assert!(UI_INDEX_HTML.contains("/assets/app.css"));
    assert!(!UI_INDEX_HTML.contains("<style"));
    assert!(!UI_CSP.contains("unsafe-inline"));
    assert!(UI_CSP.contains("frame-src 'self'"));
    assert!(!UI_CSP.contains("blob:"));
    assert!(!UI_CSP.contains("data:"));
    assert!(!UI_APP_JS.is_empty());
    assert!(!UI_APP_CSS.is_empty());
}
