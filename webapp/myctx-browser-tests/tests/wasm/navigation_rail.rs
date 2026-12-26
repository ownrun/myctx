use std::time::Duration;

use anyhow::{Context, Result};
use myctx_browser_tests::fixtures::{
    auth_info_response, auth_provider_view, auth_providers_response, circle_summary,
    document_detail, empty_documents_response, empty_overview, empty_relations_response,
    future_expiry, secret_approval_view, signed_in_me, signed_in_secrets_me, space_summary,
    tag_summary, utc_ts,
};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_types::{ApprovalUuid, DocumentUuid, SessionUuid};
use myctx_wire::agents::ApprovalDecision;
use myctx_wire::auth::{AuthAuditEntryView, AuthProvidersResponse};
use myctx_wire::content::ContentDocumentVersionsResponse;
use serde_json::{Value, json};

fn demo_auth_providers() -> Result<AuthProvidersResponse> {
    Ok(auth_providers_response(vec![auth_provider_view(
        "dex", "Demo",
    )?]))
}

fn demo_auth_info(session_id: SessionUuid) -> Result<myctx_wire::auth::AuthInfoResponse> {
    let mut info = auth_info_response(session_id)?;
    info.audit_log.push(AuthAuditEntryView {
        id: 1,
        occurred_at: utc_ts(2026, 12, 20, 0, 0, 0),
        action: "session.login".to_string(),
        actor: "alice".to_string(),
        provider_id: Some("dex".to_string()),
        session_id: Some(session_id),
        details: json!({}),
    });
    Ok(info)
}

#[tokio::test]
async fn shortcuts_modal_sidebar_collapse_document_reader_shortcuts_and_mobile_navigation_drawer_work_end_to_end()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("77777777-7777-4777-8777-777777777777")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/content/documents*", empty_documents_response())
        .await?;
    page.route_json(
        format!("**/api/content/documents/{doc_id}*"),
        document_detail(
            doc_id,
            "alice",
            "Shortcut Test Doc",
            "Body text for shortcuts",
        )?,
    )
    .await?;
    page.route_json(
        format!("**/api/content/documents/{doc_id}/versions"),
        ContentDocumentVersionsResponse {
            document_id: doc_id,
            current_version: 1,
            hidden_earlier_versions: false,
            versions: Vec::new(),
        },
    )
    .await?;
    page.route_json(
        format!("**/api/content/documents/{doc_id}/relations"),
        empty_relations_response(doc_id),
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Shortcut Test Doc")))
        .wait_for()
        .await?;

    // `?` opens Shortcuts modal and `Esc` closes it.
    page.keyboard().press("?").await?;
    let shortcuts_dialog =
        page.get_by_role("dialog", Some(NameMatch::contains("Keyboard shortcuts")));
    shortcuts_dialog.wait_for().await?;
    page.keyboard().press("Escape").await?;
    shortcuts_dialog.wait_for_detached().await?;

    // `[` collapses desktop sidebar and reveals the expand button, `[` again restores it.
    // Verify actual workspace geometry expands and mobile menu button is hidden on desktop.
    assert!(
        !page
            .get_by_role("button", Some(NameMatch::contains("Open navigation menu")))
            .is_visible()
            .await?
    );
    let before_box = page
        .locator(".workspace-body")
        .bounding_box()
        .await?
        .context("workspace-body bounding box before collapse")?;
    page.keyboard().press("[").await?;
    page.get_by_role(
        "button",
        Some(NameMatch::contains("Show navigation sidebar")),
    )
    .wait_for()
    .await?;
    let collapsed_box = page
        .locator(".workspace-body")
        .bounding_box()
        .await?
        .context("workspace-body bounding box after collapse")?;
    assert!(collapsed_box.width > before_box.width + 100.0);
    page.keyboard().press("[").await?;
    page.get_by_role(
        "button",
        Some(NameMatch::contains("Show navigation sidebar")),
    )
    .wait_for_detached()
    .await?;

    // Document reader shortcuts: `2` switches to History, `1` returns to Document, `e` enters edit mode.
    page.keyboard().press("2").await?;
    page.get_by_text(NameMatch::exact("Version history"))
        .wait_for()
        .await?;
    page.keyboard().press("1").await?;
    page.get_by_role("heading", Some(NameMatch::contains("Shortcut Test Doc")))
        .wait_for()
        .await?;
    page.keyboard().press("e").await?;
    page.get_by_label("Document Markdown body")
        .wait_for()
        .await?;

    // Desktop-collapsed -> mobile viewport: hamburger button still opens visible slide-over drawer.
    page.get_by_role("button", Some(NameMatch::contains("Done")))
        .click()
        .await?;
    page.keyboard().press("[").await?;
    page.set_viewport_size(390, 844).await?;
    page.get_by_role("button", Some(NameMatch::contains("Open navigation menu")))
        .click()
        .await?;
    let drawer = page.locator(".drawer-panel .app-rail-drawer");
    drawer.wait_for().await?;
    let _ = page
        .wait_for_function(
            "() => { const el = document.querySelector('.drawer-panel'); if (!el) return false; const r = el.getBoundingClientRect(); return r.x >= -1 && r.width >= 200; }",
            Duration::from_millis(25),
            None,
        )
        .await?;
    let drawer_box = drawer
        .bounding_box()
        .await?
        .context("mobile drawer bounding box")?;
    assert!(drawer_box.x >= -1.0 && drawer_box.width >= 200.0);
    page.keyboard().press("Escape").await?;
    drawer.wait_for_detached().await?;

    page.close().await
}

#[tokio::test]
async fn theme_preserves_myctx_console_theme_tracks_os_prefers_color_scheme_in_system_mode_and_keeps_dark_primary_button_contrast()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let session_id = SessionUuid::parse("01950000-0000-7000-8000-000000000100")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/auth", demo_auth_info(session_id)?)
        .await?;
    page.route_json("**/api/auth/providers", demo_auth_providers()?)
        .await?;
    page.route_json("**/api/content/documents*", empty_documents_response())
        .await?;

    // 1. Existing myctx_console_theme="dark" preference is respected and dark .btn-primary has high contrast.
    page.add_init_script(
        r#"
        if (!window.__themeTestSeeded) {
            window.__themeTestSeeded = true;
            localStorage.setItem('myctx_console_theme', 'dark');
        }
        "#,
    )
    .await?;
    page.goto(&env.url("/?tab=auth")).await?;
    page.get_by_role("heading", Some(NameMatch::exact("Account")))
        .wait_for()
        .await?;
    // Verify dark mode is applied and check .btn-primary contrast on Circles.
    assert_eq!(
        page.eval_json("document.documentElement.getAttribute('data-theme')")
            .await?,
        json!("dark")
    );
    page.goto(&env.url("/?tab=circles")).await?;
    page.locator(".btn-primary").first().wait_for().await?;

    let contrast = page
        .eval_json(
            r#"(() => {
                const btn = document.querySelector('.btn-primary');
                if (!btn) return 0;
                const parseRgb = (str) => str.match(/\d+/g).slice(0, 3).map(Number);
                const lum = ([r, g, b]) => {
                    const ch = [r, g, b].map((v) => {
                        const s = v / 255;
                        return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
                    });
                    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
                };
                const cs = getComputedStyle(btn);
                const l1 = lum(parseRgb(cs.color));
                const l2 = lum(parseRgb(cs.backgroundColor));
                return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
            })()"#,
        )
        .await?
        .as_f64()
        .unwrap_or(0.0);
    assert!(
        contrast >= 4.5,
        "expected dark .btn-primary contrast >= 4.5, got {contrast:.2}"
    );

    // 2. Switching to System via the segmented radio control removes data-theme and live-tracks OS colorScheme changes.
    page.goto(&env.url("/?tab=auth")).await?;
    page.get_by_text(NameMatch::exact("MCP endpoint"))
        .wait_for()
        .await?;
    page.get_by_role("radio", Some(NameMatch::exact("System")))
        .click()
        .await?;
    let _ = page
        .wait_for_function(
            "() => document.documentElement.getAttribute('data-theme') === null",
            Duration::from_millis(25),
            None,
        )
        .await?;
    assert_eq!(
        page.eval_json("document.documentElement.getAttribute('data-theme')")
            .await?,
        Value::Null
    );
    assert_eq!(
        page.eval_json("localStorage.getItem('myctx_console_theme')")
            .await?,
        Value::Null
    );

    page.emulate_color_scheme("dark").await?;
    let dark_bg = page
        .eval_json("getComputedStyle(document.body).backgroundColor")
        .await?;
    page.emulate_color_scheme("light").await?;
    let light_bg = page
        .eval_json("getComputedStyle(document.body).backgroundColor")
        .await?;
    assert_ne!(
        dark_bg, light_bg,
        "System theme must respond live to prefers-color-scheme changes"
    );

    page.close().await
}

#[tokio::test]
async fn rail_expands_space_tags_switches_to_settings_rail_with_back_return_and_shows_live_pending_approvals_badge()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let approval_id = ApprovalUuid::parse("01950000-0000-7000-8000-000000000777")?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-000000000888")?;
    let session_id = SessionUuid::parse("01950000-0000-7000-8000-000000000100")?;
    let expiry = future_expiry(3_600);

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route("**/api/content/overview*", |req| async move {
        RouteAction::from_result((|| -> Result<RouteAction> {
            let mut overview = empty_overview()?;
            overview.spaces = vec![space_summary("alice", 1)?, space_summary("family", 2)?];
            overview.circles = vec![circle_summary(
                "family",
                myctx_types::AclRole::Owner,
                false,
                "",
                2,
                2,
            )?];
            if req.query_param("space").as_deref() == Some("family") {
                overview.tags = vec![tag_summary("insurance", 2), tag_summary("home", 1)];
            }
            Ok(RouteAction::json(overview))
        })())
    })
    .await?;
    page.route_json("**/api/content/documents*", empty_documents_response())
        .await?;

    let mut approval = secret_approval_view(
        approval_id,
        doc_id,
        "Router Config",
        "wifi_password",
        ApprovalDecision::Pending,
    )?;
    approval.space = Some(myctx_types::SpaceName::try_new("family")?);
    approval.client_id = "dyn$claude".to_string();
    approval.default_name = Some("Claude".to_string());
    approval.reported_name = None;
    approval.requested_at = utc_ts(2026, 12, 20, 10, 0, 0);
    approval.expires_at = Some(expiry);
    approval.nested = Some(false);
    page.route_json("**/api/secret-approvals", vec![approval])
        .await?;
    page.route_json("**/api/auth", demo_auth_info(session_id)?)
        .await?;
    page.route_json("**/api/auth/providers", demo_auth_providers()?)
        .await?;

    page.goto(&env.url("/")).await?;
    // Live pending approvals badge appears in the AI access rail section.
    page.locator(".rail-badge")
        .get_by_text(NameMatch::exact("1"))
        .wait_for()
        .await?;

    // Expand the `family` space to reveal `#insurance` tag and click it.
    page.get_by_role("button", Some(NameMatch::exact("Expand family topics")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::contains("#insurance")))
        .click()
        .await?;
    let after_tag_url = page.url().await?;
    let space_idx = after_tag_url.find("space=family");
    let tag_idx = after_tag_url.find("tag=insurance");
    assert!(
        matches!((space_idx, tag_idx), (Some(s), Some(t)) if s < t),
        "expected URL matching space=family.*tag=insurance, got {after_tag_url}"
    );

    // Clicking the account footer opens the dedicated Settings rail; Back returns to the prior route.
    page.locator(".rail-account-trigger").click().await?;
    page.get_by_role("heading", Some(NameMatch::exact("Account")))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Back")))
        .click()
        .await?;
    let after_back_url = page.url().await?;
    let space_idx = after_back_url.find("space=family");
    let tag_idx = after_back_url.find("tag=insurance");
    assert!(
        matches!((space_idx, tag_idx), (Some(s), Some(t)) if s < t),
        "expected URL matching space=family.*tag=insurance, got {after_back_url}"
    );

    page.close().await
}
