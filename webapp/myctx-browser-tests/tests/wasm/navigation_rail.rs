use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me, signed_in_secrets_me};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use serde_json::{Value, json};

const AGENT_1: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const FIELD_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CONN_1: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn merge_json(mut base: Value, overrides: Value) -> Value {
    if let (Some(base_obj), Some(over_obj)) = (base.as_object_mut(), overrides.as_object()) {
        over_obj.iter().for_each(|(k, v)| {
            base_obj.insert(k.clone(), v.clone());
        });
    }
    base
}

fn future_expiry_iso(secs_ahead: u64) -> String {
    let total_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_add(secs_ahead);
    let days = i64::try_from(total_secs / 86_400).unwrap_or(0);
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[tokio::test]
async fn shortcuts_modal_sidebar_collapse_document_reader_shortcuts_and_mobile_navigation_drawer_work_end_to_end()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "77777777-7777-4777-8777-777777777777";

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
    page.route(
        format!("**/api/content/documents/{doc_id}*"),
        move |_| async move {
            RouteAction::json(json!({
                "id": doc_id,
                "space": "alice",
                "title": "Shortcut Test Doc",
                "body": "Body text for shortcuts",
                "body_total_chars": 23,
                "body_offset": 0,
                "body_truncated": false,
                "next_body_offset": null,
                "tags": [],
                "external_key": null,
                "starts_on": null,
                "ends_on": null,
                "days_left": null,
                "version": 1,
                "created_at": "2026-12-20T00:00:00Z",
                "updated_at": "2026-12-20T00:00:00Z",
                "archived_at": null,
                "has_secret": false,
                "secret_version": null,
                "can_reveal_secret": false,
                "can_manage_secret": false,
                "my_access": "owner",
                "members": [],
                "circles": [],
                "files": [],
            }))
        },
    )
    .await?;
    page.route(
        format!("**/api/content/documents/{doc_id}/versions"),
        move |_| async move {
            RouteAction::json(json!({
                "document_id": doc_id,
                "current_version": 1,
                "hidden_earlier_versions": false,
                "versions": [],
            }))
        },
    )
    .await?;
    page.route(
        format!("**/api/content/documents/{doc_id}/relations"),
        move |_| async move {
            RouteAction::json(json!({
                "document_id": doc_id,
                "outgoing": [],
                "incoming": [],
            }))
        },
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
    page.wait_for_timeout(Duration::from_millis(250)).await;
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
    let user_id = signed_in_me()
        .get("user_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route("**/api/auth", move |_| {
        let user_id = user_id.clone();
        async move {
            RouteAction::json(json!({
                "user": "alice",
                "user_id": user_id,
                "target_space": "alice",
                "mcp_url": "https://myctx.example.com/mcp",
                "external_as_issuer": "https://idp.example.com",
                "current_session_id": "01950000-0000-7000-8000-000000000100",
                "authenticated_at": "2026-12-20T00:00:00Z",
                "fresh_auth_until": "2026-12-20T13:00:00Z",
                "sessions": [],
                "identities": [],
                "audit_log": [
                    {
                        "id": 1,
                        "occurred_at": "2026-12-20T00:00:00Z",
                        "action": "session.login",
                        "actor": "alice",
                        "provider_id": "dex",
                        "session_id": "01950000-0000-7000-8000-000000000100",
                        "details": {},
                    },
                ],
            }))
        }
    })
    .await?;
    page.route("**/api/auth/providers", |_| async {
        RouteAction::json(json!({
            "providers": [{ "id": "dex", "display_name": "Demo", "registration": "open" }],
        }))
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
    let approval_id = "01950000-0000-7000-8000-000000000777";
    let user_id = signed_in_secrets_me()
        .get("user_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let future_expiry = future_expiry_iso(3_600);

    page.route("**/api/me", |_| async {
        RouteAction::json(signed_in_secrets_me())
    })
    .await?;
    page.route("**/api/content/overview*", |req| async move {
        let space = req.parsed_url().ok().and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "space")
                .map(|(_, v)| v.into_owned())
        });
        let shared_overview = merge_json(
            empty_overview(),
            json!({
                "spaces": [
                    { "space": "alice", "document_count": 1, "latest_updated_at": null },
                    { "space": "family", "document_count": 2, "latest_updated_at": null },
                ],
                "circles": [
                    {
                        "circle": "family",
                        "role": "owner",
                        "auto_co_own": false,
                        "description": "",
                        "member_count": 2,
                        "document_count": 2,
                    },
                ],
            }),
        );
        if space.as_deref() == Some("family") {
            return RouteAction::json(merge_json(
                shared_overview,
                json!({
                    "tags": [
                        { "tag": "insurance", "document_count": 2 },
                        { "tag": "home", "document_count": 1 },
                    ],
                }),
            ));
        }
        RouteAction::json(merge_json(shared_overview, json!({ "tags": [] })))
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
    page.route("**/api/secret-approvals", move |_| {
        let future_expiry = future_expiry.clone();
        async move {
            RouteAction::json(json!([
                {
                    "id": approval_id,
                    "document_id": "01950000-0000-7000-8000-000000000888",
                    "title": "Router Config",
                    "space": "family",
                    "key": "wifi_password",
                    "file_id": null,
                    "issuer": "https://idp.example.com",
                    "client_id": "dyn$claude",
                    "connection_id": CONN_1,
                    "agent_id": AGENT_1,
                    "access_agent_id": AGENT_1,
                    "default_name": "Claude",
                    "custom_name": null,
                    "reported_name": null,
                    "field_id": FIELD_1,
                    "can_remember": true,
                    "decision": "pending",
                    "requested_at": "2026-12-20T10:00:00Z",
                    "granted_at": null,
                    "expires_at": future_expiry,
                    "available": true,
                    "nested": false,
                },
            ]))
        }
    })
    .await?;
    page.route("**/api/auth", move |_| {
        let user_id = user_id.clone();
        async move {
            RouteAction::json(json!({
                "user": "alice",
                "user_id": user_id,
                "target_space": "alice",
                "mcp_url": "https://myctx.example.com/mcp",
                "external_as_issuer": "https://idp.example.com",
                "current_session_id": "01950000-0000-7000-8000-000000000100",
                "authenticated_at": "2026-12-20T00:00:00Z",
                "fresh_auth_until": "2026-12-20T13:00:00Z",
                "sessions": [],
                "identities": [],
                "audit_log": [
                    {
                        "id": 1,
                        "occurred_at": "2026-12-20T00:00:00Z",
                        "action": "session.login",
                        "actor": "alice",
                        "provider_id": "dex",
                        "session_id": "01950000-0000-7000-8000-000000000100",
                        "details": {},
                    },
                ],
            }))
        }
    })
    .await?;
    page.route("**/api/auth/providers", |_| async {
        RouteAction::json(json!({
            "providers": [{ "id": "dex", "display_name": "Demo", "registration": "open" }],
        }))
    })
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
