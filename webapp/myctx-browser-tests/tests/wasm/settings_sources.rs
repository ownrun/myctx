use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_browser_tests::fixtures::{
    api_error, empty_overview, imap_source_view, paperless_source_view, signed_in_me_builder,
    space_summary,
};
use myctx_browser_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_console_api::DeletedResponse;
use myctx_console_api::sources::{
    DraftEnvelope, PaperlessTestResponse, SourceDefaultsView, SourceDraftView, SourceEnvelope,
    SourceKindWire, SourcePayload, SourceToggleResponse, SourceView,
};
use myctx_types::SourceUuid;
use serde_json::json;
use tokio::sync::{Mutex, Notify, watch};
use url::Url;

const SOURCES_CSRF: &str = "csrf-sources";

async fn setup_sources_base_routes(page: &Page, sources: Vec<SourceView>) -> Result<()> {
    let mut me_builder =
        signed_in_me_builder()
            .with_sources(sources)
            .with_defaults(SourceDefaultsView {
                max_initial_messages: 50,
                poll_interval: std::time::Duration::from_secs(300),
            });
    me_builder.csrf_token = SOURCES_CSRF.to_string();
    me_builder.oidc_display_name = "Dex".to_string();
    page.route_json("**/api/me", me_builder.build()?).await?;

    let mut overview = empty_overview()?;
    overview.allowed_spaces = vec![myctx_types::SpaceName::try_new("alice")?];
    overview.spaces = vec![space_summary("alice", 0)?];
    page.route_json("**/api/content/overview*", overview)
        .await?;
    Ok(())
}

#[tokio::test]
async fn sources_settings_consumes_draft_setup_link_connects_paperless_ngx_and_discovers_tags()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let created_id = SourceUuid::parse("01950000-0000-7000-8000-00000000c001")?;
    let draft_consumed = Arc::new(AtomicBool::new(false));
    let draft_requested = Arc::new(Notify::new());
    let (release_draft_tx, release_draft_rx) = watch::channel(false);
    let created_payload: Arc<Mutex<Option<SourcePayload>>> = Arc::new(Mutex::new(None));
    let test_calls = Arc::new(AtomicUsize::new(0));

    setup_sources_base_routes(&page, Vec::new()).await?;

    let draft_consumed_route = Arc::clone(&draft_consumed);
    let draft_requested_route = Arc::clone(&draft_requested);
    page.route("**/api/draft/tok-setup-123", move |req| {
        let draft_consumed_route = Arc::clone(&draft_consumed_route);
        let draft_requested_route = Arc::clone(&draft_requested_route);
        let mut release_draft_rx = release_draft_rx.clone();
        async move {
            if req.method != "GET" {
                return RouteAction::method_not_allowed(&req.method);
            }
            draft_consumed_route.store(true, Ordering::Release);
            draft_requested_route.notify_one();
            if release_draft_rx
                .wait_for(|released| *released)
                .await
                .is_err()
            {
                return RouteAction::Abort;
            }
            RouteAction::json(DraftEnvelope {
                draft: SourceDraftView {
                    kind: Some(SourceKindWire::Paperless),
                    name: Some("Home Paperless".to_string()),
                    base_url: Some("https://paperless.example.com".to_string()),
                    default_tags: Some(vec!["paperless".to_string()]),
                    save_pdf: Some(false),
                    ..SourceDraftView::default()
                },
            })
        }
    })
    .await?;

    let created_payload_route = Arc::clone(&created_payload);
    page.route("**/api/sources", move |req| {
        let created_payload_route = Arc::clone(&created_payload_route);
        async move {
            if req.method != "POST" {
                return RouteAction::method_not_allowed(&req.method);
            }
            if !req.has_csrf(SOURCES_CSRF) {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let Ok(payload) = req.post_data_as::<SourcePayload>() else {
                return RouteAction::json_status(400, api_error("Invalid SourcePayload"));
            };
            let mut source = paperless_source_view(
                created_id,
                payload.name.as_str().to_string(),
                payload.save_pdf,
            );
            source.default_tags = payload
                .default_tags
                .iter()
                .map(|t| t.as_str().to_string())
                .collect();
            source.save_attachments = false;
            source.max_initial_messages = 0;
            source.poll_interval = std::time::Duration::ZERO;
            source.base_url = Some(payload.base_url.clone());
            source.include_tags = Some(
                payload
                    .include_tags
                    .iter()
                    .map(|t| t.as_str().to_string())
                    .collect(),
            );
            *created_payload_route.lock().await = Some(payload);
            RouteAction::json_status(201, SourceEnvelope { source })
        }
    })
    .await?;

    let test_calls_route = Arc::clone(&test_calls);
    page.route(format!("**/api/sources/{created_id}/test"), move |req| {
        let test_calls_route = Arc::clone(&test_calls_route);
        async move {
            if req.method != "POST" {
                return RouteAction::method_not_allowed(&req.method);
            }
            if !req.has_csrf(SOURCES_CSRF) {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            test_calls_route.fetch_add(1, Ordering::AcqRel);
            RouteAction::json(PaperlessTestResponse {
                ok: true,
                document_count: 14,
                tags: vec!["medical".to_string(), "tax".to_string()],
            })
        }
    })
    .await?;

    page.goto(&env.url("/?draft=tok-setup-123")).await?;
    // Wait deterministically for the draft request to arrive before releasing its response,
    // then verify `?draft=` is stripped from the URL as the form hydrates.
    tokio::time::timeout(Duration::from_secs(10), draft_requested.notified())
        .await
        .context("timed out waiting for /api/draft/tok-setup-123 request")?;
    assert!(draft_consumed.load(Ordering::Acquire));

    release_draft_tx.send_modify(|released| *released = true);
    let _ = page
        .wait_for_function(
            "() => new URL(window.location.href).searchParams.get('draft') === null",
            Duration::from_millis(25),
            None,
        )
        .await?;
    let stripped_url = Url::parse(&page.url().await?)?;
    assert_eq!(stripped_url.query_pairs().find(|(k, _)| k == "draft"), None);
    page.get_by_text("Pre-filled by your assistant")
        .wait_for()
        .await?;
    let sources_url = Url::parse(&page.url().await?)?;
    let tab_param = sources_url
        .query_pairs()
        .find_map(|(k, v)| (k == "tab").then(|| v.into_owned()));
    assert_eq!(tab_param.as_deref(), Some("sources"));

    assert_eq!(
        page.locator("#pl-name").input_value().await?,
        "Home Paperless"
    );
    assert_eq!(
        page.locator("#pl-url").input_value().await?,
        "https://paperless.example.com"
    );

    page.locator("#pl-token").fill("pl-secret-token").await?;
    page.get_by_role("button", Some(NameMatch::contains("Connect Paperless-ngx")))
        .click()
        .await?;

    page.get_by_text("14 documents accessible (2 tags)")
        .wait_for()
        .await?;
    let recorded_payload = created_payload.lock().await.clone();
    assert_eq!(
        recorded_payload.as_ref().map(|p| p.api_token.as_str()),
        Some("pl-secret-token")
    );
    assert_eq!(test_calls.load(Ordering::Acquire), 1);
    // Discovered tag chips appear immediately after auto-test.
    page.get_by_role("button", Some(NameMatch::contains("#medical")))
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn sources_settings_toggles_pause_and_deletes_connector_behind_confirm_modal() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let src_id = SourceUuid::parse("01950000-0000-7000-8000-00000000c001")?;
    let toggled = Arc::new(AtomicBool::new(false));
    let deleted = Arc::new(AtomicBool::new(false));

    let source = paperless_source_view(src_id, "Home Paperless", false);
    setup_sources_base_routes(&page, vec![source]).await?;

    let toggled_route = Arc::clone(&toggled);
    page.route(format!("**/api/sources/{src_id}/toggle"), move |req| {
        let toggled_route = Arc::clone(&toggled_route);
        async move {
            if req.method != "POST" {
                return RouteAction::method_not_allowed(&req.method);
            }
            if !req.has_csrf(SOURCES_CSRF) {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            toggled_route.store(true, Ordering::Release);
            RouteAction::json(SourceToggleResponse { enabled: false })
        }
    })
    .await?;

    let deleted_route = Arc::clone(&deleted);
    page.route(format!("**/api/sources/{src_id}"), move |req| {
        let deleted_route = Arc::clone(&deleted_route);
        async move {
            if req.method != "DELETE" {
                return RouteAction::method_not_allowed(&req.method);
            }
            if !req.has_csrf(SOURCES_CSRF) {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            deleted_route.store(true, Ordering::Release);
            RouteAction::json(DeletedResponse { deleted: true })
        }
    })
    .await?;

    page.goto(&env.url("/?tab=sources")).await?;
    page.locator(".source-row-trigger")
        .filter_has_text("Home Paperless")
        .click()
        .await?;

    page.get_by_role("button", Some(NameMatch::contains("Pause")))
        .click()
        .await?;
    page.get_by_text("\"Home Paperless\" paused.")
        .wait_for()
        .await?;
    assert!(toggled.load(Ordering::Acquire));

    page.get_by_role("button", Some(NameMatch::contains("Delete")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::contains("Delete connector")))
        .click()
        .await?;
    page.get_by_text("Deleted \"Home Paperless\".")
        .wait_for()
        .await?;
    assert!(deleted.load(Ordering::Acquire));

    page.close().await
}

#[tokio::test]
async fn settings_sources_fix_button_opens_edit_focuses_password_and_warns_on_server_change()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = SourceUuid::parse("01950000-0000-7000-8000-00000000e101")?;

    let mut source = imap_source_view(src_id, "Personal Mail", vec!["INBOX"]);
    source.host = "imap.gmail.com".to_string();
    source.last_sync_at = Some(myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 9, 0, 0));
    source.consecutive_errors = 1;
    source.last_error = Some("Authentication failed".to_string());

    let me = signed_in_me_builder().with_sources(vec![source]).build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    // Red Fix button opens edit, focuses password, shows edit-mode presets & connectionChanged warning.
    page.goto(&env.url("/?tab=sources")).await?;
    page.get_by_role("button", Some(NameMatch::exact("Fix")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Fastmail")))
        .wait_for()
        .await?;
    assert_eq!(
        page.eval_json("document.activeElement?.id ?? null").await?,
        json!("src-password")
    );
    page.locator("summary")
        .filter_has_text("Server settings")
        .click()
        .await?;
    page.locator("#src-host").fill("imap.fastmail.com").await?;
    page.get_by_text("Re-enter password because host, port, or TLS mode changed.")
        .wait_for()
        .await?;

    page.close().await
}
