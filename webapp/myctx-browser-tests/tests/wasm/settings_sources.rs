use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me_builder, space_summary};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_wire::DeletedResponse;
use myctx_wire::sources::{
    DraftEnvelope, ImapTlsModeWire, PaperlessTestResponse, SourceDefaultsView, SourceDraftView,
    SourceEnvelope, SourceKindWire, SourcePayload, SourceToggleResponse, SourceView, SyncModeWire,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify, watch};
use url::Url;
use uuid::uuid;

#[tokio::test]
async fn sources_settings_consumes_draft_setup_link_connects_paperless_ngx_discovers_tags_and_toggles_deletes()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let created_id = uuid!("01950000-0000-7000-8000-00000000c001");
    let draft_consumed = Arc::new(AtomicBool::new(false));
    let draft_requested = Arc::new(Notify::new());
    let (release_draft_tx, release_draft_rx) = watch::channel(false);
    let created_payload: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let test_calls = Arc::new(AtomicUsize::new(0));
    let toggled = Arc::new(AtomicBool::new(false));
    let deleted = Arc::new(AtomicBool::new(false));

    let mut me_builder = signed_in_me_builder()
        .with_sources_enabled(true)
        .with_defaults(SourceDefaultsView {
            max_initial_messages: 50,
            poll_interval_secs: 300,
        });
    me_builder.csrf_token = "csrf-sources".to_string();
    me_builder.oidc_display_name = "Dex".to_string();
    let me = me_builder.build()?;

    let mut overview = empty_overview();
    overview.allowed_spaces = vec!["alice".to_string()];
    overview.spaces = vec![space_summary("alice", 0)];

    let draft_consumed_route = Arc::clone(&draft_consumed);
    let draft_requested_route = Arc::clone(&draft_requested);
    let created_payload_route = Arc::clone(&created_payload);
    let test_calls_route = Arc::clone(&test_calls);
    let toggled_route = Arc::clone(&toggled);
    let deleted_route = Arc::clone(&deleted);

    page.route("**/api/**", move |req| {
        let draft_consumed_route = Arc::clone(&draft_consumed_route);
        let draft_requested_route = Arc::clone(&draft_requested_route);
        let mut release_draft_rx = release_draft_rx.clone();
        let created_payload_route = Arc::clone(&created_payload_route);
        let test_calls_route = Arc::clone(&test_calls_route);
        let toggled_route = Arc::clone(&toggled_route);
        let deleted_route = Arc::clone(&deleted_route);
        let me = me.clone();
        let overview = overview.clone();
        async move {
            let Ok(url) = req.parsed_url() else {
                return RouteAction::Abort;
            };
            let path = url.path();
            let method = req.method.as_str();

            if path == "/api/me" {
                return RouteAction::json(me);
            }
            if path == "/api/content/overview" {
                return RouteAction::json(overview);
            }
            if path == "/api/draft/tok-setup-123" && method == "GET" {
                draft_consumed_route.store(true, Ordering::Release);
                draft_requested_route.notify_one();
                if release_draft_rx
                    .wait_for(|released| *released)
                    .await
                    .is_err()
                {
                    return RouteAction::Abort;
                }
                return RouteAction::json(DraftEnvelope {
                    draft: SourceDraftView {
                        kind: Some(SourceKindWire::Paperless),
                        name: Some("Home Paperless".to_string()),
                        base_url: Some("https://paperless.example.com".to_string()),
                        default_tags: Some(vec!["paperless".to_string()]),
                        save_pdf: Some(false),
                        ..SourceDraftView::default()
                    },
                });
            }
            if path == "/api/sources" && method == "POST" {
                let payload_val = req.post_data_json().unwrap_or_else(|_| json!({}));
                *created_payload_route.lock().await = Some(payload_val.clone());
                let payload: SourcePayload =
                    serde_json::from_value(payload_val).unwrap_or_default();
                return RouteAction::json_status(
                    201,
                    SourceEnvelope {
                        source: SourceView {
                            id: created_id,
                            kind: "paperless".to_string(),
                            name: payload.name.clone(),
                            host: String::new(),
                            port: 0,
                            tls_mode: ImapTlsModeWire::Implicit,
                            username: String::new(),
                            folders: Vec::new(),
                            default_tags: payload.default_tags.clone(),
                            sender_rules_text: String::new(),
                            only_matching_rules: false,
                            save_attachments: false,
                            max_initial_messages: 0,
                            poll_interval_secs: 0,
                            sync_mode: SyncModeWire::Manual,
                            base_url: Some(payload.base_url.clone()),
                            include_tags: Some(payload.include_tags.clone()),
                            save_pdf: Some(payload.save_pdf),
                            enabled: true,
                            last_sync_at: None,
                            last_success_at: None,
                            next_sync_at: None,
                            last_sync_count: 0,
                            consecutive_errors: 0,
                            last_error: None,
                        },
                    },
                );
            }
            if path == format!("/api/sources/{created_id}/test") && method == "POST" {
                test_calls_route.fetch_add(1, Ordering::AcqRel);
                return RouteAction::json(PaperlessTestResponse {
                    ok: true,
                    document_count: 14,
                    tags: vec!["medical".to_string(), "tax".to_string()],
                });
            }
            if path == format!("/api/sources/{created_id}/toggle") && method == "POST" {
                toggled_route.store(true, Ordering::Release);
                return RouteAction::json(SourceToggleResponse { enabled: false });
            }
            if path == format!("/api/sources/{created_id}") && method == "DELETE" {
                deleted_route.store(true, Ordering::Release);
                return RouteAction::json(DeletedResponse { deleted: true });
            }
            RouteAction::Abort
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
    page.get_by_text("Pre-filled by your AI agent")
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
        recorded_payload
            .as_ref()
            .and_then(|v| v.get("api_token"))
            .and_then(Value::as_str),
        Some("pl-secret-token")
    );
    assert_eq!(test_calls.load(Ordering::Acquire), 1);
    // Discovered tag chips appear immediately after auto-test.
    page.get_by_role("button", Some(NameMatch::contains("#medical")))
        .wait_for()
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
    let src_id = uuid!("01950000-0000-7000-8000-00000000e101");

    let me = signed_in_me_builder()
        .with_sources(vec![SourceView {
            id: src_id,
            kind: "imap".to_string(),
            name: "Personal Mail".to_string(),
            host: "imap.gmail.com".to_string(),
            port: 993,
            tls_mode: ImapTlsModeWire::Implicit,
            username: "alice@example.com".to_string(),
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string()],
            sender_rules_text: String::new(),
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: SyncModeWire::Manual,
            base_url: None,
            include_tags: None,
            save_pdf: None,
            enabled: true,
            last_sync_at: Some("2026-12-20T09:00:00Z".to_string()),
            last_success_at: None,
            next_sync_at: None,
            last_sync_count: 0,
            consecutive_errors: 1,
            last_error: Some("Authentication failed".to_string()),
        }])
        .build()?;

    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview())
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
