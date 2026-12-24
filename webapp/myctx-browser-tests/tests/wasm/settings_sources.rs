use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use url::Url;

fn query_param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test]
async fn sources_settings_consumes_draft_setup_link_connects_paperless_ngx_discovers_tags_and_toggles_deletes()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let created_id = "01950000-0000-7000-8000-00000000c001";
    let draft_consumed = Arc::new(AtomicBool::new(false));
    let created_payload: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let test_calls = Arc::new(AtomicUsize::new(0));
    let toggled = Arc::new(AtomicBool::new(false));
    let deleted = Arc::new(AtomicBool::new(false));

    let draft_consumed_route = Arc::clone(&draft_consumed);
    let created_payload_route = Arc::clone(&created_payload);
    let test_calls_route = Arc::clone(&test_calls);
    let toggled_route = Arc::clone(&toggled);
    let deleted_route = Arc::clone(&deleted);

    page.route("**/api/**", move |req| {
        let draft_consumed_route = Arc::clone(&draft_consumed_route);
        let created_payload_route = Arc::clone(&created_payload_route);
        let test_calls_route = Arc::clone(&test_calls_route);
        let toggled_route = Arc::clone(&toggled_route);
        let deleted_route = Arc::clone(&deleted_route);
        async move {
            let Ok(url) = req.parsed_url() else {
                return RouteAction::Abort;
            };
            let path = url.path();
            let method = req.method.as_str();

            if path == "/api/me" {
                return RouteAction::json(json!({
                    "authenticated": true,
                    "sources_enabled": true,
                    "allow_secrets": false,
                    "user_id": "01950000-0000-7000-8000-000000000001",
                    "user": "alice",
                    "display_name": "Alice",
                    "target_space": "alice",
                    "csrf_token": "csrf-sources",
                    "oidc_display_name": "Dex",
                    "uploads": {
                        "multipart_enabled": false,
                        "single_shot_enabled": false,
                        "upload_cutoff_bytes": 0,
                        "max_blob_bytes": 0,
                    },
                    "defaults": {
                        "max_initial_messages": 50,
                        "poll_interval_secs": 300,
                    },
                    "sources": [],
                }));
            }
            if path == "/api/content/overview" {
                return RouteAction::json(json!({
                    "total_documents": 0,
                    "allowed_spaces": ["alice"],
                    "can_access_vault": false,
                    "email_count": 0,
                    "archived_count": 0,
                    "expiring_soon_count": 0,
                    "spaces": [{ "space": "alice", "document_count": 0 }],
                    "circles": [],
                    "tags": [],
                }));
            }
            if path == "/api/draft/tok-setup-123" && method == "GET" {
                draft_consumed_route.store(true, Ordering::Release);
                tokio::time::sleep(Duration::from_millis(150)).await;
                return RouteAction::json(json!({
                    "draft": {
                        "kind": "paperless",
                        "name": "Home Paperless",
                        "base_url": "https://paperless.example.com",
                        "default_tags": ["paperless"],
                        "save_pdf": false,
                    },
                }));
            }
            if path == "/api/sources" && method == "POST" {
                let payload = req.post_data_json().unwrap_or_else(|_| json!({}));
                *created_payload_route.lock().await = Some(payload.clone());
                return RouteAction::json_status(
                    201,
                    json!({
                        "source": {
                            "id": created_id,
                            "kind": "paperless",
                            "name": payload.get("name").cloned().unwrap_or(Value::Null),
                            "host": "",
                            "port": 0,
                            "tls_mode": "implicit",
                            "username": "",
                            "folders": [],
                            "default_tags": payload.get("default_tags").cloned().unwrap_or(Value::Null),
                            "sender_rules_text": "",
                            "only_matching_rules": false,
                            "save_attachments": false,
                            "max_initial_messages": 0,
                            "poll_interval_secs": 0,
                            "sync_mode": "manual",
                            "base_url": payload.get("base_url").cloned().unwrap_or(Value::Null),
                            "include_tags": payload.get("include_tags").cloned().unwrap_or(Value::Null),
                            "save_pdf": payload.get("save_pdf").cloned().unwrap_or(Value::Null),
                            "enabled": true,
                            "last_sync_at": null,
                            "last_success_at": null,
                            "next_sync_at": null,
                            "last_sync_count": 0,
                            "consecutive_errors": 0,
                            "last_error": null,
                        },
                    }),
                );
            }
            if path == format!("/api/sources/{created_id}/test") && method == "POST" {
                test_calls_route.fetch_add(1, Ordering::AcqRel);
                return RouteAction::json(json!({
                    "ok": true,
                    "document_count": 14,
                    "tags": ["medical", "tax"],
                }));
            }
            if path == format!("/api/sources/{created_id}/toggle") && method == "POST" {
                toggled_route.store(true, Ordering::Release);
                return RouteAction::json(json!({ "enabled": false }));
            }
            if path == format!("/api/sources/{created_id}") && method == "DELETE" {
                deleted_route.store(true, Ordering::Release);
                return RouteAction::json(json!({ "deleted": true }));
            }
            RouteAction::Abort
        }
    })
    .await?;

    page.goto(&env.url("/?draft=tok-setup-123")).await?;
    // Draft token must be stripped synchronously BEFORE /api/draft resolves.
    let _ = page
        .wait_for_function(
            "() => new URL(window.location.href).searchParams.get('draft') === null",
            Duration::from_millis(25),
            None,
        )
        .await?;
    let stripped_url = Url::parse(&page.url().await?)?;
    assert_eq!(query_param(&stripped_url, "draft"), None);
    page.get_by_text("Pre-filled by your AI agent")
        .wait_for()
        .await?;
    assert!(draft_consumed.load(Ordering::Acquire));
    let sources_url = Url::parse(&page.url().await?)?;
    assert_eq!(query_param(&sources_url, "tab").as_deref(), Some("sources"));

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
