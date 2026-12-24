use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_browser_tests::fixtures::{
    AGENT_1, CONN_1, FIELD_1, empty_overview, future_expiry_iso, signed_in_secrets_me,
};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_wire::OkResponse;
use serde_json::{Value, json};
use tokio::sync::Mutex;

#[tokio::test]
async fn settings_secrets_tab_resolves_approval_hash_deep_link_details_reactive_expiry_and_shared_redirect()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let now_ms = page
        .eval_json("Date.now()")
        .await?
        .as_f64()
        .context("Date.now() must return a number")?;
    page.clock().install(Some(now_ms)).await?;

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let approval_id = "55555555-5555-4555-8555-555555555555";
    let shared_grant_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let doc_id = "66666666-6666-4666-8666-666666666666";
    let short_expiry = page
        .eval_json(&format!("new Date({now_ms} + 4000).toISOString()"))
        .await?
        .as_str()
        .context("toISOString() must return a string")?
        .to_string();

    let decision = Arc::new(Mutex::new("pending".to_string()));
    let posted_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let post_checks = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));

    let decision_get = Arc::clone(&decision);
    page.route("**/api/secret-approvals", move |_| {
        let decision_get = Arc::clone(&decision_get);
        let short_expiry = short_expiry.clone();
        async move {
            let current_decision = decision_get.lock().await.clone();
            let granted_at = if current_decision == "pending" {
                Value::Null
            } else {
                json!("2026-12-20T12:01:00Z")
            };
            RouteAction::json(json!([
                {
                    "id": approval_id,
                    "document_id": doc_id,
                    "title": "Router Credentials",
                    "space": "alice",
                    "key": "wifi_password",
                    "file_id": null,
                    "issuer": "https://idp.example.com",
                    "client_id": "dyn$bot",
                    "connection_id": CONN_1,
                    "agent_id": AGENT_1,
                    "access_agent_id": AGENT_1,
                    "default_name": "Research Bot",
                    "custom_name": null,
                    "reported_name": "Desktop Client",
                    "field_id": FIELD_1,
                    "can_remember": true,
                    "decision": current_decision,
                    "requested_at": "2026-12-20T12:00:00Z",
                    "granted_at": granted_at,
                    "expires_at": short_expiry,
                    "available": true,
                    "nested": true,
                },
                {
                    "id": shared_grant_id,
                    "document_id": doc_id,
                    "title": "Router Credentials",
                    "space": "alice",
                    "key": "wifi_password",
                    "file_id": null,
                    "issuer": "https://idp.example.com",
                    "client_id": "dyn$bot",
                    "connection_id": CONN_1,
                    "agent_id": AGENT_1,
                    "access_agent_id": AGENT_1,
                    "default_name": "Research Bot",
                    "custom_name": null,
                    "reported_name": null,
                    "field_id": FIELD_1,
                    "can_remember": true,
                    "decision": "always",
                    "requested_at": "2026-12-20T11:00:00Z",
                    "granted_at": "2026-12-20T11:01:00Z",
                    "expires_at": null,
                    "available": true,
                    "nested": false,
                },
            ]))
        }
    })
    .await?;

    let decision_post = Arc::clone(&decision);
    let posted_body_route = Arc::clone(&posted_body);
    let post_checks_route = Arc::clone(&post_checks);
    page.route(
        format!("**/api/secret-approvals/{approval_id}"),
        move |req| {
            let decision_post = Arc::clone(&decision_post);
            let posted_body_route = Arc::clone(&posted_body_route);
            let post_checks_route = Arc::clone(&post_checks_route);
            async move {
                let csrf = req.header("x-csrf-token").map(str::to_string);
                let body = req.post_data_json().unwrap_or(Value::Null);
                post_checks_route.lock().await.push((req.method, csrf));
                if let Some(action) = body.get("action").and_then(Value::as_str) {
                    *decision_post.lock().await = action.to_string();
                }
                *posted_body_route.lock().await = Some(body);
                RouteAction::json(OkResponse::OK)
            }
        },
    )
    .await?;

    page.goto(&env.url(&format!("/?tab=secrets#approval-{approval_id}")))
        .await?;
    page.get_by_text("This includes all values inside the selected field.")
        .wait_for()
        .await?;
    // Disambiguation details include provider, client ID, reported name, and same-token link.
    page.locator("summary")
        .filter_has_text("Details")
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("dyn$bot"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::exact("Desktop Client"))
        .wait_for()
        .await?;
    page.get_by_role(
        "link",
        Some(NameMatch::contains("View requests from the same token")),
    )
    .wait_for()
    .await?;

    page.get_by_role("button", Some(NameMatch::contains("Allow once")))
        .click()
        .await?;
    page.get_by_text("Approved. Go back to the chat and retry the request.")
        .wait_for()
        .await?;
    let recorded_posts = post_checks.lock().await.clone();
    assert_eq!(
        recorded_posts,
        vec![("POST".to_string(), Some("fixture".to_string()))]
    );
    let recorded_body = posted_body.lock().await.clone();
    assert_eq!(
        recorded_body,
        Some(json!({ "action": "once", "expected_ids": null }))
    );

    // Advance clock past `short_expiry`: focused one-time grant expires reactively!
    page.clock().run_for(5_000).await?;
    page.get_by_text("This request or approval expired.")
        .wait_for()
        .await?;

    // `#shared-<uuid>` hashchange resolves and replaces route to `?tab=secrets&field=<FIELD_1>`.
    let _ = page
        .eval_json(&format!(
            "(() => {{ window.location.hash = '#shared-{shared_grant_id}'; }})()"
        ))
        .await?;
    let _ = page
        .wait_for_function(
            &format!(
                "() => new URL(window.location.href).searchParams.get('field') === {FIELD_1:?}"
            ),
            Duration::from_millis(25),
            None,
        )
        .await?;
    page.close().await
}

#[tokio::test]
async fn settings_secrets_shared_table_shows_granted_key_and_excludes_pending_key() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "01950000-0000-7000-8000-00000000e201";
    let future_expiry = future_expiry_iso(3_600);

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;
    page.route_json(
        "**/api/secret-approvals*",
        json!([
            {
                "id": "01950000-0000-7000-8000-00000000e301",
                "document_id": doc_id,
                "title": "Policy",
                "space": "family",
                "key": "policy_number",
                "file_id": null,
                "issuer": "https://idp.example.com",
                "client_id": "dyn$bot",
                "connection_id": CONN_1,
                "agent_id": AGENT_1,
                "access_agent_id": AGENT_1,
                "default_name": "Research Bot",
                "custom_name": null,
                "reported_name": "codex-mcp-client",
                "field_id": FIELD_1,
                "can_remember": true,
                "decision": "pending",
                "requested_at": "2026-12-20T12:00:00Z",
                "granted_at": null,
                "expires_at": future_expiry,
                "available": true,
                "nested": false,
            },
            {
                "id": "01950000-0000-7000-8000-00000000e302",
                "document_id": doc_id,
                "title": "Policy",
                "space": "family",
                "key": "agent_pin",
                "file_id": null,
                "issuer": "https://idp.example.com",
                "client_id": "dyn$bot",
                "connection_id": CONN_1,
                "agent_id": AGENT_1,
                "access_agent_id": AGENT_1,
                "default_name": "Research Bot",
                "custom_name": null,
                "reported_name": null,
                "field_id": FIELD_1,
                "can_remember": true,
                "decision": "always",
                "requested_at": "2026-12-20T11:00:00Z",
                "granted_at": "2026-12-20T11:01:00Z",
                "expires_at": null,
                "available": true,
                "nested": false,
            },
        ]),
    )
    .await?;

    // Shared-secrets table picks granted `agent_pin`, NOT pending `policy_number`.
    page.goto(&env.url("/?tab=secrets")).await?;
    let shared_table = page.locator("table.directory");
    shared_table
        .get_by_text(NameMatch::exact("agent_pin"))
        .wait_for()
        .await?;
    assert_eq!(shared_table.get_by_text("policy_number").count().await?, 0);
    shared_table
        .get_by_role("link", Some(NameMatch::contains("Research Bot")))
        .wait_for()
        .await?;

    page.close().await
}
