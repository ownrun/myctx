use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, SecondsFormat};
use myctx_browser_tests::fixtures::{
    AGENT_1, AGENT_2, CONN_1, FIELD_1, empty_overview, future_expiry_iso, signed_in_secrets_me,
};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_types::{AgentId, ConnectionId, SecretFieldId};
use myctx_wire::OkResponse;
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use uuid::uuid;

// Deterministic fixed epoch: 2025-12-20T12:00:00Z.
const FIXED_NOW_MS: i64 = 1_766_232_000_000;
const FIXED_NOW_MS_F64: f64 = 1_766_232_000_000.0;

#[tokio::test]
async fn settings_secrets_tab_resolves_approval_hash_deep_link_details_reactive_expiry_and_shared_redirect()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.clock().pause_at(FIXED_NOW_MS_F64).await?;

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let approval_id = uuid!("55555555-5555-4555-8555-555555555555");
    let shared_grant_id = uuid!("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    let doc_id = uuid!("66666666-6666-4666-8666-666666666666");
    let agent_1 = AgentId::try_new(AGENT_1)?;
    let conn_1 = ConnectionId::try_new(CONN_1)?;
    let field_1 = SecretFieldId::try_new(FIELD_1)?;
    let short_expiry = DateTime::from_timestamp_millis(FIXED_NOW_MS + 4_000)
        .context("build fixed expiry timestamp")?
        .to_rfc3339_opts(SecondsFormat::Millis, true);

    let decision = Arc::new(Mutex::new(ApprovalDecision::Pending));
    let posted_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let post_checks = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));

    let decision_get = Arc::clone(&decision);
    page.route("**/api/secret-approvals", move |_| {
        let decision_get = Arc::clone(&decision_get);
        let short_expiry = short_expiry.clone();
        let agent_1 = agent_1.clone();
        let conn_1 = conn_1.clone();
        let field_1 = field_1.clone();
        async move {
            let current_decision = *decision_get.lock().await;
            let granted_at = if current_decision.is_pending() {
                None
            } else {
                Some("2026-12-20T12:01:00Z".to_string())
            };
            RouteAction::json(vec![
                SecretApprovalView {
                    id: approval_id,
                    document_id: doc_id,
                    title: Some("Router Credentials".to_string()),
                    space: Some("alice".to_string()),
                    key: "wifi_password".to_string(),
                    file_id: None,
                    issuer: "https://idp.example.com".to_string(),
                    client_id: "dyn$bot".to_string(),
                    connection_id: conn_1.clone(),
                    agent_id: agent_1.clone(),
                    access_agent_id: Some(agent_1.clone()),
                    default_name: Some("Research Bot".to_string()),
                    custom_name: None,
                    reported_name: Some("Desktop Client".to_string()),
                    field_id: field_1.clone(),
                    can_remember: true,
                    decision: current_decision,
                    requested_at: "2026-12-20T12:00:00Z".to_string(),
                    granted_at,
                    expires_at: Some(short_expiry),
                    available: true,
                    nested: Some(true),
                },
                SecretApprovalView {
                    id: shared_grant_id,
                    document_id: doc_id,
                    title: Some("Router Credentials".to_string()),
                    space: Some("alice".to_string()),
                    key: "wifi_password".to_string(),
                    file_id: None,
                    issuer: "https://idp.example.com".to_string(),
                    client_id: "dyn$bot".to_string(),
                    connection_id: conn_1,
                    agent_id: agent_1.clone(),
                    access_agent_id: Some(agent_1),
                    default_name: Some("Research Bot".to_string()),
                    custom_name: None,
                    reported_name: None,
                    field_id: field_1,
                    can_remember: true,
                    decision: ApprovalDecision::Always,
                    requested_at: "2026-12-20T11:00:00Z".to_string(),
                    granted_at: Some("2026-12-20T11:01:00Z".to_string()),
                    expires_at: None,
                    available: true,
                    nested: Some(false),
                },
            ])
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
                if let Some(action) = body.get("action").and_then(Value::as_str)
                    && let Ok(parsed) = action.parse::<ApprovalDecision>()
                {
                    *decision_post.lock().await = parsed;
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
    let doc_id = uuid!("01950000-0000-7000-8000-00000000e201");
    let agent_1 = AgentId::try_new(AGENT_1)?;
    let conn_1 = ConnectionId::try_new(CONN_1)?;
    let field_1 = SecretFieldId::try_new(FIELD_1)?;
    let future_expiry = future_expiry_iso(3_600);

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;
    page.route_json(
        "**/api/secret-approvals*",
        vec![
            SecretApprovalView {
                id: uuid!("01950000-0000-7000-8000-00000000e301"),
                document_id: doc_id,
                title: Some("Policy".to_string()),
                space: Some("family".to_string()),
                key: "policy_number".to_string(),
                file_id: None,
                issuer: "https://idp.example.com".to_string(),
                client_id: "dyn$bot".to_string(),
                connection_id: conn_1.clone(),
                agent_id: agent_1.clone(),
                access_agent_id: Some(agent_1.clone()),
                default_name: Some("Research Bot".to_string()),
                custom_name: None,
                reported_name: Some("codex-mcp-client".to_string()),
                field_id: field_1.clone(),
                can_remember: true,
                decision: ApprovalDecision::Pending,
                requested_at: "2026-12-20T12:00:00Z".to_string(),
                granted_at: None,
                expires_at: Some(future_expiry),
                available: true,
                nested: Some(false),
            },
            SecretApprovalView {
                id: uuid!("01950000-0000-7000-8000-00000000e302"),
                document_id: doc_id,
                title: Some("Policy".to_string()),
                space: Some("family".to_string()),
                key: "agent_pin".to_string(),
                file_id: None,
                issuer: "https://idp.example.com".to_string(),
                client_id: "dyn$bot".to_string(),
                connection_id: conn_1,
                agent_id: agent_1.clone(),
                access_agent_id: Some(agent_1),
                default_name: Some("Research Bot".to_string()),
                custom_name: None,
                reported_name: None,
                field_id: field_1,
                can_remember: true,
                decision: ApprovalDecision::Always,
                requested_at: "2026-12-20T11:00:00Z".to_string(),
                granted_at: Some("2026-12-20T11:01:00Z".to_string()),
                expires_at: None,
                available: true,
                nested: Some(false),
            },
        ],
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

#[tokio::test]
async fn settings_secrets_allows_always_denies_and_revokes_all_behind_confirm_modal() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = uuid!("01950000-0000-7000-8000-00000000e401");
    let req_allow_id = uuid!("01950000-0000-7000-8000-00000000e402");
    let req_deny_id = uuid!("01950000-0000-7000-8000-00000000e403");
    let agent_1 = AgentId::try_new(AGENT_1)?;
    let agent_2 = AgentId::try_new(AGENT_2)?;
    let field_1 = SecretFieldId::try_new(FIELD_1)?;
    let conn_1 = ConnectionId::try_new(CONN_1)?;
    let future_expiry = future_expiry_iso(3_600);

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;
    page.route_json(
        "**/api/agents*",
        Vec::<myctx_wire::agents::AgentView>::new(),
    )
    .await?;

    let rows = Arc::new(Mutex::new(vec![
        SecretApprovalView {
            id: req_allow_id,
            document_id: doc_id,
            title: Some("Home Vault".to_string()),
            space: Some("alice".to_string()),
            key: "wifi_password".to_string(),
            file_id: None,
            issuer: "https://idp.example.com".to_string(),
            client_id: "dyn$bot".to_string(),
            connection_id: conn_1.clone(),
            agent_id: agent_1.clone(),
            access_agent_id: Some(agent_1.clone()),
            default_name: Some("Helper Bot".to_string()),
            custom_name: None,
            reported_name: None,
            field_id: field_1.clone(),
            can_remember: true,
            decision: ApprovalDecision::Pending,
            requested_at: "2026-12-20T12:00:00Z".to_string(),
            granted_at: None,
            expires_at: Some(future_expiry.clone()),
            available: true,
            nested: Some(false),
        },
        SecretApprovalView {
            id: uuid!("01950000-0000-7000-8000-00000000e404"),
            document_id: doc_id,
            title: Some("Home Vault".to_string()),
            space: Some("alice".to_string()),
            key: "wifi_password".to_string(),
            file_id: None,
            issuer: "https://idp.example.com".to_string(),
            client_id: "dyn$bot2".to_string(),
            connection_id: conn_1.clone(),
            agent_id: agent_2.clone(),
            access_agent_id: Some(agent_2),
            default_name: Some("Backup Bot".to_string()),
            custom_name: None,
            reported_name: None,
            field_id: field_1.clone(),
            can_remember: true,
            decision: ApprovalDecision::Always,
            requested_at: "2026-12-20T11:00:00Z".to_string(),
            granted_at: Some("2026-12-20T11:01:00Z".to_string()),
            expires_at: None,
            available: true,
            nested: Some(false),
        },
        SecretApprovalView {
            id: req_deny_id,
            document_id: doc_id,
            title: Some("Home Vault".to_string()),
            space: Some("alice".to_string()),
            key: "alarm_code".to_string(),
            file_id: None,
            issuer: "https://idp.example.com".to_string(),
            client_id: "dyn$bot".to_string(),
            connection_id: conn_1,
            agent_id: agent_1.clone(),
            access_agent_id: Some(agent_1),
            default_name: Some("Helper Bot".to_string()),
            custom_name: None,
            reported_name: None,
            field_id: field_1.clone(),
            can_remember: true,
            decision: ApprovalDecision::Pending,
            requested_at: "2026-12-20T12:01:00Z".to_string(),
            granted_at: None,
            expires_at: Some(future_expiry),
            available: true,
            nested: Some(false),
        },
    ]));
    let actions: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let rows_route = Arc::clone(&rows);
    let actions_route = Arc::clone(&actions);
    page.route("**/api/secret-approvals*", move |req| {
        let rows_route = Arc::clone(&rows_route);
        let actions_route = Arc::clone(&actions_route);
        async move {
            if req.method == "GET" {
                return RouteAction::json(rows_route.lock().await.clone());
            }
            if req.method == "POST" {
                let action = req
                    .post_data_json()
                    .ok()
                    .and_then(|v| v.get("action").and_then(|a| a.as_str()).map(str::to_string))
                    .unwrap_or_default();
                actions_route.lock().await.push(action.clone());
                let mut guard = rows_route.lock().await;
                if action == "always" {
                    if let Some(r) = guard.iter_mut().find(|r| r.id == req_allow_id) {
                        r.decision = ApprovalDecision::Always;
                        r.granted_at = Some("2026-12-20T12:02:00Z".to_string());
                        r.expires_at = None;
                    }
                } else if action == "deny" {
                    guard.retain(|r| r.id != req_deny_id);
                } else if action == "revoke_field" {
                    guard.clear();
                }
                return RouteAction::json(OkResponse::OK);
            }
            RouteAction::Continue
        }
    })
    .await?;

    // 1. Always allow on focused request.
    page.goto(&env.url(&format!("/?tab=secrets#approval-{req_allow_id}")))
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Always allow")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex(
        "Always allowed|Secret access saved|Shared",
    ))
    .first()
    .wait_for()
    .await?;

    // 2. Deny on second pending request via hashchange.
    drop(
        page.eval_json(&format!("window.location.hash = 'approval-{req_deny_id}'"))
            .await?,
    );
    page.get_by_role("button", Some(NameMatch::exact("Deny")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("Secret request denied"))
        .wait_for()
        .await?;

    // 3. Field detail view -> Revoke all behind ConfirmModal.
    page.goto(&env.url(&format!("/?tab=secrets&field={FIELD_1}")))
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Revoke all")))
        .click()
        .await?;
    let modal = page.get_by_role(
        "dialog",
        Some(NameMatch::contains("Stop sharing this secret")),
    );
    modal.wait_for().await?;
    modal
        .get_by_role("button", Some(NameMatch::exact("Revoke all")))
        .click()
        .await?;
    page.get_by_text(NameMatch::contains("Secret access revoked"))
        .wait_for()
        .await?;

    assert_eq!(
        actions.lock().await.clone(),
        vec![
            "always".to_string(),
            "deny".to_string(),
            "revoke_field".to_string()
        ]
    );
    page.close().await
}
