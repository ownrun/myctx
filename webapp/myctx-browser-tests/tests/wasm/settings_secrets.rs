use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use jiff::Timestamp;
use myctx_browser_tests::fixtures::{
    AGENT_2, FIELD_1, api_error, empty_overview, future_expiry_iso, secret_approval_view,
    signed_in_secrets_me,
};
use myctx_browser_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::AgentId;
use myctx_wire::OkResponse;
use myctx_wire::agents::{AgentView, ApprovalDecision};
use myctx_wire::content::{ApprovalAction, ApprovalDecisionRequest};
use tokio::sync::Mutex;
use uuid::{Uuid, uuid};

// Deterministic fixed epoch: 2025-12-20T12:00:00Z.
const FIXED_NOW_MS: i64 = 1_766_232_000_000;
const FIXED_NOW_MS_F64: f64 = 1_766_232_000_000.0;

const DEEP_LINK_APPROVAL_ID: Uuid = uuid!("55555555-5555-4555-8555-555555555555");
const SHARED_GRANT_ID: Uuid = uuid!("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
const ROUTER_DOC_ID: Uuid = uuid!("66666666-6666-4666-8666-666666666666");

const HOME_VAULT_DOC_ID: Uuid = uuid!("01950000-0000-7000-8000-00000000e401");
const REQ_ALLOW_ID: Uuid = uuid!("01950000-0000-7000-8000-00000000e402");
const REQ_DENY_ID: Uuid = uuid!("01950000-0000-7000-8000-00000000e403");
const BACKUP_GRANT_ID: Uuid = uuid!("01950000-0000-7000-8000-00000000e404");

struct DeepLinkApprovalRoutes {
    posted_body: Arc<Mutex<Option<ApprovalDecisionRequest>>>,
    post_checks: Arc<Mutex<Vec<(String, bool)>>>,
}

async fn setup_deep_link_approval_routes(page: &Page) -> Result<DeepLinkApprovalRoutes> {
    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let short_expiry = Timestamp::from_millisecond(FIXED_NOW_MS + 4_000)
        .context("build fixed expiry timestamp")?
        .to_string();

    let mut base_pending = secret_approval_view(
        DEEP_LINK_APPROVAL_ID,
        ROUTER_DOC_ID,
        "Router Credentials",
        "wifi_password",
        ApprovalDecision::Pending,
    )?;
    base_pending.expires_at = Some(short_expiry);
    base_pending.nested = Some(true);
    base_pending.earlier_title = Some("Bank login".to_string());

    let mut shared_grant = secret_approval_view(
        SHARED_GRANT_ID,
        ROUTER_DOC_ID,
        "Router Credentials",
        "wifi_password",
        ApprovalDecision::Always,
    )?;
    shared_grant.reported_name = None;
    shared_grant.requested_at = "2026-12-20T11:00:00Z".to_string();
    shared_grant.granted_at = Some("2026-12-20T11:01:00Z".to_string());
    shared_grant.nested = Some(false);

    let decision = Arc::new(Mutex::new(ApprovalDecision::Pending));
    let posted_body: Arc<Mutex<Option<ApprovalDecisionRequest>>> = Arc::new(Mutex::new(None));
    let post_checks = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));

    let decision_get = Arc::clone(&decision);
    page.route("**/api/secret-approvals", move |_| {
        let decision_get = Arc::clone(&decision_get);
        let mut pending = base_pending.clone();
        let shared = shared_grant.clone();
        async move {
            let current_decision = *decision_get.lock().await;
            pending.decision = current_decision;
            pending.granted_at =
                (!current_decision.is_pending()).then(|| "2026-12-20T12:01:00Z".to_string());
            RouteAction::json(vec![pending, shared])
        }
    })
    .await?;

    let decision_post = Arc::clone(&decision);
    let posted_body_route = Arc::clone(&posted_body);
    let post_checks_route = Arc::clone(&post_checks);
    page.route(
        format!("**/api/secret-approvals/{DEEP_LINK_APPROVAL_ID}"),
        move |req| {
            let decision_post = Arc::clone(&decision_post);
            let posted_body_route = Arc::clone(&posted_body_route);
            let post_checks_route = Arc::clone(&post_checks_route);
            async move {
                let csrf_ok = req.has_csrf("fixture");
                if !csrf_ok {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                let Ok(body) = req.post_data_as::<ApprovalDecisionRequest>() else {
                    return RouteAction::json_status(
                        400,
                        api_error("Invalid ApprovalDecisionRequest"),
                    );
                };
                post_checks_route.lock().await.push((req.method, csrf_ok));
                match body.action {
                    ApprovalAction::Once => *decision_post.lock().await = ApprovalDecision::Once,
                    ApprovalAction::Always => {
                        *decision_post.lock().await = ApprovalDecision::Always;
                    }
                    _ => {}
                }
                *posted_body_route.lock().await = Some(body);
                RouteAction::json(OkResponse::OK)
            }
        },
    )
    .await?;

    Ok(DeepLinkApprovalRoutes {
        posted_body,
        post_checks,
    })
}

async fn setup_secret_decisions_routes(
    page: &Page,
    initial_allow_decision: ApprovalDecision,
) -> Result<Arc<Mutex<Vec<ApprovalDecisionRequest>>>> {
    let agent_2 = AgentId::try_new(AGENT_2)?;
    let future_expiry = future_expiry_iso(3_600);

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;
    page.route_json("**/api/agents*", Vec::<AgentView>::new())
        .await?;

    let mut row_allow = secret_approval_view(
        REQ_ALLOW_ID,
        HOME_VAULT_DOC_ID,
        "Home Vault",
        "wifi_password",
        initial_allow_decision,
    )?;
    row_allow.default_name = Some("Helper Bot".to_string());
    row_allow.reported_name = None;
    row_allow.expires_at = initial_allow_decision
        .is_pending()
        .then(|| future_expiry.clone());
    row_allow.nested = Some(false);

    let mut row_backup = secret_approval_view(
        BACKUP_GRANT_ID,
        HOME_VAULT_DOC_ID,
        "Home Vault",
        "wifi_password",
        ApprovalDecision::Always,
    )?;
    row_backup.client_id = "dyn$bot2".to_string();
    row_backup.agent_id = agent_2.clone();
    row_backup.access_agent_id = Some(agent_2);
    row_backup.default_name = Some("Backup Bot".to_string());
    row_backup.reported_name = None;
    row_backup.requested_at = "2026-12-20T11:00:00Z".to_string();
    row_backup.granted_at = Some("2026-12-20T11:01:00Z".to_string());
    row_backup.nested = Some(false);

    let mut row_deny = secret_approval_view(
        REQ_DENY_ID,
        HOME_VAULT_DOC_ID,
        "Home Vault",
        "alarm_code",
        ApprovalDecision::Pending,
    )?;
    row_deny.default_name = Some("Helper Bot".to_string());
    row_deny.reported_name = None;
    row_deny.requested_at = "2026-12-20T12:01:00Z".to_string();
    row_deny.expires_at = Some(future_expiry);
    row_deny.nested = Some(false);

    let rows = Arc::new(Mutex::new(vec![row_allow, row_backup, row_deny]));
    let decisions: Arc<Mutex<Vec<ApprovalDecisionRequest>>> = Arc::new(Mutex::new(Vec::new()));

    let rows_route = Arc::clone(&rows);
    let decisions_route = Arc::clone(&decisions);
    page.route("**/api/secret-approvals*", move |req| {
        let rows_route = Arc::clone(&rows_route);
        let decisions_route = Arc::clone(&decisions_route);
        async move {
            if req.method == "GET" {
                return RouteAction::json(rows_route.lock().await.clone());
            }
            if req.method == "POST" {
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                let Ok(body) = req.post_data_as::<ApprovalDecisionRequest>() else {
                    return RouteAction::json_status(
                        400,
                        api_error("Invalid ApprovalDecisionRequest"),
                    );
                };
                decisions_route.lock().await.push(body.clone());
                let mut guard = rows_route.lock().await;
                match body.action {
                    ApprovalAction::Always => {
                        if let Some(r) = guard.iter_mut().find(|r| r.id == REQ_ALLOW_ID) {
                            r.decision = ApprovalDecision::Always;
                            r.granted_at = Some("2026-12-20T12:02:00Z".to_string());
                            r.expires_at = None;
                        }
                    }
                    ApprovalAction::Deny => {
                        guard.retain(|r| r.id != REQ_DENY_ID);
                    }
                    ApprovalAction::RevokeField => {
                        guard.clear();
                    }
                    _ => {}
                }
                return RouteAction::json(OkResponse::OK);
            }
            RouteAction::method_not_allowed(&req.method)
        }
    })
    .await?;

    Ok(decisions)
}

#[tokio::test]
async fn settings_secrets_approval_deep_link_shows_nested_details_allows_once_and_expires_reactively()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.clock().pause_at(FIXED_NOW_MS_F64).await?;
    let routes = setup_deep_link_approval_routes(&page).await?;

    page.goto(&env.url(&format!("/?tab=secrets#approval-{DEEP_LINK_APPROVAL_ID}")))
        .await?;
    page.get_by_text("This includes all values inside the selected field.")
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::regex(r#"was called "Bank login" when"#))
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
    let recorded_posts = routes.post_checks.lock().await.clone();
    assert_eq!(recorded_posts, vec![("POST".to_string(), true)]);
    let recorded_body = routes.posted_body.lock().await.clone();
    assert_eq!(
        recorded_body,
        Some(ApprovalDecisionRequest {
            action: ApprovalAction::Once,
            expected_ids: None,
        })
    );

    // Advance clock past `short_expiry`: focused one-time grant expires reactively!
    page.clock().run_for(5_000).await?;
    page.get_by_text("This request or approval expired.")
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn settings_secrets_shared_hash_redirects_to_field_detail_route() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.clock().pause_at(FIXED_NOW_MS_F64).await?;
    let _routes = setup_deep_link_approval_routes(&page).await?;

    page.goto(&env.url(&format!("/?tab=secrets#approval-{DEEP_LINK_APPROVAL_ID}")))
        .await?;
    page.get_by_text("This includes all values inside the selected field.")
        .wait_for()
        .await?;

    // `#shared-<uuid>` hashchange resolves and replaces route to `?tab=secrets&field=<FIELD_1>`.
    let _ = page
        .eval_json(&format!(
            "(() => {{ window.location.hash = '#shared-{SHARED_GRANT_ID}'; }})()"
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
    let future_expiry = future_expiry_iso(3_600);

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let mut pending = secret_approval_view(
        uuid!("01950000-0000-7000-8000-00000000e301"),
        doc_id,
        "Policy",
        "policy_number",
        ApprovalDecision::Pending,
    )?;
    pending.space = Some("family".to_string());
    pending.reported_name = Some("codex-mcp-client".to_string());
    pending.expires_at = Some(future_expiry);
    pending.nested = Some(false);

    let mut granted = secret_approval_view(
        uuid!("01950000-0000-7000-8000-00000000e302"),
        doc_id,
        "Policy",
        "agent_pin",
        ApprovalDecision::Always,
    )?;
    granted.space = Some("family".to_string());
    granted.reported_name = None;
    granted.requested_at = "2026-12-20T11:00:00Z".to_string();
    granted.granted_at = Some("2026-12-20T11:01:00Z".to_string());
    granted.nested = Some(false);

    page.route_json("**/api/secret-approvals*", vec![pending, granted])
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
async fn settings_secrets_always_allows_and_denies_pending_request_via_hashchange() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let decisions = setup_secret_decisions_routes(&page, ApprovalDecision::Pending).await?;

    // 1. Always allow on focused request.
    page.goto(&env.url(&format!("/?tab=secrets#approval-{REQ_ALLOW_ID}")))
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
        page.eval_json(&format!("window.location.hash = 'approval-{REQ_DENY_ID}'"))
            .await?,
    );
    page.get_by_role("button", Some(NameMatch::exact("Deny")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("Secret request denied"))
        .wait_for()
        .await?;

    let actions: Vec<ApprovalAction> = decisions
        .lock()
        .await
        .iter()
        .map(|req| req.action)
        .collect();
    assert_eq!(actions, vec![ApprovalAction::Always, ApprovalAction::Deny]);

    page.close().await
}

#[tokio::test]
async fn settings_secrets_field_detail_revokes_all_behind_confirm_modal() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let decisions = setup_secret_decisions_routes(&page, ApprovalDecision::Always).await?;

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

    let recorded = decisions.lock().await.clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].action, ApprovalAction::RevokeField);
    assert_eq!(
        recorded[0].expected_ids,
        Some(vec![REQ_ALLOW_ID, BACKUP_GRANT_ID])
    );

    page.close().await
}

#[tokio::test]
async fn settings_secrets_focused_review_formats_cimd_url_shows_post_approval_guidance_and_breadcrumbs()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let cimd_url = "https://client.example.com/oauth/client-metadata.json";
    let cimd_approval_id = uuid!("01950000-0000-7000-8000-00000000e501");
    let unknown_approval_id = uuid!("01950000-0000-7000-8000-00000000e599");

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let mut cimd_row = secret_approval_view(
        cimd_approval_id,
        HOME_VAULT_DOC_ID,
        "Home Vault",
        "router_pin",
        ApprovalDecision::Pending,
    )?;
    cimd_row.client_id = cimd_url.to_string();
    cimd_row.default_name = Some(cimd_url.to_string());
    cimd_row.reported_name = None;
    cimd_row.expires_at = Some(future_expiry_iso(600));
    cimd_row.nested = Some(false);

    let decision = Arc::new(Mutex::new(ApprovalDecision::Pending));
    let decision_get = Arc::clone(&decision);
    page.route("**/api/secret-approvals", move |_| {
        let decision_get = Arc::clone(&decision_get);
        let mut row = cimd_row.clone();
        async move {
            let current = *decision_get.lock().await;
            row.decision = current;
            if !current.is_pending() {
                row.granted_at = Some("2026-12-20T12:05:00Z".to_string());
                row.expires_at = None;
            }
            RouteAction::json(vec![row])
        }
    })
    .await?;

    let decision_post = Arc::clone(&decision);
    page.route(
        format!("**/api/secret-approvals/{cimd_approval_id}"),
        move |req| {
            let decision_post = Arc::clone(&decision_post);
            async move {
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                let Ok(body) = req.post_data_as::<ApprovalDecisionRequest>() else {
                    return RouteAction::json_status(
                        400,
                        api_error("Invalid ApprovalDecisionRequest"),
                    );
                };
                if body.action == ApprovalAction::Always {
                    *decision_post.lock().await = ApprovalDecision::Always;
                }
                RouteAction::json(OkResponse::OK)
            }
        },
    )
    .await?;

    // 1. Focused CIMD approval displays clean host in headline and full URL in Details.
    page.goto(&env.url(&format!("/?tab=secrets#approval-{cimd_approval_id}")))
        .await?;
    let headline = page.locator(".approval-headline");
    headline
        .get_by_text(NameMatch::exact("client.example.com"))
        .wait_for()
        .await?;
    assert_eq!(headline.get_by_text(cimd_url).count().await?, 0);

    page.locator("summary")
        .filter_has_text("Details")
        .click()
        .await?;
    page.locator(".approval-details")
        .get_by_text(NameMatch::exact(cimd_url))
        .wait_for()
        .await?;

    // 2. Approving renders post-approval guidance instructing the user to return to their agent.
    page.get_by_role("button", Some(NameMatch::exact("Always allow")))
        .click()
        .await?;
    page.get_by_text(NameMatch::contains(
        "Return to your agent and reply to continue.",
    ))
    .wait_for()
    .await?;

    // 3. Topbar breadcrumb navigates back to Secret access directory.
    page.locator(".canvas-topbar")
        .get_by_role("link", Some(NameMatch::exact("Secret access")))
        .click()
        .await?;
    page.locator("table.directory")
        .get_by_text(NameMatch::exact("router_pin"))
        .wait_for()
        .await?;

    // 4. Unknown/expired approval renders EmptyState with action back to All secrets.
    let _ = page
        .eval_json(&format!(
            "(() => {{ window.location.hash = '#approval-{unknown_approval_id}'; }})()"
        ))
        .await?;
    page.locator(".empty-state")
        .get_by_role("heading", Some(NameMatch::exact("Request unavailable")))
        .wait_for()
        .await?;
    page.locator(".empty-state")
        .get_by_text(NameMatch::contains(
            "This request expired, was already handled or belongs to another account.",
        ))
        .wait_for()
        .await?;
    page.locator(".empty-state")
        .get_by_role("link", Some(NameMatch::contains("All secrets")))
        .click()
        .await?;
    page.locator("table.directory")
        .get_by_text(NameMatch::exact("router_pin"))
        .wait_for()
        .await?;

    page.close().await
}
