use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    AGENT_1, AGENT_2, CONN_1, FIELD_1, empty_overview, future_expiry_iso, signed_in_me_builder,
    signed_in_secrets_me,
};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_types::{AgentId, CircleName, ConnectionId, SecretFieldId};
use myctx_wire::OkResponse;
use myctx_wire::agents::{
    AgentDocumentView, AgentDocumentsPage, AgentLimitsRequest, AgentTokenView, AgentView,
    ApprovalDecision, InactiveAgentView, SecretApprovalView,
};
use tokio::sync::{Mutex, watch};
use url::Url;
use uuid::uuid;

#[tokio::test]
async fn settings_agents_tab_edits_access_limits_enforces_optimistic_revision_and_keeps_direct_vs_circle_inclusion_independent()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let doc_in_circle = uuid!("44444444-4444-4444-8444-444444444444");
    let doc_excluded = uuid!("77777777-7777-4777-8777-777777777777");
    let agent_1 = AgentId::try_new(AGENT_1)?;
    let family_circle = CircleName::try_new("family")?;
    let future_expiry = future_expiry_iso(3_600);

    let agent = Arc::new(Mutex::new(AgentView {
        id: agent_1,
        name: "Research Bot".to_string(),
        client: "dyn$bot".to_string(),
        issuer: "https://idp.example.com".to_string(),
        seen: "2026-12-20T12:00:00Z".to_string(),
        revision: 3,
        selected: false,
        files: true,
        documents: Vec::new(),
        circles: Vec::new(),
        tokens: vec![AgentTokenView {
            until: future_expiry,
            scopes: vec!["context:read".to_string(), "context:write".to_string()],
        }],
    }));
    let saved_payload: Arc<Mutex<Option<AgentLimitsRequest>>> = Arc::new(Mutex::new(None));
    let put_checks = Arc::new(Mutex::new(
        Vec::<(String, Option<String>, Option<i64>, i64)>::new(),
    ));
    let force_browse_mismatch = Arc::new(AtomicBool::new(false));

    page.route_json(
        "**/api/secret-agents/inactive",
        Vec::<InactiveAgentView>::new(),
    )
    .await?;
    page.route_json("**/api/secret-approvals*", Vec::<SecretApprovalView>::new())
        .await?;

    let agent_list = Arc::clone(&agent);
    page.route("**/api/agents", move |_| {
        let agent_list = Arc::clone(&agent_list);
        async move {
            let current = agent_list.lock().await.clone();
            RouteAction::json(vec![current])
        }
    })
    .await?;

    let agent_detail = Arc::clone(&agent);
    let saved_payload_route = Arc::clone(&saved_payload);
    let put_checks_route = Arc::clone(&put_checks);
    let force_mismatch_route = Arc::clone(&force_browse_mismatch);
    let family_circle_route = family_circle.clone();
    page.route(format!("**/api/agents/{AGENT_1}*"), move |req| {
        let agent_detail = Arc::clone(&agent_detail);
        let saved_payload_route = Arc::clone(&saved_payload_route);
        let put_checks_route = Arc::clone(&put_checks_route);
        let force_mismatch_route = Arc::clone(&force_mismatch_route);
        let family_circle_route = family_circle_route.clone();
        async move {
            if req.method == "GET" {
                let edit_mode = req.query_param("edit").as_deref() == Some("true");
                let mut docs = vec![AgentDocumentView {
                    id: doc_in_circle,
                    title: "Tax Return".to_string(),
                    space: "alice".to_string(),
                    role: "owner".to_string(),
                    archived: false,
                    has_secret: false,
                    files: Vec::new(),
                    circles: vec![family_circle_route.clone()],
                }];
                if edit_mode {
                    docs.push(AgentDocumentView {
                        id: doc_excluded,
                        title: "Private Diary".to_string(),
                        space: "alice".to_string(),
                        role: "owner".to_string(),
                        archived: false,
                        has_secret: false,
                        files: Vec::new(),
                        circles: Vec::new(),
                    });
                }
                let rev = agent_detail.lock().await.revision;
                let out_rev = if force_mismatch_route.load(Ordering::Acquire) {
                    rev + 5
                } else {
                    rev
                };
                return RouteAction::json(AgentDocumentsPage {
                    revision: out_rev,
                    circles: vec![family_circle_route],
                    documents: docs,
                });
            }

            let csrf = req.header("x-csrf-token").map(str::to_string);
            let payload = req
                .post_data_json()
                .ok()
                .and_then(|val| serde_json::from_value::<AgentLimitsRequest>(val).ok());
            let payload_rev = payload.as_ref().map(|p| p.revision);
            let mut current = agent_detail.lock().await;
            let expected_rev = current.revision;
            put_checks_route
                .lock()
                .await
                .push((req.method, csrf, payload_rev, expected_rev));
            *saved_payload_route.lock().await = payload.clone();
            current.revision = expected_rev + 1;
            if let Some(limits) = payload {
                current.selected = limits.selected;
                current.files = limits.files;
                current.documents = limits.documents;
                current.circles = limits.circles;
            }
            RouteAction::json(OkResponse::OK)
        }
    })
    .await?;

    page.goto(&env.url("/?tab=agents")).await?;
    page.get_by_role("heading", Some(NameMatch::exact("Agents")))
        .wait_for()
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Research Bot")))
        .click()
        .await?;
    // Canonical permalink uses `agent=<digest>`.
    let detail_url = Url::parse(&page.url().await?)?;
    let agent_param = detail_url
        .query_pairs()
        .find_map(|(k, v)| (k == "agent").then(|| v.into_owned()));
    assert_eq!(agent_param.as_deref(), Some(AGENT_1));
    page.get_by_role("link", Some(NameMatch::contains("Tax Return")))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("link", Some(NameMatch::contains("Private Diary")))
            .count()
            .await?,
        0
    );

    page.get_by_role("button", Some(NameMatch::contains("Edit access")))
        .click()
        .await?;
    // Under "All documents", the selection table stays hidden until "Only selected documents and circles" is chosen.
    assert_eq!(
        page.get_by_role("link", Some(NameMatch::contains("Private Diary")))
            .count()
            .await?,
        0
    );
    page.get_by_label("Only selected documents and circles")
        .check()
        .await?;
    let private_diary_link = page.get_by_role("link", Some(NameMatch::contains("Private Diary")));
    private_diary_link.wait_for().await?;
    assert_eq!(
        private_diary_link.get_attribute("target").await?.as_deref(),
        Some("_blank")
    );

    // Circle selection must NOT disable or auto-check the direct document checkbox.
    page.get_by_label("family").check().await?;
    let tax_checkbox = page.get_by_label("Include Tax Return");
    assert!(!tax_checkbox.is_disabled().await?);
    assert!(!tax_checkbox.is_checked().await?);
    page.locator("tr")
        .filter_has_text("Tax Return")
        .get_by_text("family")
        .wait_for()
        .await?;

    tax_checkbox.check().await?;
    page.locator("tr")
        .filter_has_text("Tax Return")
        .get_by_text("family, Direct")
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::contains("Save access")))
        .click()
        .await?;

    page.get_by_text("Agent access updated.").wait_for().await?;
    let recorded_puts = put_checks.lock().await.clone();
    assert_eq!(
        recorded_puts,
        vec![("PUT".to_string(), Some("fixture".to_string()), Some(3), 3)]
    );
    let recorded_payload = saved_payload.lock().await.clone();
    assert_eq!(
        recorded_payload,
        Some(AgentLimitsRequest {
            revision: 3,
            selected: true,
            files: true,
            documents: vec![doc_in_circle],
            circles: vec![family_circle],
        })
    );

    // Browse revision mismatch must discard the `edit=true` page and never leak `Private Diary`.
    force_browse_mismatch.store(true, Ordering::Release);
    page.get_by_role("button", Some(NameMatch::contains("Edit access")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("Access changed in another session"))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::contains("Private Diary")))
            .count()
            .await?,
        0
    );
    page.close().await
}

#[tokio::test]
async fn settings_agents_tab_disables_edit_during_delayed_refresh_clears_browse_loading_on_disconnected_switch_and_shares_approvals_without_duplicate_gets()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let approval_id = uuid!("88888888-8888-4888-8888-888888888888");
    let doc_id = uuid!("99999999-9999-4999-8999-999999999999");
    let agent_1 = AgentId::try_new(AGENT_1)?;
    let agent_2 = AgentId::try_new(AGENT_2)?;
    let conn_1 = ConnectionId::try_new(CONN_1)?;
    let field_1 = SecretFieldId::try_new(FIELD_1)?;
    let future_expiry = future_expiry_iso(3_600);

    let approvals_get_count = Arc::new(AtomicUsize::new(0));
    let agents_get_count = Arc::new(AtomicUsize::new(0));
    let revoke_checks = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let approvals_list = Arc::new(Mutex::new(vec![SecretApprovalView {
        id: approval_id,
        document_id: doc_id,
        title: Some("Vault Key".to_string()),
        space: Some("alice".to_string()),
        key: "secret.api_key".to_string(),
        file_id: None,
        issuer: "https://idp.example.com".to_string(),
        client_id: "dyn$bot".to_string(),
        connection_id: conn_1,
        agent_id: agent_1.clone(),
        access_agent_id: Some(agent_1.clone()),
        default_name: Some("Connected Bot".to_string()),
        custom_name: None,
        reported_name: None,
        field_id: field_1,
        can_remember: true,
        decision: ApprovalDecision::Always,
        requested_at: "2026-12-20T12:00:00Z".to_string(),
        granted_at: Some("2026-12-20T12:01:00Z".to_string()),
        expires_at: None,
        available: true,
        nested: Some(false),
    }]));

    let (release_stalled_browse, stalled_browse_rx) = watch::channel(false);
    let (release_delayed_refresh, delayed_refresh_rx) = watch::channel(false);

    page.route_json(
        "**/api/secret-agents/inactive",
        Vec::<InactiveAgentView>::new(),
    )
    .await?;

    // Register the broader wildcard before the specific approval ID so LIFO precedence
    // routes POST /api/secret-approvals/{approval_id} to the specific handler.
    let approvals_get_count_route = Arc::clone(&approvals_get_count);
    let approvals_list_get = Arc::clone(&approvals_list);
    page.route("**/api/secret-approvals*", move |_| {
        let approvals_get_count_route = Arc::clone(&approvals_get_count_route);
        let approvals_list_get = Arc::clone(&approvals_list_get);
        async move {
            approvals_get_count_route.fetch_add(1, Ordering::AcqRel);
            let list = approvals_list_get.lock().await.clone();
            RouteAction::json(list)
        }
    })
    .await?;

    let approvals_list_revoke = Arc::clone(&approvals_list);
    let revoke_checks_route = Arc::clone(&revoke_checks);
    page.route(
        format!("**/api/secret-approvals/{approval_id}"),
        move |req| {
            let approvals_list_revoke = Arc::clone(&approvals_list_revoke);
            let revoke_checks_route = Arc::clone(&revoke_checks_route);
            async move {
                let csrf = req.header("x-csrf-token").map(str::to_string);
                revoke_checks_route.lock().await.push((req.method, csrf));
                approvals_list_revoke.lock().await.clear();
                RouteAction::json(OkResponse::OK)
            }
        },
    )
    .await?;

    let agents_get_count_route = Arc::clone(&agents_get_count);
    page.route("**/api/agents", move |_| {
        let agents_get_count_route = Arc::clone(&agents_get_count_route);
        let mut delayed_rx = delayed_refresh_rx.clone();
        let future_expiry = future_expiry.clone();
        let agent_1 = agent_1.clone();
        let agent_2 = agent_2.clone();
        async move {
            let count = agents_get_count_route.fetch_add(1, Ordering::AcqRel) + 1;
            if count == 2 && delayed_rx.wait_for(|released| *released).await.is_err() {
                return RouteAction::Abort;
            }
            RouteAction::json(vec![
                AgentView {
                    id: agent_1,
                    name: "Connected Bot".to_string(),
                    client: "dyn$bot".to_string(),
                    issuer: "https://idp.example.com".to_string(),
                    seen: "2026-12-20T12:00:00Z".to_string(),
                    revision: if count >= 2 { 2 } else { 1 },
                    selected: false,
                    files: true,
                    documents: Vec::new(),
                    circles: Vec::new(),
                    tokens: vec![AgentTokenView {
                        until: future_expiry,
                        scopes: vec!["context:read".to_string()],
                    }],
                },
                AgentView {
                    id: agent_2,
                    name: "Offline Bot".to_string(),
                    client: "dyn$offline".to_string(),
                    issuer: "https://idp.example.com".to_string(),
                    seen: "2026-12-19T12:00:00Z".to_string(),
                    revision: 1,
                    selected: false,
                    files: true,
                    documents: Vec::new(),
                    circles: Vec::new(),
                    tokens: Vec::new(),
                },
            ])
        }
    })
    .await?;

    page.route(format!("**/api/agents/{AGENT_1}*"), move |_| {
        let mut stalled_rx = stalled_browse_rx.clone();
        async move {
            if stalled_rx.wait_for(|released| *released).await.is_err() {
                return RouteAction::Abort;
            }
            RouteAction::json(AgentDocumentsPage {
                revision: 1,
                circles: Vec::new(),
                documents: Vec::new(),
            })
        }
    })
    .await?;

    // Load Connected Bot directly (browse GET is stalled).
    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    page.get_by_role("heading", Some(NameMatch::contains("Connected Bot")))
        .wait_for()
        .await?;
    page.get_by_role("heading", Some(NameMatch::contains("Approved secrets")))
        .wait_for()
        .await?;
    // Embedded SecretApprovalsView shares parent state: only ONE GET /api/secret-approvals!
    assert_eq!(approvals_get_count.load(Ordering::Acquire), 1);

    // Revoke inside embedded view triggers exactly 1 shared refresh and clears approved secrets.
    page.get_by_role("button", Some(NameMatch::regex("Revoke")))
        .click()
        .await?;
    page.get_by_text("No secret approvals or pending requests.")
        .wait_for()
        .await?;
    let recorded_revokes = revoke_checks.lock().await.clone();
    assert_eq!(
        recorded_revokes,
        vec![("POST".to_string(), Some("fixture".to_string()))]
    );
    assert_eq!(approvals_get_count.load(Ordering::Acquire), 2);

    // Switch while Connected Bot's browse GET is STILL stalled to disconnected Offline Bot:
    // `Edit access` on Offline Bot must NOT stay stranded disabled!
    page.get_by_role("link", Some(NameMatch::contains("All agents")))
        .click()
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Offline Bot")))
        .click()
        .await?;
    let edit_btn = page.get_by_role("button", Some(NameMatch::contains("Edit access")));
    edit_btn.wait_for().await?;
    assert!(!edit_btn.is_disabled().await?);

    // Delayed directory refresh must disable Edit access until refresh completes.
    page.get_by_role("button", Some(NameMatch::contains("Refresh agents")))
        .click()
        .await?;
    assert!(edit_btn.is_disabled().await?);
    release_delayed_refresh.send_modify(|released| *released = true);
    let _ = page
        .wait_for_function(
            r#"() => {
                const btns = Array.from(document.querySelectorAll('button'));
                const edit = btns.find((b) => b.textContent?.trim() === 'Edit access');
                return Boolean(edit && !edit.disabled);
            }"#,
            Duration::from_millis(25),
            None,
        )
        .await?;

    release_stalled_browse.send_modify(|released| *released = true);
    page.close().await
}

#[tokio::test]
async fn settings_agents_tab_renders_capability_summary_and_connected_sources_notice() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = uuid!("01950000-0000-7000-8000-00000000e201");
    let agent_1 = AgentId::try_new(AGENT_1)?;
    let conn_1 = ConnectionId::try_new(CONN_1)?;
    let field_1 = SecretFieldId::try_new(FIELD_1)?;
    let future_expiry = future_expiry_iso(3_600);

    let me = signed_in_me_builder()
        .with_secrets()
        .with_sources_enabled(true)
        .build()?;
    page.route_json("**/api/me", me).await?;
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
                expires_at: Some(future_expiry.clone()),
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
                access_agent_id: Some(agent_1.clone()),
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
    page.route_json(
        "**/api/agents",
        vec![AgentView {
            id: agent_1,
            name: "Research Bot".to_string(),
            client: "dyn$bot".to_string(),
            issuer: "https://idp.example.com".to_string(),
            seen: "2026-12-20T12:00:00Z".to_string(),
            revision: 1,
            selected: false,
            files: true,
            documents: Vec::new(),
            circles: Vec::new(),
            tokens: vec![AgentTokenView {
                until: future_expiry,
                scopes: vec![
                    "context:read".to_string(),
                    "context:write".to_string(),
                    "vault:read".to_string(),
                    "sources:read".to_string(),
                ],
            }],
        }],
    )
    .await?;
    page.route_json(
        format!("**/api/agents/{AGENT_1}*"),
        AgentDocumentsPage {
            revision: 1,
            circles: Vec::new(),
            documents: Vec::new(),
        },
    )
    .await?;
    page.route_json(
        "**/api/secret-agents/inactive",
        Vec::<InactiveAgentView>::new(),
    )
    .await?;

    // Read-only 3-column capability summary + connected sources notice.
    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    page.get_by_text(NameMatch::exact("Read and edit"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::exact("1 approved"))
        .wait_for()
        .await?;
    page.get_by_text("Connected sources can be read.")
        .wait_for()
        .await?;

    page.close().await
}
