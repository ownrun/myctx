use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    AGENT_1, AGENT_2, api_error, empty_overview, empty_secret_approvals, future_expiry,
    secret_approval_view, signed_in_me, signed_in_me_builder, utc_ts,
};
use myctx_browser_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{AgentId, ApprovalUuid, CircleName, DocumentUuid};
use myctx_wire::OkResponse;
use myctx_wire::agents::{
    AgentDocumentView, AgentDocumentsPage, AgentLimitsRequest, AgentTokenView, AgentView,
    ApprovalDecision, InactiveAgentView, NewAgentDefaults,
};
use tokio::sync::{Mutex, watch};
use url::Url;

const DOC_IN_CIRCLE: &str = "44444444-4444-4444-8444-444444444444";
const DOC_EXCLUDED: &str = "77777777-7777-4777-8777-777777777777";

type PutChecks = Arc<Mutex<Vec<(String, bool, Option<i64>, i64)>>>;

struct AgentLimitsRoutes {
    family_circle: CircleName,
    saved_payload: Arc<Mutex<Option<AgentLimitsRequest>>>,
    put_checks: PutChecks,
    force_browse_mismatch: Arc<AtomicBool>,
}

async fn setup_agent_limits_routes(page: &Page) -> Result<AgentLimitsRoutes> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/agent-defaults", NewAgentDefaults { limited: false })
        .await?;

    let doc_in_circle = DocumentUuid::parse(DOC_IN_CIRCLE)?;
    let doc_excluded = DocumentUuid::parse(DOC_EXCLUDED)?;
    let agent_1 = AgentId::try_new(AGENT_1)?;
    let family_circle = CircleName::try_new("family")?;
    let expiry = future_expiry(3_600);

    let agent = Arc::new(Mutex::new(AgentView {
        id: agent_1,
        name: "Research Bot".to_string(),
        client: "dyn$bot".to_string(),
        issuer: myctx_types::StoredOidcIssuer::try_new("https://idp.example.com")?,
        seen: utc_ts(2026, 12, 20, 12, 0, 0),
        revision: 3,
        selected: false,
        files: true,
        documents: Vec::new(),
        circles: Vec::new(),
        tokens: vec![AgentTokenView {
            until: expiry,
            scopes: vec![
                myctx_types::AuthScope::ContextRead,
                myctx_types::AuthScope::ContextWrite,
            ],
        }],
    }));
    let saved_payload: Arc<Mutex<Option<AgentLimitsRequest>>> = Arc::new(Mutex::new(None));
    let put_checks = Arc::new(Mutex::new(Vec::<(String, bool, Option<i64>, i64)>::new()));
    let force_browse_mismatch = Arc::new(AtomicBool::new(false));

    page.route_json(
        "**/api/secret-agents/inactive",
        Vec::<InactiveAgentView>::new(),
    )
    .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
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
    let alice_space = myctx_types::SpaceName::try_new("alice")?;
    page.route(format!("**/api/agents/{AGENT_1}*"), move |req| {
        let agent_detail = Arc::clone(&agent_detail);
        let saved_payload_route = Arc::clone(&saved_payload_route);
        let put_checks_route = Arc::clone(&put_checks_route);
        let force_mismatch_route = Arc::clone(&force_mismatch_route);
        let family_circle_route = family_circle_route.clone();
        let alice_space = alice_space.clone();
        async move {
            if req.method == "GET" {
                let edit_mode = req.query_param("edit").as_deref() == Some("true");
                let mut docs = vec![AgentDocumentView {
                    id: doc_in_circle,
                    title: "Tax Return".to_string(),
                    space: alice_space.clone(),
                    role: myctx_types::AclRole::Owner,
                    archived: false,
                    has_secret: false,
                    files: Vec::new(),
                    circles: vec![family_circle_route.clone()],
                }];
                if edit_mode {
                    docs.push(AgentDocumentView {
                        id: doc_excluded,
                        title: "Private Diary".to_string(),
                        space: alice_space,
                        role: myctx_types::AclRole::Owner,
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

            if req.method != "PUT" {
                return RouteAction::method_not_allowed(&req.method);
            }
            let csrf_ok = req.has_csrf("fixture");
            if !csrf_ok {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let payload = req.post_data_as::<AgentLimitsRequest>().ok();
            let payload_rev = payload.as_ref().map(|p| p.revision);
            let mut current = agent_detail.lock().await;
            let expected_rev = current.revision;
            put_checks_route
                .lock()
                .await
                .push((req.method, csrf_ok, payload_rev, expected_rev));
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

    Ok(AgentLimitsRoutes {
        family_circle,
        saved_payload,
        put_checks,
        force_browse_mismatch,
    })
}

struct TwoAgentsRoutes {
    approvals_get_count: Arc<AtomicUsize>,
    revoke_checks: Arc<Mutex<Vec<(String, bool)>>>,
    release_stalled_browse: watch::Sender<bool>,
    release_delayed_refresh: watch::Sender<bool>,
}

async fn setup_two_agents_routes(page: &Page) -> Result<TwoAgentsRoutes> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/agent-defaults", NewAgentDefaults { limited: false })
        .await?;

    let approval_id = ApprovalUuid::parse("88888888-8888-4888-8888-888888888888")?;
    let doc_id = DocumentUuid::parse("99999999-9999-4999-8999-999999999999")?;
    let agent_1 = AgentId::try_new(AGENT_1)?;
    let agent_2 = AgentId::try_new(AGENT_2)?;
    let expiry = future_expiry(3_600);

    let approvals_get_count = Arc::new(AtomicUsize::new(0));
    let agents_get_count = Arc::new(AtomicUsize::new(0));
    let revoke_checks = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
    let mut initial_approval = secret_approval_view(
        approval_id,
        doc_id,
        "Vault Key",
        "secret.api_key",
        ApprovalDecision::Always,
    )?;
    initial_approval.default_name = Some("Connected Bot".to_string());
    initial_approval.reported_name = None;
    initial_approval.nested = Some(false);
    let approvals_list = Arc::new(Mutex::new(vec![initial_approval]));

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
                let csrf_ok = req.has_csrf("fixture");
                if !csrf_ok {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                revoke_checks_route.lock().await.push((req.method, csrf_ok));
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
        let expiry = expiry;
        let agent_1 = agent_1.clone();
        let agent_2 = agent_2.clone();
        async move {
            let count = agents_get_count_route.fetch_add(1, Ordering::AcqRel) + 1;
            if count == 2 && delayed_rx.wait_for(|released| *released).await.is_err() {
                return RouteAction::Abort;
            }
            RouteAction::from_result((|| -> Result<RouteAction> {
                let issuer = myctx_types::StoredOidcIssuer::try_new("https://idp.example.com")?;
                Ok(RouteAction::json(vec![
                    AgentView {
                        id: agent_1,
                        name: "Connected Bot".to_string(),
                        client: "dyn$bot".to_string(),
                        issuer: issuer.clone(),
                        seen: utc_ts(2026, 12, 20, 12, 0, 0),
                        revision: if count >= 2 { 2 } else { 1 },
                        selected: false,
                        files: true,
                        documents: Vec::new(),
                        circles: Vec::new(),
                        tokens: vec![AgentTokenView {
                            until: expiry,
                            scopes: vec![myctx_types::AuthScope::ContextRead],
                        }],
                    },
                    AgentView {
                        id: agent_2,
                        name: "Offline Bot".to_string(),
                        client: "dyn$offline".to_string(),
                        issuer,
                        seen: utc_ts(2026, 12, 19, 12, 0, 0),
                        revision: 1,
                        selected: false,
                        files: true,
                        documents: Vec::new(),
                        circles: Vec::new(),
                        tokens: Vec::new(),
                    },
                ]))
            })())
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

    Ok(TwoAgentsRoutes {
        approvals_get_count,
        revoke_checks,
        release_stalled_browse,
        release_delayed_refresh,
    })
}

#[tokio::test]
async fn settings_agents_tab_uses_canonical_permalink_and_keeps_circle_and_direct_selection_independent()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let _routes = setup_agent_limits_routes(&page).await?;

    page.goto(&env.url("/?tab=agents")).await?;
    page.locator(".canvas-topbar")
        .get_by_text(NameMatch::exact("Agents"))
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

    page.close().await
}

#[tokio::test]
async fn settings_agents_tab_saves_optimistic_revision_and_discards_edit_page_on_browse_mismatch()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let routes = setup_agent_limits_routes(&page).await?;

    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    page.get_by_role("button", Some(NameMatch::contains("Edit access")))
        .click()
        .await?;
    page.get_by_label("Only selected documents and circles")
        .check()
        .await?;
    page.get_by_label("family").check().await?;
    page.get_by_label("Include Tax Return").check().await?;
    page.get_by_role("button", Some(NameMatch::contains("Save access")))
        .click()
        .await?;

    page.get_by_text("Agent access updated.").wait_for().await?;
    let recorded_puts = routes.put_checks.lock().await.clone();
    assert_eq!(recorded_puts, vec![("PUT".to_string(), true, Some(3), 3)]);
    let recorded_payload = routes.saved_payload.lock().await.clone();
    assert_eq!(
        recorded_payload,
        Some(AgentLimitsRequest {
            revision: 3,
            selected: true,
            files: true,
            documents: vec![DocumentUuid::parse(DOC_IN_CIRCLE)?],
            circles: vec![routes.family_circle],
        })
    );

    // Browse revision mismatch must discard the `edit=true` page and never leak `Private Diary`.
    routes.force_browse_mismatch.store(true, Ordering::Release);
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
    assert_eq!(
        page.get_by_role("link", Some(NameMatch::contains("Private Diary")))
            .count()
            .await?,
        0
    );

    page.close().await
}

#[tokio::test]
async fn settings_agents_tab_shares_approvals_state_and_revokes_without_duplicate_gets()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let routes = setup_two_agents_routes(&page).await?;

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
    assert_eq!(routes.approvals_get_count.load(Ordering::Acquire), 1);

    // Revoke inside embedded view triggers exactly 1 shared refresh and clears approved secrets.
    page.get_by_role("button", Some(NameMatch::regex("Revoke")))
        .click()
        .await?;
    page.get_by_text("No secret approvals or pending requests.")
        .wait_for()
        .await?;
    let recorded_revokes = routes.revoke_checks.lock().await.clone();
    assert_eq!(recorded_revokes, vec![("POST".to_string(), true)]);
    assert_eq!(routes.approvals_get_count.load(Ordering::Acquire), 2);

    routes
        .release_stalled_browse
        .send_modify(|released| *released = true);
    page.close().await
}

#[tokio::test]
async fn settings_agents_tab_clears_browse_loading_on_disconnected_switch_and_disables_edit_during_refresh()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let routes = setup_two_agents_routes(&page).await?;

    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    page.get_by_role("heading", Some(NameMatch::contains("Connected Bot")))
        .wait_for()
        .await?;

    // Switch while Connected Bot's browse GET is STILL stalled to disconnected Offline Bot:
    // `Edit access` on Offline Bot must NOT stay stranded disabled!
    page.locator(".canvas-topbar")
        .get_by_role("link", Some(NameMatch::exact("Agents")))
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
    routes
        .release_delayed_refresh
        .send_modify(|released| *released = true);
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

    routes
        .release_stalled_browse
        .send_modify(|released| *released = true);
    page.close().await
}

#[tokio::test]
async fn settings_agents_tab_renders_capability_summary_and_connected_sources_notice() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000e201")?;
    let agent_1 = AgentId::try_new(AGENT_1)?;
    let expiry = future_expiry(3_600);

    let me = signed_in_me_builder().with_sources_enabled(true).build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let mut pending = secret_approval_view(
        ApprovalUuid::parse("01950000-0000-7000-8000-00000000e301")?,
        doc_id,
        "Policy",
        "policy_number",
        ApprovalDecision::Pending,
    )?;
    pending.space = Some(myctx_types::SpaceName::try_new("family")?);
    pending.reported_name = Some("codex-mcp-client".to_string());
    pending.expires_at = Some(expiry);
    pending.nested = Some(false);

    let mut granted = secret_approval_view(
        ApprovalUuid::parse("01950000-0000-7000-8000-00000000e302")?,
        doc_id,
        "Policy",
        "agent_pin",
        ApprovalDecision::Always,
    )?;
    granted.space = Some(myctx_types::SpaceName::try_new("family")?);
    granted.reported_name = None;
    granted.requested_at = utc_ts(2026, 12, 20, 11, 0, 0);
    granted.granted_at = Some(utc_ts(2026, 12, 20, 11, 1, 0));
    granted.nested = Some(false);

    page.route_json("**/api/secret-approvals*", vec![pending, granted])
        .await?;
    page.route_json(
        "**/api/agents",
        vec![AgentView {
            id: agent_1,
            name: "Research Bot".to_string(),
            client: "dyn$bot".to_string(),
            issuer: myctx_types::StoredOidcIssuer::try_new("https://idp.example.com")?,
            seen: utc_ts(2026, 12, 20, 12, 0, 0),
            revision: 1,
            selected: false,
            files: true,
            documents: Vec::new(),
            circles: Vec::new(),
            tokens: vec![AgentTokenView {
                until: expiry,
                scopes: vec![
                    myctx_types::AuthScope::ContextRead,
                    myctx_types::AuthScope::ContextWrite,
                    myctx_types::AuthScope::VaultRead,
                    myctx_types::AuthScope::SourcesRead,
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

    // Read-only capability summary includes Sources when sources:read is active.
    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    page.get_by_text(NameMatch::exact("Read and edit"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::exact("1 approved"))
        .wait_for()
        .await?;
    page.locator(".agents .summary")
        .get_by_text(NameMatch::contains("Sources"))
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn settings_agents_directory_limits_new_agents() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route_json("**/api/me", signed_in_me_builder().build()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/agents", Vec::<AgentView>::new())
        .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
        .await?;
    page.route_json(
        "**/api/secret-agents/inactive",
        Vec::<InactiveAgentView>::new(),
    )
    .await?;
    let saved = Arc::new(AtomicBool::new(false));
    let saved_route = Arc::clone(&saved);
    page.route("**/api/agent-defaults", move |req| {
        let saved = Arc::clone(&saved_route);
        async move {
            if req.method == "PUT" {
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                match req.post_data_as::<NewAgentDefaults>() {
                    Ok(body) => saved.store(body.limited, Ordering::Release),
                    Err(err) => return RouteAction::json_status(400, api_error(err.to_string())),
                }
            }
            RouteAction::json(NewAgentDefaults {
                limited: saved.load(Ordering::Acquire),
            })
        }
    })
    .await?;

    page.goto(&env.url("/?tab=agents")).await?;
    page.locator("[aria-label='Limit new agents'][aria-checked='false']:enabled")
        .click()
        .await?;
    page.locator("[aria-label='Limit new agents'][aria-checked='true']")
        .wait_for()
        .await?;
    assert!(saved.load(Ordering::Acquire));

    page.close().await
}
