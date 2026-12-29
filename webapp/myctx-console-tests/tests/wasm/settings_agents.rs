use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_console_api::OkResponse;
use myctx_console_api::access::{
    AgentLimitsRequest, AgentRecordView, AgentRecordsView, AgentTokenView, AgentView,
    InactiveAgentView, NewAgentDefaults, OpenQuestionView,
};
use myctx_console_tests::fixtures::{
    AGENT_1, AGENT_2, api_error, approvals_response, empty_overview, future_expiry, signed_in_me,
    signed_in_me_builder, utc_ts,
};
use myctx_console_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{AgentId, CircleName, RecordKind, RecordLevel, RecordPrefix, RecordUuid};
use tokio::sync::{Mutex, watch};
use url::Url;

const DOC_IN_CIRCLE: &str = "44444444-4444-4444-8444-444444444444";
const DOC_EXCLUDED: &str = "77777777-7777-4777-8777-777777777777";

type PutChecks = Arc<Mutex<Vec<(String, bool, Option<i64>, i64)>>>;

struct AgentLimitsRoutes {
    agent: Arc<Mutex<AgentView>>,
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

    let doc_in_circle = RecordUuid::parse(DOC_IN_CIRCLE)?;
    let doc_excluded = RecordUuid::parse(DOC_EXCLUDED)?;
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
        level: RecordLevel::Edit,
        use_plugins: false,
        use_passwords: false,
        records: Vec::new(),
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

    page.route_json("**/api/agents/inactive", Vec::<InactiveAgentView>::new())
        .await?;
    page.route_json("**/api/questions", Vec::<OpenQuestionView>::new())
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
                let mut docs = vec![AgentRecordView {
                    id: doc_in_circle,
                    kind: RecordKind::Document,
                    prefix: RecordPrefix::default(),
                    title: "Tax Return".to_string(),
                    space: alice_space.clone(),
                    role: myctx_types::AclRole::Owner,
                    archived: false,
                    sensitive: false,
                    most: RecordLevel::Edit,
                    circles: vec![family_circle_route.clone()],
                }];
                if edit_mode {
                    docs.push(AgentRecordView {
                        id: doc_excluded,
                        kind: RecordKind::File,
                        prefix: RecordPrefix::default(),
                        title: "Private Diary".to_string(),
                        space: alice_space,
                        role: myctx_types::AclRole::Owner,
                        archived: false,
                        sensitive: false,
                        most: RecordLevel::Edit,
                        circles: Vec::new(),
                    });
                }
                let rev = agent_detail.lock().await.revision;
                let out_rev = if force_mismatch_route.load(Ordering::Acquire) {
                    rev + 5
                } else {
                    rev
                };
                return RouteAction::json(AgentRecordsView {
                    revision: out_rev,
                    circles: vec![family_circle_route],
                    records: docs,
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
                current.level = limits.level;
                // What is missing stays.
                if let Some(records) = limits.records {
                    current.records = records;
                }
                if let Some(circles) = limits.circles {
                    current.circles = circles;
                }
            }
            RouteAction::json(OkResponse::OK)
        }
    })
    .await?;

    page.route_json("**/api/agents/*/approvals*", approvals_response(Vec::new()))
        .await?;

    Ok(AgentLimitsRoutes {
        agent,
        family_circle,
        saved_payload,
        put_checks,
        force_browse_mismatch,
    })
}

struct TwoAgentsRoutes {
    release_stalled_browse: watch::Sender<bool>,
    release_delayed_refresh: watch::Sender<bool>,
}

async fn setup_two_agents_routes(page: &Page) -> Result<TwoAgentsRoutes> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/agent-defaults", NewAgentDefaults { limited: false })
        .await?;

    let agent_1 = AgentId::try_new(AGENT_1)?;
    let agent_2 = AgentId::try_new(AGENT_2)?;
    let expiry = future_expiry(3_600);

    let agents_get_count = Arc::new(AtomicUsize::new(0));

    let (release_stalled_browse, stalled_browse_rx) = watch::channel(false);
    let (release_delayed_refresh, delayed_refresh_rx) = watch::channel(false);

    page.route_json("**/api/agents/inactive", Vec::<InactiveAgentView>::new())
        .await?;
    page.route_json("**/api/questions", Vec::<OpenQuestionView>::new())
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
                        level: RecordLevel::Edit,
                        use_plugins: false,
                        use_passwords: false,
                        records: Vec::new(),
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
                        level: RecordLevel::Edit,
                        use_plugins: false,
                        use_passwords: false,
                        records: Vec::new(),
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
            RouteAction::json(AgentRecordsView {
                revision: 1,
                circles: Vec::new(),
                records: Vec::new(),
            })
        }
    })
    .await?;

    page.route_json("**/api/agents/*/approvals*", approvals_response(Vec::new()))
        .await?;

    Ok(TwoAgentsRoutes {
        release_stalled_browse,
        release_delayed_refresh,
    })
}

#[tokio::test]
async fn a_file_that_joined_the_selection_stays_in_it() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let routes = setup_agent_limits_routes(&page).await?;
    let (first, joined) = (
        RecordUuid::parse(DOC_IN_CIRCLE)?,
        RecordUuid::parse(DOC_EXCLUDED)?,
    );
    {
        let mut agent = routes.agent.lock().await;
        agent.selected = true;
        agent.records = vec![first];
    }
    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Tax Return")))
        .wait_for()
        .await?;
    // The assistant adds a file, which does not change the revision. Then the person changes the level and the circles.
    routes.agent.lock().await.records.push(joined);
    page.locator(".agent-levels fieldset")
        .get_by_label("Read")
        .click()
        .await?;
    page.get_by_text("Access updated.").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::contains("Edit access")))
        .click()
        .await?;
    page.get_by_label("family").check().await?;
    page.get_by_role("button", Some(NameMatch::contains("Save access")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::contains("Edit access")))
        .wait_for()
        .await?;
    let agent = routes.agent.lock().await.clone();
    assert_eq!(agent.records, [first, joined]);
    assert_eq!(agent.circles, [routes.family_circle]);
    assert_eq!(agent.level, RecordLevel::Read);
    page.close().await
}

#[tokio::test]
async fn settings_agents_tab_uses_canonical_permalink_and_keeps_circle_and_direct_selection_independent()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let _routes = setup_agent_limits_routes(&page).await?;

    page.goto(&env.url("/?tab=agents")).await?;
    page.locator(".canvas-topbar")
        .get_by_text(NameMatch::exact("Assistants"))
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
    // Under "All documents", the selection table stays hidden until "Only selected documents, files and circles" is chosen.
    assert_eq!(
        page.get_by_role("link", Some(NameMatch::contains("Private Diary")))
            .count()
            .await?,
        0
    );
    page.get_by_label("Only selected documents, files and circles")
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
    page.get_by_label("Only selected documents, files and circles")
        .check()
        .await?;
    page.get_by_label("family").check().await?;
    page.get_by_label("Include Tax Return").check().await?;
    page.get_by_role("button", Some(NameMatch::contains("Save access")))
        .click()
        .await?;

    page.get_by_text("Access updated.").wait_for().await?;
    let recorded_puts = routes.put_checks.lock().await.clone();
    assert_eq!(recorded_puts, vec![("PUT".to_string(), true, Some(3), 3)]);
    let recorded_payload = routes.saved_payload.lock().await.clone();
    assert_eq!(
        recorded_payload,
        Some(AgentLimitsRequest {
            revision: 3,
            selected: true,
            level: RecordLevel::Edit,
            records: Some(vec![RecordUuid::parse(DOC_IN_CIRCLE)?]),
            circles: Some(vec![routes.family_circle]),
            use_plugins: None,
            use_passwords: None,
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
        .get_by_role("link", Some(NameMatch::exact("Assistants")))
        .click()
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Offline Bot")))
        .click()
        .await?;
    let edit_btn = page.get_by_role("button", Some(NameMatch::contains("Edit access")));
    edit_btn.wait_for().await?;
    assert!(!edit_btn.is_disabled().await?);

    // Delayed directory refresh must disable Edit access until refresh completes.
    page.get_by_role("button", Some(NameMatch::contains("Refresh assistants")))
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
async fn settings_agents_tab_shows_what_the_sign_in_leaves_of_a_level() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let agent_1 = AgentId::try_new(AGENT_1)?;
    let expiry = future_expiry(3_600);

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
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
            level: RecordLevel::Edit,
            use_plugins: false,
            use_passwords: false,
            records: Vec::new(),
            circles: Vec::new(),
            tokens: vec![AgentTokenView {
                until: expiry,
                scopes: vec![
                    myctx_types::AuthScope::ContextRead,
                    myctx_types::AuthScope::ContextWrite,
                    myctx_types::AuthScope::VaultRead,
                ],
            }],
        }],
    )
    .await?;
    page.route_json(
        format!("**/api/agents/{AGENT_1}*"),
        AgentRecordsView {
            revision: 1,
            circles: Vec::new(),
            records: Vec::new(),
        },
    )
    .await?;
    page.route_json("**/api/agents/inactive", Vec::<InactiveAgentView>::new())
        .await?;
    page.route_json("**/api/questions", Vec::<OpenQuestionView>::new())
        .await?;

    page.route_json("**/api/agents/*/approvals*", approvals_response(Vec::new()))
        .await?;

    // The person allows everything here, and the page says what the sign-in leaves of it.
    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    let levels = page.locator(".agent-levels");
    levels
        .get_by_text(NameMatch::contains("Its sign-in"))
        .wait_for()
        .await?;
    let text = levels.inner_text().await?;
    assert_eq!(text.matches("Its sign-in").count(), 1, "{text}");
    assert!(
        text.contains("Its sign-in allows for files only: Read."),
        "{text}"
    );
    assert!(
        text.contains("Only find. It always asks for more"),
        "{text}"
    );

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
    page.route_json("**/api/agents/inactive", Vec::<InactiveAgentView>::new())
        .await?;
    page.route_json("**/api/questions", Vec::<OpenQuestionView>::new())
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
    page.locator("[aria-label='Limit new assistants'][aria-checked='false']:enabled")
        .click()
        .await?;
    page.locator("[aria-label='Limit new assistants'][aria-checked='true']")
        .wait_for()
        .await?;
    assert!(saved.load(Ordering::Acquire));

    page.close().await
}
