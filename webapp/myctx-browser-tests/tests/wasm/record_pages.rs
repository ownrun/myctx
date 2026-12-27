//! The pages for files, the trash, what others share, questions and approvals, and old links to them.
use anyhow::Result;
use myctx_browser_tests::fixtures::{
    AGENT_1, ALICE_USER_UUID, DEFAULT_TIMESTAMP, agent_view, api_error, content_file_view,
    document_detail, document_summary, empty_documents_response, empty_overview,
    empty_relations_response, file_detail, open_question, question_view, record_ref,
    sensitive_document, signed_in_me, trash_entry, trash_response,
};
use myctx_browser_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{QuestionUuid, RecordKind, RecordLevel, RecordUuid, SpaceName, Username};
use myctx_wire::agents::{
    AgentApprovalView, AgentApprovalsResponse, AgentRecordsView, InactiveAgentView,
    NewAgentDefaults,
};
use myctx_wire::content::SharedRecordsResponse;
use serde_json::json;

async fn sign_in(page: &Page) -> Result<()> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json(
        "**/api/content/{documents,search}*",
        empty_documents_response(),
    )
    .await
}

async fn address(page: &Page, expected: &str) -> Result<()> {
    let url = page.url().await?;
    assert!(url.ends_with(expected), "{url}");
    Ok(())
}

#[tokio::test]
async fn the_page_of_a_file_names_its_documents() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let (alone, attached) = (RecordUuid::now_v7(), RecordUuid::now_v7());
    let document = RecordUuid::now_v7();
    sign_in(&page).await?;
    page.route_json(
        format!("**/api/content/records/{alone}*"),
        file_detail(
            content_file_view(alone, "scan.pdf", "application/pdf"),
            "alice",
            Vec::new(),
        )?,
    )
    .await?;
    page.route_json(
        format!("**/api/content/records/{attached}*"),
        file_detail(
            content_file_view(attached, "policy.pdf", "application/pdf"),
            "alice",
            vec![
                record_ref(document, "Home insurance"),
                record_ref(RecordUuid::now_v7(), "Claims"),
            ],
        )?,
    )
    .await?;

    page.goto(&env.url(&format!("/?file={alone}"))).await?;
    page.get_by_role("heading", Some(NameMatch::contains("scan.pdf")))
        .wait_for()
        .await?;

    // An address that calls the file a document leads to the same page.
    page.goto(&env.url(&format!("/?document={attached}")))
        .await?;
    page.get_by_role("heading", Some(NameMatch::contains("policy.pdf")))
        .wait_for()
        .await?;
    address(&page, &format!("/?file={attached}")).await?;
    page.get_by_role("link", Some(NameMatch::contains("Claims")))
        .wait_for()
        .await?;

    page.route_json(
        format!("**/api/content/records/{document}*"),
        document_detail(document, "alice", "Home insurance", "Covers the house.")?,
    )
    .await?;
    page.get_by_role("link", Some(NameMatch::contains("Home insurance")))
        .click()
        .await?;
    page.get_by_text("Covers the house.").wait_for().await?;
    address(&page, &format!("/?document={document}")).await?;
    page.close().await
}

#[tokio::test]
async fn the_library_leads_to_the_trash_and_to_what_others_share() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let file = RecordUuid::now_v7();
    sign_in(&page).await?;
    page.route_json(
        "**/api/trash*",
        trash_response(vec![trash_entry(RecordUuid::now_v7(), "Old list")?]),
    )
    .await?;
    let mut shared = document_summary(file, "mom", "recipe.pdf")?;
    shared.kind = RecordKind::File;
    page.route_json(
        "**/api/content/records*",
        SharedRecordsResponse {
            records: vec![shared],
            next_offset: None,
        },
    )
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_role("button", Some(NameMatch::exact("Trash")))
        .click()
        .await?;
    page.get_by_text("Old list").wait_for().await?;
    address(&page, "/?tab=trash").await?;
    page.get_by_role("button", Some(NameMatch::exact("Shared with me")))
        .click()
        .await?;
    let shared = page.get_by_role("link", Some(NameMatch::contains("recipe.pdf")));
    shared.wait_for().await?;
    address(&page, "/?tab=shared").await?;
    assert_eq!(
        shared.get_attribute("href").await?,
        Some(format!("/?file={file}"))
    );
    page.close().await
}

#[tokio::test]
async fn the_agents_page_leads_to_questions_and_approvals() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let question = question_view(
        QuestionUuid::now_v7(),
        [
            RecordUuid::now_v7(),
            RecordUuid::now_v7(),
            RecordUuid::now_v7(),
        ],
    )?;
    let closed = QuestionUuid::now_v7();
    sign_in(&page).await?;
    page.route_json("**/api/agent-defaults", NewAgentDefaults { limited: false })
        .await?;
    page.route_json("**/api/agents", vec![agent_view(AGENT_1, "Research Bot")?])
        .await?;
    page.route_json("**/api/agents/inactive", Vec::<InactiveAgentView>::new())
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
    page.route_json(
        format!("**/api/agents/{AGENT_1}/approvals*"),
        AgentApprovalsResponse {
            approvals: vec![AgentApprovalView {
                record_id: RecordUuid::now_v7(),
                kind: RecordKind::Document,
                title: "Alarm code".to_string(),
                space: SpaceName::try_new("alice")?,
                sensitive: true,
                level: RecordLevel::Read,
                ends_at: None,
                decided_at: DEFAULT_TIMESTAMP,
                last_read_at: None,
            }],
            total: 1,
            denied: Vec::new(),
        },
    )
    .await?;
    page.route_json("**/api/questions", vec![open_question(&question)])
        .await?;
    page.route_json(format!("**/api/questions/{}", question.id), question.clone())
        .await?;
    page.route(format!("**/api/questions/{closed}"), |_| async {
        RouteAction::json_status(404, api_error("Not found"))
    })
    .await?;

    page.goto(&env.url("/?tab=agents")).await?;
    page.locator(format!("a[href='/?question={}']", question.id))
        .first()
        .click()
        .await?;
    page.get_by_text("Research Bot asks for access")
        .wait_for()
        .await?;
    page.get_by_text("To compare the insurance of the house.")
        .wait_for()
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("policy.pdf")))
        .wait_for()
        .await?;

    page.get_by_role("link", Some(NameMatch::contains("Access of this agent")))
        .click()
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("All approvals")))
        .click()
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Alarm code")))
        .wait_for()
        .await?;
    address(&page, &format!("agent={AGENT_1}&view=approvals")).await?;

    page.goto(&env.url(&format!("/?question={closed}"))).await?;
    page.get_by_text("This question is no longer open.")
        .wait_for()
        .await?;
    page.close().await
}

#[tokio::test]
async fn old_links_to_secrets_lead_on_and_the_browser_keeps_no_draft_of_them() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let document = RecordUuid::now_v7();
    sign_in(&page).await?;
    let mut doc = sensitive_document(document)?;
    doc.members = vec![myctx_wire::DocumentMemberView {
        member: Username::try_new("alice")?,
        role: myctx_types::AclRole::Owner,
        added_at: DEFAULT_TIMESTAMP,
    }];
    page.route_json(format!("**/api/content/records/{document}*"), doc)
        .await?;
    page.route_json(
        format!("**/api/content/records/{document}/relations*"),
        empty_relations_response(document),
    )
    .await?;

    // The unit tests of the routes cover the other old links.
    page.route(format!("**/api/questions/{document}"), |_| async {
        RouteAction::json_status(404, api_error("Not found"))
    })
    .await?;
    page.goto(&env.url(&format!("/?tab=secrets#approval-{document}")))
        .await?;
    page.get_by_text("This question is no longer open.")
        .wait_for()
        .await?;
    page.goto(&env.url(&format!("/?document={document}&view=secret")))
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Link document")))
        .wait_for()
        .await?;

    // The browser keeps no draft of the text, and forgets one from before it was sensitive.
    let key = format!("lc_doc_draft:{ALICE_USER_UUID}:{document}");
    let draft = json!({
        "revision": 1, "title": "Alarm code", "body": "4321", "tags": [],
        "tags_modified": false, "saved_at_ms": 0,
    });
    let _ = page
        .eval_json(&format!("sessionStorage.setItem('{key}', '{draft}')"))
        .await?;
    page.goto(&env.url(&format!("/?document={document}")))
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Edit")))
        .click()
        .await?;
    page.get_by_label("Document Markdown body")
        .fill("The code is 9876.")
        .await?;
    let stored = page
        .eval_json(
            "window.dispatchEvent(new Event('pagehide')) && JSON.stringify({...sessionStorage})",
        )
        .await?
        .to_string();
    assert!(!stored.contains("4321") && !stored.contains("9876"), "{stored}");
    page.close().await
}
