//! The pages for files, the trash, what others share, questions and approvals, and old links to them.
use anyhow::Result;
use myctx_console_api::access::{AgentRecordsView, InactiveAgentView, NewAgentDefaults};
use myctx_console_api::records::{AttachedToView, DeleteDocumentLinkResponse};
use myctx_console_api::search::RecordsResponse;
use myctx_console_tests::fixtures::{
    AGENT_1, ALICE_USER_UUID, DEFAULT_TIMESTAMP, agent_view, api_error, approval_view,
    approvals_response, attached_to, content_file_view, document_detail, document_summary,
    empty_overview, empty_records_response, file_detail, open_question, question_view,
    sensitive_document, signed_in_me, trash_entry, trash_response,
};
use myctx_console_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{AclRole, QuestionUuid, RecordKind, RecordLevel, RecordUuid, Username};
use serde_json::json;

async fn sign_in(page: &Page) -> Result<()> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/content/records?*", empty_records_response())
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
                attached_to(document, "Home insurance"),
                AttachedToView {
                    archived_at: Some(DEFAULT_TIMESTAMP),
                    ..attached_to(RecordUuid::now_v7(), "Claims")
                },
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
    page.get_by_role("button", Some(NameMatch::exact("On these documents")))
        .click()
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Claims")))
        .wait_for()
        .await?;
    // An archived document is marked, and keeps its files until it is restored.
    page.locator(".record-row")
        .get_by_text(NameMatch::exact("Archived"))
        .wait_for()
        .await?;
    let detach = |name: &str| {
        page.get_by_role(
            "button",
            Some(NameMatch::exact(format!("Detach from {name}"))),
        )
    };
    detach("Home insurance").wait_for().await?;
    assert_eq!(detach("Claims").count().await?, 0);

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

/// A name can turn itself around, and a text can have letters that no browser shows.
#[tokio::test]
async fn characters_that_hide_something_are_marked() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let [file, document] = [(); 2].map(|()| RecordUuid::now_v7());
    sign_in(&page).await?;
    page.route_json(
        format!("**/api/content/records/{file}*"),
        file_detail(
            content_file_view(file, "invoice\u{202E}fdp.exe", "application/pdf"),
            "alice",
            Vec::new(),
        )?,
    )
    .await?;
    page.route_json(
        format!("**/api/content/records/{document}*"),
        document_detail(document, "alice", "Trip\u{E0041}", "See\u{E0042} you")?,
    )
    .await?;

    page.goto(&env.url(&format!("/?file={file}"))).await?;
    let name = NameMatch::contains("invoice\u{FFFD}fdp.exe");
    page.get_by_role("heading", Some(name)).wait_for().await?;

    page.goto(&env.url(&format!("/?document={document}")))
        .await?;
    let title = NameMatch::contains("Trip\u{FFFD}");
    page.get_by_role("heading", Some(title)).wait_for().await?;
    page.get_by_text("See\u{FFFD} you").wait_for().await?;
    page.close().await
}

/// An archived file can be detached, but not attached. The link belongs to the document, so a reader of that cannot.
#[tokio::test]
async fn an_archived_file_leaves_a_document_that_the_person_can_change() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let [file, own, read] = [(); 3].map(|()| RecordUuid::now_v7());
    sign_in(&page).await?;
    let mut policy = content_file_view(file, "policy.pdf", "application/pdf");
    policy.archived_at = Some(DEFAULT_TIMESTAMP);
    let documents = vec![
        AttachedToView {
            my_access: AclRole::Write,
            ..attached_to(own, "Home insurance")
        },
        AttachedToView {
            my_access: AclRole::Read,
            ..attached_to(read, "Claims")
        },
    ];
    let mut detail = file_detail(policy, "alice", documents)?;
    detail.archived_at = Some(DEFAULT_TIMESTAMP);
    page.route_json(format!("**/api/content/records/{file}*"), detail)
        .await?;
    let detached = page
        .record_json(
            format!("**/api/content/records/{own}/links"),
            "DELETE",
            DeleteDocumentLinkResponse { deleted: true },
        )
        .await?;

    page.goto(&env.url(&format!("/?file={file}&view=documents")))
        .await?;
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    button("Detach from Home insurance").wait_for().await?;
    assert_eq!(button("Detach from Claims").count().await?, 0);
    assert_eq!(button("Attach to a document").count().await?, 0);
    button("Detach from Home insurance").click().await?;
    // The same question as on the page of the document.
    page.get_by_text("Detach from Home insurance?")
        .wait_for()
        .await?;
    assert!(detached.lock().await.is_empty());
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::exact("Detach")))
        .click()
        .await?;
    page.get_by_text("Detached from Home insurance.")
        .wait_for()
        .await?;
    let sent = detached.lock().await.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["to_id"], json!(file));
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
        "**/api/content/records?*shared_with=*",
        RecordsResponse {
            records: vec![shared],
            ..RecordsResponse::default()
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
        approvals_response(vec![approval_view(
            "Alarm code",
            RecordKind::Document,
            RecordLevel::Read,
        )?]),
    )
    .await?;
    page.route_json("**/api/questions", vec![open_question(&question)])
        .await?;
    page.route_json(
        format!("**/api/questions/{}", question.id),
        question.clone(),
    )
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
    page.get_by_role(
        "heading",
        Some(NameMatch::contains("Research Bot asks for 3 records")),
    )
    .wait_for()
    .await?;
    page.goto(&env.url(&format!("/?tab=agents&agent={AGENT_1}")))
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("is allowed to open (1)")))
        .click()
        .await?;
    page.get_by_role(
        "heading",
        Some(NameMatch::contains("What Research Bot is allowed to open")),
    )
    .wait_for()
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
    doc.members = vec![myctx_console_api::access::DocumentMemberView {
        member: Username::try_new("alice")?,
        role: myctx_types::AclRole::Owner,
        added_at: DEFAULT_TIMESTAMP,
    }];
    page.route_json(format!("**/api/content/records/{document}*"), doc)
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
    page.get_by_role("button", Some(NameMatch::exact("Edit")))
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
    assert!(
        !stored.contains("4321") && !stored.contains("9876"),
        "{stored}"
    );
    page.close().await
}
