use std::sync::Arc;

use anyhow::Result;
use myctx_console_api::access::{
    AccessChangedResponse, AccessRecordView, ChangedRecordView, CirclesListResponse,
    DocumentCircleView, DocumentMemberView, FileLeftOutView, RecordAgentView, RecordReadView,
    RecordReader, RecordRef,
};
use myctx_console_api::records::{AttachedRecordView, ContentDocumentDetailResponse};
use myctx_console_tests::fixtures::{
    AGENT_1, ALICE_USER_UUID, DEFAULT_TIMESTAMP, access_changed, api_error, asks_about, asks_first,
    changed, circle_member_view, circle_view, content_file_view, document_detail, empty_overview,
    empty_relations_response, future_expiry, record_ref, shared_household_doc, signed_in_me,
};
use myctx_console_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{
    AclRole, AgentId, AgentName, CircleAccess, CircleName, RecordKind, RecordLevel, RecordPrefix,
    RecordUuid, Username,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify, watch};

#[tokio::test]
async fn access_panel_merges_circle_inherited_people_and_confirms_circle_unlink() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-000000000931")?;
    let file1 = RecordUuid::parse("01950000-0000-7000-8000-000000000932")?;
    let file2 = RecordUuid::parse("01950000-0000-7000-8000-000000000933")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json(
        "**/api/circles*",
        CirclesListResponse {
            circles: vec![circle_view(
                "family",
                "Household",
                vec![
                    circle_member_view("alice", myctx_types::AclRole::Owner)?,
                    circle_member_view("lee", myctx_types::AclRole::Write)?,
                ],
            )?],
            known_users: vec![
                myctx_types::Username::try_new("alice")?,
                myctx_types::Username::try_new("bob")?,
                myctx_types::Username::try_new("lee")?,
            ],
        },
    )
    .await?;
    page.route_json(
        format!("**/api/content/records/{doc_id}*"),
        shared_household_doc(doc_id, file1, file2)?,
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Shared household")))
        .wait_for()
        .await?;

    // Access panel merges circle-inherited member `lee` and shows Home circle badge + ConfirmModal on unlink.
    page.get_by_role("button", Some(NameMatch::exact("Access and sharing")))
        .click()
        .await?;
    page.locator(".access-panel .row-title")
        .filter_has_text("lee")
        .wait_for()
        .await?;
    page.get_by_text("Via family").first().wait_for().await?;
    page.get_by_text(NameMatch::exact("Home circle"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Unlink")))
        .click()
        .await?;
    page.get_by_role(
        "dialog",
        Some(NameMatch::contains(r#"Unlink circle "family"?"#)),
    )
    .wait_for()
    .await?;
    page.get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;

    page.close().await
}

pub const DOC: &str = "01950000-0000-7000-8000-000000000941";
pub const POLICY: &str = "01950000-0000-7000-8000-000000000942";
pub const CODES: &str = "01950000-0000-7000-8000-000000000943";

/// A document of Alice with an ordinary and a sensitive file.
pub fn insurance() -> Result<ContentDocumentDetailResponse> {
    let mut doc = document_detail(
        RecordUuid::parse(DOC)?,
        "alice",
        "Home insurance",
        "The policy and the codes.",
    )?;
    doc.prefix = RecordPrefix::try_new("house/insurance")?;
    let mut codes = content_file_view(RecordUuid::parse(CODES)?, "codes.pdf", "application/pdf");
    codes.sensitive = true;
    doc.files = vec![
        content_file_view(RecordUuid::parse(POLICY)?, "policy.pdf", "application/pdf"),
        codes,
    ];
    Ok(doc)
}

pub fn files() -> Result<[RecordRef; 2]> {
    Ok([
        record_ref(RecordUuid::parse(POLICY)?, "policy.pdf"),
        RecordRef {
            sensitive: true,
            ..record_ref(RecordUuid::parse(CODES)?, "codes.pdf")
        },
    ])
}

/// The document and one of its files with the revisions that the page shows, as a request names them.
pub fn shown_with(doc: &ContentDocumentDetailResponse, file: &str) -> Value {
    json!({ DOC: doc.revision, file: if file == CODES { 2 } else { 5 } })
}

/// Every record is named once, together with the revision that the page showed.
fn names_what_was_shown(sent: &Value) -> Result<bool> {
    let mut ids: Vec<String> = serde_json::from_value(sent["ids"].clone())?;
    let mut shown: Vec<_> = sent["expected_revisions"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(id, _)| id.clone())
        .collect();
    ids.sort_unstable();
    shown.sort_unstable();
    Ok(ids == shown)
}

/// Both files are owned by the person. The policy is on another document and shared with Dad.
pub fn attached() -> Result<Vec<AttachedRecordView>> {
    let [policy, codes] = files()?;
    let view = |record, revision, also_on, shared_with| AttachedRecordView {
        record,
        revision,
        archived: false,
        also_on,
        shared_with,
    };
    Ok(vec![
        view(codes, 2, Vec::new(), Vec::new()),
        view(
            policy,
            5,
            vec!["Claims".to_string()],
            vec!["dad".to_string()],
        ),
    ])
}

async fn open_access(
    env: &WasmTestEnv,
    page: &Page,
    doc: &ContentDocumentDetailResponse,
) -> Result<()> {
    open_document(env, page, doc, "access").await?;
    page.locator(".access-panel").wait_for().await
}

pub async fn open_document(
    env: &WasmTestEnv,
    page: &Page,
    doc: &ContentDocumentDetailResponse,
    view: &str,
) -> Result<()> {
    let family = circle_view(
        "family",
        "Household",
        vec![circle_member_view("alice", AclRole::Owner)?],
    )?;
    let circles = CirclesListResponse {
        circles: vec![family],
        known_users: vec![Username::try_new("bob")?],
    };
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles*", circles).await?;
    serve_document(page, doc).await?;
    page.goto(&env.url(&format!("/?document={}&view={view}", doc.id)))
        .await?;
    page.locator(".reader-doc-sheet:not(.reader-doc-sheet-loading)")
        .wait_for()
        .await
}

/// The newest route wins, so this also replaces an earlier state of the document.
pub async fn serve_document(page: &Page, doc: &ContentDocumentDetailResponse) -> Result<()> {
    let path = format!("**/api/content/records/{}", doc.id);
    page.route_json(format!("{path}*"), doc).await?;
    page.route_json(
        format!("{path}/relations*"),
        empty_relations_response(doc.id),
    )
    .await?;
    page.route_json(
        format!("{path}/agents"),
        vec![RecordAgentView {
            id: AgentId::try_new(AGENT_1)?,
            name: "Claude".to_string(),
            level: RecordLevel::Read,
            approved: doc.sensitive,
            ends_at: doc.sensitive.then(|| future_expiry(4 * 3600 + 60)),
        }],
    )
    .await
}

const ACCESS: &str = "**/api/content/records/access";

/// The answer after the document was shared, with the files that are not.
fn shared_without(files: impl IntoIterator<Item = RecordRef>) -> RouteAction {
    let left_out = files.into_iter().map(|file| FileLeftOutView {
        file,
        archived_at: None,
        cannot_change: false,
    });
    RouteAction::json(access_changed(left_out.collect()))
}

async fn add_bob(page: &Page) -> Result<()> {
    page.get_by_role(
        "button",
        Some(NameMatch::exact("Select person to share with")),
    )
    .click()
    .await?;
    page.get_by_role("option", Some(NameMatch::contains("bob")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Add")))
        .click()
        .await
}

#[tokio::test]
async fn sharing_a_document_offers_its_files_but_ticks_none() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = insurance()?;
    open_access(&env, &page, &doc).await?;
    let shared = page
        .answer_in_turn(
            ACCESS,
            "POST",
            vec![
                shared_without(files()?),
                shared_without(files()?),
                asks_first(
                    &"a".repeat(64),
                    "Share 2 records with bob, to read",
                    "bob can only read them.",
                    &[],
                ),
                shared_without([]),
            ],
        )
        .await?;

    // The person learns before sharing that the prefix is not private.
    page.get_by_text("also sees its prefix: house/insurance")
        .wait_for()
        .await?;
    add_bob(&page).await?;
    let offer = page.get_by_role(
        "dialog",
        Some(NameMatch::exact("Share its files with bob too?")),
    );
    offer.wait_for().await?;
    assert_eq!(offer.locator("input:checked").count().await?, 0);
    let share = offer.get_by_role("button", Some(NameMatch::exact("Share")));
    assert!(share.is_disabled().await?);
    page.screenshots("access-offer").await?;

    // Closing the question shares nothing.
    offer
        .get_by_role("button", Some(NameMatch::exact("Not now")))
        .click()
        .await?;
    offer.wait_for_detached().await?;
    assert_eq!(shared.lock().await.len(), 1);

    add_bob(&page).await?;
    offer.get_by_label("policy.pdf").check().await?;
    offer.get_by_label("codes.pdf").check().await?;
    share.click().await?;
    // One of them is sensitive, so the server asks about both, in its own words.
    let question = page.get_by_role(
        "dialog",
        Some(NameMatch::exact("Share 2 records with bob, to read?")),
    );
    question
        .get_by_text("bob can only read them.")
        .wait_for()
        .await?;
    question
        .get_by_role("button", Some(NameMatch::exact("Share")))
        .click()
        .await?;
    question.wait_for_detached().await?;
    let sent = shared.lock().await.clone();
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[2]["ids"], json!([POLICY, CODES]));
    assert_eq!(sent[2]["seen"], Value::Null);
    assert_eq!(sent[2]["member"], "bob");
    assert_eq!(sent[2]["role"], "read");
    let mut confirmed = sent[2].clone();
    confirmed["seen"] = json!("a".repeat(64));
    assert_eq!(sent[3], confirmed);
    page.close().await
}

/// No dialog is open during the first call, so the button and a message show how it goes. The dialog then has the words
/// of the server, also when they changed meanwhile.
#[tokio::test]
async fn the_server_asks_before_it_shares() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.files.clear();
    open_access(&env, &page, &doc).await?;
    let question = |seen: &str, can: &str| {
        let lasting = ["You cannot take this away from bob again."];
        let effect = format!("bob can {can}.");
        let title = "Make bob an owner of \"Home insurance\"";
        asks_first(&seen.repeat(64), title, &effect, &lasting)
    };
    let answers = [
        RouteAction::json_status(503, api_error("Try again later.")),
        question("a", "read it"),
        question("b", "read and change it"),
        shared_without([]),
    ];
    let release = Arc::new(Notify::new());
    let sent = Arc::new(Mutex::new(Vec::<Value>::new()));
    let (gate, keep) = (Arc::clone(&release), Arc::clone(&sent));
    page.route(ACCESS, move |req| {
        let (gate, keep, answers) = (Arc::clone(&gate), Arc::clone(&keep), answers.clone());
        async move {
            let Ok(body) = req.post_data_json() else {
                return RouteAction::Abort;
            };
            let mut sent = keep.lock().await;
            let answer = answers.get(sent.len()).cloned();
            sent.push(body);
            if sent.len() == 1 {
                gate.notified().await;
            }
            answer.unwrap_or(RouteAction::Abort)
        }
    })
    .await?;

    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    add_bob(&page).await?;
    let adding = button("Adding...");
    adding.wait_for().await?;
    assert!(adding.is_disabled().await?);
    // No second dialog can open while the answer to this one is on its way.
    assert!(button("Mark as sensitive").is_disabled().await?);
    assert!(button("Delete document").is_disabled().await?);
    release.notify_one();
    page.get_by_text("Try again later.").wait_for().await?;
    let dialog = page.get_by_role(
        "dialog",
        Some(NameMatch::exact("Make bob an owner of \"Home insurance\"?")),
    );
    assert_eq!(dialog.count().await?, 0);

    button("Add").click().await?;
    dialog.get_by_text("bob can read it.").wait_for().await?;
    dialog
        .get_by_text("You cannot take this away from bob again.")
        .wait_for()
        .await?;
    page.screenshots("access-server-asks").await?;
    let share = dialog.get_by_role("button", Some(NameMatch::exact("Share")));
    share.click().await?;
    dialog
        .get_by_text("bob can read and change it.")
        .wait_for()
        .await?;
    page.get_by_text("Something changed in the meantime. Look once more.")
        .wait_for()
        .await?;
    share.click().await?;
    page.get_by_text("Member added.").wait_for().await?;
    dialog.wait_for_detached().await?;
    let seen: Vec<_> = sent
        .lock()
        .await
        .iter()
        .map(|body| body["seen"].clone())
        .collect();
    let expected = [
        Value::Null,
        Value::Null,
        json!("a".repeat(64)),
        json!("b".repeat(64)),
    ];
    assert_eq!(seen, expected);
    page.close().await
}

/// The dialog shows all that the page for a question shows, so the person sees what is different the second time.
#[tokio::test]
async fn a_file_that_became_sensitive_meanwhile_is_not_shared_unseen() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = insurance()?;
    open_access(&env, &page, &doc).await?;
    let [policy, codes] = files()?;
    let asks = |seen: &str, title: &str| {
        let file = ChangedRecordView {
            id: policy.id,
            kind: RecordKind::File,
            title: title.to_string(),
            sensitive: true,
            by_assistant: Some(DEFAULT_TIMESTAMP),
            title_before: Some("policy.pdf".to_string()),
            version: None,
        };
        let left_out = FileLeftOutView {
            file: codes.clone(),
            archived_at: Some(DEFAULT_TIMESTAMP),
            cannot_change: false,
        };
        let effect = "bob can only read it.";
        let question = "Share a file with bob, to read";
        asks_about(
            &[file],
            &[left_out],
            &seen.repeat(64),
            question,
            effect,
            &[],
        )
    };
    let shared = page
        .answer_in_turn(
            ACCESS,
            "POST",
            vec![
                shared_without([record_ref(policy.id, "policy.pdf")]),
                asks("a", "terms.pdf"),
                asks("b", "price.pdf"),
            ],
        )
        .await?;
    add_bob(&page).await?;
    let offer = page.get_by_role(
        "dialog",
        Some(NameMatch::exact("Share its files with bob too?")),
    );
    offer.get_by_label("policy.pdf").check().await?;
    offer
        .get_by_role("button", Some(NameMatch::exact("Share")))
        .click()
        .await?;
    let question = page.get_by_role(
        "dialog",
        Some(NameMatch::exact("Share a file with bob, to read?")),
    );
    question.get_by_text("terms.pdf").first().wait_for().await?;
    let text = question.inner_text().await?;
    [
        "Sensitive",
        "Earlier title: policy.pdf",
        "Last changed by an assistant",
        "bob can only read it.",
        "Attached files that stay as they are",
        "codes.pdf",
        "Archived",
    ]
    .into_iter()
    .for_each(|part| assert!(text.contains(part), "{part} is not in {text}"));
    page.screenshots("access-records").await?;
    question
        .get_by_role("button", Some(NameMatch::exact("Share")))
        .click()
        .await?;
    question.get_by_text("price.pdf").first().wait_for().await?;
    page.get_by_text("Something changed in the meantime. Look once more.")
        .wait_for()
        .await?;
    question
        .get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    question.wait_for_detached().await?;
    let seen: Vec<_> = shared
        .lock()
        .await
        .iter()
        .map(|body| body["seen"].clone())
        .collect();
    assert_eq!(seen, [Value::Null, Value::Null, json!("a".repeat(64))]);
    page.close().await
}

/// The answer after a change that took the record from the person.
fn lost(doc: &ContentDocumentDetailResponse) -> AccessChangedResponse {
    AccessChangedResponse {
        records: vec![AccessRecordView {
            id: doc.id,
            kind: doc.kind,
            title: doc.title.clone(),
            revision: None,
            changed: true,
        }],
        ..AccessChangedResponse::default()
    }
}

/// The server says that the person lost it. The page does not wait for the next load, which fails here.
#[tokio::test]
async fn a_document_that_the_person_left_is_forgotten_at_once() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.members = vec![
        member("alice", AclRole::Owner)?,
        member("dad", AclRole::Owner)?,
    ];
    open_access(&env, &page, &doc).await?;
    page.route_json("**/api/content/records/leave", lost(&doc))
        .await?;
    page.route(format!("**/api/content/records/{DOC}*"), |_| async {
        RouteAction::json_status(503, api_error("Try again later."))
    })
    .await?;
    // The lists and what was open recently change with it.
    let counted = page.watch_request(|url, _| url.path() == "/api/content/overview");
    page.get_by_role("button", Some(NameMatch::exact("Leave")))
        .click()
        .await?;
    page.get_by_text("You have no access to this document any more.")
        .wait_for()
        .await?;
    counted.await?;
    let html = page.locator("body").inner_text().await?;
    assert!(!html.contains("policy"), "{html}");
    page.close().await
}

#[tokio::test]
async fn who_left_the_panel_still_hears_what_came_of_it() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = insurance()?;
    open_access(&env, &page, &doc).await?;
    let release = Arc::new(Notify::new());
    let answers = [
        asks_first(&"a".repeat(64), "Make bob an owner", "bob can do all.", &[]),
        shared_without([]),
    ];
    let number = Arc::new(Mutex::new(0_usize));
    let gate = Arc::clone(&release);
    page.route(ACCESS, move |_| {
        let (gate, number, answers) = (Arc::clone(&gate), Arc::clone(&number), answers.clone());
        async move {
            gate.notified().await;
            let mut number = number.lock().await;
            let answer = answers.get(*number).cloned();
            *number += 1;
            answer.unwrap_or(RouteAction::Abort)
        }
    })
    .await?;
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    let back = page
        .locator("button")
        .filter_has_text("Back to document")
        .first();

    add_bob(&page).await?;
    button("Adding...").wait_for().await?;
    back.click().await?;
    page.locator(".access-panel").wait_for_detached().await?;
    release.notify_one();
    page.get_by_text("Nothing changed, because it needs your confirmation: Make bob an owner.")
        .wait_for()
        .await?;
    assert_eq!(page.get_by_role("dialog", None).count().await?, 0);

    button("Access and sharing").click().await?;
    add_bob(&page).await?;
    button("Adding...").wait_for().await?;
    back.click().await?;
    page.locator(".access-panel").wait_for_detached().await?;
    let path = format!("/api/content/records/{DOC}");
    let loaded = page.watch_request(move |url, _| url.path() == path);
    release.notify_one();
    page.get_by_text("Member added.").wait_for().await?;
    loaded.await?;
    page.close().await
}

#[tokio::test]
async fn ending_the_sharing_of_a_document_asks_about_its_files() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.members.push(DocumentMemberView {
        member: Username::try_new("bob")?,
        role: AclRole::Read,
        added_at: DEFAULT_TIMESTAMP,
    });
    open_access(&env, &page, &doc).await?;
    let [policy, codes] = files()?;
    let scan = record_ref(RecordUuid::now_v7(), "scan.pdf");
    let still = |file, cannot_change: bool| FileLeftOutView {
        file,
        archived_at: cannot_change.then_some(DEFAULT_TIMESTAMP),
        cannot_change,
    };
    let left = access_changed(vec![
        still(scan, true),
        still(codes, false),
        still(policy, false),
    ]);
    let (release, stopped) = (Arc::new(Notify::new()), Arc::new(Mutex::new(Vec::new())));
    let (gate, sent) = (Arc::clone(&release), Arc::clone(&stopped));
    page.route("**/api/content/records/access", move |req| {
        let (gate, sent, left) = (Arc::clone(&gate), Arc::clone(&sent), left.clone());
        async move {
            if req.method != "DELETE" {
                return RouteAction::method_not_allowed(&req.method);
            }
            let number = {
                let mut sent = sent.lock().await;
                sent.push(req.post_data_json().ok());
                sent.len()
            };
            if number == 1 {
                return RouteAction::json(left);
            }
            gate.notified().await;
            RouteAction::json(access_changed(Vec::new()))
        }
    })
    .await?;

    page.get_by_role("button", Some(NameMatch::exact("Remove")))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::contains("Remove")))
        .click()
        .await?;
    let offer = page.get_by_role(
        "dialog",
        Some(NameMatch::exact("Stop sharing its files with bob too?")),
    );
    offer.wait_for().await?;
    // A circle shows the scan too, so taking it away from Bob alone would do nothing.
    let scan = offer.locator("input").first();
    assert!(scan.is_disabled().await?);
    offer
        .get_by_text("Archived. It is not yours, or bob is an owner or sees it through a circle.")
        .wait_for()
        .await?;
    offer.get_by_label("policy.pdf").check().await?;
    offer.get_by_label("codes.pdf").check().await?;
    offer
        .get_by_role("button", Some(NameMatch::exact("Stop sharing")))
        .click()
        .await?;
    // Nobody can change the choice while it runs.
    offer.locator("fieldset:disabled").wait_for().await?;
    release.notify_one();
    offer.wait_for_detached().await?;
    // Taking away needs no confirmation, so a sensitive file is in the same request.
    let sent = stopped.lock().await.clone();
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[1].as_ref().map(|body| &body["ids"]),
        Some(&json!([CODES, POLICY]))
    );
    page.close().await
}

#[tokio::test]
async fn a_document_becomes_sensitive_and_shows_who_opened_it() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    open_access(&env, &page, &doc).await?;
    let mut files = attached()?;
    files.iter_mut().for_each(|file| file.archived = true);
    page.route_json(format!("**/api/content/records/{DOC}/attached"), files)
        .await?;
    page.get_by_role("link", Some(NameMatch::exact("Claude")))
        .wait_for()
        .await?;
    assert_eq!(page.get_by_text("Who opened it").count().await?, 0);

    page.get_by_role("button", Some(NameMatch::exact("Mark as sensitive")))
        .click()
        .await?;
    let dialog = page.get_by_role("dialog", None);
    // The codes are sensitive already. The policy is also on another document, which changes with it.
    dialog
        .get_by_text("Archived. Also on: Claims. Shared with: dad")
        .wait_for()
        .await?;
    assert_eq!(dialog.locator("input").count().await?, 1);
    assert_eq!(dialog.locator("input:checked").count().await?, 0);
    dialog
        .get_by_text("Whoever runs this server can read it.")
        .wait_for()
        .await?;
    let consequences = dialog.get_by_text(
        "Each document or file you mark loses its search aliases for good. All assistant approvals for it end.",
    );
    consequences.wait_for().await?;
    page.screenshots("access-sensitive").await?;
    // Only a file can lose text, so the warning comes with the tick.
    let lost = dialog.get_by_text(
        "The saved text of PDFs and scans is deleted for good, also that of earlier versions.",
    );
    assert_eq!(lost.count().await?, 0);

    doc.sensitive = true;
    doc.revision += 1;
    serve_document(&page, &doc).await?;
    let read = |person: &str, reader, version| -> Result<RecordReadView> {
        Ok(RecordReadView {
            read_at: DEFAULT_TIMESTAMP,
            person: Username::try_new(person)?,
            version,
            reader,
        })
    };
    page.route_json(
        format!("**/api/content/records/{DOC}/reads"),
        vec![
            read(
                "alice",
                RecordReader::Agent(AgentName::try_new("Claude")?),
                Some(1),
            )?,
            read("dad", RecordReader::Console, Some(1))?,
            read("dad", RecordReader::UnidentifiedApp, None)?,
        ],
    )
    .await?;
    let saved = page
        .record_json(
            "**/api/content/records/sensitive",
            "PUT",
            changed(doc.id, doc.revision + 1),
        )
        .await?;
    dialog.get_by_label("policy.pdf").check().await?;
    lost.wait_for().await?;
    consequences.wait_for().await?;
    page.eval_json(&format!(
        "['{DOC}', '{POLICY}', '{CODES}'].forEach(id => sessionStorage.setItem(`lc_doc_draft:{ALICE_USER_UUID}:${{id}}`, 'text'))"
    ))
    .await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Mark as sensitive")))
        .click()
        .await?;
    let reads = page.get_by_role("region", Some(NameMatch::exact("Who opened it")));
    reads.get_by_text("Assistant Claude").wait_for().await?;
    reads
        .get_by_text("An app that could not be identified")
        .wait_for()
        .await?;
    page.get_by_text("have to ask you before they read it")
        .wait_for()
        .await?;
    page.screenshots("access-reads").await?;
    // The server is asked before a document stops being sensitive, and nothing else begins meanwhile.
    let release = hold(&page, "**/api/content/records/sensitive").await?;
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    button("Mark as not sensitive").click().await?;
    button("Checking...").wait_for().await?;
    assert!(button("Delete document").is_disabled().await?);
    release.send_replace(true);
    let sent = saved.lock().await.clone();
    assert_eq!(sent[0]["sensitive"], true);
    // The server saw the document before the answer above changed it.
    doc.revision -= 1;
    assert_eq!(sent[0]["expected_revisions"], shown_with(&doc, POLICY));
    // The browser forgets the text of all that became sensitive, also of the ticked file.
    let kept = page
        .eval_json("Object.keys(sessionStorage).filter(key => key.startsWith('lc_doc_draft:'))")
        .await?;
    assert_eq!(
        kept,
        json!([format!("lc_doc_draft:{ALICE_USER_UUID}:{CODES}")])
    );
    page.close().await
}

/// Bob can change the document, but owns neither it nor its files.
#[tokio::test]
async fn a_person_who_is_not_an_owner_learns_nothing_more() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.my_access = AclRole::Write;
    doc.sensitive = true;
    // The server leaves out the files that he cannot see.
    doc.files.clear();
    open_access(&env, &page, &doc).await?;
    page.get_by_text("Assistants see its title")
        .wait_for()
        .await?;

    let panel = page.locator(".access-panel").inner_text().await?;
    [
        "Who opened it",
        "Mark as",
        "prefix",
        "policy.pdf",
        "codes.pdf",
        "Add",
    ]
    .into_iter()
    .for_each(|hidden| assert!(!panel.contains(hidden), "{hidden} in {panel}"));
    page.close().await
}

fn member(name: &str, role: AclRole) -> Result<DocumentMemberView> {
    Ok(DocumentMemberView {
        member: Username::try_new(name)?,
        role,
        added_at: DEFAULT_TIMESTAMP,
    })
}

/// Asks with this title first, and gives the other answer when the person confirmed it. Another method fails.
async fn asks_once(
    page: &Page,
    (method, path): (&'static str, &str),
    title: &'static str,
    done: AccessChangedResponse,
) -> Result<Arc<Mutex<Vec<Value>>>> {
    let sent = Arc::new(Mutex::new(Vec::<Value>::new()));
    let keep = Arc::clone(&sent);
    page.route(path, move |req| {
        let (keep, done) = (Arc::clone(&keep), done.clone());
        async move {
            let Some(body) = req.post_data_json().ok().filter(|_| req.method == method) else {
                return RouteAction::Abort;
            };
            let first = body["seen"].is_null();
            keep.lock().await.push(body);
            if first {
                asks_first(&"a".repeat(64), title, "You can no longer change it.", &[])
            } else {
                RouteAction::json(done)
            }
        }
    })
    .await?;
    Ok(sent)
}

/// The page gets the document only after the test says so.
async fn serve_slowly(page: &Page, doc: &ContentDocumentDetailResponse) -> Result<Arc<Notify>> {
    let release = Arc::new(Notify::new());
    let (gate, answer) = (Arc::clone(&release), RouteAction::json(doc));
    page.route(format!("**/api/content/records/{}?*", doc.id), move |_| {
        let (gate, answer) = (Arc::clone(&gate), answer.clone());
        async move {
            gate.notified().await;
            answer
        }
    })
    .await?;
    Ok(release)
}

/// Keep the answers of the routes that are there already until the test sends `true`.
pub async fn hold(page: &Page, pattern: &str) -> Result<watch::Sender<bool>> {
    let (release, held) = watch::channel(false);
    page.route(pattern, move |_| {
        let mut held = held.clone();
        async move {
            drop(held.wait_for(|&released| released).await);
            RouteAction::Continue
        }
    })
    .await?;
    Ok(release)
}

pub async fn has_focus(page: &Page, label: &str) -> Result<()> {
    page.wait_for_function(
        &format!(
            "() => [document.activeElement].some((el) =>
                (el.getAttribute('aria-label') ?? el.textContent).trim() === '{label}')"
        ),
        std::time::Duration::from_millis(20),
        None,
    )
    .await?;
    Ok(())
}

/// Alice owns the circle, but not what Bob put in. She also has it directly, and keeps it through the circle.
#[tokio::test]
async fn an_owner_of_a_circle_leaves_a_record_and_takes_it_out() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.files.clear();
    doc.my_access = AclRole::Read;
    doc.members = vec![
        member("bob", AclRole::Owner)?,
        member("alice", AclRole::Read)?,
    ];
    let link = |circle: &str| {
        anyhow::Ok(DocumentCircleView {
            circle: CircleName::try_new(circle)?,
            access: CircleAccess::Read,
            added_at: DEFAULT_TIMESTAMP,
        })
    };
    // Alice is not in the other one.
    doc.circles = vec![link("family")?, link("office")?];
    open_access(&env, &page, &doc).await?;
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    let unlink = button("Unlink");
    unlink.wait_for().await?;
    assert_eq!(unlink.count().await?, 1);
    assert_eq!(button("Access cap for circle family").count().await?, 0);

    let title = "Give up your own access to \"Home insurance\"";
    let leave = ("POST", "**/api/content/records/leave");
    asks_once(&page, leave, title, access_changed(Vec::new())).await?;
    doc.members.truncate(1);
    let release = serve_slowly(&page, &doc).await?;
    button("Leave").click().await?;
    let dialog = page.get_by_role("dialog", None);
    dialog
        .get_by_role("button", Some(NameMatch::exact("Leave")))
        .click()
        .await?;
    page.get_by_text("You left.").wait_for().await?;
    dialog.wait_for_detached().await?;
    // The focus is back on the button, which goes when the page knows that she left.
    has_focus(&page, "Leave").await?;
    release.notify_one();
    button("Leave").wait_for_detached().await?;
    has_focus(&page, "People with access").await?;

    // The server asks, so there is only one dialog.
    let title = "Take \"Home insurance\" out of the circle family";
    let sent = asks_once(&page, ("DELETE", ACCESS), title, lost(&doc)).await?;
    let release = hold(&page, ACCESS).await?;
    unlink.click().await?;
    button("Checking...").wait_for().await?;
    release.send_replace(true);
    let dialog = page.get_by_role(
        "dialog",
        Some(NameMatch::contains("out of the circle family")),
    );
    dialog
        .get_by_role("button", Some(NameMatch::exact("Stop sharing")))
        .click()
        .await?;
    page.get_by_text("You have no access to this document any more.")
        .wait_for()
        .await?;
    let sent = sent.lock().await;
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[1]["circle"], json!("family"));
    page.close().await
}

/// Bob shared it with Alice, who does not need it.
#[tokio::test]
async fn a_reader_leaves_after_the_dialog() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.files.clear();
    doc.my_access = AclRole::Read;
    doc.members = vec![
        member("bob", AclRole::Owner)?,
        member("alice", AclRole::Read)?,
    ];
    open_access(&env, &page, &doc).await?;
    let title = "Give up your own access to \"Home insurance\"";
    let sent = asks_once(
        &page,
        ("POST", "**/api/content/records/leave"),
        title,
        lost(&doc),
    )
    .await?;
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    assert_eq!(button("Remove").count().await?, 0);
    assert_eq!(button("Access role for alice").count().await?, 0);
    button("Leave").click().await?;
    let dialog = page.get_by_role(
        "dialog",
        Some(NameMatch::contains("Give up your own access")),
    );
    dialog
        .get_by_role("button", Some(NameMatch::exact("Leave")))
        .click()
        .await?;
    page.get_by_text("You left.").wait_for().await?;
    page.get_by_text("You have no access to this document any more.")
        .wait_for()
        .await?;
    let sent = sent.lock().await;
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[1]["ids"], json!([DOC]));
    assert_eq!(sent[1]["seen"], json!("a".repeat(64)));
    page.close().await
}

#[tokio::test]
async fn an_owner_steps_down_only_beside_another_owner() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.files.clear();
    doc.members = vec![
        member("alice", AclRole::Owner)?,
        member("bob", AclRole::Write)?,
    ];
    open_access(&env, &page, &doc).await?;
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    let alone = page.get_by_text("make somebody else an owner first");
    alone.wait_for().await?;
    button("Access role for bob").wait_for().await?;
    assert_eq!(button("Leave").count().await?, 0);
    assert_eq!(button("Access role for alice").count().await?, 0);

    doc.members = vec![
        member("alice", AclRole::Owner)?,
        member("bob", AclRole::Owner)?,
    ];
    serve_document(&page, &doc).await?;
    let title = "Change your own role for \"Home insurance\" from owner to write";
    let sent = asks_once(&page, ("PUT", ACCESS), title, access_changed(Vec::new())).await?;
    page.reload().await?;
    button("Access role for alice").click().await?;
    assert_eq!(alone.count().await?, 0);
    assert_eq!(button("Access role for bob").count().await?, 0);
    button("Leave").wait_for().await?;
    page.get_by_role("option", Some(NameMatch::contains("write")))
        .click()
        .await?;
    let dialog = page.get_by_role("dialog", Some(NameMatch::contains("Change your own role")));
    dialog.wait_for().await?;
    // The page then shows what Alice still can do.
    doc.my_access = AclRole::Write;
    doc.members[0].role = AclRole::Write;
    let release = serve_slowly(&page, &doc).await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Change role")))
        .click()
        .await?;
    page.get_by_text("Updated member role.").wait_for().await?;
    // The focus is back on the menu, which goes when the page knows the new role.
    has_focus(&page, "Access role for alice").await?;
    release.notify_one();
    button("Access role for alice").wait_for_detached().await?;
    has_focus(&page, "People with access").await?;
    button("Leave").wait_for().await?;
    let sent = sent.lock().await;
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(
        (&sent[1]["member"], &sent[1]["role"]),
        (&json!("alice"), &json!("write"))
    );
    assert_eq!(sent[1]["seen"], json!("a".repeat(64)));
    drop(sent);
    page.screenshots("access-joint-owner").await?;
    page.close().await
}

/// Archiving takes nothing from anybody, so its owner can still end that. Only new people need a restore.
#[tokio::test]
async fn an_archived_document_keeps_its_shares_until_they_end() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = shared_household_doc(
        RecordUuid::parse(DOC)?,
        RecordUuid::parse(POLICY)?,
        RecordUuid::parse(CODES)?,
    )?;
    doc.sensitive = false;
    doc.archived_at = Some(DEFAULT_TIMESTAMP);
    open_access(&env, &page, &doc).await?;
    page.get_by_text("Restore this document to move it or share it with somebody new.")
        .wait_for()
        .await?;
    for name in [
        "Access role for bob",
        "Remove",
        "Access cap for circle family",
        "Unlink",
        "Mark as sensitive",
    ] {
        page.get_by_role("button", Some(NameMatch::exact(name)))
            .wait_for()
            .await?;
    }
    for name in ["Move", "Add", "Select circle to link"] {
        let button = page.get_by_role("button", Some(NameMatch::exact(name)));
        assert_eq!(button.count().await?, 0, "{name}");
    }
    page.screenshots("access-archived").await?;

    let removed = page
        .record_json(ACCESS, "DELETE", access_changed(Vec::new()))
        .await?;
    page.route_json(
        format!("**/api/content/records/{DOC}/attached"),
        Vec::<AttachedRecordView>::new(),
    )
    .await?;
    let marked = page
        .record_json(
            "**/api/content/records/sensitive",
            "PUT",
            changed(doc.id, doc.revision + 1),
        )
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Mark as sensitive")))
        .click()
        .await?;
    let dialog = page.get_by_role("dialog", None);
    dialog
        .get_by_role("button", Some(NameMatch::exact("Mark as sensitive")))
        .click()
        .await?;
    dialog.wait_for_detached().await?;
    let sent = marked.lock().await.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["sensitive"], true);
    page.get_by_role("button", Some(NameMatch::exact("Remove")))
        .click()
        .await?;
    dialog
        .get_by_role("button", Some(NameMatch::contains("Remove")))
        .click()
        .await?;
    dialog.wait_for_detached().await?;
    assert_eq!(removed.lock().await.len(), 1);
    page.close().await
}

#[tokio::test]
async fn moving_a_document_takes_only_the_ticked_files() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = insurance()?;
    open_access(&env, &page, &doc).await?;
    page.route_json(
        format!("**/api/content/records/{DOC}/attached"),
        attached()?,
    )
    .await?;
    let moved = page
        .answer_in_turn(
            "**/api/content/records/space",
            "PUT",
            vec![
                asks_first(
                    &"a".repeat(64),
                    "Move 2 records from alice to family",
                    "lee can read and change them.",
                    &[],
                ),
                shared_without([]),
            ],
        )
        .await?;
    page.get_by_role("combobox", Some(NameMatch::exact("Move to space")))
        .or(&page.get_by_role("button", Some(NameMatch::exact("Move to space"))))
        .click()
        .await?;
    page.get_by_role("option", Some(NameMatch::contains("family")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Move")))
        .click()
        .await?;
    let dialog = page.get_by_role("dialog", None);
    // Only with the keyboard from here on.
    dialog.get_by_label("codes.pdf").press("Space").await?;
    page.screenshots("access-move").await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Move")))
        .press("Enter")
        .await?;
    // The codes are sensitive, so the server asks.
    let question = page.get_by_role(
        "dialog",
        Some(NameMatch::exact("Move 2 records from alice to family?")),
    );
    question.wait_for().await?;
    // The first dialog gives the focus back in the next frame, but not over the second one.
    let focused = page
        .eval_json(
            "new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => \
             done(document.activeElement.closest('[role=dialog]')?.innerText ?? ''))))",
        )
        .await?;
    assert!(focused.to_string().contains("Move 2 records"), "{focused}");
    question
        .get_by_role("button", Some(NameMatch::exact("Move")))
        .press("Enter")
        .await?;
    page.get_by_text("Moved document to new space.")
        .wait_for()
        .await?;
    let sent = moved.lock().await.clone();
    assert_eq!(sent[0]["expected_revisions"], shown_with(&doc, CODES));
    assert!(names_what_was_shown(&sent[0])?);
    let mut confirmed = sent[0].clone();
    confirmed["seen"] = json!("a".repeat(64));
    assert_eq!(sent[1..], [confirmed]);
    page.close().await
}

/// The server takes at most 100 records in one request, and one action is one request.
#[tokio::test]
async fn nobody_can_tick_more_files_than_one_request_takes() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = insurance()?;
    open_access(&env, &page, &doc).await?;
    let many: Vec<_> = (0..101)
        .map(|number| record_ref(RecordUuid::now_v7(), format!("scan-{number}.pdf")))
        .collect();
    let answers = vec![shared_without(many.clone()), shared_without([])];
    let shared = page.answer_in_turn(ACCESS, "POST", answers).await?;
    add_bob(&page).await?;
    let offer = page.get_by_role(
        "dialog",
        Some(NameMatch::exact("Share its files with bob too?")),
    );
    offer
        .get_by_text("You can tick up to 100 at once.")
        .wait_for()
        .await?;
    offer
        .get_by_role("button", Some(NameMatch::exact("The first 100 or none")))
        .click()
        .await?;
    let full = offer.get_by_role("status", None);
    assert_eq!(
        full.text_content().await?.trim(),
        "100 ticked. Untick one to pick another."
    );
    let last = offer.get_by_label("scan-100.pdf");
    assert!(last.is_disabled().await?);
    offer.get_by_label("scan-7.pdf").click().await?;
    assert_eq!(full.text_content().await?.trim(), "");
    last.check().await?;
    offer
        .get_by_role("button", Some(NameMatch::exact("Share")))
        .click()
        .await?;
    offer.wait_for_detached().await?;
    let sent = shared.lock().await.clone();
    let ids: Vec<_> = many
        .iter()
        .filter(|file| file.title != "scan-7.pdf")
        .map(|file| file.id)
        .collect();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1]["ids"], json!(ids));
    assert_eq!(sent[1]["member"], "bob");

    // Moving names the document in the same request, so one file fewer.
    let files: Vec<_> = many
        .iter()
        .map(|file| AttachedRecordView {
            record: file.clone(),
            revision: 3,
            archived: false,
            also_on: Vec::new(),
            shared_with: Vec::new(),
        })
        .collect();
    page.route_json(format!("**/api/content/records/{DOC}/attached"), files)
        .await?;
    let moved = page
        .record_json(
            "**/api/content/records/space",
            "PUT",
            access_changed(Vec::new()),
        )
        .await?;
    page.get_by_role("combobox", Some(NameMatch::exact("Move to space")))
        .or(&page.get_by_role("button", Some(NameMatch::exact("Move to space"))))
        .click()
        .await?;
    page.get_by_role("option", Some(NameMatch::contains("family")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Move")))
        .click()
        .await?;
    let dialog = page.get_by_role("dialog", None);
    dialog
        .get_by_role("button", Some(NameMatch::exact("The first 99 or none")))
        .click()
        .await?;
    dialog
        .get_by_text("You can tick up to 99 at once.")
        .wait_for()
        .await?;
    page.screenshots("access-move-many").await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Move")))
        .click()
        .await?;
    page.get_by_text("Moved document to new space.")
        .wait_for()
        .await?;
    let sent = moved.lock().await.clone();
    assert_eq!(sent.len(), 1);
    let expected: serde_json::Map<_, _> = many[..99]
        .iter()
        .map(|file| (file.id.to_string(), json!(3)))
        .chain([(doc.id.to_string(), json!(doc.revision))])
        .collect();
    assert!(names_what_was_shown(&sent[0])?);
    assert_eq!(sent[0]["expected_revisions"], json!(expected));
    page.close().await
}

/// Without the list of circles and people, the person types the names.
#[tokio::test]
async fn an_owner_changes_a_circle_and_shares_with_typed_names() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = shared_household_doc(
        RecordUuid::parse(DOC)?,
        RecordUuid::parse(POLICY)?,
        RecordUuid::parse(CODES)?,
    )?;
    open_access(&env, &page, &doc).await?;
    let sent = Arc::new(Mutex::new(Vec::new()));
    let keep = Arc::clone(&sent);
    page.route(ACCESS, move |req| {
        let keep = Arc::clone(&keep);
        async move {
            let Ok(body) = req.post_data_json() else {
                return RouteAction::Abort;
            };
            let what = ["member", "circle", "role"].map(|key| body[key].clone());
            keep.lock().await.push((req.method, what));
            RouteAction::json(access_changed(Vec::new()))
        }
    })
    .await?;
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));

    button("Access cap for circle family").click().await?;
    page.get_by_role("option", Some(NameMatch::contains("Read-only cap")))
        .click()
        .await?;
    page.get_by_text("Updated circle access.")
        .wait_for()
        .await?;
    button("Unlink").click().await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::exact("Unlink")))
        .click()
        .await?;
    page.get_by_text("Unlinked circle.").wait_for().await?;

    page.route("**/api/circles*", |_| async {
        RouteAction::json_status(503, api_error("Not now."))
    })
    .await?;
    page.reload().await?;
    page.get_by_text("Could not load circles. People with access through circles may be missing.")
        .wait_for()
        .await?;
    page.get_by_label("Username to add").fill("dave").await?;
    button("Add").click().await?;
    page.get_by_text("Member added.").wait_for().await?;
    page.get_by_label("Circle name to link")
        .fill("cabin")
        .await?;
    button("Link").click().await?;
    page.get_by_text("Circle linked.").wait_for().await?;

    let call = |method: &str, member: Value, circle: Value, role: Value| {
        (method.to_string(), [member, circle, role])
    };
    assert_eq!(
        *sent.lock().await,
        [
            call("PUT", Value::Null, json!("family"), json!("read")),
            call("DELETE", Value::Null, json!("family"), Value::Null),
            call("POST", json!("dave"), Value::Null, json!("read")),
            call("POST", Value::Null, json!("cabin"), json!("write")),
        ]
    );
    page.close().await
}
