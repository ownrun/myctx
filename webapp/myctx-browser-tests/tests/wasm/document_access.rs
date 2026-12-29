use std::sync::Arc;

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    AGENT_1, DEFAULT_TIMESTAMP, api_error_with_code, changed, circle_member_view, circle_view,
    content_file_view, document_detail, empty_overview, empty_relations_response, future_expiry,
    record_ref, shared_household_doc, signed_in_me,
};
use myctx_browser_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_console_api::OkResponse;
use myctx_console_api::access::{
    CirclesListResponse, DocumentAclMutationResponse, DocumentMemberView, RecordAgentView,
    RecordReadView, RecordReader, RecordRef, UnsharedFileView, UnsharedFilesResponse,
};
use myctx_console_api::records::{AttachedRecordView, ContentDocumentDetailResponse};
use myctx_types::{AclRole, AgentId, AgentName, RecordLevel, RecordPrefix, RecordUuid, Username};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify};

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

fn shared_with(
    doc: &ContentDocumentDetailResponse,
    files_not_shared: Vec<RecordRef>,
) -> DocumentAclMutationResponse {
    DocumentAclMutationResponse {
        record_id: doc.id,
        revision: Some(doc.revision),
        my_access: Some(AclRole::Owner),
        members: doc.members.clone(),
        circles: doc.circles.clone(),
        sensitive: doc.sensitive,
        files_not_shared,
    }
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
    page.record_json_status(
        format!("**/api/content/records/{DOC}/members"),
        "POST",
        201,
        shared_with(&doc, files()?.to_vec()),
    )
    .await?;
    let shared = page
        .record_json(
            "**/api/content/records/access",
            "POST",
            OkResponse { ok: true },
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
    assert_eq!(shared.lock().await.len(), 0);

    add_bob(&page).await?;
    offer.get_by_label("policy.pdf").check().await?;
    offer.get_by_label("codes.pdf").check().await?;
    share.click().await?;
    offer.wait_for_detached().await?;
    let sent = shared.lock().await.clone();
    assert_eq!(sent.len(), 2);
    // Alice agreed to share a sensitive file only where the question called it sensitive.
    assert_eq!(sent[0]["ids"], json!([POLICY]));
    assert_eq!(sent[0]["confirm_share_sensitive"], Value::Null);
    assert_eq!(sent[1]["ids"], json!([CODES]));
    assert_eq!(sent[1]["confirm_share_sensitive"], true);
    assert_eq!(sent[0]["member"], "bob");
    assert_eq!(sent[0]["role"], "read");
    page.close().await
}

#[tokio::test]
async fn a_file_that_became_sensitive_meanwhile_is_not_shared() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = insurance()?;
    open_access(&env, &page, &doc).await?;
    let [policy, _] = files()?;
    page.record_json_status(
        format!("**/api/content/records/{DOC}/members"),
        "POST",
        201,
        shared_with(&doc, vec![policy]),
    )
    .await?;
    page.route("**/api/content/records/access", |_| async {
        let code = "sensitive_share_confirmation_required";
        RouteAction::json_status(409, api_error_with_code("It is sensitive.", code))
    })
    .await?;
    add_bob(&page).await?;
    let offer = page.get_by_role("dialog", None);
    offer.get_by_label("policy.pdf").check().await?;
    offer
        .get_by_role("button", Some(NameMatch::exact("Share")))
        .click()
        .await?;
    page.get_by_text("A file became sensitive in the meantime, so it was not shared.")
        .wait_for()
        .await?;
    offer.wait_for_detached().await?;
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
    page.record_json(
        format!("**/api/content/records/{DOC}/members/bob"),
        "DELETE",
        shared_with(&doc, Vec::new()),
    )
    .await?;
    let [policy, codes] = files()?;
    let scan = record_ref(RecordUuid::now_v7(), "scan.pdf");
    let still = |file, can_stop: bool| UnsharedFileView {
        file,
        archived_at: (!can_stop).then_some(DEFAULT_TIMESTAMP),
        shared: true,
        can_stop,
    };
    page.route_json(
        format!("**/api/content/records/{DOC}/unshared-files*"),
        UnsharedFilesResponse {
            files: vec![still(scan, false), still(codes, true), still(policy, true)],
        },
    )
    .await?;
    let (release, stopped) = (Arc::new(Notify::new()), Arc::new(Mutex::new(Vec::new())));
    let (gate, sent) = (Arc::clone(&release), Arc::clone(&stopped));
    page.route("**/api/content/records/access", move |req| {
        let (gate, sent) = (Arc::clone(&gate), Arc::clone(&sent));
        async move {
            sent.lock().await.push(req.post_data_json().ok());
            gate.notified().await;
            RouteAction::json(OkResponse { ok: true })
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
        .get_by_text("Archived. bob is an owner, or sees it through a circle.")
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
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].as_ref().map(|body| &body["ids"]),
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
    let sent = saved.lock().await.clone();
    assert_eq!(sent[0]["sensitive"], true);
    // The server saw the document before the answer above changed it.
    doc.revision -= 1;
    assert_eq!(sent[0]["expected_revisions"], shown_with(&doc, POLICY));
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
        .record_json(
            format!("**/api/content/records/{DOC}/members/bob"),
            "DELETE",
            shared_with(&doc, Vec::new()),
        )
        .await?;
    page.route_json(
        format!("**/api/content/records/{DOC}/unshared-files*"),
        UnsharedFilesResponse { files: Vec::new() },
    )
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
        .record_json(
            "**/api/content/records/space",
            "PUT",
            changed(doc.id, doc.revision + 1),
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
    dialog.get_by_label("codes.pdf").check().await?;
    page.screenshots("access-move").await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Move")))
        .click()
        .await?;
    page.get_by_text("Moved document to new space.")
        .wait_for()
        .await?;
    let sent = moved.lock().await.clone();
    assert_eq!(sent[0]["expected_revisions"], shown_with(&doc, CODES));
    assert!(names_what_was_shown(&sent[0])?);
    // The codes are sensitive, and the dialog said so.
    assert_eq!(sent[0]["confirm_share_sensitive"], true);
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
    page.record_json_status(
        format!("**/api/content/records/{DOC}/members"),
        "POST",
        201,
        shared_with(&doc, many.clone()),
    )
    .await?;
    let shared = page
        .record_json(
            "**/api/content/records/access",
            "POST",
            OkResponse { ok: true },
        )
        .await?;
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
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["ids"], json!(ids));
    assert_eq!(sent[0]["member"], "bob");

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
            changed(doc.id, doc.revision + 1),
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
