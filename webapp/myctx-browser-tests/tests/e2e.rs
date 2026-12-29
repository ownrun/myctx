//! Test the embedded console against the real server and PostgreSQL.

use anyhow::{Context, Result};
use axum::http::StatusCode;
use myctx_api_tests::with_server;
use myctx_console_tests::{FilePayload, Locator, NameMatch, Page, PageGuard, WasmTestEnv};
use myctx_test_support::fixtures::{NewFile, TestServer, json_str, shown};
use myctx_types::UserId;
use serde_json::{Value, json};

const TITLE: &str = "Kitchen filter test";
const EDIT: &str = "Order a replacement cartridge before the camping trip.";
const FILENAME: &str = "camping-list.txt";
const CONTENTS: &str = "Water filter and tent";

fn exact_button(page: &Page, name: &str) -> Locator {
    page.get_by_role("button", Some(NameMatch::exact(name)))
}

// The API tests cover the sign-in exchange, so start from a session in the database.
async fn sign_in(env: &TestServer, user_id: UserId, subject: &str) -> Result<PageGuard> {
    // This also fails with build instructions if the console bundle is missing.
    let page = WasmTestEnv::shared().await?.new_page().await?;
    let cookie = env.web_cookie(user_id, subject).await?;
    page.add_init_script(&format!("document.cookie = '{cookie}'"))
        .await?;
    page.goto(&env.base_url).await?;
    page.get_by_role(
        "complementary",
        Some(NameMatch::exact("Primary navigation")),
    )
    .wait_for()
    .await?;
    Ok(page)
}

async fn search_docs(page: &Page) -> Result<Value> {
    page.keyboard().press("Control+k").await?;
    let wait_resp = page.watch_response(|url, _| {
        url.path() == "/api/content/records"
            && url.query_pairs().any(|(k, v)| k == "query" && v == TITLE)
    });
    page.get_by_role(
        "combobox",
        Some(NameMatch::contains("Search all spaces or jump to view")),
    )
    .fill(TITLE)
    .await?;
    let response = wait_resp.await?;
    assert_eq!(response.status, 200);
    response.json()
}

async fn open_document(page: &Page) -> Result<()> {
    search_docs(page).await?;
    page.get_by_role("option", None)
        .filter_has_text(TITLE)
        .first()
        .click()
        .await?;
    page.get_by_role("heading", Some(NameMatch::exact(TITLE)))
        .wait_for()
        .await?;
    Ok(())
}

#[tokio::test]
async fn alice_edits_and_attaches_a_file_then_grants_bob_read_access() -> Result<()> {
    with_server(edit_attach_and_share).await
}

async fn edit_attach_and_share(env: &TestServer) -> Result<()> {
    let note = json!({"title": TITLE, "text": "Check the filter.", "reason": "test"});
    let saved = env.tool_ok(&env.alice_jwt()?, "save_record", note).await?;
    env.add_document(env.alice_id, &env.alice_space, "Packing list", false)
        .await?;
    // Search and direct reads use separate access rules, so check both.
    let path = format!("/api/content/records/{}", json_str(&saved, "id")?);
    let bob_web = env.bob_web().await?;
    bob_web.get_status(&path, StatusCode::NOT_FOUND).await?;

    let alice = sign_in(env, env.alice_id, "rauthy-sub-alice").await?;
    let bob = sign_in(env, env.bob_id, "rauthy-sub-bob").await?;
    assert_eq!(search_docs(&bob).await?["records"], json!([]));
    bob.keyboard().press("Escape").await?;

    open_document(&alice).await?;
    exact_button(&alice, "Edit").click().await?;
    alice
        .get_by_label("Document Markdown body")
        .fill(EDIT)
        .await?;
    exact_button(&alice, "Done").click().await?;
    alice
        .get_by_text(NameMatch::exact(EDIT))
        .first()
        .wait_for()
        .await?;

    exact_button(&alice, "Attached files").click().await?;
    alice
        .get_by_label("Choose file to attach")
        .set_input_files(&[FilePayload::new(
            FILENAME,
            "text/plain",
            CONTENTS.as_bytes().to_vec(),
        )])
        .await?;
    exact_button(&alice, "Confirm upload").click().await?;
    alice
        .get_by_role(
            "link",
            Some(NameMatch::contains(format!("Download {FILENAME}"))),
        )
        .wait_for()
        .await?;

    exact_button(&alice, "Access and sharing").click().await?;
    let people = alice.get_by_role("region", Some(NameMatch::contains("People with access")));
    // A text input stands in for the picker until the user list loads.
    people
        .get_by_label("Select person to share with")
        .click()
        .await?;
    alice
        .get_by_role("option", Some(NameMatch::contains(&env.bob_role)))
        .click()
        .await?;
    people
        .get_by_role("button", Some(NameMatch::exact("Add")))
        .click()
        .await?;
    people
        .get_by_label(format!("Access role for {}", env.bob_role))
        .wait_for()
        .await?;

    // The file keeps its own access until Alice shares it too. The question ticks nothing for her.
    let title = format!("Share its files with {} too?", env.bob_role);
    let offer = alice.get_by_role("dialog", Some(NameMatch::exact(title)));
    offer.wait_for().await?;
    assert_eq!(bob_web.get_json(&path).await?["files"], json!([]));
    offer.get_by_label(FILENAME).check().await?;
    offer
        .get_by_role("button", Some(NameMatch::exact("Share")))
        .click()
        .await?;
    offer.wait_for_detached().await?;

    open_document(&bob).await?;
    bob.get_by_text(NameMatch::exact(EDIT))
        .first()
        .wait_for()
        .await?;
    assert_eq!(exact_button(&bob, "Edit").count().await?, 0);
    exact_button(&bob, "Attached files").click().await?;

    let download_fut = bob.watch_download();
    let dl_link = bob.get_by_role(
        "link",
        Some(NameMatch::contains(format!("Download {FILENAME}"))),
    );
    let click_fut = dl_link.click();
    let (download, click_res) = tokio::join!(download_fut, click_fut);
    click_res?;
    let download = download?;
    assert_eq!(download.read_to_string().await?, CONTENTS);

    // Alice deletes the document with its file, and Bob has neither.
    let file = json_str(&bob_web.get_json(&path).await?["files"][0], "id")?.to_string();
    exact_button(&alice, "Delete document").click().await?;
    let delete = alice.get_by_role("dialog", None);
    delete
        .get_by_text(NameMatch::contains(format!(
            "Shared with: {}",
            env.bob_role
        )))
        .wait_for()
        .await?;
    delete.get_by_label(FILENAME).check().await?;
    delete
        .get_by_role("button", Some(NameMatch::exact("Delete")))
        .click()
        .await?;
    // With the file it is another change, so the server asks about both.
    alice
        .get_by_role("dialog", Some(NameMatch::exact("Delete 2 records?")))
        .get_by_role("button", Some(NameMatch::exact("Delete")))
        .click()
        .await?;
    alice
        .get_by_text(NameMatch::contains("Moved to the trash."))
        .wait_for()
        .await?;
    // The list no longer counts it: no "Showing 1 of 2" under the list.
    alice.get_by_text("Packing list").first().wait_for().await?;
    alice
        .locator(".collection-footer")
        .wait_for_detached()
        .await?;
    bob_web.get_status(&path, StatusCode::NOT_FOUND).await?;
    bob_web
        .get_status(
            &format!("/api/content/records/{file}"),
            StatusCode::NOT_FOUND,
        )
        .await?;

    alice.close().await?;
    bob.close().await?;
    Ok(())
}

#[tokio::test]
async fn alice_stops_sharing_a_document_with_its_file() -> Result<()> {
    with_server(stop_sharing_with_the_file).await
}

async fn stop_sharing_with_the_file(env: &TestServer) -> Result<()> {
    let space = env.alice_space.as_str();
    let id = env.add_document(env.alice_id, space, TITLE, false).await?;
    let file = NewFile {
        space,
        filename: FILENAME,
        mime_type: "text/plain",
        sensitive: false,
        attach_to: Some(id.as_uuid()),
    };
    let file = env
        .add_file(env.alice_id, file, CONTENTS.as_bytes())
        .await?;
    let share = json!({"ids": [id, file], "member": env.bob_role, "role": "read"});
    env.alice_web()
        .await?
        .post_json("/api/content/records/access", share, StatusCode::OK)
        .await?;

    // Bob has the document open while Alice takes it back.
    let bob = sign_in(env, env.bob_id, "rauthy-sub-bob").await?;
    open_document(&bob).await?;
    exact_button(&bob, "Attached files").click().await?;
    let download = format!("Download {FILENAME}");
    bob.get_by_role("link", Some(NameMatch::contains(download)))
        .wait_for()
        .await?;

    let alice = sign_in(env, env.alice_id, "rauthy-sub-alice").await?;
    alice
        .goto(&env.url(&format!("/?document={id}&view=access")))
        .await?;
    let people = alice.get_by_role("region", Some(NameMatch::contains("People with access")));
    people
        .get_by_role("button", Some(NameMatch::contains("Remove")))
        .click()
        .await?;
    alice
        .get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::exact("Remove")))
        .click()
        .await?;
    let title = format!("Stop sharing its files with {} too?", env.bob_role);
    let offer = alice.get_by_role("dialog", Some(NameMatch::exact(title)));
    let file_path = format!("/api/content/records/{file}");
    offer.wait_for().await?;
    let bob_web = env.bob_web().await?;
    bob_web.get_status(&file_path, StatusCode::OK).await?;
    offer.get_by_label(FILENAME).check().await?;
    offer
        .get_by_role("button", Some(NameMatch::exact("Stop sharing")))
        .click()
        .await?;
    offer.wait_for_detached().await?;
    bob_web
        .get_status(&file_path, StatusCode::NOT_FOUND)
        .await?;

    // After loading it again, neither the title nor the file is left in his tab.
    bob.reload().await?;
    bob.get_by_text(NameMatch::contains("This document does not exist"))
        .wait_for()
        .await?;
    let shown = bob.locator("body").inner_text().await?;
    assert!(!shown.contains(TITLE) && !shown.contains(FILENAME));
    alice.close().await?;
    bob.close().await
}

#[tokio::test]
async fn an_assistant_reads_only_the_record_that_alice_allows() -> Result<()> {
    with_server(ask_for_two_and_allow_one).await
}

async fn ask_for_two_and_allow_one(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let space = env.alice_space.as_str();
    let passport = env
        .add_document(env.alice_id, space, "Passport", true)
        .await?;
    let login = env
        .add_document(env.alice_id, space, "Bank login", true)
        .await?;
    let ask = json!({"read_ids": [passport, login], "reason": "To fill in a form."});
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;

    // The link from the chat leads to the question.
    let alice = sign_in(env, env.alice_id, "rauthy-sub-alice").await?;
    alice.goto(json_str(&asked, "approval_url")?).await?;
    alice.get_by_text("To fill in a form.").wait_for().await?;
    alice
        .locator(".question-record")
        .filter_has_text("Bank login")
        .locator("input[type=checkbox]")
        .click()
        .await?;
    exact_button(&alice, "Allow 1 of 2").click().await?;
    alice
        .get_by_text(NameMatch::contains("Passport: read until tomorrow,"))
        .wait_for()
        .await?;
    let open = |id| env.tool_ok(&jwt, "get_record", json!({"id": id}));
    assert_eq!(open(passport).await?["text"], "Passport");
    assert_eq!(open(login).await?["needs_approval"], true);
    assert!(open(login).await?.get("text").is_none());

    // Alice ends it on the page of the assistant, and the record is closed again.
    alice.goto(&env.url("/?tab=agents")).await?;
    alice.locator(".agents td a").first().click().await?;
    alice
        .get_by_text("Can ask again tomorrow")
        .wait_for()
        .await?;
    alice
        .get_by_role(
            "button",
            Some(NameMatch::contains("End access to Passport")),
        )
        .click()
        .await?;
    alice
        .get_by_text("Nothing. It asks when it needs a record.")
        .wait_for()
        .await?;
    assert_eq!(open(passport).await?["needs_approval"], true);
    alice.close().await?;
    Ok(())
}

#[tokio::test]
async fn alice_keeps_a_file_on_its_own_and_its_history() -> Result<()> {
    with_server(file_on_its_own).await
}

async fn file_on_its_own(env: &TestServer) -> Result<()> {
    let page = sign_in(env, env.alice_id, "rauthy-sub-alice").await?;
    let text = |name: &str, text: &str| {
        [FilePayload::new(
            name,
            "text/plain",
            text.as_bytes().to_vec(),
        )]
    };
    page.goto(&format!("{}/?kind=file", env.base_url)).await?;
    exact_button(&page, "Upload").click().await?;
    page.get_by_label("Choose a file to upload")
        .set_input_files(&text("lease.txt", "unsigned"))
        .await?;
    page.get_by_label(NameMatch::exact("Prefix"))
        .fill("House")
        .await?;
    page.get_by_label("Tags").fill("draft").await?;
    page.get_by_label("Starts on").fill("2026-02-01").await?;
    exact_button(&page, "Upload file").click().await?;
    page.get_by_role("link", Some(NameMatch::exact("lease.txt")))
        .click()
        .await?;
    page.get_by_text("Starts Feb 1, 2026").wait_for().await?;

    exact_button(&page, "Edit").click().await?;
    exact_button(&page, "Remove tag draft").click().await?;
    page.get_by_label("Add tag").fill("home, contract,").await?;
    page.get_by_label(NameMatch::exact("Prefix"))
        .fill("House/Lease")
        .await?;
    page.get_by_label(NameMatch::exact("Ends on"))
        .fill("2027-01-31")
        .await?;
    exact_button(&page, "Done").click().await?;
    page.get_by_text("Feb 1, 2026 - Jan 31, 2027")
        .wait_for()
        .await?;
    let web = env.alice_web().await?;
    let files = web.get_json("/api/content/records?kind=file").await?["records"].clone();
    let id = json_str(&files[0], "id")?;
    let path = format!("/api/content/records/{id}");
    let edited = web.get_json(&path).await?;
    assert_eq!(edited["prefix"], "House/Lease");
    let mut tags: Vec<String> = serde_json::from_value(edited["tags"].clone())?;
    tags.sort();
    assert_eq!(tags, ["contract", "home"]);
    // The new tags and dates are at least one version, because the editor saves while Alice types.
    let edited = edited["version"].as_i64().context("version")?;
    let history = |version: i64| format!("Version history (v{version})");

    page.get_by_label("Choose the new contents")
        .set_input_files(&text("scan.txt", "signed"))
        .await?;
    exact_button(&page, "Replace file").click().await?;
    page.get_by_role("heading", Some(NameMatch::exact("lease.txt")))
        .wait_for()
        .await?;
    exact_button(&page, &history(edited + 1)).click().await?;
    let choose = async |version: i64| {
        page.get_by_role("list", Some(NameMatch::exact("Versions")))
            .get_by_text(NameMatch::exact(format!("v{version}")))
            .click()
            .await
    };
    exact_button(&page, "Version").click().await?;
    choose(1).await?;
    let confirm = async |label: &str| {
        page.get_by_role("dialog", None)
            .get_by_role("button", Some(NameMatch::exact(label)))
            .click()
            .await
    };
    exact_button(&page, "Restore version 1").click().await?;
    confirm("Restore").await?;
    exact_button(&page, &history(edited + 2)).click().await?;
    choose(2).await?;
    exact_button(&page, "Delete version 2").click().await?;
    confirm("Delete").await?;
    exact_button(&page, "Delete version 2")
        .wait_for_detached()
        .await?;

    // Version 1 brought back its tags and dates. Moving a file makes no version, so it stays where it is.
    let restored = web.get_json(&path).await?;
    assert_eq!(restored["prefix"], "House/Lease");
    assert_eq!(restored["tags"], json!(["draft"]));
    assert_eq!(restored["starts_on"], "2026-02-01T00:00:00Z");
    assert!(restored["ends_on"].is_null(), "{restored}");
    let stored = web.get(&format!("/api/content/files/{id}")).await?;
    assert_eq!(stored.text().await?, "unsigned");

    exact_button(&page, "Delete file").click().await?;
    confirm("Delete").await?;
    page.get_by_text("Moved to the trash.").wait_for().await?;
    web.get_status(&path, StatusCode::NOT_FOUND).await?;
    page.close().await
}

#[tokio::test]
async fn bob_sees_the_place_of_what_alice_shares_and_nothing_else() -> Result<()> {
    with_server(places_and_trash).await
}

async fn places_and_trash(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let save = |title: &'static str, prefix: &'static str| {
        let note = json!({"title": title, "text": "Text.", "prefix": prefix, "reason": "test"});
        env.tool_ok(&jwt, "save_record", note)
    };
    let (packing, clinic) = tokio::try_join!(
        save("Packing list", "Travel/2026"),
        save("Clinic visit", "Health")
    )?;
    let share = json!({
        "ids": [json_str(&packing, "id")?], "member": env.bob_role, "role": "read",
    });
    let alice_web = env.alice_web().await?;
    alice_web
        .post_json("/api/content/records/access", share, StatusCode::OK)
        .await?;

    let bob = sign_in(env, env.bob_id, "rauthy-sub-bob").await?;
    exact_button(&bob, "Shared with me").click().await?;
    let link = |page: &Page, name: &str| page.get_by_role("link", Some(NameMatch::exact(name)));
    link(&bob, "Packing list").wait_for().await?;
    assert_eq!(bob.locator(".record-row").count().await?, 1);
    bob.get_by_text(format!("{} / Travel/2026", env.alice_space))
        .wait_for()
        .await?;
    // The space of Alice is not a place of his, and the filter knows only the prefix of the one document.
    exact_button(&bob, "All records").click().await?;
    bob.get_by_role(
        "button",
        Some(NameMatch::contains("Filter documents and files")),
    )
    .click()
    .await?;
    let prefix = |name: &str| bob.get_by_role("menuitem", Some(NameMatch::exact(name)));
    prefix("Travel/2026").click().await?;
    bob.get_by_text("Prefix: Travel/2026").wait_for().await?;
    assert!(!bob.locator("body").inner_text().await?.contains("Health"));
    assert_eq!(
        bob.get_by_role(
            "button",
            Some(NameMatch::contains(format!("Expand {}", env.alice_space)))
        )
        .count()
        .await?,
        0
    );

    // Alice sees the same as he does on his page, and only she finds what she deleted.
    let clinic_path = format!("/api/content/records/{}", json_str(&clinic, "id")?);
    let revision = alice_web.get_json(&clinic_path).await?["revision"].clone();
    let delete = shown(
        [(json_str(&clinic, "id")?, revision)],
        json!({"reason": "test"}),
    );
    alice_web.delete(delete).await?;
    exact_button(&bob, "Trash").click().await?;
    bob.get_by_text("The trash is empty").wait_for().await?;
    let alice = sign_in(env, env.alice_id, "rauthy-sub-alice").await?;
    alice
        .goto(&format!(
            "{}/?tab=shared&with={}",
            env.base_url, env.bob_role
        ))
        .await?;
    link(&alice, "Packing list").wait_for().await?;
    assert_eq!(alice.locator(".record-row").count().await?, 1);
    link(&alice, "Access").wait_for().await?;
    exact_button(&alice, "Trash").click().await?;
    exact_button(&alice, "Restore Clinic visit").click().await?;
    let dialog = alice.get_by_role("dialog", None);
    dialog
        .get_by_text("It comes back as it was. Only you can open it.")
        .wait_for()
        .await?;
    exact_button(&alice, "Restore").click().await?;
    alice.get_by_text("Restored as it was.").wait_for().await?;
    alice.get_by_text("The trash is empty").wait_for().await?;
    let revision = alice_web.get_json(&clinic_path).await?["revision"].clone();

    // Deleted for good, it cannot come back, also not with an old tab.
    let delete = shown(
        [(json_str(&clinic, "id")?, revision)],
        json!({"reason": "test"}),
    );
    alice_web.delete(delete).await?;
    alice.reload().await?;
    exact_button(&alice, "Delete Clinic visit now")
        .click()
        .await?;
    exact_button(&alice, "Delete now").click().await?;
    alice.get_by_text("Deleted for good.").wait_for().await?;
    alice.get_by_text("The trash is empty").wait_for().await?;
    alice_web
        .get_status(&clinic_path, StatusCode::NOT_FOUND)
        .await?;
    alice.close().await?;
    bob.close().await
}
