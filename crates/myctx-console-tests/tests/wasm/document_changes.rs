//! What a person changes on a document: its prefix and dates, its files, its versions, and that it is there.

use std::sync::Arc;

use anyhow::Result;
use myctx_console_api::DeletedResponse;
use myctx_console_api::access::CannotSee;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::records::{
    ContentDocumentDetailResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationResponse, ContentDocumentVersionsResponse, ContentVersionSummary,
    DeleteRecordResponse,
};
use myctx_console_api::search::RecordsResponse;
use myctx_console_tests::fixtures::{
    ALICE_USER_UUID, DEFAULT_TIMESTAMP, access_changed, api_error, api_error_with_code, asks_first,
    changed, document_summary, empty_records_response, file_list_entry, in_version,
    signed_in_me_builder, uploaded_file, utc_ts, version_conflict,
};
use myctx_console_tests::{FilePayload, NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{
    AclRole, CircleName, LinkRelation, RecordKind, RecordPrefix, RecordUuid, Username, VersionUuid,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify};

use crate::document_access::{
    CODES, DOC, POLICY, attached, files, has_focus, hold, insurance, open_document, serve_document,
    shown_with,
};

/// A record that was deleted.
const GONE: &str = "01950000-0000-7000-8000-00000000dead";
const DELETE: &str = "**/api/content/records/delete";
const VERSION_TEXTS: [&str; 3] = ["The first text.", "The second text.", "The current text."];

fn button(page: &Page, name: &str) -> myctx_console_tests::Locator {
    page.get_by_role("button", Some(NameMatch::exact(name)))
}

/// Answers a change with the document as the server would keep it.
async fn accept_patches(
    page: &Page,
    doc: &ContentDocumentDetailResponse,
) -> Result<Arc<Mutex<Vec<Value>>>> {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let state = Arc::new(Mutex::new(doc.clone()));
    let keep = Arc::clone(&sent);
    page.route(format!("**/api/content/records/{DOC}*"), move |req| {
        let (keep, state) = (Arc::clone(&keep), Arc::clone(&state));
        async move {
            let mut doc = state.lock().await;
            if req.method != "PATCH" {
                return RouteAction::json(&*doc);
            }
            RouteAction::from_result(
                req.post_data_as::<myctx_console_api::records::UpdateContentDocumentRequest>()
                    .and_then(|change| {
                        if let Some(prefix) = change.prefix {
                            doc.prefix = prefix;
                        }
                        if let Some(ends_on) = change.ends_on {
                            doc.ends_on = ends_on;
                        }
                        if let Some(key) = change.external_key {
                            doc.external_key = key.map(myctx_types::ExternalKey::into_inner);
                        }
                        if change.search_aliases.is_some() {
                            doc.search_aliases = change.search_aliases;
                        }
                        doc.revision += 1;
                        req.post_data_json()
                    })
                    .map(|body| {
                        // Nobody waits for this lock while it is held here.
                        if let Ok(mut keep) = keep.try_lock() {
                            keep.push(body);
                        }
                        RouteAction::json(&*doc)
                    }),
            )
        }
    })
    .await?;
    Ok(sent)
}

#[tokio::test]
async fn a_document_key_can_be_changed_and_cleared_on_the_revision_shown() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.external_key = Some("insurance".into());
    open_document(&env, &page, &doc, "reader").await?;
    let sent = accept_patches(&page, &doc).await?;
    let key = page.get_by_label(NameMatch::exact("External key"));
    button(&page, "Edit").click().await?;
    assert_eq!(key.input_value().await?, "insurance");
    key.fill(" policy ").await?;
    button(&page, "Done").click().await?;
    button(&page, "Edit").click().await?;
    assert_eq!(key.input_value().await?, "policy");
    key.fill("").await?;
    button(&page, "Done").click().await?;
    button(&page, "Edit").wait_for().await?;
    let sent = sent.lock().await.clone();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[0]["expected_revision"], doc.revision);
    assert_eq!(sent[0]["external_key"], "policy");
    assert_eq!(sent[1]["expected_revision"], doc.revision + 1);
    assert_eq!(sent[1].get("external_key"), Some(&Value::Null));
    page.close().await
}

#[tokio::test]
async fn other_words_to_find_a_document_by_can_be_changed() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.search_aliases = Some(vec!["washington, dc".to_string()]);
    open_document(&env, &page, &doc, "reader").await?;
    let sent = accept_patches(&page, &doc).await?;
    button(&page, "Edit").click().await?;
    let words = page.get_by_label("Other words to find it by");
    assert_eq!(words.input_value().await?, "washington, dc");
    words.fill("washington, dc\nflat\n").await?;
    button(&page, "Done").click().await?;
    button(&page, "Edit").wait_for().await?;
    let sent = sent.lock().await.clone();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["search_aliases"], json!(["flat", "washington, dc"]));
    assert!(sent[0].get("external_key").is_none());
    assert!(sent[0]["title"].is_null(), "{sent:?}");
    page.close().await
}

#[tokio::test]
async fn prefix_and_dates_are_saved_when_the_person_leaves_the_fields() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.sensitive = true;
    doc.starts_on = Some(utc_ts(2026, 1, 1, 0, 0, 0));
    doc.ends_on = Some(utc_ts(2027, 1, 1, 0, 0, 0));
    open_document(&env, &page, &doc, "reader").await?;
    let sent = accept_patches(&page, &doc).await?;
    page.locator(".reader-title-row")
        .get_by_text("Sensitive")
        .wait_for()
        .await?;
    page.get_by_role("link", Some(NameMatch::exact("house/insurance")))
        .wait_for()
        .await?;
    page.screenshots("reader-sensitive").await?;

    page.locator(".reader-mode-toggle").click().await?;
    let prefix = page.get_by_label(NameMatch::exact("Prefix"));
    assert_eq!(prefix.input_value().await?, "house/insurance");
    assert_eq!(
        page.get_by_label("Starts on").input_value().await?,
        "2026-01-01"
    );
    page.screenshots("reader-edit").await?;
    prefix.fill("House/Insurance 2027").await?;
    let ends_on = page.get_by_label("Ends on");
    ends_on.fill("").await?;
    page.get_by_label("Document title").focus().await?;
    page.get_by_text("Saved").first().wait_for().await?;
    page.locator(".reader-mode-toggle").click().await?;
    page.get_by_role("link", Some(NameMatch::exact("House/Insurance 2027")))
        .wait_for()
        .await?;

    let sent = sent.lock().await.clone();
    let last = sent.last().cloned().unwrap_or_default();
    assert!(
        sent.iter()
            .any(|body| body["prefix"] == "House/Insurance 2027"),
        "{sent:?}"
    );
    assert!(
        sent.iter()
            .any(|body| body.get("ends_on") == Some(&Value::Null)),
        "{sent:?}"
    );
    assert!(
        sent.iter().all(|body| body.get("starts_on").is_none()),
        "{sent:?}"
    );
    // The reason goes to the change log, which must not repeat anything of a sensitive document.
    assert_eq!(last["reason"], "Edited in the console");
    page.close().await
}

#[tokio::test]
async fn deleting_a_document_names_what_else_would_be_lost() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = insurance()?;
    open_document(&env, &page, &doc, "reader").await?;
    page.route_json("**/api/content/records?*", empty_records_response())
        .await?;
    page.route_json(
        format!("**/api/content/records/{DOC}/attached"),
        attached()?,
    )
    .await?;
    let one = asks_first(
        &"a".repeat(64),
        "Delete \"Home insurance\"",
        "An owner can restore it from the trash for 30 days.",
        &["After 30 days nobody can restore it."],
    );
    let both = asks_first(
        &"b".repeat(64),
        "Delete 2 records",
        "An owner can restore them from the trash for 30 days.",
        &["After 30 days nobody can restore them."],
    );
    let gone = RouteAction::json(DeleteRecordResponse {
        purge_at: utc_ts(2027, 2, 3, 0, 0, 0),
    });
    let deleted = page
        .answer_in_turn(
            DELETE,
            "POST",
            vec![one.clone(), one.clone(), both.clone(), one, both, gone],
        )
        .await?;

    let dialog = page.get_by_role("dialog", None);
    let release = hold(&page, DELETE).await?;
    let delete = button(&page, "Delete document");
    delete.click().await?;
    page.locator("[aria-label='Delete document'][aria-busy='true']:disabled")
        .wait_for()
        .await?;
    // Nothing else begins before the answer.
    assert!(button(&page, "Edit").is_disabled().await?);
    assert!(button(&page, "Archive document").is_disabled().await?);
    page.keyboard().press("e").await?;
    page.get_by_text("Wait for the answer of the server before editing.")
        .wait_for()
        .await?;
    assert_eq!(button(&page, "Done").count().await?, 0);
    assert_eq!(dialog.count().await?, 0);
    release.send_replace(true);
    dialog
        .get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    // The button was off while the server answered, and still gets the focus back.
    has_focus(&page, "Delete document").await?;
    button(&page, "Delete document").click().await?;
    dialog
        .get_by_text("After 30 days nobody can restore it.")
        .wait_for()
        .await?;
    dialog
        .get_by_text("A password that leaked must still be changed.")
        .wait_for()
        .await?;
    dialog
        .get_by_text("Also on: Claims. Shared with: dad")
        .wait_for()
        .await?;
    assert_eq!(dialog.locator("input:checked").count().await?, 0);
    dialog.get_by_label("codes.pdf").check().await?;
    page.screenshots("reader-delete").await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Delete")))
        .click()
        .await?;
    // The person has not seen yet what deleting the file changes.
    let both = page.get_by_role("dialog", Some(NameMatch::exact("Delete 2 records?")));
    both.get_by_text("Backups, copies and imports can keep them.")
        .wait_for()
        .await?;
    page.screenshots("reader-delete-files").await?;
    // The second question came instead of the first one, and gives the focus back to the same button.
    both.get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    has_focus(&page, "Delete document").await?;
    button(&page, "Delete document").click().await?;
    dialog.get_by_label("codes.pdf").check().await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Delete")))
        .click()
        .await?;
    both.get_by_role("button", Some(NameMatch::exact("Delete")))
        .click()
        .await?;

    page.get_by_text("You can restore it until Feb 3, 2027.")
        .wait_for()
        .await?;
    page.wait_for_url(|url| !url.as_str().contains(DOC)).await?;
    let sent = deleted.lock().await.clone();
    assert_eq!(sent[4]["expected_revisions"], shown_with(&doc, CODES));
    assert_eq!(sent[4]["seen"], Value::Null);
    let mut confirmed = sent[4].clone();
    confirmed["seen"] = json!("b".repeat(64));
    assert_eq!(sent[5..], [confirmed]);
    page.close().await
}

#[tokio::test]
async fn archiving_offers_the_files() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = insurance()?;
    open_document(&env, &page, &doc, "reader").await?;
    let mut records = empty_records_response();
    records.records = vec![document_summary(doc.id, "alice", &doc.title)?];
    // The quick search asks without a filter, so its address can end here.
    let list = "**/api/content/records{,?*}";
    page.route_json(list, records).await?;
    page.route_json(
        format!("**/api/content/records/{DOC}/attached"),
        attached()?,
    )
    .await?;
    let archived = page
        .record_json(
            "**/api/content/records/archive",
            "POST",
            changed(doc.id, doc.revision + 1),
        )
        .await?;
    // The quick search keeps what it loaded, until the archive.
    let recent = page.get_by_role("option", Some(NameMatch::contains(doc.title.as_str())));
    page.keyboard().press("Control+k").await?;
    recent.wait_for().await?;
    page.keyboard().press("Escape").await?;
    recent.wait_for_detached().await?;
    page.route_json(list, empty_records_response()).await?;
    button(&page, "Archive document").click().await?;
    let dialog = page.get_by_role("dialog", None);
    dialog.get_by_label("policy.pdf").check().await?;
    page.screenshots("reader-archive").await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Archive")))
        .click()
        .await?;
    page.get_by_text("Archived. The filter Archived shows it.")
        .wait_for()
        .await?;
    let sent = archived.lock().await.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["expected_revisions"], shown_with(&doc, POLICY));
    let reloaded = page.watch_response(|url, _| url.path() == "/api/content/records");
    page.keyboard().press("Control+k").await?;
    drop(reloaded.await?);
    page.get_by_role("option", Some(NameMatch::contains("All records")))
        .wait_for()
        .await?;
    assert_eq!(recent.count().await?, 0);
    page.close().await
}

/// The page can show no files and there still are some, such as one from another tab.
#[tokio::test]
async fn restoring_offers_a_file_that_the_page_does_not_show() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.files.clear();
    doc.archived_at = Some(DEFAULT_TIMESTAMP);
    open_document(&env, &page, &doc, "reader").await?;
    let mut files = attached()?;
    files.retain(|file| file.record.title == "policy.pdf");
    files.iter_mut().for_each(|file| file.archived = true);
    page.route_json(format!("**/api/content/records/{DOC}/attached"), files)
        .await?;
    let restored = page
        .record_json(
            "**/api/content/records/restore",
            "POST",
            changed(doc.id, doc.revision + 1),
        )
        .await?;
    button(&page, "Restore document").click().await?;
    let dialog = page.get_by_role("dialog", None);
    dialog.get_by_label("policy.pdf").check().await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Restore")))
        .click()
        .await?;
    page.get_by_text("Restored.").wait_for().await?;
    let sent = restored.lock().await.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["expected_revisions"], shown_with(&doc, POLICY));
    page.close().await
}

/// An archived file stays on its document. It can be detached, but not replaced before a restore.
#[tokio::test]
async fn an_archived_file_stays_on_its_document() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.files.retain(|file| file.filename == "policy.pdf");
    doc.files
        .iter_mut()
        .for_each(|file| file.archived_at = Some(DEFAULT_TIMESTAMP));
    open_document(&env, &page, &doc, "files").await?;
    let row = page.locator(".files-row");
    row.get_by_text(NameMatch::exact("Archived"))
        .wait_for()
        .await?;
    for present in ["Detach policy.pdf", "Mark as sensitive"] {
        row.get_by_role("button", Some(NameMatch::exact(present)))
            .wait_for()
            .await?;
    }
    assert_eq!(button(&page, "Replace policy.pdf").count().await?, 0);
    page.close().await
}

/// Bob may write in the document of Alice. The files are hers.
#[tokio::test]
async fn a_writer_cannot_delete_and_gets_no_rights_on_files_of_others() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.my_access = AclRole::Write;
    doc.files.retain(|file| file.filename == "policy.pdf");
    doc.files
        .iter_mut()
        .for_each(|file| file.my_access = AclRole::Read);
    open_document(&env, &page, &doc, "files").await?;
    let row = page.locator(".files-row");
    row.get_by_role("link", Some(NameMatch::exact("Details of policy.pdf")))
        .wait_for()
        .await?;
    row.get_by_role("button", Some(NameMatch::exact("Detach policy.pdf")))
        .wait_for()
        .await?;
    for absent in [
        "Delete document",
        "Archive document",
        "Replace policy.pdf",
        "Mark as sensitive",
    ] {
        assert_eq!(button(&page, absent).count().await?, 0, "{absent}");
    }
    page.close().await
}

#[tokio::test]
async fn an_owner_reads_that_a_document_is_in_the_trash() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    open_document(&env, &page, &insurance()?, "reader").await?;
    page.route(format!("**/api/content/records/{DOC}*"), |_| async {
        let mut gone = api_error("This is in the trash. You can restore it there.");
        gone.error.details = Some(json!({ "purge_at": "2027-03-04T12:00:00Z" }));
        RouteAction::json_status(404, gone)
    })
    .await?;
    page.reload().await?;
    page.get_by_text("This document is in the trash. You can restore it until Mar 4, 2027.")
        .wait_for()
        .await?;
    page.get_by_role("link", Some(NameMatch::exact("Open the trash")))
        .click()
        .await?;
    page.wait_for_url(|url| url.query() == Some("tab=trash"))
        .await?;
    page.close().await
}

#[tokio::test]
async fn a_document_that_is_gone_leaves_no_text_in_the_tab() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = insurance()?;
    open_document(&env, &page, &doc, "reader").await?;
    page.get_by_text("The policy and the codes.")
        .wait_for()
        .await?;
    page.route(format!("**/api/content/records/{DOC}*"), |_| async {
        RouteAction::json_status(404, api_error("Document not found."))
    })
    .await?;
    page.locator(".reader-mode-toggle").click().await?;
    page.get_by_label("Document Markdown body")
        .fill("The policy and a new sentence.")
        .await?;
    page.get_by_text("This document does not exist, or you have no access to it.")
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_label("Document Markdown body").count().await?,
        0
    );
    let html = page.locator("body").inner_text().await?;
    assert!(!html.contains("policy"), "{html}");
    let stored = page
        .eval_json("JSON.stringify({...sessionStorage})")
        .await?;
    assert!(!stored.to_string().contains("sentence"), "{stored}");
    page.close().await
}

async fn serve_versions(page: &Page, id: &str, numbers: &[i32]) -> Result<()> {
    let mut doc = insurance()?;
    doc.id = RecordUuid::parse(id)?;
    let mut versions = Vec::new();
    for number in numbers {
        let text = VERSION_TEXTS[usize::try_from(number - 1)?];
        let late = "Lee (lee) cannot read this version now, but can after you restore it.";
        versions.push(ContentVersionSummary {
            version_id: VersionUuid::now_v7(),
            version: *number,
            changed_at: DEFAULT_TIMESTAMP,
            changed_by: "alice".to_string(),
            actor_app: None,
            change_reason: None,
            changed_fields: vec!["body".to_string()],
            title: doc.title.clone(),
            tags: Some(Vec::new()),
            starts_on: None,
            ends_on: None,
            body_chars: 10,
            contents: None,
            new_readers: (*number == 2).then(|| late.to_string()),
        });
        page.route_json(
            format!("**/api/content/records/{id}?version={number}&*"),
            in_version(&doc, *number, text),
        )
        .await?;
    }
    page.route_json(
        format!("**/api/content/records/{id}/versions"),
        ContentDocumentVersionsResponse {
            record_id: doc.id,
            current_version: numbers[0],
            revision: 7,
            hidden_earlier_versions: false,
            who_can_open: "You and Lee (lee) can open it.".to_string(),
            versions,
        },
    )
    .await
}

#[tokio::test]
async fn earlier_versions_can_be_restored_and_deleted() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.version = 3;
    doc.revision = 7;
    open_document(&env, &page, &doc, "reader").await?;
    serve_versions(&page, DOC, &[3, 2, 1]).await?;
    page.answer_in_turn(
        DELETE,
        "POST",
        vec![RouteAction::json_status(
            500,
            api_error("Somebody was faster."),
        )],
    )
    .await?;
    let deleted = page
        .answer_in_turn(
            format!("**/api/content/records/{DOC}/versions/1/delete"),
            "POST",
            vec![
                asks_first(
                    &"a".repeat(64),
                    "Delete version 1 of \"Home insurance\"",
                    "The version of today stays.",
                    &[],
                ),
                RouteAction::json(DeleteRecordResponse {
                    purge_at: utc_ts(2027, 2, 3, 0, 0, 0),
                }),
            ],
        )
        .await?;
    button(&page, "Version history (v3)").click().await?;
    let rail = page.get_by_role("list", Some(NameMatch::exact("Versions")));
    rail.get_by_text("v3").wait_for().await?;
    // The current version is the document, so it has no buttons of its own.
    assert_eq!(button(&page, "Delete version 3").count().await?, 0);
    button(&page, "Version").click().await?;
    rail.get_by_text("v1").first().click().await?;
    page.get_by_text(VERSION_TEXTS[0]).wait_for().await?;
    // The toolbar and the list of versions ask one after the other.
    let release = hold(&page, DELETE).await?;
    button(&page, "Delete document").click().await?;
    page.locator("[aria-label='Delete version 1']:disabled")
        .wait_for()
        .await?;
    release.send_replace(true);
    page.get_by_text("Somebody was faster.").wait_for().await?;
    let release = hold(&page, "**/versions/1/delete").await?;
    button(&page, "Delete version 1").click().await?;
    page.locator("[aria-label='Delete version 1'][aria-busy='true']:disabled")
        .wait_for()
        .await?;
    assert!(button(&page, "Delete document").is_disabled().await?);
    release.send_replace(true);
    serve_versions(&page, DOC, &[3, 2]).await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::exact("Delete")))
        .click()
        .await?;
    page.get_by_text("Version 1 is in the trash.")
        .wait_for()
        .await?;
    rail.get_by_text("v1").wait_for_detached().await?;
    page.get_by_text(VERSION_TEXTS[0])
        .wait_for_detached()
        .await?;
    assert_eq!(deleted.lock().await[0]["expected_revision"], 7);

    let restored = page
        .record_json(
            format!("**/api/content/records/{DOC}/versions/2/restore"),
            "POST",
            ContentDocumentMutationResponse {
                id: doc.id,
                revision: 8,
                archived_at: None,
                changed: true,
            },
        )
        .await?;
    rail.get_by_text("v2").first().click().await?;
    button(&page, "Restore version 2").click().await?;
    doc.text = VERSION_TEXTS[1].to_string();
    doc.version = 4;
    doc.revision = 8;
    page.route_json(format!("**/api/content/records/{DOC}?text_of=*"), &doc)
        .await?;
    let dialog = page.get_by_role("dialog", None);
    dialog
        .get_by_text("You and Lee (lee) can open it. Lee (lee) cannot read this version now, but can after you restore it.")
        .wait_for()
        .await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Restore")))
        .click()
        .await?;
    // The page shows the document again, with the text of version 2.
    button(&page, "Version history (v4)").wait_for().await?;
    page.get_by_text(VERSION_TEXTS[1]).wait_for().await?;
    assert_eq!(restored.lock().await[0]["expected_revision"], 7);

    button(&page, "Version history (v4)").click().await?;
    // The person leaves the history before the answer. The document is loaded again, and they stay where they are.
    let answer = Arc::new(Notify::new());
    let wait = Arc::clone(&answer);
    let changed = ContentDocumentMutationResponse {
        id: doc.id,
        revision: 9,
        archived_at: None,
        changed: true,
    };
    page.route(
        format!("**/api/content/records/{DOC}/versions/2/restore"),
        move |_| {
            let (wait, changed) = (Arc::clone(&wait), changed.clone());
            async move {
                wait.notified().await;
                RouteAction::json(changed)
            }
        },
    )
    .await?;
    doc.version = 5;
    page.route_json(format!("**/api/content/records/{DOC}?text_of=*"), &doc)
        .await?;
    rail.get_by_text("v2").first().click().await?;
    button(&page, "Restore version 2").click().await?;
    let dialog = page.get_by_role("dialog", None);
    let asked = page.watch_request(|url, _| url.path().ends_with("/versions/2/restore"));
    dialog
        .get_by_role("button", Some(NameMatch::exact("Restore")))
        .click()
        .await?;
    asked.await?;
    let links = button(&page, "Links").first();
    links.evaluate("(button) => button.click()").await?;
    dialog.wait_for_detached().await?;
    answer.notify_one();
    button(&page, "Version history (v5)").wait_for().await?;
    assert_eq!(rail.count().await?, 0);

    button(&page, "Version history (v5)").click().await?;
    page.set_viewport_size(390, 844).await?;
    button(&page, "Show details inspector").click().await?;
    // On a phone, choosing a version closes the list, so the buttons are there without it.
    button(&page, "Restore version 2").wait_for().await?;
    page.screenshots("history").await?;
    page.close().await
}

#[tokio::test]
async fn the_history_follows_what_somebody_else_saved() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.version = 2;
    doc.revision = 6;
    open_document(&env, &page, &doc, "reader").await?;
    serve_versions(&page, DOC, &[2, 1]).await?;
    page.route(
        format!("**/api/content/records/{DOC}/versions/1/restore"),
        |_| async { RouteAction::json_status(409, version_conflict(6, 7, "bob")) },
    )
    .await?;
    button(&page, "Version history (v2)").click().await?;
    button(&page, "Version").click().await?;
    let rail = page.get_by_role("list", Some(NameMatch::exact("Versions")));
    rail.get_by_text("v1").first().click().await?;
    button(&page, "Restore version 1").click().await?;
    // Bob saves version 3 before the person confirms.
    serve_versions(&page, DOC, &[3, 2, 1]).await?;
    doc.version = 3;
    doc.revision = 7;
    page.route_json(format!("**/api/content/records/{DOC}?text_of=*"), &doc)
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::exact("Restore")))
        .click()
        .await?;
    page.locator(".reader-toolbar")
        .get_by_text("v3")
        .wait_for()
        .await?;
    rail.get_by_text("v3").first().click().await?;
    page.get_by_text(VERSION_TEXTS[2]).wait_for().await?;
    assert_eq!(button(&page, "Delete version 3").count().await?, 0);
    rail.get_by_text("v2").first().click().await?;
    button(&page, "Delete version 2").wait_for().await?;
    page.close().await
}

#[tokio::test]
async fn the_history_loads_again_and_compares_what_the_person_chooses() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.version = 3;
    doc.revision = 7;
    open_document(&env, &page, &doc, "reader").await?;
    let record = format!("**/api/content/records/{DOC}");
    let fails = |what: &str| {
        page.route(format!("{record}{what}"), |_| async {
            RouteAction::json_status(500, api_error("Not now."))
        })
    };

    // The list of versions does not load, on the page and beside it.
    fails("/versions").await?;
    button(&page, "Version history (v3)").click().await?;
    let rail = page.locator(".history-rail-list");
    rail.get_by_text("Not now.").wait_for().await?;
    page.locator(".reader-doc-sheet")
        .get_by_text("Not now.")
        .wait_for()
        .await?;
    serve_versions(&page, DOC, &[3, 2, 1]).await?;
    fails("?version=2&*").await?;
    rail.get_by_role("button", Some(NameMatch::exact("Retry")))
        .click()
        .await?;

    // One version does not load.
    button(&page, "Version").click().await?;
    page.get_by_text(VERSION_TEXTS[2]).wait_for().await?;
    rail.get_by_text("v2").first().click().await?;
    page.get_by_text("Not now.").wait_for().await?;
    serve_versions(&page, DOC, &[3, 2, 1]).await?;
    fails("?version=1&*").await?;
    button(&page, "Retry").click().await?;
    page.get_by_text(VERSION_TEXTS[1]).wait_for().await?;

    // The version to compare with does not load.
    button(&page, "Compare").click().await?;
    page.get_by_text("Could not load v1: Not now.")
        .wait_for()
        .await?;
    serve_versions(&page, DOC, &[3, 2, 1]).await?;
    button(&page, "Retry").click().await?;
    let comparing = |from: i32, to: i32| {
        let heading = format!("Comparing v{from} \u{2192} v{to}");
        let page = &page;
        async move { page.get_by_text(NameMatch::exact(heading)).wait_for().await }
    };
    comparing(1, 2).await?;

    for (menu, version, (from, to)) in [
        ("Target version", "v3", (1, 3)),
        ("Base version", "v2", (2, 3)),
    ] {
        button(&page, menu).click().await?;
        page.get_by_role("option", Some(NameMatch::contains(version)))
            .click()
            .await?;
        comparing(from, to).await?;
    }
    // Nothing is before the first version, so the next one is compared with it.
    rail.get_by_text("v1").first().click().await?;
    comparing(1, 2).await?;
    page.close().await
}

#[tokio::test]
async fn the_history_does_not_compare_with_a_hidden_version() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.version = 3;
    doc.revision = 7;
    open_document(&env, &page, &doc, "reader").await?;
    serve_versions(&page, DOC, &[3, 2]).await?;
    page.goto(&env.url(&format!("/?document={DOC}&view=history&v=2")))
        .await?;
    page.get_by_text("Revisions before v2 are hidden. Switch to Version view.")
        .wait_for()
        .await?;
    button(&page, "Version").click().await?;
    page.get_by_text(VERSION_TEXTS[1]).wait_for().await?;
    page.close().await
}

#[tokio::test]
async fn links_between_records_lead_back_one_by_one() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.text = format!("[Claims](/?document={CODES})");
    doc.version = 3;
    open_document(&env, &page, &doc, "reader").await?;
    serve_versions(&page, DOC, &[3, 2]).await?;
    let mut claims = insurance()?;
    claims.id = RecordUuid::parse(CODES)?;
    claims.title = "Claims".to_string();
    claims.text = format!(
        "[Scan](/?file={POLICY}), [the old policy](/?document={DOC}&view=history&hmode=snapshot&v=1), \
         [what changed](/?document={DOC}&view=history&v=5&cmp=1), [the first scan](/?document={POLICY}&view=history&hmode=snapshot&v=1) \
         and [the old claims](/?document={GONE})"
    );
    serve_document(&page, &claims).await?;
    let mut scan = insurance()?;
    scan.id = RecordUuid::parse(POLICY)?;
    scan.kind = RecordKind::File;
    scan.title = "scan.pdf".to_string();
    scan.contents = scan.files.drain(..).next();
    serve_document(&page, &scan).await?;
    serve_versions(&page, POLICY, &[2, 1]).await?;
    page.route(format!("**/api/content/records/{GONE}*"), |_| async {
        RouteAction::json_status(404, api_error("Document not found."))
    })
    .await?;

    let link = |name: &str| {
        page.locator(".reader-prose")
            .get_by_role("link", Some(NameMatch::exact(name)))
    };
    link("Claims").click().await?;
    link("Scan").click().await?;
    page.get_by_role("heading", Some(NameMatch::contains("scan.pdf")))
        .wait_for()
        .await?;
    button(&page, "Back to Claims").click().await?;
    link("Scan").click().await?;
    button(&page, "Back to Claims").wait_for().await?;
    page.keyboard().press("Escape").await?;
    button(&page, &format!("Back to {}", doc.title))
        .wait_for()
        .await?;

    // A link to a version opens the history, and says if that version is not there any more.
    link("the old policy").click().await?;
    page.get_by_text("Version 1 is not in the list, so another one is shown.")
        .wait_for()
        .await?;
    page.get_by_text(VERSION_TEXTS[2])
        .first()
        .wait_for()
        .await?;

    page.keyboard().press("Escape").await?;
    link("what changed").click().await?;
    page.get_by_text("Versions 5 and 1 are not in the list, so others are shown.")
        .wait_for()
        .await?;
    page.keyboard().press("Escape").await?;

    // An old address names the file as a document. It still opens the version.
    link("the first scan").click().await?;
    page.get_by_text(VERSION_TEXTS[0]).wait_for().await?;
    page.wait_for_url(|url| {
        url.query()
            .is_some_and(|query| query.contains(&format!("file={POLICY}")) && query.contains("v=1"))
    })
    .await?;
    page.keyboard().press("Escape").await?;

    // A record that is gone has the same way back.
    link("the old claims").click().await?;
    page.get_by_text("This document does not exist, or you have no access to it.")
        .wait_for()
        .await?;
    button(&page, "Back to Claims").click().await?;
    link("the old claims").wait_for().await?;

    page.keyboard().press("Escape").await?;
    link("Claims").wait_for().await?;
    page.keyboard().press("Escape").await?;
    page.wait_for_url(|url| !url.query().is_some_and(|query| query.contains("document=")))
        .await?;
    page.close().await
}

#[tokio::test]
async fn an_existing_file_is_attached_offered_and_detached() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    let codes = doc.files.split_off(1).remove(0);
    open_document(&env, &page, &doc, "files").await?;
    let mut entry = file_list_entry(codes.clone(), "alice", Vec::new())?;
    entry.prefix = RecordPrefix::try_new("house")?;
    let on_document = file_list_entry(doc.files[0].clone(), "alice", Vec::new())?;
    page.route_json(
        "**/api/content/records?*kind=file*",
        RecordsResponse {
            records: vec![entry, on_document],
            ..RecordsResponse::default()
        },
    )
    .await?;
    let linked = page
        .record_json(
            format!("**/api/content/records/{DOC}/links"),
            "POST",
            ContentDocumentLinkMutationResponse {
                from_id: doc.id,
                to_id: codes.id,
                relation: LinkRelation::try_new("attachment")?,
                note: String::new(),
                created_by: "alice".to_string(),
                created_at: DEFAULT_TIMESTAMP,
                cannot_see: Some(CannotSee {
                    members: vec![Username::try_new("bob")?],
                    circles: vec![CircleName::try_new("family")?],
                }),
            },
        )
        .await?;
    let shared = page
        .answer_in_turn(
            "**/api/content/records/access",
            "POST",
            vec![
                RouteAction::json(access_changed(Vec::new())),
                asks_first(
                    &"a".repeat(64),
                    "Share \"codes.pdf\" with the circle family, to read",
                    "lee can only read it.",
                    &[],
                ),
            ],
        )
        .await?;

    button(&page, "Attach existing file").click().await?;
    let found = page.get_by_role("listbox", Some(NameMatch::exact("Matching files")));
    found.get_by_text("codes.pdf").wait_for().await?;
    // A file that is on the document already is not offered again.
    assert_eq!(found.get_by_text("policy.pdf").count().await?, 0);
    page.screenshots("files-attach").await?;
    doc.files.push(codes);
    found.get_by_text("codes.pdf").click().await?;

    let offer = page.get_by_role("dialog", Some(NameMatch::exact("Share codes.pdf too?")));
    offer
        .get_by_text("not this sensitive file")
        .wait_for()
        .await?;
    assert_eq!(offer.locator("input:checked").count().await?, 0);
    page.screenshots("files-offer").await?;
    offer.get_by_label("bob").check().await?;
    offer.get_by_label("family").check().await?;
    offer
        .get_by_role("button", Some(NameMatch::exact("Share")))
        .click()
        .await?;
    // Bob has it. The server asks about the circle, and the person changes their mind.
    let question = page.get_by_role(
        "dialog",
        Some(NameMatch::contains("with the circle family, to read?")),
    );
    question
        .get_by_text("lee can only read it.")
        .wait_for()
        .await?;
    question
        .get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    page.get_by_text("Shared with bob, but not with family.")
        .wait_for()
        .await?;
    offer.wait_for_detached().await?;
    assert_eq!(
        linked.lock().await[0],
        json!({
            "to_id": CODES, "relation": "attachment", "note": null, "reason": null
        })
    );
    let sent = shared.lock().await.clone();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["member"], "bob");
    assert_eq!(
        (&sent[1]["circle"], &sent[1]["role"]),
        (&json!("family"), &json!("read"))
    );
    assert_eq!(sent[1]["ids"], json!([files()?[1].id]));

    serve_document(&page, &doc).await?;
    page.reload().await?;
    button(&page, "Detach codes.pdf").wait_for().await?;
    page.screenshots("files-panel").await?;
    doc.files.retain(|file| file.filename != "codes.pdf");
    serve_document(&page, &doc).await?;
    let detached = page
        .record_json(
            format!("**/api/content/records/{DOC}/links"),
            "DELETE",
            DeletedResponse { deleted: true },
        )
        .await?;
    button(&page, "Detach codes.pdf").click().await?;
    let dialog = page.get_by_role("dialog", None);
    dialog
        .get_by_text("The file is not deleted.")
        .wait_for()
        .await?;
    let confirm = dialog.get_by_role("button", Some(NameMatch::exact("Detach")));
    // The counts of the library change with it.
    let counted = page.watch_request(|url, _| url.path() == "/api/content/overview");
    // Two quick clicks are one request.
    confirm
        .evaluate("(button) => { button.click(); button.click(); }")
        .await?;
    page.get_by_text("Detached codes.pdf.").wait_for().await?;
    counted.await?;
    button(&page, "Detach codes.pdf")
        .wait_for_detached()
        .await?;
    let sent = detached.lock().await.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["to_id"], CODES);

    // The person leaves the page before the answer, and still hears that it did not work.
    let answer = Arc::new(Notify::new());
    let wait = Arc::clone(&answer);
    page.route(format!("**/api/content/records/{DOC}/links"), move |_| {
        let wait = Arc::clone(&wait);
        async move {
            wait.notified().await;
            RouteAction::json_status(403, api_error("You cannot change it any more."))
        }
    })
    .await?;
    button(&page, "Detach policy.pdf").click().await?;
    let asked = page.watch_request(|url, _| url.path().ends_with("/links"));
    confirm.click().await?;
    asked.await?;
    // A click goes to the dialog, but the person can also leave with the back button.
    button(&page, "Trash")
        .evaluate("(button) => button.click()")
        .await?;
    dialog.wait_for_detached().await?;
    answer.notify_one();
    page.get_by_text("You cannot change it any more.")
        .wait_for()
        .await?;
    page.close().await
}

#[tokio::test]
async fn a_file_for_a_sensitive_document_starts_sensitive_and_is_offered_to_its_readers()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.sensitive = true;
    open_document(&env, &page, &doc, "files").await?;
    page.route_json(
        "**/api/me",
        signed_in_me_builder()
            .with_uploads(UploadCapabilitiesView {
                multipart_enabled: false,
                upload_cutoff_bytes: 1_000_000,
                max_blob_bytes: 1_000_000,
            })
            .build()?,
    )
    .await?;
    page.reload().await?;
    let mut done = uploaded_file(
        RecordUuid::parse("01950000-0000-7000-8000-000000000949")?,
        Some(doc.id),
        "keys.txt",
        "text/plain",
        4,
    )?;
    done.cannot_see = Some(CannotSee {
        members: vec![Username::try_new("bob")?],
        circles: Vec::new(),
    });
    let uploads = Arc::new(Mutex::new(Vec::new()));
    let keep = Arc::clone(&uploads);
    page.route("**/api/content/files?*", move |req| {
        let (keep, done) = (Arc::clone(&keep), done.clone());
        async move {
            keep.lock().await.push(req.query_param("sensitive"));
            RouteAction::json_status(201, done)
        }
    })
    .await?;

    page.get_by_label("Choose file to attach")
        .set_input_files(&[FilePayload::new("keys.txt", "text/plain", b"keys".to_vec())])
        .await?;
    button(&page, "Upload sensitive file").wait_for().await?;
    page.screenshots("files-upload").await?;
    button(&page, "Upload sensitive file").click().await?;
    let offer = page.get_by_role("dialog", Some(NameMatch::exact("Share keys.txt too?")));
    offer.get_by_label("bob").wait_for().await?;
    offer
        .get_by_text("not this sensitive file")
        .wait_for()
        .await?;
    assert_eq!(*uploads.lock().await, [Some("true".to_string())]);
    page.close().await
}

/// Each of these could open a dialog or the editor under the question.
#[tokio::test]
async fn nothing_else_begins_while_the_server_answers_a_deletion() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc = insurance()?;
    let draft = json!({
        "revision": doc.revision, "title": doc.title, "body": "My draft", "tags": [],
        "tags_modified": false, "saved_at_ms": 1.0,
    });
    page.add_init_script(&format!(
        "sessionStorage.setItem('lc_doc_draft:{ALICE_USER_UUID}:{DOC}', JSON.stringify({draft}))"
    ))
    .await?;
    open_document(&env, &page, &doc, "files").await?;
    let question = asks_first(
        &"a".repeat(64),
        "Delete \"Home insurance\"",
        "It is gone.",
        &[],
    );
    page.answer_in_turn(DELETE, "POST", vec![question]).await?;
    let release = hold(&page, DELETE).await?;

    let detach = button(&page, "Detach codes.pdf");
    let attach = button(&page, "Attach existing file");
    attach.wait_for().await?;
    assert!(!detach.is_disabled().await?);
    button(&page, "Delete document").click().await?;
    page.locator("[aria-label='Delete document'][aria-busy='true']")
        .wait_for()
        .await?;
    assert!(detach.is_disabled().await?);
    assert!(attach.is_disabled().await?);
    page.keyboard().press("1").await?;
    let restore = button(&page, "Restore draft");
    restore.wait_for().await?;
    assert!(restore.is_disabled().await?);

    release.send_replace(true);
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    restore.click().await?;
    let editor = page.get_by_label("Document Markdown body");
    editor.wait_for().await?;
    assert_eq!(editor.input_value().await?, "My draft");
    page.close().await
}

/// The question about one document must not come up on the page of another one.
#[tokio::test]
async fn a_late_answer_leaves_the_other_document_alone() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut other = insurance()?;
    other.id = RecordUuid::parse(GONE)?;
    other.title = "Claims".to_string();
    let mut doc = insurance()?;
    doc.text = format!("[See the claims](/?document={})", other.id);
    serve_document(&page, &other).await?;
    open_document(&env, &page, &doc, "reader").await?;
    let question = asks_first(
        &"a".repeat(64),
        "Delete \"Home insurance\"",
        "It is gone.",
        &[],
    );
    page.answer_in_turn(DELETE, "POST", vec![question]).await?;
    let release = hold(&page, DELETE).await?;

    let delete = button(&page, "Delete document");
    delete.click().await?;
    assert!(delete.is_disabled().await?);
    page.get_by_role("link", Some(NameMatch::exact("See the claims")))
        .click()
        .await?;
    page.get_by_role("heading", Some(NameMatch::exact("Claims")))
        .wait_for()
        .await?;
    assert!(!delete.is_disabled().await?);
    release.send_replace(true);
    page.get_by_text(
        "Nothing changed, because it needs your confirmation: Delete \"Home insurance\".",
    )
    .wait_for()
    .await?;
    assert_eq!(page.get_by_role("dialog", None).count().await?, 0);
    assert!(!delete.is_disabled().await?);
    page.close().await
}

/// Somebody else changed the document. The page loads it again, so that a second try can work.
#[tokio::test]
async fn a_refused_change_loads_the_document_again() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    open_document(&env, &page, &doc, "reader").await?;
    doc.revision += 1;
    doc.text = "Somebody else changed this.".to_string();
    serve_document(&page, &doc).await?;
    page.route("**/api/content/records/delete", |_| async {
        let message = "It was changed or removed in the meantime. Reload it and try again.";
        RouteAction::json_status(409, api_error_with_code(message, "version_conflict"))
    })
    .await?;
    button(&page, "Delete document").click().await?;
    page.get_by_text("It was changed or removed in the meantime.")
        .wait_for()
        .await?;
    page.get_by_text("Somebody else changed this.")
        .wait_for()
        .await?;
    page.close().await
}

/// Answers each save with a refusal, and a load with the document as it is on the server.
async fn refuse_saves(
    page: &Page,
    status: u16,
    code: &'static str,
    message: &'static str,
    now: ContentDocumentDetailResponse,
) -> Result<()> {
    page.route(format!("**/api/content/records/{DOC}"), move |req| {
        let action = if req.method == "PATCH" {
            RouteAction::json_status(status, api_error_with_code(message, code))
        } else {
            RouteAction::json(&now)
        };
        async move { action }
    })
    .await
}

async fn stored(page: &Page) -> Result<String> {
    let all = page
        .eval_json("JSON.stringify({...sessionStorage})")
        .await?;
    Ok(all.to_string())
}

/// Another owner changed the document and marked it as sensitive while Alice types.
#[tokio::test]
async fn text_for_a_document_that_became_sensitive_does_not_stay_in_the_browser() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    open_document(&env, &page, &doc, "reader").await?;
    doc.revision += 1;
    refuse_saves(
        &page,
        409,
        "version_conflict",
        "It was changed.",
        doc.clone(),
    )
    .await?;
    page.locator(".reader-mode-toggle").click().await?;
    let text = page.get_by_label("Document Markdown body");
    text.fill("The policy moved.").await?;
    let copy = button(&page, "Copy draft");
    copy.wait_for().await?;
    // The draft of an ordinary document stays.
    assert!(stored(&page).await?.contains("The policy moved."));

    doc.sensitive = true;
    refuse_saves(&page, 409, "version_conflict", "It was changed.", doc).await?;
    text.fill("safe code 8842").await?;
    // The banner goes away while the page saves again.
    copy.wait_for_detached().await?;
    copy.wait_for().await?;
    assert!(!stored(&page).await?.contains("lc_doc_draft"));
    text.fill("safe code 8842 9").await?;
    assert!(!stored(&page).await?.contains("safe code"));
    assert_eq!(text.input_value().await?, "safe code 8842 9");
    page.close().await
}

/// Alice changes Bob to "read" while he types.
#[tokio::test]
async fn somebody_who_loses_the_right_to_write_can_copy_the_text_and_leave() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = insurance()?;
    doc.my_access = AclRole::Write;
    open_document(&env, &page, &doc, "reader").await?;
    doc.my_access = AclRole::Read;
    let refusal = "You only have read access and cannot edit it.";
    refuse_saves(&page, 403, "write_access_denied", refusal, doc).await?;
    page.locator(".reader-mode-toggle").click().await?;
    page.get_by_label("Document Markdown body")
        .fill("A new sentence.")
        .await?;
    page.get_by_text(refusal).wait_for().await?;
    button(&page, "Copy draft").wait_for().await?;
    assert_eq!(button(&page, "Retry").count().await?, 0);
    button(&page, "Reload latest").click().await?;
    button(&page, "Discard & reload").click().await?;
    page.get_by_text("The policy and the codes.")
        .wait_for()
        .await?;
    button(&page, "Trash").click().await?;
    page.wait_for_url(|url| url.query() == Some("tab=trash"))
        .await?;
    page.close().await
}
