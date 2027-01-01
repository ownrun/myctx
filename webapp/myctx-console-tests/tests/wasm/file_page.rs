//! What a person does on the page of one file.
use std::sync::Arc;

use anyhow::Result;
use myctx_console_api::access::CannotSee;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::records::{
    ContentDocumentDetailResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationResponse, ContentDocumentVersionsResponse, ContentVersionSummary,
    DeleteDocumentLinkResponse, DeleteRecordResponse, PreviewKind, VersionContentsView,
};
use myctx_console_tests::fixtures::{
    ALICE_USER_UUID, DEFAULT_TIMESTAMP, access_changed, api_error, asks_first, attached_to,
    changed, content_file_view, document_summary, empty_circles_response, empty_overview,
    empty_records_response, file_detail, in_version, owner_member, signed_in_me_builder, text_page,
    trash_response, uploaded_file, utc_ts, version_conflict,
};
use myctx_console_tests::{FilePayload, NameMatch, Page, RouteAction, RouteRequest, WasmTestEnv};
use myctx_types::{
    AclRole, CircleName, LinkRelation, RecordPrefix, RecordUuid, Username, VersionUuid,
};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify};

/// The server with one file. It keeps each change that the page sends.
struct Server {
    file: ContentDocumentDetailResponse,
    sent: Vec<(String, Value)>,
    /// Bob saves the file with this description before the next change.
    changed_by_bob: Option<String>,
    /// The version that is in the trash.
    deleted: Option<i32>,
    /// The file is like the version that comes back.
    same: bool,
    /// It deletes for good.
    no_trash: bool,
}

type Shared = Arc<Mutex<Server>>;

fn lease() -> Result<ContentDocumentDetailResponse> {
    let mut contents = content_file_view(RecordUuid::now_v7(), "lease.pdf", "application/pdf");
    contents.preview_kind = Some(PreviewKind::Pdf);
    contents.version = 2;
    contents.revision = 7;
    contents.description = "The signed lease".to_string();
    let mut file = file_detail(contents, "alice", Vec::new())?;
    file.prefix = RecordPrefix::try_new("House")?;
    file.tags = vec!["home".to_string()];
    file.ends_on = Some(utc_ts(2027, 1, 31, 0, 0, 0));
    file.members = vec![owner_member("alice")?];
    Ok(file)
}

fn version(number: i32, name: &str) -> ContentVersionSummary {
    ContentVersionSummary {
        version_id: VersionUuid::now_v7(),
        version: number,
        changed_at: DEFAULT_TIMESTAMP,
        changed_by: "alice".to_string(),
        actor_app: None,
        change_reason: None,
        changed_fields: vec!["tags".to_string()],
        title: name.to_string(),
        tags: Some(vec!["home".to_string()]),
        starts_on: None,
        ends_on: None,
        body_chars: 0,
        contents: Some(VersionContentsView {
            mime_type: "application/pdf".to_string(),
            size_bytes: Some(2048),
            external_uri: None,
            downloadable: true,
            preview_kind: Some(PreviewKind::Pdf),
        }),
        new_readers: None,
    }
}

async fn answer(server: Shared, req: RouteRequest) -> Result<RouteAction> {
    let url = req.parsed_url()?;
    let mut server = server.lock().await;
    let id = server.file.id;
    // Several records can be archived or deleted at once, so these paths have no ID.
    let action = url
        .path()
        .trim_start_matches("/api/content/records")
        .trim_start_matches(&format!("/{id}"))
        .to_string();
    if req.method == "GET" {
        return Ok(match action.as_str() {
            "" => {
                let offset = req.query_param("text_offset");
                let mut file = match req.query_param("version").as_deref() {
                    Some("1") => in_version(&server.file, 1, "The unsigned lease"),
                    Some("2") => in_version(&server.file, 2, "The signed lease"),
                    Some("3") => in_version(&server.file, 3, "Bob: it ended"),
                    _ => server.file.clone(),
                };
                if req.query_param("text_of").as_deref() != Some("description") {
                    file.text = "What is in the file".to_string();
                }
                RouteAction::json(text_page(&file, offset.as_deref())?)
            }
            "/versions" => RouteAction::json(ContentDocumentVersionsResponse {
                record_id: id,
                current_version: server.file.version,
                revision: server.file.revision,
                hidden_earlier_versions: server.file.my_access != AclRole::Owner,
                who_can_open: "Only you can open it.".to_string(),
                versions: (1..=server.file.version)
                    .rev()
                    .filter(|number| server.deleted != Some(*number))
                    .filter(|_| server.file.my_access == AclRole::Owner)
                    .map(|number| version(number, "lease.pdf"))
                    .collect(),
            }),
            // Which assistants can open it, and who did.
            _ => RouteAction::json(json!([])),
        });
    }
    let body = req.post_data_json().unwrap_or(Value::Null);
    server
        .sent
        .push((format!("{} {action}", req.method), body.clone()));
    if let Some(description) = server.changed_by_bob.take() {
        server.file.text = description;
        server.file.revision += 1;
    }
    let expected = match &body["expected_revisions"] {
        Value::Null => &body["expected_revision"],
        several => &several[id.to_string()],
    };
    if let Some(expected) = expected.as_i64()
        && expected != i64::from(server.file.revision)
    {
        return Ok(RouteAction::json_status(
            409,
            version_conflict(i32::try_from(expected)?, server.file.revision, "bob"),
        ));
    }
    if action.ends_with("/delete") && body["seen"].is_null() {
        let version = action
            .strip_prefix("/versions/")
            .and_then(|rest| rest.strip_suffix("/delete"))
            .map(|number| format!("version {number} of "));
        let title = format!(
            "Delete {}\"{}\"{}",
            version.unwrap_or_default(),
            server.file.title,
            if server.no_trash { " for good" } else { "" }
        );
        let (effect, lasting) = if server.no_trash {
            (
                if action == "/delete" {
                    "Nobody gets or loses access now."
                } else {
                    "The version of today stays."
                },
                "This server has no trash, so nobody can restore it.",
            )
        } else {
            (
                "An owner can restore it from the trash for 30 days.",
                "After 30 days nobody can restore it.",
            )
        };
        return Ok(asks_first(&"a".repeat(64), &title, effect, &[lasting]));
    }
    if let Some(number) = action
        .strip_prefix("/versions/")
        .and_then(|rest| rest.strip_suffix("/delete"))
    {
        // This changes nothing about the file.
        server.deleted = Some(number.parse()?);
        return Ok(RouteAction::json(gone_later()));
    }
    if action == "/versions/1/restore" && server.same {
        let mut same = mutation(&server.file);
        same.changed = false;
        return Ok(RouteAction::json(same));
    }
    server.file.revision += 1;
    if req.method == "PATCH" {
        if let Some(name) = body["title"].as_str() {
            server.file.title = name.to_string();
        }
        if let Some(prefix) = body["prefix"].as_str() {
            server.file.prefix = RecordPrefix::try_new(prefix)?;
        }
        if let Some(description) = body["text"].as_str() {
            server.file.text = description.to_string();
        }
        if let Some(tags) = body.get("tags").filter(|tags| !tags.is_null()) {
            server.file.tags = serde_json::from_value(tags.clone())?;
        }
        if let Some(day) = body.get("starts_on") {
            server.file.starts_on = serde_json::from_value(day.clone())?;
        }
        if let Some(day) = body.get("ends_on") {
            server.file.ends_on = serde_json::from_value(day.clone())?;
        }
        return Ok(RouteAction::json(&server.file));
    }
    Ok(match action.as_str() {
        "/archive" => {
            server.file.archived_at = Some(DEFAULT_TIMESTAMP);
            RouteAction::json(changed(id, server.file.revision))
        }
        "/restore" => {
            server.file.archived_at = None;
            RouteAction::json(changed(id, server.file.revision))
        }
        "/versions/1/restore" => {
            server.file.version += 1;
            RouteAction::json(mutation(&server.file))
        }
        _ => RouteAction::json(gone_later()),
    })
}

fn gone_later() -> DeleteRecordResponse {
    DeleteRecordResponse {
        purge_at: utc_ts(2099, 1, 1, 0, 0, 0),
    }
}

fn mutation(file: &ContentDocumentDetailResponse) -> ContentDocumentMutationResponse {
    ContentDocumentMutationResponse {
        id: file.id,
        revision: file.revision,
        archived_at: file.archived_at,
        changed: true,
    }
}

async fn open(page: &Page, file: ContentDocumentDetailResponse) -> Result<Shared> {
    let env = WasmTestEnv::shared().await?;
    let id = file.id;
    let server = Arc::new(Mutex::new(Server {
        file,
        sent: Vec::new(),
        changed_by_bob: None,
        deleted: None,
        same: false,
        no_trash: false,
    }));
    let me = signed_in_me_builder()
        .with_uploads(UploadCapabilitiesView {
            multipart_enabled: false,
            upload_cutoff_bytes: 26_214_400,
            max_blob_bytes: 26_214_400,
        })
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles*", empty_circles_response()?)
        .await?;
    page.route_json(
        "**/api/content/{files*,records?*}",
        empty_records_response(),
    )
    .await?;
    for path in [id.to_string().as_str(), "{archive,restore,delete}"] {
        let shared = Arc::clone(&server);
        page.route(format!("**/api/content/records/{path}*"), move |req| {
            let shared = Arc::clone(&shared);
            async move { RouteAction::from_result(answer(shared, req).await) }
        })
        .await?;
    }
    page.goto(&env.url(&format!("/?file={id}"))).await?;
    Ok(server)
}

fn button(name: &str) -> Option<NameMatch> {
    Some(NameMatch::exact(name))
}

/// Opens the history, or another part of the page.
async fn open_part(page: &Page, name: &str) -> Result<()> {
    page.get_by_role("button", button(name)).click().await
}

/// Chooses an earlier version in the history.
async fn choose_version(page: &Page, number: i32) -> Result<()> {
    page.get_by_role("list", button("Versions"))
        .get_by_text(NameMatch::exact(format!("v{number}")))
        .click()
        .await
}

#[tokio::test]
async fn the_editor_sends_only_what_changed() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut file = lease()?;
    file.sensitive = true;
    let server = open(&page, file).await?;
    page.get_by_role("heading", Some(NameMatch::exact("lease.pdf")))
        .wait_for()
        .await?;
    page.get_by_role("link", button("House")).wait_for().await?;
    page.get_by_text("The signed lease").wait_for().await?;
    page.screenshots("file-page").await?;

    page.get_by_role("button", button("Edit")).click().await?;
    // The contents are not a part of the text, so they are not in the editor.
    assert_eq!(
        page.get_by_role("button", button("Replace"))
            .count()
            .await?,
        0
    );
    page.get_by_label(NameMatch::exact("File name"))
        .fill("lease-2026.pdf")
        .await?;
    page.get_by_label(NameMatch::exact("Prefix"))
        .fill("House/Lease")
        .await?;
    page.get_by_label(NameMatch::exact("Ends on"))
        .fill("")
        .await?;
    page.screenshots("file-edit").await?;
    // Everybody who finds the file could read these words.
    let words = page.get_by_label("Other words to find it by");
    assert_eq!(words.count().await?, 0);
    // Nothing of a sensitive file stays in the browser.
    let stored = page
        .eval_json("JSON.stringify({...localStorage}) + JSON.stringify({...sessionStorage})")
        .await?;
    assert!(!stored.to_string().contains("lease"), "{stored}");
    page.get_by_role("button", button("Done")).click().await?;
    page.get_by_role("heading", Some(NameMatch::exact("lease-2026.pdf")))
        .wait_for()
        .await?;
    page.get_by_role("link", button("House/Lease"))
        .wait_for()
        .await?;

    let server = server.lock().await;
    assert!(server.file.ends_on.is_none());
    // The editor saves while the person types, so there can be more than one request.
    assert!(
        server.sent.iter().all(|(what, body)| {
            what == "PATCH "
                && body["text"].is_null()
                && body["tags"].is_null()
                && body.get("starts_on").is_none()
                && body["reason"] == "Edited in the console"
        }),
        "{:?}",
        server.sent
    );
    drop(server);
    page.close().await
}

#[tokio::test]
async fn a_long_description_is_shown_and_saved_whole() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut file = lease()?;
    let description = format!("{}The deposit is due in May.", "Terms. ".repeat(8_000));
    file.text = description.clone();
    let server = open(&page, file).await?;
    page.get_by_role("button", button("Load full description"))
        .click()
        .await?;
    page.get_by_text("The deposit is due in May.")
        .wait_for()
        .await?;

    // The bar at the top would cover the button.
    page.eval_json("(window.scrollTo(0, 0), true)").await?;
    page.get_by_role("button", button("Edit")).click().await?;
    let field = page.get_by_label(NameMatch::exact("Description"));
    assert_eq!(field.input_value().await?.len(), description.len());
    let longer = format!("{description} Paid.");
    field.fill(&longer).await?;
    page.get_by_role("button", button("Done")).click().await?;
    page.get_by_text("The deposit is due in May. Paid.")
        .wait_for()
        .await?;
    assert!(server.lock().await.file.text == longer);

    // The shortcut leads to the editor from another part of the page.
    page.reload().await?;
    open_part(&page, "Version history (v2)").await?;
    page.get_by_role("list", button("Versions"))
        .wait_for()
        .await?;
    page.keyboard().press("e").await?;
    page.get_by_role("button", button("Done")).click().await?;

    // Bob takes the right to write away while the page is open.
    page.reload().await?;
    let edit = page.get_by_role("button", button("Edit"));
    edit.wait_for().await?;
    server.lock().await.file.my_access = AclRole::Read;
    edit.click().await?;
    page.get_by_text("The deposit is due in May. Paid.")
        .wait_for()
        .await?;
    assert_eq!(edit.count().await?, 0);
    assert_eq!(page.get_by_role("button", button("Done")).count().await?, 0);
    page.close().await
}

/// A second try would overwrite what Bob wrote, so Alice first has to see it.
#[tokio::test]
async fn what_somebody_else_changed_is_not_overwritten_unseen() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let server = open(&page, lease()?).await?;
    let (edit, done) = (
        page.get_by_role("button", button("Edit")),
        page.get_by_role("button", button("Done")),
    );
    edit.click().await?;
    server.lock().await.changed_by_bob = Some("Bob: ends in June".to_string());
    let description = page.get_by_label(NameMatch::exact("Description"));
    description.fill("Signed in January").await?;
    done.click().await?;

    page.get_by_text("This file was changed by bob")
        .wait_for()
        .await?;
    // What Alice typed is still there to copy.
    assert_eq!(description.input_value().await?, "Signed in January");
    page.screenshots("file-edit-outdated").await?;
    page.get_by_role("button", button("Reload latest"))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", button("Discard & reload"))
        .click()
        .await?;
    page.get_by_text("Bob: ends in June").wait_for().await?;

    edit.click().await?;
    description
        .fill("Bob: ends in June. Signed in January")
        .await?;
    done.click().await?;
    edit.wait_for().await?;
    let sent = server.lock().await.sent.clone();
    let revisions: Vec<_> = sent
        .iter()
        .map(|(_, body)| body["expected_revision"].clone())
        .collect();
    assert_eq!(revisions, [json!(7), json!(8)]);
    assert_eq!(sent[1].1["text"], "Bob: ends in June. Signed in January");
    page.close().await
}

#[tokio::test]
async fn replace_keeps_the_file_and_earlier_versions_can_come_back_or_go() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let server = open(&page, lease()?).await?;
    let id = server.lock().await.file.id;
    let uploads: Arc<Mutex<Vec<String>>> = Arc::default();
    let (seen, shared) = (Arc::clone(&uploads), Arc::clone(&server));
    page.route("**/api/content/files*", move |req| {
        let (seen, shared) = (Arc::clone(&seen), Arc::clone(&shared));
        async move {
            // The preview asks for the contents.
            if req.method == "GET" {
                return RouteAction::json_status(404, json!({}));
            }
            seen.lock().await.push(
                req.url
                    .split_once('?')
                    .map_or("", |(_, query)| query)
                    .to_string(),
            );
            let mut server = shared.lock().await;
            server.file.version += 1;
            server.file.revision += 1;
            RouteAction::from_result(
                uploaded_file(id, None, "lease.pdf", "application/pdf", 10)
                    .map(|file| RouteAction::json_status(201, file)),
            )
        }
    })
    .await?;

    page.get_by_role("button", button("Replace"))
        .wait_for()
        .await?;
    page.get_by_label("Choose the new contents")
        .set_input_files(&[FilePayload::new(
            "scan-0042.pdf",
            "application/pdf",
            b"%PDF-1.7 new".to_vec(),
        )])
        .await?;
    page.get_by_text("Replace lease.pdf with scan-0042.pdf?")
        .wait_for()
        .await?;
    page.get_by_role("button", button("Replace file"))
        .click()
        .await?;
    page.get_by_text("Replaced lease.pdf.").wait_for().await?;
    page.get_by_role("button", button("Version history (v3)"))
        .wait_for()
        .await?;
    // No place, because a new version stays where the file is.
    assert_eq!(
        *uploads.lock().await,
        [format!("replace_file_id={id}&expected_revision=7")]
    );

    open_part(&page, "Version history (v3)").await?;
    page.get_by_role("button", button("Version"))
        .click()
        .await?;
    // Each version has its own description, also if the contents are the same.
    for (number, description) in [(1, "The unsigned lease"), (3, "Bob: it ended")] {
        choose_version(&page, number).await?;
        page.get_by_role("button", button(&format!("Preview version {number}")))
            .click()
            .await?;
        page.get_by_role("dialog", None)
            .get_by_text(description)
            .wait_for()
            .await?;
        page.get_by_role("button", button("Close preview"))
            .click()
            .await?;
    }
    // The current version goes only with the whole file.
    assert_eq!(
        page.get_by_role("button", button("Delete version 3"))
            .count()
            .await?,
        0
    );
    choose_version(&page, 1).await?;
    let download = page.get_by_role("link", button("Download version 1"));
    assert_eq!(
        download.get_attribute("href").await?,
        Some(format!("/api/content/files/{id}?version=1"))
    );
    page.get_by_role("button", button("Restore version 1"))
        .click()
        .await?;
    // Nothing happens before the person agrees.
    page.get_by_text("It becomes a new version.")
        .wait_for()
        .await?;
    assert!(server.lock().await.sent.is_empty());
    page.get_by_role("dialog", None)
        .get_by_role("button", button("Restore"))
        .click()
        .await?;
    page.get_by_text("Restored version 1 as a new version.")
        .wait_for()
        .await?;
    // The page shows the file again, as it is now.
    open_part(&page, "Version history (v4)").await?;
    choose_version(&page, 2).await?;
    let earlier = page.get_by_role("button", button("Delete version 2"));
    earlier.click().await?;
    page.get_by_text("Delete version 2 of \"lease.pdf\"?")
        .wait_for()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", button("Delete"))
        .click()
        .await?;
    page.get_by_text("Version 2 is in the trash.")
        .wait_for()
        .await?;
    earlier.wait_for_detached().await?;

    server.lock().await.same = true;
    choose_version(&page, 1).await?;
    page.get_by_role("button", button("Restore version 1"))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", button("Restore"))
        .click()
        .await?;
    page.get_by_text("Nothing changed. The current version is like version 1.")
        .wait_for()
        .await?;

    let sent = server.lock().await.sent.clone();
    let named = |revision: i32| json!({"expected_revision": revision, "reason": null});
    let deletes = |seen: Value| json!({"expected_revision": 9, "seen": seen, "reason": null});
    assert_eq!(
        sent,
        [
            ("POST /versions/1/restore".to_string(), named(8)),
            ("POST /versions/2/delete".to_string(), deletes(Value::Null)),
            (
                "POST /versions/2/delete".to_string(),
                deletes(json!("a".repeat(64)))
            ),
            ("POST /versions/1/restore".to_string(), named(9)),
        ]
    );
    open_part(&page, "Version history (v4)").await?;
    page.get_by_role("list", button("Versions"))
        .wait_for()
        .await?;
    // Its narrow size closes the list of versions.
    page.screenshots("file-versions").await?;
    page.close().await
}

#[tokio::test]
async fn attaching_shares_nothing_until_the_person_ticks_somebody() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let document = RecordUuid::now_v7();
    let server = open(&page, lease()?).await?;
    let id = server.lock().await.file.id;
    let mut trip = empty_records_response();
    trip.records = vec![document_summary(document, "alice", "Summer trip")?];
    page.route_json("**/api/content/records?*kind=document*", trip)
        .await?;
    let links: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let (seen, shared) = (Arc::clone(&links), Arc::clone(&server));
    page.route(
        format!("**/api/content/records/{document}/links"),
        move |req| {
            let (seen, shared) = (Arc::clone(&seen), Arc::clone(&shared));
            async move {
                RouteAction::from_result(
                    async {
                        seen.lock()
                            .await
                            .push((req.method.clone(), req.post_data_json()?));
                        let mut server = shared.lock().await;
                        if req.method == "DELETE" {
                            server.file.attached_to.clear();
                            return Ok(RouteAction::json(DeleteDocumentLinkResponse {
                                deleted: true,
                            }));
                        }
                        server.file.attached_to = vec![attached_to(document, "Summer trip")];
                        Ok(RouteAction::json(ContentDocumentLinkMutationResponse {
                            from_id: document,
                            to_id: id,
                            relation: LinkRelation::try_new("attachment")?,
                            note: String::new(),
                            created_by: "alice".to_string(),
                            created_at: DEFAULT_TIMESTAMP,
                            cannot_see: Some(CannotSee {
                                members: vec![Username::try_new("bob")?],
                                circles: vec![CircleName::try_new("family")?],
                            }),
                        }))
                    }
                    .await,
                )
            }
        },
    )
    .await?;
    let shares: Arc<Mutex<Vec<Value>>> = Arc::default();
    let seen = Arc::clone(&shares);
    page.route("**/api/content/records/access", move |req| {
        let seen = Arc::clone(&seen);
        async move {
            let Ok(body) = req.post_data_json() else {
                return RouteAction::Abort;
            };
            seen.lock().await.push(body);
            RouteAction::json(access_changed(Vec::new()))
        }
    })
    .await?;

    open_part(&page, "On these documents").await?;
    page.get_by_text("On no document.").wait_for().await?;
    page.get_by_role("button", button("Attach to a document"))
        .click()
        .await?;
    page.get_by_role("option", Some(NameMatch::contains("Summer trip")))
        .click()
        .await?;
    page.get_by_text("Share lease.pdf too?").wait_for().await?;
    let share = page
        .get_by_role("dialog", None)
        .get_by_role("button", button("Share"));
    let bob = page.get_by_role("checkbox", Some(NameMatch::contains("bob")));
    page.screenshots("file-share-offer").await?;
    assert!(!bob.is_checked().await?);
    assert!(share.is_disabled().await?);
    bob.check().await?;
    share.click().await?;
    page.get_by_text(NameMatch::exact("Shared."))
        .wait_for()
        .await?;
    let shared = shares.lock().await.clone();
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0]["ids"], json!([id]));
    assert_eq!(shared[0]["member"], "bob");
    assert_eq!(shared[0]["role"], "read");

    page.get_by_role("button", button("Detach from Summer trip"))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", button("Detach"))
        .click()
        .await?;
    page.get_by_text("On no document.").wait_for().await?;
    // The button that opened the dialog is gone, and the keyboard goes on from the start of the page.
    page.wait_for_function(
        "() => document.activeElement?.tagName === 'MAIN'",
        std::time::Duration::from_millis(20),
        None,
    )
    .await?;
    assert_eq!(links.lock().await.len(), 2);
    page.close().await
}

#[tokio::test]
async fn an_owner_archives_restores_and_deletes() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let server = open(&page, lease()?).await?;
    let dialog = page.get_by_role("dialog", None);
    page.get_by_role("button", button("Archive file"))
        .click()
        .await?;
    page.get_by_text("Archive \"lease.pdf\"?")
        .wait_for()
        .await?;
    dialog
        .get_by_label("Reason (optional)")
        .fill("Moved out")
        .await?;
    assert!(server.lock().await.sent.is_empty());
    dialog
        .get_by_role("button", button("Archive"))
        .click()
        .await?;
    dialog.wait_for_detached().await?;
    page.get_by_role("button", button("Restore file"))
        .wait_for()
        .await?;
    assert_eq!(server.lock().await.sent[0].1["reason"], "Moved out");
    // An archived file does not change until it is back.
    assert_eq!(page.get_by_role("button", button("Edit")).count().await?, 0);
    assert_eq!(
        page.get_by_role("button", button("Replace"))
            .count()
            .await?,
        0
    );
    open_part(&page, "Version history (v2)").await?;
    choose_version(&page, 1).await?;
    page.get_by_role("button", button("Delete version 1"))
        .wait_for()
        .await?;
    let earlier = page.get_by_role("button", button("Restore version 1"));
    assert_eq!(earlier.count().await?, 0);
    page.get_by_role("button", button("Restore file"))
        .click()
        .await?;
    dialog
        .get_by_role("button", button("Restore"))
        .click()
        .await?;
    // The history follows it.
    earlier.wait_for().await?;
    page.keyboard().press("1").await?;
    page.get_by_role("button", button("Edit"))
        .wait_for()
        .await?;

    page.get_by_role("button", button("Delete file"))
        .click()
        .await?;
    page.get_by_text("Delete \"lease.pdf\"?").wait_for().await?;
    dialog
        .get_by_text("An owner can restore it from the trash for 30 days.")
        .wait_for()
        .await?;
    page.screenshots("file-delete").await?;
    dialog
        .get_by_role("button", button("Delete"))
        .click()
        .await?;
    let id = server.lock().await.file.id;
    page.wait_for_url(move |url| !url.as_str().contains(&id.to_string()))
        .await?;
    let server = server.lock().await;
    let sent: Vec<_> = server
        .sent
        .iter()
        .map(|(what, body)| (what.as_str(), &body["ids"], &body["expected_revisions"]))
        .collect();
    let shown = |revision: i32| json!({ id.to_string(): revision });
    assert_eq!(
        sent,
        [
            ("POST /archive", &json!([id]), &shown(7)),
            ("POST /restore", &json!([id]), &shown(8)),
            ("POST /delete", &json!([id]), &shown(9)),
            ("POST /delete", &json!([id]), &shown(9)),
        ]
    );
    page.close().await
}

/// The server deletes at once, so the console promises no restore.
#[tokio::test]
async fn without_a_trash_a_deletion_is_final() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let server = open(&page, lease()?).await?;
    page.route_json(
        "**/api/me",
        signed_in_me_builder().with_trash_days(0).build()?,
    )
    .await?;
    page.route_json("**/api/trash", trash_response(Vec::new()))
        .await?;
    server.lock().await.no_trash = true;
    let id = server.lock().await.file.id;
    page.goto(&env.url(&format!("/?file={id}&view=history")))
        .await?;
    let dialog = page.get_by_role("dialog", None);
    let delete = dialog.get_by_role("button", button("Delete"));

    choose_version(&page, 1).await?;
    page.get_by_role("button", button("Delete version 1"))
        .click()
        .await?;
    page.get_by_text("Delete version 1 of \"lease.pdf\" for good?")
        .wait_for()
        .await?;
    delete.click().await?;
    page.get_by_text("Deleted version 1 for good.")
        .wait_for()
        .await?;

    page.get_by_role("button", button("Delete file"))
        .click()
        .await?;
    page.get_by_text("Delete \"lease.pdf\" for good?")
        .wait_for()
        .await?;
    dialog
        .get_by_text("This server has no trash, so nobody can restore it.")
        .wait_for()
        .await?;
    // The console adds no promise of its own.
    let promise = NameMatch::regex("([Yy]ou|owner) can restore|to the trash|from the trash");
    assert_eq!(dialog.get_by_text(promise).count().await?, 0);
    page.screenshots("file-delete-for-good").await?;
    delete.click().await?;
    page.get_by_text("Deleted for good.").wait_for().await?;
    page.goto(&env.url("/?tab=trash")).await?;
    page.get_by_text("This server has no trash.")
        .wait_for()
        .await?;
    page.close().await
}

#[tokio::test]
async fn somebody_who_only_reads_sees_no_change_no_hidden_document_and_no_count() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut file = lease()?;
    file.sensitive = true;
    file.space = myctx_types::SpaceName::try_new("mom")?;
    file.my_access = AclRole::Read;
    file.members = vec![owner_member("mom")?];
    file.attached_to = vec![attached_to(RecordUuid::now_v7(), "Shared household")];
    let server = open(&page, file).await?;

    let absent = async |names: &[&str]| {
        for name in names {
            let found = page.get_by_role("button", button(name)).count().await?;
            anyhow::ensure!(found == 0, "{name}");
        }
        anyhow::Ok(())
    };
    page.get_by_role("link", button("Download"))
        .wait_for()
        .await?;
    absent(&["Edit", "Replace", "Archive file", "Delete file"]).await?;
    page.screenshots("file-reader").await?;
    open_part(&page, "On these documents").await?;
    page.get_by_role("link", Some(NameMatch::exact("Shared household")))
        .wait_for()
        .await?;
    open_part(&page, "Version history (v2)").await?;
    page.get_by_text("Earlier versions from before you got access are hidden.")
        .wait_for()
        .await?;
    absent(&["Restore version 1", "Delete version 1"]).await?;
    open_part(&page, "Access and sharing").await?;
    page.locator(".access-panel").wait_for().await?;
    absent(&["Mark as not sensitive"]).await?;
    // Who opened it is for owners.
    assert_eq!(page.get_by_text("Who opened it").count().await?, 0);
    assert!(server.lock().await.sent.is_empty());

    // Without access the page is the same as for a file that never existed.
    let id = server.lock().await.file.id;
    page.route(format!("**/api/content/records/{id}*"), |_| async {
        RouteAction::json_status(404, api_error("Not found"))
    })
    .await?;
    page.reload().await?;
    page.get_by_text("This file does not exist, or you have no access to it.")
        .wait_for()
        .await?;
    assert_eq!(page.get_by_text("lease.pdf").count().await?, 0);
    page.close().await
}

#[tokio::test]
async fn a_replacement_that_is_chosen_but_not_sent_is_not_lost() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let file = lease()?;
    let draft = json!({
        "revision": file.revision, "title": file.title, "body": "My draft", "tags": [],
        "tags_modified": false, "saved_at_ms": 1.0,
    });
    page.add_init_script(&format!(
        "sessionStorage.setItem('lc_doc_draft:{ALICE_USER_UUID}:{}', JSON.stringify({draft}))",
        file.id
    ))
    .await?;
    open(&page, file).await?;
    let restore = page.get_by_role("button", button("Restore draft"));
    restore.wait_for().await?;
    assert!(!restore.is_disabled().await?);
    page.get_by_role("button", button("Replace"))
        .wait_for()
        .await?;
    page.get_by_label("Choose the new contents")
        .set_input_files(&[FilePayload::new(
            "scan.pdf",
            "application/pdf",
            b"new".to_vec(),
        )])
        .await?;
    let question = page.get_by_text("Replace lease.pdf with scan.pdf?");
    question.wait_for().await?;
    assert!(page.asks_before_closing().await?);
    // The editor would not open, and the draft would be gone.
    assert!(restore.is_disabled().await?);
    // The form is on this part of the page.
    page.keyboard().press("e").await?;
    page.get_by_text("Finish or cancel the upload before editing.")
        .wait_for()
        .await?;
    open_part(&page, "Access and sharing").await?;
    page.get_by_text("Finish or cancel the upload before switching panels.")
        .wait_for()
        .await?;
    let trash = page.get_by_role("button", button("Trash"));
    trash.click().await?;
    page.get_by_text("before leaving this page.")
        .wait_for()
        .await?;
    assert!(question.is_visible().await?);

    page.get_by_role("button", button("Cancel")).click().await?;
    question.wait_for_detached().await?;
    assert!(!restore.is_disabled().await?);
    assert!(!page.asks_before_closing().await?);
    trash.click().await?;
    page.wait_for_url(|url| url.query() == Some("tab=trash"))
        .await?;
    page.close().await
}

#[tokio::test]
async fn leaving_the_page_does_not_stop_a_running_replacement() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let server = open(&page, lease()?).await?;
    let id = server.lock().await.file.id;
    let release = Arc::new(Notify::new());
    let gate = Arc::clone(&release);
    page.route("**/api/content/{files*,records?*}", move |req| {
        let gate = Arc::clone(&gate);
        async move {
            if req.method == "GET" {
                return RouteAction::json(empty_records_response());
            }
            gate.notified().await;
            RouteAction::from_result(
                uploaded_file(id, None, "lease.pdf", "application/pdf", 3)
                    .map(|file| RouteAction::json_status(201, file)),
            )
        }
    })
    .await?;
    page.get_by_role("button", button("Replace"))
        .wait_for()
        .await?;
    page.get_by_label("Choose the new contents")
        .set_input_files(&[FilePayload::new(
            "scan.pdf",
            "application/pdf",
            b"new".to_vec(),
        )])
        .await?;
    page.get_by_role("button", button("Replace file"))
        .click()
        .await?;
    page.get_by_text("Uploading... Cancelling may not undo a committed write.")
        .wait_for()
        .await?;
    assert!(
        page.get_by_role("button", button("Delete file"))
            .is_disabled()
            .await?
    );
    // The editor or another part of the page would stop it too.
    page.keyboard().press("e").await?;
    page.get_by_text("Finish or cancel the upload before editing.")
        .wait_for()
        .await?;
    open_part(&page, "Access and sharing").await?;
    page.get_by_text("Finish or cancel the upload before switching panels.")
        .wait_for()
        .await?;
    let trash = page.get_by_role("button", button("Trash"));
    trash.click().await?;
    page.get_by_text("before leaving this page.")
        .wait_for()
        .await?;
    assert!(page.asks_before_closing().await?);

    release.notify_one();
    page.get_by_text("Replaced lease.pdf.").wait_for().await?;
    assert!(!page.asks_before_closing().await?);
    trash.click().await?;
    page.wait_for_url(|url| url.query() == Some("tab=trash"))
        .await?;
    page.close().await
}

/// Alice stops sharing the file while Bob has its page open.
#[tokio::test]
async fn versions_of_a_file_that_is_no_longer_shared_close_the_page() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut file = lease()?;
    file.my_access = AclRole::Read;
    let id = file.id;
    open(&page, file).await?;
    let versions = page.get_by_role("button", button("Version history (v2)"));
    versions.wait_for().await?;
    page.route(format!("**/api/content/records/{id}*"), |_| async {
        RouteAction::json_status(404, api_error("Document not found."))
    })
    .await?;
    versions.click().await?;
    page.get_by_text("This file does not exist, or you have no access to it.")
        .wait_for()
        .await?;
    assert_eq!(page.get_by_text("lease.pdf").count().await?, 0);
    page.close().await
}
