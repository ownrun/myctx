use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    DEFAULT_TIMESTAMP, api_error, attached_to, circle_summary, content_file_view, document_summary,
    empty_overview, empty_records_response, file_list_entry, signed_in_me, signed_in_me_builder,
    space_summary, uploaded_file,
};
use myctx_browser_tests::{FilePayload, NameMatch, Page, RouteAction, RouteRequest, WasmTestEnv};
use myctx_console_api::access::CannotSee;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::search::{ContentDocumentSummary, ContentOverviewResponse, RecordsResponse};
use myctx_console_api::transfers::{
    MultipartInitRequest, MultipartInitResponse, MultipartPartResponse,
};
use myctx_types::{
    AclRole, DocumentBody, PageNumber, RecordPrefix, RecordUuid, SpaceName, StoreName, UploadUuid,
    Username, VersionUuid,
};
use tokio::sync::{Mutex, Notify};

const FILTER: &str = "Filter documents and files";

#[tokio::test]
async fn files_view_shows_personal_circle_space_menu_details_type_filter_chips_and_2_step_dropzone_upload_flow()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f801")?;
    let file_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f802")?;
    let second_file_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f803")?;
    let third_file_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f804")?;
    let uploaded_file_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f809")?;
    let uploaded = Arc::new(Mutex::new(Vec::new()));

    let me = signed_in_me_builder()
        .with_uploads(UploadCapabilitiesView {
            multipart_enabled: false,
            single_shot_enabled: true,
            upload_cutoff_bytes: 5 * 1024 * 1024,
            max_blob_bytes: 25 * 1024 * 1024,
        })
        .build()?;
    page.route_json("**/api/me", me).await?;

    let mut overview = empty_overview()?;
    overview.allowed_spaces = vec![
        myctx_types::SpaceName::try_new("alice")?,
        myctx_types::SpaceName::try_new("household")?,
    ];
    overview.spaces = vec![space_summary("alice", 1)?, space_summary("household", 1)?];
    overview.circles = vec![circle_summary(
        "household",
        myctx_types::AclRole::Owner,
        true,
        "",
        2,
        1,
    )?];
    page.route_json("**/api/content/overview*", overview)
        .await?;

    let uploads = Arc::clone(&uploaded);
    page.route("**/api/content/{files*,records?*kind=file*}", move |req| {
        let uploads = Arc::clone(&uploads);
        async move {
            if req.method == "POST" {
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                uploads.lock().await.push(req.query_param("space"));
                return RouteAction::from_result((|| -> Result<RouteAction> {
                    Ok(RouteAction::json_status(
                        201,
                        uploaded_file(
                            uploaded_file_id,
                            None,
                            "receipt.pdf",
                            "application/pdf",
                            12,
                        )?,
                    ))
                })());
            }
            if req.method != "GET" {
                return RouteAction::method_not_allowed(&req.method);
            }
            let file_type = req.query_param("file_type");
            let mut resp = empty_records_response();
            if file_type.as_deref() != Some("image") {
                let mut file =
                    content_file_view(file_id, "home-policy-2026.pdf", "application/pdf");
                file.size_bytes = Some(245_760);
                file.description = "Signed renewal".to_string();
                file.preview_kind = Some(myctx_console_api::records::PreviewKind::Pdf);
                file.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);

                let attached_to = vec![attached_to(doc_id, "Home insurance 2026")];
                let Ok(mut entry) = file_list_entry(file, "household", attached_to) else {
                    return RouteAction::Abort;
                };
                entry.page = PageNumber::try_new(1).ok();
                entry.excerpt = Some("Policy declarations".to_string());
                let file = |id, name| {
                    let file = content_file_view(id, name, "application/pdf");
                    file_list_entry(file, "household", Vec::new())
                };
                let (Ok(second), Ok(third)) = (
                    file(second_file_id, "second.pdf"),
                    file(third_file_id, "third.pdf"),
                ) else {
                    return RouteAction::Abort;
                };
                // A search can repeat a file on the next page.
                if req.query_param("cursor").as_deref() == Some("2") {
                    resp.records = vec![second, third];
                } else {
                    resp.records = vec![entry, second];
                    resp.next_cursor = Some("2".to_string());
                }
            }
            RouteAction::json(resp)
        }
    })
    .await?;

    let mut doc = document_summary(doc_id, "household", "Home insurance 2026")?;
    doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    doc.file_count = 1;
    let mut docs_resp = empty_records_response();
    docs_resp.records = vec![doc];
    page.route_json("**/api/content/records?*kind=document*", docs_resp)
        .await?;

    // The page of a match stands behind the name. An older link still leads to the files.
    let policy = page.get_by_role(
        "link",
        Some(NameMatch::regex(r"^home-policy-2026\.pdf . p\. 1$")),
    );
    page.goto(&env.url("/?tab=files")).await?;
    policy.wait_for().await?;
    page.get_by_role("button", Some(NameMatch::exact("Load more")))
        .click()
        .await?;
    page.get_by_text("3 files").wait_for().await?;
    for name in ["second.pdf", "third.pdf"] {
        let link = page.get_by_role("link", Some(NameMatch::exact(name)));
        assert_eq!(link.count().await?, 1, "{name}");
    }

    // 1. Space menu shows Personal / Circle details.
    page.get_by_role("button", Some(NameMatch::contains("Switch space scope")))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("alice.*Personal")))
        .wait_for()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("household.*Circle")))
        .click()
        .await?;
    page.wait_for_url(|url| url.query() == Some("kind=file&space=household"))
        .await?;

    // 2. Type menu filters and renders an active chip inside collection-canvas.
    page.get_by_role("button", Some(NameMatch::contains(FILTER)))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::exact("Images")))
        .click()
        .await?;
    page.locator(".collection-canvas .active-filter-pill")
        .filter_has_text("Images")
        .wait_for()
        .await?;
    policy.wait_for_detached().await?;
    page.locator(".active-filter-pill")
        .filter_has_text("Images")
        .click()
        .await?;
    policy.wait_for().await?;

    // 3. Clicking Upload shows the dashed dropzone first (NOT destination tabs before choosing a file).
    page.get_by_role("button", Some(NameMatch::exact("Upload")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Drop a file here or click to select"))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("tab", Some(NameMatch::contains("On its own")))
            .count()
            .await?,
        0
    );

    // 4. A file dropped on the list is staged with picked-file-bar + destination tabs, and goes up on its own.
    page.get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    page.locator(".upload-picker").wait_for_detached().await?;
    page.eval_json(
        "(() => {
            const dataTransfer = new DataTransfer();
            dataTransfer.items.add(new File(['%PDF-1.4'], 'receipt.pdf', { type: 'application/pdf' }));
            const list = document.querySelector('.doc-table');
            return ['dragenter', 'dragover', 'drop'].map((kind) => list.dispatchEvent(
                new DragEvent(kind, { bubbles: true, cancelable: true, dataTransfer })));
        })()",
    )
    .await?;
    page.locator(".picked-file-name")
        .filter_has_text("receipt.pdf")
        .wait_for()
        .await?;
    page.get_by_role("tab", Some(NameMatch::contains("On its own")))
        .wait_for()
        .await?;
    page.get_by_role("tab", Some(NameMatch::contains("Attach to document")))
        .wait_for()
        .await?;
    // The list shows the circle, but nobody shares a file by accident.
    page.get_by_text("Only you see it until you share it.")
        .wait_for()
        .await?;
    let counts = page.watch_response(|url, _| url.path() == "/api/content/overview");
    page.get_by_role("button", Some(NameMatch::exact("Upload file")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Uploaded receipt.pdf to alice."))
        .wait_for()
        .await?;
    assert_eq!(*uploaded.lock().await, [Some("alice".to_string())]);
    drop(counts.await?);

    page.close().await
}

#[tokio::test]
async fn space_menus_offer_spaces_of_directly_shared_documents() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f811")?;

    // Alice is in no circle. Mom shared one document with her.
    page.route_json("**/api/me", signed_in_me()?).await?;
    let mut overview = empty_overview()?;
    overview.allowed_spaces = vec![myctx_types::SpaceName::try_new("alice")?];
    overview.spaces = vec![space_summary("alice", 0)?, space_summary("mom", 1)?];
    overview.total_documents = 1;
    page.route_json("**/api/content/overview*", overview)
        .await?;
    let mut documents = empty_records_response();
    documents.records = vec![document_summary(doc_id, "mom", "Home insurance")?];
    page.route_json("**/api/content/records?*", documents)
        .await?;

    page.goto(&env.url("/")).await?;
    let space_menu = page.get_by_role("button", Some(NameMatch::contains("Switch space scope")));
    space_menu.click().await?;
    let mom = page.get_by_role("menuitem", Some(NameMatch::regex("mom.*Shared with me")));
    mom.wait_for().await?;

    page.close().await
}

/// Alice writes in the circle household and only reads in the circle school.
fn overview_with_circles() -> Result<ContentOverviewResponse> {
    let mut overview = empty_overview()?;
    overview.allowed_spaces = ["alice", "household", "school"]
        .into_iter()
        .map(SpaceName::try_new)
        .collect::<Result<_, _>>()?;
    overview.spaces = vec![space_summary("alice", 1)?, space_summary("household", 1)?];
    overview.circles = vec![
        circle_summary("household", AclRole::Write, true, "", 2, 1)?,
        circle_summary("school", AclRole::Read, false, "", 2, 1)?,
    ];
    Ok(overview)
}

fn entry(name: &str, space: &str, prefix: &str) -> Result<ContentDocumentSummary> {
    let file = content_file_view(RecordUuid::now_v7(), name, "application/pdf");
    let mut entry = file_list_entry(file, space, Vec::new())?;
    entry.prefix = RecordPrefix::try_new(prefix)?;
    Ok(entry)
}

async fn sign_in(page: &Page, multipart: bool) -> Result<()> {
    let me = signed_in_me_builder()
        .with_uploads(UploadCapabilitiesView {
            multipart_enabled: multipart,
            single_shot_enabled: !multipart,
            upload_cutoff_bytes: 4,
            max_blob_bytes: 25 * 1024 * 1024,
        })
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", overview_with_circles()?)
        .await
}

async fn choose_file(page: &Page, name: &str, text: &str) -> Result<()> {
    page.get_by_role("button", Some(NameMatch::exact("Upload")))
        .click()
        .await?;
    page.get_by_label("Choose a file to upload")
        .set_input_files(&[FilePayload::new(
            name,
            "text/plain",
            text.as_bytes().to_vec(),
        )])
        .await
}

#[tokio::test]
async fn an_upload_shows_where_it_goes_and_attaching_moves_it_nowhere() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let document = RecordUuid::now_v7();
    sign_in(&page, false).await?;
    let mut trip = document_summary(document, "household", "Summer trip")?;
    trip.prefix = RecordPrefix::try_new("Travel/2026")?;
    let mut documents = empty_records_response();
    documents.records = vec![trip];
    page.route_json("**/api/content/records?*kind=document*", documents)
        .await?;
    let posted: Arc<Mutex<Vec<RouteRequest>>> = Arc::default();
    let posts = Arc::clone(&posted);
    page.route("**/api/content/{files*,records?*kind=file*}", move |req| {
        let posts = Arc::clone(&posts);
        async move {
            if req.method != "POST" {
                return RouteAction::json(empty_records_response());
            }
            let attached = req.query_param("attach_to").map(|_| document);
            let answer =
                uploaded_file(RecordUuid::now_v7(), attached, "lease.txt", "text/plain", 5);
            posts.lock().await.push(req);
            RouteAction::from_result(answer.map(|file| RouteAction::json_status(201, file)))
        }
    })
    .await?;

    // Another name, a circle, a prefix, and sensitive.
    page.goto(&env.url("/?kind=file")).await?;
    choose_file(&page, "IMG_1.txt", "lease").await?;
    page.get_by_text("Only you see it until you share it.")
        .wait_for()
        .await?;
    page.get_by_label("Filename").fill("lease.txt").await?;
    page.get_by_role("button", Some(NameMatch::contains("Space: alice")))
        .click()
        .await?;
    // Nobody can add to a circle that they only read.
    assert_eq!(
        page.get_by_role("menuitem", Some(NameMatch::contains("school")))
            .count()
            .await?,
        0
    );
    page.get_by_role("menuitem", Some(NameMatch::contains("household")))
        .click()
        .await?;
    page.get_by_text("Everybody in household sees it.")
        .wait_for()
        .await?;
    page.get_by_label("Prefix").fill("House/Lease").await?;
    page.get_by_role("checkbox", Some(NameMatch::exact("Sensitive")))
        .check()
        .await?;
    page.screenshots("files-upload").await?;
    page.get_by_role("button", Some(NameMatch::exact("Upload sensitive file")))
        .click()
        .await?;
    page.get_by_text("Uploaded lease.txt").wait_for().await?;

    // Attaching shares nothing. The place of the document is only offered.
    let to_document = page.get_by_role("tab", Some(NameMatch::exact("Attach to document")));
    let words = page.locator(r#"input[placeholder="Search documents..."]"#);
    choose_file(&page, "ticket.txt", "x").await?;
    to_document.click().await?;
    words.fill("trip").await?;
    page.get_by_role("option", Some(NameMatch::contains("Summer trip")))
        .click()
        .await?;
    let offer = page.get_by_role(
        "button",
        Some(NameMatch::exact(
            "Use the place of the document: household / Travel/2026",
        )),
    );
    offer.wait_for().await?;
    page.screenshots("files-attach").await?;
    let attach = page.get_by_role("button", Some(NameMatch::exact("Attach file")));
    attach.click().await?;
    page.get_by_text("Attached lease.txt").wait_for().await?;
    // The next file starts without the choices of the one before.
    choose_file(&page, "ticket.txt", "x").await?;
    page.get_by_role("button", Some(NameMatch::exact("Upload file")))
        .wait_for()
        .await?;
    to_document.click().await?;
    assert_eq!(words.input_value().await?, "");
    page.get_by_role("option", Some(NameMatch::contains("Summer trip")))
        .click()
        .await?;
    offer.click().await?;
    offer.wait_for_detached().await?;
    attach.click().await?;
    page.locator(".upload-picker").wait_for_detached().await?;
    // The message of the first upload can still be there, so wait for the request itself.
    tokio::time::timeout(Duration::from_secs(10), async {
        while posted.lock().await.len() < 3 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?;

    let on = document.to_string();
    let places: Vec<_> = posted
        .lock()
        .await
        .iter()
        .map(|req| ["space", "prefix", "attach_to", "sensitive"].map(|key| req.query_param(key)))
        .collect();
    let place = |values: [Option<&str>; 4]| values.map(|value| value.map(str::to_owned));
    assert_eq!(
        places,
        [
            place([Some("household"), Some("House/Lease"), None, Some("true")]),
            place([Some("alice"), Some(""), Some(&on), None]),
            place([Some("household"), Some("Travel/2026"), Some(&on), None]),
        ]
    );
    page.close().await
}

/// The server knows more rules than the console, so the person corrects the form instead of filling it in again.
#[tokio::test]
async fn a_refused_upload_keeps_what_the_person_typed() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page, false).await?;
    page.route_json("**/api/content/records?*", empty_records_response())
        .await?;
    let answers = Arc::new(Mutex::new(vec![
        RouteAction::json_status(503, api_error("Busy.")),
        RouteAction::json_status(
            201,
            uploaded_file(RecordUuid::now_v7(), None, "lease.txt", "text/plain", 5)?,
        ),
        RouteAction::json_status(400, api_error("A search alias is too long.")),
    ]));
    page.route("**/api/content/files?*", move |_| {
        let answers = Arc::clone(&answers);
        async move { answers.lock().await.pop().unwrap_or(RouteAction::Abort) }
    })
    .await?;
    page.goto(&env.url("/?kind=file")).await?;
    choose_file(&page, "lease.txt", "lease").await?;
    let description = page.get_by_label("File description (optional)");
    description.fill("Two years with Lee").await?;
    page.get_by_label("Prefix").fill("House/Lease").await?;
    let send = page.get_by_role("button", Some(NameMatch::exact("Upload file")));
    send.click().await?;
    page.get_by_text("A search alias is too long.")
        .wait_for()
        .await?;
    send.wait_for().await?;
    assert_eq!(description.input_value().await?, "Two years with Lee");
    assert_eq!(
        page.get_by_label("Prefix").input_value().await?,
        "House/Lease"
    );
    page.screenshots("files-upload-refused").await?;
    send.click().await?;
    page.get_by_text("Uploaded lease.txt").wait_for().await?;
    send.wait_for_detached().await?;

    // Nothing of it stays for the next file.
    choose_file(&page, "ticket.txt", "x").await?;
    send.wait_for().await?;
    assert_eq!(description.input_value().await?, "");

    // Nobody knows whether the server has it now, so nothing invites to send it again.
    send.click().await?;
    page.get_by_text("Could not confirm upload.")
        .wait_for()
        .await?;
    assert_eq!(send.count().await?, 0);
    page.close().await
}

#[tokio::test]
async fn a_large_file_goes_up_in_parts_and_old_unfinished_uploads_are_gone() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let upload_id = UploadUuid::now_v7();
    sign_in(&page, true).await?;
    page.route_json(
        "**/api/content/records?*kind=document*",
        empty_records_response(),
    )
    .await?;
    let started: Arc<Mutex<Vec<MultipartInitRequest>>> = Arc::default();
    let starts = Arc::clone(&started);
    page.route("**/api/content/{files*,records?*kind=file*}", move |req| {
        let starts = Arc::clone(&starts);
        async move {
            if req.url.ends_with("/init") {
                let Ok(init) = req.post_data_as::<MultipartInitRequest>() else {
                    return RouteAction::Abort;
                };
                let filename = init.filename.to_string();
                starts.lock().await.push(init);
                return RouteAction::from_result(
                    StoreName::parse_strict("primary")
                        .map(|store_name| {
                            RouteAction::json_status(
                                201,
                                MultipartInitResponse {
                                    upload_id,
                                    version_id: VersionUuid::now_v7(),
                                    document_id: None,
                                    store_name,
                                    filename,
                                    total_size_bytes: 10,
                                    part_size_bytes: 6,
                                    total_parts: 2,
                                    chunks_per_part: 1,
                                    next_part_number: 1,
                                    expires_at: myctx_browser_tests::fixtures::utc_ts(
                                        2099, 1, 1, 0, 0, 0,
                                    ),
                                },
                            )
                        })
                        .map_err(Into::into),
                );
            }
            if req.url.contains("/parts/") {
                let last = req.url.ends_with("/2");
                return RouteAction::json(MultipartPartResponse {
                    upload_id,
                    part_number: if last { 2 } else { 1 },
                    next_part_number: if last { 3 } else { 2 },
                    total_parts: 2,
                    plaintext_bytes: if last { 4 } else { 6 },
                    ciphertext_bytes: if last { 4 } else { 6 },
                    uploaded_bytes: if last { 10 } else { 6 },
                    total_size_bytes: 10,
                    complete_ready: last,
                    resolved_mime_type: None,
                });
            }
            if req.url.ends_with("/complete") {
                return RouteAction::from_result(
                    uploaded_file(RecordUuid::now_v7(), None, "film.txt", "text/plain", 10)
                        .map(RouteAction::json),
                );
            }
            RouteAction::json(empty_records_response())
        }
    })
    .await?;

    // Unfinished uploads: one from an old console, and one of the same file to another place.
    let user = myctx_browser_tests::fixtures::ALICE_USER_UUID;
    let stored = |name: &str| {
        format!(
            r#"{{"userId":"{user}","upload_id":"{upload_id}","filename":"{name}","size":10,
                "lastModified":0,"part_size_bytes":6,"total_parts":2,"description":"",
                "target":{{"new":{{"filename":null,"space":"household","prefix":"Shared","attach_to":null,"sensitive":false}}}}}}"#
        )
    };
    let old = format!(
        r#"{{"userId":"{user}","documentId":"{upload_id}","isSecret":true,"uploadId":"{upload_id}",
            "filename":"passport.txt","size":10,"lastModified":0,"partSizeBytes":6,"totalParts":2}}"#
    );
    page.goto(&env.url("/?kind=file")).await?;
    let sessions = format!("[{old},{}]", stored("film.txt")).replace('\n', "");
    page.eval_json(&format!(
        "['v1','v2'].forEach(v => sessionStorage.setItem('myctx.multipart.uploads.' + v, `{sessions}`))"
    ))
    .await?;
    page.reload().await?;
    page.get_by_text("Unfinished upload:").wait_for().await?;
    page.get_by_text("To household / Shared").wait_for().await?;
    assert_eq!(page.get_by_text("passport.txt").count().await?, 0);

    choose_file(&page, "film.txt", "0123456789").await?;
    page.get_by_label("Prefix").fill("Films").await?;
    page.get_by_label("File description (optional)")
        .fill("Two lines\nabout it")
        .await?;
    page.get_by_label("Tags").fill("Holiday, home").await?;
    page.get_by_label("Other words to find it by")
        .fill("video")
        .await?;
    page.get_by_label("Ends on").fill("2027-01-31").await?;
    page.screenshots("files-upload-details").await?;
    page.get_by_role("button", Some(NameMatch::exact("Upload file")))
        .click()
        .await?;
    page.get_by_text("Uploaded film.txt").wait_for().await?;
    let started = started.lock().await;
    assert_eq!(started.len(), 1);
    assert_eq!(started[0].space, Some(SpaceName::try_new("alice")?));
    assert_eq!(started[0].prefix, Some(RecordPrefix::try_new("Films")?));
    assert_eq!(started[0].attach_to, None);
    let description = started[0].description.as_ref();
    assert_eq!(
        description.map(DocumentBody::as_str),
        Some("Two lines\nabout it")
    );
    let details = &started[0].details;
    assert_eq!(details.tags, ["holiday", "home"]);
    assert_eq!(details.search_aliases, ["video"]);
    assert_eq!(
        details.ends_on,
        Some(myctx_browser_tests::fixtures::utc_ts(2027, 1, 31, 0, 0, 0))
    );
    page.close().await
}

/// The list leaves archived files out, so it can be empty while the filter still finds some.
#[tokio::test]
async fn only_archived_files_are_found_with_the_filter() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page, false).await?;
    let mut overview = overview_with_circles()?;
    overview.archived_file_count = 1;
    page.route_json("**/api/content/overview*", overview)
        .await?;
    page.route("**/api/content/records?*", |req| async move {
        let archived = req.url.contains("archived=only");
        RouteAction::from_result(entry("old-lease.pdf", "household", "").map(|mut file| {
            file.archived_at = Some(DEFAULT_TIMESTAMP);
            RouteAction::json(RecordsResponse {
                records: if archived { vec![file] } else { Vec::new() },
                ..RecordsResponse::default()
            })
        }))
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("Nothing saved yet").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::contains(FILTER)))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::exact("Archived")))
        .click()
        .await?;
    page.get_by_role("link", Some(NameMatch::exact("old-lease.pdf")))
        .wait_for()
        .await?;
    page.locator(".doc-table .archived-badge")
        .wait_for()
        .await?;
    // It is archived already.
    let select = page.get_by_role("button", Some(NameMatch::exact("Select")));
    assert_eq!(select.count().await?, 0);
    page.close().await
}

#[tokio::test]
async fn the_list_narrows_to_a_prefix_and_to_kinds_of_files() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    sign_in(&page, false).await?;
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let asks = Arc::clone(&asked);
    page.route("**/api/content/{files*,records?*kind=file*}", move |req| {
        let asks = Arc::clone(&asks);
        async move {
            let query = req.url.split_once('?').map_or("", |(_, query)| query);
            asks.lock().await.push(query.to_owned());
            let name = match query {
                q if q.contains("archived=only") => "old-lease.pdf",
                q if q.contains("sensitive=1") => "passport.pdf",
                q if q.contains("attached=0") => "loose.pdf",
                _ => "lease.pdf",
            };
            RouteAction::from_result(entry(name, "household", "House/Lease").map(|file| {
                RouteAction::json(RecordsResponse {
                    records: vec![file],
                    ..RecordsResponse::default()
                })
            }))
        }
    })
    .await?;

    page.goto(&env.url("/?kind=file")).await?;
    page.get_by_role("button", Some(NameMatch::exact("House/Lease")))
        .click()
        .await?;
    page.locator(".active-filter-pill")
        .filter_has_text("Prefix: House/Lease")
        .wait_for()
        .await?;
    for (label, name) in [
        ("Files on no document", "loose.pdf"),
        ("Sensitive", "passport.pdf"),
        ("Archived", "old-lease.pdf"),
    ] {
        page.get_by_role("button", Some(NameMatch::contains(FILTER)))
            .click()
            .await?;
        page.get_by_role("menuitem", Some(NameMatch::exact(label)))
            .click()
            .await?;
        page.get_by_role("link", Some(NameMatch::exact(name)))
            .wait_for()
            .await?;
    }
    page.screenshots("files-list").await?;
    // The other filters stay.
    let last = asked.lock().await.last().cloned().unwrap_or_default();
    assert_eq!(
        last,
        "kind=file&space=household&prefix=House%2FLease&archived=only&attached=0&sensitive=1&sort=updated"
    );
    page.close().await
}

#[tokio::test]
async fn a_file_for_a_sensitive_document_starts_sensitive_and_leaving_does_not_stop_its_upload()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let document = RecordUuid::now_v7();
    sign_in(&page, false).await?;
    let mut passports = document_summary(document, "alice", "Passports")?;
    passports.sensitive = true;
    let mut documents = empty_records_response();
    documents.records = vec![passports];
    page.route_json("**/api/content/records?*", empty_records_response())
        .await?;
    // With words, the picker asks for the best matches and not for the newest.
    page.route("**/api/content/records?*kind=document*", move |req| {
        let answer = match (req.query_param("query").as_deref(), req.query_param("sort")) {
            (Some("pass"), None) => RouteAction::json(&documents),
            (None, _) => RouteAction::json(empty_records_response()),
            _ => RouteAction::Abort,
        };
        async move { answer }
    })
    .await?;
    let mut done = uploaded_file(
        RecordUuid::now_v7(),
        Some(document),
        "scan.txt",
        "text/plain",
        4,
    )?;
    done.cannot_see = Some(CannotSee {
        members: vec![Username::try_new("bob")?],
        circles: Vec::new(),
    });
    let release = Arc::new(Notify::new());
    let posted: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
    let (gate, posts) = (Arc::clone(&release), Arc::clone(&posted));
    page.route("**/api/content/{files*,records?*kind=file*}", move |req| {
        let (gate, posts, done) = (Arc::clone(&gate), Arc::clone(&posts), done.clone());
        async move {
            if req.method != "POST" {
                return RouteAction::json(empty_records_response());
            }
            posts.lock().await.push(req.query_param("sensitive"));
            gate.notified().await;
            RouteAction::json_status(201, done)
        }
    })
    .await?;

    page.goto(&env.url("/?kind=file&prefix=Travel")).await?;
    choose_file(&page, "scan.txt", "scan").await?;
    page.get_by_role("tab", Some(NameMatch::exact("Attach to document")))
        .click()
        .await?;
    page.locator(r#"input[placeholder="Search documents..."]"#)
        .fill("pass")
        .await?;
    page.get_by_role("option", Some(NameMatch::contains("Passports")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Attach sensitive file")))
        .click()
        .await?;
    page.get_by_text("Uploading... Cancelling may not undo a committed write.")
        .wait_for()
        .await?;

    // The person learns that the upload still runs. Another filter does not stop it.
    page.get_by_role("button", Some(NameMatch::exact("Trash")))
        .click()
        .await?;
    page.get_by_text("before leaving this page.")
        .wait_for()
        .await?;
    assert!(page.url().await?.contains("kind=file"));
    page.get_by_role("button", Some(NameMatch::exact("Clear all")))
        .first()
        .click()
        .await?;
    page.wait_for_url(|url| url.query().is_none()).await?;
    release.notify_one();
    page.get_by_role("dialog", Some(NameMatch::exact("Share scan.txt too?")))
        .get_by_text("not this sensitive file")
        .wait_for()
        .await?;
    assert_eq!(*posted.lock().await, [Some("true".to_string())]);
    page.close().await
}
