use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    api_error, circle_summary, content_file_view, document_summary, empty_documents_response,
    empty_files_response, empty_overview, file_list_entry, signed_in_me, signed_in_me_builder,
    space_summary, vault_overview,
};
use myctx_browser_tests::{FilePayload, NameMatch, RouteAction, WasmTestEnv};
use myctx_types::{DocumentUuid, FileUuid, PageNumber};
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{FileStorageKind, UploadedFileView};
use tokio::sync::Mutex;

#[tokio::test]
async fn files_view_shows_personal_circle_space_menu_details_type_filter_chips_and_2_step_dropzone_upload_flow()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000f801")?;
    let file_id = FileUuid::parse("01950000-0000-7000-8000-00000000f802")?;
    let uploaded_file_id = FileUuid::parse("01950000-0000-7000-8000-00000000f809")?;
    let uploaded_count = Arc::new(AtomicUsize::new(0));

    let me = signed_in_me_builder()
        .with_uploads(UploadCapabilitiesView {
            multipart_enabled: false,
            single_shot_enabled: true,
            upload_cutoff_bytes: 5 * 1024 * 1024,
            max_blob_bytes: 25 * 1024 * 1024,
        })
        .build()?;
    page.route_json("**/api/me", me).await?;

    let mut overview = vault_overview()?;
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

    let uploaded_count_route = Arc::clone(&uploaded_count);
    page.route("**/api/content/files*", move |req| {
        let uploaded_count_route = Arc::clone(&uploaded_count_route);
        async move {
            if req.method == "POST" {
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                uploaded_count_route.fetch_add(1, Ordering::AcqRel);
                return RouteAction::from_result((|| -> Result<RouteAction> {
                    Ok(RouteAction::json_status(
                        201,
                        UploadedFileView {
                            file_id: uploaded_file_id,
                            document_id: doc_id,
                            space: myctx_types::SpaceName::try_new("alice")?,
                            filename: "receipt.pdf".to_string(),
                            description: String::new(),
                            mime_type: "application/pdf".to_string(),
                            size_bytes: 12,
                            checksum: myctx_types::Sha256Hex::try_new("a".repeat(64))?,
                            storage: FileStorageKind::Blob,
                            external_uri: None,
                            replaced_file_id: None,
                            created_by: "alice".to_string(),
                            created_at: myctx_browser_tests::fixtures::utc_ts(
                                2026, 12, 22, 0, 0, 0,
                            ),
                        },
                    ))
                })());
            }
            if req.method != "GET" {
                return RouteAction::method_not_allowed(&req.method);
            }
            let kind = req.query_param("kind");
            let mut resp = empty_files_response();
            if kind.as_deref() != Some("image") {
                let mut file =
                    content_file_view(file_id, "home-policy-2026.pdf", "application/pdf");
                file.size_bytes = Some(245_760);
                file.description = "Signed renewal".to_string();
                file.preview_kind = Some(myctx_wire::content::PreviewKind::Pdf);
                file.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);

                let Ok(mut entry) =
                    file_list_entry(file, doc_id, "Home insurance 2026", "household")
                else {
                    return RouteAction::Abort;
                };
                entry.page = PageNumber::try_new(1).ok();
                entry.excerpt = Some("Policy declarations".to_string());
                resp.files.push(entry);
            }
            RouteAction::json(resp)
        }
    })
    .await?;

    let mut doc = document_summary(doc_id, "household", "Home insurance 2026")?;
    doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    doc.file_count = 1;
    let mut docs_resp = empty_documents_response();
    docs_resp.documents = vec![doc];
    page.route_json("**/api/content/documents*", docs_resp)
        .await?;

    page.goto(&env.url("/?tab=files")).await?;
    page.get_by_text(NameMatch::exact("home-policy-2026.pdf"))
        .wait_for()
        .await?;

    // 1. Space menu shows Personal / Circle details.
    page.get_by_role("button", Some(NameMatch::contains("Switch space scope")))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("alice.*Personal")))
        .wait_for()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("household.*Circle")))
        .wait_for()
        .await?;
    page.keyboard().press("Escape").await?;

    // 2. Type menu filters and renders active chip with Clear all inside collection-canvas.
    page.get_by_role("button", Some(NameMatch::contains("Filter files by type")))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::exact("Images")))
        .click()
        .await?;
    page.locator(".collection-canvas .active-filter-pill")
        .filter_has_text("Images")
        .wait_for()
        .await?;
    page.locator(".collection-active-chips")
        .get_by_role("button", Some(NameMatch::exact("Clear all")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("home-policy-2026.pdf"))
        .wait_for()
        .await?;

    // 3. Clicking Upload shows the dashed dropzone first (NOT destination tabs before choosing a file).
    page.get_by_role("button", Some(NameMatch::exact("Upload")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Drop a file here or click to select"))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("tab", Some(NameMatch::contains("New private document")))
            .count()
            .await?,
        0
    );

    // 4. Selecting a file stages it with picked-file-bar + destination tabs and submits privately.
    let file_input = page.locator(r#"input[aria-label="Choose a file to upload"]"#);
    file_input
        .set_input_files(&[FilePayload::new(
            "receipt.pdf",
            "application/pdf",
            b"%PDF-1.4\ntest".to_vec(),
        )])
        .await?;
    page.locator(".picked-file-name")
        .filter_has_text("receipt.pdf")
        .wait_for()
        .await?;
    page.get_by_role("tab", Some(NameMatch::contains("New private document")))
        .wait_for()
        .await?;
    page.get_by_role("tab", Some(NameMatch::contains("Attach to document")))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Upload privately")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Saved receipt.pdf as a private document."))
        .wait_for()
        .await?;
    assert_eq!(uploaded_count.load(Ordering::Acquire), 1);

    page.close().await
}

#[tokio::test]
async fn files_inline_debounce_cancels_on_revert_and_retry_recovers_after_error() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("cccccccc-cccc-4ccc-8ccc-cccccccccccc")?;
    let file_id = FileUuid::parse("dddddddd-dddd-4ddd-8ddd-dddddddddddd")?;
    let seed_id = FileUuid::parse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", vault_overview()?)
        .await?;
    page.route_json("**/api/content/documents*", empty_documents_response())
        .await?;

    let files_fail_once = Arc::new(AtomicBool::new(true));
    let file_queries: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let file_queries_route = Arc::clone(&file_queries);
    page.route("**/api/content/files*", move |req| {
        let file_queries_route = Arc::clone(&file_queries_route);
        let files_fail_once_route = Arc::clone(&files_fail_once);
        async move {
            if req.method != "GET" {
                return RouteAction::method_not_allowed(&req.method);
            }
            let q = req.query_param("q");
            file_queries_route.lock().await.push(q.clone());
            if q.as_deref() == Some("invoice")
                && files_fail_once_route.swap(false, Ordering::AcqRel)
            {
                return RouteAction::json_status(503, api_error("Files index busy"));
            }
            let mut resp = empty_files_response();
            if q.is_none() {
                let mut seed = content_file_view(seed_id, "notes-2026.pdf", "application/pdf");
                seed.preview_kind = Some(myctx_wire::content::PreviewKind::Pdf);
                seed.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
                let Ok(entry) = file_list_entry(seed, doc_id, "Notes Doc", "alice") else {
                    return RouteAction::Abort;
                };
                resp.files.push(entry);
            } else if q.as_deref() == Some("invoice") {
                let mut file = content_file_view(file_id, "invoice-2026.pdf", "application/pdf");
                file.preview_kind = Some(myctx_wire::content::PreviewKind::Pdf);
                file.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
                let Ok(entry) = file_list_entry(file, doc_id, "Invoice Doc", "alice") else {
                    return RouteAction::Abort;
                };
                resp.files.push(entry);
            }
            RouteAction::json(resp)
        }
    })
    .await?;

    page.clock().install(None).await?;
    page.goto(&env.url("/")).await?;
    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;

    // Navigate to Files: verify type-and-revert debounce cancellation, failure hides empty card, Retry recovers!
    page.get_by_role("button", Some(NameMatch::exact("Files")))
        .click()
        .await?;
    page.get_by_text("notes-2026.pdf").wait_for().await?;
    file_queries.lock().await.clear();

    let files_filter = page.locator(r#"input[data-inline-filter="true"]"#);
    files_filter.fill("tmp").await?;
    files_filter.fill("").await?;
    page.clock().run_for(260).await?;
    let recorded_file_queries = file_queries.lock().await.clone();
    assert!(recorded_file_queries.is_empty());

    files_filter.fill("invoice").await?;
    page.clock().run_for(200).await?;
    page.get_by_text("Files index busy").wait_for().await?;
    assert_eq!(page.get_by_text("No matching files").count().await?, 0);
    page.get_by_role("button", Some(NameMatch::exact("Retry")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("invoice-2026.pdf"))
        .wait_for()
        .await?;

    // Clearing the filter reloads the list. The text box must survive the reload with its focus.
    files_filter.focus().await?;
    page.eval_json("(window.filterBox = document.activeElement).tagName")
        .await?;
    files_filter.fill("").await?;
    page.clock().run_for(200).await?;
    page.get_by_text("notes-2026.pdf").wait_for().await?;
    assert_eq!(
        page.eval_json(
            "window.filterBox.isConnected && document.activeElement === window.filterBox"
        )
        .await?,
        true
    );

    page.close().await
}

#[tokio::test]
async fn space_menus_offer_spaces_of_directly_shared_documents() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000f811")?;
    let file_id = FileUuid::parse("01950000-0000-7000-8000-00000000f812")?;

    // Alice is in no circle. Mom shared one document with her.
    page.route_json("**/api/me", signed_in_me()?).await?;
    let mut overview = vault_overview()?;
    overview.allowed_spaces = vec![myctx_types::SpaceName::try_new("alice")?];
    overview.spaces = vec![space_summary("alice", 0)?, space_summary("mom", 1)?];
    overview.total_documents = 1;
    page.route_json("**/api/content/overview*", overview)
        .await?;
    let mut documents = empty_documents_response();
    documents.documents = vec![document_summary(doc_id, "mom", "Home insurance")?];
    page.route_json("**/api/content/documents*", documents)
        .await?;
    let mut files = empty_files_response();
    files.files = vec![file_list_entry(
        content_file_view(file_id, "home-policy.pdf", "application/pdf"),
        doc_id,
        "Home insurance",
        "mom",
    )?];
    page.route_json("**/api/content/files*", files).await?;

    page.goto(&env.url("/")).await?;
    let space_menu = page.get_by_role("button", Some(NameMatch::contains("Switch space scope")));
    space_menu.click().await?;
    let mom = page.get_by_role("menuitem", Some(NameMatch::regex("mom.*Personal")));
    mom.wait_for().await?;

    page.goto(&env.url("/?tab=files")).await?;
    space_menu.click().await?;
    mom.wait_for().await?;

    page.close().await
}

#[tokio::test]
async fn files_capability_empty_state_reflects_vault_access() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    // Vault-disabled Files view shows explicit vault notice.
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/content/files*", empty_files_response())
        .await?;

    page.goto(&env.url("/?tab=files")).await?;
    page.get_by_role("heading", Some(NameMatch::exact("Vault access required")))
        .wait_for()
        .await?;

    page.close().await
}
