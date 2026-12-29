use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    DEFAULT_TIMESTAMP, api_error, api_error_with_code, asks_first, changed, content_file_view,
    document_detail, empty_circles_response, empty_overview, empty_relations_response,
    owner_member, shared_household_doc, signed_in_me, signed_in_me_builder, uploaded_file,
};
use myctx_browser_tests::{FilePayload, NameMatch, RouteAction, WasmTestEnv};
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::records::{
    ContentDocumentDetailResponse, ContentFileView, SetSensitiveRequest,
};
use myctx_console_api::transfers::{
    MultipartInitResponse, MultipartPartResponse, MultipartStatusResponse, MultipartUploadStatus,
};
use myctx_types::{RecordUuid, Sha256Hex, StoreName, UploadUuid, VersionUuid};
use tokio::sync::{Mutex, Notify, watch};

fn make_file(idx: usize) -> Result<ContentFileView> {
    let is_pdf = idx % 2 == 1;
    let id = RecordUuid::parse(&format!("01950000-0000-7000-8000-00000000f30{idx}"))?;
    let filename = if is_pdf {
        format!("doc-{idx}.pdf")
    } else {
        format!("photo-{idx}.png")
    };
    let mime_type = if is_pdf {
        "application/pdf"
    } else {
        "image/png"
    };
    let mut file = content_file_view(id, filename, mime_type);
    file.size_bytes = Some(10_240 * u64::try_from(idx)?);
    file.description = format!("File {idx}");
    file.sensitive = idx == 1;
    file.preview_kind = Some(if is_pdf {
        myctx_console_api::records::PreviewKind::Pdf
    } else {
        myctx_console_api::records::PreviewKind::Image
    });
    file.version = if idx == 1 { 2 } else { 1 };
    file.revision = file.version;
    file.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0);
    Ok(file)
}

fn receipts_doc(
    doc_id: RecordUuid,
    files: Vec<ContentFileView>,
) -> Result<ContentDocumentDetailResponse> {
    let mut doc = document_detail(doc_id, "alice", "Receipts", "Bundle")?;
    doc.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    doc.members = vec![owner_member("alice")?];
    doc.files = files;
    Ok(doc)
}

#[tokio::test]
async fn delayed_attachment_upload_guards_panel_switches_until_upload_persists_and_hides_file_input()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-000000000901")?;
    let file_id = RecordUuid::parse("01950000-0000-7000-8000-000000000902")?;
    let saved_file: Arc<Mutex<Option<ContentFileView>>> = Arc::new(Mutex::new(None));
    let upload_started = Arc::new(Notify::new());
    let (upload_gate_tx, upload_gate_rx) = watch::channel(false);

    let me = signed_in_me_builder()
        .with_uploads(UploadCapabilitiesView {
            multipart_enabled: false,
            single_shot_enabled: true,
            upload_cutoff_bytes: 5 * 1024 * 1024,
            max_blob_bytes: 5 * 1024 * 1024,
        })
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let uploaded_file_route = Arc::clone(&saved_file);
    let upload_started_route = Arc::clone(&upload_started);
    page.route(
        format!("**/api/content/{{records/{doc_id},files}}*"),
        move |req| {
            let uploaded_file_route = Arc::clone(&uploaded_file_route);
            let upload_started_route = Arc::clone(&upload_started_route);
            let mut upload_gate_rx = upload_gate_rx.clone();
            async move {
                let Ok(parsed) = req.parsed_url() else {
                    return RouteAction::Continue;
                };
                let path = parsed.path();
                if path == "/api/content/files" {
                    if req.method == "POST" {
                        if !req.has_csrf("fixture") {
                            return RouteAction::json_status(403, api_error("Missing CSRF token"));
                        }
                        upload_started_route.notify_one();
                        drop(upload_gate_rx.wait_for(|&released| released).await);
                        let mut file_meta =
                            content_file_view(file_id, "delayed-note.txt", "text/plain");
                        file_meta.size_bytes = Some(12);
                        file_meta.preview_kind =
                            Some(myctx_console_api::records::PreviewKind::Text);
                        file_meta.created_at =
                            myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0);
                        *uploaded_file_route.lock().await = Some(file_meta);
                        return RouteAction::from_result((|| -> Result<RouteAction> {
                            Ok(RouteAction::json_status(
                                201,
                                uploaded_file(
                                    file_id,
                                    Some(doc_id),
                                    "delayed-note.txt",
                                    "text/plain",
                                    12,
                                )?,
                            ))
                        })());
                    }
                    return RouteAction::method_not_allowed(&req.method);
                }
                if path == format!("/api/content/records/{doc_id}") {
                    let current_files: Vec<ContentFileView> = uploaded_file_route
                        .lock()
                        .await
                        .clone()
                        .into_iter()
                        .collect();
                    let Ok(mut doc) =
                        document_detail(doc_id, "alice", "Delayed Upload Doc", "Body text")
                    else {
                        return RouteAction::Abort;
                    };
                    doc.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0);
                    doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0);
                    doc.files = current_files;
                    return RouteAction::json(doc);
                }
                RouteAction::Continue
            }
        },
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("heading", Some(NameMatch::exact("Delayed Upload Doc")))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Attached files")))
        .click()
        .await?;

    let file_input = page.get_by_label("Choose file to attach");
    let display = file_input
        .evaluate("(el) => getComputedStyle(el).display")
        .await?;
    assert_eq!(
        display.as_str(),
        Some("none"),
        "hidden file input with .u-hidden must compute to display: none"
    );

    file_input
        .set_input_files(&[FilePayload::new(
            "delayed-note.txt",
            "text/plain",
            b"hello world!".to_vec(),
        )])
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Confirm upload")))
        .click()
        .await?;
    upload_started.notified().await;

    // Filename appears in progress card immediately, before persistence completes.
    page.get_by_text(NameMatch::exact("delayed-note.txt"))
        .first()
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("link", Some(NameMatch::exact("Download delayed-note.txt")))
            .count()
            .await?,
        0
    );

    // Attempting to switch panels during an active upload is guarded rather than aborting silently.
    page.get_by_role("button", Some(NameMatch::exact("Access and sharing")))
        .click()
        .await?;
    page.get_by_text("Wait for or cancel the active upload before switching panels.")
        .wait_for()
        .await?;

    // Once the upload resolves, the Download link appears and panel switching succeeds.
    let _prev = upload_gate_tx.send_replace(true);
    page.get_by_role("link", Some(NameMatch::exact("Download delayed-note.txt")))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Access and sharing")))
        .click()
        .await?;
    page.get_by_role("region", Some(NameMatch::contains("People with access")))
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn attachments_panel_supports_6_plus_file_type_pills_and_inspector_5_file_cap() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f301")?;
    let initial_files: Vec<ContentFileView> = (1..=7).map(make_file).collect::<Result<_>>()?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;

    // Register general document route before relations sub-route (LIFO).
    page.route_json(
        format!("**/api/content/records/{doc_id}*"),
        receipts_doc(doc_id, initial_files)?,
    )
    .await?;
    let mut relations = empty_relations_response(doc_id);
    relations.access.members = vec![owner_member("alice")?];
    page.route_json(
        format!("**/api/content/records/{doc_id}/relations*"),
        relations,
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}&view=files")))
        .await?;

    // 1. Inspector 5-file cap + Sensitive prefix + View all 7 files button.
    page.get_by_role("button", Some(NameMatch::regex(r"Sensitive .* doc-1\.pdf")))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("View all 7 files")))
        .wait_for()
        .await?;

    // 2. Type filter pills (All 7 / PDFs 4 / Images 3) filter rows accurately.
    let pills = page.get_by_role("group", Some(NameMatch::contains("Filter by file type")));
    pills
        .get_by_role("button", Some(NameMatch::regex("PDFs 4")))
        .click()
        .await?;
    assert_eq!(page.locator(".files-row").count().await?, 4);
    pills
        .get_by_role("button", Some(NameMatch::regex("Images 3")))
        .click()
        .await?;
    assert_eq!(page.locator(".files-row").count().await?, 3);
    pills
        .get_by_role("button", Some(NameMatch::regex("All 7")))
        .click()
        .await?;
    assert_eq!(page.locator(".files-row").count().await?, 7);

    page.close().await
}

#[tokio::test]
async fn attachments_panel_changes_whether_a_file_is_sensitive() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f3d0")?;
    let file0_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f301")?;

    let initial_files: Vec<ContentFileView> = (1..=7).map(make_file).collect::<Result<_>>()?;
    let files = Arc::new(Mutex::new(initial_files));
    let saved: Arc<Mutex<Option<SetSensitiveRequest>>> = Arc::new(Mutex::new(None));

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;

    let files_doc_route = Arc::clone(&files);
    page.route(format!("**/api/content/records/{doc_id}*"), move |req| {
        let files_doc_route = Arc::clone(&files_doc_route);
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == format!("/api/content/records/{doc_id}/relations") {
                let mut relations = empty_relations_response(doc_id);
                let Ok(owner) = owner_member("alice") else {
                    return RouteAction::Abort;
                };
                relations.access.members = vec![owner];
                return RouteAction::json(relations);
            }
            if path == format!("/api/content/records/{doc_id}") {
                let current_files = files_doc_route.lock().await.clone();
                return RouteAction::from_result(
                    receipts_doc(doc_id, current_files).map(RouteAction::json),
                );
            }
            RouteAction::Continue
        }
    })
    .await?;

    let saved_route = Arc::clone(&saved);
    page.route("**/api/content/records/sensitive", move |req| {
        let files = Arc::clone(&files);
        let saved_route = Arc::clone(&saved_route);
        async move {
            if req.method != "PUT" {
                return RouteAction::method_not_allowed(&req.method);
            }
            if !req.has_csrf("fixture") {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let payload = match req.post_data_as::<SetSensitiveRequest>() {
                Ok(payload) => payload,
                Err(err) => {
                    return RouteAction::json_status(400, api_error(err.to_string()));
                }
            };
            if !payload.sensitive && payload.seen.is_none() {
                return asks_first(
                    &"a".repeat(64),
                    "Make \"doc-1.pdf\" ordinary",
                    "The search can use its text.",
                    &[],
                );
            }
            if let Some(first) = files.lock().await.first_mut() {
                first.sensitive = payload.sensitive;
            }
            *saved_route.lock().await = Some(payload);
            RouteAction::json(changed(file0_id, 3))
        }
    })
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}&view=files")))
        .await?;

    let first = page
        .locator(".files-row")
        .filter_has_text("doc-1.pdf")
        .first();
    first
        .get_by_role("button", Some(NameMatch::exact("Mark as not sensitive")))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::exact("Mark as not sensitive")))
        .click()
        .await?;
    first
        .get_by_role("button", Some(NameMatch::exact("Mark as sensitive")))
        .wait_for()
        .await?;
    assert_eq!(
        saved.lock().await.clone(),
        Some(SetSensitiveRequest {
            ids: vec![file0_id],
            expected_revisions: BTreeMap::from([(file0_id, 2)]),
            sensitive: false,
            seen: Some(Sha256Hex::try_new("a".repeat(64))?),
            reason: None,
        })
    );

    // Earlier versions are on the page of the file.
    first
        .get_by_role("link", Some(NameMatch::exact("Versions (v2)")))
        .wait_for()
        .await?;

    // The other way, the person hears first what is lost.
    first
        .get_by_role("button", Some(NameMatch::exact("Mark as sensitive")))
        .click()
        .await?;
    page.get_by_role("dialog", None)
        .get_by_text(
            "The saved text of PDFs and scans is deleted for good, also that of earlier versions.",
        )
        .wait_for()
        .await?;
    page.screenshots("file-sensitive").await?;

    // The draft of an edit on the page of the file goes too.
    let key = format!("lc_doc_draft:0:{file0_id}");
    page.eval_json(&format!("(sessionStorage.setItem('{key}', '4711'), true)"))
        .await?;
    page.get_by_role("dialog", None)
        .get_by_role("button", Some(NameMatch::exact("Mark as sensitive")))
        .click()
        .await?;
    page.get_by_text("The file is now sensitive.")
        .wait_for()
        .await?;
    let kept = page
        .eval_json(&format!("sessionStorage.getItem('{key}') === null"))
        .await?;
    assert_eq!(kept, serde_json::json!(true));

    page.close().await
}

#[tokio::test]
async fn attachments_panel_multipart_upload_retries_409_completion_in_progress() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f301")?;
    let upload_id = UploadUuid::parse("01950000-0000-7000-8000-00000000f399")?;
    let uploaded_file_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f398")?;

    let initial_files: Vec<ContentFileView> = (1..=7).map(make_file).collect::<Result<_>>()?;
    let files = Arc::new(Mutex::new(initial_files));
    let complete_attempts = Arc::new(AtomicUsize::new(0));

    let me_multipart = signed_in_me_builder()
        .with_uploads(UploadCapabilitiesView {
            multipart_enabled: true,
            single_shot_enabled: false,
            upload_cutoff_bytes: 4,
            max_blob_bytes: 26_214_400,
        })
        .build()?;
    page.route_json("**/api/me", me_multipart).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;

    let files_doc_route = Arc::clone(&files);
    let complete_attempts_route = Arc::clone(&complete_attempts);
    let primary_store = StoreName::parse_strict("primary")?;
    page.route(
        format!("**/api/content/{{records/{doc_id},files}}*"),
        move |req| {
            let files_doc_route = Arc::clone(&files_doc_route);
            let complete_attempts_route = Arc::clone(&complete_attempts_route);
            let primary_store = primary_store.clone();
            async move {
                let Ok(parsed) = req.parsed_url() else {
                    return RouteAction::Continue;
                };
                let path = parsed.path();
                if path == format!("/api/content/records/{doc_id}/relations") {
                    let mut relations = empty_relations_response(doc_id);
                    let Ok(owner) = owner_member("alice") else {
                        return RouteAction::Abort;
                    };
                    relations.access.members = vec![owner];
                    return RouteAction::json(relations);
                }
                if path == format!("/api/content/records/{doc_id}") {
                    let current_files = files_doc_route.lock().await.clone();
                    return RouteAction::from_result(
                        receipts_doc(doc_id, current_files).map(RouteAction::json),
                    );
                }
                if path == "/api/content/files/multipart/init" {
                    if req.method != "POST" {
                        return RouteAction::method_not_allowed(&req.method);
                    }
                    if !req.has_csrf("fixture") {
                        return RouteAction::json_status(403, api_error("Missing CSRF token"));
                    }
                    return RouteAction::json(MultipartInitResponse {
                        upload_id,
                        version_id: VersionUuid::now_v7(),
                        document_id: Some(doc_id),
                        store_name: primary_store,
                        filename: "chunked.txt".to_string(),
                        total_size_bytes: 10,
                        part_size_bytes: 6,
                        total_parts: 2,
                        chunks_per_part: 1,
                        next_part_number: 1,
                        expires_at: myctx_browser_tests::fixtures::utc_ts(2099, 1, 1, 0, 0, 0),
                    });
                }
                if path.starts_with(&format!("/api/content/files/multipart/{upload_id}/parts/")) {
                    if req.method != "PUT" {
                        return RouteAction::method_not_allowed(&req.method);
                    }
                    if !req.has_csrf("fixture") {
                        return RouteAction::json_status(403, api_error("Missing CSRF token"));
                    }
                    let part = path
                        .rsplit('/')
                        .next()
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(1);
                    return RouteAction::json(MultipartPartResponse {
                        upload_id,
                        part_number: part,
                        next_part_number: part + 1,
                        total_parts: 2,
                        plaintext_bytes: if part == 1 { 6 } else { 4 },
                        ciphertext_bytes: if part == 1 { 6 } else { 4 },
                        uploaded_bytes: if part == 1 { 6 } else { 10 },
                        total_size_bytes: 10,
                        complete_ready: part == 2,
                        resolved_mime_type: None,
                    });
                }
                if path == format!("/api/content/files/multipart/{upload_id}/complete") {
                    if req.method != "POST" {
                        return RouteAction::method_not_allowed(&req.method);
                    }
                    if !req.has_csrf("fixture") {
                        return RouteAction::json_status(403, api_error("Missing CSRF token"));
                    }
                    let attempt = complete_attempts_route.fetch_add(1, Ordering::AcqRel) + 1;
                    if attempt == 1 {
                        return RouteAction::json_status(
                            409,
                            api_error_with_code("Finalizing", "COMPLETION_IN_PROGRESS"),
                        )
                        .with_header("Retry-After", "0");
                    }
                    let mut added =
                        content_file_view(uploaded_file_id, "chunked.txt", "text/plain");
                    added.size_bytes = Some(10);
                    added.preview_kind = Some(myctx_console_api::records::PreviewKind::Text);
                    added.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 23, 0, 0, 0);
                    files_doc_route.lock().await.push(added);
                    return RouteAction::from_result((|| -> Result<RouteAction> {
                        Ok(RouteAction::json(uploaded_file(
                            uploaded_file_id,
                            Some(doc_id),
                            "chunked.txt",
                            "text/plain",
                            10,
                        )?))
                    })());
                }
                RouteAction::Continue
            }
        },
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}&view=files")))
        .await?;

    // Multipart chunked upload retries 409 COMPLETION_IN_PROGRESS and finishes.
    page.get_by_label("Choose file to attach")
        .set_input_files(&[FilePayload::new(
            "chunked.txt",
            "text/plain",
            b"0123456789".to_vec(),
        )])
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Confirm upload")))
        .click()
        .await?;
    page.get_by_role("link", Some(NameMatch::contains("Download chunked.txt")))
        .wait_for()
        .await?;
    assert_eq!(complete_attempts.load(Ordering::Acquire), 2);

    page.close().await
}

#[tokio::test]
async fn attachments_preview_gallery_steps_between_files_with_arrow_keys() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-000000000931")?;
    let file1 = RecordUuid::parse("01950000-0000-7000-8000-000000000932")?;
    let file2 = RecordUuid::parse("01950000-0000-7000-8000-000000000933")?;

    let doc = shared_household_doc(doc_id, file1, file2)?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    for (id, name, text) in [
        (file1, "one.txt", "First file text content"),
        (file2, "two.txt", "Second file text content"),
    ] {
        page.route_json(
            format!("**/api/content/records/{id}?version=1&text_of=contents*"),
            document_detail(id, "alice", name, text)?,
        )
        .await?;
    }
    page.route_json(format!("**/api/content/records/{doc_id}*"), doc)
        .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Shared household")))
        .wait_for()
        .await?;

    // Attachments gallery preview steps from 1/2 -> 2/2 with ArrowRight.
    page.get_by_role("button", Some(NameMatch::exact("Attached files")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Preview")))
        .first()
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("1 / 2"))
        .wait_for()
        .await?;
    page.get_by_text("First file text content")
        .wait_for()
        .await?;
    page.keyboard().press("ArrowRight").await?;
    page.get_by_text(NameMatch::regex("2 / 2"))
        .wait_for()
        .await?;
    page.get_by_text("Second file text content")
        .wait_for()
        .await?;
    page.keyboard().press("Escape").await?;

    page.close().await
}

#[tokio::test]
async fn an_unfinished_upload_keeps_no_description_of_a_sensitive_file_in_the_browser() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::now_v7();
    let upload_id = UploadUuid::now_v7();
    let me = signed_in_me_builder()
        .with_uploads(UploadCapabilitiesView {
            multipart_enabled: true,
            single_shot_enabled: false,
            upload_cutoff_bytes: 4,
            max_blob_bytes: 26_214_400,
        })
        .build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;
    page.route_json(
        format!("**/api/content/records/{doc_id}*"),
        receipts_doc(doc_id, Vec::new())?,
    )
    .await?;
    let init = MultipartInitResponse {
        upload_id,
        version_id: VersionUuid::now_v7(),
        document_id: Some(doc_id),
        store_name: StoreName::parse_strict("primary")?,
        filename: "safe.txt".to_string(),
        total_size_bytes: 10,
        part_size_bytes: 10,
        total_parts: 1,
        chunks_per_part: 1,
        next_part_number: 1,
        expires_at: myctx_browser_tests::fixtures::utc_ts(2099, 1, 1, 0, 0, 0),
    };
    let refused = page
        .record_json_status(
            "**/api/content/files/multipart/init",
            "POST",
            400,
            api_error("The description is too long."),
        )
        .await?;
    page.route_json(
        "**/api/content/files/multipart/*/status",
        MultipartStatusResponse {
            upload_id,
            version_id: VersionUuid::now_v7(),
            document_id: Some(doc_id),
            store_name: StoreName::parse_strict("primary")?,
            filename: "safe.txt".to_string(),
            status: MultipartUploadStatus::Open,
            total_size_bytes: 10,
            part_size_bytes: 10,
            total_parts: 1,
            next_part_number: 1,
            uploaded_bytes: 0,
            in_flight_part: None,
            complete_ready: false,
            resolved_mime_type: None,
            computed_sha256: None,
            created_at: DEFAULT_TIMESTAMP,
            updated_at: DEFAULT_TIMESTAMP,
            expires_at: myctx_browser_tests::fixtures::utc_ts(2099, 1, 1, 0, 0, 0),
        },
    )
    .await?;
    // The connection is slow, so the person can pause.
    page.route("**/api/content/files/multipart/*/parts/*", |_| async {
        std::future::pending::<RouteAction>().await
    })
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}&view=files")))
        .await?;
    // The person chooses the same file twice, so it must look the same.
    const SAME_TIME: &str =
        "Object.defineProperty(File.prototype, 'lastModified', { get: () => 0 }) && true";
    page.eval_json(SAME_TIME).await?;
    let safe = [FilePayload::new(
        "safe.txt",
        "text/plain",
        b"0123456789".to_vec(),
    )];
    page.get_by_label("Choose file to attach")
        .set_input_files(&safe)
        .await?;
    page.get_by_label("File description (optional)")
        .fill("PIN of the safe is 4711")
        .await?;
    page.get_by_label("Other words to find it by")
        .fill("vault")
        .await?;
    page.get_by_role("checkbox", Some(NameMatch::exact("Sensitive")))
        .check()
        .await?;
    let send = page.get_by_role("button", Some(NameMatch::exact("Upload sensitive file")));
    send.click().await?;
    // A refusal keeps what the person typed, so they can send it again.
    page.get_by_text("The description is too long.")
        .wait_for()
        .await?;
    send.wait_for().await?;
    assert_eq!(refused.lock().await.len(), 1);
    let started = page
        .record_json_status(
            "**/api/content/files/multipart/init",
            "POST",
            201,
            init.clone(),
        )
        .await?;
    send.click().await?;
    page.get_by_text("Part 1 / 1").wait_for().await?;
    let pause = page.get_by_role("button", Some(NameMatch::exact("Pause")));
    pause.click().await?;
    page.get_by_text("Paused.").wait_for().await?;
    assert_eq!(
        started.lock().await[0]["description"],
        "PIN of the safe is 4711"
    );
    // Everybody who finds the file could read these words.
    let sent = started.lock().await[0].to_string();
    assert!(!sent.contains("vault"), "{sent}");
    let stored = page
        .eval_json("JSON.stringify({...sessionStorage})")
        .await?
        .to_string();
    assert!(stored.contains("safe.txt"), "{stored}");
    assert!(!stored.contains("4711"), "{stored}");

    // The upload goes on, it does not start again.
    let part = page.watch_request(|url, _| url.path().ends_with("/parts/1"));
    page.get_by_role("button", Some(NameMatch::exact("Resume")))
        .click()
        .await?;
    part.await?;
    pause.click().await?;
    page.get_by_text("Paused.").wait_for().await?;
    page.reload().await?;
    page.get_by_text("Unfinished upload:").wait_for().await?;
    assert_eq!(page.get_by_text("4711").count().await?, 0);
    assert_eq!(started.lock().await.len(), 1);

    // Without a description now. The upload from before has one, so this is another upload.
    page.eval_json(SAME_TIME).await?;
    page.get_by_label("Choose file to attach")
        .set_input_files(&safe)
        .await?;
    page.get_by_role("checkbox", Some(NameMatch::exact("Sensitive")))
        .check()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Upload sensitive file")))
        .click()
        .await?;
    page.get_by_text("Part 1 / 1").wait_for().await?;
    assert_eq!(started.lock().await.len(), 2);

    // The person chooses another file during the pause. The server does not know the first one any more and refuses it.
    pause.click().await?;
    page.get_by_text("Paused.").wait_for().await?;
    page.get_by_label("Choose file to attach")
        .set_input_files(&[FilePayload::new("other.txt", "text/plain", b"x".to_vec())])
        .await?;
    let review = page.locator("section[aria-label='Review upload'] strong");
    review.wait_for().await?;
    let answer = async |path: &str, status: u16, message: &'static str| {
        page.route(
            format!("**/api/content/files/multipart/{path}"),
            move |_| async move { RouteAction::json_status(status, api_error(message)) },
        )
        .await
    };
    answer("*/status", 404, "Not found").await?;
    answer("init", 400, "No room for it.").await?;
    page.get_by_role("button", Some(NameMatch::exact("Resume")))
        .click()
        .await?;
    page.get_by_text("No room for it.").wait_for().await?;
    assert_eq!(review.text_content().await?, "other.txt");

    // Nobody knows whether the server has it now, so nothing invites to send it again.
    answer("init", 503, "Busy.").await?;
    page.get_by_role("button", Some(NameMatch::exact("Confirm upload")))
        .click()
        .await?;
    page.get_by_text("Busy.").wait_for().await?;
    assert_eq!(review.count().await?, 0);

    // The server accepts the upload, but not its part. The fields are not wrong then.
    page.record_json_status("**/api/content/files/multipart/init", "POST", 201, init)
        .await?;
    answer("*/parts/*", 400, "The part is broken.").await?;
    let choose = async |name: &str| {
        let file = FilePayload::new(name, "text/plain", b"x".to_vec());
        page.get_by_label("Choose file to attach")
            .set_input_files(&[file])
            .await?;
        page.get_by_role("button", Some(NameMatch::exact("Confirm upload")))
            .click()
            .await
    };
    choose("second.txt").await?;
    page.get_by_text("The part is broken.").wait_for().await?;
    assert_eq!(review.count().await?, 0);

    // The answer to a cancelled upload comes late, and changes nothing of the next one.
    page.route("**/api/content/files/multipart/*/parts/*", |_| async {
        std::future::pending::<RouteAction>().await
    })
    .await?;
    let late = Arc::new(Notify::new());
    let wait = Arc::clone(&late);
    page.route(
        format!("**/api/content/files/multipart/{upload_id}"),
        move |_| {
            let wait = Arc::clone(&wait);
            async move {
                wait.notified().await;
                RouteAction::json_status(503, api_error("Try later."))
            }
        },
    )
    .await?;
    choose("third.txt").await?;
    page.get_by_text("Part 1 / 1").wait_for().await?;
    pause.click().await?;
    page.get_by_text("Paused.").wait_for().await?;
    let cancelled = page.watch_request(move |url, _| url.path().ends_with(&upload_id.to_string()));
    page.get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    cancelled.await?;
    let part = page.watch_request(|url, _| url.path().ends_with("/parts/1"));
    choose("fourth.txt").await?;
    part.await?;
    late.notify_one();
    page.get_by_text("Try later.").wait_for().await?;
    assert!(pause.is_visible().await?);
    page.close().await
}
