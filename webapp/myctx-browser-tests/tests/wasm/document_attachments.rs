use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    api_error, api_error_with_code, content_file_view, document_detail, empty_circles_response,
    empty_relations_response, empty_secret_approvals, household_vault_doc, owner_member,
    signed_in_me_builder, signed_in_secrets_me, vault_overview,
};
use myctx_browser_tests::{FilePayload, NameMatch, RouteAction, WasmTestEnv};
use myctx_types::{DocumentUuid, FileUuid, StoreName, UploadUuid};
use myctx_wire::OkResponse;
use myctx_wire::auth::UploadCapabilitiesView;
use myctx_wire::content::{
    ContentDocumentDetailResponse, ContentFileTextResponse, ContentFileView, FileProtectionRequest,
    FileStorageKind, FileVersionsResponse, MultipartInitResponse, MultipartPartResponse,
    RestoreFileVersionResponse, UploadedFileView,
};
use tokio::sync::{Mutex, Notify, watch};

fn make_file(idx: usize) -> Result<ContentFileView> {
    let is_pdf = idx % 2 == 1;
    let id = FileUuid::parse(&format!("01950000-0000-7000-8000-00000000f30{idx}"))?;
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
    file.is_secret = idx == 1;
    file.preview_kind = Some(if is_pdf {
        myctx_wire::content::PreviewKind::Pdf
    } else {
        myctx_wire::content::PreviewKind::Image
    });
    file.revision = if idx == 1 { 2 } else { 1 };
    file.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0);
    Ok(file)
}

fn receipts_doc(
    doc_id: DocumentUuid,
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
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-000000000901")?;
    let file_id = FileUuid::parse("01950000-0000-7000-8000-000000000902")?;
    let uploaded_file: Arc<Mutex<Option<ContentFileView>>> = Arc::new(Mutex::new(None));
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
    page.route_json("**/api/content/overview*", vault_overview()?)
        .await?;

    let uploaded_file_route = Arc::clone(&uploaded_file);
    let upload_started_route = Arc::clone(&upload_started);
    page.route(format!("**/api/content/documents/{doc_id}*"), move |req| {
        let uploaded_file_route = Arc::clone(&uploaded_file_route);
        let upload_started_route = Arc::clone(&upload_started_route);
        let mut upload_gate_rx = upload_gate_rx.clone();
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == format!("/api/content/documents/{doc_id}/files") {
                if req.method == "POST" {
                    if !req.has_csrf("fixture") {
                        return RouteAction::json_status(403, api_error("Missing CSRF token"));
                    }
                    upload_started_route.notify_one();
                    drop(upload_gate_rx.wait_for(|&released| released).await);
                    let mut file_meta =
                        content_file_view(file_id, "delayed-note.txt", "text/plain");
                    file_meta.size_bytes = Some(12);
                    file_meta.preview_kind = Some(myctx_wire::content::PreviewKind::Text);
                    file_meta.created_at =
                        myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0);
                    *uploaded_file_route.lock().await = Some(file_meta);
                    return RouteAction::from_result((|| -> Result<RouteAction> {
                        Ok(RouteAction::json_status(
                            201,
                            UploadedFileView {
                                file_id,
                                document_id: doc_id,
                                space: myctx_types::SpaceName::try_new("alice")?,
                                filename: "delayed-note.txt".to_string(),
                                description: String::new(),
                                mime_type: "text/plain".to_string(),
                                size_bytes: 12,
                                checksum: myctx_types::Sha256Hex::try_new("0".repeat(64))?,
                                storage: FileStorageKind::Blob,
                                external_uri: None,
                                replaced_file_id: None,
                                created_by: "alice".to_string(),
                                created_at: myctx_browser_tests::fixtures::utc_ts(
                                    2026, 12, 20, 10, 0, 0,
                                ),
                            },
                        ))
                    })());
                }
                return RouteAction::method_not_allowed(&req.method);
            }
            if path == format!("/api/content/documents/{doc_id}") {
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
    })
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
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000f301")?;
    let initial_files: Vec<ContentFileView> = (1..=7).map(make_file).collect::<Result<_>>()?;

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", vault_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
        .await?;

    // Register general document route before relations sub-route (LIFO).
    page.route_json(
        format!("**/api/content/documents/{doc_id}*"),
        receipts_doc(doc_id, initial_files)?,
    )
    .await?;
    let mut relations = empty_relations_response(doc_id);
    relations.access.members = vec![owner_member("alice")?];
    page.route_json(
        format!("**/api/content/documents/{doc_id}/relations*"),
        relations,
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}&view=files")))
        .await?;

    // 1. Inspector 5-file cap + Secret prefix + View all 7 files button.
    page.get_by_role("button", Some(NameMatch::regex(r"Secret .* doc-1\.pdf")))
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
async fn attachments_panel_supports_unprotect_and_file_revision_history_restore() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000f301")?;
    let rev1_id = FileUuid::parse("01950000-0000-7000-8000-00000000f381")?;
    let file0_id = FileUuid::parse("01950000-0000-7000-8000-00000000f301")?;

    let initial_files: Vec<ContentFileView> = (1..=7).map(make_file).collect::<Result<_>>()?;
    let fallback_file = make_file(1)?;
    let files = Arc::new(Mutex::new(initial_files));
    let patched_secret: Arc<Mutex<Option<FileProtectionRequest>>> = Arc::new(Mutex::new(None));
    let restored_rev = Arc::new(AtomicBool::new(false));

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", vault_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
        .await?;

    let files_doc_route = Arc::clone(&files);
    page.route(format!("**/api/content/documents/{doc_id}*"), move |req| {
        let files_doc_route = Arc::clone(&files_doc_route);
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == format!("/api/content/documents/{doc_id}/relations") {
                let mut relations = empty_relations_response(doc_id);
                let Ok(owner) = owner_member("alice") else {
                    return RouteAction::Abort;
                };
                relations.access.members = vec![owner];
                return RouteAction::json(relations);
            }
            if path == format!("/api/content/documents/{doc_id}") {
                let current_files = files_doc_route.lock().await.clone();
                return RouteAction::from_result(
                    receipts_doc(doc_id, current_files).map(RouteAction::json),
                );
            }
            RouteAction::Continue
        }
    })
    .await?;

    let files_meta_route = Arc::clone(&files);
    let patched_secret_route = Arc::clone(&patched_secret);
    let restored_rev_route = Arc::clone(&restored_rev);
    page.route(format!("**/api/content/files/{file0_id}*"), move |req| {
        let files_meta_route = Arc::clone(&files_meta_route);
        let patched_secret_route = Arc::clone(&patched_secret_route);
        let restored_rev_route = Arc::clone(&restored_rev_route);
        let fallback_file = fallback_file.clone();
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == format!("/api/content/files/{file0_id}/versions/{rev1_id}/restore") {
                if req.method != "POST" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                restored_rev_route.store(true, Ordering::Release);
                return RouteAction::json(RestoreFileVersionResponse { file_id: file0_id });
            }
            if path == format!("/api/content/files/{file0_id}/versions") {
                if req.method != "GET" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                let first = files_meta_route
                    .lock()
                    .await
                    .first()
                    .cloned()
                    .unwrap_or(fallback_file);
                let mut v2_entry = first.clone();
                v2_entry.revision = 2;

                let mut v1_entry = first;
                v1_entry.id = rev1_id;
                v1_entry.revision = 1;
                v1_entry.size_bytes = Some(9000);
                v1_entry.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 19, 10, 0, 0);

                return RouteAction::json(FileVersionsResponse {
                    more: false,
                    versions: vec![v2_entry, v1_entry],
                });
            }
            if path == format!("/api/content/files/{file0_id}/protection") {
                if req.method != "PUT" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                let payload = match req.post_data_as::<FileProtectionRequest>() {
                    Ok(payload) => payload,
                    Err(err) => {
                        return RouteAction::json_status(
                            400,
                            api_error(format!("Invalid file protection payload: {err}")),
                        );
                    }
                };
                *patched_secret_route.lock().await = Some(payload.clone());
                let mut guard = files_meta_route.lock().await;
                if let Some(first) = guard.first_mut() {
                    first.is_secret = payload.is_secret;
                }
                drop(guard);
                return RouteAction::json(OkResponse::OK);
            }
            RouteAction::Continue
        }
    })
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}&view=files")))
        .await?;

    // 1. Remove secret protection via ConfirmModal.
    page.get_by_role(
        "button",
        Some(NameMatch::contains("Remove protection from doc-1.pdf")),
    )
    .click()
    .await?;
    page.get_by_role("button", Some(NameMatch::exact("Unprotect file")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::contains("Make secret doc-1.pdf")))
        .wait_for()
        .await?;
    let recorded_secret = patched_secret.lock().await.clone();
    assert_eq!(
        recorded_secret,
        Some(FileProtectionRequest { is_secret: false })
    );

    // 2. File revision history + restore rev 1 via ConfirmModal.
    page.get_by_role("button", Some(NameMatch::exact("History (v2)")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Restore")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Restore rev 1")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("Restored file revision rev 1"))
        .wait_for()
        .await?;
    assert!(restored_rev.load(Ordering::Acquire));

    page.close().await
}

#[tokio::test]
async fn attachments_panel_multipart_upload_retries_409_completion_in_progress() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000f301")?;
    let upload_id = UploadUuid::parse("01950000-0000-7000-8000-00000000f399")?;
    let uploaded_file_id = FileUuid::parse("01950000-0000-7000-8000-00000000f398")?;

    let initial_files: Vec<ContentFileView> = (1..=7).map(make_file).collect::<Result<_>>()?;
    let files = Arc::new(Mutex::new(initial_files));
    let complete_attempts = Arc::new(AtomicUsize::new(0));

    let me_multipart = signed_in_me_builder()
        .with_secrets()
        .with_uploads(UploadCapabilitiesView {
            multipart_enabled: true,
            single_shot_enabled: false,
            upload_cutoff_bytes: 4,
            max_blob_bytes: 26_214_400,
        })
        .build()?;
    page.route_json("**/api/me", me_multipart).await?;
    page.route_json("**/api/content/overview*", vault_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
        .await?;

    let files_doc_route = Arc::clone(&files);
    let complete_attempts_route = Arc::clone(&complete_attempts);
    let primary_store = StoreName::parse_strict("primary")?;
    page.route(format!("**/api/content/documents/{doc_id}*"), move |req| {
        let files_doc_route = Arc::clone(&files_doc_route);
        let complete_attempts_route = Arc::clone(&complete_attempts_route);
        let primary_store = primary_store.clone();
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == format!("/api/content/documents/{doc_id}/relations") {
                let mut relations = empty_relations_response(doc_id);
                let Ok(owner) = owner_member("alice") else {
                    return RouteAction::Abort;
                };
                relations.access.members = vec![owner];
                return RouteAction::json(relations);
            }
            if path == format!("/api/content/documents/{doc_id}") {
                let current_files = files_doc_route.lock().await.clone();
                return RouteAction::from_result(
                    receipts_doc(doc_id, current_files).map(RouteAction::json),
                );
            }
            if path == format!("/api/content/documents/{doc_id}/files/multipart/init") {
                if req.method != "POST" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                return RouteAction::json(MultipartInitResponse {
                    upload_id,
                    file_id: uploaded_file_id,
                    document_id: doc_id,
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
            if path.starts_with(&format!(
                "/api/content/documents/{doc_id}/files/multipart/{upload_id}/parts/"
            )) {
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
            if path
                == format!("/api/content/documents/{doc_id}/files/multipart/{upload_id}/complete")
            {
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
                let mut added = content_file_view(uploaded_file_id, "chunked.txt", "text/plain");
                added.size_bytes = Some(10);
                added.preview_kind = Some(myctx_wire::content::PreviewKind::Text);
                added.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 23, 0, 0, 0);
                files_doc_route.lock().await.push(added);
                return RouteAction::from_result((|| -> Result<RouteAction> {
                    Ok(RouteAction::json(UploadedFileView {
                        file_id: uploaded_file_id,
                        document_id: doc_id,
                        space: myctx_types::SpaceName::try_new("alice")?,
                        filename: "chunked.txt".to_string(),
                        description: String::new(),
                        mime_type: "text/plain".to_string(),
                        size_bytes: 10,
                        checksum: myctx_types::Sha256Hex::try_new("a".repeat(64))?,
                        storage: FileStorageKind::Blob,
                        external_uri: None,
                        replaced_file_id: None,
                        created_by: "alice".to_string(),
                        created_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 23, 0, 0, 0),
                    }))
                })());
            }
            RouteAction::Continue
        }
    })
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
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-000000000931")?;
    let file1 = FileUuid::parse("01950000-0000-7000-8000-000000000932")?;
    let file2 = FileUuid::parse("01950000-0000-7000-8000-000000000933")?;

    let doc = household_vault_doc(doc_id, file1, file2)?;

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", vault_overview()?)
        .await?;
    page.route_json(
        format!("**/api/content/files/{file1}/text*"),
        ContentFileTextResponse {
            id: file1,
            filename: "one.txt".to_string(),
            mime_type: "text/plain".to_string(),
            text: "First file text content".to_string(),
            truncated: false,
            total_bytes: 23,
        },
    )
    .await?;
    page.route_json(
        format!("**/api/content/files/{file2}/text*"),
        ContentFileTextResponse {
            id: file2,
            filename: "two.txt".to_string(),
            mime_type: "text/plain".to_string(),
            text: "Second file text content".to_string(),
            truncated: false,
            total_bytes: 24,
        },
    )
    .await?;
    page.route_json(format!("**/api/content/documents/{doc_id}*"), doc)
        .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role(
        "heading",
        Some(NameMatch::contains("Shared Household Vault")),
    )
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
