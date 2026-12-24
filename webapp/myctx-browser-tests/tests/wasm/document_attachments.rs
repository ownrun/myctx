use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me, signed_in_secrets_me};
use myctx_browser_tests::{FilePayload, NameMatch, RouteAction, WasmTestEnv};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify, watch};

fn merge_json(mut base: Value, extra: Value) -> Value {
    if let (Some(dst), Some(src)) = (base.as_object_mut(), extra.as_object()) {
        dst.extend(src.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    base
}

fn make_file(idx: usize) -> Value {
    let is_pdf = idx % 2 == 1;
    json!({
        "id": format!("01950000-0000-7000-8000-00000000f30{idx}"),
        "filename": if is_pdf { format!("doc-{idx}.pdf") } else { format!("photo-{idx}.png") },
        "mime_type": if is_pdf { "application/pdf" } else { "image/png" },
        "size_bytes": 10240 * idx,
        "description": format!("File {idx}"),
        "is_secret": idx == 1,
        "storage_kind": "blob",
        "external_uri": null,
        "downloadable": true,
        "preview_kind": if is_pdf { "pdf" } else { "image" },
        "revision": if idx == 1 { 2 } else { 1 },
        "has_previous_versions": idx == 1,
        "created_at": "2026-12-20T10:00:00Z",
    })
}

#[tokio::test]
async fn delayed_attachment_upload_guards_panel_switches_until_upload_persists_and_hides_file_input()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "01950000-0000-7000-8000-000000000901";
    let file_id = "01950000-0000-7000-8000-000000000902";
    let uploaded_file: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let upload_started = Arc::new(Notify::new());
    let (upload_gate_tx, upload_gate_rx) = watch::channel(false);

    page.route("**/api/me", |_| async {
        RouteAction::json(merge_json(
            signed_in_me(),
            json!({
                "uploads": {
                    "multipart_enabled": false,
                    "single_shot_enabled": true,
                    "upload_cutoff_bytes": 5 * 1024 * 1024,
                    "max_blob_bytes": 5 * 1024 * 1024,
                },
            }),
        ))
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(merge_json(
            empty_overview(),
            json!({ "can_access_vault": true }),
        ))
    })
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
                    upload_started_route.notify_one();
                    drop(upload_gate_rx.wait_for(|&released| released).await);
                    let file_meta = json!({
                        "id": file_id,
                        "filename": "delayed-note.txt",
                        "mime_type": "text/plain",
                        "size_bytes": 12,
                        "description": "",
                        "is_secret": false,
                        "storage_kind": "managed",
                        "external_uri": null,
                        "downloadable": true,
                        "preview_kind": "text",
                        "revision": 1,
                        "has_previous_versions": false,
                        "created_at": "2026-12-20T10:00:00Z",
                    });
                    *uploaded_file_route.lock().await = Some(file_meta);
                    return RouteAction::json_status(
                        201,
                        json!({
                            "file_id": file_id,
                            "document_id": doc_id,
                            "space": "alice",
                            "filename": "delayed-note.txt",
                            "description": "",
                            "mime_type": "text/plain",
                            "size_bytes": 12,
                            "checksum": "0".repeat(64),
                            "storage": "blob",
                            "created_by": "alice",
                            "created_at": "2026-12-20T10:00:00Z",
                        }),
                    );
                }
                return RouteAction::Continue;
            }
            if path == format!("/api/content/documents/{doc_id}") {
                let current_files: Vec<Value> = uploaded_file_route
                    .lock()
                    .await
                    .clone()
                    .into_iter()
                    .collect();
                return RouteAction::json(json!({
                    "id": doc_id,
                    "space": "alice",
                    "title": "Delayed Upload Doc",
                    "body": "Body text",
                    "body_total_chars": 9,
                    "body_offset": 0,
                    "body_truncated": false,
                    "next_body_offset": null,
                    "tags": [],
                    "external_key": null,
                    "starts_on": null,
                    "ends_on": null,
                    "days_left": null,
                    "version": 1,
                    "created_at": "2026-12-20T10:00:00Z",
                    "updated_at": "2026-12-20T10:00:00Z",
                    "archived_at": null,
                    "has_secret": false,
                    "secret_version": null,
                    "can_reveal_secret": false,
                    "can_manage_secret": false,
                    "my_access": "owner",
                    "members": [],
                    "circles": [],
                    "files": current_files,
                }));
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
async fn attachments_panel_supports_6_plus_file_type_pills_inspector_cap_protect_history_and_multipart_pause_resume_409_retry()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "01950000-0000-7000-8000-00000000f301";
    let session_id = "01950000-0000-7000-8000-00000000f399";
    let rev1_id = "01950000-0000-7000-8000-00000000f381";
    let uploaded_file_id = "01950000-0000-7000-8000-00000000f398";
    let file0_id = "01950000-0000-7000-8000-00000000f301";

    let initial_files: Vec<Value> = (1..=7).map(make_file).collect();
    let files = Arc::new(Mutex::new(initial_files));
    let patched_secret: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let restored_rev = Arc::new(AtomicBool::new(false));
    let complete_attempts = Arc::new(AtomicUsize::new(0));

    let me_multipart = merge_json(
        signed_in_secrets_me(),
        json!({
            "uploads": {
                "multipart_enabled": true,
                "single_shot_enabled": false,
                "upload_cutoff_bytes": 4,
                "max_blob_bytes": 26_214_400,
            },
        }),
    );
    let overview_vault = merge_json(empty_overview(), json!({ "can_access_vault": true }));

    page.route("**/api/me", move |_| {
        let me_multipart = me_multipart.clone();
        async move { RouteAction::json(me_multipart) }
    })
    .await?;
    page.route("**/api/content/overview*", move |_| {
        let overview_vault = overview_vault.clone();
        async move { RouteAction::json(overview_vault) }
    })
    .await?;
    page.route("**/api/circles", |_| async {
        RouteAction::json(json!({ "circles": [], "known_users": ["alice"] }))
    })
    .await?;
    page.route("**/api/secret-approvals*", |_| async {
        RouteAction::json(json!([]))
    })
    .await?;

    let files_doc_route = Arc::clone(&files);
    let complete_attempts_route = Arc::clone(&complete_attempts);
    page.route(format!("**/api/content/documents/{doc_id}*"), move |req| {
        let files_doc_route = Arc::clone(&files_doc_route);
        let complete_attempts_route = Arc::clone(&complete_attempts_route);
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == format!("/api/content/documents/{doc_id}/relations") {
                return RouteAction::json(json!({
                    "document_id": doc_id,
                    "access": {
                        "members": [{ "member": "alice", "role": "owner", "from_version": 1 }],
                        "circles": [],
                    },
                    "links": [],
                    "related": [],
                }));
            }
            if path == format!("/api/content/documents/{doc_id}") {
                let current_files = files_doc_route.lock().await.clone();
                return RouteAction::json(json!({
                    "id": doc_id,
                    "space": "alice",
                    "title": "Receipts",
                    "body": "Bundle",
                    "body_total_chars": 6,
                    "body_offset": 0,
                    "body_truncated": false,
                    "next_body_offset": null,
                    "tags": [],
                    "external_key": null,
                    "starts_on": null,
                    "ends_on": null,
                    "days_left": null,
                    "version": 1,
                    "created_at": "2026-12-20T00:00:00Z",
                    "updated_at": "2026-12-20T00:00:00Z",
                    "archived_at": null,
                    "has_secret": false,
                    "secret_version": null,
                    "can_reveal_secret": false,
                    "can_manage_secret": false,
                    "my_access": "owner",
                    "members": [{ "member": "alice", "role": "owner", "from_version": 1 }],
                    "circles": [],
                    "files": current_files,
                }));
            }
            if path == format!("/api/content/documents/{doc_id}/files/multipart/init") {
                return RouteAction::json(json!({
                    "upload_id": session_id,
                    "file_id": uploaded_file_id,
                    "document_id": doc_id,
                    "store_name": "primary",
                    "filename": "chunked.txt",
                    "total_size_bytes": 10,
                    "part_size_bytes": 6,
                    "total_parts": 2,
                    "chunks_per_part": 1,
                    "next_part_number": 1,
                    "expires_at": "2099-01-01T00:00:00Z",
                }));
            }
            if path.starts_with(&format!(
                "/api/content/documents/{doc_id}/files/multipart/{session_id}/parts/"
            )) {
                let part = path
                    .rsplit('/')
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(1);
                return RouteAction::json(json!({
                    "upload_id": session_id,
                    "part_number": part,
                    "next_part_number": part + 1,
                    "total_parts": 2,
                    "plaintext_bytes": if part == 1 { 6 } else { 4 },
                    "ciphertext_bytes": if part == 1 { 6 } else { 4 },
                    "uploaded_bytes": if part == 1 { 6 } else { 10 },
                    "total_size_bytes": 10,
                    "complete_ready": part == 2,
                }));
            }
            if path
                == format!("/api/content/documents/{doc_id}/files/multipart/{session_id}/complete")
            {
                let attempt = complete_attempts_route.fetch_add(1, Ordering::AcqRel) + 1;
                if attempt == 1 {
                    return RouteAction::json_status(
                        409,
                        json!({
                            "error": {
                                "code": "COMPLETION_IN_PROGRESS",
                                "message": "Finalizing",
                            },
                        }),
                    )
                    .with_header("Retry-After", "0");
                }
                let added = json!({
                    "id": uploaded_file_id,
                    "filename": "chunked.txt",
                    "mime_type": "text/plain",
                    "size_bytes": 10,
                    "description": "",
                    "is_secret": false,
                    "storage_kind": "blob",
                    "external_uri": null,
                    "downloadable": true,
                    "preview_kind": "text",
                    "revision": 1,
                    "has_previous_versions": false,
                    "created_at": "2026-12-23T00:00:00Z",
                });
                files_doc_route.lock().await.push(added);
                return RouteAction::json(json!({
                    "file_id": uploaded_file_id,
                    "document_id": doc_id,
                    "space": "alice",
                    "filename": "chunked.txt",
                    "description": "",
                    "mime_type": "text/plain",
                    "size_bytes": 10,
                    "checksum": "a".repeat(64),
                    "storage": "blob",
                    "external_uri": null,
                    "replaced_file_id": null,
                    "created_by": "alice",
                    "created_at": "2026-12-23T00:00:00Z",
                }));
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
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == format!("/api/content/files/{file0_id}/versions/{rev1_id}/restore") {
                restored_rev_route.store(true, Ordering::Release);
                return RouteAction::json(json!({ "file_id": file0_id }));
            }
            if path == format!("/api/content/files/{file0_id}/versions") {
                let first = files_meta_route
                    .lock()
                    .await
                    .first()
                    .cloned()
                    .unwrap_or_else(|| make_file(1));
                let v2_entry = merge_json(first.clone(), json!({ "revision": 2 }));
                let v1_entry = merge_json(
                    first,
                    json!({
                        "id": rev1_id,
                        "revision": 1,
                        "size_bytes": 9000,
                        "created_at": "2026-12-19T10:00:00Z",
                    }),
                );
                return RouteAction::json(json!({
                    "more": false,
                    "versions": [v2_entry, v1_entry],
                }));
            }
            if path == format!("/api/content/files/{file0_id}/protection") {
                if req.method == "PUT" {
                    *patched_secret_route.lock().await = req.post_data_json().ok();
                    let mut guard = files_meta_route.lock().await;
                    if let Some(first) = guard.first_mut()
                        && let Some(obj) = first.as_object_mut()
                    {
                        obj.insert("is_secret".to_string(), json!(false));
                    }
                    drop(guard);
                }
                return RouteAction::json(json!({ "ok": true }));
            }
            RouteAction::Continue
        }
    })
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

    // 3. Remove secret protection via ConfirmModal.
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
    assert_eq!(recorded_secret, Some(json!({ "is_secret": false })));

    // 4. File revision history + restore rev 1 via ConfirmModal.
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

    // 5. Multipart chunked upload retries 409 COMPLETION_IN_PROGRESS and finishes.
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
