use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me, signed_in_secrets_me};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, watch};
use url::Url;

fn query_param(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

fn vault_overview() -> Value {
    let mut val = empty_overview();
    if let Some(obj) = val.as_object_mut() {
        obj.insert("can_access_vault".to_string(), json!(true));
    }
    val
}

#[tokio::test]
async fn repeated_e_on_truncated_document_triggers_one_full_load_and_file_preview_modal_escape_keeps_document_open()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "88888888-8888-4888-8888-888888888888";
    let file_id = "99999999-9999-4999-8999-999999999999";
    let chunk_calls = Arc::new(AtomicUsize::new(0));
    let (release_tx, release_rx) = watch::channel(false);

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route(
        format!("**/api/content/files/{file_id}/text*"),
        move |_| async move {
            RouteAction::json(json!({
                "id": file_id,
                "filename": "notes.txt",
                "mime_type": "text/plain",
                "text": "Previewable text file body",
                "truncated": false,
                "total_bytes": 26,
            }))
        },
    )
    .await?;

    let chunk_calls_route = Arc::clone(&chunk_calls);
    page.route(format!("**/api/content/documents/{doc_id}*"), move |req| {
        let chunk_calls_route = Arc::clone(&chunk_calls_route);
        let mut rx = release_rx.clone();
        async move {
            let offset = req
                .parsed_url()
                .ok()
                .and_then(|u| query_param(&u, "body_offset"))
                .filter(|s| !s.is_empty());
            if offset.is_some() {
                chunk_calls_route.fetch_add(1, Ordering::AcqRel);
                drop(rx.wait_for(|released| *released).await);
                return RouteAction::json(json!({
                    "id": doc_id,
                    "space": "alice",
                    "title": "Truncated Doc",
                    "body": " + full tail",
                    "body_total_chars": 24,
                    "body_offset": 12,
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
                    "members": [],
                    "circles": [],
                    "files": [],
                }));
            }
            RouteAction::json(json!({
                "id": doc_id,
                "space": "alice",
                "title": "Truncated Doc",
                "body": "Initial head",
                "body_total_chars": 24,
                "body_offset": 0,
                "body_truncated": true,
                "next_body_offset": 12,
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
                "members": [],
                "circles": [],
                "files": [{
                    "id": file_id,
                    "filename": "notes.txt",
                    "mime_type": "text/plain",
                    "size_bytes": 26,
                    "description": "",
                    "is_secret": false,
                    "storage_kind": "managed",
                    "external_uri": null,
                    "downloadable": true,
                    "preview_kind": "text",
                    "revision": 1,
                    "has_previous_versions": false,
                    "created_at": "2026-12-20T00:00:00Z",
                }],
            }))
        }
    })
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Truncated Doc")))
        .wait_for()
        .await?;

    // Open Files panel (`4`), preview `notes.txt`, verify rendered text, then press Escape:
    // closes preview modal WITHOUT leaving the document!
    page.keyboard().press("4").await?;
    page.get_by_role("button", Some(NameMatch::exact("Preview")))
        .click()
        .await?;
    let preview_dialog = page.get_by_role("dialog", Some(NameMatch::contains("notes.txt")));
    preview_dialog.wait_for().await?;
    preview_dialog
        .get_by_text("Previewable text file body")
        .wait_for()
        .await?;
    page.keyboard().press("Escape").await?;
    preview_dialog.wait_for_detached().await?;
    let current_url = Url::parse(&page.url().await?)?;
    assert_eq!(
        query_param(&current_url, "document").as_deref(),
        Some(doc_id)
    );

    // Switch back to Document (`1`) and press `e` twice while full-body load is in flight:
    // only ONE chunk request must run!
    page.keyboard().press("1").await?;
    page.keyboard().press("e").await?;
    page.keyboard().press("e").await?;
    page.wait_for_timeout(Duration::from_millis(100)).await;
    assert_eq!(chunk_calls.load(Ordering::Acquire), 1);
    let _ = release_tx.send_replace(true);
    let editor = page.get_by_label("Document Markdown body");
    editor.wait_for().await?;
    assert_eq!(editor.input_value().await?, "Initial head + full tail");

    page.close().await
}

#[tokio::test]
async fn document_reader_renders_csp_safe_image_text_email_envelope_details_inspector_inline_secret_bar_and_owner_only_archive_confirm()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "01950000-0000-7000-8000-000000000921";
    let archive_payloads: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    page.route("**/api/me", |_| async {
        RouteAction::json(signed_in_secrets_me())
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(vault_overview())
    })
    .await?;

    // Register general document route before specific sub-routes (LIFO).
    page.route(
        format!("**/api/content/documents/{doc_id}*"),
        move |_| async move {
            let body = [
                "Email from Lee <lee@example.com> - Router Setup",
                "",
                "- **From:** Lee <lee@example.com>",
                "- **To:** alice@example.com",
                "- **Date:** 2026-12-20T09:00:00Z",
                "",
                "---",
                "",
                "## Setup Steps",
                "",
                "See ![Wiring diagram](https://example.com/wire.png) for details.",
                "",
                "## Troubleshooting",
                "",
                "Reboot the modem if needed.",
            ]
            .join("\n");
            RouteAction::json(json!({
                "id": doc_id,
                "space": "alice",
                "title": "Router Setup Email",
                "body": body,
                "body_total_chars": 210,
                "body_offset": 0,
                "body_truncated": false,
                "next_body_offset": null,
                "tags": ["network"],
                "external_key": "email:abc:42",
                "starts_on": null,
                "ends_on": null,
                "days_left": null,
                "version": 2,
                "created_at": "2026-12-20T09:00:00Z",
                "updated_at": "2026-12-20T10:00:00Z",
                "archived_at": null,
                "has_secret": true,
                "secret_version": 1,
                "can_reveal_secret": true,
                "can_manage_secret": true,
                "my_access": "owner",
                "members": [],
                "circles": [],
                "files": [],
            }))
        },
    )
    .await?;

    page.route(
        format!("**/api/content/documents/{doc_id}/secret/reveal"),
        move |_| async move {
            RouteAction::json(json!({
                "document_id": doc_id,
                "space": "alice",
                "version": 1,
                "latest_version": 1,
                "is_historical": false,
                "updated_by": "alice",
                "updated_at": "2026-12-20T10:00:00Z",
                "data": { "wifi_pin": "884422" },
            }))
        },
    )
    .await?;

    let archive_payloads_route = Arc::clone(&archive_payloads);
    page.route(
        format!("**/api/content/documents/{doc_id}/archive"),
        move |req| {
            let archive_payloads_route = Arc::clone(&archive_payloads_route);
            async move {
                archive_payloads_route
                    .lock()
                    .await
                    .push(req.post_data_json().unwrap_or(Value::Null));
                RouteAction::json(json!({
                    "id": doc_id,
                    "version": 3,
                    "archived_at": "2026-12-20T11:00:00Z",
                    "changed": true,
                }))
            }
        },
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Router Setup Email")))
        .wait_for()
        .await?;

    // Image markdown renders as CSP-safe plain text placeholder, NOT an <a> link.
    page.get_by_text("[Image: Wiring diagram]")
        .wait_for()
        .await?;
    assert_eq!(page.locator(r#"a[href*="wire.png"]"#).count().await?, 0);

    // Email envelope appears in the reader byline and Email headers disclosure in the Details inspector.
    let inspector = page.get_by_role(
        "complementary",
        Some(NameMatch::contains("Document details")),
    );
    inspector.wait_for().await?;
    inspector.get_by_text("Setup Steps").wait_for().await?;
    page.get_by_text("Lee <lee@example.com>").wait_for().await?;
    inspector.get_by_text("Email headers").click().await?;
    inspector
        .get_by_text("alice@example.com")
        .wait_for()
        .await?;

    // `]` toggles the Details inspector closed and back open.
    page.keyboard().press("]").await?;
    inspector.wait_for_detached().await?;
    page.keyboard().press("]").await?;
    inspector.wait_for().await?;

    // Inline Vault secret bar reveals fields with countdown and hides cleanly.
    page.get_by_role("button", Some(NameMatch::exact("Reveal")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("wifi_pin"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::regex(r"Hides in \d+s"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Hide")))
        .click()
        .await?;
    assert_eq!(
        page.get_by_text(NameMatch::exact("wifi_pin"))
            .count()
            .await?,
        0
    );

    // Archive opens inline confirmation bar and sends optional audit reason.
    page.get_by_role("button", Some(NameMatch::exact("Archive document")))
        .click()
        .await?;
    let payloads_before = archive_payloads.lock().await.len();
    assert_eq!(payloads_before, 0);
    page.get_by_label("Audit reason (optional)")
        .fill("Replaced router")
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Confirm archive")))
        .click()
        .await?;
    page.get_by_text("Document archived.").wait_for().await?;
    let payloads_after = archive_payloads.lock().await.clone();
    assert_eq!(
        payloads_after,
        vec![json!({ "expected_version": 2, "reason": "Replaced router" })]
    );

    page.close().await
}

#[tokio::test]
async fn document_editor_normalizes_tags_formats_409_conflicts_and_enforces_local_draft_version_check()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "01950000-0000-7000-8000-00000000f101";

    let server_doc = Arc::new(Mutex::new(json!({
        "id": doc_id,
        "space": "alice",
        "title": "Policy Notes",
        "body": "Initial line",
        "body_total_chars": 12,
        "body_offset": 0,
        "body_truncated": false,
        "next_body_offset": null,
        "tags": ["home"],
        "external_key": null,
        "starts_on": null,
        "ends_on": null,
        "days_left": null,
        "version": 2,
        "created_at": "2026-12-20T00:00:00Z",
        "updated_at": "2026-12-21T00:00:00Z",
        "archived_at": null,
        "has_secret": false,
        "secret_version": null,
        "can_reveal_secret": false,
        "can_manage_secret": false,
        "my_access": "owner",
        "members": [{ "member": "alice", "role": "owner", "from_version": 1 }],
        "circles": [],
        "files": [],
    })));
    let patches: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let patch_attempt = Arc::new(AtomicUsize::new(0));

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route("**/api/circles", |_| async {
        RouteAction::json(json!({ "circles": [], "known_users": ["alice", "bob"] }))
    })
    .await?;
    page.route("**/api/secret-approvals*", |_| async {
        RouteAction::json(json!([]))
    })
    .await?;

    // Register general document route before specific relations sub-route (LIFO).
    let server_doc_route = Arc::clone(&server_doc);
    let patches_route = Arc::clone(&patches);
    page.route(format!("**/api/content/documents/{doc_id}*"), move |req| {
        let server_doc_route = Arc::clone(&server_doc_route);
        let patches_route = Arc::clone(&patches_route);
        let patch_attempt_route = Arc::clone(&patch_attempt);
        async move {
            if req.method == "PATCH" {
                let body = req.post_data_json().unwrap_or(Value::Null);
                patches_route.lock().await.push(body.clone());
                let attempt = patch_attempt_route.fetch_add(1, Ordering::AcqRel) + 1;
                if attempt == 1 {
                    return RouteAction::json_status(
                        409,
                        json!({
                            "error": {
                                "code": "version_conflict",
                                "message": "Stale version",
                                "details": { "current_version": 7, "updated_by": "bob" },
                            },
                        }),
                    );
                }
                if attempt == 2 {
                    return RouteAction::json_status(
                        409,
                        json!({ "error": { "code": "item_archived", "message": "Item archived" } }),
                    );
                }
                let mut doc = server_doc_route.lock().await;
                if let Some(obj) = doc.as_object_mut() {
                    obj.insert("version".to_string(), json!(8));
                    if let Some(title) = body.get("title").filter(|v| !v.is_null()) {
                        obj.insert("title".to_string(), title.clone());
                    }
                }
                return RouteAction::json(doc.clone());
            }
            let doc = server_doc_route.lock().await.clone();
            RouteAction::json(doc)
        }
    })
    .await?;

    let server_doc_rel = Arc::clone(&server_doc);
    page.route(
        format!("**/api/content/documents/{doc_id}/relations*"),
        move |_| {
            let server_doc_rel = Arc::clone(&server_doc_rel);
            async move {
                let members = server_doc_rel
                    .lock()
                    .await
                    .get("members")
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                RouteAction::json(json!({
                    "document_id": doc_id,
                    "access": { "members": members, "circles": [] },
                    "links": [],
                    "related": [],
                }))
            }
        },
    )
    .await?;

    // 1. Stale v1 draft in sessionStorage must NOT be offered for a v2 document.
    page.add_init_script(&format!(
        r#"
        (() => {{
            const key = "lc_doc_draft:{doc_id}";
            if (!window.sessionStorage.getItem(key)) {{
                window.sessionStorage.setItem(
                    key,
                    JSON.stringify({{
                        version: 1,
                        title: "Stale v1 draft",
                        body: "Stale body",
                        tags: ["old"],
                        tags_modified: false,
                        saved_at_ms: Date.now(),
                    }}),
                );
            }}
        }})();
        "#
    ))
    .await?;
    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("heading", Some(NameMatch::exact("Policy Notes")))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::contains("Restore draft")))
            .count()
            .await?,
        0
    );

    // 2. Matching v2 draft IS offered and restores into edit mode.
    drop(
        page.eval_json(&format!(
            r#"
            (() => {{
                window.sessionStorage.setItem(
                    "lc_doc_draft:{doc_id}",
                    JSON.stringify({{
                        version: 2,
                        title: "Recovered v2 title",
                        body: "Recovered line",
                        tags: ["home"],
                        tags_modified: false,
                        saved_at_ms: Date.now(),
                    }}),
                );
            }})()
            "#
        ))
        .await?,
    );
    page.reload().await?;
    page.get_by_role("button", Some(NameMatch::contains("Restore draft")))
        .click()
        .await?;
    let title_input = page.get_by_label("Document title");
    title_input.wait_for().await?;
    assert_eq!(title_input.input_value().await?, "Recovered v2 title");

    // 3. Adding `#Taxes` strips leading `#` (renders `#taxes`, never `##taxes`), deduplicates, and sends clean tags.
    let tag_input = page.get_by_label("Add tag");
    tag_input.fill("  #Taxes  ").await?;
    tag_input.press("Enter").await?;
    page.get_by_text(NameMatch::exact("#taxes"))
        .wait_for()
        .await?;
    assert_eq!(page.get_by_text("##taxes").count().await?, 0);

    // 4. First Done -> 409 version_conflict formats current_version + updated_by with Copy draft & Reload latest.
    page.get_by_role("button", Some(NameMatch::exact("Done")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("updated to v7 by bob"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Copy draft")))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Reload latest")))
        .wait_for()
        .await?;
    let recorded_patches = patches.lock().await.clone();
    assert_eq!(
        recorded_patches.first().and_then(|p| p.get("tags")),
        Some(&json!(["home", "taxes"]))
    );

    // 5. Second Done -> 409 item_archived renders conflict banner without generic Retry button.
    title_input.fill("Edited again").await?;
    page.get_by_role("button", Some(NameMatch::exact("Done")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("was archived and cannot be edited"))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::exact("Retry")))
            .count()
            .await?,
        0
    );

    // 6. Reload latest opens confirm modal and reloads authoritative v7 document.
    {
        let mut doc = server_doc.lock().await;
        if let Some(obj) = doc.as_object_mut() {
            obj.insert("version".to_string(), json!(7));
            obj.insert("title".to_string(), json!("Server v7 Title"));
        }
    }
    page.get_by_role("button", Some(NameMatch::exact("Reload latest")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Discard & reload")))
        .click()
        .await?;
    page.get_by_role("heading", Some(NameMatch::exact("Server v7 Title")))
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn reader_expands_parent_h2_on_h3_toc_click_caps_secret_fields_copies_link_handles_narrow_escape_filters_synced_email_hex_prefix_and_matches_demo_browser_selectors()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "01950000-0000-7000-8000-00000000f401";
    let file_id = "01950000-0000-7000-8000-00000000f402";
    let members: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![
        json!({ "member": "alice", "role": "owner", "from_version": 1 }),
    ]));
    let doc_list_requests: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));

    page.add_init_script(
        r#"
        window.__copiedText = '';
        Object.defineProperty(navigator, 'clipboard', {
            configurable: true,
            value: {
                writeText: async (text) => {
                    window.__copiedText = text;
                },
            },
        });
        "#,
    )
    .await?;

    let secret_map: Map<String, Value> = (1..=10u32)
        .map(|i| {
            let key = format!("field_{i:02}");
            let val = if i == 1 {
                "line-a\nline-b".to_string()
            } else {
                format!("val-{i}")
            };
            (key, Value::String(val))
        })
        .collect();
    let secret_data = Value::Object(secret_map);

    let make_doc = move |current_members: &[Value]| -> Value {
        json!({
            "id": doc_id,
            "space": "alice",
            "title": "Travel Dossier",
            "body": "## Section A\n\nIntro A.\n\n### Sub A1\n\nDeep detail text.\n\n## Section B\n\nIntro B.\n",
            "body_total_chars": 78,
            "body_offset": 0,
            "body_truncated": false,
            "next_body_offset": null,
            "tags": ["travel"],
            "external_key": "email:0194F0A01111:42",
            "starts_on": null,
            "ends_on": null,
            "days_left": null,
            "version": 1,
            "created_at": "2026-12-20T00:00:00Z",
            "updated_at": "2026-12-20T00:00:00Z",
            "archived_at": null,
            "has_secret": true,
            "secret_version": 1,
            "can_reveal_secret": true,
            "can_manage_secret": true,
            "my_access": "owner",
            "members": current_members,
            "circles": [],
            "files": [{
                "id": file_id,
                "filename": "camping-list.txt",
                "mime_type": "text/plain",
                "size_bytes": 21,
                "description": "",
                "is_secret": false,
                "storage_kind": "blob",
                "external_uri": null,
                "downloadable": true,
                "preview_kind": "text",
                "revision": 1,
                "has_previous_versions": false,
                "created_at": "2026-12-20T00:00:00Z",
            }],
        })
    };

    page.route("**/api/me", |_| async {
        RouteAction::json(signed_in_secrets_me())
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(vault_overview())
    })
    .await?;
    page.route("**/api/circles", |_| async {
        RouteAction::json(json!({ "circles": [], "known_users": ["alice", "demo_dad"] }))
    })
    .await?;
    page.route("**/api/secret-approvals*", |_| async {
        RouteAction::json(json!([]))
    })
    .await?;

    // Register general documents route first (handles both exact doc GET and list queries)
    // before specific sub-routes (LIFO).
    let members_doc = Arc::clone(&members);
    let doc_list_requests_route = Arc::clone(&doc_list_requests);
    let doc_path = format!("/api/content/documents/{doc_id}");
    page.route("**/api/content/documents*", move |req| {
        let members_doc = Arc::clone(&members_doc);
        let doc_list_requests_route = Arc::clone(&doc_list_requests_route);
        let doc_path = doc_path.clone();
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            if parsed.path() == doc_path {
                let current_members = members_doc.lock().await.clone();
                return RouteAction::json(make_doc(&current_members));
            }
            if parsed.path() == "/api/content/documents" {
                doc_list_requests_route
                    .lock()
                    .await
                    .push(query_param(&parsed, "source_prefix"));
                return RouteAction::json(json!({
                    "mode": "browse",
                    "sort": "updated",
                    "has_more": false,
                    "next_offset": null,
                    "related_tags": [],
                    "documents": [],
                }));
            }
            RouteAction::Continue
        }
    })
    .await?;

    let members_rel = Arc::clone(&members);
    page.route(
        format!("**/api/content/documents/{doc_id}/relations*"),
        move |_| {
            let members_rel = Arc::clone(&members_rel);
            async move {
                let current_members = members_rel.lock().await.clone();
                RouteAction::json(json!({
                    "document_id": doc_id,
                    "access": { "members": current_members, "circles": [] },
                    "links": [],
                    "related": [],
                }))
            }
        },
    )
    .await?;

    page.route(
        format!("**/api/content/documents/{doc_id}/secret/reveal"),
        move |_| {
            let secret_data = secret_data.clone();
            async move {
                RouteAction::json(json!({
                    "document_id": doc_id,
                    "space": "alice",
                    "version": 1,
                    "latest_version": 1,
                    "is_historical": false,
                    "updated_by": "alice",
                    "updated_at": "2026-12-20T00:00:00Z",
                    "data": secret_data,
                }))
            }
        },
    )
    .await?;

    page.route(
        format!("**/api/content/documents/{doc_id}/members"),
        move |req| {
            let members_route = Arc::clone(&members);
            async move {
                let mut current = members_route.lock().await;
                if req.method == "POST" {
                    current.push(json!({
                        "member": "demo_dad",
                        "role": "read",
                        "from_version": 1,
                    }));
                }
                RouteAction::json(json!({
                    "document_id": doc_id,
                    "my_access": "owner",
                    "members": current.clone(),
                    "circles": [],
                    "has_secret": true,
                }))
            }
        },
    )
    .await?;

    let doc_url = env.url(&format!("/?document={doc_id}"));
    page.goto(&doc_url).await?;

    // 1. Inspector ACCESS shows Private (not Only you) for single-member doc.
    page.get_by_text(NameMatch::exact("Private"))
        .wait_for()
        .await?;

    // 2. Collapsing Section A hides Sub A1; clicking Sub A1 in TOC expands Section A!
    page.get_by_role("button", Some(NameMatch::exact("Collapse all")))
        .click()
        .await?;
    assert!(!page.get_by_text("Deep detail text.").is_visible().await?);
    page.locator(".insp-toc-link")
        .filter_has_text("Sub A1")
        .click()
        .await?;
    page.get_by_text("Deep detail text.").wait_for().await?;

    // 3. Inline revealed secret caps at 8 fields with Show all 10 fields + multiline class.
    page.get_by_role("button", Some(NameMatch::exact("Reveal")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Show all 10 fields")))
        .wait_for()
        .await?;
    assert_eq!(page.locator(".vault-v2-row").count().await?, 6);
    page.get_by_role("button", Some(NameMatch::exact("Show all 10 fields")))
        .click()
        .await?;
    assert_eq!(page.locator(".vault-v2-row").count().await?, 10);
    page.get_by_role("button", Some(NameMatch::exact("Show field_01")))
        .click()
        .await?;
    page.locator(".vault-v2-val-multi").wait_for().await?;

    // 4. Copy link copies current permalink and flips inline aria-label without flash banner.
    page.get_by_role("button", Some(NameMatch::exact("Copy link")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Link copied")))
        .wait_for()
        .await?;
    assert_eq!(page.eval_json("window.__copiedText").await?, json!(doc_url));
    assert_eq!(page.locator(".flash").count().await?, 0);

    // 5. Exact demo.browser.mjs selector contract: Access share + role + Files upload + download.
    page.get_by_role("button", Some(NameMatch::exact("Access and sharing")))
        .click()
        .await?;
    let people = page.get_by_role("region", Some(NameMatch::contains("People with access")));
    people
        .get_by_label("Select person to share with")
        .click()
        .await?;
    page.get_by_role("option", Some(NameMatch::contains("demo_dad")))
        .click()
        .await?;
    people
        .get_by_role("button", Some(NameMatch::exact("Add")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Share secret")))
        .click()
        .await?;
    people
        .get_by_label("Access role for demo_dad")
        .wait_for()
        .await?;

    page.get_by_role("button", Some(NameMatch::exact("Attached files")))
        .click()
        .await?;
    page.get_by_role(
        "link",
        Some(NameMatch::contains("Download camping-list.txt")),
    )
    .wait_for()
    .await?;

    // 6. Narrow viewport (1000px): inspector drawer Escape closes ONLY the drawer, staying on document.
    page.set_viewport_size(1000, 860).await?;
    page.locator(".reader-back-link")
        .filter_has_text("Back to document")
        .click()
        .await?;
    page.get_by_role(
        "button",
        Some(NameMatch::contains("Show details inspector")),
    )
    .click()
    .await?;
    page.locator(".reader-inspector-drawer").wait_for().await?;
    page.keyboard().press("Escape").await?;
    assert_eq!(page.locator(".reader-inspector-drawer").count().await?, 0);
    let current_url = Url::parse(&page.url().await?)?;
    assert_eq!(
        query_param(&current_url, "document").as_deref(),
        Some(doc_id)
    );

    // 7. Clicking Synced email provenance navigates with normalized lowercase hex source_prefix.
    let wait_filtered_docs = page.watch_response(|url, _| url.path() == "/api/content/documents");
    page.get_by_role(
        "button",
        Some(NameMatch::contains("Show details inspector")),
    )
    .click()
    .await?;
    page.get_by_role("button", Some(NameMatch::regex("Synced email")))
        .click()
        .await?;
    drop(
        page.wait_for_function(
            "() => new URL(location.href).searchParams.get('src') === '0194f0a01111'",
            Duration::from_millis(25),
            None,
        )
        .await?,
    );
    drop(wait_filtered_docs.await?);
    let recorded_prefixes = doc_list_requests.lock().await.clone();
    assert_eq!(
        recorded_prefixes.last().and_then(|v| v.as_deref()),
        Some("0194f0a01111")
    );

    page.close().await
}
