use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::{Context, Result};
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me};
use myctx_browser_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use serde_json::{Value, json};
use tokio::sync::Mutex;

fn merge_json(mut base: Value, extra: Value) -> Value {
    if let (Some(dst), Some(src)) = (base.as_object_mut(), extra.as_object()) {
        dst.extend(src.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    base
}

async fn assert_mobile_viewport_no_overflow(
    page: &Page,
    env: &WasmTestEnv,
    width: u32,
) -> Result<()> {
    page.set_viewport_size(width, 800).await?;
    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text("Monthly utility bill statement")
        .wait_for()
        .await?;
    let feed_overflow = page
        .eval_json("document.documentElement.scrollWidth - window.innerWidth")
        .await?
        .as_f64()
        .context("feed overflow number")?;
    assert!(
        feed_overflow <= 1.0,
        "feed overflowed at {width}px by {feed_overflow}px"
    );

    page.goto(&env.url("/?tab=sources")).await?;
    page.locator(".source-row-trigger")
        .filter_has_text("Household Mail")
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::regex_icase("Add rule")))
        .first()
        .wait_for()
        .await?;
    let source_overflow = page
        .eval_json("document.documentElement.scrollWidth - window.innerWidth")
        .await?
        .as_f64()
        .context("sources overflow number")?;
    assert!(
        source_overflow <= 1.0,
        "sources form overflowed at {width}px by {source_overflow}px"
    );
    Ok(())
}

#[tokio::test]
async fn sources_feed_previews_imap_email_and_paperless_doc_imports_with_attachments_and_skips_with_undo()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let imap_id = "01950000-0000-7000-8000-00000000c010";
    let pl_id = "01950000-0000-7000-8000-00000000c011";
    let imported_doc_id = "01950000-0000-7000-8000-00000000d099";
    let import_req_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let dismissed_pl = Arc::new(AtomicBool::new(false));
    let undismissed_pl = Arc::new(AtomicBool::new(false));

    let import_req_body_route = Arc::clone(&import_req_body);
    let dismissed_pl_route = Arc::clone(&dismissed_pl);
    let undismissed_pl_route = Arc::clone(&undismissed_pl);
    page.route("**/api/**", move |req| {
        let import_req_body_route = Arc::clone(&import_req_body_route);
        let dismissed_pl_route = Arc::clone(&dismissed_pl_route);
        let undismissed_pl_route = Arc::clone(&undismissed_pl_route);
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Abort;
            };
            let path = parsed.path();
            if path == "/api/me" {
                return RouteAction::json(json!({
                    "authenticated": true,
                    "sources_enabled": true,
                    "allow_secrets": false,
                    "user_id": "01950000-0000-7000-8000-000000000001",
                    "user": "alice",
                    "display_name": "Alice",
                    "target_space": "alice",
                    "csrf_token": "csrf-feed",
                    "oidc_display_name": "Dex",
                    "uploads": {
                        "multipart_enabled": false,
                        "single_shot_enabled": false,
                        "upload_cutoff_bytes": 0,
                        "max_blob_bytes": 0,
                    },
                    "defaults": { "max_initial_messages": 50, "poll_interval_secs": 300 },
                    "sources": [
                        {
                            "id": imap_id,
                            "kind": "imap",
                            "name": "Personal Gmail",
                            "host": "imap.gmail.com",
                            "port": 993,
                            "tls_mode": "implicit",
                            "username": "alice@example.com",
                            "folders": ["INBOX"],
                            "default_tags": ["email"],
                            "sender_rules_text": "",
                            "only_matching_rules": false,
                            "save_attachments": true,
                            "max_initial_messages": 50,
                            "poll_interval_secs": 300,
                            "sync_mode": "manual",
                            "enabled": true,
                            "last_sync_at": null,
                            "last_success_at": null,
                            "next_sync_at": null,
                            "last_sync_count": 0,
                            "consecutive_errors": 0,
                            "last_error": null,
                        },
                        {
                            "id": pl_id,
                            "kind": "paperless",
                            "name": "Home Paperless",
                            "host": "",
                            "port": 0,
                            "tls_mode": "implicit",
                            "username": "",
                            "folders": [],
                            "default_tags": ["paperless"],
                            "sender_rules_text": "",
                            "only_matching_rules": false,
                            "save_attachments": false,
                            "max_initial_messages": 0,
                            "poll_interval_secs": 0,
                            "sync_mode": "manual",
                            "base_url": "https://paperless.example.com",
                            "include_tags": [],
                            "save_pdf": false,
                            "enabled": true,
                            "last_sync_at": null,
                            "last_success_at": null,
                            "next_sync_at": null,
                            "last_sync_count": 0,
                            "consecutive_errors": 0,
                            "last_error": null,
                        },
                    ],
                }));
            }
            if path == "/api/content/overview" {
                return RouteAction::json(json!({
                    "total_documents": 1,
                    "allowed_spaces": ["alice", "family"],
                    "can_access_vault": false,
                    "email_count": 0,
                    "archived_count": 0,
                    "expiring_soon_count": 0,
                    "spaces": [{ "space": "alice", "document_count": 1 }],
                    "circles": [],
                    "tags": [],
                }));
            }
            if path == "/api/sources/feed" && req.method == "POST" {
                return RouteAction::json(json!({
                    "cached": false,
                    "sources": [
                        {
                            "source_id": imap_id,
                            "source_name": "Personal Gmail",
                            "kind": "imap",
                            "folder": "INBOX",
                            "uidvalidity": 7,
                            "ok": true,
                            "error": null,
                            "hit_count": 1,
                            "new_count": 1,
                        },
                        {
                            "source_id": pl_id,
                            "source_name": "Home Paperless",
                            "kind": "paperless",
                            "folder": "",
                            "uidvalidity": 0,
                            "ok": true,
                            "error": null,
                            "hit_count": 1,
                            "new_count": 1,
                        },
                    ],
                    "counts": { "new": 2, "imported": 0, "dismissed": 0, "archived": 0, "total": 2 },
                    "messages": [
                        {
                            "source_id": imap_id,
                            "source_name": "Personal Gmail",
                            "kind": "imap",
                            "folder": "INBOX",
                            "uidvalidity": 7,
                            "uid": 42,
                            "from": "Lee <lee@example.com>",
                            "to": "alice@example.com",
                            "subject": "Quarterly dental receipt",
                            "date": "2026-12-20T09:00:00Z",
                            "message_id": "<m1@example.com>",
                            "size_bytes": 2048,
                            "unseen": true,
                            "has_attachments": true,
                            "external_key": "email:42",
                            "import_status": "new",
                            "existing_document_id": null,
                            "existing_space": null,
                            "thread_id": null,
                            "thread_count": 1,
                            "thread_participants": [],
                            "thread_messages": [],
                        },
                        {
                            "source_id": pl_id,
                            "source_name": "Home Paperless",
                            "kind": "paperless",
                            "folder": "",
                            "uidvalidity": 0,
                            "uid": 99,
                            "from": "",
                            "to": "",
                            "subject": "Clinic Lab Summary",
                            "date": "2026-12-19T12:00:00Z",
                            "message_id": null,
                            "size_bytes": 0,
                            "unseen": false,
                            "has_attachments": true,
                            "external_key": "paperless:99",
                            "import_status": "new",
                            "existing_document_id": null,
                            "existing_space": null,
                            "doc_id": 99,
                            "correspondent": "City Clinic",
                            "document_type": "Lab Report",
                            "paperless_tags": ["medical"],
                            "external_uri": "paperless:doc/99",
                            "thread_id": null,
                            "thread_count": 1,
                            "thread_participants": [],
                            "thread_messages": [],
                        },
                    ],
                    "next_before": null,
                    "has_more": false,
                }));
            }
            if path == format!("/api/sources/{imap_id}/emails/preview") && req.method == "POST" {
                return RouteAction::json(json!({
                    "source_id": imap_id,
                    "source_name": "Personal Gmail",
                    "folder": "INBOX",
                    "uid": 42,
                    "uidvalidity": 7,
                    "from": "Lee <lee@example.com>",
                    "to": "alice@example.com",
                    "subject": "Quarterly dental receipt",
                    "date": "2026-12-20T09:00:00Z",
                    "external_key": "email:42",
                    "import_status": "new",
                    "body": "Attached is the Q4 dental receipt.",
                    "body_total_chars": 34,
                    "body_truncated": false,
                    "attachments": [
                        {
                            "filename": "dental-q4.pdf",
                            "mime_type": "application/pdf",
                            "size_bytes": 4096,
                            "importable": true,
                            "is_inline": false,
                        },
                    ],
                }));
            }
            if path == format!("/api/sources/{imap_id}/emails/import") && req.method == "POST" {
                *import_req_body_route.lock().await = req.post_data_json().ok();
                return RouteAction::json(json!({
                    "outcome": "created",
                    "document_id": imported_doc_id,
                    "space": "alice",
                    "title": "Quarterly dental receipt",
                    "external_key": "email:42",
                    "attachments_saved": 1,
                    "link_added": false,
                }));
            }
            if path == format!("/api/sources/{pl_id}/paperless/preview") && req.method == "POST" {
                return RouteAction::json(json!({
                    "source_id": pl_id,
                    "source_name": "Home Paperless",
                    "doc_id": 99,
                    "title": "Clinic Lab Summary",
                    "correspondent": "City Clinic",
                    "document_type": "Lab Report",
                    "tags": ["medical"],
                    "external_key": "paperless:99",
                    "external_uri": "paperless:doc/99",
                    "default_save_pdf": false,
                    "import_status": "new",
                    "content": "Routine panel: all markers within normal range.",
                    "content_total_chars": 47,
                    "content_truncated": false,
                }));
            }
            if path == format!("/api/sources/{pl_id}/paperless/dismiss") && req.method == "POST" {
                dismissed_pl_route.store(true, Ordering::Release);
                return RouteAction::json(json!({
                    "source_id": pl_id,
                    "doc_id": 99,
                    "external_key": "paperless:99",
                    "import_status": "dismissed",
                }));
            }
            if path == format!("/api/sources/{pl_id}/paperless/undismiss") && req.method == "POST" {
                undismissed_pl_route.store(true, Ordering::Release);
                return RouteAction::json(json!({
                    "source_id": pl_id,
                    "doc_id": 99,
                    "external_key": "paperless:99",
                    "import_status": "new",
                }));
            }
            RouteAction::Abort
        }
    })
    .await?;

    page.goto(&env.url("/?tab=feed")).await?;
    page.locator(".feed-split-row")
        .filter_has_text("Quarterly dental receipt")
        .wait_for()
        .await?;
    page.locator(".feed-split-row")
        .filter_has_text("Clinic Lab Summary")
        .wait_for()
        .await?;

    // First IMAP email auto-previews body + attachment checkbox, then imports from preview pane.
    page.get_by_text("Attached is the Q4 dental receipt.")
        .wait_for()
        .await?;
    page.get_by_text("dental-q4.pdf").wait_for().await?;

    page.locator(".split-btn-main").click().await?;
    page.get_by_text("Imported into alice").wait_for().await?;
    let recorded_import = import_req_body.lock().await.clone();
    assert_eq!(
        recorded_import
            .as_ref()
            .and_then(|v| v.get("attachment_indices")),
        Some(&json!([0]))
    );
    assert_eq!(
        recorded_import
            .as_ref()
            .and_then(|v| v.get("save_attachments")),
        Some(&json!(true))
    );

    // Importing auto-advances to the next Paperless item, previews OCR text, skips, and undoes.
    page.get_by_text("Routine panel: all markers within normal range.")
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Skip")))
        .last()
        .click()
        .await?;
    page.get_by_text("Skipped document").wait_for().await?;
    assert!(dismissed_pl.load(Ordering::Acquire));

    page.get_by_role("button", Some(NameMatch::contains("Undo")))
        .click()
        .await?;
    page.get_by_text("Undid skip.").wait_for().await?;
    assert!(undismissed_pl.load(Ordering::Acquire));
    page.locator(".feed-split-row")
        .filter_has_text("Clinic Lab Summary")
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn sources_feed_isolates_identical_imap_uids_across_folders_resolves_missing_external_key_safely_and_avoids_refetch_on_status_switch()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let imap_id = "01950000-0000-7000-8000-00000000c020";
    let feed_calls = Arc::new(AtomicUsize::new(0));
    let preview_folders: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let dismissed_keys: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let feed_calls_route = Arc::clone(&feed_calls);
    let preview_folders_route = Arc::clone(&preview_folders);
    let dismissed_keys_route = Arc::clone(&dismissed_keys);
    page.route("**/api/**", move |req| {
        let feed_calls_route = Arc::clone(&feed_calls_route);
        let preview_folders_route = Arc::clone(&preview_folders_route);
        let dismissed_keys_route = Arc::clone(&dismissed_keys_route);
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Abort;
            };
            let path = parsed.path();
            if path == "/api/me" {
                return RouteAction::json(json!({
                    "authenticated": true,
                    "sources_enabled": true,
                    "allow_secrets": false,
                    "user_id": "01950000-0000-7000-8000-000000000001",
                    "user": "alice",
                    "display_name": "Alice",
                    "target_space": "alice",
                    "csrf_token": "csrf-iso",
                    "oidc_display_name": "Dex",
                    "uploads": {
                        "multipart_enabled": false,
                        "single_shot_enabled": false,
                        "upload_cutoff_bytes": 0,
                        "max_blob_bytes": 0,
                    },
                    "defaults": { "max_initial_messages": 50, "poll_interval_secs": 300 },
                    "sources": [
                        {
                            "id": imap_id,
                            "kind": "imap",
                            "name": "Personal Gmail",
                            "host": "imap.gmail.com",
                            "port": 993,
                            "tls_mode": "implicit",
                            "username": "alice@example.com",
                            "folders": ["INBOX", "Archive"],
                            "default_tags": ["email"],
                            "sender_rules_text": "",
                            "only_matching_rules": false,
                            "save_attachments": true,
                            "max_initial_messages": 50,
                            "poll_interval_secs": 300,
                            "sync_mode": "manual",
                            "enabled": true,
                            "last_sync_at": null,
                            "last_success_at": null,
                            "next_sync_at": null,
                            "last_sync_count": 0,
                            "consecutive_errors": 0,
                            "last_error": null,
                        },
                    ],
                }));
            }
            if path == "/api/content/overview" {
                return RouteAction::json(json!({
                    "total_documents": 0,
                    "allowed_spaces": ["alice"],
                    "can_access_vault": false,
                    "email_count": 0,
                    "archived_count": 0,
                    "expiring_soon_count": 0,
                    "spaces": [{ "space": "alice", "document_count": 0 }],
                    "circles": [],
                    "tags": [],
                }));
            }
            if path == "/api/sources/feed" && req.method == "POST" {
                feed_calls_route.fetch_add(1, Ordering::AcqRel);
                return RouteAction::json(json!({
                    "cached": false,
                    "sources": [
                        {
                            "source_id": imap_id,
                            "source_name": "Personal Gmail",
                            "kind": "imap",
                            "folder": "INBOX",
                            "uidvalidity": 7,
                            "ok": true,
                            "error": null,
                            "hit_count": 2,
                            "new_count": 2,
                        },
                    ],
                    "counts": { "new": 2, "imported": 0, "dismissed": 0, "archived": 0, "total": 2 },
                    "messages": [
                        {
                            "source_id": imap_id,
                            "source_name": "Personal Gmail",
                            "kind": "imap",
                            "folder": "INBOX",
                            "uidvalidity": 7,
                            "uid": 42,
                            "from": "Lee <lee@example.com>",
                            "to": "alice@example.com",
                            "subject": "Inbox Message 42",
                            "date": "2026-12-20T09:00:00Z",
                            "message_id": "<inbox-42@example.com>",
                            "size_bytes": 1024,
                            "unseen": true,
                            "has_attachments": false,
                            "external_key": "email:inbox-42",
                            "import_status": "new",
                            "existing_document_id": null,
                            "existing_space": null,
                            "thread_id": null,
                            "thread_count": 1,
                            "thread_participants": [],
                            "thread_messages": [],
                        },
                        {
                            "source_id": imap_id,
                            "source_name": "Personal Gmail",
                            "kind": "imap",
                            "folder": "Archive",
                            "uidvalidity": 7,
                            "uid": 42,
                            "from": "Harvey <harvey@example.com>",
                            "to": "alice@example.com",
                            "subject": "Archive Message 42 No Key",
                            "date": "2026-12-19T09:00:00Z",
                            "message_id": null,
                            "size_bytes": 1024,
                            "unseen": false,
                            "has_attachments": false,
                            "external_key": null,
                            "import_status": "new",
                            "existing_document_id": null,
                            "existing_space": null,
                            "thread_id": null,
                            "thread_count": 1,
                            "thread_participants": [],
                            "thread_messages": [],
                        },
                    ],
                    "next_before": null,
                    "has_more": false,
                }));
            }
            if path == format!("/api/sources/{imap_id}/emails/preview") && req.method == "POST" {
                let body = req.post_data_json().unwrap_or_else(|_| json!({}));
                let folder = body
                    .get("folder")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                preview_folders_route.lock().await.push(folder.clone());
                let is_archive = folder == "Archive";
                return RouteAction::json(json!({
                    "source_id": imap_id,
                    "source_name": "Personal Gmail",
                    "folder": folder,
                    "uid": 42,
                    "uidvalidity": 7,
                    "from": if is_archive { "Harvey <harvey@example.com>" } else { "Lee <lee@example.com>" },
                    "to": "alice@example.com",
                    "subject": if is_archive { "Archive Message 42 No Key" } else { "Inbox Message 42" },
                    "date": "2026-12-20T09:00:00Z",
                    "external_key": if is_archive { "email:archive-42" } else { "email:inbox-42" },
                    "import_status": "new",
                    "body": if is_archive { "Archive body content" } else { "Inbox body content" },
                    "body_total_chars": 20,
                    "body_truncated": false,
                    "attachments": [],
                }));
            }
            if path == format!("/api/sources/{imap_id}/emails/dismiss") && req.method == "POST" {
                let body = req.post_data_json().unwrap_or_else(|_| json!({}));
                let key = body
                    .get("external_key")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                dismissed_keys_route.lock().await.push(key.clone());
                return RouteAction::json(json!({
                    "source_id": imap_id,
                    "external_key": key,
                    "import_status": "dismissed",
                }));
            }
            RouteAction::Abort
        }
    })
    .await?;

    page.goto(&env.url("/?tab=feed")).await?;
    page.locator(".feed-split-row")
        .filter_has_text("Inbox Message 42")
        .wait_for()
        .await?;
    page.locator(".feed-split-row")
        .filter_has_text("Archive Message 42 No Key")
        .wait_for()
        .await?;

    // First INBOX UID 42 auto-previews.
    page.get_by_text("Inbox body content").wait_for().await?;

    // Click Archive UID 42 (which has external_key: null) and Skip it from the preview toolbar.
    // Must fetch Archive preview and dismiss `email:archive-42`, NOT `email:inbox-42`.
    page.locator(".feed-split-row")
        .filter_has_text("Archive Message 42 No Key")
        .click()
        .await?;
    page.get_by_text("Archive body content").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::exact("Skip")))
        .click()
        .await?;
    page.get_by_text("Skipped message").wait_for().await?;
    let recorded_folders = preview_folders.lock().await.clone();
    assert_eq!(recorded_folders, vec!["INBOX", "Archive"]);
    let recorded_keys = dismissed_keys.lock().await.clone();
    assert_eq!(recorded_keys, vec!["email:archive-42"]);

    // Switching status filter must NOT trigger additional /api/sources/feed fetches.
    page.get_by_role(
        "button",
        Some(NameMatch::contains(
            "Filter emails by keyword, status, folder, or attachments",
        )),
    )
    .click()
    .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("Skipped")))
        .click()
        .await?;
    page.locator(".feed-split-row")
        .filter_has_text("Archive Message 42 No Key")
        .wait_for()
        .await?;
    page.get_by_role(
        "button",
        Some(NameMatch::contains(
            "Filter emails by keyword, status, folder, or attachments",
        )),
    )
    .click()
    .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("^All")))
        .click()
        .await?;
    page.locator(".feed-split-row")
        .filter_has_text("Inbox Message 42")
        .wait_for()
        .await?;
    assert_eq!(feed_calls.load(Ordering::Acquire), 1);

    page.close().await
}

#[tokio::test]
async fn narrow_mobile_viewports_avoid_horizontal_overflow_on_feed_and_source_rule_forms()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = "01950000-0000-7000-8000-000000000950";
    let imap_source = json!({
        "id": src_id,
        "kind": "imap",
        "name": "Household Mail",
        "host": "imap.example.com",
        "port": 993,
        "tls_mode": "implicit",
        "username": "alice@example.com",
        "folders": ["INBOX"],
        "default_tags": ["email"],
        "sender_rules_text": "billing@utility.example=bills",
        "only_matching_rules": false,
        "save_attachments": true,
        "max_initial_messages": 50,
        "poll_interval_secs": 300,
        "sync_mode": "manual",
        "enabled": true,
        "last_sync_at": null,
        "last_success_at": null,
        "next_sync_at": null,
        "last_sync_count": 0,
        "consecutive_errors": 0,
        "last_error": null,
    });

    page.route("**/api/me", move |_| {
        let imap_source = imap_source.clone();
        async move {
            RouteAction::json(merge_json(
                signed_in_me(),
                json!({
                    "sources_enabled": true,
                    "defaults": { "max_initial_messages": 50, "poll_interval_secs": 300 },
                    "sources": [imap_source],
                }),
            ))
        }
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route("**/api/sources/feed", move |_| async move {
        RouteAction::json(json!({
            "cached": false,
            "sources": [
                {
                    "source_id": src_id,
                    "source_name": "Household Mail",
                    "kind": "imap",
                    "folder": "INBOX",
                    "uidvalidity": 7,
                    "ok": true,
                    "error": null,
                    "hit_count": 1,
                    "new_count": 1,
                },
            ],
            "counts": { "new": 1, "imported": 0, "dismissed": 0, "archived": 0, "total": 1 },
            "messages": [
                {
                    "source_id": src_id,
                    "source_name": "Household Mail",
                    "kind": "imap",
                    "folder": "INBOX",
                    "uidvalidity": 7,
                    "uid": 42,
                    "from": "Billing <billing@utility.example>",
                    "to": "alice@example.com",
                    "subject": "Monthly utility bill statement with long subject line for mobile layout verification",
                    "date": "2026-12-20T09:00:00Z",
                    "message_id": "<m950@example.com>",
                    "size_bytes": 2048,
                    "unseen": true,
                    "has_attachments": true,
                    "external_key": "email:42",
                    "import_status": "new",
                    "existing_document_id": null,
                    "existing_space": null,
                    "thread_id": null,
                    "thread_count": 1,
                    "thread_participants": [],
                    "thread_messages": [],
                },
            ],
            "has_more": false,
        }))
    })
    .await?;

    assert_mobile_viewport_no_overflow(&page, &env, 320).await?;
    assert_mobile_viewport_no_overflow(&page, &env, 375).await?;
    assert_mobile_viewport_no_overflow(&page, &env, 820).await?;

    page.close().await
}

#[tokio::test]
async fn mid_breakpoint_1000px_feed_hides_split_toggle_and_uses_select_mailbox_and_capability_empty_states_match_svelte()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = "01950000-0000-7000-8000-00000000f501";

    // 1. Empty documents with sources_enabled=false shows AI-only subtitle and primary MCP setup button.
    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(merge_json(
            empty_overview(),
            json!({ "can_access_vault": false }),
        ))
    })
    .await?;
    page.route("**/api/content/documents*", |_| async {
        RouteAction::json(json!({
            "mode": "browse",
            "sort": "updated",
            "has_more": false,
            "next_offset": null,
            "related_tags": [],
            "documents": [],
        }))
    })
    .await?;
    page.route("**/api/content/files*", |_| async {
        RouteAction::json(json!({ "files": [], "next_cursor": null }))
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text(NameMatch::exact(
        "Connect your AI assistant and ask it to save a note.",
    ))
    .wait_for()
    .await?;
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::contains("Connect a source")))
            .count()
            .await?,
        0
    );
    let mcp_btn = page.get_by_role("button", Some(NameMatch::exact("MCP setup")));
    mcp_btn.wait_for().await?;
    let mcp_class = mcp_btn.get_attribute("class").await?.unwrap_or_default();
    assert!(
        mcp_class.split_whitespace().any(|c| c == "btn-primary"),
        "expected btn-primary class on MCP setup button, got: {mcp_class}"
    );

    // 2. Vault-disabled Files view shows explicit vault notice.
    page.goto(&env.url("/?tab=files")).await?;
    page.get_by_role("heading", Some(NameMatch::exact("Vault access required")))
        .wait_for()
        .await?;

    // 3. Feed at 1000px hides split toggle and uses Select mailbox for IMAP-only sources.
    page.unroute("**/api/me").await?;
    page.route("**/api/me", move |_| async move {
        RouteAction::json(merge_json(
            signed_in_me(),
            json!({
                "sources_enabled": true,
                "sources": [{
                    "id": src_id,
                    "kind": "imap",
                    "name": "Personal Mail",
                    "host": "imap.example.com",
                    "port": 993,
                    "tls_mode": "implicit",
                    "username": "alice@example.com",
                    "folders": ["INBOX"],
                    "default_tags": ["email"],
                    "sender_rules_text": "",
                    "only_matching_rules": false,
                    "save_attachments": true,
                    "max_initial_messages": 50,
                    "poll_interval_secs": 300,
                    "sync_mode": "manual",
                    "enabled": true,
                    "last_sync_at": "2026-12-22T09:00:00Z",
                    "last_success_at": "2026-12-22T09:00:00Z",
                    "next_sync_at": null,
                    "last_sync_count": 1,
                    "consecutive_errors": 0,
                    "last_error": null,
                }],
            }),
        ))
    })
    .await?;
    page.route("**/api/sources/feed*", move |_| async move {
        RouteAction::json(json!({
            "cached": false,
            "counts": { "new": 1, "imported": 0, "dismissed": 0, "archived": 0, "total": 1 },
            "sources": [{
                "source_id": src_id,
                "source_name": "Personal Mail",
                "kind": "imap",
                "folder": "INBOX",
                "uidvalidity": 7,
                "ok": true,
                "error": null,
                "hit_count": 1,
                "new_count": 1,
            }],
            "messages": [{
                "kind": "imap",
                "source_id": src_id,
                "source_name": "Personal Mail",
                "folder": "INBOX",
                "uid": 42,
                "uidvalidity": 7,
                "from": "Lee <lee@example.com>",
                "subject": "Dental receipt",
                "date": "2026-12-23T09:00:00Z",
                "has_attachments": false,
                "import_status": "new",
                "existing_document_id": null,
                "existing_space": null,
                "external_key": "email:42",
                "thread_messages": [],
            }],
            "has_more": false,
            "next_before": null,
        }))
    })
    .await?;
    page.set_viewport_size(1000, 860).await?;
    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text(NameMatch::exact("Dental receipt"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Select mailbox")))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role(
            "button",
            Some(NameMatch::contains("Switch to full-width table")),
        )
        .count()
        .await?,
        0
    );
    assert_eq!(
        page.get_by_role(
            "button",
            Some(NameMatch::contains("Show split preview pane")),
        )
        .count()
        .await?,
        0
    );

    page.close().await
}

#[tokio::test]
async fn narrow_feed_filter_menu_orders_folder_before_attachments_and_renders_active_chips_inside_collection_canvas()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_id = "01950000-0000-7000-8000-00000000f599";

    page.route("**/api/me", move |_| async move {
        RouteAction::json(merge_json(
            signed_in_me(),
            json!({
                "sources_enabled": true,
                "sources": [{
                    "id": src_id,
                    "kind": "imap",
                    "name": "Personal Mail",
                    "host": "imap.example.com",
                    "port": 993,
                    "tls_mode": "implicit",
                    "username": "alice@example.com",
                    "folders": ["INBOX", "Receipts"],
                    "default_tags": ["email"],
                    "sender_rules_text": "",
                    "only_matching_rules": false,
                    "save_attachments": true,
                    "max_initial_messages": 50,
                    "poll_interval_secs": 300,
                    "sync_mode": "manual",
                    "enabled": true,
                    "last_sync_at": "2026-12-22T09:00:00Z",
                    "last_success_at": "2026-12-22T09:00:00Z",
                    "next_sync_at": null,
                    "last_sync_count": 1,
                    "consecutive_errors": 0,
                    "last_error": null,
                }],
            }),
        ))
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route("**/api/sources/feed*", move |_| async move {
        RouteAction::json(json!({
            "cached": false,
            "counts": { "new": 1, "imported": 0, "dismissed": 0, "archived": 0, "total": 1 },
            "sources": [{
                "source_id": src_id,
                "source_name": "Personal Mail",
                "kind": "imap",
                "folder": "INBOX",
                "uidvalidity": 7,
                "ok": true,
                "error": null,
                "hit_count": 1,
                "new_count": 1,
            }],
            "messages": [{
                "kind": "imap",
                "source_id": src_id,
                "source_name": "Personal Mail",
                "folder": "INBOX",
                "uid": 42,
                "uidvalidity": 7,
                "from": "Lee <lee@example.com>",
                "subject": "Dental receipt",
                "date": "2026-12-23T09:00:00Z",
                "has_attachments": false,
                "import_status": "new",
                "existing_document_id": null,
                "existing_space": null,
                "external_key": "email:42",
                "thread_messages": [],
            }],
            "has_more": false,
            "next_before": null,
        }))
    })
    .await?;

    page.set_viewport_size(720, 860).await?;
    page.goto(&env.url(&format!("/?tab=feed&source={src_id}")))
        .await?;
    page.get_by_text(NameMatch::exact("Dental receipt"))
        .wait_for()
        .await?;

    page.get_by_role("button", Some(NameMatch::regex("Filter")))
        .click()
        .await?;
    page.locator(".menu-popover .menu-group-label")
        .first()
        .wait_for()
        .await?;
    let group_labels = page
        .eval_json(
            "Array.from(document.querySelectorAll('.menu-popover .menu-group-label'), (el) => el.textContent ?? '')",
        )
        .await?;
    assert_eq!(group_labels, json!(["Status", "Folder", "Attachments"]));
    let inbox_item = page.get_by_role("menuitem", Some(NameMatch::exact("INBOX")));
    let inbox_class = inbox_item.get_attribute("class").await?.unwrap_or_default();
    assert!(
        inbox_class
            .split_whitespace()
            .any(|c| c == "menu-item-checked"),
        "expected menu-item-checked class on INBOX menuitem, got: {inbox_class}"
    );
    page.get_by_role("menuitem", Some(NameMatch::exact("Receipts")))
        .click()
        .await?;

    // Active filter chips must render inside .collection-canvas below .collection-filterbar, not in .feed-split-strip.
    assert_eq!(page.locator(".feed-split-strip").count().await?, 0);
    assert_eq!(
        page.locator(".collection-canvas .collection-active-chips")
            .count()
            .await?,
        1
    );
    page.locator(".collection-canvas .active-filter-pill")
        .filter_has_text("Folder: Receipts")
        .wait_for()
        .await?;

    // Switching to Skipped with no skipped items hides Select and uses Svelte's flush-empty-action + exact copy.
    page.get_by_role("button", Some(NameMatch::regex("Filter")))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::exact("Skipped")))
        .click()
        .await?;
    page.locator(".flush-empty-action").wait_for().await?;
    page.get_by_text(NameMatch::exact("No skipped emails"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::exact(
        "Messages you skip stay out of New and can be restored anytime.",
    ))
    .wait_for()
    .await?;
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::exact("Select")))
            .count()
            .await?,
        0
    );

    page.close().await
}

#[tokio::test]
async fn narrow_paperless_feed_reader_uses_single_topbar_2_radio_attachment_mode_mobile_triage_dock_and_select_mode_split_import_bar()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let src_pl = "01950000-0000-7000-8000-00000000f602";
    let imported_payloads: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    page.route("**/api/me", move |_| async move {
        RouteAction::json(merge_json(
            signed_in_me(),
            json!({
                "sources_enabled": true,
                "sources": [{
                    "id": src_pl,
                    "kind": "paperless",
                    "name": "Home Paperless",
                    "host": "https://paperless.example.com",
                    "port": 443,
                    "tls_mode": "implicit",
                    "username": "token",
                    "folders": [],
                    "default_tags": ["paperless"],
                    "sender_rules_text": "",
                    "only_matching_rules": false,
                    "save_attachments": true,
                    "max_initial_messages": 50,
                    "poll_interval_secs": 300,
                    "sync_mode": "manual",
                    "enabled": true,
                    "last_sync_at": "2026-12-22T09:00:00Z",
                    "last_success_at": "2026-12-22T09:00:00Z",
                    "next_sync_at": null,
                    "last_sync_count": 1,
                    "consecutive_errors": 0,
                    "last_error": null,
                }],
            }),
        ))
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(merge_json(
            empty_overview(),
            json!({
                "allowed_spaces": ["alice", "household"],
                "circles": [{
                    "name": "household",
                    "description": "",
                    "joint_ownership": true,
                    "my_role": "owner",
                    "document_count": 0,
                    "member_count": 2,
                }],
            }),
        ))
    })
    .await?;
    page.route("**/api/sources/feed*", move |_| async move {
        RouteAction::json(json!({
            "cached": false,
            "counts": { "new": 1, "imported": 0, "dismissed": 0, "archived": 0, "total": 1 },
            "sources": [{
                "source_id": src_pl,
                "source_name": "Home Paperless",
                "kind": "paperless",
                "folder": "paperless",
                "uidvalidity": 0,
                "ok": true,
                "error": null,
                "hit_count": 1,
                "new_count": 1,
            }],
            "messages": [{
                "kind": "paperless",
                "source_id": src_pl,
                "source_name": "Home Paperless",
                "folder": "paperless",
                "uid": 0,
                "uidvalidity": 0,
                "from": "Riverview Clinic",
                "subject": "Clinic Lab Summary",
                "date": "2026-12-21T00:00:00Z",
                "has_attachments": true,
                "import_status": "new",
                "existing_document_id": null,
                "existing_space": null,
                "external_key": "paperless:doc/99",
                "doc_id": 99,
                "correspondent": "Riverview Clinic",
                "document_type": "Lab Report",
                "paperless_tags": ["health", "insurance"],
                "original_file_name": "clinic-lab-summary.pdf",
                "thread_messages": [],
            }],
            "has_more": false,
            "next_before": null,
        }))
    })
    .await?;
    page.route(
        format!("**/api/sources/{src_pl}/paperless/preview*"),
        move |_| async move {
            RouteAction::json(json!({
                "source_id": src_pl,
                "source_name": "Home Paperless",
                "doc_id": 99,
                "title": "Clinic Lab Summary",
                "correspondent": "Riverview Clinic",
                "document_type": "Lab Report",
                "tags": ["health", "insurance"],
                "created": "2026-12-21T00:00:00Z",
                "added": "2026-12-21T00:00:00Z",
                "original_file_name": "clinic-lab-summary.pdf",
                "external_uri": "https://paperless.example.com/documents/99/",
                "default_save_pdf": true,
                "content": "All routine panel values within normal reference range.",
                "content_total_chars": 55,
                "content_truncated": false,
                "import_status": "new",
                "existing_document_id": null,
                "existing_space": null,
                "external_key": "paperless:doc/99",
            }))
        },
    )
    .await?;

    let imported_payloads_route = Arc::clone(&imported_payloads);
    page.route(
        format!("**/api/sources/{src_pl}/paperless/import*"),
        move |req| {
            let imported_payloads_route = Arc::clone(&imported_payloads_route);
            async move {
                if let Ok(payload) = req.post_data_json() {
                    imported_payloads_route.lock().await.push(payload);
                }
                RouteAction::json(json!({
                    "outcome": "created",
                    "document_id": "01950000-0000-7000-8000-00000000f699",
                    "space": "alice",
                    "title": "Clinic Lab Summary",
                    "external_key": "paperless:doc/99",
                    "attachments_saved": 0,
                    "link_added": false,
                }))
            }
        },
    )
    .await?;

    // 1. Desktop Select mode shows quiet-checkbox and split destination Import button inside collection-canvas.
    page.set_viewport_size(1280, 860).await?;
    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text(NameMatch::exact("Clinic Lab Summary"))
        .first()
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Select")))
        .click()
        .await?;
    let batch_region = page.get_by_role("region", Some(NameMatch::contains("Batch email actions")));
    batch_region.wait_for().await?;
    assert_eq!(
        page.locator(".collection-canvas .feed-batch-bar")
            .count()
            .await?,
        1
    );
    assert_eq!(batch_region.locator(".split-btn-group").count().await?, 1);
    let row_checkbox = page.get_by_role(
        "checkbox",
        Some(NameMatch::contains("Select Clinic Lab Summary")),
    );
    row_checkbox.click().await?;
    assert_eq!(
        row_checkbox.get_attribute("aria-checked").await?.as_deref(),
        Some("true")
    );
    page.get_by_role("button", Some(NameMatch::exact("Clear")))
        .click()
        .await?;

    // 2. Narrow viewport (720px) focused Paperless reader: single canvas-topbar, NO mobile topbar,
    // Tags/Created rows, 2-radio Attachment mode, sticky bottom dock.
    page.set_viewport_size(720, 860).await?;
    page.goto(&env.url("/?tab=feed")).await?;
    page.get_by_text(NameMatch::exact("Clinic Lab Summary"))
        .first()
        .click()
        .await?;
    page.locator(".feed-kv-val")
        .filter_has_text("Riverview Clinic")
        .wait_for()
        .await?;
    assert_eq!(page.locator("header.mobile-topbar").count().await?, 0);
    assert_eq!(page.locator("header.canvas-topbar").count().await?, 1);
    assert!(page.locator(".mobile-triage-dock").is_visible().await?);
    page.get_by_text(NameMatch::exact("#health"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::exact("#insurance"))
        .wait_for()
        .await?;

    let radio_group = page.get_by_role(
        "radiogroup",
        Some(NameMatch::contains("Paperless PDF storage")),
    );
    let ref_radio = radio_group.get_by_role("radio", Some(NameMatch::regex("Reference only")));
    let copy_radio = radio_group.get_by_role(
        "radio",
        Some(NameMatch::regex("Also save PDF copy to vault")),
    );
    assert_eq!(
        copy_radio.get_attribute("aria-checked").await?.as_deref(),
        Some("true")
    );
    assert_eq!(
        ref_radio.get_attribute("aria-checked").await?.as_deref(),
        Some("false")
    );
    ref_radio.click().await?;
    assert_eq!(
        ref_radio.get_attribute("aria-checked").await?.as_deref(),
        Some("true")
    );
    page.locator(".mobile-triage-dock .split-btn-main")
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Imported into alice"))
        .wait_for()
        .await?;
    let payloads = imported_payloads.lock().await.clone();
    assert_eq!(payloads.len(), 1);
    assert_eq!(payloads[0].get("save_pdf"), Some(&json!(false)));

    page.close().await
}
