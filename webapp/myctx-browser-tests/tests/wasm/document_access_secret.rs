use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_secrets_me};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use serde_json::{Value, json};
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
async fn delayed_full_body_load_does_not_wipe_unsaved_secret_edits_archive_disables_and_discard_releases_guard()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    let (release_tx, release_rx) = watch::channel(false);

    page.route("**/api/me", |_| async {
        RouteAction::json(signed_in_secrets_me())
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route("**/api/secret-approvals*", |_| async {
        RouteAction::json(json!([]))
    })
    .await?;

    // Register routes from general to specific (LIFO).
    page.route("**/api/content/documents*", |_| async {
        RouteAction::json(json!({
            "mode": "browse",
            "sort": "updated",
            "documents": [],
            "related_tags": [],
            "has_more": false,
            "next_offset": null,
        }))
    })
    .await?;

    page.route(format!("**/api/content/documents/{doc_id}*"), move |req| {
        let mut rx = release_rx.clone();
        async move {
            let offset = req
                .parsed_url()
                .ok()
                .and_then(|u| query_param(&u, "body_offset"))
                .filter(|s| !s.is_empty());
            if offset.is_some() {
                drop(rx.wait_for(|released| *released).await);
                return RouteAction::json(json!({
                    "id": doc_id,
                    "space": "alice",
                    "title": "Vault Truncated Doc",
                    "body": " + tail",
                    "body_total_chars": 19,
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
                    "has_secret": true,
                    "secret_version": 1,
                    "can_reveal_secret": true,
                    "can_manage_secret": true,
                    "my_access": "owner",
                    "members": [],
                    "circles": [],
                    "files": [],
                }));
            }
            RouteAction::json(json!({
                "id": doc_id,
                "space": "alice",
                "title": "Vault Truncated Doc",
                "body": "Initial head",
                "body_total_chars": 19,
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
                "has_secret": true,
                "secret_version": 1,
                "can_reveal_secret": true,
                "can_manage_secret": true,
                "my_access": "owner",
                "members": [],
                "circles": [],
                "files": [],
            }))
        }
    })
    .await?;

    page.route(
        format!("**/api/content/documents/{doc_id}/secret/versions"),
        move |_| async move {
            RouteAction::json(json!({
                "document_id": doc_id,
                "latest_version": 1,
                "versions": [],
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
                "data": { "api_key": "old-value" },
            }))
        },
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Vault Truncated Doc")))
        .wait_for()
        .await?;

    // Trigger delayed full-body load (`e`), switch to Secret, edit KV field, then release full-body.
    page.keyboard().press("e").await?;
    page.get_by_role("button", Some(NameMatch::regex_icase("Vault secret")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Edit")))
        .click()
        .await?;
    let val_input = page.get_by_label("Field value").first();
    val_input.wait_for().await?;
    val_input.fill("draft-value").await?;
    let _ = release_tx.send_replace(true);
    page.wait_for_timeout(Duration::from_millis(150)).await;

    // Secret panel must remain mounted with draft intact, Archive must be disabled, and Cancel clears dirty guard.
    assert_eq!(val_input.input_value().await?, "draft-value");
    assert!(
        page.get_by_role("button", Some(NameMatch::exact("Archive document")))
            .is_disabled()
            .await?
    );
    page.get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    assert!(
        !page
            .get_by_role("button", Some(NameMatch::exact("Archive document")))
            .is_disabled()
            .await?
    );

    page.close().await
}

#[tokio::test]
async fn access_panel_merges_circle_inherited_people_with_confirm_modal_secret_panel_restores_versions_and_preview_gallery_steps_with_arrows()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "01950000-0000-7000-8000-000000000931";
    let file1 = "01950000-0000-7000-8000-000000000932";
    let file2 = "01950000-0000-7000-8000-000000000933";
    let secret_puts: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    page.route("**/api/me", |_| async {
        RouteAction::json(signed_in_secrets_me())
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(vault_overview())
    })
    .await?;
    page.route("**/api/circles*", |_| async {
        RouteAction::json(json!({
            "circles": [
                {
                    "name": "family",
                    "description": "Household",
                    "auto_co_own": false,
                    "my_role": "owner",
                    "document_count": 1,
                    "members": [
                        { "member": "alice", "role": "owner", "joined_at": "2026-12-20T00:00:00Z" },
                        { "member": "lee", "role": "write", "joined_at": "2026-12-20T00:00:00Z" },
                    ],
                    "created_at": "2026-12-20T00:00:00Z",
                    "archived_at": null,
                },
            ],
            "known_users": ["alice", "bob", "lee"],
        }))
    })
    .await?;
    page.route("**/api/secret-approvals*", |_| async {
        RouteAction::json(json!([]))
    })
    .await?;
    page.route(
        format!("**/api/content/files/{file1}/text*"),
        move |_| async move {
            RouteAction::json(json!({
                "id": file1,
                "filename": "one.txt",
                "mime_type": "text/plain",
                "text": "First file text content",
                "truncated": false,
                "total_bytes": 23,
            }))
        },
    )
    .await?;
    page.route(
        format!("**/api/content/files/{file2}/text*"),
        move |_| async move {
            RouteAction::json(json!({
                "id": file2,
                "filename": "two.txt",
                "mime_type": "text/plain",
                "text": "Second file text content",
                "truncated": false,
                "total_bytes": 24,
            }))
        },
    )
    .await?;

    // Register general document route before specific secret sub-routes (LIFO).
    page.route(
        format!("**/api/content/documents/{doc_id}*"),
        move |_| async move {
            RouteAction::json(json!({
                "id": doc_id,
                "space": "family",
                "title": "Shared Household Vault",
                "body": "Household notes",
                "body_total_chars": 15,
                "body_offset": 0,
                "body_truncated": false,
                "next_body_offset": null,
                "tags": [],
                "external_key": null,
                "starts_on": null,
                "ends_on": null,
                "days_left": null,
                "version": 2,
                "created_at": "2026-12-19T10:00:00Z",
                "updated_at": "2026-12-20T10:00:00Z",
                "archived_at": null,
                "has_secret": true,
                "secret_version": 2,
                "can_reveal_secret": true,
                "can_manage_secret": true,
                "my_access": "owner",
                "members": [
                    { "member": "alice", "role": "owner", "from_version": 1 },
                    { "member": "bob", "role": "read", "from_version": 1 },
                ],
                "circles": [
                    { "circle": "family", "access": "write", "from_version": 1 },
                ],
                "files": [
                    {
                        "id": file1,
                        "filename": "one.txt",
                        "mime_type": "text/plain",
                        "size_bytes": 23,
                        "description": "First note",
                        "is_secret": false,
                        "storage_kind": "managed",
                        "external_uri": null,
                        "downloadable": true,
                        "preview_kind": "text",
                        "revision": 1,
                        "has_previous_versions": false,
                        "created_at": "2026-12-20T10:00:00Z",
                    },
                    {
                        "id": file2,
                        "filename": "two.txt",
                        "mime_type": "text/plain",
                        "size_bytes": 24,
                        "description": "Second note",
                        "is_secret": false,
                        "storage_kind": "managed",
                        "external_uri": null,
                        "downloadable": true,
                        "preview_kind": "text",
                        "revision": 1,
                        "has_previous_versions": false,
                        "created_at": "2026-12-20T10:01:00Z",
                    },
                ],
            }))
        },
    )
    .await?;

    let secret_puts_route = Arc::clone(&secret_puts);
    page.route(
        format!("**/api/content/documents/{doc_id}/secret"),
        move |req| {
            let secret_puts_route = Arc::clone(&secret_puts_route);
            async move {
                secret_puts_route
                    .lock()
                    .await
                    .push(req.post_data_json().unwrap_or(Value::Null));
                RouteAction::json(json!({
                    "document_id": doc_id,
                    "version": 3,
                    "updated_by": "alice",
                    "updated_at": "2026-12-20T11:00:00Z",
                }))
            }
        },
    )
    .await?;

    page.route(
        format!("**/api/content/documents/{doc_id}/secret/versions"),
        move |_| async move {
            RouteAction::json(json!({
                "document_id": doc_id,
                "latest_version": 2,
                "versions": [
                    { "version": 2, "changed_at": "2026-12-20T10:00:00Z", "changed_by": "alice" },
                    { "version": 1, "changed_at": "2026-12-19T10:00:00Z", "changed_by": "alice" },
                ],
            }))
        },
    )
    .await?;

    page.route(
        format!("**/api/content/documents/{doc_id}/secret/reveal"),
        move |req| async move {
            let ver = req
                .post_data_json()
                .ok()
                .and_then(|v| v.get("version").and_then(Value::as_u64))
                .filter(|&v| v != 0)
                .unwrap_or(2);
            let data = if ver == 1 {
                json!({ "pin": "1111" })
            } else {
                json!({ "pin": "2222" })
            };
            RouteAction::json(json!({
                "document_id": doc_id,
                "space": "family",
                "version": ver,
                "latest_version": 2,
                "is_historical": ver != 2,
                "updated_by": "alice",
                "updated_at": "2026-12-20T10:00:00Z",
                "data": data,
            }))
        },
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role(
        "heading",
        Some(NameMatch::contains("Shared Household Vault")),
    )
    .wait_for()
    .await?;

    // 1. Access panel merges circle-inherited member `lee` and shows Home circle badge + ConfirmModal on unlink.
    page.get_by_role("button", Some(NameMatch::exact("Access and sharing")))
        .click()
        .await?;
    page.locator(".access-panel .row-title")
        .filter_has_text("lee")
        .wait_for()
        .await?;
    page.get_by_text("Via family").first().wait_for().await?;
    page.get_by_text(NameMatch::exact("Home circle"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Unlink")))
        .click()
        .await?;
    page.get_by_role(
        "dialog",
        Some(NameMatch::contains(r#"Unlink circle "family"?"#)),
    )
    .wait_for()
    .await?;
    page.get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;

    // 2. Secret panel auto-loads version history and restores v1 behind ConfirmModal.
    page.get_by_role("button", Some(NameMatch::regex_icase("Vault secret")))
        .click()
        .await?;
    page.get_by_text("Secret versions").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::exact("Restore")))
        .click()
        .await?;
    page.get_by_role(
        "dialog",
        Some(NameMatch::contains("Restore secret from v1?")),
    )
    .wait_for()
    .await?;
    page.get_by_role("button", Some(NameMatch::exact("Restore v1")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("Restored vault secret from v1 as v3"))
        .wait_for()
        .await?;
    let recorded_puts = secret_puts.lock().await.clone();
    assert_eq!(
        recorded_puts,
        vec![json!({
            "data": { "pin": "1111" },
            "expected_version": 2,
            "reason": "Restored secret from v1",
        })]
    );

    // 3. Attachments gallery preview steps from 1/2 -> 2/2 with ArrowRight.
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
