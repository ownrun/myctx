use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    content_file_view, document_detail, empty_documents_response, empty_overview,
    empty_relations_response, signed_in_secrets_me, vault_overview,
};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_wire::circles::{CircleMemberView, CircleView, CirclesListResponse};
use myctx_wire::content::{
    ContentDocumentDetailResponse, PutSecretResponse, SecretRevealResponse, SecretVersionSummary,
    SecretVersionsResponse,
};
use myctx_wire::{DocumentCircleView, DocumentMemberView};
use serde_json::{Value, json};
use tokio::sync::{Mutex, watch};
use uuid::{Uuid, uuid};

fn household_vault_doc(doc_id: Uuid, file1: Uuid, file2: Uuid) -> ContentDocumentDetailResponse {
    let mut f1 = content_file_view(file1, "one.txt", "text/plain");
    f1.size_bytes = Some(23);
    f1.description = "First note".to_string();
    f1.preview_kind = Some("text".to_string());
    f1.created_at = "2026-12-20T10:00:00Z".to_string();

    let mut f2 = content_file_view(file2, "two.txt", "text/plain");
    f2.size_bytes = Some(24);
    f2.description = "Second note".to_string();
    f2.preview_kind = Some("text".to_string());
    f2.created_at = "2026-12-20T10:01:00Z".to_string();

    let mut doc = document_detail(
        doc_id,
        "family",
        "Shared Household Vault",
        "Household notes",
    );
    doc.version = 2;
    doc.created_at = "2026-12-19T10:00:00Z".to_string();
    doc.updated_at = "2026-12-20T10:00:00Z".to_string();
    doc.has_secret = true;
    doc.secret_version = Some(2);
    doc.can_reveal_secret = true;
    doc.can_manage_secret = true;
    doc.members = vec![
        DocumentMemberView {
            member: "alice".to_string(),
            role: "owner".to_string(),
            from_version: 1,
        },
        DocumentMemberView {
            member: "bob".to_string(),
            role: "read".to_string(),
            from_version: 1,
        },
    ];
    doc.circles = vec![DocumentCircleView {
        circle: "family".to_string(),
        access: "write".to_string(),
        from_version: 1,
    }];
    doc.files = vec![f1, f2];
    doc
}

#[tokio::test]
async fn delayed_full_body_load_does_not_wipe_unsaved_secret_edits_archive_disables_and_discard_releases_guard()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = Uuid::parse_str("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")?;
    let (release_tx, release_rx) = watch::channel(false);

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;
    page.route_json("**/api/secret-approvals*", json!([]))
        .await?;

    // Register routes from general to specific (LIFO).
    page.route_json("**/api/content/documents*", empty_documents_response())
        .await?;

    page.route(format!("**/api/content/documents/{doc_id}*"), move |req| {
        let mut rx = release_rx.clone();
        async move {
            let offset = req.query_param("body_offset").filter(|s| !s.is_empty());
            if offset.is_some() {
                drop(rx.wait_for(|released| *released).await);
                let mut tail = document_detail(doc_id, "alice", "Vault Truncated Doc", " + tail");
                tail.body_total_chars = 19;
                tail.body_offset = 12;
                tail.created_at = "2026-12-20T00:00:00Z".to_string();
                tail.updated_at = "2026-12-20T00:00:00Z".to_string();
                tail.has_secret = true;
                tail.secret_version = Some(1);
                tail.can_reveal_secret = true;
                tail.can_manage_secret = true;
                return RouteAction::json(tail);
            }

            let mut head = document_detail(doc_id, "alice", "Vault Truncated Doc", "Initial head");
            head.body_total_chars = 19;
            head.body_truncated = true;
            head.next_body_offset = Some(12);
            head.created_at = "2026-12-20T00:00:00Z".to_string();
            head.updated_at = "2026-12-20T00:00:00Z".to_string();
            head.has_secret = true;
            head.secret_version = Some(1);
            head.can_reveal_secret = true;
            head.can_manage_secret = true;
            RouteAction::json(head)
        }
    })
    .await?;

    page.route_json(
        format!("**/api/content/documents/{doc_id}/secret/versions"),
        SecretVersionsResponse {
            document_id: doc_id,
            latest_version: Some(1),
            versions: Vec::new(),
        },
    )
    .await?;

    page.route_json(
        format!("**/api/content/documents/{doc_id}/secret/reveal"),
        SecretRevealResponse {
            document_id: doc_id,
            space: "alice".to_string(),
            version: 1,
            latest_version: 1,
            is_historical: false,
            updated_by: "alice".to_string(),
            updated_at: "2026-12-20T10:00:00Z".to_string(),
            data: json!({ "api_key": "old-value" }),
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
    let chunk_resp =
        page.watch_response(|url, _| url.query_pairs().any(|(k, _)| k == "body_offset"));
    let _ = release_tx.send_replace(true);
    drop(chunk_resp.await?);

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
async fn access_panel_merges_circle_inherited_people_and_confirms_circle_unlink() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = Uuid::parse_str("01950000-0000-7000-8000-000000000931")?;
    let file1 = Uuid::parse_str("01950000-0000-7000-8000-000000000932")?;
    let file2 = Uuid::parse_str("01950000-0000-7000-8000-000000000933")?;

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", vault_overview())
        .await?;
    page.route_json(
        "**/api/circles*",
        CirclesListResponse {
            circles: vec![CircleView {
                name: "family".to_string(),
                description: "Household".to_string(),
                auto_co_own: false,
                my_role: "owner".to_string(),
                document_count: 1,
                members: vec![
                    CircleMemberView {
                        member: "alice".to_string(),
                        role: "owner".to_string(),
                        joined_at: "2026-12-20T00:00:00Z".to_string(),
                    },
                    CircleMemberView {
                        member: "lee".to_string(),
                        role: "write".to_string(),
                        joined_at: "2026-12-20T00:00:00Z".to_string(),
                    },
                ],
                created_at: "2026-12-20T00:00:00Z".to_string(),
                archived_at: None,
            }],
            known_users: vec!["alice".to_string(), "bob".to_string(), "lee".to_string()],
        },
    )
    .await?;
    page.route_json("**/api/secret-approvals*", json!([]))
        .await?;
    page.route_json(
        format!("**/api/content/documents/{doc_id}*"),
        household_vault_doc(doc_id, file1, file2),
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role(
        "heading",
        Some(NameMatch::contains("Shared Household Vault")),
    )
    .wait_for()
    .await?;

    // Access panel merges circle-inherited member `lee` and shows Home circle badge + ConfirmModal on unlink.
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

    page.close().await
}

#[tokio::test]
async fn secret_panel_auto_loads_versions_and_restores_v1_behind_confirm_modal() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = Uuid::parse_str("01950000-0000-7000-8000-000000000931")?;
    let file1 = Uuid::parse_str("01950000-0000-7000-8000-000000000932")?;
    let file2 = Uuid::parse_str("01950000-0000-7000-8000-000000000933")?;
    let secret_puts: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", vault_overview())
        .await?;
    page.route_json("**/api/secret-approvals*", json!([]))
        .await?;

    // Register general document route before specific secret sub-routes (LIFO).
    page.route_json(
        format!("**/api/content/documents/{doc_id}*"),
        household_vault_doc(doc_id, file1, file2),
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
                RouteAction::json(PutSecretResponse {
                    document_id: doc_id,
                    version: 3,
                    updated_by: "alice".to_string(),
                    updated_at: "2026-12-20T11:00:00Z".to_string(),
                })
            }
        },
    )
    .await?;

    page.route_json(
        format!("**/api/content/documents/{doc_id}/secret/versions"),
        SecretVersionsResponse {
            document_id: doc_id,
            latest_version: Some(2),
            versions: vec![
                SecretVersionSummary {
                    version: 2,
                    changed_at: "2026-12-20T10:00:00Z".to_string(),
                    changed_by: "alice".to_string(),
                },
                SecretVersionSummary {
                    version: 1,
                    changed_at: "2026-12-19T10:00:00Z".to_string(),
                    changed_by: "alice".to_string(),
                },
            ],
        },
    )
    .await?;

    page.route(
        format!("**/api/content/documents/{doc_id}/secret/reveal"),
        move |req| async move {
            let ver = req
                .post_data_json()
                .ok()
                .and_then(|v| v.get("version").and_then(Value::as_i64))
                .and_then(|v| i32::try_from(v).ok())
                .filter(|&v| v != 0)
                .unwrap_or(2);
            let data = if ver == 1 {
                json!({ "pin": "1111" })
            } else {
                json!({ "pin": "2222" })
            };
            RouteAction::json(SecretRevealResponse {
                document_id: doc_id,
                space: "family".to_string(),
                version: ver,
                latest_version: 2,
                is_historical: ver != 2,
                updated_by: "alice".to_string(),
                updated_at: "2026-12-20T10:00:00Z".to_string(),
                data,
            })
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

    // Secret panel auto-loads version history and restores v1 behind ConfirmModal.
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

    page.close().await
}

#[tokio::test]
async fn secret_panel_creates_new_secret_validates_duplicate_keys_and_saves() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = uuid!("01950000-0000-7000-8000-00000000c209");

    page.route_json("**/api/me", signed_in_secrets_me()?)
        .await?;
    page.route_json("**/api/content/overview*", vault_overview())
        .await?;
    page.route_json("**/api/secret-approvals*", json!([]))
        .await?;
    page.route_json(
        format!("**/api/content/documents/{doc_id}/relations*"),
        empty_relations_response(doc_id),
    )
    .await?;

    let has_secret = Arc::new(AtomicBool::new(false));
    let has_secret_doc = Arc::clone(&has_secret);
    page.route(format!("**/api/content/documents/{doc_id}*"), move |req| {
        let has_secret_doc = Arc::clone(&has_secret_doc);
        async move {
            let path = req
                .parsed_url()
                .map(|u| u.path().to_string())
                .unwrap_or_default();
            if path != format!("/api/content/documents/{doc_id}") {
                return RouteAction::Continue;
            }
            let saved = has_secret_doc.load(Ordering::Acquire);
            let mut doc = document_detail(doc_id, "alice", "Bank Login", "Account details.");
            doc.has_secret = saved;
            doc.secret_version = saved.then_some(1);
            doc.can_reveal_secret = true;
            doc.can_manage_secret = true;
            RouteAction::json(doc)
        }
    })
    .await?;

    let has_secret_ver = Arc::clone(&has_secret);
    page.route(
        format!("**/api/content/documents/{doc_id}/secret/versions*"),
        move |_| {
            let has_secret_ver = Arc::clone(&has_secret_ver);
            async move {
                let saved = has_secret_ver.load(Ordering::Acquire);
                RouteAction::json(SecretVersionsResponse {
                    document_id: doc_id,
                    latest_version: saved.then_some(1),
                    versions: if saved {
                        vec![SecretVersionSummary {
                            version: 1,
                            changed_by: "alice".to_string(),
                            changed_at: "2026-12-20T12:00:00Z".to_string(),
                        }]
                    } else {
                        Vec::new()
                    },
                })
            }
        },
    )
    .await?;

    let secret_puts: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let secret_puts_route = Arc::clone(&secret_puts);
    let has_secret_put = Arc::clone(&has_secret);
    page.route(
        format!("**/api/content/documents/{doc_id}/secret"),
        move |req| {
            let secret_puts_route = Arc::clone(&secret_puts_route);
            let has_secret_put = Arc::clone(&has_secret_put);
            async move {
                if req.method == "PUT" {
                    if let Ok(body) = req.post_data_json() {
                        secret_puts_route.lock().await.push(body);
                    }
                    has_secret_put.store(true, Ordering::Release);
                    return RouteAction::json(PutSecretResponse {
                        document_id: doc_id,
                        version: 1,
                        updated_by: "alice".to_string(),
                        updated_at: "2026-12-20T12:00:00Z".to_string(),
                    });
                }
                RouteAction::Continue
            }
        },
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}&view=secret")))
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Add secret")))
        .click()
        .await?;

    let key_inputs = page.get_by_label("Field name");
    let val_inputs = page.get_by_label("Field value");
    key_inputs.first().fill("pin").await?;
    val_inputs.first().fill("4321").await?;
    page.get_by_role("button", Some(NameMatch::exact("Add field")))
        .click()
        .await?;
    key_inputs.nth(1).fill("pin").await?;
    val_inputs.nth(1).fill("9999").await?;

    // Duplicate field key fails validation inline without calling PUT.
    page.get_by_role("button", Some(NameMatch::exact("Save secret")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex(r#"Duplicate field key "pin""#))
        .wait_for()
        .await?;
    assert!(secret_puts.lock().await.is_empty());

    // Fix duplicate key and save cleanly.
    key_inputs.nth(1).fill("backup_code").await?;
    page.get_by_role("button", Some(NameMatch::exact("Save secret")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("Saved vault secret"))
        .wait_for()
        .await?;
    let recorded = secret_puts.lock().await.clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].get("data"),
        Some(&json!({ "pin": "4321", "backup_code": "9999" }))
    );

    page.close().await
}
