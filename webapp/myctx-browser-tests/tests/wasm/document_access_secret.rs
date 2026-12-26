use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    api_error, circle_member_view, circle_view, document_detail, empty_documents_response,
    empty_overview, empty_relations_response, empty_secret_approvals, household_vault_doc,
    secret_reveal_response, signed_in_me, vault_overview,
};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_types::{AgentName, DocumentUuid, FileUuid, SecretFieldKey, Username};
use myctx_wire::circles::CirclesListResponse;
use myctx_wire::content::{
    PutSecretRequest, PutSecretResponse, SecretReadTarget, SecretReadView, SecretReader,
    SecretRevealRequest, SecretUpsertOutcome, SecretVersionSummary, SecretVersionsResponse,
};
use serde_json::json;
use tokio::sync::{Mutex, watch};

#[tokio::test]
async fn delayed_full_body_load_does_not_wipe_unsaved_secret_edits_archive_disables_and_discard_releases_guard()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")?;
    let (release_tx, release_rx) = watch::channel(false);

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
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
                let Ok(mut tail) =
                    document_detail(doc_id, "alice", "Vault Truncated Doc", " + tail")
                else {
                    return RouteAction::Abort;
                };
                tail.body_total_chars = 19;
                tail.body_offset = 12;
                tail.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
                tail.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
                tail.has_secret = true;
                tail.secret_version = Some(1);
                tail.can_reveal_secret = true;
                tail.can_manage_secret = true;
                return RouteAction::json(tail);
            }

            let Ok(mut head) =
                document_detail(doc_id, "alice", "Vault Truncated Doc", "Initial head")
            else {
                return RouteAction::Abort;
            };
            head.body_total_chars = 19;
            head.body_truncated = true;
            head.next_body_offset = Some(12);
            head.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
            head.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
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
        secret_reveal_response(doc_id, 1, json!({ "api_key": "old-value" }))?,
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
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-000000000931")?;
    let file1 = FileUuid::parse("01950000-0000-7000-8000-000000000932")?;
    let file2 = FileUuid::parse("01950000-0000-7000-8000-000000000933")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", vault_overview()?)
        .await?;
    page.route_json(
        "**/api/circles*",
        CirclesListResponse {
            circles: vec![circle_view(
                "family",
                "Household",
                vec![
                    circle_member_view("alice", myctx_types::AclRole::Owner)?,
                    circle_member_view("lee", myctx_types::AclRole::Write)?,
                ],
            )?],
            known_users: vec![
                myctx_types::Username::try_new("alice")?,
                myctx_types::Username::try_new("bob")?,
                myctx_types::Username::try_new("lee")?,
            ],
        },
    )
    .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
        .await?;
    page.route_json(
        format!("**/api/content/documents/{doc_id}*"),
        household_vault_doc(doc_id, file1, file2)?,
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
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-000000000931")?;
    let file1 = FileUuid::parse("01950000-0000-7000-8000-000000000932")?;
    let file2 = FileUuid::parse("01950000-0000-7000-8000-000000000933")?;
    let secret_puts: Arc<Mutex<Vec<PutSecretRequest>>> = Arc::new(Mutex::new(Vec::new()));

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", vault_overview()?)
        .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
        .await?;

    // Register general document route before specific secret sub-routes (LIFO).
    page.route_json(
        format!("**/api/content/documents/{doc_id}*"),
        household_vault_doc(doc_id, file1, file2)?,
    )
    .await?;

    let read_at = "2026-12-20T12:00:00Z".parse()?;
    let person = Username::try_new("bob")?;
    let key = SecretFieldKey::try_new("pin")?;
    let agent = AgentName::try_new("Console")?;
    let reads_loaded = Arc::new(AtomicUsize::new(0));
    let reads_route = Arc::clone(&reads_loaded);
    page.route(
        format!("**/api/content/documents/{doc_id}/secret/reads"),
        move |_| {
            reads_route.fetch_add(1, Ordering::AcqRel);
            let (person, key, agent) = (person.clone(), key.clone(), agent.clone());
            async move {
                RouteAction::json(vec![SecretReadView {
                    read_at,
                    person,
                    target: SecretReadTarget::Fields(vec![key]),
                    reader: SecretReader::Agent(agent),
                }])
            }
        },
    )
    .await?;

    let secret_puts_route = Arc::clone(&secret_puts);
    page.route(
        format!("**/api/content/documents/{doc_id}/secret"),
        move |req| {
            let secret_puts_route = Arc::clone(&secret_puts_route);
            async move {
                if req.method != "PUT" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                let payload = match req.post_data_as::<PutSecretRequest>() {
                    Ok(payload) => payload,
                    Err(err) => {
                        return RouteAction::json_status(
                            400,
                            api_error(format!("Invalid put secret payload: {err}")),
                        );
                    }
                };
                secret_puts_route.lock().await.push(payload);
                RouteAction::json(PutSecretResponse {
                    document_id: doc_id,
                    version: 3,
                    outcome: SecretUpsertOutcome::Updated,
                    updated_by: "alice".to_string(),
                    updated_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 11, 0, 0),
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
                    changed_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0),
                    changed_by: "alice".to_string(),
                },
                SecretVersionSummary {
                    version: 1,
                    changed_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 19, 10, 0, 0),
                    changed_by: "alice".to_string(),
                },
            ],
        },
    )
    .await?;

    page.route(
        format!("**/api/content/documents/{doc_id}/secret/reveal"),
        move |req| async move {
            if req.method != "POST" {
                return RouteAction::method_not_allowed(&req.method);
            }
            if !req.has_csrf("fixture") {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let ver = req
                .post_data_as::<SecretRevealRequest>()
                .ok()
                .and_then(|body| body.version)
                .filter(|&v| v != 0)
                .unwrap_or(2);
            let data = if ver == 1 {
                json!({ "pin": "1111" })
            } else {
                json!({ "pin": "2222" })
            };
            RouteAction::from_result((|| -> Result<RouteAction> {
                let mut resp = secret_reveal_response(doc_id, ver, data)?;
                resp.space = myctx_types::SpaceName::try_new("family")?;
                resp.latest_version = 2;
                resp.is_historical = ver != 2;
                Ok(RouteAction::json(resp))
            })())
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
    page.get_by_text("Who read the secrets").wait_for().await?;
    // An app that calls itself "Console" must not look like a read in the console.
    page.get_by_text(NameMatch::regex("Agent: Console"))
        .wait_for()
        .await?;
    assert_eq!(reads_loaded.load(Ordering::Acquire), 1);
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
    // Restoring reads the old version, so the list loads again.
    assert_eq!(reads_loaded.load(Ordering::Acquire), 2);
    let recorded_puts = secret_puts.lock().await.clone();
    assert_eq!(
        recorded_puts,
        vec![PutSecretRequest {
            data: json!({ "pin": "1111" }),
            expected_version: Some(2),
            reason: Some(myctx_types::AuditReason::try_new(
                "Restored secret from v1",
            )?),
        }]
    );

    page.close().await
}

#[tokio::test]
async fn secret_panel_creates_new_secret_validates_duplicate_keys_and_saves() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000c209")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", vault_overview()?)
        .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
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
            let Ok(mut doc) = document_detail(doc_id, "alice", "Bank Login", "Account details.")
            else {
                return RouteAction::Abort;
            };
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
                            changed_at: myctx_browser_tests::fixtures::utc_ts(
                                2026, 12, 20, 12, 0, 0,
                            ),
                        }]
                    } else {
                        Vec::new()
                    },
                })
            }
        },
    )
    .await?;

    let secret_puts: Arc<Mutex<Vec<PutSecretRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let secret_puts_route = Arc::clone(&secret_puts);
    let has_secret_put = Arc::clone(&has_secret);
    page.route(
        format!("**/api/content/documents/{doc_id}/secret"),
        move |req| {
            let secret_puts_route = Arc::clone(&secret_puts_route);
            let has_secret_put = Arc::clone(&has_secret_put);
            async move {
                if req.method == "PUT" {
                    if !req.has_csrf("fixture") {
                        return RouteAction::json_status(403, api_error("Missing CSRF token"));
                    }
                    let payload = match req.post_data_as::<PutSecretRequest>() {
                        Ok(payload) => payload,
                        Err(err) => {
                            return RouteAction::json_status(
                                400,
                                api_error(format!("Invalid put secret payload: {err}")),
                            );
                        }
                    };
                    secret_puts_route.lock().await.push(payload);
                    has_secret_put.store(true, Ordering::Release);
                    return RouteAction::json(PutSecretResponse {
                        document_id: doc_id,
                        version: 1,
                        outcome: SecretUpsertOutcome::Created,
                        updated_by: "alice".to_string(),
                        updated_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 12, 0, 0),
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
    page.get_by_text(NameMatch::regex("Added vault secret"))
        .wait_for()
        .await?;
    let recorded = secret_puts.lock().await.clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].data,
        json!({ "pin": "4321", "backup_code": "9999" })
    );

    page.close().await
}
