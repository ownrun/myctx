use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    ALICE_USER_UUID, api_error, api_error_with_code, body_page, content_file_view, document_detail,
    empty_circles_response, empty_documents_response, empty_overview, empty_relations_response,
    owner_member, signed_in_me, version_conflict,
};
use myctx_browser_tests::{NameMatch, Page, RouteAction, RouteRequest, WasmTestEnv};
use myctx_types::RecordUuid;
use myctx_wire::DocumentMemberView;
use myctx_wire::circles::DocumentAclMutationResponse;
use myctx_wire::content::{
    ContentDocumentDetailResponse, ContentDocumentMutationRequest, ContentDocumentMutationResponse,
    ContentFileTextResponse, UpdateContentDocumentRequest,
};
use serde_json::json;
use tokio::sync::{Mutex, Notify, watch};
use url::Url;

fn router_setup_email_doc(doc_id: RecordUuid) -> Result<ContentDocumentDetailResponse> {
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

    let mut doc = document_detail(doc_id, "alice", "Router Setup Email", body)?;
    doc.tags = vec!["network".to_string()];
    doc.external_key = Some("email:abc:42".to_string());
    doc.version = 2;
    doc.revision = 2;
    doc.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 9, 0, 0);
    doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0);
    doc.sensitive = true;
    Ok(doc)
}

fn travel_dossier_doc(
    doc_id: RecordUuid,
    file_id: RecordUuid,
    members: Vec<DocumentMemberView>,
) -> Result<ContentDocumentDetailResponse> {
    let mut file = content_file_view(file_id, "camping-list.txt", "text/plain");
    file.size_bytes = Some(21);
    file.preview_kind = Some(myctx_wire::content::PreviewKind::Text);
    file.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);

    let mut doc = document_detail(
        doc_id,
        "alice",
        "Travel Dossier",
        "## Section A\n\nIntro A.\n\n### Sub A1\n\nDeep detail text.\n\n## Section B\n\nIntro B.\n",
    )?;
    doc.tags = vec!["travel".to_string()];
    doc.external_key = Some("email:0194F0A01111:42".to_string());
    doc.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    doc.sensitive = true;
    doc.members = members;
    doc.files = vec![file];
    Ok(doc)
}

#[tokio::test]
async fn repeated_e_on_truncated_document_triggers_one_full_load_and_file_preview_modal_escape_keeps_document_open()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("88888888-8888-4888-8888-888888888888")?;
    let file_id = RecordUuid::parse("99999999-9999-4999-8999-999999999999")?;
    let chunk_calls = Arc::new(AtomicUsize::new(0));
    let chunk_started = Arc::new(Notify::new());
    let (release_tx, release_rx) = watch::channel(false);

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json(
        format!("**/api/content/files/{file_id}/text*"),
        ContentFileTextResponse {
            id: file_id,
            version: 1,
            filename: "notes.txt".to_string(),
            mime_type: "text/plain".to_string(),
            text: "Previewable text file body".to_string(),
            truncated: false,
            total_bytes: 26,
        },
    )
    .await?;

    let chunk_calls_route = Arc::clone(&chunk_calls);
    let chunk_started_route = Arc::clone(&chunk_started);
    page.route(format!("**/api/content/records/{doc_id}*"), move |req| {
        let chunk_calls_route = Arc::clone(&chunk_calls_route);
        let chunk_started_route = Arc::clone(&chunk_started_route);
        let mut rx = release_rx.clone();
        async move {
            let offset = req.query_param("body_offset").filter(|s| !s.is_empty());
            if offset.is_some() {
                chunk_calls_route.fetch_add(1, Ordering::AcqRel);
                chunk_started_route.notify_one();
                drop(rx.wait_for(|released| *released).await);
                let Ok(mut tail) =
                    document_detail(doc_id, "alice", "Truncated Doc", " + full tail")
                else {
                    return RouteAction::Abort;
                };
                tail.body_total_chars = 24;
                tail.body_offset = 12;
                tail.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
                tail.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
                return RouteAction::json(tail);
            }

            let mut file = content_file_view(file_id, "notes.txt", "text/plain");
            file.size_bytes = Some(26);
            file.preview_kind = Some(myctx_wire::content::PreviewKind::Text);
            file.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);

            let Ok(mut head) = document_detail(doc_id, "alice", "Truncated Doc", "Initial head")
            else {
                return RouteAction::Abort;
            };
            head.body_total_chars = 24;
            head.body_truncated = true;
            head.next_body_offset = Some(12);
            head.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
            head.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
            head.files = vec![file];
            RouteAction::json(head)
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
    let doc_param = current_url
        .query_pairs()
        .find(|(k, _)| k == "document")
        .map(|(_, v)| v.into_owned());
    assert_eq!(doc_param, Some(doc_id.to_string()));

    // Switch back to Document (`1`) and press `e` twice while full-body load is in flight:
    // only ONE chunk request must run!
    page.keyboard().press("1").await?;
    page.keyboard().press("e").await?;
    chunk_started.notified().await;
    page.keyboard().press("e").await?;
    let _ = release_tx.send_replace(true);
    let editor = page.get_by_label("Document Markdown body");
    editor.wait_for().await?;
    assert_eq!(editor.input_value().await?, "Initial head + full tail");
    assert_eq!(chunk_calls.load(Ordering::Acquire), 1);

    page.close().await
}

#[tokio::test]
async fn document_reader_renders_csp_safe_image_text_email_envelope_and_toggles_details_inspector()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-000000000921")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json(
        format!("**/api/content/records/{doc_id}*"),
        router_setup_email_doc(doc_id)?,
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

    page.close().await
}

#[tokio::test]
async fn document_reader_owner_only_archive_confirms_with_reason() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-000000000921")?;
    let archive_payloads: Arc<Mutex<Vec<ContentDocumentMutationRequest>>> =
        Arc::new(Mutex::new(Vec::new()));

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    // Register general document route before specific sub-routes (LIFO).
    page.route_json(
        format!("**/api/content/records/{doc_id}*"),
        router_setup_email_doc(doc_id)?,
    )
    .await?;

    let archive_payloads_route = Arc::clone(&archive_payloads);
    page.route(
        format!("**/api/content/records/{doc_id}/archive"),
        move |req| {
            let archive_payloads_route = Arc::clone(&archive_payloads_route);
            async move {
                if req.method != "POST" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                let payload = match req.post_data_as::<ContentDocumentMutationRequest>() {
                    Ok(payload) => payload,
                    Err(err) => {
                        return RouteAction::json_status(
                            400,
                            api_error(format!("Invalid archive payload: {err}")),
                        );
                    }
                };
                archive_payloads_route.lock().await.push(payload);
                RouteAction::json(ContentDocumentMutationResponse {
                    id: doc_id,
                    revision: 3,
                    archived_at: Some(myctx_browser_tests::fixtures::utc_ts(
                        2026, 12, 20, 11, 0, 0,
                    )),
                    changed: true,
                })
            }
        },
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("heading", Some(NameMatch::contains("Router Setup Email")))
        .wait_for()
        .await?;

    // Archive opens inline confirmation bar and sends optional audit reason.
    page.get_by_role("button", Some(NameMatch::exact("Archive document")))
        .click()
        .await?;
    let payloads_before = archive_payloads.lock().await.len();
    assert_eq!(payloads_before, 0);
    page.get_by_text("This is not encrypted, also for sensitive documents.")
        .wait_for()
        .await?;
    page.screenshots("reader-archive").await?;
    page.get_by_label("Audit reason (optional)")
        .fill("Replaced router")
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Archive")))
        .click()
        .await?;
    page.get_by_text("Document archived.").wait_for().await?;
    let payloads_after = archive_payloads.lock().await.clone();
    assert_eq!(
        payloads_after,
        vec![ContentDocumentMutationRequest {
            expected_revision: 2,
            also: Vec::new(),
            reason: Some(myctx_types::AuditReason::try_new("Replaced router")?),
        }]
    );

    page.close().await
}

struct PolicyNotesEditorFixture {
    server_doc: Arc<Mutex<ContentDocumentDetailResponse>>,
    patches: Arc<Mutex<Vec<UpdateContentDocumentRequest>>>,
}

async fn setup_policy_notes_editor(
    page: &Page,
    doc_id: RecordUuid,
    simulate_conflicts: bool,
) -> Result<PolicyNotesEditorFixture> {
    let mut initial_doc = document_detail(doc_id, "alice", "Policy Notes", "Initial line")?;
    initial_doc.tags = vec!["home".to_string()];
    initial_doc.version = 2;
    initial_doc.revision = 2;
    initial_doc.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    initial_doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 21, 0, 0, 0);
    initial_doc.members = vec![owner_member("alice")?];

    let server_doc = Arc::new(Mutex::new(initial_doc));
    let patches: Arc<Mutex<Vec<UpdateContentDocumentRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let patch_attempt = Arc::new(AtomicUsize::new(0));

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    let mut circles = empty_circles_response()?;
    circles
        .known_users
        .push(myctx_types::Username::try_new("bob")?);
    page.route_json("**/api/circles", circles).await?;

    // Register general document route before specific relations sub-route (LIFO).
    let server_doc_route = Arc::clone(&server_doc);
    let patches_route = Arc::clone(&patches);
    page.route(format!("**/api/content/records/{doc_id}*"), move |req| {
        let server_doc_route = Arc::clone(&server_doc_route);
        let patches_route = Arc::clone(&patches_route);
        let patch_attempt_route = Arc::clone(&patch_attempt);
        async move {
            match req.method.as_str() {
                "GET" => RouteAction::json(server_doc_route.lock().await.clone()),
                "PATCH" => {
                    if !req.has_csrf("fixture") {
                        return RouteAction::json_status(403, api_error("Missing CSRF token"));
                    }
                    let body = match req.post_data_as::<UpdateContentDocumentRequest>() {
                        Ok(body) => body,
                        Err(err) => {
                            return RouteAction::json_status(
                                400,
                                api_error(format!("Invalid document update payload: {err}")),
                            );
                        }
                    };
                    patches_route.lock().await.push(body.clone());
                    let attempt = patch_attempt_route.fetch_add(1, Ordering::AcqRel) + 1;
                    if simulate_conflicts && attempt == 1 {
                        let conflict = version_conflict(body.expected_revision, 7, "bob");
                        return RouteAction::json_status(409, conflict);
                    }
                    if simulate_conflicts && attempt == 2 {
                        return RouteAction::json_status(
                            409,
                            api_error_with_code(
                                "It is archived. Restore it first.",
                                "document_archived",
                            ),
                        );
                    }
                    let mut doc = server_doc_route.lock().await;
                    doc.version += 1;
                    doc.revision += 1;
                    if let Some(title) = body.title {
                        doc.title = title.into_inner();
                    }
                    if let Some(tags) = body.tags {
                        doc.tags = tags;
                    }
                    RouteAction::json(doc.clone())
                }
                _ => RouteAction::method_not_allowed(&req.method),
            }
        }
    })
    .await?;

    let server_doc_rel = Arc::clone(&server_doc);
    page.route(
        format!("**/api/content/records/{doc_id}/relations*"),
        move |_| {
            let server_doc_rel = Arc::clone(&server_doc_rel);
            async move {
                let members = server_doc_rel.lock().await.members.clone();
                let mut resp = empty_relations_response(doc_id);
                resp.access.members = members;
                RouteAction::json(resp)
            }
        },
    )
    .await?;

    Ok(PolicyNotesEditorFixture {
        server_doc,
        patches,
    })
}

#[tokio::test]
async fn document_editor_enforces_local_draft_version_and_user_scope_and_normalizes_tags()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f101")?;
    let fixture = setup_policy_notes_editor(&page, doc_id, false).await?;

    // 1. Stale v1 draft (same user) and v2 draft belonging to another user must NOT be offered.
    page.add_init_script(&format!(
        r#"
        (() => {{
            const key = "lc_doc_draft:{ALICE_USER_UUID}:{doc_id}";
            if (!window.sessionStorage.getItem(key)) {{
                window.sessionStorage.setItem(
                    key,
                    JSON.stringify({{
                        revision: 1,
                        title: "Stale v1 draft",
                        body: "Stale body",
                        tags: ["old"],
                        tags_modified: false,
                        saved_at_ms: Date.now(),
                    }}),
                );
            }}
            window.sessionStorage.setItem(
                "lc_doc_draft:33333333-3333-4333-8333-333333333333:{doc_id}",
                JSON.stringify({{
                    revision: 2,
                    title: "Other user draft",
                    body: "Private body",
                    tags: ["other"],
                    tags_modified: false,
                    saved_at_ms: Date.now(),
                }}),
            );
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

    // 2. Matching v2 draft scoped to the signed-in user IS offered and restores into edit mode.
    drop(
        page.eval_json(&format!(
            r#"
            (() => {{
                window.sessionStorage.setItem(
                    "lc_doc_draft:{ALICE_USER_UUID}:{doc_id}",
                    JSON.stringify({{
                        revision: 2,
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

    page.get_by_role("button", Some(NameMatch::exact("Done")))
        .click()
        .await?;
    page.get_by_role("heading", Some(NameMatch::exact("Recovered v2 title")))
        .wait_for()
        .await?;
    let recorded_patches = fixture.patches.lock().await.clone();
    assert_eq!(recorded_patches.len(), 1);
    assert_eq!(recorded_patches[0].expected_revision, 2);
    assert_eq!(
        recorded_patches[0].tags,
        Some(vec!["home".to_string(), "taxes".to_string()])
    );

    page.close().await
}

#[tokio::test]
async fn done_during_an_automatic_save_closes_the_editor_after_it() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::now_v7();
    let fixture = setup_policy_notes_editor(&page, doc_id, false).await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("button", Some(NameMatch::exact("Edit")))
        .click()
        .await?;
    // The server does not answer the save before this is dropped.
    let no_answer = fixture.server_doc.lock().await;
    page.get_by_label("Document title")
        .fill("Saved by itself")
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Saving...")))
        .click()
        .await?;
    drop(no_answer);

    page.get_by_role("heading", Some(NameMatch::exact("Saved by itself")))
        .wait_for()
        .await?;
    assert_eq!(fixture.patches.lock().await.len(), 1);
    page.close().await
}

/// Answers like the server: a long text in parts, and a change only for the current revision.
async fn one_document(
    server: Arc<Mutex<ContentDocumentDetailResponse>>,
    req: &RouteRequest,
) -> Result<RouteAction> {
    let mut doc = server.lock().await;
    if req.method == "GET" {
        let offset = req.query_param("body_offset");
        return Ok(RouteAction::json(body_page(&doc, offset.as_deref())?));
    }
    let change = req.post_data_as::<UpdateContentDocumentRequest>()?;
    if change.expected_revision != doc.revision {
        let conflict = version_conflict(change.expected_revision, doc.revision, "bob");
        return Ok(RouteAction::json_status(409, conflict));
    }
    if let Some(body) = change.body {
        doc.body = body.into_inner();
    }
    doc.revision += 1;
    Ok(RouteAction::json(&*doc))
}

/// The page has only the first part of a long text. The rest can already belong to a newer one.
#[tokio::test]
async fn a_draft_is_not_saved_over_a_newer_text() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut doc = document_detail(
        RecordUuid::now_v7(),
        "alice",
        "Long log",
        "Day. ".repeat(11_000),
    )?;
    doc.revision = 2;
    doc.members = vec![owner_member("alice")?];
    let id = doc.id;
    let newer = format!("Bob was here. {}", doc.body);
    let shared = Arc::new(Mutex::new(doc));
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;
    let server = Arc::clone(&shared);
    page.route(format!("**/api/content/records/{id}*"), move |req| {
        let server = Arc::clone(&server);
        async move { RouteAction::from_result(one_document(server, &req).await) }
    })
    .await?;
    page.route_json(
        format!("**/api/content/records/{id}/relations*"),
        empty_relations_response(id),
    )
    .await?;
    let draft = json!({
        "revision": 2, "title": "Long log", "body": "My draft", "tags": [], "tags_modified": false,
        "saved_at_ms": 1.0,
    });
    page.add_init_script(&format!(
        "sessionStorage.setItem('lc_doc_draft:{ALICE_USER_UUID}:{id}', JSON.stringify({draft}))"
    ))
    .await?;
    page.goto(&env.url(&format!("/?document={id}"))).await?;
    let restore = page.get_by_role("button", Some(NameMatch::exact("Restore draft")));
    restore.wait_for().await?;
    {
        let mut doc = shared.lock().await;
        doc.body = newer.clone();
        doc.revision = 3;
    }
    restore.click().await?;
    page.get_by_text(NameMatch::regex("was changed by bob"))
        .wait_for()
        .await?;
    // Alice can still copy her draft.
    let editor = page.get_by_label("Document Markdown body");
    assert_eq!(editor.input_value().await?, "My draft");
    page.get_by_role("button", Some(NameMatch::exact("Copy draft")))
        .wait_for()
        .await?;
    assert!(shared.lock().await.body == newer);
    page.close().await
}

#[tokio::test]
async fn document_editor_formats_409_conflicts_and_reloads_latest_via_confirm_modal() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f101")?;
    let fixture = setup_policy_notes_editor(&page, doc_id, true).await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("heading", Some(NameMatch::exact("Policy Notes")))
        .wait_for()
        .await?;
    page.keyboard().press("e").await?;
    let title_input = page.get_by_label("Document title");
    title_input.wait_for().await?;
    title_input.fill("Local draft edit").await?;

    // 1. First Done -> 409 version_conflict names who changed it with Copy draft & Reload latest.
    page.get_by_role("button", Some(NameMatch::exact("Done")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("was changed by bob"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Copy draft")))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Reload latest")))
        .wait_for()
        .await?;

    // 2. Second Done -> 409 document_archived renders conflict banner without generic Retry button.
    title_input.fill("Edited again").await?;
    page.get_by_role("button", Some(NameMatch::exact("Done")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("Document was archived"))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::exact("Retry")))
            .count()
            .await?,
        0
    );

    // 3. Reload latest opens confirm modal and reloads authoritative v7 document.
    {
        let mut doc = fixture.server_doc.lock().await;
        doc.version = 7;
        doc.title = "Server v7 Title".to_string();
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
    assert_eq!(fixture.patches.lock().await.len(), 2);

    page.close().await
}

#[tokio::test]
async fn reader_expands_parent_h2_on_h3_toc_click_copies_link_and_handles_narrow_drawer_escape()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f401")?;
    let file_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f402")?;
    let members = vec![owner_member("alice")?];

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

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;
    page.route_json(
        format!("**/api/content/records/{doc_id}*"),
        travel_dossier_doc(doc_id, file_id, members.clone())?,
    )
    .await?;

    let mut relations = empty_relations_response(doc_id);
    relations.access.members = members;
    page.route_json(
        format!("**/api/content/records/{doc_id}/relations*"),
        relations,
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

    // 3. Copy link copies current permalink and flips inline aria-label without flash banner.
    page.get_by_role("button", Some(NameMatch::exact("Copy link")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Link copied")))
        .wait_for()
        .await?;
    assert_eq!(page.eval_json("window.__copiedText").await?, json!(doc_url));
    assert_eq!(page.locator(".flash").count().await?, 0);

    // 4. Narrow viewport (1000px): inspector drawer Escape closes ONLY the drawer, staying on document.
    page.set_viewport_size(1000, 860).await?;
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
    let doc_param = current_url
        .query_pairs()
        .find(|(k, _)| k == "document")
        .map(|(_, v)| v.into_owned());
    assert_eq!(doc_param, Some(doc_id.to_string()));

    page.close().await
}

#[tokio::test]
async fn reader_filters_by_the_source_of_a_synced_email() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f401")?;
    let file_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f402")?;
    let members = vec![owner_member("alice")?];
    let doc_list_requests: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;

    // Register general documents route before specific sub-routes (LIFO).
    let doc = travel_dossier_doc(doc_id, file_id, members.clone())?;
    let doc_path = format!("/api/content/records/{doc_id}");
    let doc_list_requests_route = Arc::clone(&doc_list_requests);
    page.route("**/api/content/{documents,records}*", move |req| {
        let doc = doc.clone();
        let doc_path = doc_path.clone();
        let doc_list_requests_route = Arc::clone(&doc_list_requests_route);
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            if parsed.path() == doc_path {
                return RouteAction::json(doc);
            }
            if parsed.path() == "/api/content/documents" {
                doc_list_requests_route
                    .lock()
                    .await
                    .push(req.query_param("source_prefix"));
                return RouteAction::json(empty_documents_response());
            }
            RouteAction::Continue
        }
    })
    .await?;

    let mut relations = empty_relations_response(doc_id);
    relations.access.members = members;
    page.route_json(
        format!("**/api/content/records/{doc_id}/relations*"),
        relations,
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;

    // Clicking Synced email provenance navigates with normalized lowercase hex source_prefix.
    let wait_filtered_docs = page.watch_response(|url, _| url.path() == "/api/content/documents");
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

#[tokio::test]
async fn reader_matches_demo_browser_selectors_for_access_share_and_attachments() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f401")?;
    let file_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f402")?;
    let members = Arc::new(Mutex::new(vec![owner_member("alice")?]));

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    let mut circles = empty_circles_response()?;
    circles
        .known_users
        .push(myctx_types::Username::try_new("demo_dad")?);
    page.route_json("**/api/circles", circles).await?;

    // Register general document route before specific sub-routes (LIFO).
    let members_doc = Arc::clone(&members);
    page.route(format!("**/api/content/records/{doc_id}*"), move |_| {
        let members_doc = Arc::clone(&members_doc);
        async move {
            let current_members = members_doc.lock().await.clone();
            RouteAction::from_result(
                travel_dossier_doc(doc_id, file_id, current_members).map(RouteAction::json),
            )
        }
    })
    .await?;

    let members_rel = Arc::clone(&members);
    page.route(
        format!("**/api/content/records/{doc_id}/relations*"),
        move |_| {
            let members_rel = Arc::clone(&members_rel);
            async move {
                let mut resp = empty_relations_response(doc_id);
                resp.access.members = members_rel.lock().await.clone();
                RouteAction::json(resp)
            }
        },
    )
    .await?;

    page.route(
        format!("**/api/content/records/{doc_id}/members"),
        move |req| {
            let members_route = Arc::clone(&members);
            async move {
                if req.method != "POST" {
                    return RouteAction::method_not_allowed(&req.method);
                }
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                let mut current = members_route.lock().await;
                let Ok(member) = myctx_types::Username::try_new("demo_dad") else {
                    return RouteAction::Abort;
                };
                current.push(DocumentMemberView {
                    member,
                    role: myctx_types::AclRole::Read,
                    added_at: myctx_browser_tests::fixtures::DEFAULT_TIMESTAMP,
                });
                RouteAction::json(DocumentAclMutationResponse {
                    record_id: doc_id,
                    revision: Some(2),
                    my_access: Some(myctx_types::AclRole::Owner),
                    members: current.clone(),
                    circles: Vec::new(),
                    sensitive: true,
                    files_not_shared: Vec::new(),
                })
            }
        },
    )
    .await?;

    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;

    // Demo selector contract: Access share + role + Files download + Back to document.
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
    page.get_by_role("button", Some(NameMatch::exact("Share")))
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
    page.locator(".reader-back-link")
        .filter_has_text("Back to document")
        .click()
        .await?;
    page.get_by_role("heading", Some(NameMatch::contains("Travel Dossier")))
        .wait_for()
        .await?;

    page.close().await
}

/// A text of two million characters, which is as long as a request can be.
#[tokio::test]
async fn a_very_long_text_can_be_read_and_edited_to_its_end() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("01950000-0000-7000-8000-00000000f501")?;
    let day = "The quiet garden path was dry again, and Lee found the blue kite. ".repeat(3);
    let mut body: String = (0..9_500)
        .map(|n| format!("## Day {n}\n\n{day}\n\n"))
        .collect();
    body.push_str("The very last line.");
    let doc = document_detail(doc_id, "alice", "Diary", body)?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route(
        format!("**/api/content/records/{doc_id}*"),
        move |req: RouteRequest| {
            let part = body_page(&doc, req.query_param("body_offset").as_deref());
            async move { RouteAction::from_result(part.map(RouteAction::json)) }
        },
    )
    .await?;
    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;

    page.get_by_role("button", Some(NameMatch::exact("Load full document")))
        .click()
        .await?;
    page.wait_for_function(
        "() => document.querySelector('.reader-prose')?.textContent.includes('The very last line.')",
        Duration::from_millis(100),
        Some(Duration::from_secs(60)),
    )
    .await?;

    page.keyboard().press("e").await?;
    let editor = page.get_by_label("Document Markdown body");
    editor.wait_for().await?;
    assert!(editor.input_value().await?.ends_with("The very last line."));
    page.close().await
}
