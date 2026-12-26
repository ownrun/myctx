use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    api_error, document_detail, document_summary, empty_circles_response, empty_documents_response,
    empty_overview, empty_relations_response, empty_secret_approvals, owner_member, signed_in_me,
};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_types::DocumentUuid;
use myctx_wire::content::{
    ContentDocumentDetailResponse, ContentDocumentLinkMutationResponse, ContentDocumentLinkTarget,
    ContentDocumentLinkView, ContentDocumentVersionsResponse, ContentVersionDetailResponse,
    ContentVersionSummary, DeleteDocumentLinkResponse,
};
use tokio::sync::Mutex;

fn version_summary(
    detail: &ContentVersionDetailResponse,
    body_chars: i32,
) -> ContentVersionSummary {
    ContentVersionSummary {
        version: detail.version,
        changed_at: detail.changed_at,
        changed_by: detail.changed_by.clone(),
        actor_app: detail.actor_app.clone(),
        change_reason: detail.change_reason.clone(),
        changed_fields: detail.changed_fields.clone(),
        space: detail.space.clone(),
        title: detail.title.clone(),
        tags: detail.tags.clone(),
        starts_on: detail.starts_on,
        ends_on: detail.ends_on,
        archived_at: detail.archived_at,
        body_chars,
    }
}

fn boiler_guide_doc(doc_id: DocumentUuid) -> Result<ContentDocumentDetailResponse> {
    let mut doc = document_detail(
        doc_id,
        "alice",
        "Boiler Guide",
        "Line one\nLine two updated\n",
    )?;
    doc.tags = vec!["home".to_string()];
    doc.starts_on = Some(myctx_browser_tests::fixtures::utc_ts(2026, 2, 1, 0, 0, 0));
    doc.version = 2;
    doc.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 21, 0, 0, 0);
    doc.members = vec![owner_member("alice")?];
    Ok(doc)
}

#[tokio::test]
async fn history_panel_shows_status_metadata_diff_and_drops_stale_cmp_on_snapshot() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000f201")?;

    let doc = boiler_guide_doc(doc_id)?;
    let v1 = ContentVersionDetailResponse {
        document_id: doc_id,
        version: 1,
        changed_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0),
        changed_by: "alice".to_string(),
        actor_app: None,
        change_reason: Some("Initial".to_string()),
        changed_fields: vec!["title".to_string(), "body".to_string()],
        space: myctx_types::SpaceName::try_new("alice")?,
        title: "Boiler Guide".to_string(),
        body: "Line one\nLine two\n".to_string(),
        body_total_chars: 18,
        body_offset: 0,
        body_truncated: false,
        next_body_offset: None,
        tags: Vec::new(),
        starts_on: None,
        ends_on: Some(myctx_browser_tests::fixtures::utc_ts(2026, 1, 1, 0, 0, 0)),
        archived_at: None,
    };
    let v2 = ContentVersionDetailResponse {
        document_id: doc_id,
        version: 2,
        changed_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 21, 0, 0, 0),
        changed_by: "alice".to_string(),
        actor_app: None,
        change_reason: Some("Updated body".to_string()),
        changed_fields: vec![
            "body".to_string(),
            "tags".to_string(),
            "archived_at".to_string(),
        ],
        space: myctx_types::SpaceName::try_new("alice")?,
        title: "Boiler Guide".to_string(),
        body: "Line one\nLine two updated\n".to_string(),
        body_total_chars: 26,
        body_offset: 0,
        body_truncated: false,
        next_body_offset: None,
        tags: vec!["home".to_string()],
        starts_on: Some(myctx_browser_tests::fixtures::utc_ts(2026, 2, 1, 0, 0, 0)),
        ends_on: None,
        archived_at: Some(myctx_browser_tests::fixtures::utc_ts(2026, 12, 21, 1, 0, 0)),
    };
    let versions_resp = ContentDocumentVersionsResponse {
        document_id: doc_id,
        current_version: 2,
        hidden_earlier_versions: false,
        versions: vec![version_summary(&v2, 26), version_summary(&v1, 18)],
    };
    let mut relations = empty_relations_response(doc_id);
    relations.access.members = doc.members.clone();

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
        .await?;

    // Register general document routes before specific sub-routes (LIFO).
    page.route_json(format!("**/api/content/documents/{doc_id}*"), doc)
        .await?;
    page.route_json(
        format!("**/api/content/documents/{doc_id}/versions*"),
        versions_resp,
    )
    .await?;
    page.route_json(format!("**/api/content/documents/{doc_id}/versions/1*"), v1)
        .await?;
    page.route_json(format!("**/api/content/documents/{doc_id}/versions/2*"), v2)
        .await?;
    page.route_json(
        format!("**/api/content/documents/{doc_id}/relations*"),
        relations,
    )
    .await?;

    // 1. History Diff shows normalized Status (Active to Archived), Starts, Ends, and line diff.
    page.goto(&env.url(&format!("/?document={doc_id}&view=history&v=2&cmp=1")))
        .await?;
    page.get_by_text(NameMatch::exact("Status"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::exact("Active"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::exact("Archived"))
        .wait_for()
        .await?;
    page.get_by_text(NameMatch::exact("Line two updated"))
        .wait_for()
        .await?;

    // 2. Switching to Version (snapshot) mode drops stale `cmp` from the URL.
    page.get_by_role("button", Some(NameMatch::exact("Version")))
        .click()
        .await?;
    drop(
        page.wait_for_function(
            "() => { const p = new URL(location.href).searchParams; return p.get('hmode') === 'snapshot' && p.get('cmp') === null; }",
            Duration::from_millis(25),
            None,
        )
        .await?,
    );

    page.close().await
}

#[tokio::test]
async fn relations_panel_preloads_candidates_creates_custom_link_and_unlinks_with_confirm_modal()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000f201")?;
    let doc2_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000f202")?;
    let links: Arc<Mutex<Vec<ContentDocumentLinkView>>> = Arc::new(Mutex::new(Vec::new()));
    let created_links = Arc::new(AtomicUsize::new(0));
    let deleted_links = Arc::new(AtomicUsize::new(0));

    let doc = boiler_guide_doc(doc_id)?;
    let mut candidate = document_summary(doc2_id, "alice", "Plumber Invoice")?;
    candidate.snippet = "Paid receipt".to_string();
    candidate.tags = vec!["home".to_string()];
    candidate.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 21, 0, 0, 0);
    let mut candidates_resp = empty_documents_response();
    candidates_resp.documents = vec![candidate];

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/circles", empty_circles_response()?)
        .await?;
    page.route_json("**/api/secret-approvals*", empty_secret_approvals())
        .await?;

    let links_route = Arc::clone(&links);
    let created_links_route = Arc::clone(&created_links);
    let deleted_links_route = Arc::clone(&deleted_links);
    page.route("**/api/content/documents*", move |req| {
        let doc = doc.clone();
        let candidates_resp = candidates_resp.clone();
        let links_route = Arc::clone(&links_route);
        let created_links_route = Arc::clone(&created_links_route);
        let deleted_links_route = Arc::clone(&deleted_links_route);
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == "/api/content/documents" {
                return RouteAction::json(candidates_resp);
            }
            if path == format!("/api/content/documents/{doc_id}") {
                return RouteAction::json(doc);
            }
            if path == format!("/api/content/documents/{doc_id}/relations") {
                let mut resp = empty_relations_response(doc_id);
                resp.access.members = doc.members;
                resp.links = links_route.lock().await.clone();
                return RouteAction::json(resp);
            }
            if path.starts_with(&format!("/api/content/documents/{doc_id}/links")) {
                if req.method == "POST" {
                    if !req.has_csrf("fixture") {
                        return RouteAction::json_status(403, api_error("Missing CSRF token"));
                    }
                    created_links_route.fetch_add(1, Ordering::AcqRel);
                    let Ok(relation) = myctx_types::LinkRelation::try_new("custom_dossier") else {
                        return RouteAction::Abort;
                    };
                    let Ok(space) = myctx_types::SpaceName::try_new("alice") else {
                        return RouteAction::Abort;
                    };
                    let mut guard = links_route.lock().await;
                    *guard = vec![ContentDocumentLinkView {
                        direction: myctx_wire::content::DocumentLinkDirection::Outgoing,
                        relation: relation.clone(),
                        note: "Warranty".to_string(),
                        created_by: "alice".to_string(),
                        created_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 22, 0, 0, 0),
                        document: ContentDocumentLinkTarget {
                            id: doc2_id,
                            space,
                            title: "Plumber Invoice".to_string(),
                            external_key: None,
                            version: 1,
                            updated_at: myctx_browser_tests::fixtures::utc_ts(
                                2026, 12, 21, 0, 0, 0,
                            ),
                            archived_at: None,
                        },
                    }];
                    drop(guard);
                    return RouteAction::json(ContentDocumentLinkMutationResponse {
                        from_id: doc_id,
                        to_id: doc2_id,
                        relation,
                        note: "Warranty".to_string(),
                        created_by: "alice".to_string(),
                        created_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 22, 0, 0, 0),
                    });
                }
                if req.method == "DELETE" {
                    if !req.has_csrf("fixture") {
                        return RouteAction::json_status(403, api_error("Missing CSRF token"));
                    }
                    deleted_links_route.fetch_add(1, Ordering::AcqRel);
                    links_route.lock().await.clear();
                    return RouteAction::json(DeleteDocumentLinkResponse { deleted: true });
                }
                return RouteAction::method_not_allowed(&req.method);
            }
            RouteAction::Continue
        }
    })
    .await?;

    // Relations panel: clicking Link document preloads recent candidates without typing,
    // creates link with formatted custom relation, and unlinks via ConfirmModal.
    page.goto(&env.url(&format!("/?document={doc_id}"))).await?;
    page.get_by_role("button", Some(NameMatch::exact("Links")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::contains("Link document")))
        .click()
        .await?;
    page.get_by_role("option", Some(NameMatch::regex("Plumber Invoice")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Link")))
        .click()
        .await?;
    page.locator(".relation-pill")
        .filter_has_text("custom dossier")
        .wait_for()
        .await?;
    assert_eq!(created_links.load(Ordering::Acquire), 1);

    page.get_by_role(
        "button",
        Some(NameMatch::contains("Unlink Plumber Invoice")),
    )
    .click()
    .await?;
    page.get_by_text(NameMatch::exact("Remove link to \"Plumber Invoice\"?"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Remove Link")))
        .click()
        .await?;
    page.get_by_text("No links.").wait_for().await?;
    assert_eq!(deleted_links.load(Ordering::Acquire), 1);

    page.close().await
}

#[tokio::test]
async fn history_rail_compare_with_v1_switches_to_diff_view() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000f701")?;

    let v2 = ContentVersionDetailResponse {
        document_id: doc_id,
        version: 2,
        space: myctx_types::SpaceName::try_new("alice")?,
        title: "Policy".to_string(),
        body: "Updated body".to_string(),
        body_total_chars: 12,
        body_offset: 0,
        body_truncated: false,
        next_body_offset: None,
        tags: vec!["home".to_string()],
        starts_on: None,
        ends_on: None,
        archived_at: None,
        changed_by: "alice".to_string(),
        actor_app: None,
        change_reason: Some("Updated deductible".to_string()),
        changed_fields: vec!["body".to_string()],
        changed_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 22, 0, 0, 0),
    };
    let v1 = ContentVersionDetailResponse {
        document_id: doc_id,
        version: 1,
        space: myctx_types::SpaceName::try_new("alice")?,
        title: "Policy".to_string(),
        body: "Initial body".to_string(),
        body_total_chars: 12,
        body_offset: 0,
        body_truncated: false,
        next_body_offset: None,
        tags: vec!["home".to_string()],
        starts_on: None,
        ends_on: None,
        archived_at: None,
        changed_by: "alice".to_string(),
        actor_app: None,
        change_reason: Some("Initial import".to_string()),
        changed_fields: vec!["body".to_string()],
        changed_at: myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0),
    };
    let versions_resp = ContentDocumentVersionsResponse {
        document_id: doc_id,
        current_version: 2,
        hidden_earlier_versions: false,
        versions: vec![version_summary(&v2, 12), version_summary(&v1, 12)],
    };

    let mut doc = document_detail(doc_id, "alice", "Policy", "Updated body")?;
    doc.tags = vec!["home".to_string()];
    doc.version = 2;
    doc.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 22, 0, 0, 0);

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    // Register general document route before specific sub-routes (LIFO).
    page.route_json(format!("**/api/content/documents/{doc_id}*"), doc)
        .await?;
    page.route_json(
        format!("**/api/content/documents/{doc_id}/versions*"),
        versions_resp,
    )
    .await?;
    page.route_json(format!("**/api/content/documents/{doc_id}/versions/1*"), v1)
        .await?;
    page.route_json(format!("**/api/content/documents/{doc_id}/versions/2*"), v2)
        .await?;
    page.route_json(
        format!("**/api/content/documents/{doc_id}/relations*"),
        empty_relations_response(doc_id),
    )
    .await?;

    // Snapshot mode shows "Compare with v1" in Version History rail and switches to diff on click.
    page.goto(&env.url(&format!("/?document={doc_id}&view=history&hmode=snapshot")))
        .await?;
    let compare_btn = page.get_by_role("button", Some(NameMatch::exact("Compare with v1")));
    compare_btn.wait_for().await?;
    compare_btn.click().await?;
    page.get_by_text(NameMatch::contains("Comparing v1"))
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn relations_document_picker_surfaces_errors_via_flash_banner() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("01950000-0000-7000-8000-00000000f701")?;

    let mut doc = document_detail(doc_id, "alice", "Policy", "Updated body")?;
    doc.tags = vec!["home".to_string()];
    doc.version = 2;
    doc.created_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
    doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 22, 0, 0, 0);

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route("**/api/content/documents*", move |req| {
        let doc = doc.clone();
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == format!("/api/content/documents/{doc_id}") {
                return RouteAction::json(doc);
            }
            if path == format!("/api/content/documents/{doc_id}/relations") {
                return RouteAction::json(empty_relations_response(doc_id));
            }
            if path == "/api/content/documents" {
                return RouteAction::json_status(500, api_error("Picker backend unavailable"));
            }
            RouteAction::Continue
        }
    })
    .await?;

    // Relations document picker surfaces 500 errors through the flash banner instead of failing silently.
    page.goto(&env.url(&format!("/?document={doc_id}&view=links")))
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Link document")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Picker backend unavailable"))
        .wait_for()
        .await?;

    page.close().await
}
