use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use serde_json::{Value, json};
use tokio::sync::Mutex;

fn with_body_chars(mut version: Value, body_chars: usize) -> Value {
    if let Some(obj) = version.as_object_mut() {
        obj.insert("body_chars".to_string(), json!(body_chars));
    }
    version
}

#[tokio::test]
async fn history_panel_toggles_diff_snapshot_without_stale_cmp_shows_status_metadata_diff_and_relations_preloads_links_unlinks()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "01950000-0000-7000-8000-00000000f201";
    let doc2_id = "01950000-0000-7000-8000-00000000f202";
    let links: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let created_links = Arc::new(AtomicUsize::new(0));
    let deleted_links = Arc::new(AtomicUsize::new(0));

    let doc = json!({
        "id": doc_id,
        "space": "alice",
        "title": "Boiler Guide",
        "body": "Line one\nLine two updated\n",
        "body_total_chars": 26,
        "body_offset": 0,
        "body_truncated": false,
        "next_body_offset": null,
        "tags": ["home"],
        "external_key": null,
        "starts_on": "2026-02-01",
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
    });
    let v1 = json!({
        "document_id": doc_id,
        "version": 1,
        "changed_at": "2026-12-20T00:00:00Z",
        "changed_by": "alice",
        "actor_app": null,
        "change_reason": "Initial",
        "changed_fields": ["title", "body"],
        "space": "alice",
        "title": "Boiler Guide",
        "body": "Line one\nLine two\n",
        "body_total_chars": 18,
        "body_offset": 0,
        "body_truncated": false,
        "next_body_offset": null,
        "tags": [],
        "starts_on": null,
        "ends_on": "2026-01-01",
        "archived_at": null,
    });
    let v2 = json!({
        "document_id": doc_id,
        "version": 2,
        "changed_at": "2026-12-21T00:00:00Z",
        "changed_by": "alice",
        "actor_app": null,
        "change_reason": "Updated body",
        "changed_fields": ["body", "tags", "archived_at"],
        "space": "alice",
        "title": "Boiler Guide",
        "body": "Line one\nLine two updated\n",
        "body_total_chars": 26,
        "body_offset": 0,
        "body_truncated": false,
        "next_body_offset": null,
        "tags": ["home"],
        "starts_on": "2026-02-01",
        "ends_on": null,
        "archived_at": "2026-12-21T01:00:00Z",
    });

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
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

    let links_route = Arc::clone(&links);
    let created_links_route = Arc::clone(&created_links);
    let deleted_links_route = Arc::clone(&deleted_links);
    page.route("**/api/content/documents*", move |req| {
        let doc = doc.clone();
        let v1 = v1.clone();
        let v2 = v2.clone();
        let links_route = Arc::clone(&links_route);
        let created_links_route = Arc::clone(&created_links_route);
        let deleted_links_route = Arc::clone(&deleted_links_route);
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == "/api/content/documents" {
                return RouteAction::json(json!({
                    "mode": "browse",
                    "sort": "updated",
                    "has_more": false,
                    "next_offset": null,
                    "related_tags": [],
                    "documents": [{
                        "id": doc2_id,
                        "space": "alice",
                        "title": "Plumber Invoice",
                        "snippet": "Paid receipt",
                        "tags": ["home"],
                        "days_left": null,
                        "version": 1,
                        "file_count": 0,
                        "has_secret": false,
                        "my_access": "owner",
                        "updated_at": "2026-12-21T00:00:00Z",
                    }],
                }));
            }
            if path == format!("/api/content/documents/{doc_id}") {
                return RouteAction::json(doc);
            }
            if path == format!("/api/content/documents/{doc_id}/versions/1") {
                return RouteAction::json(v1);
            }
            if path == format!("/api/content/documents/{doc_id}/versions/2") {
                return RouteAction::json(v2);
            }
            if path.starts_with(&format!("/api/content/documents/{doc_id}/versions")) {
                return RouteAction::json(json!({
                    "document_id": doc_id,
                    "current_version": 2,
                    "hidden_earlier_versions": false,
                    "versions": [
                        with_body_chars(v2, 26),
                        with_body_chars(v1, 18),
                    ],
                }));
            }
            if path == format!("/api/content/documents/{doc_id}/relations") {
                let current_links = links_route.lock().await.clone();
                return RouteAction::json(json!({
                    "document_id": doc_id,
                    "access": { "members": doc["members"], "circles": [] },
                    "links": current_links,
                    "related": [],
                }));
            }
            if path.starts_with(&format!("/api/content/documents/{doc_id}/links")) {
                if req.method == "POST" {
                    created_links_route.fetch_add(1, Ordering::AcqRel);
                    let mut guard = links_route.lock().await;
                    *guard = vec![json!({
                        "direction": "outgoing",
                        "relation": "custom_dossier",
                        "note": "Warranty",
                        "created_by": "alice",
                        "created_at": "2026-12-22T00:00:00Z",
                        "document": {
                            "id": doc2_id,
                            "space": "alice",
                            "title": "Plumber Invoice",
                            "external_key": null,
                            "tags": ["home"],
                            "version": 1,
                            "archived_at": null,
                            "updated_at": "2026-12-21T00:00:00Z",
                        },
                    })];
                    drop(guard);
                    return RouteAction::json(json!({
                        "from_id": doc_id,
                        "to_id": doc2_id,
                        "relation": "custom_dossier",
                        "note": "Warranty",
                        "created_by": "alice",
                        "created_at": "2026-12-22T00:00:00Z",
                    }));
                }
                if req.method == "DELETE" {
                    deleted_links_route.fetch_add(1, Ordering::AcqRel);
                    links_route.lock().await.clear();
                    return RouteAction::json(json!({ "deleted": true }));
                }
                return RouteAction::json(json!({}));
            }
            RouteAction::Continue
        }
    })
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
    page.wait_for_function(
        "() => { const p = new URL(location.href).searchParams; return p.get('hmode') === 'snapshot' && p.get('cmp') === null; }",
        Duration::from_millis(25),
        None,
    )
    .await?;

    // 3. Relations panel: clicking Link document preloads recent candidates without typing,
    // creates link with formatted custom relation, and unlinks via ConfirmModal.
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
    page.get_by_text("No linked documents yet.")
        .wait_for()
        .await?;
    assert_eq!(deleted_links.load(Ordering::Acquire), 1);

    page.close().await
}

#[tokio::test]
async fn history_rail_compare_with_v1_switches_to_diff_view_and_picker_errors_surface_via_flash_banner()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "01950000-0000-7000-8000-00000000f701";

    let v2 = json!({
        "document_id": doc_id,
        "version": 2,
        "space": "alice",
        "title": "Policy",
        "body": "Updated body",
        "body_total_chars": 12,
        "body_offset": 0,
        "body_truncated": false,
        "next_body_offset": null,
        "tags": ["home"],
        "starts_on": null,
        "ends_on": null,
        "archived_at": null,
        "changed_by": "alice",
        "actor_app": null,
        "change_reason": "Updated deductible",
        "changed_fields": ["body"],
        "changed_at": "2026-12-22T00:00:00Z",
    });
    let v1 = json!({
        "document_id": doc_id,
        "version": 1,
        "space": "alice",
        "title": "Policy",
        "body": "Initial body",
        "body_total_chars": 12,
        "body_offset": 0,
        "body_truncated": false,
        "next_body_offset": null,
        "tags": ["home"],
        "starts_on": null,
        "ends_on": null,
        "archived_at": null,
        "changed_by": "alice",
        "actor_app": null,
        "change_reason": "Initial import",
        "changed_fields": ["body"],
        "changed_at": "2026-12-20T00:00:00Z",
    });

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route("**/api/content/documents*", move |req| {
        let v1 = v1.clone();
        let v2 = v2.clone();
        async move {
            let Ok(parsed) = req.parsed_url() else {
                return RouteAction::Continue;
            };
            let path = parsed.path();
            if path == format!("/api/content/documents/{doc_id}") {
                return RouteAction::json(json!({
                    "id": doc_id,
                    "space": "alice",
                    "title": "Policy",
                    "body": "Updated body",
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
                    "updated_at": "2026-12-22T00:00:00Z",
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
            if path == format!("/api/content/documents/{doc_id}/versions/2") {
                return RouteAction::json(v2);
            }
            if path == format!("/api/content/documents/{doc_id}/versions/1") {
                return RouteAction::json(v1);
            }
            if path.starts_with(&format!("/api/content/documents/{doc_id}/versions")) {
                return RouteAction::json(json!({
                    "document_id": doc_id,
                    "current_version": 2,
                    "hidden_earlier_versions": false,
                    "versions": [
                        with_body_chars(v2, 12),
                        with_body_chars(v1, 12),
                    ],
                }));
            }
            if path == format!("/api/content/documents/{doc_id}/relations") {
                return RouteAction::json(json!({
                    "document_id": doc_id,
                    "access": { "members": [], "circles": [] },
                    "links": [],
                    "related": [],
                }));
            }
            if path == "/api/content/documents" {
                return RouteAction::json_status(
                    500,
                    json!({ "error": { "message": "Picker backend unavailable" } }),
                );
            }
            RouteAction::Continue
        }
    })
    .await?;

    // 1. Snapshot mode shows "Compare with v1" in Version History rail and switches to diff on click.
    page.goto(&env.url(&format!("/?document={doc_id}&view=history&hmode=snapshot")))
        .await?;
    let compare_btn = page.get_by_role("button", Some(NameMatch::exact("Compare with v1")));
    compare_btn.wait_for().await?;
    compare_btn.click().await?;
    page.get_by_text(NameMatch::contains("Comparing v1"))
        .wait_for()
        .await?;

    // 2. Relations document picker surfaces 500 errors through the flash banner instead of failing silently.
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
