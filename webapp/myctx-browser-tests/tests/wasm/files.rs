use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me};
use myctx_browser_tests::{FilePayload, NameMatch, RouteAction, WasmTestEnv};
use serde_json::{Value, json};

fn merge_json(mut base: Value, overrides: Value) -> Value {
    if let (Some(base_obj), Some(over_obj)) = (base.as_object_mut(), overrides.as_object()) {
        over_obj.iter().for_each(|(k, v)| {
            base_obj.insert(k.clone(), v.clone());
        });
    }
    base
}

#[tokio::test]
async fn files_view_shows_personal_circle_space_menu_details_type_filter_chips_and_2_step_dropzone_upload_flow()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = "01950000-0000-7000-8000-00000000f801";
    let file_id = "01950000-0000-7000-8000-00000000f802";
    let uploaded_count = Arc::new(AtomicUsize::new(0));

    page.route("**/api/me", |_| async {
        RouteAction::json(merge_json(
            signed_in_me(),
            json!({
                "allow_secrets": true,
                "uploads": {
                    "multipart_enabled": false,
                    "single_shot_enabled": true,
                    "upload_cutoff_bytes": 5 * 1024 * 1024,
                    "max_blob_bytes": 25 * 1024 * 1024,
                },
            }),
        ))
    })
    .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(merge_json(
            empty_overview(),
            json!({
                "can_access_vault": true,
                "allowed_spaces": ["alice", "household"],
                "spaces": [
                    { "space": "alice", "document_count": 1, "latest_updated_at": "2026-12-20T00:00:00Z" },
                    { "space": "household", "document_count": 1, "latest_updated_at": "2026-12-20T00:00:00Z" },
                ],
                "circles": [
                    {
                        "circle": "household",
                        "role": "owner",
                        "auto_co_own": true,
                        "description": "",
                        "member_count": 2,
                        "document_count": 1,
                    },
                ],
            }),
        ))
    })
    .await?;

    let uploaded_count_route = Arc::clone(&uploaded_count);
    page.route("**/api/content/files*", move |req| {
        let uploaded_count_route = Arc::clone(&uploaded_count_route);
        async move {
            if req.method == "POST" {
                uploaded_count_route.fetch_add(1, Ordering::AcqRel);
                return RouteAction::json_status(
                    201,
                    json!({
                        "file_id": "01950000-0000-7000-8000-00000000f809",
                        "document_id": doc_id,
                        "space": "alice",
                        "filename": "receipt.pdf",
                        "description": "",
                        "mime_type": "application/pdf",
                        "size_bytes": 12,
                        "checksum": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "storage": "blob",
                        "created_by": "alice",
                        "created_at": "2026-12-22T00:00:00Z",
                    }),
                );
            }
            let kind = req.parsed_url().ok().and_then(|u| {
                u.query_pairs()
                    .find(|(k, _)| k == "kind")
                    .map(|(_, v)| v.into_owned())
            });
            let files = if kind.as_deref() == Some("image") {
                json!([])
            } else {
                json!([{
                    "id": file_id,
                    "document_id": doc_id,
                    "space": "household",
                    "title": "Home insurance 2026",
                    "filename": "home-policy-2026.pdf",
                    "mime_type": "application/pdf",
                    "size_bytes": 245_760,
                    "description": "Signed renewal",
                    "is_secret": false,
                    "storage_kind": "blob",
                    "external_uri": null,
                    "downloadable": true,
                    "preview_kind": "pdf",
                    "revision": 1,
                    "has_previous_versions": false,
                    "created_at": "2026-12-20T00:00:00Z",
                    "page": 1,
                    "excerpt": "Policy declarations",
                }])
            };
            RouteAction::json(json!({ "files": files, "next_cursor": null }))
        }
    })
    .await?;

    page.route("**/api/content/documents*", move |_| async move {
        RouteAction::json(json!({
            "mode": "browse",
            "sort": "updated",
            "has_more": false,
            "next_offset": null,
            "related_tags": [],
            "documents": [{
                "id": doc_id,
                "space": "household",
                "title": "Home insurance 2026",
                "snippet": "",
                "snippet_segments": null,
                "tags": [],
                "external_key": null,
                "starts_on": null,
                "ends_on": null,
                "days_left": null,
                "version": 1,
                "updated_at": "2026-12-20T00:00:00Z",
                "archived_at": null,
                "file_count": 1,
                "has_secret": false,
                "my_access": "owner",
                "score": null,
                "match_type": null,
            }],
        }))
    })
    .await?;

    page.goto(&env.url("/?tab=files")).await?;
    page.get_by_text(NameMatch::exact("home-policy-2026.pdf"))
        .wait_for()
        .await?;

    // 1. Space menu shows Personal / Circle details matching Svelte.
    page.get_by_role("button", Some(NameMatch::contains("Switch space scope")))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("alice.*Personal")))
        .wait_for()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::regex("household.*Circle")))
        .wait_for()
        .await?;
    page.keyboard().press("Escape").await?;

    // 2. Type menu filters and renders active chip with Clear all inside collection-canvas.
    page.get_by_role("button", Some(NameMatch::contains("Filter files by type")))
        .click()
        .await?;
    page.get_by_role("menuitem", Some(NameMatch::exact("Images")))
        .click()
        .await?;
    page.locator(".collection-canvas .active-filter-pill")
        .filter_has_text("Images")
        .wait_for()
        .await?;
    page.locator(".collection-active-chips")
        .get_by_role("button", Some(NameMatch::exact("Clear all")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("home-policy-2026.pdf"))
        .wait_for()
        .await?;

    // 3. Clicking Upload shows Svelte's dashed dropzone first (NOT destination tabs before choosing a file).
    page.get_by_role("button", Some(NameMatch::exact("Upload")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Drop a file here or click to select"))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role("tab", Some(NameMatch::contains("New private document")))
            .count()
            .await?,
        0
    );

    // 4. Selecting a file stages it with picked-file-bar + destination tabs and submits privately.
    let file_input = page.locator(r#"input[aria-label="Choose a file to upload"]"#);
    file_input
        .set_input_files(&[FilePayload::new(
            "receipt.pdf",
            "application/pdf",
            b"%PDF-1.4\ntest".to_vec(),
        )])
        .await?;
    page.locator(".picked-file-name")
        .filter_has_text("receipt.pdf")
        .wait_for()
        .await?;
    page.get_by_role("tab", Some(NameMatch::contains("New private document")))
        .wait_for()
        .await?;
    page.get_by_role("tab", Some(NameMatch::contains("Attach to document")))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Upload privately")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Saved receipt.pdf as a private document."))
        .wait_for()
        .await?;
    assert_eq!(uploaded_count.load(Ordering::Acquire), 1);

    page.close().await
}
