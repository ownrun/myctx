use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me};
use myctx_browser_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use serde_json::{Value, json};
use tokio::sync::Mutex;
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

async fn check_documents_request<F, Fut>(
    page: &Page,
    requests: &Mutex<Vec<(Option<String>, Option<String>)>>,
    action: F,
    expected: (Option<&str>, Option<&str>),
) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let wait_resp = page.watch_response(|url, _| url.path().starts_with("/api/content/documents"));
    action().await?;
    drop(wait_resp.await?);
    let recorded = std::mem::take(&mut *requests.lock().await);
    let expected_owned = (expected.0.map(str::to_owned), expected.1.map(str::to_owned));
    assert_eq!(recorded, vec![expected_owned]);
    Ok(())
}

#[tokio::test]
async fn text_searches_request_relevance_and_browsing_keeps_the_updated_sort() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let requests = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>)>::new()));

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(json!({
            "allowed_spaces": ["alice"],
            "can_access_vault": false,
            "total_documents": 0,
            "email_count": 0,
            "archived_count": 0,
            "expiring_soon_count": 0,
            "circles": [],
            "spaces": [],
            "tags": [],
        }))
    })
    .await?;

    let requests_route = Arc::clone(&requests);
    page.route("**/api/content/documents*", move |req| {
        let requests_route = Arc::clone(&requests_route);
        async move {
            let parsed = req.parsed_url().ok();
            let q = parsed.as_ref().and_then(|u| query_param(u, "q"));
            let sort = parsed.as_ref().and_then(|u| query_param(u, "sort"));
            let has_q = q.as_deref().is_some_and(|s| !s.is_empty());
            requests_route.lock().await.push((q, sort.clone()));
            RouteAction::json(json!({
                "mode": if has_q { "search" } else { "browse" },
                "sort": sort,
                "documents": [{
                    "id": "33333333-3333-4333-8333-333333333333",
                    "space": "alice",
                    "title": "Repo Review Notes",
                    "snippet": "Review summary",
                    "snippet_segments": null,
                    "tags": [],
                    "external_key": null,
                    "starts_on": null,
                    "ends_on": null,
                    "days_left": null,
                    "version": 1,
                    "updated_at": "2026-12-20T00:00:00Z",
                    "archived_at": null,
                    "file_count": 0,
                    "has_secret": false,
                    "my_access": "owner",
                    "score": if has_q { json!(0.9) } else { Value::Null },
                    "match_type": if has_q { json!("keyword") } else { Value::Null },
                }],
                "related_tags": [],
                "has_more": false,
                "next_offset": null,
            }))
        }
    })
    .await?;

    let root_url = env.url("/");
    check_documents_request(
        &page,
        &requests,
        || page.goto(&root_url),
        (None, Some("updated")),
    )
    .await?;

    let search_url = env.url("/?q=repo+review");
    check_documents_request(
        &page,
        &requests,
        || page.goto(&search_url),
        (Some("repo review"), Some("relevance")),
    )
    .await?;

    check_documents_request(
        &page,
        &requests,
        || async {
            page.locator(".col-sort-btn")
                .filter_has_text("Title")
                .click()
                .await
        },
        (Some("repo review"), Some("title")),
    )
    .await?;

    check_documents_request(
        &page,
        &requests,
        || async {
            page.locator(".col-sort-btn")
                .filter_has_text("Updated")
                .click()
                .await
        },
        (Some("repo review"), Some("updated")),
    )
    .await?;

    page.close().await
}

#[tokio::test]
async fn inline_keyword_filter_responds_to_slash_shortcut_ignores_whitespace_and_retries_after_error()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;

    let queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let fail_next = Arc::new(AtomicBool::new(true));
    let queries_route = Arc::clone(&queries);

    page.route("**/api/content/documents*", move |req| {
        let queries_route = Arc::clone(&queries_route);
        let fail_next_route = Arc::clone(&fail_next);
        async move {
            let q = req
                .parsed_url()
                .ok()
                .and_then(|u| query_param(&u, "q"))
                .filter(|s| !s.is_empty());
            let Some(q) = q else {
                return RouteAction::json(json!({
                    "mode": "browse",
                    "sort": "updated",
                    "documents": [],
                    "related_tags": [],
                    "has_more": false,
                    "next_offset": null,
                }));
            };
            queries_route.lock().await.push(q);
            if fail_next_route.swap(false, Ordering::AcqRel) {
                return RouteAction::json_status(
                    503,
                    json!({ "error": { "message": "Search unavailable" } }),
                );
            }
            RouteAction::json(json!({
                "mode": "search",
                "sort": "relevance",
                "documents": [{
                    "id": "66666666-6666-4666-8666-666666666666",
                    "space": "alice",
                    "title": "Recovered Search Hit",
                    "snippet": "Matched text",
                    "snippet_segments": null,
                    "tags": [],
                    "external_key": null,
                    "starts_on": null,
                    "ends_on": null,
                    "days_left": null,
                    "version": 1,
                    "updated_at": "2026-12-20T00:00:00Z",
                    "archived_at": null,
                    "file_count": 0,
                    "has_secret": false,
                    "my_access": "owner",
                    "score": 1.0,
                    "match_type": "keyword",
                }],
                "related_tags": [],
                "has_more": false,
                "next_offset": null,
            }))
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;

    // Pressing `/` focuses the inline filter input.
    page.keyboard().press("/").await?;
    let inline = page.locator(r#"input[data-inline-filter="true"]"#);
    inline.wait_for().await?;
    drop(
        page.wait_for_function(
            "() => document.activeElement?.getAttribute('data-inline-filter') === 'true'",
            Duration::from_millis(25),
            None,
        )
        .await?,
    );
    assert_eq!(
        inline
            .evaluate("(el) => document.activeElement === el")
            .await?,
        json!(true)
    );

    // First query fails with 503.
    inline.fill("warranty").await?;
    page.get_by_text("Search unavailable").wait_for().await?;
    let recorded = queries.lock().await.clone();
    assert_eq!(recorded, vec!["warranty"]);

    // Typing surrounding whitespace after an error retries the same normalized query.
    inline.fill(" warranty ").await?;
    page.get_by_text("Recovered Search Hit").wait_for().await?;
    let recorded = queries.lock().await.clone();
    assert_eq!(recorded, vec!["warranty", "warranty"]);

    // Typing more surrounding whitespace after success does NOT trigger another request.
    inline.fill("  warranty  ").await?;
    page.wait_for_timeout(Duration::from_millis(250)).await;
    let recorded = queries.lock().await.clone();
    assert_eq!(recorded, vec!["warranty", "warranty"]);

    // Escape clears the inline filter.
    inline.press("Escape").await?;
    assert_eq!(inline.input_value().await?, "");

    page.close().await
}

#[tokio::test]
async fn inline_debounce_type_and_revert_cancels_cleanly_and_failed_replacement_clears_stale_rows_and_pagination()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(vault_overview())
    })
    .await?;

    let doc_queries: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let doc_queries_route = Arc::clone(&doc_queries);
    page.route("**/api/content/documents*", move |req| {
        let doc_queries_route = Arc::clone(&doc_queries_route);
        async move {
            let q = req.parsed_url().ok().and_then(|u| query_param(&u, "q"));
            doc_queries_route.lock().await.push(q.clone());
            if q.as_deref() == Some("failme") {
                return RouteAction::json_status(
                    503,
                    json!({ "error": { "message": "Search backend down" } }),
                );
            }
            RouteAction::json(json!({
                "mode": "browse",
                "sort": "updated",
                "documents": [{
                    "id": "11111111-1111-4111-8111-111111111111",
                    "space": "alice",
                    "title": "Initial Cached Row",
                    "snippet": "Row body",
                    "snippet_segments": null,
                    "tags": [],
                    "external_key": null,
                    "starts_on": null,
                    "ends_on": null,
                    "days_left": null,
                    "version": 1,
                    "updated_at": "2026-12-20T00:00:00Z",
                    "archived_at": null,
                    "file_count": 0,
                    "has_secret": false,
                    "my_access": "owner",
                    "score": null,
                    "match_type": null,
                }],
                "related_tags": [{ "tag": "oldtopic", "document_count": 1 }],
                "has_more": true,
                "next_offset": 20,
            }))
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text(NameMatch::exact("Initial Cached Row"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::contains("Load more")))
        .wait_for()
        .await?;

    // Type 'abc' and revert to '' within the 180ms debounce window: ZERO search requests must fire!
    page.keyboard().press("/").await?;
    let inline = page.locator(r#"input[data-inline-filter="true"]"#);
    inline.wait_for().await?;
    inline.fill("abc").await?;
    inline.fill("").await?;
    page.wait_for_timeout(Duration::from_millis(260)).await;
    let recorded = doc_queries.lock().await.clone();
    assert_eq!(recorded, vec![None]);

    // Now fail a replacement search: stale rows, topics, Load more, AND empty-state card must all be hidden!
    inline.fill("failme").await?;
    page.get_by_text("Search backend down").wait_for().await?;
    assert_eq!(page.get_by_text("Initial Cached Row").count().await?, 0);
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::contains("Load more")))
            .count()
            .await?,
        0
    );
    assert_eq!(
        page.get_by_role("button", Some(NameMatch::regex("#oldtopic")))
            .count()
            .await?,
        0
    );
    assert_eq!(page.get_by_text("No matching documents").count().await?, 0);

    page.close().await
}

#[tokio::test]
async fn palette_search_resets_origin_filter_reuses_preview_in_one_request_and_files_retry_recovers_cleanly()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(vault_overview())
    })
    .await?;

    let doc_calls = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>)>::new()));
    let doc_calls_route = Arc::clone(&doc_calls);
    page.route("**/api/content/documents*", move |req| {
        let doc_calls_route = Arc::clone(&doc_calls_route);
        async move {
            let parsed = req.parsed_url().ok();
            let q = parsed.as_ref().and_then(|u| query_param(u, "q"));
            let origin = parsed.as_ref().and_then(|u| query_param(u, "origin"));
            let has_q = q.as_deref().is_some_and(|s| !s.is_empty());
            doc_calls_route.lock().await.push((q, origin));
            let documents = if has_q {
                json!([{
                    "id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                    "space": "alice",
                    "title": "Global Email Hit",
                    "snippet": "From connector",
                    "snippet_segments": null,
                    "tags": [],
                    "external_key": "email:1",
                    "starts_on": null,
                    "ends_on": null,
                    "days_left": null,
                    "version": 1,
                    "updated_at": "2026-12-20T00:00:00Z",
                    "archived_at": null,
                    "file_count": 0,
                    "has_secret": false,
                    "my_access": "owner",
                    "score": 0.95,
                    "match_type": "keyword",
                }])
            } else {
                json!([])
            };
            RouteAction::json(json!({
                "mode": if has_q { "search" } else { "browse" },
                "sort": if has_q { "relevance" } else { "updated" },
                "documents": documents,
                "related_tags": [],
                "has_more": false,
                "next_offset": null,
            }))
        }
    })
    .await?;

    let files_fail_once = Arc::new(AtomicBool::new(true));
    let file_queries: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let file_queries_route = Arc::clone(&file_queries);
    page.route("**/api/content/files*", move |req| {
        let file_queries_route = Arc::clone(&file_queries_route);
        let files_fail_once_route = Arc::clone(&files_fail_once);
        async move {
            let q = req.parsed_url().ok().and_then(|u| query_param(&u, "q"));
            file_queries_route.lock().await.push(q.clone());
            if q.as_deref() == Some("invoice")
                && files_fail_once_route.swap(false, Ordering::AcqRel)
            {
                return RouteAction::json_status(
                    503,
                    json!({ "error": { "message": "Files index busy" } }),
                );
            }
            let files = if q.as_deref() == Some("invoice") {
                json!([{
                    "id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                    "document_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                    "title": "Invoice Doc",
                    "space": "alice",
                    "page": null,
                    "excerpt": null,
                    "revision": 1,
                    "is_secret": false,
                    "filename": "invoice-2026.pdf",
                    "description": "",
                    "mime_type": "application/pdf",
                    "external_uri": null,
                    "size_bytes": 1024,
                    "downloadable": true,
                    "preview_kind": "pdf",
                    "created_at": "2026-12-20T00:00:00Z",
                }])
            } else {
                json!([])
            };
            RouteAction::json(json!({
                "files": files,
                "next_cursor": null,
            }))
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;
    page.get_by_role(
        "button",
        Some(NameMatch::contains(
            "Filter documents by keyword, status, origin, or tag",
        )),
    )
    .click()
    .await?;
    page.get_by_role("menuitem", Some(NameMatch::contains("Notes & docs")))
        .click()
        .await?;
    page.wait_for_timeout(Duration::from_millis(100)).await;
    doc_calls.lock().await.clear();

    // Open Command Palette while origin=note is selected: Show all must reset origin=all and reuse the single preview!
    page.keyboard().press("Control+k").await?;
    let palette = page.get_by_role("dialog", Some(NameMatch::contains("Quick jump and search")));
    let input = palette.get_by_role(
        "textbox",
        Some(NameMatch::contains("Search all spaces or jump to view")),
    );
    input.fill("connector").await?;
    palette
        .get_by_role("option", Some(NameMatch::regex("Global Email Hit")))
        .wait_for()
        .await?;
    palette
        .get_by_role(
            "option",
            Some(NameMatch::regex(r#"Show all results for "connector""#)),
        )
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Global Email Hit"))
        .wait_for()
        .await?;
    let current_url = Url::parse(&page.url().await?)?;
    assert_eq!(query_param(&current_url, "origin"), None);
    let recorded_doc_calls = doc_calls.lock().await.clone();
    assert_eq!(
        recorded_doc_calls,
        vec![(Some("connector".to_string()), None)]
    );

    // Navigate to Files: verify type-and-revert debounce cancellation, failure hides empty card, Retry recovers!
    page.get_by_role("button", Some(NameMatch::exact("Files")))
        .click()
        .await?;
    page.get_by_text("No files attached yet").wait_for().await?;
    file_queries.lock().await.clear();

    let files_filter = page.locator(r#"input[data-inline-filter="true"]"#);
    files_filter.fill("tmp").await?;
    files_filter.fill("").await?;
    page.wait_for_timeout(Duration::from_millis(260)).await;
    let recorded_file_queries = file_queries.lock().await.clone();
    assert!(recorded_file_queries.is_empty());

    files_filter.fill("invoice").await?;
    page.get_by_text("Files index busy").wait_for().await?;
    assert_eq!(page.get_by_text("No matching files").count().await?, 0);
    page.get_by_role("button", Some(NameMatch::exact("Retry")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("invoice-2026.pdf"))
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn documents_list_shows_expiry_banner_multi_tag_filters_owner_only_select_mode_and_confirmed_bulk_archive_with_reason()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let owned_id = "01950000-0000-7000-8000-000000000911";
    let read_only_id = "01950000-0000-7000-8000-000000000912";
    let bulk_payloads: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        let mut overview = empty_overview();
        if let Some(obj) = overview.as_object_mut() {
            obj.insert("total_documents".to_string(), json!(2));
            obj.insert("expiring_soon_count".to_string(), json!(1));
        }
        RouteAction::json(overview)
    })
    .await?;

    // Register the general documents route before the specific bulk-archive route (LIFO).
    page.route("**/api/content/documents*", move |req| async move {
        let sort = req
            .parsed_url()
            .ok()
            .and_then(|u| query_param(&u, "sort"))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "updated".to_string());
        RouteAction::json(json!({
            "mode": "browse",
            "sort": sort,
            "documents": [
                {
                    "id": owned_id,
                    "space": "alice",
                    "title": "Owned Policy",
                    "snippet": "Coverage overview text",
                    "snippet_segments": null,
                    "tags": ["home", "insurance"],
                    "external_key": null,
                    "starts_on": null,
                    "ends_on": "2026-12-31",
                    "days_left": 11,
                    "version": 3,
                    "updated_at": "2026-12-20T10:00:00Z",
                    "archived_at": null,
                    "has_secret": false,
                    "file_count": 0,
                    "my_access": "owner",
                    "match_type": null,
                    "score": null,
                },
                {
                    "id": read_only_id,
                    "space": "family",
                    "title": "Shared Read-Only Note",
                    "snippet": "Read only notes",
                    "snippet_segments": null,
                    "tags": ["home"],
                    "external_key": null,
                    "starts_on": null,
                    "ends_on": null,
                    "days_left": null,
                    "version": 1,
                    "updated_at": "2026-12-19T10:00:00Z",
                    "archived_at": null,
                    "has_secret": false,
                    "file_count": 0,
                    "my_access": "read",
                    "match_type": null,
                    "score": null,
                },
            ],
            "related_tags": [
                { "tag": "home", "document_count": 2 },
                { "tag": "insurance", "document_count": 1 },
            ],
            "has_more": false,
            "next_offset": null,
        }))
    })
    .await?;

    let bulk_payloads_route = Arc::clone(&bulk_payloads);
    page.route("**/api/content/documents/bulk-archive", move |req| {
        let bulk_payloads_route = Arc::clone(&bulk_payloads_route);
        async move {
            bulk_payloads_route
                .lock()
                .await
                .push(req.post_data_json().unwrap_or(Value::Null));
            RouteAction::json(json!({
                "archived_ids": [owned_id],
                "already_archived_ids": [],
                "skipped_ids": [],
            }))
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("1 document expiring within 30 days")
        .wait_for()
        .await?;
    page.get_by_text("Showing 2 of 2").wait_for().await?;
    // Checkboxes are hidden until Select mode is enabled.
    assert_eq!(
        page.locator(r#".doc-table input[type="checkbox"]"#)
            .count()
            .await?,
        0
    );

    // Multi-tag filtering adds both tags to URL (?tags=home,insurance).
    page.get_by_role("button", Some(NameMatch::contains("#home")))
        .first()
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::contains("#insurance")))
        .first()
        .click()
        .await?;
    let current_url = page.url().await?;
    assert!(
        current_url.contains("tags=home%2Cinsurance"),
        "expected tags=home%2Cinsurance in URL, got {current_url}"
    );

    // Enter Select mode: only the owner row gets a checkbox; bulk archive requires confirmation and sends reason.
    page.get_by_role("button", Some(NameMatch::exact("Select")))
        .click()
        .await?;
    page.get_by_role("checkbox", Some(NameMatch::contains("Select Owned Policy")))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role(
            "checkbox",
            Some(NameMatch::contains("Select Shared Read-Only Note")),
        )
        .count()
        .await?,
        0
    );
    page.get_by_role("checkbox", Some(NameMatch::contains("Select Owned Policy")))
        .check()
        .await?;
    page.get_by_role("button", Some(NameMatch::regex("Archive selected")))
        .click()
        .await?;
    let recorded_before = bulk_payloads.lock().await.len();
    assert_eq!(recorded_before, 0);
    page.get_by_label("Bulk archive reason (optional)")
        .fill("Expired policy")
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Confirm archive (1)")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("Archived 1 document"))
        .wait_for()
        .await?;
    let recorded_after = bulk_payloads.lock().await.clone();
    assert_eq!(
        recorded_after,
        vec![json!({ "ids": [owned_id], "reason": "Expired policy" })]
    );

    page.close().await
}
