use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    api_error, changed, document_summary, empty_documents_response, empty_files_response,
    empty_overview, signed_in_me, signed_in_me_builder, tag_summary,
};
use myctx_browser_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_console_api::records::ChangeRecordsRequest;
use myctx_console_api::search::ListingMode;
use myctx_types::RecordUuid;
use serde_json::json;
use tokio::sync::Mutex;
use url::Url;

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
    let wait_resp = page.watch_response(|url, _| {
        matches!(url.path(), "/api/content/documents" | "/api/content/search")
    });
    action().await?;
    drop(wait_resp.await?);
    let recorded = std::mem::take(&mut *requests.lock().await);
    let expected_owned = (expected.0.map(str::to_owned), expected.1.map(str::to_owned));
    assert_eq!(recorded, vec![expected_owned]);
    Ok(())
}

async fn setup_owned_and_readonly_documents(
    page: &Page,
    owned_id: RecordUuid,
    read_only_id: RecordUuid,
) -> Result<()> {
    page.route_json("**/api/me", signed_in_me()?).await?;

    let mut overview = empty_overview()?;
    overview.total_documents = 2;
    overview.expiring_soon_count = 1;
    page.route_json("**/api/content/overview*", overview)
        .await?;

    page.route(
        "**/api/content/{documents,search}*",
        move |req| async move {
            let sort = req
                .query_param("sort")
                .as_deref()
                .and_then(myctx_console_api::search::DocumentSortOrder::parse_case_insensitive)
                .unwrap_or(myctx_console_api::search::DocumentSortOrder::Updated);

            let Ok(mut owned) = document_summary(owned_id, "alice", "Owned Policy") else {
                return RouteAction::Abort;
            };
            owned.snippet = "Coverage overview text".to_string();
            owned.tags = vec!["home".to_string(), "insurance".to_string()];
            owned.ends_on = Some(myctx_browser_tests::fixtures::utc_ts(2026, 12, 31, 0, 0, 0));
            owned.days_left = Some(11);
            owned.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0);
            owned.my_access = myctx_types::AclRole::Owner;

            let Ok(mut read_only) =
                document_summary(read_only_id, "family", "Shared Read-Only Note")
            else {
                return RouteAction::Abort;
            };
            read_only.snippet = "Read only notes".to_string();
            read_only.tags = vec!["home".to_string()];
            read_only.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 19, 10, 0, 0);
            read_only.my_access = myctx_types::AclRole::Read;

            let mut resp = empty_documents_response();
            resp.sort = sort;
            resp.documents = vec![owned, read_only];
            resp.related_tags = vec![tag_summary("home", 2), tag_summary("insurance", 1)];
            RouteAction::json(resp)
        },
    )
    .await
}

#[tokio::test]
async fn text_searches_request_relevance_and_browsing_keeps_the_updated_sort() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("33333333-3333-4333-8333-333333333333")?;
    let requests = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>)>::new()));

    page.route_json("**/api/me", signed_in_me()?).await?;
    let mut overview = empty_overview()?;
    overview.allowed_spaces = vec![myctx_types::SpaceName::try_new("alice")?];
    page.route_json("**/api/content/overview*", overview)
        .await?;

    let requests_route = Arc::clone(&requests);
    page.route("**/api/content/{documents,search}*", move |req| {
        let requests_route = Arc::clone(&requests_route);
        async move {
            let q = req.query_param("q");
            let sort = req.query_param("sort");
            let has_q = q.as_deref().is_some_and(|s| !s.is_empty());
            requests_route.lock().await.push((q, sort.clone()));

            let Ok(mut doc) = document_summary(doc_id, "alice", "Repo Review Notes") else {
                return RouteAction::Abort;
            };
            doc.snippet = "Review summary".to_string();
            doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
            if has_q {
                doc.score = Some(0.9);
                doc.match_type = Some("keyword".to_string());
            }

            let mut resp = empty_documents_response();
            resp.mode = if has_q {
                ListingMode::Search
            } else {
                ListingMode::Browse
            };
            resp.sort = sort
                .as_deref()
                .and_then(myctx_console_api::search::DocumentSortOrder::parse_case_insensitive)
                .unwrap_or(myctx_console_api::search::DocumentSortOrder::Updated);
            resp.documents = vec![doc];
            RouteAction::json(resp)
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
    let doc_id = RecordUuid::parse("66666666-6666-4666-8666-666666666666")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let fail_next = Arc::new(AtomicBool::new(true));
    let queries_route = Arc::clone(&queries);

    page.route("**/api/content/{documents,search}*", move |req| {
        let queries_route = Arc::clone(&queries_route);
        let fail_next_route = Arc::clone(&fail_next);
        async move {
            let Some(q) = req.query_param("q").filter(|s| !s.is_empty()) else {
                return RouteAction::json(empty_documents_response());
            };
            queries_route.lock().await.push(q);
            if fail_next_route.swap(false, Ordering::AcqRel) {
                return RouteAction::json_status(503, api_error("Search unavailable"));
            }

            let Ok(mut doc) = document_summary(doc_id, "alice", "Recovered Search Hit") else {
                return RouteAction::Abort;
            };
            doc.snippet = "Matched text".to_string();
            doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
            doc.score = Some(1.0);
            doc.match_type = Some("keyword".to_string());

            let mut resp = empty_documents_response();
            resp.mode = ListingMode::Search;
            resp.sort = myctx_console_api::search::DocumentSortOrder::Relevance;
            resp.documents = vec![doc];
            RouteAction::json(resp)
        }
    })
    .await?;

    page.clock().install(None).await?;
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
    page.clock().run_for(250).await?;
    page.get_by_text("Search unavailable").wait_for().await?;
    let recorded = queries.lock().await.clone();
    assert_eq!(recorded, vec!["warranty"]);

    // Typing surrounding whitespace after an error retries the same normalized query.
    inline.fill(" warranty ").await?;
    page.clock().run_for(250).await?;
    page.get_by_text("Recovered Search Hit").wait_for().await?;
    let recorded = queries.lock().await.clone();
    assert_eq!(recorded, vec!["warranty", "warranty"]);

    // Typing more surrounding whitespace after success does NOT trigger another request.
    inline.fill("  warranty  ").await?;
    page.clock().run_for(250).await?;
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
    let doc_id = RecordUuid::parse("11111111-1111-4111-8111-111111111111")?;

    page.route_json(
        "**/api/me",
        signed_in_me_builder().with_sources_enabled(true).build()?,
    )
    .await?;
    let mut overview = empty_overview()?;
    overview.total_documents = 1;
    overview.email_count = 1;
    page.route_json("**/api/content/overview*", overview)
        .await?;

    let doc_queries: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let doc_queries_route = Arc::clone(&doc_queries);
    page.route("**/api/content/{documents,search}*", move |req| {
        let doc_queries_route = Arc::clone(&doc_queries_route);
        async move {
            let q = req.query_param("q");
            doc_queries_route.lock().await.push(q.clone());
            if q.as_deref() == Some("failme") {
                return RouteAction::json_status(503, api_error("Search backend down"));
            }

            let Ok(mut doc) = document_summary(doc_id, "alice", "Initial Cached Row") else {
                return RouteAction::Abort;
            };
            doc.snippet = "Row body".to_string();
            doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);

            let mut resp = empty_documents_response();
            resp.documents = vec![doc];
            resp.related_tags = vec![tag_summary("oldtopic", 1)];
            resp.has_more = true;
            resp.next_offset = Some(20);
            RouteAction::json(resp)
        }
    })
    .await?;

    page.clock().install(None).await?;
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
    page.clock().run_for(260).await?;
    let recorded = doc_queries.lock().await.clone();
    assert_eq!(recorded, vec![None]);

    // Now fail a replacement search: stale rows, topics, Load more, AND empty-state card must all be hidden!
    inline.fill("failme").await?;
    page.clock().run_for(200).await?;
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
async fn palette_search_resets_origin_filter_and_reuses_preview_in_one_request() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("cccccccc-cccc-4ccc-8ccc-cccccccccccc")?;

    page.route_json(
        "**/api/me",
        signed_in_me_builder().with_sources_enabled(true).build()?,
    )
    .await?;
    let mut overview = empty_overview()?;
    overview.total_documents = 1;
    overview.email_count = 1;
    page.route_json("**/api/content/overview*", overview)
        .await?;

    let doc_calls = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>)>::new()));
    let doc_calls_route = Arc::clone(&doc_calls);
    page.route("**/api/content/{documents,search}*", move |req| {
        let doc_calls_route = Arc::clone(&doc_calls_route);
        async move {
            let q = req.query_param("q");
            let origin = req.query_param("origin");
            let has_q = q.as_deref().is_some_and(|s| !s.is_empty());
            doc_calls_route.lock().await.push((q, origin));

            let mut resp = empty_documents_response();
            if has_q {
                let Ok(mut doc) = document_summary(doc_id, "alice", "Global Email Hit") else {
                    return RouteAction::Abort;
                };
                doc.snippet = "From connector".to_string();
                doc.external_key = Some("email:1".to_string());
                doc.updated_at = myctx_browser_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
                doc.score = Some(0.95);
                doc.match_type = Some("keyword".to_string());

                resp.mode = ListingMode::Search;
                resp.sort = myctx_console_api::search::DocumentSortOrder::Relevance;
                resp.documents = vec![doc];
            }
            RouteAction::json(resp)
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
            "Filter documents by keyword, status, origin, prefix, or tag",
        )),
    )
    .click()
    .await?;
    let origin_resp = page.watch_response(|url, _| {
        url.path() == "/api/content/documents"
            && url.query_pairs().any(|(k, v)| k == "origin" && v == "note")
    });
    page.get_by_role("menuitem", Some(NameMatch::contains("Notes & docs")))
        .click()
        .await?;
    drop(origin_resp.await?);
    doc_calls.lock().await.clear();

    // Open Command Palette while origin=note is selected: Show all must reset origin=all and reuse the single preview!
    page.keyboard().press("Control+k").await?;
    let palette = page.get_by_role("dialog", Some(NameMatch::contains("Quick jump and search")));
    let input = palette.get_by_role(
        "combobox",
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
    let origin_param = current_url
        .query_pairs()
        .find(|(k, _)| k == "origin")
        .map(|(_, v)| v.into_owned());
    assert_eq!(origin_param, None);
    let recorded_doc_calls = doc_calls.lock().await.clone();
    assert_eq!(
        recorded_doc_calls,
        vec![(Some("connector".to_string()), None)]
    );

    page.close().await
}

#[tokio::test]
async fn documents_list_shows_expiry_banner_and_multi_tag_filters() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let owned_id = RecordUuid::parse("01950000-0000-7000-8000-000000000911")?;
    let read_only_id = RecordUuid::parse("01950000-0000-7000-8000-000000000912")?;

    setup_owned_and_readonly_documents(&page, owned_id, read_only_id).await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("1 expiring in 30d").wait_for().await?;
    page.get_by_text("2 documents").wait_for().await?;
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

    page.goto(&env.url("/?space=alice&prefix=Home&tag=home&sort=title&archived=1"))
        .await?;
    page.locator(".active-filter-pill")
        .filter_has_text("Archived")
        .click()
        .await?;
    page.get_by_text("1 expiring in 30d").click().await?;
    let _ = page
        .wait_for_url(|url| url.query() == Some("space=alice&prefix=Home&tag=home&expiring=1"))
        .await?;

    page.close().await
}

#[tokio::test]
async fn documents_list_owner_only_select_mode_and_confirmed_bulk_archive_with_reason() -> Result<()>
{
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let owned_id = RecordUuid::parse("01950000-0000-7000-8000-000000000911")?;
    let read_only_id = RecordUuid::parse("01950000-0000-7000-8000-000000000912")?;
    let bulk_payloads: Arc<Mutex<Vec<ChangeRecordsRequest>>> = Arc::new(Mutex::new(Vec::new()));

    // Register the general documents route before the one to archive (LIFO).
    setup_owned_and_readonly_documents(&page, owned_id, read_only_id).await?;

    let bulk_payloads_route = Arc::clone(&bulk_payloads);
    page.route("**/api/content/records/archive", move |req| {
        let bulk_payloads_route = Arc::clone(&bulk_payloads_route);
        async move {
            if req.method != "POST" {
                return RouteAction::method_not_allowed(&req.method);
            }
            if !req.has_csrf("fixture") {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let payload = match req.post_data_as::<ChangeRecordsRequest>() {
                Ok(payload) => payload,
                Err(err) => {
                    return RouteAction::json_status(
                        400,
                        api_error(format!("Invalid bulk archive payload: {err}")),
                    );
                }
            };
            bulk_payloads_route.lock().await.push(payload);
            RouteAction::json(changed(owned_id, 2))
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("2 documents").wait_for().await?;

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
    page.get_by_role("button", Some(NameMatch::exact("Archive (1)")))
        .click()
        .await?;
    page.get_by_text("Attached files stay active.")
        .wait_for()
        .await?;
    page.get_by_text("This is not encrypted, also for sensitive documents.")
        .wait_for()
        .await?;
    page.screenshots("bulk-archive").await?;
    let recorded_before = bulk_payloads.lock().await.len();
    assert_eq!(recorded_before, 0);
    page.get_by_label("Bulk archive reason (optional)")
        .fill("Expired policy")
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Archive (1)")))
        .click()
        .await?;
    page.get_by_text(NameMatch::regex("Archived 1 document"))
        .wait_for()
        .await?;
    let recorded_after = bulk_payloads.lock().await.clone();
    assert_eq!(
        recorded_after,
        vec![ChangeRecordsRequest {
            ids: vec![owned_id],
            expected_revisions: BTreeMap::new(),
            reason: Some(myctx_types::AuditReason::try_new("Expired policy")?),
        }]
    );

    page.close().await
}

#[tokio::test]
async fn documents_capability_empty_state_reflects_sources_enabled() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    // Empty documents with sources_enabled=false shows AI-only subtitle and primary MCP setup button.
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json(
        "**/api/content/{documents,search}*",
        empty_documents_response(),
    )
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text(NameMatch::exact("Connect an MCP client."))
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

    page.close().await
}

#[tokio::test]
async fn a_search_says_that_it_leaves_out_sensitive_texts() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let note = "The texts of sensitive documents and files are not searched.";
    let open = async |has_sensitive: bool, path: &str| {
        let page = env.new_page().await?;
        page.route_json("**/api/me", signed_in_me_builder().build()?)
            .await?;
        let mut overview = empty_overview()?;
        overview.has_sensitive = has_sensitive;
        page.route_json("**/api/content/overview*", overview)
            .await?;
        page.route_json(
            "**/api/content/{documents,search}*",
            empty_documents_response(),
        )
        .await?;
        page.route_json("**/api/content/files*", empty_files_response())
            .await?;
        page.goto(&env.url(path)).await?;
        anyhow::Ok(page)
    };

    let page = open(true, "/?q=heron").await?;
    page.get_by_text("No matches").wait_for().await?;
    page.get_by_text(note).wait_for().await?;
    page.screenshots("search-sensitive-note").await?;
    page.close().await?;

    let page = open(true, "/?tab=files&q=heron").await?;
    page.get_by_text("No matching files").wait_for().await?;
    page.get_by_text(note).wait_for().await?;
    page.close().await?;

    // Not without a search, and not for someone who can find no sensitive record.
    let page = open(true, "/").await?;
    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;
    assert_eq!(page.get_by_text(note).count().await?, 0);
    page.close().await?;
    let page = open(false, "/?q=heron").await?;
    page.get_by_text("No matches").wait_for().await?;
    assert_eq!(page.get_by_text(note).count().await?, 0);
    page.close().await
}
