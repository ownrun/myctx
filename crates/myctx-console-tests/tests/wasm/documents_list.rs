use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_console_api::auth::UploadCapabilitiesView;
use myctx_console_api::records::{
    ChangeRecordsRequest, ChangedRecordsResponse, ContentDocumentMutationResponse, RecordChangeView,
};
use myctx_console_api::search::RecordsResponse;
use myctx_console_tests::fixtures::{
    DEFAULT_TIMESTAMP, api_error, content_file_view, document_detail, document_summary,
    empty_overview, empty_records_response, file_list_entry, signed_in_me, signed_in_me_builder,
    tag_summary, trash_response,
};
use myctx_console_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use myctx_types::{AclRole, AuditReason, RecordUuid};
use serde_json::json;
use tokio::sync::{Mutex, Notify};
use url::Url;

use crate::document_access::serve_document;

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
    let wait_resp = page.watch_response(|url, _| url.path() == "/api/content/records");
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

    page.route("**/api/content/records?*", move |_| async move {
        let Ok(mut owned) = document_summary(owned_id, "alice", "Owned Policy") else {
            return RouteAction::Abort;
        };
        owned.snippet = "Coverage overview text".to_string();
        owned.tags = vec!["home".to_string(), "insurance".to_string()];
        owned.ends_on = Some(myctx_console_tests::fixtures::utc_ts(2026, 12, 31, 0, 0, 0));
        owned.days_left = Some(11);
        owned.updated_at = myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0);
        owned.my_access = myctx_types::AclRole::Owner;

        let Ok(mut read_only) = document_summary(read_only_id, "family", "Shared Read-Only Note")
        else {
            return RouteAction::Abort;
        };
        read_only.snippet = "Read only notes".to_string();
        read_only.tags = vec!["home".to_string()];
        read_only.updated_at = myctx_console_tests::fixtures::utc_ts(2026, 12, 19, 10, 0, 0);
        read_only.my_access = myctx_types::AclRole::Read;

        let mut resp = empty_records_response();
        resp.records = vec![owned, read_only];
        resp.related_tags = vec![tag_summary("home", 2), tag_summary("insurance", 1)];
        RouteAction::json(resp)
    })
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
    page.route("**/api/content/records?*", move |req| {
        let requests_route = Arc::clone(&requests_route);
        async move {
            let q = req.query_param("query");
            let sort = req.query_param("sort");
            let has_q = q.as_deref().is_some_and(|s| !s.is_empty());
            requests_route.lock().await.push((q, sort));

            let Ok(mut doc) = document_summary(doc_id, "alice", "Repo Review Notes") else {
                return RouteAction::Abort;
            };
            doc.snippet = "Review summary".to_string();
            doc.updated_at = myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
            if has_q {
                doc.score = Some(0.9);
                doc.match_type = Some("keyword".to_string());
            }

            let mut resp = empty_records_response();
            resp.records = vec![doc];
            resp.narrow_search = has_q;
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
    page.get_by_text("There may be more.").wait_for().await?;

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

    page.route("**/api/content/records?*", move |req| {
        let queries_route = Arc::clone(&queries_route);
        let fail_next_route = Arc::clone(&fail_next);
        async move {
            let Some(q) = req.query_param("query").filter(|s| !s.is_empty()) else {
                return RouteAction::json(empty_records_response());
            };
            queries_route.lock().await.push(q);
            if fail_next_route.swap(false, Ordering::AcqRel) {
                return RouteAction::json_status(503, api_error("Search unavailable"));
            }

            let Ok(mut doc) = document_summary(doc_id, "alice", "Recovered Search Hit") else {
                return RouteAction::Abort;
            };
            doc.snippet = "Matched text".to_string();
            doc.updated_at = myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
            doc.score = Some(1.0);
            doc.match_type = Some("keyword".to_string());

            let mut resp = empty_records_response();
            resp.records = vec![doc];
            RouteAction::json(resp)
        }
    })
    .await?;

    page.clock().install(None).await?;
    page.goto(&env.url("/")).await?;
    page.get_by_text("Nothing saved yet").wait_for().await?;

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
        signed_in_me_builder()
            .with_connectors_enabled(true)
            .build()?,
    )
    .await?;
    let mut overview = empty_overview()?;
    overview.total_documents = 1;
    overview.email_count = 1;
    page.route_json("**/api/content/overview*", overview)
        .await?;

    let doc_queries = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>)>::new()));
    let doc_queries_route = Arc::clone(&doc_queries);
    page.route("**/api/content/records?*", move |req| {
        let doc_queries_route = Arc::clone(&doc_queries_route);
        async move {
            let asked = (req.query_param("query"), req.query_param("kind"));
            let mut queries = doc_queries_route.lock().await;
            let failing = asked.0.as_deref() == Some("failme");
            // It works again at the second time.
            if failing && !queries.iter().any(|(words, _)| *words == asked.0) {
                queries.push(asked);
                return RouteAction::json_status(503, api_error("Search backend down"));
            }
            queries.push(asked);
            let title = if failing {
                "Found After Retry"
            } else {
                "Initial Cached Row"
            };
            let Ok(mut doc) = document_summary(doc_id, "alice", title) else {
                return RouteAction::Abort;
            };
            doc.snippet = "Row body".to_string();
            doc.updated_at = myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);

            let mut resp = empty_records_response();
            resp.records = vec![doc];
            resp.related_tags = vec![tag_summary("oldtopic", 1)];
            resp.next_cursor = Some("20".to_string());
            RouteAction::json(resp)
        }
    })
    .await?;

    page.clock().install(None).await?;
    page.goto(&env.url("/?kind=file")).await?;
    page.get_by_text(NameMatch::exact("Initial Cached Row"))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::contains("Load more")))
        .wait_for()
        .await?;
    let filter = page.get_by_role(
        "button",
        Some(NameMatch::contains("Filter documents and files")),
    );
    let old_tag = page.get_by_role("menuitem", Some(NameMatch::contains("#oldtopic")));
    filter.click().await?;
    old_tag.wait_for().await?;
    page.keyboard().press("Escape").await?;
    old_tag.wait_for_detached().await?;

    // Type 'abc' and revert to '' within the 180ms debounce window: ZERO search requests must fire!
    page.keyboard().press("/").await?;
    let inline = page.locator(r#"input[data-inline-filter="true"]"#);
    inline.wait_for().await?;
    inline.fill("abc").await?;
    inline.fill("").await?;
    page.clock().run_for(260).await?;
    let recorded = doc_queries.lock().await.clone();
    let file = Some("file".to_string());
    assert_eq!(recorded, [(None, file.clone())]);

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
    assert_eq!(page.get_by_text("No matches").count().await?, 0);
    filter.click().await?;
    page.get_by_role("menuitem", Some(NameMatch::exact("Documents")))
        .wait_for()
        .await?;
    assert_eq!(old_tag.count().await?, 0);
    page.keyboard().press("Escape").await?;

    // Retry asks the same again.
    page.get_by_role("button", Some(NameMatch::exact("Retry")))
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Found After Retry"))
        .wait_for()
        .await?;
    let failed = (Some("failme".to_string()), file);
    assert_eq!(doc_queries.lock().await[1..], [failed.clone(), failed]);

    // Clearing the filter reloads the list. The text box survives it with its focus, also when the
    // words came from the address.
    for address in [None, Some("/?q=failme")] {
        if let Some(address) = address {
            page.goto(&env.url(address)).await?;
            page.get_by_text(NameMatch::exact("Found After Retry"))
                .wait_for()
                .await?;
        }
        inline.focus().await?;
        page.eval_json("(window.filterBox = document.activeElement).tagName")
            .await?;
        inline.fill("").await?;
        page.clock().run_for(200).await?;
        page.get_by_text(NameMatch::exact("Initial Cached Row"))
            .wait_for()
            .await?;
        assert_eq!(
            page.eval_json(
                "window.filterBox.isConnected && document.activeElement === window.filterBox"
            )
            .await?,
            true,
            "{address:?}"
        );
    }

    page.close().await
}

#[tokio::test]
async fn palette_search_resets_origin_filter_and_reuses_preview_in_one_request() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = RecordUuid::parse("cccccccc-cccc-4ccc-8ccc-cccccccccccc")?;

    page.route_json(
        "**/api/me",
        signed_in_me_builder()
            .with_connectors_enabled(true)
            .build()?,
    )
    .await?;
    let mut overview = empty_overview()?;
    overview.total_documents = 1;
    overview.email_count = 1;
    page.route_json("**/api/content/overview*", overview)
        .await?;

    let doc_calls = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>)>::new()));
    let doc_calls_route = Arc::clone(&doc_calls);
    page.route("**/api/content/records?*", move |req| {
        let doc_calls_route = Arc::clone(&doc_calls_route);
        async move {
            let q = req.query_param("query");
            let origin = req.query_param("origin");
            let has_q = q.as_deref().is_some_and(|s| !s.is_empty());
            doc_calls_route.lock().await.push((q, origin));

            let mut resp = empty_records_response();
            if has_q {
                let Ok(mut doc) = document_summary(doc_id, "alice", "Global Email Hit") else {
                    return RouteAction::Abort;
                };
                doc.snippet = "From connected account".to_string();
                doc.external_key = Some("email:1".to_string());
                doc.updated_at = myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 0, 0, 0);
                doc.score = Some(0.95);
                doc.match_type = Some("keyword".to_string());

                resp.records = vec![doc];
            }
            RouteAction::json(resp)
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("Nothing saved yet").wait_for().await?;
    page.get_by_role(
        "button",
        Some(NameMatch::contains("Filter documents and files")),
    )
    .click()
    .await?;
    let origin_resp = page.watch_response(|url, _| {
        url.path() == "/api/content/records"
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
    input.fill("connected account").await?;
    palette
        .get_by_role("option", Some(NameMatch::regex("Global Email Hit")))
        .wait_for()
        .await?;
    palette
        .get_by_role(
            "option",
            Some(NameMatch::regex(
                r#"Show all results for "connected account""#,
            )),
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
        vec![(Some("connected account".to_string()), None)]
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
    let notice = page.get_by_text("1 expiring in 30d");
    notice.wait_for().await?;
    page.get_by_text("2 records").wait_for().await?;
    // Checkboxes are hidden until Select mode is enabled.
    assert_eq!(page.get_by_role("checkbox", None).count().await?, 0);

    // Multi-tag filtering adds both tags to URL with a line break between them.
    page.get_by_role("button", Some(NameMatch::contains("#home")))
        .first()
        .click()
        .await?;
    // The notice counts a whole space, so it is only there without another filter.
    notice.wait_for_detached().await?;
    page.get_by_role("button", Some(NameMatch::contains("#insurance")))
        .first()
        .click()
        .await?;
    let current_url = page.url().await?;
    assert!(
        current_url.contains("tags=home%0Ainsurance"),
        "expected tags=home%0Ainsurance in URL, got {current_url}"
    );

    page.goto(&env.url("/?kind=document&space=alice&sort=title&archived=include"))
        .await?;
    page.get_by_text("2 documents").wait_for().await?;
    assert_eq!(notice.count().await?, 0);
    page.locator(".active-filter-pill")
        .filter_has_text("With archived")
        .click()
        .await?;
    notice.click().await?;
    let _ = page
        .wait_for_url(|url| url.query() == Some("kind=document&space=alice&expiring=1"))
        .await?;
    notice.wait_for_detached().await?;

    page.close().await
}

#[tokio::test]
async fn bulk_archive_offers_only_owned_records_and_sends_exactly_the_selection() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let policy_id = RecordUuid::parse("01950000-0000-7000-8000-000000000911")?;
    let note_id = RecordUuid::parse("01950000-0000-7000-8000-000000000912")?;
    let lease_id = RecordUuid::parse("01950000-0000-7000-8000-000000000913")?;
    let old_id = RecordUuid::parse("01950000-0000-7000-8000-000000000914")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    let mut overview = empty_overview()?;
    overview.total_documents = 2;
    overview.total_files = 1;
    overview.archived_file_count = 1;
    page.route_json("**/api/content/overview*", overview)
        .await?;

    page.route_json("**/api/trash", trash_response(Vec::new()))
        .await?;

    // The second request takes both records away, and waits for the test.
    let sent: Arc<Mutex<Vec<ChangeRecordsRequest>>> = Arc::default();
    let go_on = Arc::new(Notify::new());
    let gone = Arc::new(AtomicBool::new(false));
    let is_gone = Arc::clone(&gone);
    page.route("**/api/content/{records,records?*}", move |req| {
        let gone = is_gone.load(Ordering::Acquire);
        async move {
            let file = |id, name| {
                let file = content_file_view(id, name, "application/pdf");
                file_list_entry(file, "alice", Vec::new())
            };
            RouteAction::from_result((|| {
                let mut old = file(old_id, "old-lease.pdf")?;
                old.archived_at = Some(DEFAULT_TIMESTAMP);
                let mut note = document_summary(note_id, "family", "Shared Read-Only Note")?;
                note.my_access = AclRole::Read;
                let mut records = vec![
                    document_summary(policy_id, "alice", "Owned Policy")?,
                    note,
                    file(lease_id, "lease.pdf")?,
                    old,
                ];
                if req.query_param("kind").as_deref() == Some("file") {
                    records.drain(..2);
                }
                records.retain(|record| !gone || [note_id, old_id].contains(&record.id));
                Ok(RouteAction::json(RecordsResponse {
                    records,
                    ..RecordsResponse::default()
                }))
            })())
        }
    })
    .await?;
    let (sends, wait) = (Arc::clone(&sent), Arc::clone(&go_on));
    page.route("**/api/content/records/archive", move |req| {
        let (sends, wait, gone) = (Arc::clone(&sends), Arc::clone(&wait), Arc::clone(&gone));
        async move {
            if !req.has_csrf("fixture") {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            let change = match req.post_data_as::<ChangeRecordsRequest>() {
                Ok(change) => change,
                Err(err) => return RouteAction::json_status(400, api_error(err.to_string())),
            };
            let records = change.ids.iter().map(|&id| RecordChangeView {
                id,
                revision: 2,
                changed: true,
            });
            let answer = ChangedRecordsResponse {
                records: records.collect(),
            };
            sends.lock().await.push(change);
            if answer.records.len() == 2 {
                wait.notified().await;
                gone.store(true, Ordering::Release);
            }
            RouteAction::json(answer)
        }
    })
    .await?;

    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    let choose = async |name: &str| {
        let filter = NameMatch::contains("Filter documents and files");
        page.get_by_role("button", Some(filter)).click().await?;
        page.get_by_role("menuitem", Some(NameMatch::exact(name)))
            .click()
            .await
    };
    let checkbox = |name: &str| {
        page.get_by_role(
            "checkbox",
            Some(NameMatch::contains(format!("Select {name}"))),
        )
    };
    let reason = page.get_by_label("Bulk archive reason (optional)");

    // The plain list fills Recent in the quick search.
    page.goto(&env.url("/")).await?;
    page.get_by_text("4 records").wait_for().await?;
    choose("With archived").await?;
    page.get_by_text("4 records").wait_for().await?;
    assert_eq!(page.get_by_role("checkbox", None).count().await?, 0);
    button("Select").click().await?;
    checkbox("Owned Policy").wait_for().await?;
    checkbox("lease.pdf").wait_for().await?;
    // One for all and two for rows. None for what somebody else owns or what is archived already.
    assert_eq!(page.get_by_role("checkbox", None).count().await?, 3);
    checkbox("Owned Policy").check().await?;
    button("Archive (1)").click().await?;
    page.get_by_text("Attached files stay active unless selected.")
        .wait_for()
        .await?;
    page.get_by_text("This is not encrypted, also for sensitive records.")
        .wait_for()
        .await?;
    page.screenshots("bulk-archive").await?;
    reason.fill("Only about the policy").await?;

    // Another list starts without the selection and its reason.
    choose("Files").await?;
    checkbox("Owned Policy").wait_for_detached().await?;
    checkbox("lease.pdf").check().await?;
    button("Archive (1)").click().await?;
    assert_eq!(reason.input_value().await?, "");
    button("Archive (1)").click().await?;
    page.get_by_text(NameMatch::contains("Archived 1 record."))
        .wait_for()
        .await?;

    page.locator(".active-filter-pill")
        .filter_has_text("Files")
        .click()
        .await?;
    page.get_by_text("4 records").wait_for().await?;
    button("Select").click().await?;
    button("Select all (2)").click().await?;
    button("Archive (2)").click().await?;
    reason.fill("Expired policy").await?;
    button("Archive (2)").click().await?;
    button("Archiving...").wait_for().await?;
    // The selection stays as it was sent.
    page.get_by_role("link", Some(NameMatch::exact("Owned Policy")))
        .click()
        .await?;
    page.get_by_text("Archive 2 records?").wait_for().await?;
    // Somebody who went away and came back sees the records until the answer is there.
    let archived = page.get_by_role("link", Some(NameMatch::exact("Owned Policy")));
    button("Trash").click().await?;
    page.get_by_text("The trash is empty").wait_for().await?;
    page.locator(".rail-nav-item")
        .filter_has_text("All records")
        .click()
        .await?;
    archived.wait_for().await?;
    let counts = page.watch_response(|url, _| url.path() == "/api/content/overview");
    go_on.notify_one();
    archived.wait_for_detached().await?;
    drop(counts.await?);
    let change = |ids: &[RecordUuid], reason| ChangeRecordsRequest {
        ids: ids.to_vec(),
        expected_revisions: BTreeMap::new(),
        reason,
    };
    assert_eq!(
        *sent.lock().await,
        [
            change(&[lease_id], None),
            change(
                &[policy_id, lease_id],
                Some(AuditReason::try_new("Expired policy")?)
            ),
        ]
    );

    // Recent does not offer what is archived now.
    page.keyboard().press("Control+k").await?;
    let recent = |name: &str| page.get_by_role("option", Some(NameMatch::contains(name)));
    recent("Shared Read-Only Note").wait_for().await?;
    assert_eq!(recent("Owned Policy").count().await?, 0);

    page.close().await
}

#[tokio::test]
async fn creating_a_document_needs_a_click_and_keeps_the_text_on_error() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/content/records?*", empty_records_response())
        .await?;
    let mut doc = document_detail(
        RecordUuid::now_v7(),
        "alice",
        "Trip notes",
        "Visit the lake.",
    )?;
    doc.sensitive = true;
    serve_document(&page, &doc).await?;
    let created = ContentDocumentMutationResponse {
        id: doc.id,
        revision: doc.revision,
        archived_at: None,
        changed: true,
    };
    let sent = page
        .answer_in_turn(
            "**/api/content/records",
            "POST",
            vec![
                RouteAction::json_status(400, api_error("Check the title")),
                RouteAction::json(created),
            ],
        )
        .await?;

    page.goto(&env.url("/")).await?;
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    button("New document").click().await?;
    let create = button("Create document");
    assert!(create.is_disabled().await?);
    let title = page.get_by_label("Document title");
    let text = page.get_by_label("Document text");
    title.fill(" Trip notes ").await?;
    text.fill(&doc.text).await?;
    page.get_by_label("Mark as sensitive").check().await?;
    button("Cancel").click().await?;
    button("Keep writing").click().await?;
    assert_eq!(text.input_value().await?, doc.text);
    assert!(sent.lock().await.is_empty());
    create.click().await?;
    page.get_by_text("Check the title").wait_for().await?;
    assert_eq!(text.input_value().await?, doc.text);
    assert!(page.get_by_label("Mark as sensitive").is_checked().await?);
    create.click().await?;
    page.locator(".reader-doc-sheet:not(.reader-doc-sheet-loading)")
        .wait_for()
        .await?;
    page.locator(".reader-title-row")
        .get_by_text("Trip notes")
        .wait_for()
        .await?;
    let sent = sent.lock().await.clone();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0], sent[1]);
    assert_eq!(sent[0]["title"], doc.title);
    assert_eq!(sent[0]["text"], doc.text);
    assert_eq!(sent[0]["sensitive"], true);
    assert!(sent[0]["space"].is_null());
    assert!(sent[0].get("external_key").is_none());
    page.close().await
}

#[tokio::test]
async fn documents_capability_empty_state_reflects_connected_accounts_enabled() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    // Empty documents with connectors_enabled=false shows AI-only subtitle and primary MCP setup button.
    let uploads = UploadCapabilitiesView {
        multipart_enabled: false,
        upload_cutoff_bytes: 4,
        max_blob_bytes: 1024,
    };
    let me = signed_in_me_builder().with_uploads(uploads).build()?;
    page.route_json("**/api/me", me).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route_json("**/api/content/records?*", empty_records_response())
        .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text(NameMatch::exact("Connect an MCP client."))
        .wait_for()
        .await?;
    assert_eq!(
        page.get_by_role(
            "button",
            Some(NameMatch::contains("Add a connected account"))
        )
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

    // There is nothing to filter or sort yet, also on a phone.
    page.set_viewport_size(390, 844).await?;
    page.locator(".collection-filterbar").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::exact("New document")))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Upload")))
        .wait_for()
        .await?;
    for name in ["Filter documents and files", "Sort the list"] {
        let menu = page.get_by_role("button", Some(NameMatch::contains(name)));
        assert_eq!(menu.count().await?, 0, "{name}");
    }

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
        page.route_json("**/api/content/records?*", empty_records_response())
            .await?;
        page.goto(&env.url(path)).await?;
        anyhow::Ok(page)
    };

    let page = open(true, "/?q=heron").await?;
    page.get_by_text("No matches").wait_for().await?;
    page.get_by_text(note).wait_for().await?;
    page.screenshots("search-sensitive-note").await?;
    page.close().await?;

    let page = open(true, "/?kind=file&q=heron").await?;
    page.get_by_text("No matches").wait_for().await?;
    page.get_by_text(note).wait_for().await?;
    page.close().await?;

    // Not without a search, and not for someone who can find no sensitive record.
    let page = open(true, "/").await?;
    page.get_by_text("Nothing saved yet").wait_for().await?;
    assert_eq!(page.get_by_text(note).count().await?, 0);
    page.close().await?;
    let page = open(false, "/?q=heron").await?;
    page.get_by_text("No matches").wait_for().await?;
    assert_eq!(page.get_by_text(note).count().await?, 0);
    page.close().await
}
