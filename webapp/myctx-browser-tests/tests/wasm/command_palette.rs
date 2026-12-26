use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{
    api_error, api_error_with_code, content_file_view, document_detail, document_summary,
    empty_documents_response, empty_overview, signed_in_me, space_summary,
};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_types::{DocumentUuid, FileUuid, PageNumber};
use myctx_wire::content::{ContentDocumentsResponse, ListingMode, SearchMatch, SnippetSegment};
use serde_json::json;
use tokio::sync::{Mutex, watch};
use url::Url;
use uuid::Uuid;

#[tokio::test]
async fn command_palette_live_search_hands_off_in_flight_preview_on_enter_reuses_completed_preview_and_ignores_whitespace_edits()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    let mut overview = empty_overview()?;
    overview.total_documents = 1;
    overview.email_count = 1;
    overview.expiring_soon_count = 1;
    overview.archived_count = 1;
    overview.spaces = vec![space_summary("alice", 1)?];
    page.route_json("**/api/content/overview*", overview)
        .await?;

    let recent_doc_id = DocumentUuid::parse("22222222-2222-4222-8222-222222222222")?;
    let matched_doc_id = DocumentUuid::parse("33333333-3333-4333-8333-333333333333")?;
    let search_calls = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let (first_search_tx, first_search_rx) = watch::channel(false);

    let search_calls_route = Arc::clone(&search_calls);
    page.route("**/api/content/documents*", move |req| {
        let search_calls_route = Arc::clone(&search_calls_route);
        let mut gate_rx = first_search_rx.clone();
        async move {
            let q = req.query_param("q");
            let origin = req.query_param("origin");

            let Some(q) = q.filter(|s| !s.is_empty()) else {
                let Ok(mut recent) = document_summary(recent_doc_id, "alice", "Recent Note") else {
                    return RouteAction::Abort;
                };
                recent.snippet = "Initial note".to_string();
                recent.tags = vec!["home".to_string()];
                let mut browse = empty_documents_response();
                browse.documents = vec![recent];
                return RouteAction::json(browse);
            };

            let call_num = {
                let mut guard = search_calls_route.lock().await;
                guard.push((q.clone(), origin));
                guard.len()
            };
            if call_num == 1 {
                drop(gate_rx.wait_for(|&released| released).await);
            }

            let Ok(mut matched) =
                document_summary(matched_doc_id, "alice", format!("Result for {q}"))
            else {
                return RouteAction::Abort;
            };
            matched.snippet = format!("Matched {q}");
            matched.snippet_segments = Some(vec![
                SnippetSegment {
                    text: "Matched ".to_string(),
                    highlight: false,
                },
                SnippetSegment {
                    text: q,
                    highlight: true,
                },
            ]);
            matched.score = Some(0.9);
            matched.match_type = Some("keyword".to_string());
            RouteAction::json(ContentDocumentsResponse {
                mode: ListingMode::Search,
                sort: myctx_wire::content::DocumentSortOrder::Relevance,
                documents: vec![matched],
                related_tags: Vec::new(),
                has_more: false,
                next_offset: None,
            })
        }
    })
    .await?;

    page.clock().install(None).await?;
    page.goto(&env.url("/")).await?;
    page.get_by_text(NameMatch::exact("Recent Note"))
        .wait_for()
        .await?;

    // Open palette with Ctrl+K, verify Recent documents and Jump targets appear.
    page.keyboard().press("Control+k").await?;
    let palette = page.get_by_role("dialog", Some(NameMatch::contains("Quick jump and search")));
    let input = palette.get_by_role(
        "combobox",
        Some(NameMatch::contains("Search all spaces or jump to view")),
    );
    input.wait_for().await?;
    palette
        .get_by_role("option", Some(NameMatch::regex("Recent Note")))
        .wait_for()
        .await?;
    palette
        .get_by_role("option", Some(NameMatch::regex("Expiring soon")))
        .wait_for()
        .await?;

    // Type query, wait for debounced preview to start, then press Enter while STILL IN-FLIGHT.
    let first_req = page.watch_request(|url, _| {
        let raw = url.as_str();
        raw.contains("/api/content/documents") && raw.contains("q=repo+review")
    });
    input.fill("repo review").await?;
    page.clock().run_for(250).await?;
    drop(first_req.await?);
    input.press("Enter").await?;
    let after_enter_url = Url::parse(&page.url().await?)?;
    let after_enter_q = after_enter_url
        .query_pairs()
        .find(|(k, _)| k == "q")
        .map(|(_, v)| v.into_owned());
    assert_eq!(after_enter_q.as_deref(), Some("repo review"));
    // Release the single in-flight request: DocumentsView must reuse it with ZERO duplicate search calls!
    let _ = first_search_tx.send_replace(true);
    page.get_by_text(NameMatch::exact("Result for repo review"))
        .wait_for()
        .await?;
    let calls_after_first = search_calls.lock().await.clone();
    assert_eq!(calls_after_first, vec![("repo review".to_string(), None)]);

    // Re-open palette, search 'boiler', wait for results, add trailing space (no extra fetch), click Show all.
    page.keyboard().press("Control+k").await?;
    input.wait_for().await?;
    input.fill("boiler").await?;
    page.clock().run_for(250).await?;
    palette
        .get_by_role("option", Some(NameMatch::regex("Result for boiler")))
        .wait_for()
        .await?;
    input.fill("boiler   ").await?;
    page.clock().run_for(250).await?;
    let calls_after_space = search_calls.lock().await.clone();
    assert_eq!(
        calls_after_space,
        vec![
            ("repo review".to_string(), None),
            ("boiler".to_string(), None),
        ]
    );
    palette
        .get_by_role(
            "option",
            Some(NameMatch::regex(r#"Show all results for "boiler""#)),
        )
        .click()
        .await?;
    page.get_by_text(NameMatch::exact("Result for boiler"))
        .wait_for()
        .await?;
    assert_eq!(search_calls.lock().await.len(), 2);

    // Changing origin filter triggers a fresh search.
    let origin_resp = page.watch_response(|url, _| url.as_str().contains("origin=note"));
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
    drop(origin_resp.await?);
    let calls_after_origin = search_calls.lock().await.clone();
    assert_eq!(
        calls_after_origin.get(2),
        Some(&("boiler".to_string(), Some("note".to_string())))
    );

    page.close().await
}

#[tokio::test]
async fn command_palette_invalidates_stale_results_on_query_extension_and_opens_search_match_hits_in_files_panel()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let doc_id = DocumentUuid::parse("44444444-4444-4444-8444-444444444444")?;
    let file_id = FileUuid::parse("55555555-5555-4555-8555-555555555555")?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route("**/api/content/documents*", move |req| async move {
        let q = req.query_param("q");
        if q.as_deref().is_none_or(str::is_empty) {
            return RouteAction::json(empty_documents_response());
        }
        let Ok(mut doc) = document_summary(doc_id, "alice", "Home Insurance") else {
            return RouteAction::Abort;
        };
        doc.file_count = 1;
        doc.score = Some(0.95);
        doc.match_type = Some("semantic".to_string());
        doc.matches = Some(vec![SearchMatch::File {
            file_id,
            filename: "policy-2026.pdf".to_string(),
            page: PageNumber::try_new(2).ok(),
            excerpt: Some("Deductible schedule".to_string()),
        }]);
        RouteAction::json(ContentDocumentsResponse {
            mode: ListingMode::Search,
            sort: myctx_wire::content::DocumentSortOrder::Relevance,
            documents: vec![doc],
            related_tags: Vec::new(),
            has_more: false,
            next_offset: None,
        })
    })
    .await?;

    let mut policy_file = content_file_view(file_id, "policy-2026.pdf", "application/pdf");
    policy_file.size_bytes = Some(2048);
    policy_file.preview_kind = Some(myctx_wire::content::PreviewKind::Pdf);
    let mut detail = document_detail(doc_id, "alice", "Home Insurance", "Policy body text")?;
    detail.tags = vec!["insurance".to_string()];
    detail.files = vec![policy_file];
    page.route_json(format!("**/api/content/documents/{doc_id}*"), detail)
        .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;

    // Extending a query and immediately pressing Enter must NOT open the previous selection.
    page.keyboard().press("Control+k").await?;
    let input = page.get_by_role(
        "combobox",
        Some(NameMatch::contains("Search all spaces or jump to view")),
    );
    input.fill("policy").await?;
    page.get_by_role(
        "option",
        Some(NameMatch::regex(r"File: policy-2026\.pdf \(page 2\)")),
    )
    .wait_for()
    .await?;
    input.fill("policy renewal").await?;
    input.press("Enter").await?;
    drop(
        page.wait_for_function(
            "() => new URL(window.location.href).searchParams.get('q') === 'policy renewal'",
            Duration::from_millis(25),
            None,
        )
        .await?,
    );
    let after_extend_url = Url::parse(&page.url().await?)?;
    let after_extend_doc = after_extend_url
        .query_pairs()
        .find(|(k, _)| k == "document")
        .map(|(_, v)| v.into_owned());
    assert_eq!(after_extend_doc, None);

    // Clicking a file match hit navigates to the document and opens its Files panel automatically.
    page.get_by_role(
        "button",
        Some(NameMatch::regex(r"File: policy-2026\.pdf \(page 2\)")),
    )
    .click()
    .await?;
    page.locator(".files-row-name")
        .filter_has_text("policy-2026.pdf")
        .wait_for()
        .await?;
    let after_hit_url = Url::parse(&page.url().await?)?;
    let after_hit_doc = after_hit_url
        .query_pairs()
        .find(|(k, _)| k == "document")
        .map(|(_, v)| v.into_owned());
    assert_eq!(after_hit_doc.as_deref(), Some(doc_id.to_string().as_str()));

    page.close().await
}

#[tokio::test]
async fn command_palette_transitions_to_sign_in_on_401_and_preserves_explicit_selection_when_results_arrive()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let guide_doc_id = DocumentUuid::parse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")?;
    let unauth = Arc::new(AtomicBool::new(false));
    let (slow_tx, slow_rx) = watch::channel(false);

    let unauth_route = Arc::clone(&unauth);
    page.route("**/api/content/documents*", move |req| {
        let unauth_route = Arc::clone(&unauth_route);
        let mut gate_rx = slow_rx.clone();
        async move {
            let q = req.query_param("q");
            if q.as_deref().is_none_or(str::is_empty) {
                return RouteAction::json(empty_documents_response());
            }
            if unauth_route.load(Ordering::Acquire) {
                return RouteAction::json_status(
                    401,
                    api_error_with_code("Session expired", "unauthorized"),
                );
            }
            drop(gate_rx.wait_for(|&released| released).await);
            let Ok(mut guide) = document_summary(guide_doc_id, "alice", "Account Guide") else {
                return RouteAction::Abort;
            };
            guide.snippet = "Profile steps".to_string();
            guide.score = Some(0.9);
            guide.match_type = Some("keyword".to_string());
            RouteAction::json(ContentDocumentsResponse {
                mode: ListingMode::Search,
                sort: myctx_wire::content::DocumentSortOrder::Relevance,
                documents: vec![guide],
                related_tags: Vec::new(),
                has_more: false,
                next_offset: None,
            })
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;

    // Open palette, type 'account', arrow down explicitly to Show all results while preview is slow,
    // then let results arrive: selection must stay on Show all results!
    page.keyboard().press("Control+k").await?;
    let palette = page.get_by_role("dialog", Some(NameMatch::contains("Quick jump and search")));
    let input = palette.get_by_role(
        "combobox",
        Some(NameMatch::contains("Search all spaces or jump to view")),
    );
    input.fill("account").await?;
    input.press("ArrowDown").await?;
    let show_all = palette.get_by_role(
        "option",
        Some(NameMatch::regex(r#"Show all results for "account""#)),
    );
    assert_eq!(
        show_all.get_attribute("aria-selected").await?.as_deref(),
        Some("true")
    );
    let _ = slow_tx.send_replace(true);
    palette
        .get_by_role("option", Some(NameMatch::regex("Account Guide")))
        .wait_for()
        .await?;
    assert_eq!(
        show_all.get_attribute("aria-selected").await?.as_deref(),
        Some("true")
    );

    // 401 from palette preview must trigger app auth redirect flow (not just inline error text).
    unauth.store(true, Ordering::Release);
    input.fill("expired").await?;
    page.get_by_role("link", Some(NameMatch::contains("Sign in")))
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn fake_clock_command_palette_and_inline_search_handle_gt_i32_timer_cancel_enter_after_extend_and_late_previews()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let me_json = serde_json::to_string(&signed_in_me()?)?;
    let mut overview = empty_overview()?;
    overview.total_documents = 1;
    overview.allowed_spaces = vec![myctx_types::SpaceName::try_new("alice")?];
    overview.can_access_vault = true;
    let overview_json = serde_json::to_string(&overview)?;

    let mut browse_doc = document_summary(
        DocumentUuid::parse("22222222-2222-4222-8222-222222222222")?,
        "alice",
        "Recent",
    )?;
    browse_doc.snippet = "Example".to_string();
    let browse_docs_json = serde_json::to_string(&ContentDocumentsResponse {
        mode: ListingMode::Browse,
        sort: myctx_wire::content::DocumentSortOrder::Updated,
        documents: vec![browse_doc.clone()],
        related_tags: Vec::new(),
        has_more: false,
        next_offset: None,
    })?;
    let search_docs_template_json = serde_json::to_string(&ContentDocumentsResponse {
        mode: ListingMode::Search,
        sort: myctx_wire::content::DocumentSortOrder::Updated,
        documents: vec![browse_doc],
        related_tags: Vec::new(),
        has_more: false,
        next_offset: None,
    })?;
    let search_error_json = serde_json::to_string(&api_error("Search unavailable"))?;

    let init_script = format!(
        "(() => {{\n\
        const mePayload = {me_json};\n\
        const overviewPayload = {overview_json};\n\
        const browsePayload = {browse_docs_json};\n\
        const searchTemplate = {search_docs_template_json};\n\
        const searchErrorPayload = {search_error_json};\n\
        {script_body}\n\
        }})();",
        script_body = r#"
        window.searches = [];
        const _origFetch = window.fetch.bind(window);
        window.fetch = async (input, options = {}) => {
            const reqUrl = typeof input === 'string' ? input : input.url;
            const sig = options?.signal ?? (typeof input === 'object' ? input.signal : undefined);
            const { pathname, searchParams } = new URL(reqUrl, location.href);
            if (!pathname.startsWith('/api/')) return _origFetch(input, options);
            if (pathname === '/api/me') {
                return Response.json(mePayload);
            }
            if (pathname === '/api/content/overview') {
                return Response.json(overviewPayload);
            }
            const q = searchParams.get('q');
            if (!q) return Response.json(browsePayload);
            const payload = structuredClone(searchTemplate);
            payload.documents[0].title = `Result for ${q}`;
            const { promise, resolve, reject } = Promise.withResolvers();
            if (!window.deliverLate) {
                sig?.addEventListener('abort', () => reject(sig.reason), { once: true });
            }
            window.searches.push({
                q,
                signal: sig,
                finish: () => resolve(Response.json(payload)),
                fail: () => resolve(Response.json(searchErrorPayload, { status: 503 })),
            });
            return promise;
        };
        "#
    );
    page.add_init_script(&init_script).await?;

    // 2026-01-02T00:00:00Z and 2026-01-02T00:01:00Z in epoch milliseconds.
    page.clock().install(Some(1_767_312_000_000.0)).await?;
    page.clock().pause_at(1_767_312_060_000.0).await?;
    page.goto(&env.url("/")).await?;
    page.get_by_text(NameMatch::exact("Recent"))
        .first()
        .wait_for()
        .await?;

    // 1. Late preview for earlier query cannot overwrite newer preview results.
    page.keyboard().press("Control+k").await?;
    let palette_input = page.get_by_role(
        "combobox",
        Some(NameMatch::contains("Search all spaces or jump to view")),
    );
    drop(
        page.eval_json("(() => { window.deliverLate = true; })()")
            .await?,
    );
    palette_input.fill("repo").await?;
    page.clock().fast_forward(1_000).await?;
    palette_input.fill("repo review").await?;
    assert_eq!(
        page.eval_json("window.searches[0].signal?.aborted").await?,
        json!(true)
    );
    page.clock().fast_forward(1_000).await?;
    drop(page.eval_json("window.searches[1].finish()").await?);
    page.get_by_text(NameMatch::exact("Result for repo review"))
        .first()
        .wait_for()
        .await?;
    drop(page.eval_json("window.searches[0].finish()").await?);
    assert_eq!(
        page.get_by_text(NameMatch::exact("Result for repo"))
            .count()
            .await?,
        0
    );

    // 2. Enter after extending query cancels pending >i32 debounce timer with zero panic and navigates.
    drop(
        page.eval_json("(() => { window.deliverLate = false; })()")
            .await?,
    );
    palette_input.fill("repo review extended").await?;
    palette_input.press("Enter").await?;
    page.clock().fast_forward(1_000).await?;
    let final_url = Url::parse(&page.url().await?)?;
    let final_q = final_url
        .query_pairs()
        .find(|(k, _)| k == "q")
        .map(|(_, v)| v.into_owned());
    assert_eq!(final_q.as_deref(), Some("repo review extended"));
    drop(page.eval_json("window.searches.at(-1).finish()").await?);
    page.get_by_text(NameMatch::exact("Result for repo review extended"))
        .first()
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn command_palette_overflowing_results_do_not_squish_or_overlap_snippets() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    let mut overview = empty_overview()?;
    overview.total_documents = 12;
    overview.spaces = vec![space_summary("alice", 12)?];
    page.route_json("**/api/content/overview*", overview)
        .await?;

    let docs: Vec<_> = (1..=8u128)
        .map(|i| -> Result<_> {
            let mut doc = document_summary(
                DocumentUuid::from_non_nil(Uuid::from_u128(0x2000_0000 + i))?,
                "alice",
                format!("Household Policy Checklist {i:02}"),
            )?;
            doc.snippet = format!(
                "Annual policy review notes and renewal summary for item {i:02} in the family archive."
            );
            doc.snippet_segments = Some(vec![
                SnippetSegment {
                    text: "Annual policy ".to_string(),
                    highlight: false,
                },
                SnippetSegment {
                    text: "review".to_string(),
                    highlight: true,
                },
                SnippetSegment {
                    text: format!(" notes and renewal summary for item {i:02}."),
                    highlight: false,
                },
            ]);
            if i % 2 == 0 {
                doc.matches = Some(vec![
                    SearchMatch::File {
                        file_id: FileUuid::from_non_nil(Uuid::from_u128(0x3000_0000 + i))?,
                        filename: format!("policy-appendix-{i:02}a.pdf"),
                        page: PageNumber::try_new(1).ok(),
                        excerpt: Some(format!(
                            "Matched policy review excerpt on page 1 of appendix {i:02}a."
                        )),
                    },
                    SearchMatch::File {
                        file_id: FileUuid::from_non_nil(Uuid::from_u128(0x4000_0000 + i))?,
                        filename: format!("policy-appendix-{i:02}b.pdf"),
                        page: PageNumber::try_new(1).ok(),
                        excerpt: Some(format!(
                            "Matched policy review excerpt on page 1 of appendix {i:02}b."
                        )),
                    },
                ]);
            }
            Ok(doc)
        })
        .collect::<Result<Vec<_>>>()?;

    page.route("**/api/content/documents*", move |req| {
        let docs = docs.clone();
        async move {
            let q = req.query_param("q").unwrap_or_default();
            if q.is_empty() {
                RouteAction::json(empty_documents_response())
            } else {
                RouteAction::json(ContentDocumentsResponse {
                    documents: docs,
                    mode: ListingMode::Search,
                    sort: myctx_wire::content::DocumentSortOrder::Relevance,
                    related_tags: Vec::new(),
                    has_more: false,
                    next_offset: None,
                })
            }
        }
    })
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;
    page.keyboard().press("Control+k").await?;
    let palette_input = page.get_by_role(
        "combobox",
        Some(NameMatch::contains("Search all spaces or jump to view")),
    );
    palette_input.fill("review").await?;
    page.get_by_text("File: policy-appendix-02a.pdf (page 1)")
        .wait_for()
        .await?;

    let layout = page
        .eval_json(
            r#"(() => {
                const list = document.querySelector('.palette-results');
                const rows = Array.from(document.querySelectorAll('.palette-row-item'));
                let overlaps = 0;
                let clippedSnippets = 0;
                let invertedSnippets = 0;
                let prevBottom = -Infinity;
                for (const row of rows) {
                    const rect = row.getBoundingClientRect();
                    if (rect.top < prevBottom - 0.5) overlaps += 1;
                    prevBottom = rect.bottom;
                    const title = row.querySelector('.palette-item-title-line');
                    const snippet = row.querySelector('.palette-item-snippet');
                    if (title && snippet) {
                        const tRect = title.getBoundingClientRect();
                        const sRect = snippet.getBoundingClientRect();
                        if (sRect.top < tRect.bottom - 0.5) invertedSnippets += 1;
                        if (sRect.bottom > rect.bottom + 0.5) clippedSnippets += 1;
                    }
                }
                return {
                    count: rows.length,
                    overflows: Boolean(list && list.scrollHeight > list.clientHeight),
                    overlaps,
                    clippedSnippets,
                    invertedSnippets,
                };
            })()"#,
        )
        .await?;
    assert_eq!(
        layout,
        json!({
            "count": 16,
            "overflows": true,
            "overlaps": 0,
            "clippedSnippets": 0,
            "invertedSnippets": 0,
        })
    );

    page.close().await
}

#[tokio::test]
async fn command_palette_mouse_hover_does_not_scroll_or_jump_selection() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    let mut overview = empty_overview()?;
    overview.can_access_vault = true;
    overview.total_documents = 5;
    overview.spaces = vec![space_summary("alice", 5)?];

    let mut browse = empty_documents_response();
    browse.documents = (1..=5u128)
        .map(|i| -> Result<_> {
            let mut doc = document_summary(
                DocumentUuid::from_non_nil(Uuid::from_u128(
                    0x0195_0000_0000_7000_8000_0000_0000_f000 + i,
                ))?,
                "alice",
                format!("Household Note {i}"),
            )?;
            doc.snippet = format!("Summary for note {i}");
            Ok(doc)
        })
        .collect::<Result<Vec<_>>>()?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", overview)
        .await?;
    page.route_json("**/api/content/documents*", browse).await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text(NameMatch::exact("Household Note 5"))
        .wait_for()
        .await?;

    page.keyboard().press("Control+k").await?;
    let palette = page.get_by_role("dialog", Some(NameMatch::contains("Quick jump and search")));
    palette.wait_for().await?;

    let fifth_recent = palette.get_by_role("option", Some(NameMatch::contains("Household Note 5")));
    fifth_recent.wait_for().await?;
    let all_docs_opt = palette.get_by_role("option", Some(NameMatch::contains("All documents")));
    all_docs_opt.wait_for().await?;

    let fifth_box = fifth_recent
        .bounding_box()
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing bounding box for Household Note 5"))?;
    page.mouse_move(
        fifth_box.x + fifth_box.width / 2.0,
        fifth_box.y + fifth_box.height / 2.0,
    )
    .await?;
    let _ = page
        .wait_for_function(
            "() => document.querySelector('.palette-row-active')?.textContent?.includes('Household Note 5') === true",
            Duration::from_millis(25),
            None,
        )
        .await?;
    // Flush deferred macrotask timers before asserting scrollTop stays 0.
    let _ = page
        .eval_json("new Promise((resolve) => setTimeout(() => setTimeout(resolve, 0), 0))")
        .await?;
    let scroll_after_fifth = page
        .eval_json("document.querySelector('.palette-results').scrollTop")
        .await?
        .as_f64()
        .unwrap_or(-1.0);
    assert!(
        scroll_after_fifth.abs() < 0.5,
        "hovering Household Note 5 should not scroll listbox, got scrollTop={scroll_after_fifth}"
    );
    assert_eq!(
        fifth_recent
            .get_attribute("aria-selected")
            .await?
            .as_deref(),
        Some("true")
    );

    let all_docs_box = all_docs_opt
        .bounding_box()
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing bounding box for All documents"))?;
    page.mouse_move(
        all_docs_box.x + all_docs_box.width / 2.0,
        all_docs_box.y + all_docs_box.height / 2.0,
    )
    .await?;
    let _ = page
        .wait_for_function(
            "() => document.querySelector('.palette-row-active')?.textContent?.includes('All documents') === true",
            Duration::from_millis(25),
            None,
        )
        .await?;
    let _ = page
        .eval_json("new Promise((resolve) => setTimeout(() => setTimeout(resolve, 0), 0))")
        .await?;
    let scroll_after_all_docs = page
        .eval_json("document.querySelector('.palette-results').scrollTop")
        .await?
        .as_f64()
        .unwrap_or(-1.0);
    assert!(
        scroll_after_all_docs.abs() < 0.5,
        "hovering All documents should not scroll listbox, got scrollTop={scroll_after_all_docs}"
    );
    assert_eq!(
        all_docs_opt
            .get_attribute("aria-selected")
            .await?
            .as_deref(),
        Some("true"),
        "selection must stay on All documents instead of jumping to Files"
    );

    // Keyboard navigation still scrolls offscreen items into view without losing selection.
    let files_opt = palette.get_by_role("option", Some(NameMatch::contains("Files")));
    page.keyboard().press("ArrowDown").await?;
    let _ = page
        .wait_for_function(
            "() => document.querySelector('.palette-row-active')?.textContent?.includes('Files') === true",
            Duration::from_millis(25),
            None,
        )
        .await?;
    assert_eq!(
        files_opt.get_attribute("aria-selected").await?.as_deref(),
        Some("true")
    );

    page.close().await
}
