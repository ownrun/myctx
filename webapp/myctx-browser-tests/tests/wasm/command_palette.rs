use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use serde_json::{Value, json};
use tokio::sync::{Mutex, watch};
use url::Url;

fn merge_json(mut base: Value, overrides: Value) -> Value {
    if let (Some(base_obj), Some(over_obj)) = (base.as_object_mut(), overrides.as_object()) {
        over_obj.iter().for_each(|(k, v)| {
            base_obj.insert(k.clone(), v.clone());
        });
    }
    base
}

fn query_param(raw_url: &str, name: &str) -> Result<Option<String>> {
    let parsed = Url::parse(raw_url)?;
    Ok(parsed
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned()))
}

#[tokio::test]
async fn command_palette_live_search_hands_off_in_flight_preview_on_enter_reuses_completed_preview_and_ignores_whitespace_edits()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(merge_json(
            empty_overview(),
            json!({
                "total_documents": 1,
                "expiring_soon_count": 1,
                "archived_count": 1,
                "spaces": [{
                    "space": "alice",
                    "document_count": 1,
                    "latest_updated_at": "2026-12-20T00:00:00Z",
                }],
            }),
        ))
    })
    .await?;

    let search_calls = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let (first_search_tx, first_search_rx) = watch::channel(false);

    let search_calls_route = Arc::clone(&search_calls);
    page.route("**/api/content/documents*", move |req| {
        let search_calls_route = Arc::clone(&search_calls_route);
        let mut gate_rx = first_search_rx.clone();
        async move {
            let (q, origin) = req.parsed_url().ok().map_or((None, None), |u| {
                let mut q = None;
                let mut origin = None;
                u.query_pairs().for_each(|(k, v)| match k.as_ref() {
                    "q" => q = Some(v.into_owned()),
                    "origin" => origin = Some(v.into_owned()),
                    _ => {}
                });
                (q, origin)
            });

            let Some(q) = q.filter(|s| !s.is_empty()) else {
                return RouteAction::json(json!({
                    "mode": "browse",
                    "sort": "updated",
                    "documents": [{
                        "id": "22222222-2222-4222-8222-222222222222",
                        "space": "alice",
                        "title": "Recent Note",
                        "snippet": "Initial note",
                        "snippet_segments": null,
                        "tags": ["home"],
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
                    "related_tags": [],
                    "has_more": false,
                    "next_offset": null,
                }));
            };

            let call_num = {
                let mut guard = search_calls_route.lock().await;
                guard.push((q.clone(), origin));
                guard.len()
            };
            if call_num == 1 {
                drop(gate_rx.wait_for(|&released| released).await);
            }

            RouteAction::json(json!({
                "mode": "search",
                "sort": "relevance",
                "documents": [{
                    "id": "33333333-3333-4333-8333-333333333333",
                    "space": "alice",
                    "title": format!("Result for {q}"),
                    "snippet": format!("Matched {q}"),
                    "snippet_segments": [
                        { "text": "Matched ", "highlight": false },
                        { "text": q, "highlight": true },
                    ],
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
                    "score": 0.9,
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
    page.get_by_text(NameMatch::exact("Recent Note"))
        .wait_for()
        .await?;

    // Open palette with Ctrl+K, verify Recent documents and Jump targets appear.
    page.keyboard().press("Control+k").await?;
    let palette = page.get_by_role("dialog", Some(NameMatch::contains("Quick jump and search")));
    let input = palette.get_by_role(
        "textbox",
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
    drop(first_req.await?);
    input.press("Enter").await?;
    assert_eq!(
        query_param(&page.url().await?, "q")?.as_deref(),
        Some("repo review")
    );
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
    palette
        .get_by_role("option", Some(NameMatch::regex("Result for boiler")))
        .wait_for()
        .await?;
    input.fill("boiler   ").await?;
    page.wait_for_timeout(Duration::from_millis(250)).await;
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
    let doc_id = "44444444-4444-4444-8444-444444444444";
    let file_id = "55555555-5555-4555-8555-555555555555";

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;
    page.route("**/api/content/documents*", move |req| async move {
        let q = req.parsed_url().ok().and_then(|u| {
            u.query_pairs()
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v.into_owned())
        });
        if q.as_deref().is_none_or(str::is_empty) {
            return RouteAction::json(json!({
                "mode": "browse",
                "sort": "updated",
                "documents": [],
                "related_tags": [],
                "has_more": false,
                "next_offset": null,
            }));
        }
        RouteAction::json(json!({
            "mode": "search",
            "sort": "relevance",
            "documents": [{
                "id": doc_id,
                "space": "alice",
                "title": "Home Insurance",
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
                "score": 0.95,
                "match_type": "semantic",
                "matches": [{
                    "kind": "file",
                    "file_id": file_id,
                    "filename": "policy-2026.pdf",
                    "page": 2,
                    "excerpt": "Deductible schedule",
                }],
            }],
            "related_tags": [],
            "has_more": false,
            "next_offset": null,
        }))
    })
    .await?;
    page.route(
        format!("**/api/content/documents/{doc_id}*"),
        move |_| async move {
            RouteAction::json(json!({
                "id": doc_id,
                "space": "alice",
                "title": "Home Insurance",
                "body": "Policy body text",
                "body_total_chars": 16,
                "body_offset": 0,
                "body_truncated": false,
                "next_body_offset": null,
                "tags": ["insurance"],
                "external_key": null,
                "starts_on": null,
                "ends_on": null,
                "days_left": null,
                "version": 1,
                "created_at": "2026-12-20T00:00:00Z",
                "updated_at": "2026-12-20T00:00:00Z",
                "archived_at": null,
                "has_secret": false,
                "secret_version": null,
                "can_reveal_secret": false,
                "can_manage_secret": false,
                "my_access": "owner",
                "members": [],
                "circles": [],
                "files": [{
                    "id": file_id,
                    "filename": "policy-2026.pdf",
                    "mime_type": "application/pdf",
                    "size_bytes": 2048,
                    "description": "",
                    "is_secret": false,
                    "storage_kind": "managed",
                    "external_uri": null,
                    "downloadable": true,
                    "preview_kind": "pdf",
                    "revision": 1,
                    "has_previous_versions": false,
                    "created_at": "2026-12-20T00:00:00Z",
                }],
            }))
        },
    )
    .await?;

    page.goto(&env.url("/")).await?;
    page.get_by_text("No documents saved yet")
        .wait_for()
        .await?;

    // Extending a query and immediately pressing Enter must NOT open the previous selection.
    page.keyboard().press("Control+k").await?;
    let input = page.get_by_role(
        "textbox",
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
    assert_eq!(query_param(&page.url().await?, "document")?, None);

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
    assert_eq!(
        query_param(&page.url().await?, "document")?.as_deref(),
        Some(doc_id)
    );

    page.close().await
}

#[tokio::test]
async fn command_palette_transitions_to_sign_in_on_401_and_preserves_explicit_selection_when_results_arrive()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route("**/api/me", |_| async { RouteAction::json(signed_in_me()) })
        .await?;
    page.route("**/api/content/overview*", |_| async {
        RouteAction::json(empty_overview())
    })
    .await?;

    let unauth = Arc::new(AtomicBool::new(false));
    let (slow_tx, slow_rx) = watch::channel(false);

    let unauth_route = Arc::clone(&unauth);
    page.route("**/api/content/documents*", move |req| {
        let unauth_route = Arc::clone(&unauth_route);
        let mut gate_rx = slow_rx.clone();
        async move {
            let q = req.parsed_url().ok().and_then(|u| {
                u.query_pairs()
                    .find(|(k, _)| k == "q")
                    .map(|(_, v)| v.into_owned())
            });
            if q.as_deref().is_none_or(str::is_empty) {
                return RouteAction::json(json!({
                    "mode": "browse",
                    "sort": "updated",
                    "documents": [],
                    "related_tags": [],
                    "has_more": false,
                    "next_offset": null,
                }));
            }
            if unauth_route.load(Ordering::Acquire) {
                return RouteAction::json_status(
                    401,
                    json!({ "error": { "message": "Session expired", "code": "unauthorized" } }),
                );
            }
            drop(gate_rx.wait_for(|&released| released).await);
            RouteAction::json(json!({
                "mode": "search",
                "sort": "relevance",
                "documents": [{
                    "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                    "space": "alice",
                    "title": "Account Guide",
                    "snippet": "Profile steps",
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
                    "score": 0.9,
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

    // Open palette, type 'account', arrow down explicitly to Show all results while preview is slow,
    // then let results arrive: selection must stay on Show all results!
    page.keyboard().press("Control+k").await?;
    let palette = page.get_by_role("dialog", Some(NameMatch::contains("Quick jump and search")));
    let input = palette.get_by_role(
        "textbox",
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

    page.add_init_script(
        r#"
        window.searches = [];
        const _origFetch = window.fetch.bind(window);
        window.fetch = async (input, options = {}) => {
            const reqUrl = typeof input === 'string' ? input : input.url;
            const sig = options?.signal ?? (typeof input === 'object' ? input.signal : undefined);
            const { pathname, searchParams } = new URL(reqUrl, location.href);
            if (!pathname.startsWith('/api/')) return _origFetch(input, options);
            if (pathname === '/api/me') {
                return Response.json({
                    authenticated: true,
                    user_id: '01950000-0000-7000-8000-000000000001',
                    user: 'alice',
                    display_name: 'Alice',
                    target_space: 'alice',
                    csrf_token: 'tok',
                    sources_enabled: false,
                    allow_secrets: false,
                    oidc_display_name: 'Dex',
                    uploads: {
                        multipart_enabled: false,
                        single_shot_enabled: true,
                        upload_cutoff_bytes: 5242880,
                        max_blob_bytes: 26214400,
                    },
                    defaults: null,
                    sources: [],
                });
            }
            if (pathname === '/api/content/overview') {
                return Response.json({
                    spaces: [],
                    circles: [],
                    tags: [],
                    total_documents: 1,
                    allowed_spaces: ['alice'],
                    can_access_vault: true,
                    email_count: 0,
                    archived_count: 0,
                    expiring_soon_count: 0,
                });
            }
            const q = searchParams.get('q');
            const payload = {
                mode: q ? 'search' : 'browse',
                sort: 'updated',
                related_tags: [],
                has_more: false,
                next_offset: null,
                documents: [{
                    id: '22222222-2222-4222-8222-222222222222',
                    space: 'alice',
                    tags: [],
                    title: q ? `Result for ${q}` : 'Recent',
                    snippet: 'Example',
                    days_left: null,
                    version: 1,
                    file_count: 0,
                    has_secret: false,
                    my_access: 'owner',
                    updated_at: '2026-01-01T00:00:00Z',
                }],
            };
            if (!q) return Response.json(payload);
            const { promise, resolve, reject } = Promise.withResolvers();
            if (!window.deliverLate) {
                sig?.addEventListener('abort', () => reject(sig.reason), { once: true });
            }
            window.searches.push({
                q,
                signal: sig,
                finish: () => resolve(Response.json(payload)),
                fail: () => resolve(Response.json({ error: { message: 'Search unavailable' } }, { status: 503 })),
            });
            return promise;
        };
        "#,
    )
    .await?;

    // 2026-01-02T00:00:00Z and 2026-01-02T00:01:00Z in epoch milliseconds.
    page.clock().install(Some(1_767_312_000_000.0)).await?;
    page.clock().pause_at(1_767_312_060_000.0).await?;
    page.goto(&env.url("/")).await?;
    page.clock().pause_at(1_767_312_060_000.0).await?;
    page.get_by_text(NameMatch::exact("Recent"))
        .first()
        .wait_for()
        .await?;

    // 1. Late preview for earlier query cannot overwrite newer preview results.
    page.keyboard().press("Control+k").await?;
    let palette_input = page.get_by_role(
        "textbox",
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
    assert_eq!(
        query_param(&page.url().await?, "q")?.as_deref(),
        Some("repo review extended")
    );
    drop(page.eval_json("window.searches.at(-1).finish()").await?);
    page.get_by_text(NameMatch::exact("Result for repo review extended"))
        .first()
        .wait_for()
        .await?;

    page.close().await
}
