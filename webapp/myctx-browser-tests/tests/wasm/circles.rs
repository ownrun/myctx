use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use myctx_browser_tests::fixtures::{empty_overview, signed_in_me};
use myctx_browser_tests::{NameMatch, RouteAction, WasmTestEnv};
use myctx_wire::circles::{CircleEnvelope, CircleMemberView, CircleView, CirclesListResponse};
use tokio::sync::watch;

fn single_owner_family_circles(description: &str) -> CirclesListResponse {
    CirclesListResponse {
        circles: vec![CircleView {
            name: "family".to_string(),
            description: description.to_string(),
            auto_co_own: false,
            my_role: "owner".to_string(),
            document_count: 1,
            members: vec![CircleMemberView {
                member: "alice".to_string(),
                role: "owner".to_string(),
                joined_at: "2026-12-20T00:00:00Z".to_string(),
            }],
            created_at: "2026-12-20T00:00:00Z".to_string(),
            archived_at: None,
        }],
        known_users: vec!["alice".to_string(), "bob".to_string()],
    }
}

#[tokio::test]
async fn stalled_circles_get_times_out_cleanly_and_recovers_on_retry() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.clock().install(None).await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let circles_calls = Arc::new(AtomicUsize::new(0));
    let (stalled_get_tx, stalled_get_rx) = watch::channel(false);

    let circles_calls_route = Arc::clone(&circles_calls);
    page.route("**/api/circles*", move |req| {
        let circles_calls_route = Arc::clone(&circles_calls_route);
        let mut gate_rx = stalled_get_rx.clone();
        async move {
            if req.method != "GET" {
                return RouteAction::Continue;
            }
            let call_num = circles_calls_route.fetch_add(1, Ordering::AcqRel) + 1;
            if call_num == 1 {
                drop(gate_rx.wait_for(|&released| released).await);
                return RouteAction::Abort;
            }
            RouteAction::json(single_owner_family_circles("Shared household docs"))
        }
    })
    .await?;

    page.goto(&env.url("/?tab=circles")).await?;
    page.get_by_text("Loading circles...").wait_for().await?;

    // Advance past the default 35s api_read timeout.
    page.clock().run_for(36_000).await?;
    page.get_by_text("Refresh failed: Request timed out.")
        .wait_for()
        .await?;

    page.get_by_role("button", Some(NameMatch::contains("Retry")))
        .click()
        .await?;
    page.locator(".settings-dir-row")
        .filter_has_text("family")
        .wait_for()
        .await?;
    assert_eq!(circles_calls.load(Ordering::Acquire), 2);

    let _ = stalled_get_tx.send_replace(true);
    page.close().await
}

#[tokio::test]
async fn circles_renders_free_text_invite_input_when_all_known_users_are_members() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;
    page.route_json(
        "**/api/circles*",
        CirclesListResponse {
            circles: vec![CircleView {
                name: "family".to_string(),
                description: "Home docs".to_string(),
                auto_co_own: true,
                my_role: "owner".to_string(),
                document_count: 1,
                created_at: "2026-12-20T00:00:00Z".to_string(),
                archived_at: None,
                members: vec![
                    CircleMemberView {
                        member: "alice".to_string(),
                        role: "owner".to_string(),
                        joined_at: "2026-12-20T00:00:00Z".to_string(),
                    },
                    CircleMemberView {
                        member: "bob".to_string(),
                        role: "write".to_string(),
                        joined_at: "2026-12-20T00:00:00Z".to_string(),
                    },
                ],
            }],
            known_users: vec!["alice".to_string(), "bob".to_string()],
        },
    )
    .await?;

    // When all known_users are already members, free-text username invite input still renders.
    page.goto(&env.url("/?tab=circles&circle=family")).await?;
    page.get_by_placeholder("Username to invite...")
        .wait_for()
        .await?;

    page.close().await
}

#[tokio::test]
async fn stalled_circle_mutation_times_out_into_reconciliation_lock_and_unlocks_after_follow_up_get()
-> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.clock().install(None).await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let get_count = Arc::new(AtomicUsize::new(0));
    let (stalled_put_tx, stalled_put_rx) = watch::channel(false);
    let (reconcile_get_tx, reconcile_get_rx) = watch::channel(false);

    page.route("**/api/circles/family", move |req| {
        let mut put_rx = stalled_put_rx.clone();
        async move {
            if req.method == "PUT" {
                drop(put_rx.wait_for(|&released| released).await);
                return RouteAction::Abort;
            }
            RouteAction::Continue
        }
    })
    .await?;

    let get_count_route = Arc::clone(&get_count);
    page.route("**/api/circles", move |req| {
        let get_count_route = Arc::clone(&get_count_route);
        let mut reconcile_rx = reconcile_get_rx.clone();
        async move {
            if req.method != "GET" {
                return RouteAction::Continue;
            }
            let call_num = get_count_route.fetch_add(1, Ordering::AcqRel) + 1;
            if call_num == 1 {
                return RouteAction::json(single_owner_family_circles("Initial"));
            }
            drop(reconcile_rx.wait_for(|&released| released).await);
            RouteAction::json(single_owner_family_circles(
                "Server authoritative description",
            ))
        }
    })
    .await?;

    page.goto(&env.url("/?tab=circles&circle=family")).await?;
    let desc_input = page.get_by_label("Description");
    desc_input.wait_for().await?;
    assert_eq!(desc_input.input_value().await?, "Initial");

    desc_input.fill("Updated").await?;
    let reconcile_req =
        page.watch_request(|url, method| url.as_str().ends_with("/api/circles") && method == "GET");
    page.get_by_role("button", Some(NameMatch::contains("Save")))
        .click()
        .await?;

    // Advance past the default 40s api_mutation timeout.
    page.clock().run_for(41_000).await?;
    drop(reconcile_req.await?);

    // Circle must stay locked with an uncertain-outcome banner until reconciliation GET completes.
    let reconcile_banner = page
        .locator(".circles-view")
        .get_by_text(NameMatch::regex("Verifying authoritative circle state"));
    reconcile_banner.wait_for().await?;
    assert!(desc_input.is_disabled().await?);

    // Now allow the post-timeout GET to complete and verify unlock + authoritative description.
    let _ = reconcile_get_tx.send_replace(true);
    reconcile_banner.wait_for_detached().await?;
    assert!(!desc_input.is_disabled().await?);
    assert_eq!(
        desc_input.input_value().await?,
        "Server authoritative description"
    );

    let _ = stalled_put_tx.send_replace(true);
    page.close().await
}

#[tokio::test]
async fn circles_crud_creates_circle_archives_toggles_archived_list_and_restores() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview())
        .await?;

    let circles_state = Arc::new(tokio::sync::Mutex::new(Vec::<CircleView>::new()));
    let circles_route = Arc::clone(&circles_state);
    page.route("**/api/circles*", move |req| {
        let circles_route = Arc::clone(&circles_route);
        async move {
            let path = req
                .parsed_url()
                .map(|u| u.path().to_string())
                .unwrap_or_default();
            if req.method == "GET" && path == "/api/circles" {
                let include_archived = req.query_param("include_archived").as_deref() == Some("1")
                    || req.query_param("include_archived").as_deref() == Some("true");
                let list: Vec<CircleView> = circles_route
                    .lock()
                    .await
                    .iter()
                    .filter(|c| include_archived || c.archived_at.is_none())
                    .cloned()
                    .collect();
                return RouteAction::json(CirclesListResponse {
                    circles: list,
                    known_users: vec!["alice".to_string(), "bob".to_string()],
                });
            }
            if req.method == "POST" && path == "/api/circles" {
                let body = req.post_data_json().unwrap_or_default();
                let name = body
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("cabin")
                    .to_string();
                let description = body
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                let auto_co_own = body
                    .get("auto_co_own")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let created = CircleView {
                    name,
                    description,
                    auto_co_own,
                    my_role: "owner".to_string(),
                    document_count: 0,
                    members: vec![CircleMemberView {
                        member: "alice".to_string(),
                        role: "owner".to_string(),
                        joined_at: "2026-12-20T10:00:00Z".to_string(),
                    }],
                    created_at: "2026-12-20T10:00:00Z".to_string(),
                    archived_at: None,
                };
                circles_route.lock().await.push(created.clone());
                return RouteAction::json_status(201, CircleEnvelope { circle: created });
            }
            if req.method == "POST" && path == "/api/circles/cabin/archive" {
                let mut guard = circles_route.lock().await;
                if let Some(circle) = guard.iter_mut().find(|c| c.name == "cabin") {
                    circle.archived_at = Some("2026-12-20T12:00:00Z".to_string());
                    return RouteAction::json(CircleEnvelope {
                        circle: circle.clone(),
                    });
                }
            }
            if req.method == "POST" && path == "/api/circles/cabin/restore" {
                let mut guard = circles_route.lock().await;
                if let Some(circle) = guard.iter_mut().find(|c| c.name == "cabin") {
                    circle.archived_at = None;
                    return RouteAction::json(CircleEnvelope {
                        circle: circle.clone(),
                    });
                }
            }
            RouteAction::Continue
        }
    })
    .await?;

    // 1. Create a new circle.
    page.goto(&env.url("/?tab=circles")).await?;
    page.get_by_role("button", Some(NameMatch::contains("New circle")))
        .first()
        .click()
        .await?;
    page.get_by_label("Circle name").fill("cabin").await?;
    page.get_by_label("Description")
        .fill("Shared mountain cabin notes")
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Create circle")))
        .click()
        .await?;
    page.locator(".topbar-crumb-title")
        .filter_has_text(NameMatch::exact("cabin"))
        .wait_for()
        .await?;

    // 2. Archive behind ConfirmModal: automatically returns to directory list with archived circle hidden.
    page.get_by_role("button", Some(NameMatch::exact("Archive")))
        .click()
        .await?;
    let archive_dialog = page.get_by_role("dialog", Some(NameMatch::contains("Archive circle")));
    archive_dialog.wait_for().await?;
    archive_dialog
        .get_by_role("button", Some(NameMatch::exact("Archive Circle")))
        .click()
        .await?;
    page.get_by_text(NameMatch::contains("Archived circle \"cabin\""))
        .wait_for()
        .await?;

    // 3. Archived circle is hidden until "Show archived circles" is toggled.
    page.get_by_text("No shared circles yet").wait_for().await?;
    page.get_by_role("button", Some(NameMatch::contains("Show archived circles")))
        .click()
        .await?;
    page.get_by_text("cabin").wait_for().await?;

    // 4. Open archived circle and restore it.
    page.locator(".settings-dir-row")
        .filter_has_text(NameMatch::contains("cabin"))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Restore")))
        .click()
        .await?;
    page.get_by_text(NameMatch::contains("Restored circle \"cabin\""))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Archive")))
        .wait_for()
        .await?;

    page.close().await
}
