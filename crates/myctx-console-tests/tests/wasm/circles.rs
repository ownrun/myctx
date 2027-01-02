use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::Result;
use myctx_console_api::access::{
    ActionsResponse, CircleEnvelope, CircleView, CirclesListResponse, ConfirmCircleRequest,
    CreateCircleRequest, InviteCircleMemberRequest, RemoveCircleMemberResponse, SetRoleRequest,
    UpdateCircleRequest,
};
use myctx_console_tests::fixtures::{
    api_error, asks_first, circle_member_view, circle_view, empty_circles_response, empty_overview,
    signed_in_me,
};
use myctx_console_tests::{NameMatch, Page, RouteAction, WasmTestEnv};
use tokio::sync::{Mutex, Notify, watch};

fn single_owner_family_circles(description: &str) -> Result<CirclesListResponse> {
    let mut response = empty_circles_response()?;
    response.circles = vec![circle_view(
        "family",
        description,
        vec![circle_member_view("alice", myctx_types::AclRole::Owner)?],
    )?];
    response.known_users = vec![
        myctx_types::Username::try_new("alice")?,
        myctx_types::Username::try_new("bob")?,
    ];
    Ok(response)
}

#[tokio::test]
async fn stalled_circles_get_times_out_cleanly_and_recovers_on_retry() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.clock().install(None).await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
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
            RouteAction::from_result(
                single_owner_family_circles("Shared household docs").map(RouteAction::json),
            )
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
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    let mut family = circle_view(
        "family",
        "Home docs",
        vec![
            circle_member_view("alice", myctx_types::AclRole::Owner)?,
            circle_member_view("bob", myctx_types::AclRole::Write)?,
        ],
    )?;
    family.joint_ownership = true;
    let mut response = empty_circles_response()?;
    response.circles = vec![family];
    response.known_users = vec![
        myctx_types::Username::try_new("alice")?,
        myctx_types::Username::try_new("bob")?,
    ];
    page.route_json("**/api/circles*", response).await?;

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
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let get_count = Arc::new(AtomicUsize::new(0));
    let put_csrf_ok = Arc::new(AtomicBool::new(false));
    let (stalled_put_tx, stalled_put_rx) = watch::channel(false);
    let (reconcile_get_tx, reconcile_get_rx) = watch::channel(false);

    let put_csrf_route = Arc::clone(&put_csrf_ok);
    page.route("**/api/circles/family", move |req| {
        let put_csrf_route = Arc::clone(&put_csrf_route);
        let mut put_rx = stalled_put_rx.clone();
        async move {
            if req.method == "PUT" {
                if !req.has_csrf("fixture") {
                    return RouteAction::json_status(403, api_error("Missing CSRF token"));
                }
                put_csrf_route.store(true, Ordering::Release);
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
                return RouteAction::from_result(
                    single_owner_family_circles("Initial").map(RouteAction::json),
                );
            }
            drop(reconcile_rx.wait_for(|&released| released).await);
            RouteAction::from_result(
                single_owner_family_circles("Server authoritative description")
                    .map(RouteAction::json),
            )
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
    assert!(put_csrf_ok.load(Ordering::Acquire));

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

/// Somebody who only reads can still leave a circle that its owner archived.
#[tokio::test]
async fn a_member_leaves_an_archived_circle() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    let mut attic = circle_view(
        "attic",
        "Old things",
        vec![
            circle_member_view("alice", myctx_types::AclRole::Read)?,
            circle_member_view("bob", myctx_types::AclRole::Owner)?,
        ],
    )?;
    attic.my_role = myctx_types::AclRole::Read;
    attic.archived_at = Some(myctx_console_tests::fixtures::utc_ts(
        2026, 12, 20, 12, 0, 0,
    ));
    let mut response = empty_circles_response()?;
    response.circles = vec![attic];
    page.route_json("**/api/circles*", response).await?;
    page.route("**/api/circles/attic/members/alice", |req| async move {
        match req.post_data_as::<ConfirmCircleRequest>() {
            Ok(sent) if req.method == "DELETE" && sent.seen.is_some() => {
                RouteAction::json(RemoveCircleMemberResponse {
                    removed: true,
                    circle: None,
                })
            }
            _ => asks_first(
                &"a".repeat(64),
                "Leave the circle attic",
                "Everything stays in the circle.",
                &[],
            ),
        }
    })
    .await?;

    page.goto(&env.url("/?tab=circles&circle=attic")).await?;
    let danger = page.get_by_role("region", Some(NameMatch::exact("Danger zone")));
    danger
        .get_by_role("button", Some(NameMatch::exact("Leave")))
        .click()
        .await?;
    assert_eq!(danger.get_by_role("button", None).count().await?, 1);
    let dialog = page.get_by_role("dialog", None);
    dialog
        .get_by_text("Everything stays in the circle.")
        .wait_for()
        .await?;
    dialog
        .get_by_role("button", Some(NameMatch::exact("Leave Circle")))
        .click()
        .await?;
    page.get_by_text("Left circle \"attic\".")
        .wait_for()
        .await?;
    page.close().await
}

#[tokio::test]
async fn circles_crud_creates_circle_archives_toggles_archived_list_and_restores() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;

    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;

    let circles_state = Arc::new(Mutex::new(Vec::<CircleView>::new()));
    let created_payload: Arc<Mutex<Option<CreateCircleRequest>>> = Arc::new(Mutex::new(None));
    let circles_route = Arc::clone(&circles_state);
    let created_payload_route = Arc::clone(&created_payload);
    page.route("**/api/circles*", move |req| {
        let circles_route = Arc::clone(&circles_route);
        let created_payload_route = Arc::clone(&created_payload_route);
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
                return RouteAction::from_result((|| -> Result<RouteAction> {
                    let mut response = empty_circles_response()?;
                    response.circles = list;
                    response.known_users = vec![
                        myctx_types::Username::try_new("alice")?,
                        myctx_types::Username::try_new("bob")?,
                    ];
                    Ok(RouteAction::json(response))
                })());
            }
            if req.method == "POST" && !req.has_csrf("fixture") {
                return RouteAction::json_status(403, api_error("Missing CSRF token"));
            }
            if req.method == "POST" && path == "/api/circles" {
                let Ok(payload) = req.post_data_as::<CreateCircleRequest>() else {
                    return RouteAction::json_status(400, api_error("Invalid CreateCircleRequest"));
                };
                *created_payload_route.lock().await = Some(payload.clone());
                let description = payload
                    .description
                    .as_ref()
                    .map(|d| d.as_str().to_string())
                    .unwrap_or_default();
                let Ok(alice_member) = circle_member_view("alice", myctx_types::AclRole::Owner)
                else {
                    return RouteAction::Abort;
                };
                let Ok(mut created) =
                    circle_view(payload.name.as_str(), description, vec![alice_member])
                else {
                    return RouteAction::Abort;
                };
                created.joint_ownership = payload.joint_ownership.unwrap_or(false);
                created.document_count = 0;
                created.created_at = myctx_console_tests::fixtures::utc_ts(2026, 12, 20, 10, 0, 0);
                circles_route.lock().await.push(created.clone());
                return RouteAction::json_status(201, CircleEnvelope { circle: created });
            }
            if req.method == "POST" && path == "/api/circles/cabin/archive" {
                let mut guard = circles_route.lock().await;
                if let Some(circle) = guard.iter_mut().find(|c| c.name == "cabin") {
                    circle.archived_at = Some(myctx_console_tests::fixtures::utc_ts(
                        2026, 12, 20, 12, 0, 0,
                    ));
                    return RouteAction::json(CircleEnvelope {
                        circle: circle.clone(),
                    });
                }
            }
            let confirmed = match path.as_str() {
                "/api/circles/cabin/restore" => req
                    .post_data_as::<ConfirmCircleRequest>()
                    .map(|r| r.seen.is_some()),
                "/api/circles/cabin/members" => req
                    .post_data_as::<InviteCircleMemberRequest>()
                    .map(|r| r.seen.is_some()),
                _ => Ok(true),
            };
            if req.method == "POST" && !matches!(confirmed, Ok(true)) {
                return asks_first(
                    &"a".repeat(64),
                    "Open the circle cabin",
                    "Its members can open everything in it.",
                    &[],
                );
            }
            if req.method == "POST" && path == "/api/circles/cabin/members" {
                let mut guard = circles_route.lock().await;
                if let Some(circle) = guard.iter_mut().find(|c| c.name == "cabin") {
                    let Ok(bob_member) = circle_member_view("bob", myctx_types::AclRole::Write)
                    else {
                        return RouteAction::Abort;
                    };
                    circle.members.push(bob_member);
                    return RouteAction::json_status(
                        201,
                        CircleEnvelope {
                            circle: circle.clone(),
                        },
                    );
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
            RouteAction::method_not_allowed(&req.method)
        }
    })
    .await?;

    // 1. Create a new circle (and verify unsaved-change guard blocks navigating away mid-draft).
    page.goto(&env.url("/?tab=circles")).await?;
    page.get_by_role("button", Some(NameMatch::contains("New circle")))
        .first()
        .click()
        .await?;
    page.get_by_label("Circle name").fill("cabin").await?;
    page.get_by_role("button", Some(NameMatch::exact("Back")))
        .click()
        .await?;
    page.get_by_text("Finish or cancel your changes or your upload before leaving this page.")
        .wait_for()
        .await?;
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
    let recorded_create = created_payload.lock().await.clone();
    assert_eq!(
        recorded_create.as_ref().map(|r| r.name.as_str()),
        Some("cabin")
    );
    assert_eq!(
        recorded_create
            .as_ref()
            .and_then(|r| r.description.as_ref())
            .map(|d| d.as_str()),
        Some("Shared mountain cabin notes")
    );
    assert_eq!(
        recorded_create.as_ref().and_then(|r| r.joint_ownership),
        Some(false)
    );

    // 2. Archive behind ConfirmModal: automatically returns to directory list with archived circle hidden.
    page.get_by_role("button", Some(NameMatch::exact("Archive")))
        .click()
        .await?;
    let archive_dialog = page.get_by_role("dialog", Some(NameMatch::contains("Archive circle")));
    archive_dialog
        .get_by_text(NameMatch::contains(
            "Members lose access to what they can open only through it.",
        ))
        .wait_for()
        .await?;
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
    let archived_row = page
        .locator(".settings-dir-row")
        .filter_has_text(NameMatch::contains("cabin"));
    archived_row.wait_for().await?;

    // 4. Open archived circle and restore it. It holds a sensitive record, so the console asks first.
    archived_row.click().await?;
    page.get_by_text("Restore the circle and add another owner before leaving.")
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Restore")))
        .click()
        .await?;
    page.get_by_role("dialog", Some(NameMatch::exact("Open the circle cabin?")))
        .get_by_text("Its members can open everything in it.")
        .wait_for()
        .await?;
    page.screenshots("circle-asks").await?;
    page.get_by_role("button", Some(NameMatch::exact("Restore & share")))
        .click()
        .await?;
    page.get_by_text(NameMatch::contains("Restored circle \"cabin\""))
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Archive")))
        .wait_for()
        .await?;

    // 5. An invitation asks too.
    page.get_by_role("button", Some(NameMatch::contains("Select user to invite")))
        .click()
        .await?;
    page.get_by_role("option", Some(NameMatch::contains("bob")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Invite")))
        .click()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Invite & share")))
        .click()
        .await?;
    page.get_by_text(NameMatch::contains("Added bob to \"cabin\" as write"))
        .wait_for()
        .await?;

    page.close().await
}

/// The answer for one circle comes when the page shows another one.
#[tokio::test]
async fn a_late_answer_leaves_the_other_circle_alone() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    let mut circles = empty_circles_response()?;
    circles.circles = ["family", "cabin"]
        .into_iter()
        .map(|name| {
            let owners = ["alice", "bob"]
                .map(|owner| circle_member_view(owner, myctx_types::AclRole::Owner));
            circle_view(name, "", owners.into_iter().collect::<Result<_>>()?)
        })
        .collect::<Result<_>>()?;
    page.route_json("**/api/circles", circles).await?;
    // The server asks before Alice leaves, but only after the test says so.
    let leave = async |circle: &'static str| {
        let release = Arc::new(Notify::new());
        let (gate, calls) = (Arc::clone(&release), Arc::new(AtomicUsize::new(0)));
        page.route(
            format!("**/api/circles/{circle}/members/alice"),
            move |_| {
                let (gate, calls) = (Arc::clone(&gate), Arc::clone(&calls));
                async move {
                    gate.notified().await;
                    let call = calls.fetch_add(1, Ordering::AcqRel) + 1;
                    let title = format!("Leave {circle}, call {call}");
                    asks_first(&"a".repeat(64), &title, "It is gone.", &[])
                }
            },
        )
        .await?;
        anyhow::Ok(release)
    };
    let (family, cabin) = (leave("family").await?, leave("cabin").await?);
    let button = |name: &str| page.get_by_role("button", Some(NameMatch::exact(name)));
    let open = async |circle: &str| {
        page.locator(".settings-d2-back-btn")
            .first()
            .click()
            .await?;
        let row = page.locator(".settings-dir-row");
        row.filter_has_text(circle).click().await
    };
    let nothing_changed = async |call: usize| {
        let said = format!(
            "Nothing changed, because it needs your confirmation: Leave family, call {call}."
        );
        page.get_by_text(said).wait_for().await
    };

    page.goto(&env.url("/?tab=circles&circle=family")).await?;
    button("Leave").click().await?;
    button("Checking...").wait_for().await?;
    // Only the button that waits says so.
    assert_eq!(button("Archive").count().await?, 1);
    assert_eq!(button("Invite").count().await?, 1);

    open("cabin").await?;
    button("Leave").click().await?;
    button("Checking...").wait_for().await?;
    family.notify_one();
    nothing_changed(1).await?;
    assert_eq!(button("Checking...").count().await?, 1);
    cabin.notify_one();
    let dialog = |name: &str| page.get_by_role("dialog", Some(NameMatch::contains(name)));
    let asked = dialog("Leave cabin, call 1?");
    asked
        .get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    asked.wait_for_detached().await?;

    open("family").await?;
    button("Leave").click().await?;
    button("Checking...").wait_for().await?;
    open("cabin").await?;
    button("Archive").click().await?;
    let archive = dialog("Archive circle");
    archive.wait_for().await?;
    family.notify_one();
    nothing_changed(2).await?;
    assert_eq!(archive.count().await?, 1);
    page.close().await
}

/// Alice and Carol own the circle `family`, Bob writes to it. Dave is not in it.
fn shared_family() -> Result<CircleView> {
    circle_view(
        "family",
        "Home docs",
        vec![
            circle_member_view("alice", myctx_types::AclRole::Owner)?,
            circle_member_view("bob", myctx_types::AclRole::Write)?,
            circle_member_view("carol", myctx_types::AclRole::Owner)?,
        ],
    )
}

/// Serves the circles as they are now. Archived ones only if the page asks for them.
async fn serve_circles(page: &Page, circles: Arc<Mutex<Vec<CircleView>>>) -> Result<()> {
    page.route_json("**/api/me", signed_in_me()?).await?;
    page.route_json("**/api/content/overview*", empty_overview()?)
        .await?;
    page.route("**/api/circles{,?*}", move |req| {
        let circles = Arc::clone(&circles);
        async move {
            let archived_too = req.query_param("include_archived").is_some();
            let mut shown = circles.lock().await.clone();
            shown.retain(|circle| archived_too || circle.archived_at.is_none());
            RouteAction::from_result(empty_circles_response().map(|mut response| {
                response.circles = shown;
                RouteAction::json(response)
            }))
        }
    })
    .await
}

#[tokio::test]
async fn an_owner_changes_roles_removes_a_member_and_steps_down() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let circles = Arc::new(Mutex::new(vec![shared_family()?]));
    serve_circles(&page, Arc::clone(&circles)).await?;
    page.route("**/api/circles/family/members/*", move |req| {
        let circles = Arc::clone(&circles);
        async move {
            let member = req.url.rsplit('/').next().unwrap_or_default().to_string();
            let mut circles = circles.lock().await;
            let Some(family) = circles.first_mut() else {
                return RouteAction::Abort;
            };
            if req.method == "DELETE" {
                family.members.retain(|m| m.member.as_str() != member);
                return RouteAction::json(RemoveCircleMemberResponse {
                    removed: true,
                    circle: Some(family.clone()),
                });
            }
            let Ok(asked) = req.post_data_as::<SetRoleRequest>() else {
                return RouteAction::json_status(400, api_error("Invalid SetRoleRequest"));
            };
            if let Some(found) = family.members.iter_mut().find(|m| m.member == *member) {
                found.role = asked.role;
            }
            if member == "alice" {
                family.my_role = asked.role;
            }
            RouteAction::json(CircleEnvelope {
                circle: family.clone(),
            })
        }
    })
    .await?;

    page.goto(&env.url("/?tab=circles&circle=family")).await?;
    let members = page.get_by_role("region", Some(NameMatch::exact("Circle members")));
    let row = |name: &str| members.locator(".list-row").filter_has_text(name);
    row("carol")
        .get_by_text("Only carol can step down")
        .wait_for()
        .await?;
    assert_eq!(row("carol").get_by_role("button", None).count().await?, 0);
    row("bob")
        .get_by_role("link", Some(NameMatch::exact("What bob can see")))
        .wait_for()
        .await?;

    row("bob")
        .get_by_role("button", Some(NameMatch::exact("Role for bob")))
        .click()
        .await?;
    page.get_by_role("option", Some(NameMatch::contains("View only")))
        .click()
        .await?;
    page.get_by_text("Updated bob's role in \"family\" to read.")
        .wait_for()
        .await?;

    // A name that is in the circle already is not sent.
    let invite = page.get_by_placeholder("Username to invite...");
    invite.fill("carol").await?;
    page.get_by_role("button", Some(NameMatch::exact("Invite")))
        .click()
        .await?;
    page.get_by_text("carol is already a member of this circle.")
        .wait_for()
        .await?;

    row("bob")
        .get_by_role("button", Some(NameMatch::exact("Remove")))
        .click()
        .await?;
    page.get_by_text("Removed bob from \"family\".")
        .wait_for()
        .await?;
    row("bob").wait_for_detached().await?;

    row("alice")
        .get_by_role(
            "button",
            Some(NameMatch::exact("Step down from owner role")),
        )
        .click()
        .await?;
    page.get_by_role("option", Some(NameMatch::contains("write (step down)")))
        .click()
        .await?;
    page.get_by_text("Updated alice's role in \"family\" to write.")
        .wait_for()
        .await?;
    invite.wait_for_detached().await?;
    assert!(page.get_by_label("Description").is_disabled().await?);
    page.close().await
}

#[tokio::test]
async fn the_settings_of_a_circle_are_reset_or_saved() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let circles = Arc::new(Mutex::new(vec![shared_family()?]));
    serve_circles(&page, Arc::clone(&circles)).await?;
    page.route("**/api/circles/family", move |req| {
        let circles = Arc::clone(&circles);
        async move {
            let Ok(asked) = req.post_data_as::<UpdateCircleRequest>() else {
                return RouteAction::json_status(400, api_error("Invalid UpdateCircleRequest"));
            };
            let mut circles = circles.lock().await;
            let Some(family) = circles.first_mut() else {
                return RouteAction::Abort;
            };
            // Only what changed is sent.
            if asked.description.is_some() {
                return RouteAction::json_status(400, api_error("The description did not change"));
            }
            family.joint_ownership = asked.joint_ownership.unwrap_or(family.joint_ownership);
            RouteAction::json(CircleEnvelope {
                circle: family.clone(),
            })
        }
    })
    .await?;

    page.goto(&env.url("/?tab=circles&circle=family")).await?;
    let description = page.get_by_label("Description");
    description.wait_for().await?;
    let unsaved = page.get_by_text("Unsaved changes");
    assert_eq!(unsaved.count().await?, 0);
    description.fill("Other").await?;
    unsaved.wait_for().await?;
    page.get_by_role("button", Some(NameMatch::exact("Reset")))
        .click()
        .await?;
    unsaved.wait_for_detached().await?;
    assert_eq!(description.input_value().await?, "Home docs");

    page.get_by_role("switch", Some(NameMatch::exact("Toggle joint ownership")))
        .click()
        .await?;
    unsaved.wait_for().await?;
    page.get_by_role("button", Some(NameMatch::exact("Save")))
        .click()
        .await?;
    page.get_by_text("Saved settings for \"family\".")
        .wait_for()
        .await?;
    unsaved.wait_for_detached().await?;
    page.close().await
}

#[tokio::test]
async fn an_address_of_an_archived_circle_offers_to_show_it() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    let mut family = shared_family()?;
    family.archived_at = Some(myctx_console_tests::fixtures::utc_ts(
        2026, 12, 20, 12, 0, 0,
    ));
    serve_circles(&page, Arc::new(Mutex::new(vec![family]))).await?;

    page.goto(&env.url("/?tab=circles&circle=family")).await?;
    page.get_by_text("Circle \"family\" not found")
        .wait_for()
        .await?;
    page.get_by_role("button", Some(NameMatch::exact("Show archived circles")))
        .click()
        .await?;
    page.locator(".archived-badge").wait_for().await?;

    page.goto(&env.url("/?tab=circles&circle=nobody")).await?;
    page.get_by_role("button", Some(NameMatch::exact("Back to Circles")))
        .click()
        .await?;
    page.get_by_role("heading", Some(NameMatch::exact("Circles")))
        .wait_for()
        .await?;

    // A name that the server would refuse stays in the form.
    page.get_by_role("button", Some(NameMatch::contains("New circle")))
        .click()
        .await?;
    let name = page.get_by_label("Circle name");
    name.fill("Not a name!").await?;
    page.get_by_role("button", Some(NameMatch::exact("Create circle")))
        .click()
        .await?;
    page.get_by_role("alert", None).wait_for().await?;
    assert_eq!(name.input_value().await?, "Not a name!");
    page.get_by_role("button", Some(NameMatch::exact("Cancel")))
        .click()
        .await?;
    name.wait_for_detached().await?;
    page.close().await
}

/// The answer comes after the person went to another page. It must still ask them to sign in.
#[tokio::test]
async fn a_lost_sign_in_shows_also_after_the_person_left_the_circles() -> Result<()> {
    let env = WasmTestEnv::shared().await?;
    let page = env.new_page().await?;
    serve_circles(&page, Arc::new(Mutex::new(vec![shared_family()?]))).await?;
    page.route_json(
        "**/api/actions*",
        ActionsResponse {
            actions: Vec::new(),
            next_cursor: None,
        },
    )
    .await?;
    let (asked, answer) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (asked_route, answer_route) = (Arc::clone(&asked), Arc::clone(&answer));
    page.route("**/api/circles/family/members/bob", move |_| {
        let (asked, answer) = (Arc::clone(&asked_route), Arc::clone(&answer_route));
        async move {
            asked.notify_one();
            answer.notified().await;
            RouteAction::json_status(401, api_error("Sign in required."))
        }
    })
    .await?;

    // So that the browser has a page to go back to.
    page.goto(&env.url("/?tab=actions")).await?;
    page.eval_json(
        "history.pushState(null, '', '/?tab=circles&circle=family'); dispatchEvent(new PopStateEvent('popstate'))",
    )
    .await?;
    let remove = page.get_by_role("button", Some(NameMatch::exact("Remove")));
    remove.click().await?;
    asked.notified().await;
    page.eval_json("history.back()").await?;
    page.locator(".circles-view").wait_for_detached().await?;
    answer.notify_one();

    page.get_by_role("heading", Some(NameMatch::exact("Sign in required")))
        .wait_for()
        .await?;
    page.close().await
}
