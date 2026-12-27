use anyhow::{Context, Result};
use http::StatusCode;
use myctx_test_support::fixtures::{TestServer, WebClient, json_arr, json_str};
use reqwest::Method;
use serde_json::{Value, json};

const CIRCLE_NAME: &str = "flow15-circle";

/// Circles & Document Access Web Console API + Secrets + Document Links API
pub async fn circles_and_access_ui(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
) -> Result<()> {
    let alice = env.alice_web().await?;
    let bob = env.bob_web().await?;
    let kid = env.kid_web().await?;

    run_flow_15a_circles_api(env, alice_jwt, bob_jwt, kid_jwt, &alice, &bob, &kid).await?;

    run_flow_15b_document_access(env, alice_jwt, &alice, &bob, &kid).await?;

    run_flow_15d_space_move(env, alice_jwt, &alice, &bob).await?;

    run_flow_15e_document_links_api(env, alice_jwt, bob_jwt, &alice, &bob).await?;

    circle_with_secret_asks_before_opening(env, alice_jwt, bob_jwt, &alice, &bob).await
}

async fn circle_with_secret_asks_before_opening(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
) -> Result<()> {
    // An assistant cannot open the circle to more people. A person confirms it in the console.
    const REFUSED: &str = "WRITE_ACCESS_DENIED";
    const ASK_WEB: &str = "sensitive_share_confirmation_required";
    let circle = "flow15-secrets";
    let members = format!("/api/circles/{circle}/members");
    let restore = format!("/api/circles/{circle}/restore");
    let invite_kid = json!({ "member": env.kid_role, "role": "read" });
    let confirmed = |mut body: Value| {
        body["confirm_share_sensitive"] = json!(true);
        body
    };

    alice
        .post_json(
            "/api/circles",
            json!({ "name": circle }),
            StatusCode::CREATED,
        )
        .await?;
    alice
        .post_status(
            &members,
            json!({ "member": env.bob_role, "role": "write" }),
            StatusCode::CREATED,
        )
        .await?;
    let document = env
        .tool_ok(
            bob_jwt,
            "save_document",
            json!({ "title": "Bob's locker", "body": "Locker code.", "reason": "test" }),
        )
        .await?;
    let id = json_str(&document, "id")?;
    bob.set_sensitive(id, true).await?;
    bob.post_status(
        &format!("/api/content/records/{id}/circles"),
        json!({ "circle": circle, "access": "read", "confirm_share_sensitive": true }),
        StatusCode::CREATED,
    )
    .await?;

    alice
        .expect_err(
            Method::POST,
            &members,
            Some(invite_kid.clone()),
            StatusCode::CONFLICT,
            ASK_WEB,
        )
        .await?;
    let invite = json!({
        "action": "invite", "circle": circle, "member": env.kid_role, "role": "read", "reason": "test"
    });
    env.tool_err(alice_jwt, "manage_circle", invite.clone(), REFUSED)
        .await?;

    // Archiving takes access away, so it does not ask, and the owner can no longer open the document.
    alice
        .post_json(
            &format!("/api/circles/{circle}/archive"),
            json!({}),
            StatusCode::OK,
        )
        .await?;
    alice
        .get_status(&format!("/api/content/records/{id}"), StatusCode::NOT_FOUND)
        .await?;
    alice
        .expect_err(Method::POST, &restore, None, StatusCode::CONFLICT, ASK_WEB)
        .await?;
    let restore_tool = json!({ "action": "restore", "circle": circle, "reason": "test" });
    env.tool_err(alice_jwt, "manage_circle", restore_tool.clone(), REFUSED)
        .await?;
    alice
        .post_json(&restore, confirmed(json!({})), StatusCode::OK)
        .await?;
    // An owner archives the circle while another one restores it. The question still comes.
    let mut archiving = env.ephemeral_admin_pool.begin().await?;
    sqlx::query("UPDATE context.circles SET archived_at = now() WHERE name = $1")
        .bind(circle)
        .execute(&mut *archiving)
        .await?;
    let archive_once_blocked = async {
        let blocked = "SELECT EXISTS (SELECT FROM pg_stat_activity
             WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0)";
        while !sqlx::query_scalar::<_, bool>(blocked)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        archiving.commit().await?;
        anyhow::Ok(())
    };
    let (archived, asked) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(
            archive_once_blocked,
            alice.expect_err(Method::POST, &restore, None, StatusCode::CONFLICT, ASK_WEB)
        )
    })
    .await
    .context("restoring did not wait")?;
    archived?;
    asked?;
    alice
        .post_json(&restore, confirmed(json!({})), StatusCode::OK)
        .await?;
    // Nothing changes for an active circle, so there is nothing to ask.
    env.tool_ok(alice_jwt, "manage_circle", restore_tool)
        .await?;
    alice
        .post_status(&members, confirmed(invite_kid), StatusCode::CREATED)
        .await?;

    // Without the sensitive record, the assistant may do both.
    alice
        .delete_json(
            &format!("/api/content/records/{id}/circles/{circle}"),
            None,
            StatusCode::OK,
        )
        .await?;
    let call = |action: &str| json!({ "action": action, "circle": circle, "reason": "test" });
    env.tool_ok(alice_jwt, "manage_circle", call("archive"))
        .await?;
    env.tool_ok(alice_jwt, "manage_circle", call("restore"))
        .await?;
    alice
        .delete_json(&format!("{members}/{}", env.kid_role), None, StatusCode::OK)
        .await?;
    env.tool_ok(alice_jwt, "manage_circle", invite).await?;
    Ok(())
}

async fn run_flow_15a_circles_api(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    kid_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    kid: &WebClient<'_>,
) -> Result<()> {
    let mut expected_known_users = vec![
        env.alice_role.clone(),
        env.bob_role.clone(),
        env.kid_role.clone(),
    ];
    expected_known_users.sort();

    // 15.1 Unauthenticated + CSRF / Origin guards on Circles API
    assert_eq!(
        env.get("/api/circles").await?.status(),
        StatusCode::UNAUTHORIZED
    );
    for csrf in [None, Some("forged-csrf-token")] {
        assert_eq!(
            env.sources_api(
                Method::POST,
                "/api/circles",
                Some(&alice.cookie),
                csrf,
                Some(json!({ "name": "flow15-blocked" })),
            )
            .await?
            .status(),
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        alice
            .post_bad_origin("/api/circles", json!({ "name": "flow15-blocked" }))
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // 15.2 Web Console Circles API (`/api/circles/*`)
    let list_initial = alice.get_json("/api/circles?include_archived=true").await?;
    let web_known_users: Vec<String> = json_arr(&list_initial, "known_users")?
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    assert_eq!(web_known_users, expected_known_users);
    assert!(
        json_arr(&list_initial, "circles")?
            .iter()
            .any(|c| c["name"] == "family"),
        "expected default family circle in GET /api/circles: {list_initial}"
    );

    let created_body = alice
        .post_json(
            "/api/circles",
            json!({
                "name": CIRCLE_NAME,
                "description": "Initial Flow 15 circle",
                "auto_co_own": false,
                "reason": "e2e create flow15 circle"
            }),
            StatusCode::CREATED,
        )
        .await?;
    assert_eq!(created_body["circle"]["name"], CIRCLE_NAME);
    assert_eq!(
        created_body["circle"]["description"],
        "Initial Flow 15 circle"
    );
    assert_eq!(created_body["circle"]["auto_co_own"], false);
    assert_eq!(created_body["circle"]["my_role"], "owner");
    assert_eq!(created_body["circle"]["document_count"], 0);
    assert!(created_body["circle"]["archived_at"].is_null());

    let updated_body = alice
        .put_json(
            &format!("/api/circles/{CIRCLE_NAME}"),
            json!({
                "description": "Updated Flow 15 circle",
                "auto_co_own": true,
                "reason": "e2e update flow15 circle"
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        updated_body["circle"]["description"],
        "Updated Flow 15 circle"
    );
    assert_eq!(updated_body["circle"]["auto_co_own"], true);

    alice
        .post_status(
            &format!("/api/circles/{CIRCLE_NAME}/members"),
            json!({ "member": env.bob_role, "role": "read", "reason": "invite bob as read" }),
            StatusCode::CREATED,
        )
        .await?;
    alice
        .post_status(
            &format!("/api/circles/{CIRCLE_NAME}/members"),
            json!({ "member": env.kid_role, "role": "write", "reason": "invite kid as write" }),
            StatusCode::CREATED,
        )
        .await?;

    // Non-owner Bob gets 403 `owner_access_required`
    bob.expect_err(
        Method::PUT,
        &format!("/api/circles/{CIRCLE_NAME}"),
        Some(json!({ "description": "Bob unauthorized edit" })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;
    bob.expect_err(
        Method::POST,
        &format!("/api/circles/{CIRCLE_NAME}/archive"),
        Some(json!({ "reason": "bob tries to archive" })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;

    // Promote Bob to `owner`
    let promote_bob_json = alice
        .put_json(
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.bob_role),
            json!({ "role": "owner", "reason": "promote bob to co-owner" }),
            StatusCode::OK,
        )
        .await?;
    assert!(
        json_arr(&promote_bob_json["circle"], "members")?
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "owner")
    );

    // Co-owner protection
    alice
        .expect_err(
            Method::PUT,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.bob_role),
            Some(json!({ "role": "write", "reason": "try demote co-owner" })),
            StatusCode::FORBIDDEN,
            "cannot_modify_co_owner",
        )
        .await?;
    alice
        .expect_err(
            Method::DELETE,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.bob_role),
            Some(json!({ "reason": "try remove co-owner" })),
            StatusCode::FORBIDDEN,
            "cannot_modify_co_owner",
        )
        .await?;

    // Seed Kid document linked to circle so removing Kid detaches 1 document
    let kid_document = env
        .tool_ok(
            kid_jwt,
            "save_document",
            json!({
                "title": "Flow 15 Kid Linked Note",
                "body": "Owned solely by kid and linked to flow15-circle.",
                "tags": ["flow15"],
                "reason": "seed kid document for detach count"
            }),
        )
        .await?;
    let kid_document_id = json_str(&kid_document, "id")?.to_string();

    kid.post_status(
        &format!("/api/content/records/{kid_document_id}/circles"),
        json!({
            "circle": CIRCLE_NAME,
            "access": "read",
            "reason": "kid links own document to flow15-circle"
        }),
        StatusCode::CREATED,
    )
    .await?;

    let remove_kid_json = alice
        .delete_json(
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.kid_role),
            Some(json!({ "reason": "remove non-owner kid" })),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(remove_kid_json["removed"], true);
    assert_eq!(remove_kid_json["detached_document_count"], 1);
    assert!(remove_kid_json["circle"].is_object());

    // Self-leave by co-owner Bob
    let bob_leave_json = bob
        .delete_json(
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.bob_role),
            Some(json!({ "reason": "bob self-leaves circle" })),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(bob_leave_json["removed"], true);
    assert!(bob_leave_json["circle"].is_null());

    // Last-owner protection on circle
    alice
        .expect_err(
            Method::PUT,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.alice_role),
            Some(json!({ "role": "write", "reason": "last owner self-demote must fail" })),
            StatusCode::CONFLICT,
            "last_owner_protected",
        )
        .await?;
    alice
        .expect_err(
            Method::DELETE,
            &format!("/api/circles/{CIRCLE_NAME}/members/{}", env.alice_role),
            Some(json!({ "reason": "last owner self-leave must fail" })),
            StatusCode::CONFLICT,
            "last_owner_protected",
        )
        .await?;

    // Archive circle & verify include_archived filtering
    let archive_circle_json = alice
        .post_json(
            &format!("/api/circles/{CIRCLE_NAME}/archive"),
            json!({ "reason": "archive flow15 circle" }),
            StatusCode::OK,
        )
        .await?;
    assert!(archive_circle_json["circle"]["archived_at"].is_string());

    let web_active_only = alice
        .get_json("/api/circles?include_archived=false")
        .await?;
    assert!(
        !json_arr(&web_active_only, "circles")?
            .iter()
            .any(|c| c["name"] == CIRCLE_NAME),
        "include_archived=false must hide archived circle"
    );

    let web_with_archived = alice.get_json("/api/circles?include_archived=true").await?;
    assert!(
        json_arr(&web_with_archived, "circles")?
            .iter()
            .any(|c| c["name"] == CIRCLE_NAME && c["archived_at"].is_string()),
        "include_archived=true must include owner's archived circle"
    );

    // 15.3 MCP `manage_circle(action: "list")`
    let mcp_list_default = env
        .tool_ok(alice_jwt, "manage_circle", json!({ "action": "list" }))
        .await?;
    assert_eq!(mcp_list_default["action"], "list");
    let mcp_known_users: Vec<String> = json_arr(&mcp_list_default, "known_users")?
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect();
    assert_eq!(mcp_known_users, expected_known_users);
    let mcp_circles_default = json_arr(&mcp_list_default, "circles")?;
    assert!(
        mcp_circles_default
            .iter()
            .any(|c| c["name"] == "family" && c["archived_at"].is_null())
    );
    assert!(
        mcp_circles_default
            .iter()
            .any(|c| c["name"] == CIRCLE_NAME && c["archived_at"].is_string()),
        "default manage_circle(list) must include archived owned circle: {mcp_circles_default:?}"
    );

    let mcp_list_active = env
        .tool_ok(
            alice_jwt,
            "manage_circle",
            json!({ "action": "list", "include_archived": false }),
        )
        .await?;
    assert!(
        !json_arr(&mcp_list_active, "circles")?
            .iter()
            .any(|c| c["name"] == CIRCLE_NAME),
        "include_archived: false must exclude archived circle"
    );

    let bob_mcp_list = env
        .tool_ok(
            bob_jwt,
            "manage_circle",
            json!({ "action": "list", "include_archived": true }),
        )
        .await?;
    assert!(
        !json_arr(&bob_mcp_list, "circles")?
            .iter()
            .any(|c| c["name"] == CIRCLE_NAME),
        "non-owner/non-member bob must not see archived circle"
    );

    for bad_args in [
        json!({ "action": "list", "circle": CIRCLE_NAME }),
        json!({ "action": "list", "description": "nope" }),
        json!({ "action": "list", "auto_co_own": true }),
        json!({ "action": "list", "member": env.bob_role }),
        json!({ "action": "list", "role": "read" }),
        json!({
            "action": "restore",
            "circle": CIRCLE_NAME,
            "include_archived": true,
            "reason": "invalid param"
        }),
    ] {
        env.tool_err(alice_jwt, "manage_circle", bad_args, "INVALID_INPUT")
            .await?;
    }

    // Restore circle and re-invite Bob (owner) & Kid (read) for 15b..15d
    let restore_circle_json = alice
        .post_json(
            &format!("/api/circles/{CIRCLE_NAME}/restore"),
            json!({ "reason": "restore flow15 circle" }),
            StatusCode::OK,
        )
        .await?;
    assert!(restore_circle_json["circle"]["archived_at"].is_null());

    alice
        .post_status(
            &format!("/api/circles/{CIRCLE_NAME}/members"),
            json!({ "member": env.bob_role, "role": "owner", "reason": "re-invite bob as circle owner" }),
            StatusCode::CREATED,
        )
        .await?;
    alice
        .post_status(
            &format!("/api/circles/{CIRCLE_NAME}/members"),
            json!({ "member": env.kid_role, "role": "read", "reason": "re-invite kid as circle read" }),
            StatusCode::CREATED,
        )
        .await?;

    Ok(())
}

async fn run_flow_15b_document_access(
    env: &TestServer,
    alice_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
    kid: &WebClient<'_>,
) -> Result<()> {
    let sec_document = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "title": "Flow 15 Secret Sharing Target",
                "body": "Contains a vault secret for testing share confirmation.",
                "tags": ["flow15", "secret-share"],
                "reason": "create flow15 secret document"
            }),
        )
        .await?;
    let sec_document_id = json_str(&sec_document, "id")?.to_string();

    alice.set_sensitive(&sec_document_id, true).await?;
    let detail = alice
        .get_json(&format!("/api/content/records/{sec_document_id}"))
        .await?;
    assert_eq!(detail["my_access"], "owner");
    assert_eq!(detail["sensitive"], true);
    let detail_members = json_arr(&detail, "members")?;
    assert_eq!(detail_members.len(), 1);
    assert_eq!(detail_members[0]["member"], env.alice_role);
    assert_eq!(detail_members[0]["role"], "owner");
    assert!(detail_members[0]["added_at"].is_string());
    assert_eq!(json_arr(&detail, "circles")?.len(), 0);

    // CSRF + bad Origin guard on `/api/content/records/{id}/members`
    let members_path = format!("/api/content/records/{sec_document_id}/members");
    let circles_path = format!("/api/content/records/{sec_document_id}/circles");
    assert_eq!(
        env.sources_api(
            Method::POST,
            &members_path,
            Some(&alice.cookie),
            None,
            Some(json!({ "member": env.bob_role, "role": "read" })),
        )
        .await?
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        alice
            .post_bad_origin(
                &members_path,
                json!({ "member": env.bob_role, "role": "read" })
            )
            .await?
            .status(),
        StatusCode::FORBIDDEN
    );

    // Secret share confirmation gate
    let share_no_confirm_json = alice
        .expect_err(
            Method::POST,
            &members_path,
            Some(json!({
                "member": env.bob_role,
                "role": "read",
                "reason": "attempt unconfirmed secret share"
            })),
            StatusCode::CONFLICT,
            "sensitive_share_confirmation_required",
        )
        .await?;
    assert_eq!(
        share_no_confirm_json["error"]["code"],
        "sensitive_share_confirmation_required"
    );

    let share_confirmed_json = alice
        .post_json(
            &members_path,
            json!({
                "member": env.bob_role,
                "role": "read",
                "confirm_share_sensitive": true,
                "reason": "confirmed secret share with bob"
            }),
            StatusCode::CREATED,
        )
        .await?;
    assert_eq!(share_confirmed_json["sensitive"], true);
    assert!(
        json_arr(&share_confirmed_json, "members")?
            .iter()
            .any(|m| m["member"] == env.bob_role && m["role"] == "read")
    );

    // Non-owner Bob cannot mutate document ACL
    bob.expect_err(
        Method::POST,
        &members_path,
        Some(json!({ "member": env.kid_role, "role": "read", "confirm_share_sensitive": true })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;
    bob.expect_err(
        Method::PUT,
        &format!("{members_path}/{}", env.alice_role),
        Some(json!({ "role": "read" })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;

    // Promote Bob -> co-owner protection -> Bob self-leaves -> last-owner protection
    alice
        .put_status(
            &format!("{members_path}/{}", env.bob_role),
            json!({ "role": "owner", "reason": "make bob co-owner" }),
            StatusCode::OK,
        )
        .await?;

    alice
        .expect_err(
            Method::PUT,
            &format!("{members_path}/{}", env.bob_role),
            Some(json!({ "role": "write" })),
            StatusCode::FORBIDDEN,
            "cannot_modify_co_owner",
        )
        .await?;
    alice
        .expect_err(
            Method::DELETE,
            &format!("{members_path}/{}", env.bob_role),
            Some(json!({ "reason": "cannot remove co-owner" })),
            StatusCode::FORBIDDEN,
            "cannot_modify_co_owner",
        )
        .await?;

    let bob_leave_document_json = bob
        .delete_json(
            &format!("{members_path}/{}", env.bob_role),
            Some(json!({ "reason": "bob leaves document" })),
            StatusCode::OK,
        )
        .await?;
    assert!(bob_leave_document_json["my_access"].is_null());

    alice
        .expect_err(
            Method::PUT,
            &format!("{members_path}/{}", env.alice_role),
            Some(json!({ "role": "write" })),
            StatusCode::CONFLICT,
            "last_owner_protected",
        )
        .await?;
    alice
        .expect_err(
            Method::DELETE,
            &format!("{members_path}/{}", env.alice_role),
            Some(json!({ "reason": "last owner cannot leave" })),
            StatusCode::CONFLICT,
            "last_owner_protected",
        )
        .await?;

    // Circle link secret gate + cap toggle + owner/circle-owner unlink rules
    alice
        .expect_err(
            Method::POST,
            &circles_path,
            Some(json!({
                "circle": CIRCLE_NAME,
                "access": "read",
                "reason": "attempt unconfirmed secret circle link"
            })),
            StatusCode::CONFLICT,
            "sensitive_share_confirmation_required",
        )
        .await?;

    let link_confirmed_json = alice
        .post_json(
            &circles_path,
            json!({
                "circle": CIRCLE_NAME,
                "access": "read",
                "confirm_share_sensitive": true,
                "reason": "confirmed link to flow15-circle"
            }),
            StatusCode::CREATED,
        )
        .await?;
    assert!(
        json_arr(&link_confirmed_json, "circles")?
            .iter()
            .any(|c| c["circle"] == CIRCLE_NAME && c["access"] == "read")
    );

    let circle_document_path = format!("{circles_path}/{CIRCLE_NAME}");
    let cap_write_json = alice
        .put_json(
            &circle_document_path,
            json!({ "access": "write", "reason": "raise circle cap to write" }),
            StatusCode::OK,
        )
        .await?;
    assert!(
        json_arr(&cap_write_json, "circles")?
            .iter()
            .any(|c| c["circle"] == CIRCLE_NAME && c["access"] == "write")
    );

    kid.expect_err(
        Method::PUT,
        &circle_document_path,
        Some(json!({ "access": "read" })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;
    kid.expect_err(
        Method::DELETE,
        &circle_document_path,
        Some(json!({ "reason": "non-owner unlink must fail" })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;

    // Circle owner (Bob) CAN unlink
    let bob_unlink_json = bob
        .delete_json(
            &circle_document_path,
            Some(json!({ "reason": "circle owner unlinks document" })),
            StatusCode::OK,
        )
        .await?;
    assert!(bob_unlink_json["my_access"].is_null());

    // Re-link and verify document owner (Alice) can also unlink
    alice
        .post_status(
            &circles_path,
            json!({
                "circle": CIRCLE_NAME,
                "access": "write",
                "confirm_share_sensitive": true,
                "reason": "re-link for document owner unlink test"
            }),
            StatusCode::CREATED,
        )
        .await?;
    let alice_unlink_json = alice
        .delete_json(
            &circle_document_path,
            Some(json!({ "reason": "document owner unlinks circle" })),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(json_arr(&alice_unlink_json, "circles")?.len(), 0);

    // Archived document share rejected (`409 document_archived`)
    let arch_document = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "title": "Flow 15 Archived Share Guard",
                "body": "Archived documents must reject sharing.",
                "tags": ["flow15"],
                "reason": "create archived document share test"
            }),
        )
        .await?;
    let arch_document_id = json_str(&arch_document, "id")?.to_string();
    env.tool_ok(
        alice_jwt,
        "manage_document",
        json!({ "action": "archive", "id": arch_document_id, "expected_revision": 1, "reason": "archive before share" }),
    )
    .await?;

    alice
        .expect_err(
            Method::POST,
            &format!("/api/content/records/{arch_document_id}/members"),
            Some(json!({ "member": env.bob_role, "role": "read" })),
            StatusCode::CONFLICT,
            "document_archived",
        )
        .await?;
    alice
        .expect_err(
            Method::POST,
            &format!("/api/content/records/{arch_document_id}/circles"),
            Some(json!({ "circle": CIRCLE_NAME, "access": "read" })),
            StatusCode::CONFLICT,
            "document_archived",
        )
        .await?;

    Ok(())
}

async fn run_flow_15d_space_move(
    env: &TestServer,
    alice_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
) -> Result<()> {
    let new_document = env
        .tool_ok(
            alice_jwt,
            "save_document",
            json!({
                "title": "Flow 15d Secret & Space Move Target",
                "body": "Testing web console secret CRUD and space move.",
                "tags": ["flow15d"],
                "reason": "create flow15d document"
            }),
        )
        .await?;
    let document_id = json_str(&new_document, "id")?.to_string();
    let space_path = format!("/api/content/records/{document_id}/space");

    alice.set_sensitive(&document_id, true).await?;

    // Bob can read it, but not move it.
    alice
        .post_status(
            &format!("/api/content/records/{document_id}/members"),
            json!({ "member": env.bob_role, "role": "read", "confirm_share_sensitive": true }),
            StatusCode::CREATED,
        )
        .await?;

    let bob_detail = bob
        .get_json(&format!("/api/content/records/{document_id}"))
        .await?;
    assert_eq!(bob_detail["sensitive"], true);
    bob.expect_err(
        Method::PUT,
        &space_path,
        Some(json!({ "space": CIRCLE_NAME, "expected_revision": 2, "confirm_share_sensitive": true })),
        StatusCode::FORBIDDEN,
        "owner_access_required",
    )
    .await?;

    let move_no_confirm_json = alice
        .expect_err(
            Method::PUT,
            &space_path,
            Some(json!({ "space": CIRCLE_NAME, "expected_revision": 2 })),
            StatusCode::CONFLICT,
            "sensitive_share_confirmation_required",
        )
        .await?;
    assert_eq!(move_no_confirm_json["error"]["details"]["sensitive"], true);

    let moved_json = alice
        .put_json(
            &space_path,
            json!({
                "space": CIRCLE_NAME,
                "expected_revision": 2,
                "confirm_share_sensitive": true,
                "reason": "move to flow15 circle"
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(moved_json["record_id"], document_id);
    assert_eq!(moved_json["space"], CIRCLE_NAME);
    assert_eq!(moved_json["sensitive"], true);
    assert_eq!(moved_json["my_access"], "owner");
    assert!(
        json_arr(&moved_json, "circles")?
            .iter()
            .any(|c| c["circle"] == CIRCLE_NAME)
    );
    let moved_revision = moved_json["revision"]
        .as_i64()
        .context("missing revision on space move response")?;

    alice
        .expect_err(
            Method::PUT,
            &space_path,
            Some(json!({ "space": "nonexistent-circle-xyz", "expected_revision": moved_revision, "confirm_share_sensitive": true })),
            StatusCode::FORBIDDEN,
            "space_access_denied",
        )
        .await?;

    let back_json = alice
        .put_json(
            &space_path,
            json!({ "space": env.alice_role, "expected_revision": moved_revision }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(back_json["space"], env.alice_role);
    let back_revision = back_json["revision"]
        .as_i64()
        .context("missing revision after move back")?;
    assert!(back_revision > moved_revision);
    assert!(
        !json_arr(&back_json, "circles")?
            .iter()
            .any(|c| c["circle"] == CIRCLE_NAME)
    );

    // An archived document cannot move: 409 document_archived
    alice
        .post_status(
            &format!("/api/content/records/{document_id}/archive"),
            json!({ "expected_revision": back_revision }),
            StatusCode::OK,
        )
        .await?;

    alice
        .expect_err(
            Method::PUT,
            &space_path,
            Some(json!({ "space": CIRCLE_NAME, "expected_revision": back_revision + 1, "confirm_share_sensitive": true })),
            StatusCode::CONFLICT,
            "document_archived",
        )
        .await?;

    Ok(())
}

async fn run_flow_15e_document_links_api(
    env: &TestServer,
    alice_jwt: &str,
    bob_jwt: &str,
    alice: &WebClient<'_>,
    bob: &WebClient<'_>,
) -> Result<()> {
    // 1. Seed documents
    let save_document = |jwt: &str, title: &str, space: &str| {
        let jwt = jwt.to_string();
        let title = title.to_string();
        let space = space.to_string();
        async move {
            let res = env
                .tool_ok(
                    &jwt,
                    "save_document",
                    json!({
                        "space": space,
                        "title": title,
                        "body": format!("Summary for {title}."),
                        "tags": ["flow15e"],
                        "reason": "seed document for console document_links E2E"
                    }),
                )
                .await?;
            Ok::<String, anyhow::Error>(json_str(&res, "id")?.to_string())
        }
    };

    let src_id = save_document(alice_jwt, "Flow15e Source Doc", &env.alice_space).await?;
    let dst_id = save_document(alice_jwt, "Flow15e Target Doc", &env.alice_space).await?;
    let arch_id = save_document(alice_jwt, "Flow15e Archived Doc", &env.alice_space).await?;
    let priv_id = save_document(alice_jwt, "Flow15e Alice Private Doc", &env.alice_space).await?;
    let bob_id = save_document(bob_jwt, "Flow15e Bob Personal Doc", &env.bob_role).await?;

    for shared_id in [&src_id, &dst_id] {
        alice
            .post_status(
                &format!("/api/content/records/{shared_id}/members"),
                json!({ "member": env.bob_role, "role": "read" }),
                StatusCode::CREATED,
            )
            .await?;
    }
    alice
        .post_status(
            &format!("/api/content/records/{arch_id}/archive"),
            json!({ "expected_revision": 1 }),
            StatusCode::OK,
        )
        .await?;

    let src_links_path = format!("/api/content/records/{src_id}/links");

    // 2. Unauthenticated 401 & missing-CSRF 403 guards
    for method in [Method::POST, Method::DELETE] {
        assert_eq!(
            env.sources_api(
                method.clone(),
                &src_links_path,
                None,
                None,
                Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
            )
            .await?
            .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            env.sources_api(
                method,
                &src_links_path,
                Some(&alice.cookie),
                None,
                Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
            )
            .await?
            .status(),
            StatusCode::FORBIDDEN
        );
    }

    // 3. Validation 400 checks
    for bad_body in [
        json!({ "to_id": src_id, "relation": "related_to" }),
        json!({ "to_id": dst_id, "relation": "bad-slug" }),
        json!({ "to_id": dst_id, "relation": "part_of", "note": "bad\nline" }),
        json!({ "to_id": dst_id, "relation": "part_of", "extra": true }),
    ] {
        alice
            .post_status(&src_links_path, bad_body, StatusCode::BAD_REQUEST)
            .await?;
    }

    // 4. Create link -> 200 OK
    let created_json = alice
        .post_json(
            &src_links_path,
            json!({
                "to_id": dst_id,
                "relation": "Evidence_For",
                "note": "  Initial exhibit note  "
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(created_json["from_id"], src_id);
    assert_eq!(created_json["to_id"], dst_id);
    assert_eq!(created_json["relation"], "evidence_for");
    assert_eq!(created_json["note"], "Initial exhibit note");
    assert_eq!(created_json["created_by"], env.alice_role);
    assert!(
        created_json["created_at"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // 5. Upsert note -> 200 OK & visible in /relations
    let upsert_json = alice
        .post_json(
            &src_links_path,
            json!({
                "to_id": dst_id,
                "relation": "evidence_for",
                "note": "Updated exhibit note"
            }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(upsert_json["note"], "Updated exhibit note");

    let rel_after_upsert = alice
        .get_json(&format!("/api/content/records/{src_id}/relations"))
        .await?;
    assert!(json_arr(&rel_after_upsert, "links")?.iter().any(|l| {
        l["direction"] == "outgoing"
            && l["relation"] == "evidence_for"
            && l["note"] == "Updated exhibit note"
            && l["document"]["id"] == dst_id
    }));

    // 6. Read-only denial (403 write_access_denied) on POST and DELETE
    bob.expect_err(
        Method::POST,
        &src_links_path,
        Some(json!({ "to_id": dst_id, "relation": "related_to" })),
        StatusCode::FORBIDDEN,
        "write_access_denied",
    )
    .await?;
    bob.expect_err(
        Method::DELETE,
        &src_links_path,
        Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
        StatusCode::FORBIDDEN,
        "write_access_denied",
    )
    .await?;

    // 7. Archived source document -> 409 document_archived; hidden target -> 404 not_found
    alice
        .expect_err(
            Method::POST,
            &format!("/api/content/records/{arch_id}/links"),
            Some(json!({ "to_id": dst_id, "relation": "related_to" })),
            StatusCode::CONFLICT,
            "document_archived",
        )
        .await?;
    bob.expect_err(
        Method::POST,
        &format!("/api/content/records/{bob_id}/links"),
        Some(json!({ "to_id": priv_id, "relation": "related_to" })),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;

    // 8. Delete outgoing link -> 200 { deleted: true }, repeat -> 404
    assert_eq!(
        alice
            .delete_json(
                &src_links_path,
                Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
                StatusCode::OK,
            )
            .await?["deleted"],
        true
    );
    alice
        .expect_err(
            Method::DELETE,
            &src_links_path,
            Some(json!({ "to_id": dst_id, "relation": "evidence_for" })),
            StatusCode::NOT_FOUND,
            "not_found",
        )
        .await?;

    // 9. Create + delete via explicit `direction: "incoming"`
    alice
        .post_status(
            &src_links_path,
            json!({ "to_id": dst_id, "relation": "part_of" }),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(
        alice
            .delete_json(
                &format!("/api/content/records/{dst_id}/links"),
                Some(json!({
                    "to_id": src_id,
                    "relation": "part_of",
                    "direction": "incoming"
                })),
                StatusCode::OK,
            )
            .await?["deleted"],
        true
    );

    let rel_after_del = alice
        .get_json(&format!("/api/content/records/{src_id}/relations"))
        .await?;
    assert_eq!(json_arr(&rel_after_del, "links")?.len(), 0);

    Ok(())
}
